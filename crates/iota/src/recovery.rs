//! Recovery is authorized by local access to the site's database, never over HTTP.
use std::{ffi::OsString, path::PathBuf};

use clap::Parser;

use super::Result;

#[derive(Parser)]
#[command(about = "Replace an existing enabled administrator's bearer token locally")]
struct Recovery {
    /// Existing managed site configuration.
    #[arg(long)]
    config: PathBuf,
    /// Permanent administrator identity on this site.
    #[arg(long)]
    actor_id: String,
    /// New private file for the replacement token. Existing paths are never overwritten.
    #[arg(long)]
    output: PathBuf,
}

pub(super) fn run(args: &[OsString]) -> Result<()> {
    let options = match Recovery::try_parse_from(args) {
        Ok(options) => options,
        Err(help) if !help.use_stderr() => return Ok(help.print()?),
        // Avoid echoing arbitrary arguments, including accidentally pasted secrets.
        Err(_) => {
            return Err(
                "usage: iota recover-admin --config FILE --actor-id ID --output NEW_FILE".into(),
            );
        }
    };
    recover(options)
}

#[cfg(not(unix))]
fn recover(_options: Recovery) -> Result<()> {
    Err("recover-admin requires Unix private file permissions".into())
}

#[cfg(unix)]
fn recover(options: Recovery) -> Result<()> {
    use iota_site_runtime::load_recovery_config;
    use iota_site_service::AdminRecovery;
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        time::{SystemTime, UNIX_EPOCH},
    };

    // A privileged command should act on the explicitly selected site, even
    // when the invoking shell still has environment overrides from another one.
    let config = load_recovery_config(&options.config)?;
    if !config.http.manage_accounts || !iota_http::valid_actor_id(&options.actor_id) {
        return Err("recovery requires http.manage_accounts and a valid administrator ID".into());
    }
    let recovery = AdminRecovery::prepare(
        &config.site.timescaledb_config()?,
        &config.site.id,
        &options.actor_id,
    )?;
    let token = iota_http::generate_token()?;
    let digest = iota_http::token_hash(&token)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&options.output)?;
    let result = (|| -> Result<()> {
        writeln!(output, "{token}")?;
        output.sync_all()?;
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let expires = config
            .http
            .token_ttl_secs
            .checked_mul(1000)
            .and_then(|ttl| now.checked_add(ttl))
            .ok_or("invalid token lifetime")?;
        recovery.commit(digest, expires, now)?;
        Ok(())
    })();
    if result.is_err() {
        // Truncate only our own file descriptor, even if its name was replaced.
        let _ = output.set_len(0);
        if let (Ok(created), Ok(current)) =
            (output.metadata(), fs::symlink_metadata(&options.output))
        {
            if (created.dev(), created.ino()) == (current.dev(), current.ino()) {
                let _ = fs::remove_file(&options.output);
            }
        }
    }
    result
}
