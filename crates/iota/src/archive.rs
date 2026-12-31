//! Local audit commands share the site service's snapshot format.
use std::{ffi::OsString, path::PathBuf};

use clap::Parser;
use iota_site_runtime::archive;

use super::Result;

#[derive(Parser)]
#[command(
    about = "Export this site's operation and authentication history to a new private JSONL file"
)]
struct Export {
    /// Site configuration with explicit site.id and one TimescaleDB URL source.
    #[arg(long)]
    config: PathBuf,
    /// A new path in a trusted directory.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Parser)]
#[command(about = "Check archive structure, record counts and SHA-256 checksum (not a signature)")]
struct Verify {
    #[arg(long)]
    input: PathBuf,
}

pub(super) fn export(args: &[OsString]) -> Result<()> {
    let options = match Export::try_parse_from(args) {
        Ok(options) => options,
        Err(help) if !help.use_stderr() => return Ok(help.print()?),
        Err(_) => return Err("usage: iota archive-audit --config FILE --output NEW_FILE".into()),
    };
    let config = iota_site_runtime::load_recovery_config(&options.config)?;
    let database = config.site.timescaledb_config()?;
    let summary = archive::export(&database, &config.site.id, &options.output)?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

pub(super) fn verify(args: &[OsString]) -> Result<()> {
    let options = match Verify::try_parse_from(args) {
        Ok(options) => options,
        Err(help) if !help.use_stderr() => return Ok(help.print()?),
        Err(_) => return Err("usage: iota verify-audit --input FILE".into()),
    };
    let summary = archive::verify(&options.input)?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}
