//! Local administrator recovery against isolated TimescaleDB schemas.
#![cfg(unix)]

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
};

use common::TestDb;
use iota_http::token_hash;
use iota_site_service::AdminRecovery;
use iota_storage::{AccountRecord, PostgresSiteStore, StorageError};
use tempfile::TempDir;

const ACTIVE: u64 = i64::MAX as u64;
const ORIGINAL: [u8; 32] = [1; 32];
const SESSION: [u8; 32] = [2; 32];

fn recover(dir: &Path, url: &str, actor: &str, file: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_iota"))
        .current_dir(dir)
        .env("RECOVERY_TEST_URL", url)
        .env("IOTA_CONFIG_SITE__ID", "wrong")
        .env("IOTA_CONFIG_SITE__DATABASE_URL", "invalid")
        .env("IOTA_CONFIG_HTTP__TOKEN_TTL_SECS", "999")
        .args([
            "recover-admin",
            "--config",
            "site.toml",
            "--actor-id",
            actor,
            "--output",
            file,
        ])
        .output()
        .unwrap()
}

struct Site {
    dir: TempDir,
    db: TestDb,
}

impl Site {
    fn new(deadline: u64) -> Option<Self> {
        let site = Self {
            dir: tempfile::tempdir().unwrap(),
            db: TestDb::new()?,
        };
        site.db.init();
        site.configure("lab", true);
        let admin = AccountRecord {
            actor_id: "root".into(),
            roles: vec!["admin".into(), "auditor".into()],
            enabled: true,
            token_hash: Some(ORIGINAL),
            token_expires_at_ms: Some(deadline),
            revision: 1,
        };
        let viewer = AccountRecord {
            actor_id: "viewer".into(),
            roles: vec!["viewer".into()],
            token_hash: Some([3; 32]),
            ..admin.clone()
        };
        let disabled = AccountRecord {
            actor_id: "disabled".into(),
            enabled: false,
            token_hash: None,
            token_expires_at_ms: None,
            ..admin.clone()
        };
        let mut db = site.store();
        db.initialize_accounts("lab", &[admin, viewer, disabled])
            .unwrap();
        db.create_session("lab", "root", &ORIGINAL, &SESSION, 1, deadline)
            .unwrap();
        Some(site)
    }

    fn configure(&self, id: &str, managed: bool) {
        let http = if managed {
            "manage_accounts=true\ntoken_ttl_secs=123"
        } else {
            "manage_accounts=false"
        };
        fs::write(
            self.dir.path().join("site.toml"),
            format!("[site]\nid='{id}'\ndatabase_url_env='RECOVERY_TEST_URL'\n[http]\n{http}\n"),
        )
        .unwrap();
    }

    fn store(&self) -> PostgresSiteStore {
        PostgresSiteStore::from_client(self.db.client())
    }

    fn recover(&self, actor: &str, file: &str) -> Output {
        recover(self.dir.path(), &self.db.url, actor, file)
    }

    fn assert_unchanged(&self) {
        let mut store = self.store();
        assert_eq!(
            store
                .account_by_token("lab", &ORIGINAL)
                .unwrap()
                .unwrap()
                .revision,
            1
        );
        assert!(
            store
                .session_by_token("lab", &SESSION, 2)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .operations("lab", None, None, 10)
                .unwrap()
                .items
                .is_empty()
        );
        assert!(!self.dir.path().join("new.token").exists());
    }
}

#[test]
fn replacement_is_private_audited_and_survives_reopen_even_after_expiry() {
    for deadline in [ACTIVE, 10] {
        let Some(site) = Site::new(deadline) else {
            return;
        };
        // Recovery must not replay (or repair) a damaged device event stream.
        site.db.client().batch_execute(
            "INSERT INTO site_events(site_id, event_id, received_at_ms, received_at, kind, topic, payload)
             VALUES ('lab', 2, 0, now(), 'bad-event', 'unrelated', '')"
        ).unwrap();
        let path = site.dir.path().join("new.token");
        let output = site.recover("root", "new.token");
        assert!(output.status.success());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let contents = fs::read_to_string(&path).unwrap();
        let secret = contents.trim_end();
        assert_eq!(secret.len(), 64);
        assert!(secret.bytes().all(|b| b.is_ascii_hexdigit()));
        for bytes in [output.stdout, output.stderr] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
            assert!(
                !bytes
                    .windows(site.db.url.len())
                    .any(|w| w == site.db.url.as_bytes())
            );
        }
        let mut db = site.store();
        assert!(db.account_by_token("lab", &ORIGINAL).unwrap().is_none());
        assert!(db.session_by_token("lab", &SESSION, 2).unwrap().is_none());
        let updated = db
            .account_by_token("lab", &token_hash(secret).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(updated.actor_id, "root");
        assert_eq!(updated.roles, ["admin", "auditor"]);
        assert_eq!(updated.revision, 2);
        let entries = db.operations("lab", None, None, 10).unwrap().items;
        assert_eq!(entries.len(), 1);
        let event = &entries[0];
        assert_eq!(event.start.actor_id, "@local-recovery");
        assert_eq!(event.start.action, "account.recover");
        assert_eq!(event.start.resource, "cli/recover-admin");
        assert_eq!(event.status_code, Some(200));
        assert_eq!(event.target.as_deref(), Some("root"));
        assert_eq!(
            updated.token_expires_at_ms,
            Some(event.start.recorded_at_ms + 123_000)
        );
        assert!(updated.active_at(event.start.recorded_at_ms));
    }
}

#[test]
fn recovery_audit_is_exported_without_credentials_and_verifies_offline() {
    let Some(site) = Site::new(ACTIVE) else {
        return;
    };
    assert!(site.recover("root", "new.token").status.success());
    let dir = site.dir.path();
    let exported = Command::new(env!("CARGO_BIN_EXE_iota"))
        .current_dir(dir)
        .env_clear()
        .env("RECOVERY_TEST_URL", &site.db.url)
        .args([
            "archive-audit",
            "--config",
            "site.toml",
            "--output",
            "audit.jsonl",
        ])
        .output()
        .unwrap();
    assert!(exported.status.success());
    let verified = Command::new(env!("CARGO_BIN_EXE_iota"))
        .current_dir(dir)
        .env_clear()
        .args(["verify-audit", "--input", "audit.jsonl"])
        .output()
        .unwrap();
    assert!(verified.status.success());
    assert_eq!(verified.stdout, exported.stdout);
    let text = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let token = fs::read_to_string(dir.join("new.token")).unwrap();
    let verifier = token_hash(token.trim()).unwrap();
    let hex: String = verifier.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(!text.contains(token.trim()));
    assert!(!text.contains(&hex));
    assert!(!text.contains(&serde_json::to_string(&verifier).unwrap()));
    assert!(!text.contains("token_hash"));
    let records = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 3);
    assert_eq!(records[1]["type"], "operation");
    assert_eq!(records[1]["action"], "account.recover");
    assert_eq!(records[1]["actor_id"], "@local-recovery");
    assert_eq!(records[1]["target"], "root");
    assert_eq!(records[1]["status_code"], 200);
}

#[test]
fn a_stale_recovery_cannot_replace_a_newer_credential() {
    let Some(site) = Site::new(ACTIVE) else {
        return;
    };
    let first = AdminRecovery::prepare(&site.db.config(), "lab", "root").unwrap();
    let second = AdminRecovery::prepare(&site.db.config(), "lab", "root").unwrap();
    first.commit([7; 32], 1000, 100).unwrap();
    assert!(matches!(
        second.commit([8; 32], 1000, 101),
        Err(StorageError::AccountConflict)
    ));
    let mut store = site.store();
    assert!(store.account_by_token("lab", &[7; 32]).unwrap().is_some());
    assert!(store.account_by_token("lab", &[8; 32]).unwrap().is_none());
    assert_eq!(
        store.operations("lab", None, None, 10).unwrap().items.len(),
        1
    );
}

#[test]
fn recovery_rejects_legacy_config_without_opening_a_file() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("site.toml"),
        "[site]\nid='lab'\ndatabase_path='old.sqlite'\n[http]\nmanage_accounts=true\n",
    )
    .unwrap();
    let output = recover(dir.path(), "", "root", "new.token");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("database_path"));
    assert!(!dir.path().join("old.sqlite").exists());
    assert!(!dir.path().join("new.token").exists());
}

#[test]
fn rejects_invalid_targets_and_never_overwrites_an_output() {
    let Some(site) = Site::new(ACTIVE) else {
        return;
    };
    for actor in ["viewer", "disabled", "unknown", "invalid/id"] {
        assert!(!site.recover(actor, "new.token").status.success());
        site.assert_unchanged();
    }
    let existing = site.dir.path().join("existing");
    fs::write(&existing, b"untouched").unwrap();
    symlink(&existing, site.dir.path().join("link")).unwrap();
    for output in ["existing", "link", "site.toml"] {
        assert!(!site.recover("root", output).status.success());
        assert_eq!(fs::read(&existing).unwrap(), b"untouched");
        site.assert_unchanged();
    }
    for (id, managed) in [("other", true), ("lab", false)] {
        site.configure(id, managed);
        assert!(!site.recover("root", "new.token").status.success());
        site.assert_unchanged();
    }
    for incomplete in ["id='lab'", "database_url_env='RECOVERY_TEST_URL'"] {
        fs::write(
            site.dir.path().join("site.toml"),
            format!("[site]\n{incomplete}\n[http]\nmanage_accounts=true\n"),
        )
        .unwrap();
        assert!(!site.recover("root", "new.token").status.success());
        site.assert_unchanged();
    }
}

#[test]
fn suppressed_recovery_writes_roll_back_credential_audit_and_private_file() {
    let Some(site) = Site::new(ACTIVE) else {
        return;
    };
    let mut connection = site.db.client();
    connection
        .batch_execute(
            "CREATE FUNCTION skip_recovery_write() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RETURN NULL; END; $$",
        )
        .unwrap();
    for table in [
        "account_token_deadlines",
        "account_revisions",
        "operation_audit",
        "operation_results",
    ] {
        connection
            .batch_execute(&format!(
                "CREATE TRIGGER skip_write BEFORE INSERT ON {table}
             FOR EACH ROW EXECUTE FUNCTION skip_recovery_write()"
            ))
            .unwrap();
        assert!(
            !site.recover("root", "new.token").status.success(),
            "{table}"
        );
        site.assert_unchanged();
        let count: i64 = connection
            .query_one("SELECT count(*) FROM account_token_deadlines", &[])
            .unwrap()
            .get(0);
        assert_eq!(count, 2);
        connection
            .batch_execute(&format!("DROP TRIGGER skip_write ON {table}"))
            .unwrap();
    }
}

#[test]
fn recovery_does_not_create_or_migrate_an_unrelated_database() {
    let Some(db) = TestDb::new() else { return };
    let site = Site {
        dir: tempfile::tempdir().unwrap(),
        db,
    };
    site.configure("lab", true);
    let mut connection = site.db.client();
    for sql in [
        "CREATE TABLE unrelated(value TEXT)",
        "CREATE TABLE iota_schema(singleton BOOLEAN PRIMARY KEY, version BIGINT);
         INSERT INTO iota_schema VALUES(TRUE, 1)",
        "UPDATE iota_schema SET version = 999",
    ] {
        connection.batch_execute(sql).unwrap();
        assert!(!site.recover("root", "new.token").status.success());
        let count: i64 = connection
            .query_one(
                "SELECT count(*) FROM pg_tables WHERE schemaname=current_schema()
             AND tablename NOT IN ('unrelated', 'iota_schema')",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(count, 0);
        assert!(!site.dir.path().join("new.token").exists());
    }
    let version: i64 = connection
        .query_one("SELECT version FROM iota_schema", &[])
        .unwrap()
        .get(0);
    assert_eq!(version, 999);
}

#[test]
fn recovery_refuses_future_or_incomplete_site_schema_without_repair() {
    let Some(site) = Site::new(ACTIVE) else {
        return;
    };
    let mut connection = site.db.client();
    connection
        .batch_execute("UPDATE iota_schema SET version=999")
        .unwrap();
    assert!(!site.recover("root", "new.token").status.success());
    site.assert_unchanged();
    connection
        .batch_execute("UPDATE iota_schema SET version=1; DROP INDEX site_outbox_pending")
        .unwrap();
    assert!(!site.recover("root", "new.token").status.success());
    site.assert_unchanged();
    let absent: bool = connection.query_one(
        "SELECT NOT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname=current_schema() AND indexname='site_outbox_pending')",
        &[],
    ).unwrap().get(0);
    assert!(absent);
}
