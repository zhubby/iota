//! Exercise local administrator recovery in a separate process against disposable site data.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    process::{Command, Output},
};

use iota_http::token_hash;
use iota_storage::{AccountRecord, SqliteSiteStore};
use rusqlite::Connection;
use tempfile::TempDir;

const ACTIVE: u64 = i64::MAX as u64;
const ORIGINAL: [u8; 32] = [1; 32];
const SESSION: [u8; 32] = [2; 32];

struct Site(TempDir);

impl Site {
    fn new(deadline: u64) -> Self {
        let site = Self(tempfile::tempdir().unwrap());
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
        site
    }

    fn configure(&self, id: &str, managed: bool) {
        fs::write(
            self.0.path().join("site.toml"),
            format!(
                "[site]\nid='{id}'\ndatabase_path='site.sqlite'\n[http]\nmanage_accounts={managed}\ntoken_ttl_secs=123\n"
            ),
        ).unwrap();
    }

    fn store(&self) -> SqliteSiteStore {
        SqliteSiteStore::open(self.0.path().join("site.sqlite")).unwrap()
    }

    fn recover(&self, actor: &str, file: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_iota"))
            .current_dir(self.0.path())
            .env("IOTA_CONFIG_SITE__ID", "wrong")
            .env("IOTA_CONFIG_SITE__DATABASE_PATH", "wrong.sqlite")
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

    fn assert_unchanged(&self) {
        let store = self.store();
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
        assert!(!self.0.path().join("new.token").exists());
    }
}

#[test]
fn replacement_is_private_audited_and_survives_reopen_even_after_expiry() {
    for deadline in [ACTIVE, 10] {
        let site = Site::new(deadline);
        let path = site.0.path().join("new.token");
        let output = site.recover("root", "new.token");
        assert!(output.status.success());
        assert!(!site.0.path().join("wrong.sqlite").exists());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let contents = fs::read_to_string(&path).unwrap();
        let secret = contents.trim_end();
        assert_eq!(secret.len(), 64);
        assert!(secret.bytes().all(|b| b.is_ascii_hexdigit()));
        for bytes in [
            output.stdout,
            output.stderr,
            fs::read(site.0.path().join("site.sqlite")).unwrap(),
        ] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
        }
        let db = site.store();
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
fn rejects_invalid_targets_and_never_overwrites_an_output() {
    let site = Site::new(ACTIVE);
    for actor in ["viewer", "disabled", "unknown", "invalid/id"] {
        assert!(!site.recover(actor, "new.token").status.success());
        site.assert_unchanged();
    }
    let existing = site.0.path().join("existing");
    fs::write(&existing, b"untouched").unwrap();
    symlink(&existing, site.0.path().join("link")).unwrap();
    for output in ["existing", "link", "site.sqlite", "site.sqlite-journal"] {
        assert!(!site.recover("root", output).status.success());
        assert_eq!(fs::read(&existing).unwrap(), b"untouched");
        site.assert_unchanged();
    }
    for (id, managed) in [("other", true), ("lab", false)] {
        site.configure(id, managed);
        assert!(!site.recover("root", "new.token").status.success());
        site.assert_unchanged();
    }
    for incomplete in ["id='lab'", "database_path='site.sqlite'"] {
        fs::write(
            site.0.path().join("site.toml"),
            format!("[site]\n{incomplete}\n[http]\nmanage_accounts=true\n"),
        )
        .unwrap();
        assert!(!site.recover("root", "new.token").status.success());
        site.assert_unchanged();
    }
}

#[test]
fn audit_failure_rolls_back_credential_and_removes_private_file() {
    let site = Site::new(ACTIVE);
    let connection = Connection::open(site.0.path().join("site.sqlite")).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_recovery_audit BEFORE INSERT ON operation_results
         BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert!(!site.recover("root", "new.token").status.success());
    site.assert_unchanged();
    let count: i64 = connection
        .query_row("SELECT count(*) FROM account_token_deadlines", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 2);
}

#[test]
fn recovery_does_not_create_or_migrate_an_unrelated_database() {
    let site = Site(tempfile::tempdir().unwrap());
    site.configure("lab", true);
    let database = site.0.path().join("site.sqlite");
    assert!(!site.recover("root", "new.token").status.success());
    assert!(!database.exists());
    Connection::open(&database)
        .unwrap()
        .execute_batch("CREATE TABLE unrelated(value TEXT);")
        .unwrap();
    let before = fs::read(&database).unwrap();
    assert!(!site.recover("root", "new.token").status.success());
    assert!(fs::read(&database).unwrap() == before);
    assert!(!site.0.path().join("new.token").exists());
}
