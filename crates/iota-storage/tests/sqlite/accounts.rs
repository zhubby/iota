//! Durable authorization and credential lifecycle across SQLite connections.

use super::{schema_objects, temporary_path};
use iota_storage::{AccountRecord, SqliteSiteStore, StorageError};
use rusqlite::Connection;
use std::{
    fs,
    sync::{Arc, Barrier},
    thread,
};

fn account(id: &str, role: &str, token: u8) -> AccountRecord {
    AccountRecord {
        actor_id: id.into(),
        roles: vec![role.into()],
        enabled: true,
        token_hash: Some([token; 32]),
        token_expires_at_ms: Some(10_000),
        revision: 1,
    }
}

fn admin() -> AccountRecord {
    account("root", "admin", 1)
}

fn conflict(result: Result<(), StorageError>) {
    assert!(
        matches!(result, Err(StorageError::AccountConflict)),
        "{result:?}"
    );
}

#[test]
fn v9_migration_and_failed_upgrade_preserve_prior_operations() {
    let path = temporary_path();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE iota_schema(version INTEGER NOT NULL);
         INSERT INTO iota_schema VALUES(9);
         CREATE TABLE operation_audit (
             id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id > 0), site_id TEXT NOT NULL,
             actor_id TEXT NOT NULL, roles_json TEXT NOT NULL, action TEXT NOT NULL,
             resource TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL);
         INSERT INTO operation_audit VALUES(1,'lab','before','[]','alert.handle','/alerts',42);
         CREATE TRIGGER fail_upgrade BEFORE UPDATE ON iota_schema
         BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    let version = || {
        db.query_row("SELECT version FROM iota_schema", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    let before = schema_objects(&db);
    assert!(SqliteSiteStore::open(&path).is_err());
    assert_eq!(version(), 9);
    assert_eq!(schema_objects(&db), before);
    db.execute_batch("DROP TRIGGER fail_upgrade").unwrap();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(version(), iota_storage::SCHEMA_VERSION);
    assert!(store.accounts("lab").unwrap().is_empty());
    let prior = store.operations("lab", None, None, 10).unwrap();
    assert_eq!(prior.items[0].start.actor_id, "before");
    store.initialize_accounts("lab", &[admin()]).unwrap();
    drop(store);
    let reopened = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(prior, reopened.operations("lab", None, None, 10).unwrap());
    assert!(reopened.accounts("lab").unwrap() == [admin()]);
    drop(reopened);
    // A lost account table must not turn an upgraded database into a new directory.
    db.execute_batch("DROP TABLE account_revisions").unwrap();
    assert!(SqliteSiteStore::open(&path).is_err());
    drop(db);
    fs::remove_file(path).unwrap();
}

#[test]
fn bootstrap_is_atomic_rejects_invalid_records_and_never_replaces_identities() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let guest = account("guest", "viewer", 2);
    let mut disabled = account("backup", "admin", 3);
    disabled.enabled = false;
    conflict(store.initialize_accounts("lab", &[]));
    conflict(store.initialize_accounts("lab", std::slice::from_ref(&guest)));
    for invalid in [
        account("root", "viewer", 2),
        account("guest", "editor", 1),
        account("x/y", "editor", 2),
        account("guest", "unknown", 2),
        AccountRecord {
            roles: vec!["admin".into(), "admin".into()],
            ..guest.clone()
        },
        AccountRecord {
            revision: 2,
            ..guest.clone()
        },
        disabled.clone(),
    ] {
        conflict(store.initialize_accounts("lab", &[admin(), invalid]));
        assert!(store.accounts("lab").unwrap().is_empty());
    }
    disabled.token_hash = None;
    disabled.token_expires_at_ms = None;
    conflict(store.initialize_accounts("lab", std::slice::from_ref(&disabled)));
    store
        .initialize_accounts("lab", &[admin(), disabled.clone()])
        .unwrap();
    conflict(store.initialize_accounts("lab", &[admin()]));
    conflict(store.change_account(
        "lab",
        &account("backup", "viewer", 4),
        "root",
        1,
        "account.create",
        1,
    ));
    assert!(store.accounts("lab").unwrap() == [disabled, admin()]);
}

#[test]
fn operator_and_last_admin_checks_use_the_current_committed_revision() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let guest = account("guest", "viewer", 2);
    let mut revoked = account("former", "admin", 3);
    revoked.token_hash = None;
    revoked.token_expires_at_ms = None;
    store
        .initialize_accounts("lab", &[admin(), guest.clone(), revoked])
        .unwrap();
    let next = AccountRecord {
        revision: 2,
        token_hash: None,
        token_expires_at_ms: None,
        ..admin()
    };
    for (action, change) in [
        (
            "account.disable",
            AccountRecord {
                enabled: false,
                ..next.clone()
            },
        ),
        (
            "account.roles",
            AccountRecord {
                revision: 2,
                ..account("root", "viewer", 1)
            },
        ),
        ("account.revoke", next),
    ] {
        conflict(store.change_account("lab", &change, "root", 1, action, 5));
    }
    let added = account("second", "admin", 4);
    for (actor, revision) in [("guest", 1), ("former", 1), ("missing", 1), ("root", 2)] {
        conflict(store.change_account("lab", &added, actor, revision, "account.create", 5));
    }
    store
        .change_account("lab", &added, "root", 1, "account.create", 5)
        .unwrap();
    let updated = AccountRecord {
        revision: 2,
        token_hash: Some([5; 32]),
        ..admin()
    };
    conflict(store.change_account("lab", &updated, "root", 1, "account.issue", 6));
    store
        .change_account("lab", &updated, "second", 1, "account.issue", 6)
        .unwrap();
    let promote = AccountRecord {
        revision: 2,
        roles: vec!["admin".into()],
        ..guest
    };
    conflict(store.change_account("lab", &promote, "root", 1, "account.roles", 7));
    store
        .change_account("lab", &promote, "root", 2, "account.roles", 7)
        .unwrap();
}

#[test]
fn revoked_rotated_and_disabled_credentials_cannot_be_reassigned_after_reopen() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let mut guest = account("guest", "operator", 2);
    store
        .initialize_accounts("lab", &[admin(), guest.clone()])
        .unwrap();
    for (action, enabled, token, time) in [
        ("account.issue", true, Some(3), 90),
        ("account.revoke", true, None, 85),
        ("account.issue", true, Some(4), 81),
        ("account.disable", false, None, 72),
    ] {
        guest.revision += 1;
        guest.token_expires_at_ms = token.map(|_| 10_000);
        guest.token_hash = token.map(|v| [v; 32]);
        guest.enabled = enabled;
        store
            .change_account("lab", &guest, "root", 1, action, time)
            .unwrap();
        assert!(store.account("lab", "guest").unwrap().as_ref() == Some(&guest));
        for issued in 2..=4 {
            let result = store.account_by_token("lab", &[issued; 32]).unwrap();
            assert!(result.as_ref() == (Some(issued) == token).then_some(&guest));
        }
    }
    drop(store);
    let mut store = SqliteSiteStore::open(&path).unwrap();
    assert!(store.accounts("lab").unwrap() == [guest.clone(), admin()]);
    guest.enabled = true;
    guest.revision += 1;
    guest.token_expires_at_ms = Some(10_000);
    for token in 1..=4 {
        guest.token_hash = Some([token; 32]);
        conflict(store.change_account("lab", &guest, "root", 1, "account.enable", 999));
        conflict(store.change_account(
            "lab",
            &account("new", "viewer", token),
            "root",
            1,
            "account.create",
            1000,
        ));
    }
    guest.token_hash = Some([5; 32]);
    store
        .change_account("lab", &guest, "root", 1, "account.enable", 44)
        .unwrap();
    guest.revision += 1;
    guest.roles = vec!["viewer".into()];
    store
        .change_account("lab", &guest, "root", 1, "account.roles", 40)
        .unwrap();
    assert!(store.account_by_token("lab", &[5; 32]).unwrap().as_ref() == Some(&guest));
    assert!(store.account_by_token("lab", &[4; 32]).unwrap().is_none());
    assert!(store.accounts("lab").unwrap() == [guest, admin()]);
    let db = Connection::open(&path).unwrap();
    let matching = db
        .query_row(
            "SELECT COUNT(*) FROM account_revisions WHERE actor_id='guest' AND operator_id='root'
         AND ((revision=5 AND recorded_at_ms=72 AND enabled=0 AND token_hash IS NULL
               AND action='account.disable' AND roles_json='[\"operator\"]')
           OR (revision=7 AND recorded_at_ms=40 AND enabled=1 AND token_hash IS NOT NULL
               AND action='account.roles' AND roles_json='[\"viewer\"]'))",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap();
    assert_eq!(matching, 2);
    drop(store);
    drop(db);
    fs::remove_file(path).unwrap();
}

#[test]
fn rejected_or_suppressed_writes_leave_no_partial_directory_or_history() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let guest = account("guest", "viewer", 2);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER deny_guest BEFORE INSERT ON account_revisions
         WHEN NEW.actor_id = 'guest' BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    assert!(
        store
            .initialize_accounts("lab", &[admin(), guest.clone()])
            .is_err()
    );
    assert!(store.accounts("lab").unwrap().is_empty());
    store.initialize_accounts("lab", &[admin()]).unwrap();
    assert!(
        store
            .change_account("lab", &guest, "root", 1, "account.create", 1)
            .is_err()
    );
    for sql in [
        "DELETE FROM account_revisions",
        "UPDATE account_revisions SET enabled=1",
        "REPLACE INTO account_revisions SELECT * FROM account_revisions",
    ] {
        assert!(db.execute(sql, []).is_err(), "{sql}");
    }
    db.execute_batch("DROP TRIGGER deny_guest").unwrap();
    assert!(store.accounts("lab").unwrap() == [admin()]);
    store
        .change_account("lab", &guest, "root", 1, "account.create", 1)
        .unwrap();
    drop(store);
    drop(db);
    fs::remove_file(path).unwrap();
}

#[test]
fn competing_connections_cannot_commit_the_same_target_revision() {
    let path = temporary_path();
    let mut observer = SqliteSiteStore::open(&path).unwrap();
    let guest = account("guest", "viewer", 2);
    observer
        .initialize_accounts("lab", &[admin(), guest.clone()])
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let workers = [3, 4].map(|token| {
        let mut store = SqliteSiteStore::open(&path).unwrap();
        let barrier = barrier.clone();
        let next = AccountRecord {
            revision: 2,
            token_hash: Some([token; 32]),
            ..guest.clone()
        };
        thread::spawn(move || {
            barrier.wait();
            match store.change_account("lab", &next, "root", 1, "account.issue", 5) {
                Ok(()) => Some(next),
                Err(StorageError::AccountConflict) => None,
                Err(err) => panic!("{err}"),
            }
        })
    });
    let mut winners: Vec<_> = workers
        .into_iter()
        .filter_map(|w| w.join().unwrap())
        .collect();
    assert_eq!(winners.len(), 1);
    assert!(observer.accounts("lab").unwrap() == [winners.pop().unwrap(), admin()]);
    drop(observer);
    fs::remove_file(path).unwrap();
}

#[test]
fn v10_deadlines_migrate_atomically_and_are_assigned_only_once() {
    let path = temporary_path();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(r#"
        CREATE TABLE iota_schema(version INTEGER NOT NULL);
        INSERT INTO iota_schema VALUES(10);
        CREATE TABLE account_revisions(site_id TEXT,actor_id TEXT,revision INTEGER,roles_json TEXT,
            enabled INTEGER,token_hash BLOB,action TEXT,operator_id TEXT,recorded_at_ms INTEGER,
            PRIMARY KEY(site_id,actor_id,revision));
        INSERT INTO account_revisions VALUES
            ('lab','root',1,'["admin"]',1,zeroblob(32),'account.bootstrap',NULL,NULL),
            ('lab','old',1,'["viewer"]',1,randomblob(32),'account.bootstrap',NULL,NULL),
            ('lab','old',2,'["viewer"]',1,NULL,'account.revoke','root',1);
        CREATE TRIGGER block_version BEFORE UPDATE ON iota_schema BEGIN SELECT RAISE(IGNORE); END;"#).unwrap();
    let before = schema_objects(&db);
    assert!(SqliteSiteStore::open_for_recovery(&path).is_err());
    assert!(SqliteSiteStore::open(&path).is_err());
    assert_eq!(schema_objects(&db), before);
    let version = || {
        db.query_row("SELECT version FROM iota_schema", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(version(), 10);
    db.execute_batch("DROP TRIGGER block_version").unwrap();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(version(), iota_storage::SCHEMA_VERSION);
    assert!(!store.account("lab", "root").unwrap().unwrap().active_at(0));
    store.ensure_token_expiry("lab", 100).unwrap();
    drop(store);
    let mut store = SqliteSiteStore::open(&path).unwrap();
    store.ensure_token_expiry("lab", 200).unwrap();
    let root = store.account("lab", "root").unwrap().unwrap();
    assert!(root.active_at(99));
    assert!(!root.active_at(100));
    let old = store.account("lab", "old").unwrap().unwrap();
    assert_eq!(old.revision, 2);
    assert!(old.token_hash.is_none() && old.token_expires_at_ms.is_none());
    for sql in [
        "UPDATE account_token_deadlines SET expires_at_ms=300",
        "DELETE FROM account_token_deadlines",
        "REPLACE INTO account_token_deadlines VALUES('lab',zeroblob(32),300)",
    ] {
        assert!(db.execute(sql, []).is_err());
    }
    drop(store);
    drop(db);
    fs::remove_file(path).unwrap();
}

#[test]
fn sessions_obey_account_deadlines_scope_and_revocation_across_reopen() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let mut guest = account("guest", "viewer", 2);
    store
        .initialize_accounts("lab", &[admin(), guest.clone()])
        .unwrap();
    for (parent, token, end) in [(2, 3, 10_001), (1, 3, 100), (2, 3, 10), (2, 1, 100)] {
        assert!(matches!(
            store.create_session("lab", "guest", &[parent; 32], &[token; 32], 10, end),
            Err(StorageError::AccountConflict)
        ));
    }
    let session = store
        .create_session("lab", "guest", &[2; 32], &[3; 32], 10, 100)
        .unwrap();
    let other = store
        .create_session("lab", "guest", &[2; 32], &[4; 32], 10, 10_000)
        .unwrap();
    assert!(
        store
            .session_by_token("other", &[3; 32], 10)
            .unwrap()
            .is_none()
    );
    for time in [9, 100, 101] {
        assert!(
            store
                .session_by_token("lab", &[3; 32], time)
                .unwrap()
                .is_none()
        );
    }
    assert!(
        store
            .session_by_token("lab", &[3; 32], 10)
            .unwrap()
            .is_some()
    );
    assert!(
        !store
            .revoke_session("lab", session.id, Some("root"), 20)
            .unwrap()
    );
    assert!(!store.revoke_session("other", session.id, None, 20).unwrap());
    assert!(store.sessions("lab", Some("root"), 20).unwrap().is_empty());
    guest.revision += 1;
    guest.roles = vec!["operator".into()];
    store
        .change_account("lab", &guest, "root", 1, "account.roles", 21)
        .unwrap();
    drop(store);
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let (info, current) = store
        .session_by_token("lab", &[3; 32], 99)
        .unwrap()
        .unwrap();
    assert_eq!(info, session);
    assert!(current == guest);
    assert!(
        store
            .revoke_session("lab", session.id, Some("guest"), 99)
            .unwrap()
    );
    assert!(!store.revoke_session("lab", session.id, None, 99).unwrap());
    assert_eq!(store.sessions("lab", None, 99).unwrap(), [other]);
    assert!(store.sessions("lab", None, 10_000).unwrap().is_empty());
    guest.revision += 1;
    guest.token_hash = Some([3; 32]);
    conflict(store.change_account("lab", &guest, "root", 1, "account.issue", 100));
    guest.token_hash = Some([5; 32]);
    store
        .change_account("lab", &guest, "root", 1, "account.issue", 100)
        .unwrap();
    assert!(
        store
            .session_by_token("lab", &[4; 32], 101)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .create_session("lab", "guest", &[5; 32], &[2; 32], 101, 200)
            .is_err()
    );
    let new_user = AccountRecord {
        token_expires_at_ms: Some(20_000),
        ..account("new", "viewer", 6)
    };
    conflict(store.change_account("lab", &new_user, "root", 1, "account.create", 10_000));
    conflict(store.recover_admin("lab", "root", 2, [7; 32], 20_000, 10_000));
    drop(store);
    fs::remove_file(path).unwrap();
}

#[test]
fn failed_auth_windows_have_a_half_open_boundary_and_bounded_site_history() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    for time in 1..=4 {
        store.record_auth_failure("lab", time).unwrap();
    }
    store.record_auth_failure("other", 5).unwrap();
    assert!(store.auth_alerts("lab").unwrap().is_empty());
    drop(store);
    let mut store = SqliteSiteStore::open(&path).unwrap();
    store.record_auth_failure("lab", 60_000).unwrap();
    store.record_auth_failure("lab", 60_001).unwrap();
    let first = store.auth_alerts("lab").unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(
        (first[0].first_at_ms, first[0].last_at_ms, first[0].failures),
        (1, 60_000, 5)
    );
    assert!(store.auth_alerts("other").unwrap().is_empty());
    for window in 2..=100 {
        store
            .record_auth_failure("lab", 1 + window * 60_000)
            .unwrap();
    }
    assert!(store.auth_alerts("lab").unwrap().is_empty());
    drop(store);
    fs::remove_file(path).unwrap();
}
