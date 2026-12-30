//! Handling records must survive replays, process restarts and concurrent operators.

use super::{schema_objects, temporary_path};
use iota_storage::{
    AlertAction::{self, Acknowledge, Note, Resolve},
    AlertChange,
    AlertStatus::{Acknowledged, Open, Resolved},
    HealthAlertQuery, SiteHealthAlert, SqliteSiteStore, StorageError,
};
use rusqlite::Connection;
use std::{
    fs,
    sync::{Arc, Barrier},
    thread,
};

fn alert(site: &str, agent: &str, code: &str) -> SiteHealthAlert {
    SiteHealthAlert {
        site_id: site.into(),
        agent_id: agent.into(),
        code: code.into(),
        occurred_at_ms: 100,
    }
}

fn change(action: AlertAction, revision: u64, key: &str, note: &str) -> AlertChange {
    AlertChange {
        action,
        expected_revision: revision,
        request_id: key.into(),
        note: note.into(),
    }
}

#[test]
fn v7_migration_preserves_originals_and_rolls_back_on_failure() {
    let path = temporary_path();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE iota_schema(version INTEGER NOT NULL);
         INSERT INTO iota_schema VALUES(7);
         CREATE TABLE site_health_alerts(
             site_id TEXT NOT NULL, agent_id TEXT NOT NULL, code TEXT NOT NULL,
             occurred_at_ms INTEGER NOT NULL,
             PRIMARY KEY(site_id, agent_id, code, occurred_at_ms));
         INSERT INTO site_health_alerts VALUES('lab','host','disk_low',100);
         CREATE TRIGGER fail_upgrade BEFORE UPDATE ON iota_schema
         BEGIN SELECT RAISE(ABORT, 'injected migration failure'); END;",
    )
    .unwrap();
    let initial = schema_objects(&db);
    let version = || {
        db.query_row("SELECT version FROM iota_schema", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert!(SqliteSiteStore::open(&path).is_err());
    assert_eq!(schema_objects(&db), initial);
    assert_eq!(version(), 7);
    db.execute_batch("DROP TRIGGER fail_upgrade").unwrap();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(version(), iota_storage::SCHEMA_VERSION);
    let original = alert("lab", "host", "disk_low");
    let query = HealthAlertQuery::default();
    let page = store.query_alert_overview("lab", &query, None).unwrap();
    assert_eq!((page.items[0].status, page.items[0].revision), (Open, 0));
    assert!(
        store
            .alert_audit(&original, None, 20)
            .unwrap()
            .items
            .is_empty()
    );
    let first = change(Acknowledge, 0, "first", "");
    let entry = store
        .record_alert_action(&original, &first, "operator", 20)
        .unwrap();
    drop(store);
    let mut store = SqliteSiteStore::open(&path).unwrap();
    store.append_health_alert(&original).unwrap();
    assert_eq!(
        store.query_health_alerts("lab", &query).unwrap().items,
        std::slice::from_ref(&original)
    );
    assert_eq!(
        store
            .record_alert_action(&original, &first, "operator", 50)
            .unwrap(),
        entry
    );
    assert_eq!(
        store.alert_audit(&original, None, 20).unwrap().items,
        [entry]
    );
    assert!(store.persisted("lab").unwrap().events.is_empty());
    assert!(store.claim_pending("lab", 200, 5).unwrap().is_empty());
    drop(store);
    drop(db);
    fs::remove_file(path).unwrap();
}

#[test]
fn actions_are_append_only_and_a_suppressed_insert_never_reports_success() {
    let path = temporary_path();
    let db = Connection::open(&path).unwrap();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let id = alert("lab", "host", "degraded");
    store.append_health_alert(&id).unwrap();
    let ack = change(Acknowledge, 0, "ack", "正在调查");
    db.execute_batch(
        "CREATE TRIGGER ignore_action BEFORE INSERT ON site_health_alert_audit
         BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    assert!(store.record_alert_action(&id, &ack, "ops", 70).is_err());
    assert!(store.alert_audit(&id, None, 1).unwrap().items.is_empty());
    db.execute_batch("DROP TRIGGER ignore_action").unwrap();
    let entry = store.record_alert_action(&id, &ack, "ops", 80).unwrap();
    for sql in [
        "UPDATE site_health_alert_audit SET note='changed'",
        "DELETE FROM site_health_alert_audit",
        "INSERT OR REPLACE INTO site_health_alert_audit VALUES('lab','host','degraded',100,1,'note','other',1,'new','x')",
        "INSERT OR REPLACE INTO site_health_alert_audit VALUES('lab','host','degraded',100,2,'note','other',1,'ack','x')",
    ] {
        assert!(db.execute(sql, []).is_err(), "{sql}");
    }
    assert_eq!(store.alert_audit(&id, None, 10).unwrap().items, [entry]);
    drop(store);
    drop(db);
    fs::remove_file(path).unwrap();
}

#[test]
fn audit_uses_revision_order_and_exact_request_replay_even_after_resolution() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let id = alert("lab", "host", "disk_low");
    let ack = change(Acknowledge, 0, "ack", "");
    assert!(matches!(
        store.record_alert_action(&id, &ack, "a", 90),
        Err(StorageError::HealthAlertNotFound)
    ));
    assert!(matches!(
        store.alert_audit(&id, None, 50),
        Err(StorageError::HealthAlertNotFound)
    ));
    store.append_health_alert(&id).unwrap();
    for action in [Note, Resolve] {
        assert!(matches!(
            store.record_alert_action(&id, &change(action, 0, "early", "x"), "a", 90),
            Err(StorageError::AlertConflict)
        ));
    }
    let first = store.record_alert_action(&id, &ack, "a", 90).unwrap();
    assert_eq!((first.status, first.revision), (Acknowledged, 1));
    assert!(matches!(
        store.record_alert_action(&id, &change(Acknowledge, 1, "again", ""), "a", 90),
        Err(StorageError::AlertConflict)
    ));
    let progress = change(Note, 1, "n-1", "  现场核对\n日志已检查 ");
    let second = store.record_alert_action(&id, &progress, "b", 90).unwrap();
    let third = store
        .record_alert_action(&id, &change(Note, 2, "n-2", "进展"), "a", 70)
        .unwrap();
    let fourth = store
        .record_alert_action(&id, &change(Resolve, 3, "done", "已清理"), "a", 60)
        .unwrap();
    assert_eq!((fourth.status, fourth.revision), (Resolved, 4));
    assert_eq!(
        store.record_alert_action(&id, &progress, "b", 99).unwrap(),
        second
    );
    assert_eq!(second.note, progress.note);
    for (request, actor) in [
        (progress.clone(), "other"),
        (change(Note, 1, "n-1", progress.note.trim()), "b"),
        (change(Resolve, 1, "n-1", &progress.note), "b"),
        (change(Note, 2, "n-1", &progress.note), "b"),
        (change(Note, 4, "late", "x"), "b"),
        (change(Resolve, 4, "done-again", "x"), "b"),
    ] {
        assert!(matches!(
            store.record_alert_action(&id, &request, actor, 91),
            Err(StorageError::AlertConflict)
        ));
    }
    let page = store.alert_audit(&id, None, 2).unwrap();
    assert_eq!(page.items, [fourth, third]);
    assert_eq!(page.next_before_revision, Some(3));
    let page = store
        .alert_audit(&id, page.next_before_revision, 2)
        .unwrap();
    assert_eq!(page.items, [second, first]);
    assert_eq!(page.next_before_revision, None);
    assert!(
        store
            .alert_audit(&id, Some(1), 200)
            .unwrap()
            .items
            .is_empty()
    );
}

#[test]
fn overview_filters_before_paging_and_keeps_site_and_equal_time_identities_separate() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let open = alert("lab", "a", "low");
    let resolved = alert("lab", "a", "recovered");
    let handled = alert("lab", "b", "low");
    let other_site = alert("other", "a", "low");
    let mut newer = open.clone();
    newer.occurred_at_ms += 1;
    for id in [&open, &handled, &resolved, &other_site, &newer] {
        store.append_health_alert(id).unwrap();
    }
    let ack = change(Acknowledge, 0, "take", "");
    for id in [&resolved, &other_site] {
        store.record_alert_action(id, &ack, "ops", 500).unwrap();
    }
    assert!(matches!(
        store.record_alert_action(&open, &ack, "ops", 500),
        Err(StorageError::AlertConflict)
    ));
    store
        .record_alert_action(&resolved, &change(Resolve, 1, "finish", "done"), "ops", 510)
        .unwrap();
    store
        .record_alert_action(&handled, &change(Acknowledge, 0, "start", ""), "ops", 510)
        .unwrap();
    store
        .record_alert_action(&handled, &change(Note, 1, "update", "progress"), "ops", 510)
        .unwrap();
    let mut query = HealthAlertQuery {
        limit: 1,
        ..HealthAlertQuery::default()
    };
    let first = store
        .query_alert_overview("lab", &query, Some(Open))
        .unwrap();
    assert_eq!(first.items[0].occurred_at_ms, 101);
    assert!(first.next_cursor.is_some());
    query.before = first.next_cursor;
    let second = store
        .query_alert_overview("lab", &query, Some(Open))
        .unwrap();
    assert_eq!(
        (&second.items[0].agent_id, &second.items[0].code),
        (&open.agent_id, &open.code)
    );
    assert_eq!(second.next_cursor, None);
    let page = store
        .query_alert_overview("lab", &query, Some(Acknowledged))
        .unwrap();
    assert_eq!(
        (page.items[0].agent_id.as_str(), page.items[0].revision),
        ("b", 2)
    );
    assert_eq!(page.next_cursor, None);
    let page = store
        .query_alert_overview("lab", &query, Some(Resolved))
        .unwrap();
    assert_eq!(page.items[0].code, "recovered");
    assert_eq!(page.next_cursor, None);
    assert!(store.alert_audit(&open, None, 1).unwrap().items.is_empty());
}

#[test]
fn invalid_metadata_and_unbounded_pages_are_rejected_without_appending() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let id = alert("lab", "a", "low");
    store.append_health_alert(&id).unwrap();
    for (request, actor) in [
        (change(Acknowledge, 0, "key", ""), " "),
        (change(Acknowledge, 0, "", ""), "ops"),
        (change(Acknowledge, 0, "bad key", ""), "ops"),
        (change(Acknowledge, 0, &"a".repeat(129), ""), "ops"),
        (change(Acknowledge, 0, "key", &"中".repeat(1001)), "ops"),
        (change(Acknowledge, 0, "key", "x\0y"), "ops"),
        (change(Acknowledge, 0, "key", "x\u{1b}y"), "ops"),
        (change(Acknowledge, u64::MAX, "key", ""), "ops"),
        (change(Note, 0, "key", " \t\n"), "ops"),
        (change(Resolve, 0, "key", ""), "ops"),
    ] {
        assert!(matches!(
            store.record_alert_action(&id, &request, actor, 500),
            Err(StorageError::InvalidAlertAction)
        ));
    }
    for (cursor, limit) in [(None, 0), (None, 201), (Some(0), 50), (Some(u64::MAX), 50)] {
        assert!(matches!(
            store.alert_audit(&id, cursor, limit),
            Err(StorageError::InvalidHealthAlertQuery)
        ));
    }
    assert!(store.alert_audit(&id, None, 1).unwrap().items.is_empty());
    store
        .record_alert_action(
            &id,
            &change(Acknowledge, 0, &"a._-".repeat(32), &"中".repeat(1000)),
            "ops",
            500,
        )
        .unwrap();
}

#[test]
fn two_connections_cannot_both_commit_the_same_base_revision() {
    let path = temporary_path();
    let id = alert("lab", "host", "disk_low");
    let mut store = SqliteSiteStore::open(&path).unwrap();
    store.append_health_alert(&id).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let mut workers = vec![];
    for actor in ["alice", "bob"] {
        let mut writer = SqliteSiteStore::open(&path).unwrap();
        let start = barrier.clone();
        let key = id.clone();
        workers.push(thread::spawn(move || {
            start.wait();
            writer.record_alert_action(&key, &change(Acknowledge, 0, actor, ""), actor, 99)
        }));
    }
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(StorageError::AlertConflict)))
            .count(),
        1
    );
    let history = store.alert_audit(&id, None, 10).unwrap();
    assert_eq!(history.items.len(), 1);
    assert_eq!(history.items[0].revision, 1);
    drop(store);
    fs::remove_file(path).unwrap();
}
