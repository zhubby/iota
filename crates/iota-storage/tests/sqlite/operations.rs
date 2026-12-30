//! Durable, site-scoped operation attempts and single-assignment outcomes.

use super::{schema_objects, temporary_path};
use iota_storage::{OperationStart, SqliteSiteStore, StorageError};
use rusqlite::Connection;
use std::{
    fs,
    sync::{Arc, Barrier},
    thread,
};

fn attempt(actor: &str, time: u64) -> OperationStart {
    OperationStart {
        actor_id: actor.into(),
        roles: vec!["operator".into(), "auditor".into()],
        action: "alert.handle".into(),
        resource: "/api/v1/sites/{site_id}/linux-agent/alerts/actions".into(),
        recorded_at_ms: time,
    }
}

#[test]
fn v8_upgrade_rolls_back_as_a_unit_and_preserves_alert_history() {
    let path = temporary_path();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE iota_schema(version INTEGER NOT NULL);
         INSERT INTO iota_schema VALUES(8);
         CREATE TABLE site_health_alerts(
             site_id TEXT NOT NULL, agent_id TEXT NOT NULL, code TEXT NOT NULL,
             occurred_at_ms INTEGER NOT NULL,
             PRIMARY KEY(site_id, agent_id, code, occurred_at_ms));
         INSERT INTO site_health_alerts VALUES('lab','host','disk_low',1);
         CREATE TABLE site_health_alert_audit (
             site_id TEXT NOT NULL, agent_id TEXT NOT NULL, code TEXT NOT NULL,
             occurred_at_ms INTEGER NOT NULL, revision INTEGER NOT NULL,
             action TEXT NOT NULL, actor_id TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL,
             request_id TEXT NOT NULL, note TEXT NOT NULL,
             PRIMARY KEY(site_id, agent_id, code, occurred_at_ms, revision),
             UNIQUE(site_id, request_id)
         ) WITHOUT ROWID;
         INSERT INTO site_health_alert_audit
             VALUES('lab','host','disk_low',1,1,'acknowledge','before',10,'req','保留');
         CREATE TRIGGER fail_upgrade BEFORE UPDATE ON iota_schema
         BEGIN SELECT RAISE(ABORT,'injected migration failure'); END;",
    )
    .unwrap();
    let before = schema_objects(&db);
    let version = || {
        db.query_row("SELECT version FROM iota_schema", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert!(SqliteSiteStore::open(&path).is_err());
    assert_eq!(schema_objects(&db), before);
    assert_eq!(version(), 8);
    db.execute_batch("DROP TRIGGER fail_upgrade").unwrap();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(version(), iota_storage::SCHEMA_VERSION);
    let after = schema_objects(&db);
    // Old domain events must not be presented as authenticated HTTP requests.
    assert!(
        store
            .operations("lab", None, None, 1)
            .unwrap()
            .items
            .is_empty()
    );
    let id = store.begin_operation("lab", &attempt("after", 12)).unwrap();
    drop(store);
    let store = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(schema_objects(&db), after);
    let alert = store.list_health_alerts("lab").unwrap().pop().unwrap();
    let history = store.alert_audit(&alert, None, 10).unwrap();
    assert_eq!(history.items[0].actor_id, "before");
    assert_eq!(history.items[0].note, "保留");
    assert_eq!(
        store.operations("lab", None, None, 1).unwrap().items[0].id,
        id
    );
    drop(store);
    drop(db);
    fs::remove_file(path).unwrap();
}

#[test]
fn history_is_append_only_and_suppressed_inserts_fail_closed() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let db = Connection::open(&path).unwrap();
    let start = attempt("operator", 12);
    let id = store.begin_operation("lab", &start).unwrap();
    db.execute_batch(
        "CREATE TRIGGER ignore_attempt BEFORE INSERT ON operation_audit
         BEGIN SELECT RAISE(IGNORE); END;
         CREATE TRIGGER ignore_outcome BEFORE INSERT ON operation_results
         BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    assert!(store.begin_operation("lab", &start).is_err());
    assert!(store.finish_operation("lab", id, 200, None).is_err());
    assert_eq!(
        store.operations("lab", None, None, 5).unwrap().items[0].status_code,
        None
    );
    db.execute_batch("DROP TRIGGER ignore_attempt; DROP TRIGGER ignore_outcome;")
        .unwrap();
    store
        .finish_operation("lab", id, 200, Some("req-1"))
        .unwrap();
    let page = store.operations("lab", None, None, 5).unwrap();
    assert_eq!(page.items.len(), 1);
    for sql in [
        "UPDATE operation_audit SET actor_id='attacker'",
        "DELETE FROM operation_audit",
        "REPLACE INTO operation_audit VALUES(1,'lab','other','[]','other','other',1)",
        "UPDATE operation_results SET status_code=204",
        "DELETE FROM operation_results",
        "INSERT OR REPLACE INTO operation_results VALUES(1,403,NULL)",
    ] {
        assert!(db.execute(sql, []).is_err(), "{sql}");
    }
    assert_eq!(store.operations("lab", None, None, 5).unwrap(), page);
    drop(store);
    drop(db);
    fs::remove_file(path).unwrap();
}

#[test]
fn filters_precede_pagination_and_ids_order_requests_across_clock_changes() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let a = attempt("林", 20);
    let first = store.begin_operation("lab", &a).unwrap();
    store.finish_operation("lab", first, 403, None).unwrap();
    let other = store.begin_operation("other", &a).unwrap();
    assert!(store.finish_operation("lab", other, 200, None).is_err());
    let second = store.begin_operation("lab", &attempt("林", 5)).unwrap();
    store.begin_operation("lab", &attempt("林一", 5)).unwrap();
    let last = store.begin_operation("lab", &attempt("林", 0)).unwrap();
    let page = store.operations("lab", Some("林"), None, 2).unwrap();
    assert_eq!(page.items[0].id, last);
    assert_eq!(page.items[1].id, second);
    assert_eq!(page.next_before_id, Some(second));
    store.begin_operation("lab", &a).unwrap();
    let page = store
        .operations("lab", Some("林"), page.next_before_id, 2)
        .unwrap();
    assert_eq!(
        serde_json::to_value(page).unwrap(),
        serde_json::json!({
            "items": [{
                "id": first, "site_id":"lab", "actor_id":"林", "roles":["operator","auditor"],
                "action":"alert.handle", "resource":a.resource, "recorded_at_ms":20,
                "status_code":403,"target":null
            }], "next_before_id":null
        })
    );
    for actor in ["%", "' OR 1=1 --"] {
        assert!(
            store
                .operations("lab", Some(actor), None, 1)
                .unwrap()
                .items
                .is_empty()
        );
    }
}

#[test]
fn invalid_metadata_results_and_unbounded_reads_are_rejected() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    assert!(store.begin_operation("lab", &attempt("  ", 1)).is_err());
    assert!(
        store
            .begin_operation("lab", &attempt("a", u64::MAX))
            .is_err()
    );
    assert!(store.finish_operation("lab", 1, 200, None).is_err());
    let id = store.begin_operation("lab", &attempt("a", 1)).unwrap();
    for (status, target) in [(0, None), (600, None), (403, Some("reject"))] {
        assert!(store.finish_operation("lab", id, status, target).is_err());
    }
    for (actor, before, limit) in [
        (None, None, 0),
        (None, None, 101),
        (None, Some(0), 1),
        (None, Some(u64::MAX), 1),
        (Some(" "), None, 1),
    ] {
        assert!(matches!(
            store.operations("lab", actor, before, limit),
            Err(StorageError::InvalidOperationQuery)
        ));
    }
    let page = store.operations("lab", None, None, 100).unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].status_code, None);
    assert!(
        store
            .operations("lab", None, Some(id), 1)
            .unwrap()
            .items
            .is_empty()
    );
}

#[test]
fn concurrent_connections_cannot_overwrite_an_outcome() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let id = store.begin_operation("lab", &attempt("a", 1)).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let workers = [200, 403].map(|status| {
        let mut writer = SqliteSiteStore::open(&path).unwrap();
        let barrier = barrier.clone();
        thread::spawn(move || {
            barrier.wait();
            writer
                .finish_operation("lab", id, status, None)
                .ok()
                .map(|()| status)
        })
    });
    let winners = workers
        .into_iter()
        .filter_map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(winners.len(), 1);
    let page = store.operations("lab", None, None, 1).unwrap();
    assert_eq!(page.items[0].status_code, Some(winners[0]));
    drop(store);
    fs::remove_file(path).unwrap();
}
