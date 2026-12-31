//! Durable, site-scoped operation attempts and single-assignment outcomes.

use crate::{common, faults};
use iota_storage::{OperationStart, PostgresSiteStore, StorageError};
use std::{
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
fn history_is_append_only_and_suppressed_inserts_fail_closed() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut db = faults::client(&fixture);
    let start = attempt("operator", 12);
    let id = store.begin_operation("lab", &start).unwrap();
    db.batch_execute(
        "CREATE TRIGGER ignore_attempt BEFORE INSERT ON operation_audit FOR EACH ROW EXECUTE FUNCTION skip_write();
         CREATE TRIGGER ignore_outcome BEFORE INSERT ON operation_results FOR EACH ROW EXECUTE FUNCTION skip_write();",
    )
    .unwrap();
    assert!(store.begin_operation("lab", &start).is_err());
    assert!(store.finish_operation("lab", id, 200, None).is_err());
    assert_eq!(
        store.operations("lab", None, None, 5).unwrap().items[0].status_code,
        None
    );
    db.batch_execute("DROP TRIGGER ignore_attempt ON operation_audit; DROP TRIGGER ignore_outcome ON operation_results;")
        .unwrap();
    store
        .finish_operation("lab", id, 200, Some("req-1"))
        .unwrap();
    let page = store.operations("lab", None, None, 5).unwrap();
    assert_eq!(page.items.len(), 1);
    for sql in [
        "UPDATE operation_audit SET actor_id='attacker'",
        "DELETE FROM operation_audit",
        "INSERT INTO operation_audit VALUES(1,'lab','other','[]','other','other',1)",
        "UPDATE operation_results SET status_code=204",
        "DELETE FROM operation_results",
        "INSERT INTO operation_results VALUES(1,403,NULL)",
    ] {
        assert!(db.execute(sql, &[]).is_err(), "{sql}");
    }
    assert_eq!(store.operations("lab", None, None, 5).unwrap(), page);
}

#[test]
fn filters_precede_pagination_and_ids_order_requests_across_clock_changes() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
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
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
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
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let id = store.begin_operation("lab", &attempt("a", 1)).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let workers = [200, 403].map(|status| {
        let mut writer = PostgresSiteStore::from_client(fixture.client());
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
}
