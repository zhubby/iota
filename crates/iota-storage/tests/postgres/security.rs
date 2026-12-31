//! Rate limits, source attribution and incident handling on disposable databases.
use crate::{common, faults};
use iota_storage::{
    AlertAction::{self, Acknowledge, Note, Resolve},
    AlertChange,
    AlertStatus::{Acknowledged, Open, Resolved},
    AuthPolicy, PostgresSiteStore, StorageError,
};
use std::net::IpAddr;

fn peer(n: u8) -> Option<IpAddr> {
    Some([192, 0, 2, n].into())
}

#[test]
fn independent_peer_windows_expire_at_the_deadline_without_sliding_or_crossing_sites() {
    let policy = AuthPolicy {
        window_secs: 3,
        alert_threshold: 2,
        source_limit: 2,
    };
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    store
        .record_peer_failure("lab", peer(1), 100, policy)
        .unwrap();
    assert!(
        store
            .security_incidents("lab", None, None, 2)
            .unwrap()
            .items
            .is_empty()
    );
    store
        .record_peer_failure("lab", peer(2), 1100, policy)
        .unwrap();
    store
        .record_peer_failure("lab", peer(1), 1101, policy)
        .unwrap();
    drop(store);
    let mut store = PostgresSiteStore::from_client(fixture.client());
    assert_eq!(
        store
            .auth_retry_after("lab", peer(1), 1101, policy)
            .unwrap(),
        Some(2)
    );
    assert_eq!(
        store
            .auth_retry_after("lab", peer(1), 3099, policy)
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        store
            .auth_retry_after("lab", peer(2), 3099, policy)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .auth_retry_after("other", peer(1), 3099, policy)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .auth_retry_after("lab", peer(1), 3100, policy)
            .unwrap(),
        None
    );
    store
        .record_peer_failure("lab", peer(2), 3100, policy)
        .unwrap();
    assert_eq!(
        store
            .auth_retry_after("lab", peer(2), 3100, policy)
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        store
            .auth_retry_after("lab", peer(2), 4100, policy)
            .unwrap(),
        None
    );
    let alerts = store.auth_alerts("lab").unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].failures, 3);
    assert_eq!(alerts[0].sources[0].failures, 2);
    let incidents = store
        .security_incidents("lab", None, None, 2)
        .unwrap()
        .items;
    assert_eq!(incidents.len(), 1);
    let incident = &incidents[0];
    assert_eq!(incident.kind, "auth_failure");
    assert_eq!(
        (
            incident.first_at_ms,
            incident.last_at_ms,
            incident.occurrences
        ),
        (100, 1101, 3)
    );
    let changed = AuthPolicy {
        window_secs: 7,
        alert_threshold: 1,
        ..policy
    };
    store
        .record_peer_failure("lab", peer(3), 4200, changed)
        .unwrap();
    let alerts = store.auth_alerts("lab").unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!((alerts[0].window_secs, alerts[0].alert_threshold), (7, 1));
    assert_eq!((alerts[1].window_secs, alerts[1].alert_threshold), (3, 2));
}

#[test]
fn excessive_sources_remain_bounded_without_displacing_active_limits() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut db = fixture.client();
    let policy = AuthPolicy {
        source_limit: 2,
        ..Default::default()
    };
    for n in 1..=17 {
        store
            .record_peer_failure("lab", peer(n), 100, policy)
            .unwrap();
    }
    store
        .record_peer_failure("lab", peer(1), 101, policy)
        .unwrap();
    let windows = store.auth_alerts("lab").unwrap();
    assert_eq!(windows[0].sources.len(), 16);
    assert_eq!(windows[0].sources[0].failures, 2);
    assert_eq!(windows[0].other_failures, 1);
    db.batch_execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<4079)
        INSERT INTO http_auth_limits(site_id,source,expires_at_ms,failures)
        SELECT 'lab','2001:db8::'||i,500,1 FROM n;",
    )
    .unwrap();
    store
        .record_peer_failure("lab", peer(18), 102, policy)
        .unwrap();
    store
        .record_peer_failure("lab", peer(19), 103, policy)
        .unwrap();
    let count: i64 = db
        .query_one("SELECT COUNT(*) FROM http_auth_limits", &[])
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(count, 4097);
    assert_eq!(
        store.auth_retry_after("lab", peer(1), 104, policy).unwrap(),
        Some(60)
    );
    assert_eq!(
        store.auth_retry_after("lab", peer(2), 104, policy).unwrap(),
        None
    );
    assert_eq!(
        store
            .auth_retry_after("lab", peer(18), 500, policy)
            .unwrap(),
        Some(60)
    );
    assert_eq!(
        store
            .auth_retry_after("lab", peer(18), 60102, policy)
            .unwrap(),
        None
    );
}

#[test]
fn rejected_history_update_rolls_back_the_corresponding_counter() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut db = faults::client(&fixture);
    let policy = AuthPolicy {
        alert_threshold: 1,
        source_limit: 2,
        ..Default::default()
    };
    store
        .record_peer_failure("lab", peer(1), 1, policy)
        .unwrap();
    db.batch_execute(
        "CREATE TRIGGER reject_history BEFORE UPDATE ON http_auth_history FOR EACH ROW EXECUTE FUNCTION skip_write();",
    )
    .unwrap();
    assert!(
        store
            .record_peer_failure("lab", peer(1), 2, policy)
            .is_err()
    );
    assert_eq!(
        store.auth_retry_after("lab", peer(1), 2, policy).unwrap(),
        None
    );
    assert_eq!(store.auth_alerts("lab").unwrap()[0].failures, 1);
}

#[test]
fn notification_failure_rolls_back_limit_and_alert_then_a_lease_survives_restart() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut db = faults::client(&fixture);
    let policy = AuthPolicy {
        alert_threshold: 2,
        source_limit: 2,
        ..Default::default()
    };
    let destination = "a".repeat(64);
    let other = "b".repeat(64);
    store
        .record_peer_failure_with_notification("lab", peer(1), 8, policy, Some(&destination))
        .unwrap();
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &destination,
                8,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    db.batch_execute(
        "CREATE TRIGGER reject_notice BEFORE INSERT ON http_auth_notifications FOR EACH ROW EXECUTE FUNCTION skip_write();",
    )
    .unwrap();
    assert!(
        store
            .record_peer_failure_with_notification("lab", peer(1), 9, policy, Some(&destination))
            .is_err()
    );
    assert!(store.auth_alerts("lab").unwrap().is_empty());
    assert!(
        store
            .auth_retry_after("lab", peer(1), 9, policy)
            .unwrap()
            .is_none()
    );
    db.batch_execute("DROP TRIGGER reject_notice ON http_auth_notifications")
        .unwrap();
    store
        .record_peer_failure_with_notification("lab", peer(1), 10, policy, Some(&destination))
        .unwrap();
    store
        .record_peer_failure_with_notification("lab", peer(2), 11, policy, Some(&other))
        .unwrap();
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &other,
                11,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .claim_auth_notification_with_limit(
                "other",
                &destination,
                11,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    let stale = store
        .claim_auth_notification_with_limit(
            "lab",
            &destination,
            11,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            stale.first_at_ms,
            stale.triggered_at_ms,
            stale.alert_threshold
        ),
        (8, 10, 2)
    );
    drop(store);
    let mut store = PostgresSiteStore::from_client(fixture.client());
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &destination,
                60_010,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    let retry = store
        .claim_auth_notification_with_limit(
            "lab",
            &destination,
            60_011,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    assert!(store.finish_auth_notification(stale, true).is_err());
    assert_eq!(
        store
            .security_incidents("lab", None, None, 10)
            .unwrap()
            .items
            .len(),
        1
    );
    store.finish_auth_notification(retry, false).unwrap();
    let failed = store
        .security_incidents("lab", Some(Open), None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(failed.kind, "notification_failure");
    assert_eq!(
        (failed.reference, failed.first_at_ms, failed.occurrences),
        (Some(8), 60_011, 1)
    );
    assert_eq!(failed.recovered_at_ms, None);
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &destination,
                70_010,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    let last = store
        .claim_auth_notification_with_limit(
            "lab",
            &destination,
            70_011,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    store.finish_auth_notification(last, true).unwrap();
    let recovered = store
        .security_incidents("lab", Some(Open), None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(
        (recovered.id, recovered.recovered_at_ms, recovered.revision),
        (failed.id, Some(70_011), 0)
    );
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &destination,
                170_000,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(store.auth_alerts("lab").unwrap()[0].failures, 3);
}

#[test]
fn only_one_worker_can_claim_each_notification_and_backoff_is_capped() {
    use std::{
        sync::{Arc, Barrier},
        thread,
    };

    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let policy = AuthPolicy {
        alert_threshold: 1,
        ..Default::default()
    };
    let destination = "d".repeat(64);
    store
        .record_peer_failure_with_notification("lab", peer(1), 1, policy, Some(&destination))
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let workers = (0..2)
        .map(|_| {
            let start = barrier.clone();
            let mut db = PostgresSiteStore::from_client(fixture.client());
            let dest = destination.clone();
            thread::spawn(move || {
                start.wait();
                db.claim_auth_notification_with_limit(
                    "lab",
                    &dest,
                    1,
                    iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
                )
                .unwrap()
            })
        })
        .collect::<Vec<_>>();
    let mut claims = workers
        .into_iter()
        .filter_map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(claims.len(), 1);
    let mut job = claims.pop().unwrap();
    let mut now = 1;
    for delay in [5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560, 3600, 3600] {
        store.finish_auth_notification(job, false).unwrap();
        now += delay * 1000;
        assert!(
            store
                .claim_auth_notification_with_limit("lab", &destination, now - 1, 20)
                .unwrap()
                .is_none()
        );
        job = store
            .claim_auth_notification_with_limit("lab", &destination, now, 20)
            .unwrap()
            .unwrap();
    }
    store.finish_auth_notification(job, true).unwrap();
    let incidents = store
        .security_incidents("lab", None, None, 10)
        .unwrap()
        .items;
    assert_eq!(incidents.len(), 2);
    assert_eq!(
        (incidents[0].occurrences, incidents[0].recovered_at_ms),
        (12, Some(now))
    );
}

fn change(
    action: AlertAction,
    expected_revision: u64,
    request_id: &str,
    note: &str,
) -> AlertChange {
    AlertChange {
        action,
        expected_revision,
        request_id: request_id.into(),
        note: note.into(),
    }
}

#[test]
fn incident_history_is_site_scoped_immutable_and_replayed_after_restart() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let policy = AuthPolicy {
        alert_threshold: 1,
        ..Default::default()
    };
    for (site, now) in [
        ("lab", 0),
        ("lab", 60000),
        ("other", 60000),
        ("lab", 120000),
    ] {
        store.record_peer_failure(site, None, now, policy).unwrap();
    }
    let first = store
        .security_incidents("lab", Some(Open), None, 1)
        .unwrap();
    let id = first.items[0].id;
    assert_eq!(first.next_before_id, Some(id));
    assert_eq!(first.items[0].reference, Some(120000));
    let second = store
        .security_incidents("lab", None, first.next_before_id, 2)
        .unwrap();
    assert_eq!(second.next_before_id, None);
    assert_eq!(
        second.items.iter().map(|i| i.reference).collect::<Vec<_>>(),
        vec![Some(60000), Some(0)]
    );

    let ack = change(Acknowledge, 0, "ack", "");
    assert!(matches!(
        store.handle_security_incident("other", id, &ack, "ops", 10),
        Err(StorageError::HealthAlertNotFound)
    ));
    assert!(matches!(
        store.security_incident_audit("other", id, None, 5),
        Err(StorageError::HealthAlertNotFound)
    ));
    assert!(matches!(
        store.handle_security_incident(
            "lab",
            id,
            &change(Resolve, 0, "resolve", "done"),
            "ops",
            10
        ),
        Err(StorageError::AlertConflict)
    ));
    let entry = store
        .handle_security_incident("lab", id, &ack, "ops", 12)
        .unwrap();
    assert_eq!((entry.status, entry.revision), (Acknowledged, 1));
    for (target, request, actor) in [
        (id, ack.clone(), "other"),
        (second.items[0].id, ack.clone(), "ops"),
        (id, change(Acknowledge, 0, "ack", "new"), "ops"),
        (id, change(Note, 0, "stale", "old"), "ops"),
    ] {
        assert!(matches!(
            store.handle_security_incident("lab", target, &request, actor, 11),
            Err(StorageError::AlertConflict)
        ));
    }
    for request in [
        change(Note, 1, "note", " "),
        change(Resolve, 1, "resolve", ""),
    ] {
        assert!(matches!(
            store.handle_security_incident("lab", id, &request, "ops", 11),
            Err(StorageError::InvalidAlertAction)
        ));
    }
    store
        .handle_security_incident("lab", id, &change(Note, 1, "note", "reviewed"), "admin", 11)
        .unwrap();
    let acknowledged = store
        .security_incidents("lab", Some(Acknowledged), None, 1)
        .unwrap();
    assert_eq!(
        (acknowledged.items[0].id, acknowledged.items[0].revision),
        (id, 2)
    );
    store
        .handle_security_incident(
            "lab",
            id,
            &change(Resolve, 2, "resolve", "closed"),
            "admin",
            10,
        )
        .unwrap();
    store
        .record_peer_failure("lab", None, 120001, policy)
        .unwrap();
    drop(store);
    let mut store = PostgresSiteStore::from_client(fixture.client());
    assert_eq!(
        store
            .handle_security_incident("lab", id, &ack, "ops", 99)
            .unwrap(),
        entry
    );
    assert!(matches!(
        store.handle_security_incident("lab", id, &change(Note, 3, "late", "again"), "ops", 100),
        Err(StorageError::AlertConflict)
    ));
    let resolved = store
        .security_incidents("lab", Some(Resolved), None, 1)
        .unwrap();
    assert_eq!(
        (resolved.items[0].revision, resolved.items[0].occurrences),
        (3, 2)
    );
    let open = store
        .security_incidents("lab", Some(Open), None, 1)
        .unwrap();
    assert_eq!(open.items[0].id, second.items[0].id);
    let audit = store.security_incident_audit("lab", id, None, 2).unwrap();
    assert_eq!(audit.next_before_revision, Some(2));
    assert_eq!(
        (audit.items[0].action, audit.items[1].action),
        (Resolve, Note)
    );
    assert_eq!(
        store
            .security_incident_audit("lab", id, audit.next_before_revision, 2)
            .unwrap()
            .items,
        [entry]
    );
    for (before, limit) in [(Some(0), 1), (Some(u64::MAX), 1), (None, 0), (None, 201)] {
        assert!(
            store
                .security_incident_audit("lab", id, before, limit)
                .is_err()
        );
        assert!(
            store
                .security_incidents("lab", None, before, limit)
                .is_err()
        );
    }
    let mut db = fixture.client();
    for statement in [
        "DELETE FROM security_incident_audit",
        "UPDATE security_incident_audit SET note='changed'",
        "INSERT INTO security_incident_audit SELECT * FROM security_incident_audit",
    ] {
        assert!(db.execute(statement, &[]).is_err());
    }
}

#[test]
fn two_incident_handlers_cannot_both_acknowledge_revision_zero() {
    use std::{
        sync::{Arc, Barrier},
        thread,
    };

    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    for now in 1..=5 {
        store.record_auth_failure("lab", now).unwrap();
    }
    let id = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items[0]
        .id;
    let barrier = Arc::new(Barrier::new(2));
    let workers = ["alice", "bob"].map(|actor| {
        let mut writer = PostgresSiteStore::from_client(fixture.client());
        let start = barrier.clone();
        thread::spawn(move || {
            start.wait();
            writer.handle_security_incident("lab", id, &change(Acknowledge, 0, actor, ""), actor, 6)
        })
    });
    let results = workers.map(|worker| worker.join().unwrap());
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(StorageError::AlertConflict)))
            .count(),
        1
    );
    assert_eq!(
        store
            .security_incident_audit("lab", id, None, 2)
            .unwrap()
            .items
            .len(),
        1
    );
}

#[test]
fn suppressed_incident_writes_roll_back_auth_counters_and_notification_settlement() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut db = faults::client(&fixture);
    let policy = AuthPolicy {
        alert_threshold: 1,
        source_limit: 1,
        ..Default::default()
    };
    let destination = "a".repeat(64);
    let block = "CREATE TRIGGER reject_incident BEFORE INSERT ON security_incidents FOR EACH ROW EXECUTE FUNCTION skip_write();";
    db.batch_execute(block).unwrap();
    assert!(
        store
            .record_peer_failure_with_notification("lab", peer(1), 1, policy, Some(&destination))
            .is_err()
    );
    assert_eq!(
        store.auth_retry_after("lab", peer(1), 2, policy).unwrap(),
        None
    );
    assert!(store.auth_alerts("lab").unwrap().is_empty());
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &destination,
                2,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    db.batch_execute("DROP TRIGGER reject_incident ON security_incidents")
        .unwrap();
    store
        .record_peer_failure_with_notification("lab", peer(1), 2, policy, Some(&destination))
        .unwrap();
    let claim = |store: &mut PostgresSiteStore, now| {
        store
            .claim_auth_notification_with_limit(
                "lab",
                &destination,
                now,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
            )
            .unwrap()
            .unwrap()
    };
    db.batch_execute(block).unwrap();
    let job = claim(&mut store, 2);
    assert!(store.finish_auth_notification(job, false).is_err());
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &destination,
                60001,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    db.batch_execute("DROP TRIGGER reject_incident ON security_incidents")
        .unwrap();
    let job = claim(&mut store, 60002);
    store.finish_auth_notification(job, false).unwrap();
    db.batch_execute("CREATE TRIGGER reject_recovery BEFORE UPDATE ON security_incidents FOR EACH ROW EXECUTE FUNCTION skip_write();").unwrap();
    let job = claim(&mut store, 70002);
    assert!(store.finish_auth_notification(job, true).is_err());
    db.batch_execute("DROP TRIGGER reject_recovery ON security_incidents")
        .unwrap();
    let job = claim(&mut store, 130002);
    store.finish_auth_notification(job, true).unwrap();
    let incident = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(
        (incident.first_at_ms, incident.recovered_at_ms),
        (60002, Some(130002))
    );
}
