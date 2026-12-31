//! Delivery rounds and stale worker protection on a disposable TimescaleDB.
mod common;

use common::TestDb;
use iota_storage::{AuthPolicy, IncidentSeverity, PostgresSiteStore, StorageError};

fn enqueue(store: &mut PostgresSiteStore, site: &str, at: u64, destination: &str) {
    store
        .record_peer_failure_with_notification(
            site,
            None,
            at,
            AuthPolicy {
                alert_threshold: 1,
                ..Default::default()
            },
            Some(destination),
        )
        .unwrap();
}

#[test]
fn retries_preserve_the_auth_window_and_the_original_failure_deadline() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let dest = "a".repeat(64);
    let mut sql = db.client();
    sql.batch_execute(
        "INSERT INTO security_escalation_policy(site_id,high_ack_secs,warning_ack_secs,resolution_secs)
         VALUES ('lab',10,20,30)"
    ).unwrap();
    enqueue(&mut store, "lab", 1, &dest);
    enqueue(&mut store, "other", 1, &dest);
    assert!(
        store
            .claim_auth_notification_with_limit("lab", "wrong", 1, 2)
            .unwrap()
            .is_none()
    );
    let first = store
        .claim_auth_notification_with_limit("lab", &dest, 1, 2)
        .unwrap()
        .unwrap();
    assert_eq!((first.window_secs, first.alert_threshold), (60, 1));
    assert!(!first.is_final_attempt());
    store.finish_auth_notification(first, false).unwrap();
    let event = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(event.kind, "notification_failure");
    assert_eq!(event.reference, Some(1));
    assert_eq!(event.severity, IncidentSeverity::Warning);
    assert_eq!(event.ack_due_at_ms, 20_001);
    sql.batch_execute(
        "UPDATE security_escalation_policy SET warning_ack_secs=90 WHERE site_id='lab'",
    )
    .unwrap();
    assert!(
        store
            .claim_auth_notification_with_limit("lab", &dest, 5000, 2)
            .unwrap()
            .is_none()
    );
    let final_job = store
        .claim_auth_notification_with_limit("lab", &dest, 5001, 2)
        .unwrap()
        .unwrap();
    assert!(final_job.is_final_attempt());
    store.finish_auth_notification(final_job, false).unwrap();
    let letter = store
        .notification_dead_letters("lab", Some(&dest), None, 1)
        .unwrap()
        .items
        .remove(0);
    assert!(letter.retryable);
    assert_eq!(letter.attempts, 2);
    assert_eq!(letter.incident_id, event.id);
    assert_eq!(letter.escalation_stage, None);
    for target in [None, Some("wrong")] {
        assert!(matches!(
            store.retry_notification("lab", letter.id, target, "release", "ops", 5200),
            Err(StorageError::AlertConflict)
        ));
    }
    let receipt = store
        .retry_notification("lab", letter.id, Some(&dest), "release", "ops", 5200)
        .unwrap();
    let retry = store
        .claim_auth_notification_with_limit("lab", &dest, 5200, 2)
        .unwrap()
        .unwrap();
    assert!(!retry.is_final_attempt());
    assert_eq!(
        (retry.first_at_ms, retry.window_secs, retry.alert_threshold),
        (1, 60, 1)
    );
    assert!(retry.escalation().is_none());
    store.finish_auth_notification(retry, false).unwrap();
    let waiting = store
        .security_status("lab", Some(&dest), 5200)
        .unwrap()
        .queue;
    assert_eq!(
        (
            waiting.waiting,
            waiting.next_due_at_ms,
            waiting.max_attempts
        ),
        (1, Some(10200), 3)
    );
    let done = store
        .claim_auth_notification_with_limit("lab", &dest, 10200, 2)
        .unwrap()
        .unwrap();
    store.finish_auth_notification(done, true).unwrap();
    let recovered = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(recovered.id, event.id);
    assert_eq!(recovered.occurrences, 3);
    assert_eq!(recovered.severity, IncidentSeverity::Critical);
    assert_eq!(recovered.ack_due_at_ms, event.ack_due_at_ms);
    assert_eq!(recovered.recovered_at_ms, Some(10200));
    assert_eq!(
        store
            .retry_notification("lab", letter.id, None, "release", "ops", 99999)
            .unwrap(),
        receipt
    );
    assert_eq!(
        store
            .security_status("other", Some(&dest), 10200)
            .unwrap()
            .queue
            .due,
        1
    );
}

#[test]
fn expired_final_leases_use_the_original_deadline_and_fence_old_workers() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let dest = "b".repeat(64);
    enqueue(&mut store, "lab", 10, &dest);
    let stale = store
        .claim_auth_notification_with_limit("lab", &dest, 10, 1)
        .unwrap()
        .unwrap();
    drop(store);
    let mut store = PostgresSiteStore::from_client(db.client());
    assert_eq!(store.expire_notification_leases("lab", 60009).unwrap(), 0);
    assert_eq!(store.expire_notification_leases("other", 60010).unwrap(), 0);
    assert_eq!(store.expire_notification_leases("lab", 90000).unwrap(), 1);
    let letter = store
        .notification_dead_letters("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(
        (letter.reason.as_str(), letter.dead_at_ms),
        ("lease_expired", 60010)
    );
    assert!(!letter.retryable);
    store
        .retry_notification("lab", letter.id, Some(&dest), "release", "ops", 1)
        .unwrap();
    assert!(
        store
            .claim_auth_notification_with_limit("lab", &dest, 9, 1)
            .unwrap()
            .is_none()
    );
    let second = store
        .claim_auth_notification_with_limit("lab", &dest, 10, 1)
        .unwrap()
        .unwrap();
    assert!(store.finish_auth_notification(stale, false).is_err());
    store.finish_auth_notification(second, true).unwrap();
    let event = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!((event.occurrences, event.recovered_at_ms), (1, Some(60010)));
}

#[test]
fn suppressed_writes_roll_back_dead_letters_and_only_one_operator_can_release() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let dest = "c".repeat(64);
    enqueue(&mut store, "lab", 5, &dest);
    let mut sql = db.client();
    sql.batch_execute(
        "CREATE FUNCTION suppress() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
         CREATE TRIGGER skip_letter BEFORE INSERT ON notification_dead_letters FOR EACH ROW EXECUTE FUNCTION suppress();
         CREATE TRIGGER skip_retry BEFORE INSERT ON notification_retries FOR EACH ROW EXECUTE FUNCTION suppress();"
    ).unwrap();
    let job = store
        .claim_auth_notification_with_limit("lab", &dest, 5, 1)
        .unwrap()
        .unwrap();
    assert!(store.finish_auth_notification(job, false).is_err());
    assert_eq!(
        store
            .security_status("lab", Some(&dest), 6)
            .unwrap()
            .queue
            .in_flight,
        1
    );
    assert_eq!(
        sql.query_one(
            "SELECT count(*) FROM security_incidents WHERE kind='notification_failure'",
            &[]
        )
        .unwrap()
        .get::<_, i64>(0),
        0
    );
    sql.batch_execute("DROP TRIGGER skip_letter ON notification_dead_letters")
        .unwrap();
    assert_eq!(store.expire_notification_leases("lab", 60005).unwrap(), 1);
    let held = store
        .notification_dead_letters("lab", Some(&dest), None, 1)
        .unwrap()
        .items
        .remove(0);
    assert!(
        store
            .retry_notification("lab", held.id, Some(&dest), "early", "ops", 60006)
            .is_err()
    );
    assert_eq!(
        store
            .security_status("lab", Some(&dest), 60007)
            .unwrap()
            .queue
            .dead_letters,
        1
    );
    sql.batch_execute("DROP TRIGGER skip_retry ON notification_retries")
        .unwrap();
    let barrier = std::sync::Barrier::new(2);
    let mut second = PostgresSiteStore::from_client(db.client());
    let results = std::thread::scope(|scope| {
        let release = |store: &mut PostgresSiteStore, actor: &str| {
            barrier.wait();
            store.retry_notification("lab", held.id, Some(&dest), actor, actor, 60008)
        };
        let first = scope.spawn(move || release(&mut store, "alice"));
        let other = release(&mut second, "bob");
        [first.join().unwrap(), other]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(StorageError::AlertConflict)))
            .count(),
        1
    );
}

#[test]
fn two_deadlines_share_an_incident_but_keep_separate_payloads_and_receipts() {
    use iota_storage::{AlertAction, AlertChange, PolicyRejection};
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let dest = "d".repeat(64);
    let mut sql = db.client();
    sql.execute(
        "INSERT INTO security_escalation_policy
         (site_id,high_ack_secs,warning_ack_secs,resolution_secs,destination,enabled_at_ms)
         VALUES ('lab',1,1,1,$1,0)",
        &[&dest],
    )
    .unwrap();
    store
        .record_policy_with_destination("lab", 10, 1, Err(PolicyRejection::InvalidConfig), None)
        .unwrap();
    let id = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items[0]
        .id;
    store
        .handle_security_incident(
            "lab",
            id,
            &AlertChange {
                action: AlertAction::Acknowledge,
                expected_revision: 0,
                request_id: "ack".into(),
                note: "checked".into(),
            },
            "ops",
            1010,
        )
        .unwrap();
    assert_eq!(store.escalate_security_incidents("lab", 2010).unwrap(), 1);
    for (stage, level, deadline) in [("ack", "high", 1010), ("resolution", "critical", 2010)] {
        let job = store
            .claim_auth_notification_with_limit("lab", &dest, 2011, 1)
            .unwrap()
            .unwrap();
        let event = job.escalation().unwrap();
        assert_eq!(event.incident_id, id);
        assert_eq!(
            (event.stage.as_str(), event.severity.as_str()),
            (stage, level)
        );
        assert_eq!(job.triggered_at_ms, deadline);
        store.finish_auth_notification(job, false).unwrap();
    }
    let latest = store
        .notification_dead_letters("lab", Some(&dest), None, 1)
        .unwrap();
    assert_eq!(
        latest.items[0].escalation_stage.as_deref(),
        Some("resolution")
    );
    let previous = store
        .notification_dead_letters("lab", Some(&dest), latest.next_before_id, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(previous.escalation_stage.as_deref(), Some("ack"));
    store
        .retry_notification("lab", previous.id, Some(&dest), "retry", "ops", 2020)
        .unwrap();
    let job = store
        .claim_auth_notification_with_limit("lab", &dest, 2021, 1)
        .unwrap()
        .unwrap();
    assert_eq!(job.escalation().unwrap().severity, "high");
    store.finish_auth_notification(job, true).unwrap();
    let receipts = sql.query("SELECT delivered_at_ms FROM security_escalation_events WHERE site_id='lab' ORDER BY stage", &[]).unwrap();
    assert_eq!(receipts[0].get::<_, Option<i64>>(0), Some(2021));
    assert_eq!(receipts[1].get::<_, Option<i64>>(0), None);
    assert_eq!(
        store
            .security_incidents("lab", None, None, 5)
            .unwrap()
            .items
            .len(),
        1
    );
}
