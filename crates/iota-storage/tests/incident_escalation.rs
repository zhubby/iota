//! Security incident severity and deadlines use caller-supplied time only.

mod common;
#[path = "common/faults.rs"]
mod faults;
use std::{
    sync::{Arc, Barrier},
    thread,
};

use iota_storage::{
    AlertAction::{self, Acknowledge, Note, Resolve},
    AlertChange,
    AlertStatus::{Acknowledged, Open, Resolved},
    AuthPolicy,
    IncidentSeverity::{Critical, High, Warning},
    PolicyRejection, PostgresSiteStore, SecurityIncident,
};

fn latest(store: &mut PostgresSiteStore) -> SecurityIncident {
    store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0)
}

fn action(action: AlertAction, expected_revision: u64) -> AlertChange {
    AlertChange {
        action,
        expected_revision,
        request_id: format!("action-{expected_revision}"),
        note: "checked".to_owned(),
    }
}

#[test]
fn authentication_starts_its_clock_at_the_threshold_and_retries_do_not_move_it() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let policy = AuthPolicy {
        alert_threshold: 2,
        ..AuthPolicy::default()
    };
    for at in [1, 5, 50] {
        store.record_peer_failure("lab", None, at, policy).unwrap();
    }
    let incident = latest(&mut store);
    assert_eq!(incident.severity, High);
    assert_eq!(incident.occurrences, 3);
    assert_eq!(incident.ack_due_at_ms, 300_005);
    assert_eq!(
        store.escalate_security_incidents("lab", 300_004).unwrap(),
        0
    );
    assert_eq!(
        store.escalate_security_incidents("lab", 300_005).unwrap(),
        1
    );
    for now in [300_005, 0, 100_000_000] {
        assert_eq!(store.escalate_security_incidents("lab", now).unwrap(), 0);
    }
    let overdue = latest(&mut store);
    assert_eq!(overdue.escalated_at_ms, Some(300_005));
    assert_eq!(overdue.severity, Critical);
    assert_eq!((overdue.status, overdue.revision), (Open, 0));
    assert!(
        store
            .security_incident_audit("lab", incident.id, None, 10)
            .unwrap()
            .items
            .is_empty()
    );
}

#[test]
fn exact_deadline_actions_keep_both_misses_and_replays_leave_deadlines_unchanged() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    store
        .record_policy_with_destination("lab", 50, 1, Err(PolicyRejection::InvalidConfig), None)
        .unwrap();
    let incident = latest(&mut store);
    assert_eq!(
        (incident.severity, incident.ack_due_at_ms),
        (Warning, 900_050)
    );
    assert_eq!(
        store.escalate_security_incidents("lab", 900_049).unwrap(),
        0
    );
    let ack = action(Acknowledge, 0);
    let receipt = store
        .handle_security_incident("lab", incident.id, &ack, "ops", 900_050)
        .unwrap();
    let taken = latest(&mut store);
    assert_eq!(taken.severity, High);
    assert_eq!(taken.status, Acknowledged);
    assert_eq!(taken.escalated_at_ms, Some(900_050));
    assert_eq!(taken.resolution_due_at_ms, Some(4_500_050));
    drop(store);
    let mut store = PostgresSiteStore::from_client(fixture.client());
    assert_eq!(
        store
            .handle_security_incident("lab", incident.id, &ack, "ops", 950_000)
            .unwrap(),
        receipt
    );
    assert_eq!(latest(&mut store), taken);
    store
        .handle_security_incident("lab", incident.id, &action(Note, 1), "ops", 4_500_049)
        .unwrap();
    let note = latest(&mut store);
    assert_eq!(note.resolution_due_at_ms, taken.resolution_due_at_ms);
    assert_eq!(note.resolution_escalated_at_ms, None);
    store
        .handle_security_incident("lab", incident.id, &action(Resolve, 2), "ops", 4_500_050)
        .unwrap();
    let done = latest(&mut store);
    assert_eq!(
        (done.status, done.revision, done.severity),
        (Resolved, 3, Critical)
    );
    assert_eq!(done.escalated_at_ms, Some(900_050));
    assert_eq!(done.resolution_escalated_at_ms, Some(4_500_050));
    assert_eq!(
        store.escalate_security_incidents("lab", 9_000_000).unwrap(),
        0
    );
    assert_eq!(latest(&mut store), done);
}

#[test]
fn recovery_never_cancels_human_deadlines_and_resolution_cancels_pending_escalation() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    store.record_archive_result("lab", 100, false).unwrap();
    store.record_archive_result("lab", 300, false).unwrap();
    store.record_archive_result("lab", 500, true).unwrap();
    let failed = latest(&mut store);
    assert_eq!((failed.ack_due_at_ms, failed.severity), (300_100, High));
    store
        .handle_security_incident("lab", failed.id, &action(Acknowledge, 0), "ops", 300_099)
        .unwrap();
    assert_eq!(
        store.escalate_security_incidents("lab", 3_900_098).unwrap(),
        0
    );
    assert_eq!(
        store.escalate_security_incidents("lab", 3_900_099).unwrap(),
        1
    );
    let overdue = latest(&mut store);
    assert_eq!(overdue.recovered_at_ms, Some(500));
    assert_eq!((overdue.severity, overdue.revision), (Critical, 1));
    assert_eq!(overdue.escalated_at_ms, None);
    assert_eq!(overdue.resolution_escalated_at_ms, Some(3_900_099));
    store
        .record_archive_result("lab", 4_000_000, false)
        .unwrap();
    let id = latest(&mut store).id;
    for (revision, kind) in [(0, Acknowledge), (1, Resolve)] {
        let mut operation = action(kind, revision);
        operation.request_id = format!("second-{revision}");
        store
            .handle_security_incident("lab", id, &operation, "ops", 4_000_001 + revision)
            .unwrap();
    }
    assert_eq!(
        store
            .escalate_security_incidents("lab", 10_000_000)
            .unwrap(),
        0
    );
    let done = latest(&mut store);
    assert_eq!((done.status, done.severity), (Resolved, High));
    assert_eq!(done.resolution_escalated_at_ms, None);
}

#[test]
fn dead_letter_urgency_is_distinct_from_timeout_and_filters_precede_pagination() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let destination = "d".repeat(64);
    store
        .record_peer_failure_with_notification(
            "lab",
            None,
            2,
            AuthPolicy {
                alert_threshold: 1,
                ..Default::default()
            },
            Some(&destination),
        )
        .unwrap();
    let job = store
        .claim_auth_notification_with_limit("lab", &destination, 4, 1)
        .unwrap()
        .unwrap();
    store.finish_auth_notification(job, false).unwrap();
    let held = latest(&mut store);
    assert_eq!(held.kind, "notification_failure");
    assert_eq!(held.severity, Critical);
    assert_eq!(held.ack_due_at_ms, 900_004);
    assert_eq!(held.escalated_at_ms, None);
    store.record_archive_result("lab", 5, false).unwrap();
    store.record_archive_result("other", 5, false).unwrap();
    store
        .record_policy_with_destination("lab", 6, 1, Err(PolicyRejection::InvalidConfig), None)
        .unwrap();
    assert_eq!(
        store.escalate_security_incidents("lab", 300_005).unwrap(),
        2
    );
    assert_eq!(
        store
            .security_incidents("other", None, None, 1)
            .unwrap()
            .items[0]
            .severity,
        High
    );
    let mut filter = |flag, before| {
        store
            .security_incidents_filtered("lab", Some(Open), Some(Critical), Some(flag), before, 1)
            .unwrap()
    };
    let first = filter(true, None);
    assert_eq!(first.items[0].kind, "archive_failure");
    let second = filter(true, first.next_before_id);
    assert_eq!(second.items[0].kind, "auth_failure");
    assert_eq!(second.next_before_id, None);
    assert_eq!(filter(false, None).items, std::slice::from_ref(&held));
    assert_eq!(
        store.escalate_security_incidents("lab", 900_004).unwrap(),
        1
    );
    let expired = store
        .security_incidents_filtered("lab", None, Some(Critical), Some(true), None, 10)
        .unwrap();
    assert_eq!(expired.items[1].id, held.id);
    assert_eq!(expired.items[1].escalated_at_ms, Some(900_004));
}

#[test]
fn concurrent_workers_apply_each_deadline_once_and_suppressed_writes_roll_back() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    store.record_archive_result("lab", 2, false).unwrap();
    let id = latest(&mut store).id;
    let mut db = faults::client(&fixture);
    db.batch_execute("CREATE TRIGGER reject_escalation BEFORE UPDATE OF severity ON security_incidents FOR EACH ROW EXECUTE FUNCTION skip_write();").unwrap();
    assert!(
        store
            .handle_security_incident("lab", id, &action(Acknowledge, 0), "ops", 300_002)
            .is_err()
    );
    assert!(store.escalate_security_incidents("lab", 300_002).is_err());
    assert_eq!(latest(&mut store).revision, 0);
    db.batch_execute("DROP TRIGGER reject_escalation ON security_incidents")
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let tasks = [0, 1].map(|_| {
        let mut worker = PostgresSiteStore::from_client(fixture.client());
        let barrier = barrier.clone();
        thread::spawn(move || {
            barrier.wait();
            worker.escalate_security_incidents("lab", 600_000).unwrap()
        })
    });
    assert_eq!(tasks.map(|t| t.join().unwrap()).into_iter().sum::<u64>(), 1);
    assert_eq!(latest(&mut store).escalated_at_ms, Some(300_002));
}

fn apply_policy(store: &mut PostgresSiteStore, at: u64, destination: &str, notify: bool) {
    let summary = iota_storage::PolicySummary {
        window_secs: 60,
        alert_threshold: 1,
        source_limit: 10,
        token_ttl_secs: 3600,
        session_ttl_secs: 600,
        trusted_proxy_count: 0,
        notifications_enabled: true,
        notification_timeout_secs: Some(5),
        notification_max_attempts: Some(5),
        high_ack_secs: Some(1),
        warning_ack_secs: Some(2),
        resolution_secs: Some(3),
        escalation_notify: Some(notify),
        notification_authenticated: false,
        archive_interval_secs: None,
        archive_keep_last: None,
        archive_max_age_days: None,
    };
    let fingerprints = iota_storage::PolicyFingerprints {
        trusted_proxies: [0; 32],
        notification_url: [destination.as_bytes()[0]; 32],
        notification_token_env: [0; 32],
        archive_directory: [0; 32],
    };
    store
        .record_policy_with_destination(
            "lab",
            at,
            at,
            Ok((&summary, &fingerprints)),
            Some(destination),
        )
        .unwrap();
}

#[test]
fn reload_settles_old_deadlines_and_pauses_only_the_original_escalations() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let mut store = PostgresSiteStore::from_client(fixture.client());
    apply_policy(&mut store, 1, &a, true);
    store
        .record_peer_failure_with_notification(
            "lab",
            None,
            10,
            AuthPolicy {
                alert_threshold: 1,
                ..Default::default()
            },
            Some(&a),
        )
        .unwrap();
    store.record_archive_result("lab", 10, false).unwrap();
    store.record_archive_result("other", 10, false).unwrap();
    assert_eq!(store.escalate_security_incidents("lab", 1009).unwrap(), 0);
    // No sweep between the deadline and the reload. A disabled escalation
    // channel must neither discard the two notifications nor block auth.
    apply_policy(&mut store, 1010, &a, false);
    let queue = store.security_status("lab", Some(&a), 1010).unwrap().queue;
    assert_eq!((queue.total, queue.due, queue.paused), (3, 1, 2));
    let ordinary = store
        .claim_auth_notification_with_limit(
            "lab",
            &a,
            1010,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    assert!(ordinary.escalation().is_none());
    store.finish_auth_notification(ordinary, true).unwrap();
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &a,
                1010,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    store
        .record_policy_with_destination("lab", 1020, 2, Err(PolicyRejection::InvalidConfig), None)
        .unwrap();
    // A deadline elapsed while paused is recorded locally only.
    apply_policy(&mut store, 3021, &b, true);
    assert_eq!(latest(&mut store).escalated_at_ms, Some(3020));
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &b,
                3021,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &a,
                3021,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .claim_auth_notification_with_limit(
                "other",
                &a,
                3021,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    drop(store);
    let mut store = PostgresSiteStore::from_client(fixture.client());
    apply_policy(&mut store, 3022, &a, true);
    assert_eq!(store.escalate_security_incidents("lab", 3022).unwrap(), 0);
    let first = store
        .claim_auth_notification_with_limit("lab", &a, 3022, 1)
        .unwrap()
        .unwrap();
    let second = store
        .claim_auth_notification_with_limit(
            "lab",
            &a,
            3022,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    assert_ne!(
        first.escalation().unwrap().incident_id,
        second.escalation().unwrap().incident_id
    );
    assert_eq!(first.escalation().unwrap().stage, "ack");
    assert_eq!(second.triggered_at_ms, 1010);
    store.finish_auth_notification(second, true).unwrap();
    assert_eq!(store.expire_notification_leases("lab", 63021).unwrap(), 0);
    assert_eq!(store.expire_notification_leases("lab", 63022).unwrap(), 1);
    assert!(store.finish_auth_notification(first, true).is_err());
    let held = store
        .notification_dead_letters("lab", Some(&a), None, 10)
        .unwrap();
    assert_eq!(held.items.len(), 1);
    assert_eq!(held.items[0].escalation_stage.as_deref(), Some("ack"));
    assert_eq!(held.items[0].reason, "lease_expired");
    assert_eq!(
        store
            .security_incidents("lab", None, None, 10)
            .unwrap()
            .items
            .len(),
        3
    );
}

#[test]
fn escalation_queue_and_immutable_evidence_commit_with_the_deadline() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let dest = "a".repeat(64);
    apply_policy(&mut store, 1, &dest, true);
    store.record_archive_result("lab", 2, false).unwrap();
    let mut db = faults::client(&fixture);
    for table in ["security_escalation_events", "http_auth_notifications"] {
        db.batch_execute(&format!(
            "CREATE TRIGGER suppress BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION skip_write();"
        ))
        .unwrap();
        assert!(store.escalate_security_incidents("lab", 1002).is_err());
        assert_eq!(latest(&mut store).escalated_at_ms, None);
        assert_eq!(
            store
                .security_status("lab", Some(&dest), 1002)
                .unwrap()
                .queue
                .total,
            0
        );
        assert_eq!(
            db.query_one("SELECT count(*) FROM security_escalation_events", &[])
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        db.batch_execute(&format!("DROP TRIGGER suppress ON {table}"))
            .unwrap();
    }
    assert_eq!(store.escalate_security_incidents("lab", 1002).unwrap(), 1);
    let job = store
        .claim_auth_notification_with_limit(
            "lab",
            &dest,
            1002,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    store.finish_auth_notification(job, true).unwrap();
    assert_eq!(store.escalate_security_incidents("lab", 5000).unwrap(), 0);
    assert!(
        store
            .claim_auth_notification_with_limit(
                "lab",
                &dest,
                5000,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
            )
            .unwrap()
            .is_none()
    );
    for sql in [
        "UPDATE security_escalation_events SET delivered_at_ms=2000",
        "UPDATE security_escalation_events SET severity='high'",
        "INSERT INTO security_escalation_events SELECT * FROM security_escalation_events",
        "DELETE FROM security_escalation_events",
    ] {
        assert!(db.execute(sql, &[]).is_err(), "{sql}");
    }
}
