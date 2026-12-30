//! Security incident severity and deadlines use caller-supplied time only.

use std::{
    path::PathBuf,
    sync::{Arc, Barrier},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use iota_storage::{
    AlertAction::{self, Acknowledge, Note, Resolve},
    AlertChange,
    AlertStatus::{Acknowledged, Open, Resolved},
    AuthPolicy,
    IncidentSeverity::{Critical, High, Warning},
    PolicyRejection, SecurityIncident, SqliteSiteStore,
};
use rusqlite::Connection;

fn temporary_path() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let count = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "iota-incident-{}-{nanos}-{count}.sqlite",
        std::process::id()
    ))
}

fn latest(store: &SqliteSiteStore) -> SecurityIncident {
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
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let policy = AuthPolicy {
        alert_threshold: 2,
        ..AuthPolicy::default()
    };
    for at in [1, 5, 50] {
        store.record_peer_failure("lab", None, at, policy).unwrap();
    }
    let incident = latest(&store);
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
    let overdue = latest(&store);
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
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    store
        .record_policy_decision("lab", 50, 1, Err(PolicyRejection::InvalidConfig))
        .unwrap();
    let incident = latest(&store);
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
    let taken = latest(&store);
    assert_eq!(taken.severity, High);
    assert_eq!(taken.status, Acknowledged);
    assert_eq!(taken.escalated_at_ms, Some(900_050));
    assert_eq!(taken.resolution_due_at_ms, Some(4_500_050));
    drop(store);
    let mut store = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(
        store
            .handle_security_incident("lab", incident.id, &ack, "ops", 950_000)
            .unwrap(),
        receipt
    );
    assert_eq!(latest(&store), taken);
    store
        .handle_security_incident("lab", incident.id, &action(Note, 1), "ops", 4_500_049)
        .unwrap();
    let note = latest(&store);
    assert_eq!(note.resolution_due_at_ms, taken.resolution_due_at_ms);
    assert_eq!(note.resolution_escalated_at_ms, None);
    store
        .handle_security_incident("lab", incident.id, &action(Resolve, 2), "ops", 4_500_050)
        .unwrap();
    let done = latest(&store);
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
    assert_eq!(latest(&store), done);
    drop(store);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn recovery_never_cancels_human_deadlines_and_resolution_cancels_pending_escalation() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    store.record_archive_result("lab", 100, false).unwrap();
    store.record_archive_result("lab", 300, false).unwrap();
    store.record_archive_result("lab", 500, true).unwrap();
    let failed = latest(&store);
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
    let overdue = latest(&store);
    assert_eq!(overdue.recovered_at_ms, Some(500));
    assert_eq!((overdue.severity, overdue.revision), (Critical, 1));
    assert_eq!(overdue.escalated_at_ms, None);
    assert_eq!(overdue.resolution_escalated_at_ms, Some(3_900_099));
    store
        .record_archive_result("lab", 4_000_000, false)
        .unwrap();
    let id = latest(&store).id;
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
    let done = latest(&store);
    assert_eq!((done.status, done.severity), (Resolved, High));
    assert_eq!(done.resolution_escalated_at_ms, None);
}

#[test]
fn dead_letter_urgency_is_distinct_from_timeout_and_filters_precede_pagination() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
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
    let held = latest(&store);
    assert_eq!(held.kind, "notification_failure");
    assert_eq!(held.severity, Critical);
    assert_eq!(held.ack_due_at_ms, 900_004);
    assert_eq!(held.escalated_at_ms, None);
    store.record_archive_result("lab", 5, false).unwrap();
    store.record_archive_result("other", 5, false).unwrap();
    store
        .record_policy_decision("lab", 6, 1, Err(PolicyRejection::InvalidConfig))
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
    let filter = |flag, before| {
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
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    store.record_archive_result("lab", 2, false).unwrap();
    let id = latest(&store).id;
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TRIGGER reject_escalation BEFORE UPDATE OF severity ON security_incidents BEGIN SELECT RAISE(IGNORE); END;").unwrap();
    assert!(
        store
            .handle_security_incident("lab", id, &action(Acknowledge, 0), "ops", 300_002)
            .is_err()
    );
    assert!(store.escalate_security_incidents("lab", 300_002).is_err());
    assert_eq!(latest(&store).revision, 0);
    db.execute_batch("DROP TRIGGER reject_escalation").unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let tasks = [0, 1].map(|_| {
        let mut worker = SqliteSiteStore::open_for_recovery(&path).unwrap();
        let barrier = barrier.clone();
        thread::spawn(move || {
            barrier.wait();
            worker.escalate_security_incidents("lab", 600_000).unwrap()
        })
    });
    assert_eq!(tasks.map(|t| t.join().unwrap()).into_iter().sum::<u64>(), 1);
    assert_eq!(latest(&store).escalated_at_ms, Some(300_002));
    drop((db, store));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn migration_recovers_deadlines_from_v14_evidence_without_writing_operator_history() {
    let path = temporary_path();
    drop(SqliteSiteStore::open(&path).unwrap());
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "DROP INDEX incident_due;
         DROP TRIGGER incident_deadlines;
         ALTER TABLE security_incidents DROP COLUMN next_escalation_at_ms;
         ALTER TABLE security_incidents DROP COLUMN resolution_escalated_at_ms;
         ALTER TABLE security_incidents DROP COLUMN resolution_due_at_ms;
         ALTER TABLE security_incidents DROP COLUMN escalated_at_ms;
         ALTER TABLE security_incidents DROP COLUMN ack_due_at_ms;
         ALTER TABLE security_incidents DROP COLUMN severity;
         INSERT INTO http_auth_history VALUES('lab',5,80,6,60,3,'[]',6);
         INSERT INTO http_auth_notifications
            (site_id,first_at_ms,destination,triggered_at_ms,due_at_ms,attempts)
            VALUES('lab',5,lower(hex(zeroblob(32))),20,50,0);
         INSERT INTO security_incidents(site_id,kind,reference,first_at_ms,last_at_ms,occurrences)
            VALUES('lab','policy_rejected',42,70,70,1), ('lab','archive_failure',NULL,100,200,3);
         INSERT INTO security_incident_audit VALUES
            ('lab',2,1,'acknowledge','ops',900070,'ack',''),
            ('lab',2,2,'resolve','ops',4500070,'resolved','reviewed'),
            ('lab',3,1,'acknowledge','ops',300099,'on-time','');
         UPDATE iota_schema SET version=14;
         CREATE TRIGGER suppress_version BEFORE UPDATE ON iota_schema BEGIN SELECT RAISE(IGNORE); END;"
    ).unwrap();
    assert!(SqliteSiteStore::open(&path).is_err());
    assert_eq!(
        db.query_row("SELECT version FROM iota_schema", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        14
    );
    assert!(
        db.prepare("SELECT severity FROM security_incidents")
            .is_err()
    );
    db.execute_batch("DROP TRIGGER suppress_version").unwrap();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let page = store.security_incidents("lab", None, None, 10).unwrap();
    let [archive, policy, auth] = page.items.as_slice() else {
        panic!("wrong migration count")
    };
    assert_eq!(auth.ack_due_at_ms, 300_020);
    assert_eq!(
        (policy.severity, policy.status, policy.revision),
        (Critical, Resolved, 2)
    );
    assert_eq!(policy.escalated_at_ms, Some(900_070));
    assert_eq!(policy.resolution_escalated_at_ms, Some(4_500_070));
    assert_eq!(archive.ack_due_at_ms, 300_100);
    assert_eq!(archive.escalated_at_ms, None);
    assert_eq!(archive.resolution_due_at_ms, Some(3_900_099));
    assert_eq!(
        store.escalate_security_incidents("lab", 5_000_000).unwrap(),
        2
    );
    drop(store);
    let mut store = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(
        store.escalate_security_incidents("lab", 5_000_000).unwrap(),
        0
    );
    assert_eq!(latest(&store).resolution_escalated_at_ms, Some(3_900_099));
    assert_eq!(
        db.query_row("SELECT count(*) FROM security_incident_audit", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap(),
        3
    );
    drop((db, store));
    std::fs::remove_file(path).unwrap();
}

fn apply_policy(store: &mut SqliteSiteStore, at: u64, destination: &str, notify: bool) {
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
    let path = temporary_path();
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let mut store = SqliteSiteStore::open(&path).unwrap();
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
        .claim_auth_notification("lab", &a, 1010)
        .unwrap()
        .unwrap();
    assert!(ordinary.escalation().is_none());
    store.finish_auth_notification(ordinary, true).unwrap();
    assert!(
        store
            .claim_auth_notification("lab", &a, 1010)
            .unwrap()
            .is_none()
    );
    store
        .record_policy_decision("lab", 1020, 2, Err(PolicyRejection::InvalidConfig))
        .unwrap();
    // A deadline elapsed while paused is recorded locally only.
    apply_policy(&mut store, 3021, &b, true);
    assert_eq!(latest(&store).escalated_at_ms, Some(3020));
    assert!(
        store
            .claim_auth_notification("lab", &b, 3021)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .claim_auth_notification("lab", &a, 3021)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .claim_auth_notification("other", &a, 3021)
            .unwrap()
            .is_none()
    );
    drop(store);
    let mut store = SqliteSiteStore::open(&path).unwrap();
    apply_policy(&mut store, 3022, &a, true);
    assert_eq!(store.escalate_security_incidents("lab", 3022).unwrap(), 0);
    let first = store
        .claim_auth_notification_with_limit("lab", &a, 3022, 1)
        .unwrap()
        .unwrap();
    let second = store
        .claim_auth_notification("lab", &a, 3022)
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
    drop(store);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn escalation_queue_and_immutable_evidence_commit_with_the_deadline() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let dest = "a".repeat(64);
    apply_policy(&mut store, 1, &dest, true);
    store.record_archive_result("lab", 2, false).unwrap();
    let db = Connection::open(&path).unwrap();
    for table in ["security_escalation_events", "http_auth_notifications"] {
        db.execute_batch(&format!(
            "CREATE TRIGGER suppress BEFORE INSERT ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        ))
        .unwrap();
        assert!(store.escalate_security_incidents("lab", 1002).is_err());
        assert_eq!(latest(&store).escalated_at_ms, None);
        assert_eq!(
            store
                .security_status("lab", Some(&dest), 1002)
                .unwrap()
                .queue
                .total,
            0
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM security_escalation_events", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        db.execute_batch("DROP TRIGGER suppress").unwrap();
    }
    assert_eq!(store.escalate_security_incidents("lab", 1002).unwrap(), 1);
    let job = store
        .claim_auth_notification("lab", &dest, 1002)
        .unwrap()
        .unwrap();
    store.finish_auth_notification(job, true).unwrap();
    assert_eq!(store.escalate_security_incidents("lab", 5000).unwrap(), 0);
    assert!(
        store
            .claim_auth_notification("lab", &dest, 5000)
            .unwrap()
            .is_none()
    );
    for sql in [
        "UPDATE security_escalation_events SET delivered_at_ms=2000",
        "UPDATE security_escalation_events SET severity='high'",
        "INSERT OR REPLACE INTO security_escalation_events SELECT * FROM security_escalation_events",
        "DELETE FROM security_escalation_events",
    ] {
        assert!(db.execute(sql, []).is_err(), "{sql}");
    }
    drop((db, store));
    std::fs::remove_file(path).unwrap();
}
