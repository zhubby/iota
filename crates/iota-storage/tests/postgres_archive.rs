//! Automatic archive health and outage transitions on a disposable TimescaleDB.
use iota_storage::{
    AlertAction, AlertChange, AlertStatus, ArchiveStatus, IncidentSeverity, PostgresSiteStore,
    SecurityIncident, StorageError,
};
mod common;
#[path = "common/faults.rs"]
mod faults;

fn latest(store: &mut PostgresSiteStore, site: &str) -> SecurityIncident {
    store
        .security_incidents(site, None, None, 1)
        .unwrap()
        .items
        .remove(0)
}

#[test]
fn outage_retries_and_recovery_preserve_human_handling_and_original_deadlines() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    store.record_archive_result("lab", 10, true).unwrap();
    assert!(
        store
            .security_incidents("lab", None, None, 1)
            .unwrap()
            .items
            .is_empty()
    );
    db.client().batch_execute(
        "INSERT INTO security_escalation_policy(site_id,high_ack_secs,warning_ack_secs,resolution_secs)
         VALUES('lab',2,30,5)"
    ).unwrap();
    store.record_archive_result("lab", 100, false).unwrap();
    store.record_archive_result("other", 200, false).unwrap();
    let first = latest(&mut store, "lab");
    assert_eq!(first.kind, "archive_failure");
    assert_eq!(first.reference, None);
    assert_eq!(first.severity, IncidentSeverity::High);
    assert_eq!(
        (first.first_at_ms, first.opened_at_ms, first.ack_due_at_ms),
        (100, 100, 2100)
    );
    let other = latest(&mut store, "other");
    assert_eq!(other.ack_due_at_ms, 300_200);
    drop(store);

    let mut store = PostgresSiteStore::from_client(db.client());
    db.client()
        .batch_execute(
            "UPDATE security_escalation_policy SET high_ack_secs=3,resolution_secs=9
             WHERE site_id='lab'",
        )
        .unwrap();
    store
        .handle_security_incident(
            "lab",
            first.id,
            &AlertChange {
                action: AlertAction::Acknowledge,
                expected_revision: 0,
                request_id: "ack-archive".into(),
                note: "checked".into(),
            },
            "ops",
            300,
        )
        .unwrap();
    store.record_archive_result("lab", 500, false).unwrap();
    store.record_archive_result("lab", 400, false).unwrap();
    let pending = latest(&mut store, "lab");
    assert_eq!(
        (pending.id, pending.occurrences, pending.last_at_ms),
        (first.id, 3, 500)
    );
    assert_eq!(pending.ack_due_at_ms, first.ack_due_at_ms);
    assert_eq!(pending.resolution_due_at_ms, Some(5300));
    assert_eq!(
        store
            .security_status("lab", None, 500)
            .unwrap()
            .archive
            .consecutive_failures,
        3
    );
    store.record_archive_result("lab", 450, true).unwrap();
    store.record_archive_result("lab", 600, true).unwrap();
    let recovered = latest(&mut store, "lab");
    assert_eq!(recovered.recovered_at_ms, Some(500));
    assert_eq!(recovered.status, AlertStatus::Acknowledged);
    assert_eq!(recovered.revision, 1);
    assert_eq!(latest(&mut store, "other"), other);
    assert_eq!(
        store.security_status("lab", None, 600).unwrap().archive,
        ArchiveStatus {
            last_success_at_ms: Some(600),
            last_failure_at_ms: Some(400),
            consecutive_failures: 0
        }
    );
    assert_eq!(store.escalate_security_incidents("lab", 5299).unwrap(), 0);
    assert_eq!(store.escalate_security_incidents("lab", 5300).unwrap(), 1);
    assert_eq!(
        latest(&mut store, "lab").resolution_escalated_at_ms,
        Some(5300)
    );

    store.record_archive_result("lab", 6000, false).unwrap();
    let incidents = store
        .security_incidents("lab", None, None, 5)
        .unwrap()
        .items;
    assert_eq!(incidents.len(), 2);
    assert_ne!(incidents[0].id, first.id);
    assert_eq!(incidents[0].status, AlertStatus::Open);
    assert_eq!(incidents[0].recovered_at_ms, None);
    assert_eq!(incidents[0].ack_due_at_ms, 9000);
    assert_eq!(store.escalate_security_incidents("lab", 8999).unwrap(), 0);
    assert_eq!(store.escalate_security_incidents("lab", 9000).unwrap(), 1);
}

#[test]
fn skipped_writes_abort_both_archive_health_and_outage_transitions() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let mut sql = faults::client(&db);
    sql.batch_execute(
        "CREATE TRIGGER suppress BEFORE INSERT ON security_incidents FOR EACH ROW EXECUTE FUNCTION skip_write()"
    ).unwrap();
    assert!(matches!(
        store.record_archive_result("lab", 1, false),
        Err(StorageError::InvalidOperation)
    ));
    assert_eq!(
        store.security_status("lab", None, 1).unwrap().archive,
        ArchiveStatus::default()
    );
    sql.batch_execute("DROP TRIGGER suppress ON security_incidents")
        .unwrap();
    store.record_archive_result("lab", 2, false).unwrap();
    let original = latest(&mut store, "lab");
    let health = store.security_status("lab", None, 2).unwrap().archive;
    for table in ["security_incidents", "security_archive_status"] {
        sql.batch_execute(&format!(
            "CREATE TRIGGER suppress BEFORE UPDATE ON {table}
                 FOR EACH ROW EXECUTE FUNCTION skip_write()"
        ))
        .unwrap();
        for success in [false, true] {
            assert!(matches!(
                store.record_archive_result("lab", 3, success),
                Err(StorageError::InvalidOperation)
            ));
            assert_eq!(latest(&mut store, "lab"), original);
            assert_eq!(
                store.security_status("lab", None, 3).unwrap().archive,
                health
            );
        }
        sql.batch_execute(&format!("DROP TRIGGER suppress ON {table}"))
            .unwrap();
    }
    store.record_archive_result("lab", 4, true).unwrap();
    assert_eq!(latest(&mut store, "lab").recovered_at_ms, Some(4));
}

#[test]
fn concurrent_failures_share_one_outage_and_keep_the_largest_timestamp() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut first = PostgresSiteStore::from_client(db.client());
    let mut second = PostgresSiteStore::from_client(db.client());
    let start = std::sync::Barrier::new(2);
    let max = i64::MAX as u64;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            first.record_archive_result("lab", max - 1, false).unwrap();
        });
        start.wait();
        second.record_archive_result("lab", max, false).unwrap();
    });
    let incidents = first
        .security_incidents("lab", None, None, 5)
        .unwrap()
        .items;
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].occurrences, 2);
    assert_eq!(incidents[0].last_at_ms, max);
    assert_eq!(incidents[0].ack_due_at_ms, max);
    let health = second.security_status("lab", None, max).unwrap().archive;
    assert_eq!(health.consecutive_failures, 2);
}
