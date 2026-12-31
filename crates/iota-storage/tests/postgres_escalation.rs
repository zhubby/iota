//! Human deadlines and escalation evidence in an isolated TimescaleDB schema.
mod common;

use common::TestDb;
use iota_storage::{
    AlertAction, AlertChange, IncidentSeverity, PolicyFingerprints, PolicyRejection, PolicySummary,
    PostgresSiteStore, StorageError,
};

fn apply(store: &mut PostgresSiteStore, at: u64, destination: Option<&str>) {
    let summary = PolicySummary {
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
        escalation_notify: Some(destination.is_some()),
        notification_authenticated: false,
        archive_interval_secs: None,
        archive_keep_last: None,
        archive_max_age_days: None,
    };
    let private = PolicyFingerprints {
        trusted_proxies: [0; 32],
        notification_url: [0; 32],
        notification_token_env: [0; 32],
        archive_directory: [0; 32],
    };
    store
        .record_policy_with_destination("lab", at, at, Ok((&summary, &private)), destination)
        .unwrap();
}

fn reject(store: &mut PostgresSiteStore, at: u64) -> u64 {
    store
        .record_policy_with_destination("lab", at, 1, Err(PolicyRejection::InvalidConfig), None)
        .unwrap();
    store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items[0]
        .id
}

fn action(action: AlertAction, expected_revision: u64) -> AlertChange {
    AlertChange {
        action,
        expected_revision,
        request_id: format!("ops-{expected_revision}"),
        note: "reviewed".into(),
    }
}

#[test]
fn exact_deadline_actions_record_each_stage_and_replay_across_restarts() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    apply(&mut store, 1, Some(&"a".repeat(64)));
    let id = reject(&mut store, 10);
    let mut client = db.client();
    client
        .execute(
            "INSERT INTO security_incident_assignments
            (site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id)
         VALUES('lab',$1,1,'ops','operator',12,'assign')",
            &[&(id as i64)],
        )
        .unwrap();
    assert_eq!(store.escalate_security_incidents("lab", 2009).unwrap(), 0);
    let ack = action(AlertAction::Acknowledge, 0);
    let receipt = store
        .handle_security_incident("lab", id, &ack, "ops", 2010)
        .unwrap();
    let current = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(current.escalated_at_ms, Some(2010));
    assert_eq!(current.severity, IncidentSeverity::High);
    assert_eq!(current.resolution_due_at_ms, Some(5010));
    drop(store);
    let mut store = PostgresSiteStore::from_client(db.client());
    assert_eq!(
        store
            .handle_security_incident("lab", id, &ack, "ops", 5010)
            .unwrap(),
        receipt
    );
    store
        .handle_security_incident("lab", id, &action(AlertAction::Resolve, 1), "ops", 5010)
        .unwrap();
    assert_eq!(store.escalate_security_incidents("lab", 5100).unwrap(), 0);
    let logs = client.query(
        "SELECT e.stage,e.deadline_ms,e.severity,n.first_at_ms,n.triggered_at_ms,n.auth_start,p.actor_id
         FROM security_escalation_events e JOIN http_auth_notifications n
           ON n.site_id=e.site_id AND n.incident_id=e.incident_id AND n.escalation_stage=e.stage
         JOIN security_personal_notifications p ON p.site_id=e.site_id AND p.incident_id=e.incident_id
           AND p.kind=e.stage||'_overdue' AND p.recorded_at_ms=e.deadline_ms
         WHERE e.site_id='lab' ORDER BY e.stage", &[],
    ).unwrap();
    assert_eq!(logs.len(), 2);
    for (row, (stage, deadline, severity)) in logs
        .iter()
        .zip([("ack", 2010, "high"), ("resolution", 5010, "critical")])
    {
        assert_eq!(row.get::<_, String>(0), stage);
        assert_eq!(row.get::<_, i64>(1), deadline);
        assert_eq!(row.get::<_, String>(2), severity);
        assert_eq!(row.get::<_, i64>(3), 10);
        assert_eq!(row.get::<_, i64>(4), deadline);
        assert_eq!(row.get::<_, Option<i64>>(5), None);
        assert_eq!(row.get::<_, String>(6), "operator");
    }
    reject(&mut store, 5300);
    let stats = store.incident_stats("lab", None, None, 5400).unwrap();
    assert_eq!((stats.total, stats.open, stats.resolved), (2, 1, 1));
    assert_eq!((stats.ack_overdue, stats.resolution_overdue), (1, 1));
    assert_eq!(
        (stats.avg_ack_ms, stats.avg_resolution_ms),
        (Some(2000), Some(3000))
    );
    let stats = store
        .incident_stats("lab", Some(5300), Some(5301), 5400)
        .unwrap();
    assert_eq!(
        (stats.total, stats.avg_ack_ms, stats.avg_resolution_ms),
        (1, None, None)
    );
}

#[test]
fn old_destination_is_frozen_before_reload_and_disabled_deadlines_are_local() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    apply(&mut store, 1, Some(&a));
    for _ in 0..2 {
        reject(&mut store, 10);
    }
    store.record_archive_result("other", 10, false).unwrap();
    apply(&mut store, 2010, None);
    // The authentication webhook is still active, but escalation is disabled.
    let queue = store.security_status("lab", Some(&a), 2010).unwrap().queue;
    assert_eq!((queue.total, queue.paused, queue.due), (2, 2, 0));
    assert_eq!(queue.next_due_at_ms, None);
    assert!(
        store
            .claim_auth_notification_with_limit("lab", &a, 2010, 1)
            .unwrap()
            .is_none()
    );
    reject(&mut store, 2020);
    apply(&mut store, 4021, Some(&b));
    let entries = db
        .client()
        .query(
            "SELECT destination,triggered_at_ms FROM http_auth_notifications",
            &[],
        )
        .unwrap();
    assert_eq!(entries.len(), 2);
    for row in entries {
        assert_eq!(row.get::<_, String>(0), a);
        assert_eq!(row.get::<_, i64>(1), 2010);
    }
    assert_eq!(
        store
            .incident_stats("lab", None, None, 4021)
            .unwrap()
            .ack_overdue,
        3
    );
    assert_eq!(store.escalate_security_incidents("lab", 400000).unwrap(), 0);
    assert_eq!(
        store.escalate_security_incidents("other", 400000).unwrap(),
        1
    );
}

#[test]
fn suppressed_writes_roll_back_and_concurrent_sweeps_enqueue_once() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    apply(&mut store, 1, Some(&"c".repeat(64)));
    let id = reject(&mut store, 2);
    let mut client = db.client();
    client.batch_execute("CREATE FUNCTION suppress() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$").unwrap();
    for (table, operation) in [
        ("security_incidents", "UPDATE OF severity"),
        ("security_escalation_events", "INSERT"),
        ("http_auth_notifications", "INSERT"),
    ] {
        client.batch_execute(&format!("CREATE TRIGGER skip BEFORE {operation} ON {table} FOR EACH ROW EXECUTE FUNCTION suppress()")).unwrap();
        assert!(matches!(
            store.handle_security_incident(
                "lab",
                id,
                &action(AlertAction::Acknowledge, 0),
                "ops",
                2002
            ),
            Err(StorageError::InvalidOperation)
        ));
        let item = store
            .security_incidents("lab", None, None, 1)
            .unwrap()
            .items
            .remove(0);
        assert_eq!((item.escalated_at_ms, item.revision), (None, 0));
        for check in ["security_escalation_events", "http_auth_notifications"] {
            assert_eq!(
                client
                    .query_one(&format!("SELECT count(*) FROM {check}"), &[])
                    .unwrap()
                    .get::<_, i64>(0),
                0
            );
        }
        client
            .batch_execute(&format!("DROP TRIGGER skip ON {table}"))
            .unwrap();
    }
    let mut second = PostgresSiteStore::from_client(db.client());
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            start.wait();
            second.escalate_security_incidents("lab", 2002).unwrap()
        });
        start.wait();
        let changed = store.escalate_security_incidents("lab", 2002).unwrap();
        assert_eq!(worker.join().unwrap() + changed, 1);
    });
    assert_eq!(
        store
            .security_status("lab", None, 2002)
            .unwrap()
            .queue
            .total,
        1
    );
}
