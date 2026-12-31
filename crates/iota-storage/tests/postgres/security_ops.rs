//! Monitor real outbox transitions, archive outages and durable policy decisions.
use crate::{common, faults};
use iota_storage::{
    AlertStatus, AuthPolicy, NotificationQueue, PolicyFingerprints, PolicyRejection, PolicySummary,
    PostgresSiteStore,
};

#[test]
fn queue_partitions_destinations_leases_and_deadlines_without_mutating_jobs() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    for (site, at, target) in [("lab", 1, &a), ("lab", 60_001, &b), ("other", 1, &a)] {
        store
            .record_peer_failure_with_notification(
                site,
                None,
                at,
                AuthPolicy {
                    alert_threshold: 1,
                    ..Default::default()
                },
                Some(target),
            )
            .unwrap();
    }
    let queue = |store: &mut PostgresSiteStore, time| {
        store.security_status("lab", Some(&a), time).unwrap().queue
    };
    let mut expected = NotificationQueue {
        total: 2,
        due: 1,
        paused: 1,
        oldest_at_ms: Some(1),
        next_due_at_ms: Some(1),
        ..Default::default()
    };
    assert_eq!(queue(&mut store, 70_000), expected);
    let stale = store
        .claim_auth_notification_with_limit(
            "lab",
            &a,
            70_000,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    expected.max_attempts = 1;
    expected.due = 0;
    expected.in_flight = 1;
    expected.next_due_at_ms = Some(130_000);
    assert_eq!(queue(&mut store, 129_999), expected);
    expected.due = 1;
    expected.in_flight = 0;
    expected.retried = 1;
    assert_eq!(queue(&mut store, 130_000), expected);
    let live = store
        .claim_auth_notification_with_limit(
            "lab",
            &a,
            130_000,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    assert!(store.finish_auth_notification(stale, false).is_err());
    assert_eq!(queue(&mut store, 130_000).in_flight, 1);
    store.finish_auth_notification(live, false).unwrap();
    expected.max_attempts = 2;
    expected.due = 0;
    expected.waiting = 1;
    expected.next_due_at_ms = Some(140_000);
    assert_eq!(queue(&mut store, 139_999), expected);
    let disabled = store.security_status("lab", None, 140_000).unwrap().queue;
    assert_eq!((disabled.paused, disabled.next_due_at_ms), (2, None));
    let live = store
        .claim_auth_notification_with_limit(
            "lab",
            &a,
            140_000,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    store.finish_auth_notification(live, true).unwrap();
    assert_eq!(
        queue(&mut store, 140_001),
        NotificationQueue {
            total: 1,
            paused: 1,
            oldest_at_ms: Some(60_001),
            ..Default::default()
        }
    );
    assert_eq!(
        store
            .security_status("other", Some(&a), 140_001)
            .unwrap()
            .queue
            .due,
        1
    );
}

#[test]
fn archive_health_and_outage_transitions_commit_together_across_restarts() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut db = faults::client(&fixture);
    db.batch_execute("CREATE TRIGGER suppress BEFORE INSERT ON security_incidents FOR EACH ROW EXECUTE FUNCTION skip_write();").unwrap();
    assert!(store.record_archive_result("lab", 1, false).is_err());
    assert_eq!(
        store.security_status("lab", None, 1).unwrap().archive,
        Default::default()
    );
    db.batch_execute("DROP TRIGGER suppress ON security_incidents")
        .unwrap();
    store.record_archive_result("lab", 2, false).unwrap();
    drop(store);
    let mut store = PostgresSiteStore::from_client(fixture.client());
    store.record_archive_result("lab", 3, false).unwrap();
    let health = store.security_status("lab", None, 4).unwrap().archive;
    assert_eq!(
        (health.last_failure_at_ms, health.consecutive_failures),
        (Some(3), 2)
    );
    assert_eq!(
        store.security_status("other", None, 4).unwrap().archive,
        Default::default()
    );
    store.record_archive_result("lab", 4, true).unwrap();
    store.record_archive_result("lab", 5, true).unwrap();
    let health = store.security_status("lab", None, 5).unwrap().archive;
    assert_eq!(
        (
            health.last_failure_at_ms,
            health.last_success_at_ms,
            health.consecutive_failures
        ),
        (Some(3), Some(5), 0)
    );
    store.record_archive_result("lab", 6, false).unwrap();
    let events = store
        .security_incidents("lab", Some(AlertStatus::Open), None, 5)
        .unwrap()
        .items;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].recovered_at_ms, None);
    assert_eq!(
        (events[1].occurrences, events[1].recovered_at_ms),
        (2, Some(4))
    );
}

#[test]
fn policy_audit_uses_last_applied_snapshot_does_not_disclose_fingerprints_and_cannot_be_replaced() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let policy = PolicySummary {
        window_secs: 60,
        alert_threshold: 5,
        source_limit: 10,
        token_ttl_secs: 3600,
        session_ttl_secs: 600,
        trusted_proxy_count: 1,
        notifications_enabled: false,
        notification_timeout_secs: None,
        notification_max_attempts: None,
        high_ack_secs: None,
        warning_ack_secs: None,
        resolution_secs: None,
        escalation_notify: None,
        notification_authenticated: false,
        archive_interval_secs: None,
        archive_keep_last: None,
        archive_max_age_days: None,
    };
    let mut hashes = PolicyFingerprints {
        trusted_proxies: [1; 32],
        notification_url: [2; 32],
        notification_token_env: [3; 32],
        archive_directory: [4; 32],
    };
    let id = store
        .record_policy_with_destination("lab", 10, 1, Ok((&policy, &hashes)), None)
        .unwrap();
    let mut db = faults::client(&fixture);
    db.batch_execute("CREATE TRIGGER suppress BEFORE INSERT ON security_incidents FOR EACH ROW EXECUTE FUNCTION skip_write();").unwrap();
    assert!(
        store
            .record_policy_with_destination("lab", 11, 1, Err(PolicyRejection::InvalidConfig), None)
            .is_err()
    );
    db.batch_execute("DROP TRIGGER suppress ON security_incidents")
        .unwrap();
    let rejected = store
        .record_policy_with_destination("lab", 11, 1, Err(PolicyRejection::InvalidConfig), None)
        .unwrap();
    let event = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(
        (event.kind.as_str(), event.reference),
        ("policy_rejected", Some(rejected))
    );
    hashes.trusted_proxies = [5; 32];
    let next = PolicySummary {
        source_limit: 7,
        ..policy.clone()
    };
    store
        .record_policy_with_destination("other", 12, 1, Ok((&next, &hashes)), None)
        .unwrap();
    store
        .record_policy_with_destination("lab", 9, 2, Ok((&next, &hashes)), None)
        .unwrap();
    drop(store);
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let page = store.policy_audit("lab", None, 2).unwrap();
    assert_eq!(page.next_before_id, Some(rejected));
    assert!(
        !serde_json::to_string(&page)
            .unwrap()
            .contains("fingerprints")
    );
    assert_eq!(
        page.items[0].changed_fields,
        ["source_limit", "trusted_proxies"]
    );
    assert_eq!(page.items[0].before, Some(policy.clone()));
    assert_eq!(page.items[0].after, Some(next));
    assert_eq!(page.items[1].before, Some(policy));
    assert_eq!(page.items[1].after, None);
    let first = store.policy_audit("lab", page.next_before_id, 2).unwrap();
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].id, id);
    assert_eq!(first.items[0].before, None);
    for (cursor, limit) in [(Some(0), 2), (Some(u64::MAX), 2), (None, 0), (None, 201)] {
        assert!(store.policy_audit("lab", cursor, limit).is_err());
    }
    for sql in [
        "UPDATE security_policy_audit SET revision=5",
        "DELETE FROM security_policy_audit",
        "INSERT INTO security_policy_audit SELECT * FROM security_policy_audit",
    ] {
        assert!(db.batch_execute(sql).is_err());
    }
}
