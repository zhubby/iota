//! Notification delivery rounds, restart recovery and manual-release invariants.
use crate::{common, faults};
use iota_storage::{AuthPolicy, IncidentSeverity, PostgresSiteStore, StorageError};
use std::{
    sync::{Arc, Barrier},
    thread,
};

fn seed(db: &mut PostgresSiteStore, site: &str, at: u64, dest: &str) {
    db.record_peer_failure_with_notification(
        site,
        None,
        at,
        AuthPolicy {
            alert_threshold: 1,
            ..Default::default()
        },
        Some(dest),
    )
    .unwrap();
}

#[test]
fn automatic_budget_is_finite_and_a_new_round_has_its_own_backoff() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let target = "a".repeat(64);
    seed(&mut db, "lab", 1, &target);
    for limit in [0, 101] {
        assert!(
            db.claim_auth_notification_with_limit("lab", &target, 1, limit)
                .is_err()
        );
    }
    for at in [1, 5001, 15001, 35001, 75001] {
        let job = db
            .claim_auth_notification_with_limit(
                "lab",
                &target,
                at,
                iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS,
            )
            .unwrap()
            .unwrap();
        assert_eq!(job.is_final_attempt(), at == 75001);
        db.finish_auth_notification(job, false).unwrap();
    }
    let held = db
        .security_status("lab", Some(&target), 80001)
        .unwrap()
        .queue;
    assert_eq!(
        (held.total, held.dead_letters, held.max_attempts),
        (1, 1, 5)
    );
    assert_eq!(
        (
            held.due,
            held.waiting,
            held.in_flight,
            held.retried,
            held.paused,
            held.next_due_at_ms
        ),
        (0, 0, 0, 0, 0, None)
    );
    assert!(
        db.claim_auth_notification_with_limit(
            "lab",
            &target,
            10_000_000,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
        )
        .unwrap()
        .is_none()
    );
    let first = db
        .notification_dead_letters("lab", Some(&target), None, 10)
        .unwrap()
        .items
        .remove(0);
    assert!(first.retryable);
    assert_eq!(
        (first.attempts, first.reason.as_str()),
        (5, "delivery_failed")
    );
    let incident = db
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(
        (incident.id, incident.occurrences, incident.severity),
        (first.incident_id, 5, IncidentSeverity::Critical)
    );
    let receipt = db
        .retry_notification("lab", first.id, Some(&target), "again", "ops", 80001)
        .unwrap();
    let job = db
        .claim_auth_notification_with_limit("lab", &target, 80001, 2)
        .unwrap()
        .unwrap();
    assert!(!job.is_final_attempt());
    db.finish_auth_notification(job, false).unwrap();
    let waiting = db
        .security_status("lab", Some(&target), 80001)
        .unwrap()
        .queue;
    assert_eq!(
        (
            waiting.next_due_at_ms,
            waiting.waiting,
            waiting.max_attempts
        ),
        (Some(85001), 1, 6)
    );
    let job = db
        .claim_auth_notification_with_limit("lab", &target, 85001, 2)
        .unwrap()
        .unwrap();
    assert!(job.is_final_attempt());
    db.finish_auth_notification(job, false).unwrap();
    let second = db
        .notification_dead_letters("lab", Some(&target), None, 10)
        .unwrap()
        .items
        .remove(0);
    assert!(second.id > first.id);
    assert_eq!(second.attempts, 7);
    assert_eq!(second.incident_id, first.incident_id);
    assert_eq!(
        db.retry_notification("lab", first.id, None, "again", "ops", 90001)
            .unwrap(),
        receipt
    );
    for (id, key, actor) in [
        (first.id, "again", "other"),
        (first.id, "different", "ops"),
        (second.id, "again", "ops"),
    ] {
        assert!(matches!(
            db.retry_notification("lab", id, Some(&target), key, actor, 90002),
            Err(StorageError::AlertConflict)
        ));
    }
    assert!(
        db.claim_auth_notification_with_limit(
            "lab",
            &target,
            90003,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn manual_retry_after_clock_rollback_cannot_predate_the_notification() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let dest = "d".repeat(64);
    seed(&mut db, "lab", 1000, &dest);
    let job = db
        .claim_auth_notification_with_limit("lab", &dest, 1000, 1)
        .unwrap()
        .unwrap();
    db.finish_auth_notification(job, false).unwrap();
    let id = db
        .notification_dead_letters("lab", Some(&dest), None, 1)
        .unwrap()
        .items[0]
        .id;
    db.retry_notification("lab", id, Some(&dest), "retry", "ops", 1)
        .unwrap();
    assert!(
        db.claim_auth_notification_with_limit(
            "lab",
            &dest,
            999,
            iota_storage::DEFAULT_NOTIFICATION_ATTEMPTS
        )
        .unwrap()
        .is_none()
    );
    let job = db
        .claim_auth_notification_with_limit("lab", &dest, 1000, 1)
        .unwrap()
        .unwrap();
    db.finish_auth_notification(job, false).unwrap();
    let page = db
        .notification_dead_letters("lab", Some(&dest), None, 1)
        .unwrap();
    assert!(page.items[0].id > id);
    assert_eq!(page.items[0].dead_at_ms, 1000);
}

#[test]
fn abandoned_final_lease_is_held_at_its_deadline_and_old_worker_cannot_settle_after_requeue() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let dest = "b".repeat(64);
    seed(&mut db, "lab", 10, &dest);
    let stale = db
        .claim_auth_notification_with_limit("lab", &dest, 10, 1)
        .unwrap()
        .unwrap();
    drop(db);
    let mut db = PostgresSiteStore::from_client(fixture.client());
    assert_eq!(db.expire_notification_leases("lab", 60009).unwrap(), 0);
    assert_eq!(db.expire_notification_leases("other", 60010).unwrap(), 0);
    let pending = db.security_status("lab", Some(&dest), 60010).unwrap().queue;
    assert_eq!(
        (pending.total, pending.in_flight, pending.dead_letters),
        (1, 1, 0)
    );
    assert_eq!(
        (pending.due, pending.retried, pending.next_due_at_ms),
        (0, 0, None)
    );
    assert!(
        db.claim_auth_notification_with_limit("lab", &dest, 60010, 20)
            .unwrap()
            .is_none()
    );
    assert_eq!(db.expire_notification_leases("lab", 60011).unwrap(), 0);
    let letter = db
        .notification_dead_letters("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert!(!letter.retryable);
    assert_eq!(
        (letter.reason.as_str(), letter.dead_at_ms),
        ("lease_expired", 60010)
    );
    assert_eq!(
        db.security_status("lab", None, 60012).unwrap().queue.paused,
        0
    );
    for target in [None, Some("wrong")] {
        assert!(matches!(
            db.retry_notification("lab", letter.id, target, "release", "ops", 60013),
            Err(StorageError::AlertConflict)
        ));
    }
    assert!(matches!(
        db.retry_notification("other", letter.id, Some(&dest), "release", "ops", 60013),
        Err(StorageError::HealthAlertNotFound)
    ));
    let receipt = db
        .retry_notification("lab", letter.id, Some(&dest), "release", "ops", 60014)
        .unwrap();
    let current = db
        .claim_auth_notification_with_limit("lab", &dest, 60014, 1)
        .unwrap()
        .unwrap();
    assert!(db.finish_auth_notification(stale, false).is_err());
    db.finish_auth_notification(current, true).unwrap();
    drop(db);
    let mut db = PostgresSiteStore::from_client(fixture.client());
    assert_eq!(
        db.retry_notification("lab", letter.id, None, "release", "ops", 1)
            .unwrap(),
        receipt
    );
    assert_eq!(
        db.security_status("lab", None, 60015).unwrap().queue.total,
        0
    );
    let event = db
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(
        (event.recovered_at_ms, event.revision, event.occurrences),
        (Some(60014), 0, 1)
    );
}

#[test]
fn dead_letter_and_release_transactions_fail_closed_and_concurrent_operators_cannot_both_win() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let mut conn = faults::client(&fixture);
    let dest = "c".repeat(64);
    seed(&mut db, "lab", 5, &dest);
    conn.batch_execute("CREATE TRIGGER reject_hold BEFORE INSERT ON notification_dead_letters FOR EACH ROW EXECUTE FUNCTION skip_write();").unwrap();
    let job = db
        .claim_auth_notification_with_limit("lab", &dest, 5, 1)
        .unwrap()
        .unwrap();
    assert!(db.finish_auth_notification(job, false).is_err());
    assert_eq!(
        db.security_status("lab", Some(&dest), 6)
            .unwrap()
            .queue
            .in_flight,
        1
    );
    assert_eq!(
        db.security_incidents("lab", None, None, 5)
            .unwrap()
            .items
            .len(),
        1
    );
    conn.batch_execute("DROP TRIGGER reject_hold ON notification_dead_letters;
        CREATE TRIGGER reject_retry BEFORE INSERT ON notification_retries FOR EACH ROW EXECUTE FUNCTION skip_write();").unwrap();
    assert_eq!(db.expire_notification_leases("lab", 60005).unwrap(), 1);
    let held = db
        .notification_dead_letters("lab", Some(&dest), None, 1)
        .unwrap()
        .items
        .remove(0);
    assert!(
        db.retry_notification("lab", held.id, Some(&dest), "early", "ops", 60006)
            .is_err()
    );
    assert_eq!(
        db.security_status("lab", Some(&dest), 60007)
            .unwrap()
            .queue
            .dead_letters,
        1
    );
    conn.batch_execute("DROP TRIGGER reject_retry ON notification_retries")
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let workers = ["one", "two"].map(|actor| {
        let mut db = PostgresSiteStore::from_client(fixture.client());
        let dest = dest.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            barrier.wait();
            db.retry_notification("lab", held.id, Some(&dest), actor, actor, 60008)
        })
    });
    let replies = workers.map(|w| w.join().unwrap());
    assert_eq!(replies.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        replies
            .iter()
            .filter(|r| matches!(r, Err(StorageError::AlertConflict)))
            .count(),
        1
    );
    for table in ["notification_dead_letters", "notification_retries"] {
        for sql in [
            format!("DELETE FROM {table}"),
            format!("UPDATE {table} SET site_id=site_id"),
            format!("INSERT INTO {table} SELECT * FROM {table}"),
        ] {
            assert!(conn.batch_execute(&sql).is_err());
        }
    }
}
