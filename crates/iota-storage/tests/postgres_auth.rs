//! Environment-gated PostgreSQL authentication-window contract checks.

mod common;

use std::net::IpAddr;

use common::TestDb;
use iota_storage::{AuthPolicy, PostgresSiteStore, TimescaleDbStore};

#[test]
fn postgres_auth_windows_preserve_source_limit_and_site_scope() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let site = "lab";
    let other = "other";
    let peer: IpAddr = "192.0.2.10".parse().unwrap();
    let policy = AuthPolicy {
        window_secs: 60,
        alert_threshold: 2,
        source_limit: 2,
    };

    store
        .record_peer_failure(site, Some(peer), 1_000, policy)
        .unwrap();
    assert_eq!(
        store
            .auth_retry_after(site, Some(peer), 1_001, policy)
            .unwrap(),
        None
    );
    store
        .record_peer_failure_with_notification(site, Some(peer), 2_000, policy, None)
        .unwrap();
    assert_eq!(
        store
            .auth_retry_after(site, Some(peer), 2_001, policy)
            .unwrap(),
        Some(59)
    );
    let alerts = store.auth_alerts(site).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].failures, 2);
    assert_eq!(alerts[0].sources[0].source, peer);
    assert!(store.auth_alerts(other).unwrap().is_empty());
}

#[test]
fn startup_repairs_v1_queue_keys_without_releasing_leases_or_dead_letters() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut sql = db.client();
    // The early v1 queue used first_at_ms for all jobs and left auth_start unset.
    sql.batch_execute(
        "DROP INDEX auth_notifications_window;
         ALTER TABLE http_auth_notifications ADD UNIQUE(site_id, first_at_ms);
         INSERT INTO http_auth_history VALUES
           ('lab',10,20,2,60,2,'[]',2), ('lab',70000,70000,1,30,1,'[]',1);
         INSERT INTO security_incidents
           (id,site_id,kind,reference,first_at_ms,last_at_ms,occurrences)
           VALUES (40,'lab','notification_failure',10,20,20,1);
         INSERT INTO notification_dead_letters
           (id,site_id,incident_id,first_at_ms,triggered_at_ms,dead_at_ms,attempts,reason)
           VALUES (50,'lab',40,10,20,20,1,'delivery_failed');
         INSERT INTO http_auth_notifications
           (id,site_id,first_at_ms,destination,triggered_at_ms,due_at_ms,attempts,round_start,
            leased,dead_letter_id,incident_id)
           VALUES (60,'lab',10,repeat('a',64),20,20,1,0,false,50,40),
                  (61,'lab',70000,repeat('a',64),70000,130000,3,2,true,NULL,NULL);",
    )
    .unwrap();
    TimescaleDbStore::connect_existing(&db.config()).unwrap();
    assert_eq!(
        sql.query_one("SELECT count(auth_start) FROM http_auth_notifications", &[])
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    db.init();
    db.init();
    let dest = "a".repeat(64);
    let mut store = PostgresSiteStore::from_client(db.client());
    let queue = store
        .security_status("lab", Some(&dest), 129999)
        .unwrap()
        .queue;
    assert_eq!(
        (queue.total, queue.in_flight, queue.dead_letters),
        (2, 1, 1)
    );
    assert!(
        store
            .claim_auth_notification_with_limit("lab", &dest, 129999, 3)
            .unwrap()
            .is_none()
    );
    let job = store
        .claim_auth_notification_with_limit("lab", &dest, 130000, 3)
        .unwrap()
        .unwrap();
    assert_eq!(
        (job.first_at_ms, job.window_secs, job.alert_threshold),
        (70000, 30, 1)
    );
    assert!(!job.is_final_attempt());
    let row = sql
        .query_one(
            "SELECT attempts,round_start FROM http_auth_notifications WHERE id=61 AND leased",
            &[],
        )
        .unwrap();
    assert_eq!((row.get::<_, i64>(0), row.get::<_, i64>(1)), (4, 2));
    store.finish_auth_notification(job, true).unwrap();
    let retry = store
        .retry_notification("lab", 50, Some(&dest), "release", "ops", 130001)
        .unwrap();
    assert_eq!(retry.incident_id, 40);
    let held = store
        .claim_auth_notification_with_limit("lab", &dest, 130001, 3)
        .unwrap()
        .unwrap();
    assert!(held.escalation().is_none());
    assert_eq!(
        (held.first_at_ms, held.window_secs, held.alert_threshold),
        (10, 60, 2)
    );
    // Both escalation stages can now coexist with that authentication job.
    sql.batch_execute(
        "INSERT INTO http_auth_notifications
            (site_id,first_at_ms,destination,triggered_at_ms,due_at_ms,incident_id,escalation_stage)
         VALUES ('lab',10,repeat('a',64),1100,1100,40,'ack'),
                ('lab',10,repeat('a',64),2100,2100,40,'resolution')",
    )
    .unwrap();
}

#[test]
fn concurrent_failures_enqueue_once_and_suppressed_writes_roll_back_the_window() {
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut sql = db.client();
    let mut first = PostgresSiteStore::from_client(db.client());
    let mut second = PostgresSiteStore::from_client(db.client());
    let dest = "b".repeat(64);
    let policy = AuthPolicy {
        alert_threshold: 1,
        source_limit: 2,
        ..Default::default()
    };
    let record = |store: &mut PostgresSiteStore| {
        store.record_peer_failure_with_notification("lab", None, 1000, policy, Some(&dest))
    };
    sql.batch_execute(
        "CREATE FUNCTION suppress() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
         CREATE TRIGGER skip BEFORE INSERT ON http_auth_notifications
           FOR EACH ROW EXECUTE FUNCTION suppress()",
    ).unwrap();
    assert!(record(&mut first).is_err());
    for table in [
        "http_auth_limits",
        "http_auth_history",
        "security_incidents",
        "http_auth_notifications",
    ] {
        assert_eq!(
            sql.query_one(&format!("SELECT count(*) FROM {table}"), &[])
                .unwrap()
                .get::<_, i64>(0),
            0,
            "{table}"
        );
    }
    sql.batch_execute("DROP TRIGGER skip ON http_auth_notifications")
        .unwrap();
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            barrier.wait();
            record(&mut second).unwrap();
        });
        barrier.wait();
        record(&mut first).unwrap();
        worker.join().unwrap();
    });
    assert_eq!(
        first.auth_retry_after("lab", None, 1000, policy).unwrap(),
        Some(60)
    );
    assert_eq!(first.auth_alerts("lab").unwrap()[0].failures, 2);
    let incidents = first
        .security_incidents("lab", None, None, 10)
        .unwrap()
        .items;
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].kind, "auth_failure");
    assert_eq!(incidents[0].occurrences, 2);
    let queue = first
        .security_status("lab", Some(&dest), 1000)
        .unwrap()
        .queue;
    assert_eq!((queue.total, queue.due), (1, 1));
}
