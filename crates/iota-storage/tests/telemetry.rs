//! History, rule state and notification durability with caller-supplied clocks.
mod common;
#[path = "common/faults.rs"]
mod faults;
use iota_site::SiteHub;
use iota_storage::{
    PostgresSiteStore, SiteHealthAlert, StorageError,
    monitoring::{Condition, MetricRule},
    telemetry::HistoryQuery,
};

fn send(db: &mut PostgresSiteStore, hub: &mut SiteHub, time: u64, kind: &str, payload: &str) {
    db.ingest(
        "lab",
        hub,
        time,
        &format!("iota/v1/lab/fan/{kind}"),
        payload.as_bytes(),
    )
    .unwrap();
}
fn init(db: &mut PostgresSiteStore) -> SiteHub {
    let mut hub = SiteHub::new();
    send(
        db,
        &mut hub,
        1,
        "manifest",
        r#"{"revision":1,"points":{"rpm":{"type":"number","unit":"rpm","access":"r"},"power":{"type":"boolean","access":"r"}}}"#,
    );
    send(
        db,
        &mut hub,
        2,
        "availability",
        r#"{"boot_id":1,"online":true}"#,
    );
    hub
}
fn report(db: &mut PostgresSiteStore, hub: &mut SiteHub, at: u64, seq: u64, value: i32) {
    send(
        db,
        hub,
        at,
        "report",
        &format!(
            r#"{{"boot_id":1,"seq":{seq},"revision":1,"sampled_at_ms":{at},"values":{{"rpm":{value},"power":true}}}}"#
        ),
    );
}
fn policy() -> MetricRule {
    MetricRule {
        id: "rpm-high".into(),
        revision: 0,
        device_id: "fan".into(),
        point: "rpm".into(),
        threshold: 100.,
        recovery: 80.,
        condition: Condition::High,
        severity: "critical".into(),
        enabled: true,
        muted_until_ms: 0,
    }
}
#[test]
fn aggregates_remain_sample_weighted_and_split_on_gaps() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let mut hub = init(&mut db);
    report(&mut db, &mut hub, 3, 1, 100);
    send(
        &mut db,
        &mut hub,
        4,
        "availability",
        r#"{"boot_id":1,"online":true}"#,
    );
    report(&mut db, &mut hub, 4, 2, 110);
    report(&mut db, &mut hub, 6, 4, 30);
    report(&mut db, &mut hub, 7, 5, 4);
    send(
        &mut db,
        &mut hub,
        8,
        "availability",
        r#"{"boot_id":1,"online":false}"#,
    );
    send(
        &mut db,
        &mut hub,
        9,
        "availability",
        r#"{"boot_id":2,"online":true}"#,
    );
    send(
        &mut db,
        &mut hub,
        10,
        "report",
        r#"{"boot_id":2,"seq":1,"revision":1,"sampled_at_ms":10,"values":{"rpm":1,"power":false}}"#,
    );
    let q = HistoryQuery {
        site: "lab",
        device: "fan",
        point: "rpm",
        from: 3,
        to: 7,
        buckets: 1,
    };
    let h = db.history(q.clone()).unwrap();
    assert_eq!(
        (h.first, h.last, h.min, h.max, h.avg, h.count),
        (Some(100.), Some(30.), Some(30.), Some(110.), Some(80.), 3)
    );
    assert_eq!(h.series.len(), 2);
    assert_eq!(h.series[0].count, 2);
    assert_eq!(h.connections.len(), 1);
    assert_eq!(h.connections[0].at_ms, 2);
    let long = db
        .history(HistoryQuery {
            to: 11,
            point: "power",
            ..q.clone()
        })
        .unwrap();
    assert_eq!(long.series.len(), 3);
    assert_eq!(long.connections.len(), 3);
    assert_eq!(long.last, Some(0.));
    assert_eq!(
        db.history(HistoryQuery {
            site: "elsewhere",
            ..q.clone()
        })
        .unwrap()
        .count,
        0
    );
    assert!(
        db.history(HistoryQuery {
            buckets: 0,
            ..q.clone()
        })
        .is_err()
    );
    assert!(
        db.history(HistoryQuery {
            to: 32 * 86400000,
            ..q.clone()
        })
        .is_err()
    );
    assert!(
        db.history(HistoryQuery {
            point: "rpm/+",
            ..q
        })
        .is_err()
    );
}
#[test]
fn level_hysteresis_mute_expiry_and_replay() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let mut hub = init(&mut db);
    let mut rule = db.save_metric_rule("lab", policy(), 2).unwrap();
    assert!(matches!(
        db.save_metric_rule("lab", policy(), 3),
        Err(StorageError::AlertConflict)
    ));
    report(&mut db, &mut hub, 3, 1, 100);
    report(&mut db, &mut hub, 4, 2, 90);
    rule.muted_until_ms = 6;
    db.save_metric_rule("lab", rule, 4).unwrap();
    report(&mut db, &mut hub, 5, 3, 80);
    report(&mut db, &mut hub, 6, 4, 101);
    let saved = db.persisted("lab").unwrap();
    db.replace("lab", &saved).unwrap();
    let state = db.monitoring("lab", 0, 10, None).unwrap();
    let journal = state["events"].as_array().unwrap();
    assert_eq!(journal.len(), 3);
    assert_eq!(journal[0]["delivery"], "local");
    assert_eq!(journal[1]["code"], "recovered");
    assert_eq!(journal[1]["delivery"], "muted");
    assert_eq!(state["rules"][0]["active"], true);
    assert!(db.claim_metric("lab", 20).unwrap().is_none());
}
#[test]
fn silence_deadline_and_recovery_survive_restart() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    {
        let mut db = PostgresSiteStore::from_client(fixture.client());
        let mut hub = init(&mut db);
        db.save_metric_rule(
            "lab",
            MetricRule {
                condition: Condition::Offline,
                threshold: 5.,
                recovery: 0.,
                point: String::new(),
                ..policy()
            },
            2,
        )
        .unwrap();
        report(&mut db, &mut hub, 10, 1, 110);
        db.tick_metric_rules("lab", 5009).unwrap();
        assert_eq!(
            db.monitoring("lab", 0, 6000, None).unwrap()["rules"][0]["active"],
            false
        );
    }
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let mut hub = db.load("lab").unwrap();
    db.tick_metric_rules("lab", 5010).unwrap();
    db.tick_metric_rules("lab", 5011).unwrap();
    report(&mut db, &mut hub, 5012, 2, 100);
    let journal = db.monitoring("lab", 0, 6000, None).unwrap();
    assert_eq!(journal["events"].as_array().unwrap().len(), 2);
    assert_eq!(journal["events"][1]["received_at_ms"], 5010);
    assert_eq!(journal["events"][0]["code"], "recovered");
}
#[test]
fn receipt_dedup_and_expiring_destination_bound_leases() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let alert = SiteHealthAlert {
        site_id: "lab".into(),
        agent_id: "disk".into(),
        code: "disk_low".into(),
        occurred_at_ms: 20,
    };
    db.bind_metric_destination(Some("endpoint-one".into()));
    db.append_health_alert_at(&alert, Some(60)).unwrap();
    db.append_health_alert_at(&alert, Some(70)).unwrap();
    let events = db.monitoring("lab", 0, 100, None).unwrap();
    assert_eq!(events["events"].as_array().unwrap().len(), 1);
    assert_eq!(events["events"][0]["occurred_at_ms"], 20);
    assert_eq!(events["events"][0]["received_at_ms"], 60);
    let arrival = fixture.client().query_one(
        "SELECT occurred,received,payload->>'code' FROM alert_arrivals WHERE site='lab' AND agent='disk'",
        &[],
    ).unwrap();
    assert_eq!(arrival.get::<_, i64>(0), 20);
    assert_eq!(arrival.get::<_, i64>(1), 60);
    assert_eq!(arrival.get::<_, String>(2), "disk_low");
    let first = db.claim_metric("lab", 60).unwrap().unwrap();
    assert!(db.claim_metric("lab", 30059).unwrap().is_none());
    db.bind_metric_destination(Some("endpoint-two".into()));
    assert!(db.claim_metric("lab", 30060).unwrap().is_none());
    drop(db);
    let mut db = PostgresSiteStore::from_client(fixture.client());
    db.bind_metric_destination(Some("endpoint-one".into()));
    let second = db.claim_metric("lab", 30060).unwrap().unwrap();
    assert_eq!(first.body, second.body);
    assert!(db.finish_metric("lab", &first, true, 30061).is_err());
    db.finish_metric("lab", &second, false, 30061).unwrap();
    assert!(db.claim_metric("lab", 34060).unwrap().is_none());
    let third = db.claim_metric("lab", 34061).unwrap().unwrap();
    db.finish_metric("lab", &third, true, 34062).unwrap();
    assert!(db.claim_metric("lab", 100000).unwrap().is_none());
}

#[test]
fn deadline_precedes_reconnecting_report_even_when_timer_was_delayed() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let mut hub = init(&mut db);
    db.save_metric_rule(
        "lab",
        MetricRule {
            condition: Condition::Offline,
            threshold: 5.,
            recovery: 0.,
            point: String::new(),
            ..policy()
        },
        2,
    )
    .unwrap();
    report(&mut db, &mut hub, 5001, 1, 50);
    assert!(
        db.monitoring("lab", 0, 10002, None).unwrap()["events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    report(&mut db, &mut hub, 10001, 2, 50);
    db.tick_metric_rules("lab", 10001).unwrap();
    let events = db.monitoring("lab", 0, 10002, None).unwrap();
    assert_eq!(events["events"].as_array().unwrap().len(), 2);
    assert_eq!(events["events"][1]["code"], "triggered");
    assert_eq!(events["events"][1]["occurred_at_ms"], 10001);
    assert_eq!(events["events"][0]["code"], "recovered");
    report(&mut db, &mut hub, 16002, 3, 50);
    let events = db.monitoring("lab", 10002, 16003, None).unwrap();
    assert_eq!(events["events"][1]["occurred_at_ms"], 15001);
    assert_eq!(events["events"][1]["received_at_ms"], 16002);
    assert_eq!(events["events"][0]["code"], "recovered");
}

#[test]
fn suppressed_arrival_or_journal_insert_rolls_back_the_entire_receipt() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let mut sql = faults::client(&db);
    let alert = SiteHealthAlert {
        site_id: "lab".into(),
        agent_id: "disk".into(),
        code: "disk_recovered".into(),
        occurred_at_ms: 4,
    };
    for table in ["alert_arrivals", "metric_journal"] {
        sql.batch_execute(&format!(
            "CREATE TRIGGER suppress BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION skip_write()"
        )).unwrap();
        assert!(store.append_health_alert_at(&alert, Some(7)).is_err());
        assert!(store.list_health_alerts("lab").unwrap().is_empty());
        for table in ["alert_arrivals", "metric_journal"] {
            assert_eq!(
                sql.query_one(&format!("SELECT count(*) FROM {table}"), &[])
                    .unwrap()
                    .get::<_, i64>(0),
                0
            );
        }
        sql.batch_execute(&format!("DROP TRIGGER suppress ON {table}"))
            .unwrap();
    }
    store.append_health_alert_at(&alert, Some(8)).unwrap();
    let events = store.monitoring("lab", 0, 10, Some("disk")).unwrap();
    assert_eq!(events["events"][0]["severity"], "recovery");
    assert_eq!(events["events"][0]["received_at_ms"], 8);
}

#[test]
fn creating_a_rule_requires_revision_zero_and_only_one_writer_can_claim_it() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut first = PostgresSiteStore::from_client(db.client());
    let mut second = PostgresSiteStore::from_client(db.client());
    let mut stale = policy();
    stale.revision = 1;
    assert!(matches!(
        first.save_metric_rule("lab", stale, 0),
        Err(StorageError::AlertConflict)
    ));
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            barrier.wait();
            second.save_metric_rule("lab", policy(), 1)
        });
        barrier.wait();
        [
            first.save_metric_rule("lab", policy(), 1),
            worker.join().unwrap(),
        ]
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
