//! Environment-gated PostgreSQL online-state and telemetry history checks.

mod common;

use iota_site::SiteHub;
use iota_storage::{PostgresSiteStore, StorageError, telemetry::HistoryQuery};

fn topic(site: &str, kind: &str) -> String {
    format!("iota/v1/{site}/fan/{kind}")
}

fn send(
    store: &mut PostgresSiteStore,
    hub: &mut SiteHub,
    site: &str,
    at: u64,
    kind: &str,
    body: &[u8],
) {
    store
        .ingest(site, hub, at, &topic(site, kind), body)
        .expect("persist protocol event");
}

#[test]
fn postgres_history_preserves_event_log_telemetry_boundaries() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let site = String::from("lab");

    let mut hub = SiteHub::new();
    send(
        &mut store,
        &mut hub,
        &site,
        1,
        "manifest",
        br#"{"revision":1,"points":{"rpm":{"type":"number","unit":"rpm","access":"r"},"power":{"type":"boolean","access":"r"}}}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        2,
        "availability",
        br#"{"boot_id":1,"online":true}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        3,
        "report",
        br#"{"boot_id":1,"seq":1,"revision":1,"sampled_at_ms":3,"values":{"rpm":100,"power":true}}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        4,
        "availability",
        br#"{"boot_id":1,"online":true}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        4,
        "report",
        br#"{"boot_id":1,"seq":2,"revision":1,"sampled_at_ms":4,"values":{"rpm":110,"power":true}}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        6,
        "report",
        br#"{"boot_id":1,"seq":4,"revision":1,"sampled_at_ms":6,"values":{"rpm":30,"power":true}}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        7,
        "report",
        br#"{"boot_id":1,"seq":5,"revision":1,"sampled_at_ms":7,"values":{"rpm":4,"power":true}}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        8,
        "availability",
        br#"{"boot_id":1,"online":false}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        9,
        "availability",
        br#"{"boot_id":2,"online":true}"#,
    );
    send(
        &mut store,
        &mut hub,
        &site,
        10,
        "report",
        br#"{"boot_id":2,"seq":1,"revision":1,"sampled_at_ms":10,"values":{"rpm":1,"power":false}}"#,
    );

    let query = HistoryQuery {
        site: &site,
        device: "fan",
        point: "rpm",
        from: 3,
        to: 7,
        buckets: 1,
    };
    let history = store.history(query.clone()).expect("read history");
    assert_eq!(history.count, 3);
    assert_eq!(history.first, Some(100.0));
    assert_eq!(history.last, Some(30.0));
    assert_eq!(history.min, Some(30.0));
    assert_eq!(history.max, Some(110.0));
    assert_eq!(history.avg, Some(80.0));
    assert_eq!(history.series.len(), 2);
    assert_eq!(history.connections.len(), 1);
    assert_eq!(history.connections[0].at_ms, 2);

    let power = store
        .history(HistoryQuery {
            point: "power",
            to: 11,
            ..query
        })
        .expect("read boolean history");
    assert_eq!(power.series.len(), 3);
    assert_eq!(power.connections.len(), 3);
    assert_eq!(power.last, Some(0.0));
}

#[test]
fn postgres_confirmed_devices_are_site_scoped_and_boundary_checked() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let site = String::from("lab");

    let mut hub = SiteHub::new();
    send(
        &mut store,
        &mut hub,
        &site,
        1,
        "manifest",
        br#"{"revision":1,"points":{"rpm":{"type":"number","unit":"rpm","access":"r"}}}"#,
    );

    store
        .confirm_device(&site, "fan", 1, "operator", 10, 1)
        .expect("confirm current device");
    assert_eq!(
        store.confirmed_devices(&site).expect("read confirmations")["fan"],
        1
    );
    assert!(
        store
            .confirmed_devices("other-site")
            .expect("read other site")
            .is_empty()
    );
    assert!(matches!(
        store.confirm_device(&site, "fan", 2, "", 11, 1),
        Err(StorageError::PublishedRevisionConflict)
    ));
    assert!(matches!(
        store.confirm_device(&site, "fan", 2, "operator", 12, 0),
        Err(StorageError::PublishedRevisionConflict)
    ));
    assert_eq!(
        store.confirmed_devices(&site).expect("read confirmations")["fan"],
        1
    );
}
