#![allow(missing_docs)]

use iota_bridge::{BridgeError, home_assistant_entities, node_red_event, node_red_events};
use iota_site::{SiteEventKind, SiteHub};

const MANIFEST: &[u8] = br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;

fn site() -> iota_site::PersistedSite {
    let mut hub = SiteHub::new();
    hub.ingest(100, "iota/v1/lab/fan-01/manifest", MANIFEST)
        .expect("manifest");
    hub.ingest(
        110,
        "iota/v1/lab/fan-01/availability",
        br#"{"boot_id":8,"online":true}"#,
    )
    .expect("availability");
    hub.ingest(
        120,
        "iota/v1/lab/fan-01/report",
        br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1,"values":{"power":false,"rpm":0}}"#,
    )
    .expect("report");
    hub.persisted()
}

#[test]
fn home_assistant_projection_has_stable_read_only_entities() {
    let hub = SiteHub::restore(site()).expect("restore");
    let snapshot = hub.snapshot();
    let entities = home_assistant_entities(&snapshot);
    assert_eq!(entities.len(), 2);
    assert_eq!(entities[0].unique_id, "lab:fan-01:power");
    assert_eq!(entities[0].state_topic, "iota/v1/lab/fan-01/report");
    assert!(entities[0].read_only);
    let json = serde_json::to_value(&entities[0]).expect("json");
    assert!(json.get("command_topic").is_none());
    assert!(json.get("write").is_none());
}

#[test]
fn node_red_projection_exports_telemetry_and_rejects_command_events() {
    let persisted = site();
    let events = node_red_events("lab", &persisted).expect("events");
    assert_eq!(events.len(), 3);
    assert!(
        events
            .iter()
            .all(|event| event.kind != SiteEventKind::Command)
    );

    let command = iota_site::SiteEvent {
        event_id: 4,
        received_at_ms: 130,
        kind: SiteEventKind::Command,
        topic: "iota/v1/lab/fan-01/command".into(),
        payload: br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#.to_vec(),
    };
    assert_eq!(
        node_red_event("lab", &command),
        Err(BridgeError::WriteEvent)
    );
    assert_eq!(
        node_red_event("other", &persisted.events[0]),
        Err(BridgeError::SiteMismatch)
    );
}
