//! Runtime event bridge contract tests.

use iota_flow_graph::SimulationEvent;
use iota_scheduler::{BridgeError, RuntimeEventBridge};
use iota_site::{SiteEvent, SiteEventKind};

fn event(
    event_id: u64,
    received_at_ms: u64,
    kind: SiteEventKind,
    suffix: &str,
    payload: &[u8],
) -> SiteEvent {
    SiteEvent {
        event_id,
        received_at_ms,
        kind,
        topic: format!("iota/v1/lab/fan-01/{suffix}"),
        payload: payload.to_vec(),
    }
}

#[test]
fn report_is_expanded_after_manifest_and_keeps_committed_event_id() {
    let mut bridge = RuntimeEventBridge::new();
    bridge
        .ingest(
            &event(
                1,
                10,
                SiteEventKind::Manifest,
                "manifest",
                br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#,
            ),
        )
        .expect("manifest");
    let inputs = bridge
        .ingest(
            &event(
                2,
                20,
                SiteEventKind::Report,
                "report",
                br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":20,"values":{"power":false,"rpm":0}}"#,
            ),
        )
        .expect("report");
    assert_eq!(inputs.len(), 2);
    assert!(inputs.iter().all(|input| input.event_id == 2));
    assert!(matches!(
        inputs[0].event,
        SimulationEvent::PointReport { .. }
    ));
}

#[test]
fn report_before_manifest_is_rejected_without_partial_state() {
    let mut bridge = RuntimeEventBridge::new();
    let result = bridge.ingest(&event(
        1,
        10,
        SiteEventKind::Report,
        "report",
        br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":10,"values":{"rpm":0}}"#,
    ));
    assert!(matches!(result, Err(BridgeError::MissingManifest { .. })));
}

#[test]
fn ack_uses_explicit_command_node_mapping() {
    let mut bridge = RuntimeEventBridge::new();
    bridge
        .remember_command_event(
            &event(
                1,
                10,
                SiteEventKind::Command,
                "command",
                br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1000}"#,
            ),
            "start",
        )
        .expect("command");
    let inputs = bridge
        .ingest(&event(
            2,
            20,
            SiteEventKind::Ack,
            "ack",
            br#"{"boot_id":8,"command_id":"cmd-1","status":"applied","report_seq":2}"#,
        ))
        .expect("ack");
    assert!(matches!(
        inputs[0].event,
        SimulationEvent::CommandApplied { applied: true, .. }
    ));
}
