//! Backend-neutral storage contract tests.

mod common;
use iota_site::{SiteEventKind, SiteHub};
use iota_storage::{
    FlowCursor, FlowRunPathEntry, FlowRunRecord, FlowRunState, OutboxState,
    PostgresSiteStoreHandle, SiteHealthAlert, SiteStore,
};
const MANIFEST_TOPIC: &str = "iota/v1/lab/fan-01/manifest";
const AVAILABILITY_TOPIC: &str = "iota/v1/lab/fan-01/availability";
const REPORT_TOPIC: &str = "iota/v1/lab/fan-01/report";
const COMMAND_TOPIC: &str = "iota/v1/lab/fan-01/command";
const MANIFEST: &[u8] =
    br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;

fn report() -> &'static [u8] {
    br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1000,"values":{"power":false,"rpm":0}}"#
}

fn checkpoint(store: &mut dyn SiteStore) {
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, MANIFEST_TOPIC, MANIFEST)
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            AVAILABILITY_TOPIC,
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest("lab", &mut hub, 120, REPORT_TOPIC, report())
        .expect("report");
    let command = hub
        .ingest(
            130,
            COMMAND_TOPIC,
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-contract","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-contract".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    let run = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-contract".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: Some(3),
        started_at_ms: 120,
        path: vec![FlowRunPathEntry {
            at_ms: 120,
            node_id: "hot".into(),
            port: "fire".into(),
            reason: "threshold".into(),
        }],
        command_ids: vec!["cmd-contract".into()],
    };
    store
        .commit_flow_checkpoint_with_run("lab", &cursor, &[command], Some(&run))
        .expect("atomic checkpoint");
    assert_eq!(store.persisted("lab").expect("events").events.len(), 4);
    assert_eq!(
        store
            .outbox_item("lab", "cmd-contract")
            .expect("outbox")
            .expect("command")
            .state,
        OutboxState::Pending
    );
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-contract")
            .expect("cursor")
            .expect("saved"),
        cursor
    );
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-contract")
            .expect("run")
            .expect("saved"),
        run
    );
}

#[test]
fn postgres_handle_satisfies_the_backend_neutral_contract() {
    fn assert_store<T: SiteStore>() {}
    assert_store::<PostgresSiteStoreHandle>();
}

#[test]
fn postgres_handle_persists_alerts_and_checkpoints() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    let mut store = PostgresSiteStoreHandle::connect(&fixture.config()).unwrap();
    let contract: &mut dyn SiteStore = &mut store;
    let alert = SiteHealthAlert {
        site_id: "lab".into(),
        agent_id: "host-01".into(),
        code: "disk_low".into(),
        occurred_at_ms: 7,
    };
    contract.append_health_alert(&alert).expect("alert");
    assert_eq!(
        contract.list_health_alerts("lab").expect("alerts"),
        vec![alert]
    );
    checkpoint(contract);
}

#[test]
fn contract_keeps_event_checkpoint_components_atomic_on_validation_failure() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    let mut store = PostgresSiteStoreHandle::connect(&fixture.config()).unwrap();
    let contract: &mut dyn SiteStore = &mut store;
    let mut hub = SiteHub::new();
    contract
        .ingest("lab", &mut hub, 100, MANIFEST_TOPIC, MANIFEST)
        .expect("manifest");
    let command = iota_site::SiteEvent {
        event_id: 3,
        received_at_ms: 120,
        kind: SiteEventKind::Command,
        topic: COMMAND_TOPIC.into(),
        payload: br#"{"boot_id":8,"revision":1,"command_id":"cmd-invalid","point":"power","value":true,"expires_at_ms":5000}"#.to_vec(),
    };
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-invalid".into(),
        last_event_id: 3,
        state: FlowRunState::Running,
    };
    assert!(
        contract
            .commit_flow_checkpoint_with_run("lab", &cursor, &[command], None)
            .is_err()
    );
    assert_eq!(contract.persisted("lab").expect("events").events.len(), 1);
    assert!(
        contract
            .outbox_item("lab", "cmd-invalid")
            .expect("outbox")
            .is_none()
    );
}
