//! Environment-gated PostgreSQL core event, cursor and outbox checks.

mod common;

use iota_site::{SiteEventKind, SiteHub};
use iota_storage::{
    FlowCursor, FlowRunPathEntry, FlowRunRecord, FlowRunState, OutboxState, PostgresSiteStore,
};

const MANIFEST: &[u8] = br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
const REPORT: &[u8] =
    br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1000,"values":{"power":false,"rpm":0}}"#;

fn topic(site: &str, kind: &str) -> String {
    format!("iota/v1/{site}/fan-01/{kind}")
}

#[test]
fn postgres_core_event_outbox_cursor_and_run_paths() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let site = String::from("lab");

    let manifest_topic = topic(&site, "manifest");
    let availability_topic = topic(&site, "availability");
    let report_topic = topic(&site, "report");
    let command_topic = topic(&site, "command");
    let ack_topic = topic(&site, "ack");
    let mut hub = SiteHub::new();
    store
        .ingest(&site, &mut hub, 100, &manifest_topic, MANIFEST)
        .expect("manifest");
    store
        .ingest(
            &site,
            &mut hub,
            110,
            &availability_topic,
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(&site, &mut hub, 120, &report_topic, REPORT)
        .expect("report");
    let command = hub
        .ingest(
            130,
            &command_topic,
            br#"{"boot_id":8,"revision":1,"command_id":"pg-core-cmd","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");

    let cursor = FlowCursor {
        site_id: site.clone(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    let run = FlowRunRecord {
        site_id: site.clone(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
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
        command_ids: vec!["pg-core-cmd".into()],
    };
    store
        .commit_flow_checkpoint_with_run(&site, &cursor, &[command], Some(&run))
        .expect("atomic checkpoint");
    assert!(store.contains_site(&site).expect("site lookup"));
    assert_eq!(store.persisted(&site).expect("events").events.len(), 4);
    assert_eq!(
        store
            .outbox_item(&site, "pg-core-cmd")
            .expect("outbox")
            .unwrap()
            .state,
        OutboxState::Pending
    );
    assert_eq!(
        store
            .load_flow_cursor(&site, "cooling", 1, "run-1")
            .expect("cursor")
            .unwrap(),
        cursor
    );
    assert_eq!(
        store
            .load_flow_run(&site, "cooling", 1, "run-1")
            .expect("run")
            .unwrap(),
        run
    );
    assert_eq!(store.list_flow_runs(&site).expect("runs").len(), 1);

    let claimed = store.claim_pending(&site, 140, 1).expect("claim");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].attempts, 1);
    assert_eq!(claimed[0].state, OutboxState::Dispatching);
    assert!(
        store
            .release_dispatch(&site, "pg-core-cmd")
            .expect("release")
    );
    assert_eq!(
        store
            .outbox_item(&site, "pg-core-cmd")
            .expect("outbox")
            .unwrap()
            .state,
        OutboxState::Pending
    );
    let claimed = store.claim_pending(&site, 150, 1).expect("claim again");
    assert_eq!(claimed[0].attempts, 2);
    assert_eq!(store.recover_dispatching(&site).expect("recover"), 1);
    assert_eq!(
        store
            .outbox_item(&site, "pg-core-cmd")
            .expect("uncertain")
            .unwrap()
            .state,
        OutboxState::Uncertain
    );
    assert!(
        store
            .finish_dispatch(&site, "pg-core-cmd", OutboxState::Sent)
            .expect("finish")
    );

    store
        .ingest(
            &site,
            &mut hub,
            160,
            &ack_topic,
            br#"{"boot_id":8,"command_id":"pg-core-cmd","status":"applied","report_seq":1}"#,
        )
        .expect("ack persisted");
    assert_eq!(
        store
            .outbox_item(&site, "pg-core-cmd")
            .expect("sent")
            .unwrap()
            .state,
        OutboxState::Sent
    );
    assert_eq!(
        store
            .persisted(&site)
            .expect("events")
            .events
            .last()
            .unwrap()
            .kind,
        SiteEventKind::Ack
    );

    let mut regressed_cursor = cursor.clone();
    regressed_cursor.last_event_id = 3;
    assert!(store.save_flow_cursor(&regressed_cursor).is_err());
    let mut regressed_run = run.clone();
    regressed_run.last_event_id = 3;
    assert!(store.save_flow_run(&regressed_run).is_err());
}

#[test]
fn postgres_core_checkpoint_validation_is_atomic() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let site = String::from("lab");

    let bad_event = iota_site::SiteEvent {
        event_id: 2,
        received_at_ms: 100,
        kind: SiteEventKind::Report,
        topic: topic(&site, "report"),
        payload: REPORT.to_vec(),
    };
    let cursor = FlowCursor {
        site_id: site.clone(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-invalid".into(),
        last_event_id: 2,
        state: FlowRunState::Running,
    };
    assert!(
        store
            .commit_flow_checkpoint_with_run(&site, &cursor, &[bad_event], None)
            .is_err()
    );
    assert!(store.persisted(&site).expect("events").events.is_empty());
    assert!(
        store
            .outbox_item(&site, "missing")
            .expect("outbox")
            .is_none()
    );
}
