//! Deterministic scheduler cursor contract tests.

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use iota_flow_graph::{FlowDefinition, PointBinding, PointCatalog, SimulationEvent, ValueKind};
use iota_scheduler::{
    OnlineScheduler, OnlineSchedulerError, ScheduledEvent, SchedulerError, action_to_command_event,
    replay_from_cursor,
};
use iota_site_service::SiteService;
use iota_storage::{FlowCursor, FlowRunState};
use serde_json::json;
use std::collections::BTreeMap;

const FLOW: &str = r#"
{
  "schema_version": 1,
  "site_id": "lab",
  "flow_id": "cooling",
  "revision": 1,
  "mode": "single",
  "nodes": [
    {"id":"temp","kind":"sample","point":"sensor-01/temperature","unit":"°C"},
    {"id":"hot","kind":"threshold","above":35,"reset_below":30,"hold_ms":1000,"max_gap_ms":15000},
    {"id":"start","kind":"set","point":"fan-01/power","value":true,"timeout_ms":5000},
    {"id":"spin","kind":"verify","point":"fan-01/rpm","unit":"rpm","op":"ge","value":600},
    {"id":"done","kind":"end","result":"confirmed"},
    {"id":"alarm","kind":"alert","code":"cooling_unconfirmed"}
  ],
  "edges": [
    ["temp.sample","hot.in"],
    ["hot.fire","start.in"],
    ["start.confirmed","spin.in"],
    ["start.failed","alarm.in"],
    ["start.timeout","alarm.in"],
    ["spin.ok","done.in"],
    ["spin.timeout","alarm.in"]
  ]
}
"#;

fn flow() -> FlowDefinition {
    serde_json::from_str(FLOW).expect("flow")
}

fn catalog() -> PointCatalog {
    let mut catalog = PointCatalog::new();
    catalog.insert(
        "sensor-01/temperature",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("°C".into()),
            writable: false,
            range: None,
        },
    );
    catalog.insert(
        "fan-01/power",
        PointBinding {
            kind: ValueKind::Boolean,
            unit: None,
            writable: true,
            range: None,
        },
    );
    catalog.insert(
        "fan-01/rpm",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("rpm".into()),
            writable: false,
            range: None,
        },
    );
    catalog
}

fn cursor(last_event_id: u64) -> FlowCursor {
    FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id,
        state: FlowRunState::Running,
    }
}

fn events() -> Vec<ScheduledEvent> {
    vec![
        ScheduledEvent {
            event_id: 1,
            event: SimulationEvent::PointReport {
                boot_id: 1,
                at_ms: 0,
                point: "sensor-01/temperature".into(),
                value: json!(36.0),
                seq: 1,
            },
        },
        ScheduledEvent {
            event_id: 2,
            event: SimulationEvent::PointReport {
                boot_id: 1,
                at_ms: 1000,
                point: "sensor-01/temperature".into(),
                value: json!(36.0),
                seq: 2,
            },
        },
    ]
}

fn online_events() -> Vec<ScheduledEvent> {
    vec![
        ScheduledEvent {
            event_id: 3,
            event: SimulationEvent::PointReport {
                boot_id: 8,
                at_ms: 0,
                point: "fan-01/power".into(),
                value: json!(false),
                seq: 1,
            },
        },
        ScheduledEvent {
            event_id: 5,
            event: SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 0,
                point: "sensor-01/temperature".into(),
                value: json!(36.0),
                seq: 1,
            },
        },
        ScheduledEvent {
            event_id: 6,
            event: SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 1000,
                point: "sensor-01/temperature".into(),
                value: json!(36.0),
                seq: 2,
            },
        },
    ]
}

fn online_service(db: &common::TestDb) -> SiteService {
    let mut service = SiteService::open_timescaledb(&db.url, "lab").expect("service");
    service
        .ingest(
            0,
            "iota/v1/lab/fan-01/manifest",
            br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#,
        )
        .expect("fan manifest");
    service
        .ingest(
            0,
            "iota/v1/lab/fan-01/availability",
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("fan availability");
    service
        .ingest(
            0,
            "iota/v1/lab/fan-01/report",
            br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1,"values":{"power":false,"rpm":0}}"#,
        )
        .expect("fan report");
    service
        .ingest(
            0,
            "iota/v1/lab/sensor-01/manifest",
            br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#,
        )
        .expect("sensor manifest");
    service
        .ingest(
            0,
            "iota/v1/lab/sensor-01/availability",
            br#"{"boot_id":2,"online":true}"#,
        )
        .expect("sensor availability");
    service
        .ingest(
            0,
            "iota/v1/lab/sensor-01/report",
            br#"{"boot_id":2,"seq":1,"revision":1,"sampled_at_ms":1,"values":{"temperature":36}}"#,
        )
        .expect("sensor report 1");
    service
        .ingest(
            1000,
            "iota/v1/lab/sensor-01/report",
            br#"{"boot_id":2,"seq":2,"revision":1,"sampled_at_ms":1001,"values":{"temperature":36}}"#,
        )
        .expect("sensor report 2");
    service
}

#[test]
fn replay_selects_only_actions_after_cursor_and_advances_state() {
    let result = replay_from_cursor(&flow(), &catalog(), &events(), &cursor(1)).expect("replay");
    assert_eq!(result.report.actions.len(), 1);
    assert_eq!(result.report.actions[0].source_event_index, 1);
    assert_eq!(result.new_actions.len(), 1);
    assert_eq!(result.new_actions[0].point, "fan-01/power");
    assert_eq!(result.next_cursor.last_event_id, 2);
    assert_eq!(result.next_cursor.state, FlowRunState::Running);
}

#[test]
fn replay_rejects_cursor_identity_and_event_rewind() {
    let mut wrong = cursor(0);
    wrong.flow_id = "other".into();
    assert_eq!(
        replay_from_cursor(&flow(), &catalog(), &events(), &wrong),
        Err(SchedulerError::CursorMismatch)
    );
    let mut invalid = events();
    invalid[1].event_id = 1;
    assert_eq!(
        replay_from_cursor(&flow(), &catalog(), &invalid, &cursor(0)),
        Err(SchedulerError::EventSequence {
            previous: 1,
            incoming: 1,
        })
    );
}

#[test]
fn action_bridge_emits_valid_command_site_event_without_dispatching() {
    let result = replay_from_cursor(&flow(), &catalog(), &events(), &cursor(1)).expect("replay");
    let action = &result.new_actions[0];
    let event = action_to_command_event("lab", 1, 3, 1, "cmd-run-1", action).expect("event");
    assert_eq!(event.event_id, 3);
    assert_eq!(event.received_at_ms, 1000);
    assert_eq!(event.kind, iota_site::SiteEventKind::Command);
    assert_eq!(event.topic, "iota/v1/lab/fan-01/command");
    let decoded = iota_protocol::decode(&event.topic, &event.payload).expect("decode");
    assert!(
        matches!(decoded, iota_protocol::Message::Command(command) if command.command_id == "cmd-run-1" && command.boot_id == 1)
    );
}

#[test]
fn action_bridge_rejects_ambiguous_target_and_expired_deadline() {
    let result = replay_from_cursor(&flow(), &catalog(), &events(), &cursor(1)).expect("replay");
    let mut action = result.new_actions[0].clone();
    action.point = "fan-01".into();
    assert_eq!(
        action_to_command_event("lab", 1, 3, 1, "cmd-run-1", &action),
        Err(SchedulerError::InvalidActionTarget)
    );
    action.point = "fan-01/power".into();
    action.deadline_ms = action.at_ms;
    assert_eq!(
        action_to_command_event("lab", 1, 3, 1, "cmd-run-1", &action),
        Err(SchedulerError::InvalidActionDeadline)
    );
}

#[test]
fn online_scheduler_atomically_commits_command_and_cursor_without_dispatching() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut service = online_service(&db);
    let mut scheduler = OnlineScheduler::new(flow(), catalog(), cursor(0));
    let result = scheduler
        .schedule_once(&mut service, &online_events())
        .expect("online schedule");
    assert_eq!(result.command_events.len(), 1);
    assert_eq!(result.command_events[0].event_id, 8);
    assert_eq!(scheduler.cursor().last_event_id, 6);
    assert_eq!(service.snapshot(None).last_event_id, 8);
    let claimed = service.claim_commands(1000, 1).expect("claim");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].command_id, "iota-cooling-1-run-1-6-start");
}

#[test]
fn online_scheduler_replay_is_idempotent_after_committed_cursor() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut service = online_service(&db);
    let input = online_events();
    let mut scheduler = OnlineScheduler::new(flow(), catalog(), cursor(0));
    scheduler
        .schedule_once(&mut service, &input)
        .expect("first pass");
    let second = scheduler
        .schedule_once(&mut service, &input)
        .expect("second pass");
    assert!(second.command_events.is_empty());
    assert_eq!(service.snapshot(None).last_event_id, 8);
}

#[test]
fn online_scheduler_rejects_missing_session_before_checkpoint() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut service = SiteService::open_timescaledb(&db.url, "lab").expect("service");
    let input = online_events();
    let mut scheduler = OnlineScheduler::new(flow(), catalog(), cursor(0));
    let result = scheduler.schedule_once(&mut service, &input);
    assert!(matches!(
        result,
        Err(OnlineSchedulerError::InputEventMissing { .. })
    ));
    assert_eq!(service.snapshot(None).last_event_id, 0);
}

#[test]
fn online_scheduler_uses_device_manifest_revision_for_commands() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut service = online_service(&db);
    let mut definition = flow();
    definition.revision = 2;
    let mut run_cursor = cursor(0);
    run_cursor.revision = 2;
    let mut scheduler = OnlineScheduler::new(definition, catalog(), run_cursor);
    let mut revisions = BTreeMap::new();
    revisions.insert("fan-01".to_owned(), 1);
    let result = scheduler
        .plan_once_with_device_revisions(&mut service, &online_events(), &revisions)
        .expect("online schedule");
    let decoded = iota_protocol::decode(
        &result.command_events[0].topic,
        &result.command_events[0].payload,
    )
    .expect("decode command");
    assert!(matches!(decoded, iota_protocol::Message::Command(command) if command.revision == 1));
}
