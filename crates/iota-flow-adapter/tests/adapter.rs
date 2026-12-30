//! Protocol-to-flow adapter contract tests.

use iota_core::Cursor;
use iota_flow_adapter::{AdapterError, ack_event, report_events};
use iota_flow_graph::{
    PointBinding, PointCatalog, SimulationEvent, SimulationStatus, ValueKind, compile_json,
    simulate,
};
use iota_protocol::{Message, Topic, TopicKind, decode, parse_topic};
use serde_json::json;

fn topic(kind: &str) -> Topic {
    parse_topic(&format!("iota/v1/lab/fan-01/{kind}")).unwrap()
}

fn manifest() -> iota_protocol::Manifest {
    match decode(
        "iota/v1/lab/fan-01/manifest",
        br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#,
    )
    .unwrap()
    {
        Message::Manifest(manifest) => manifest,
        _ => panic!("wrong message"),
    }
}

fn report() -> iota_protocol::Report {
    match decode(
        "iota/v1/lab/fan-01/report",
        br#"{"boot_id":8,"seq":2,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":true,"rpm":600}}"#,
    )
    .unwrap()
    {
        Message::Report(report) => report,
        _ => panic!("wrong message"),
    }
}

fn command() -> iota_protocol::Command {
    match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1790000035000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    }
}

#[test]
fn complete_report_expands_to_sorted_point_events_with_one_cursor() {
    let events = report_events(
        &topic("report"),
        &report(),
        &manifest(),
        &topic("manifest"),
        150,
        Some(Cursor::new(8, 1).unwrap()),
    )
    .unwrap();
    assert_eq!(events.len(), 2);
    assert!(matches!(
        &events[0],
        SimulationEvent::PointReport { point, boot_id: 8, seq: 2, at_ms: 150, .. }
            if point == "fan-01/power"
    ));
    assert!(matches!(
        &events[1],
        SimulationEvent::PointReport { point, boot_id: 8, seq: 2, at_ms: 150, .. }
            if point == "fan-01/rpm"
    ));
}

#[test]
fn report_replay_is_rejected_before_any_point_event_is_returned() {
    let result = report_events(
        &topic("report"),
        &report(),
        &manifest(),
        &topic("manifest"),
        150,
        Some(Cursor::new(8, 2).unwrap()),
    );
    assert!(matches!(result, Err(AdapterError::Report(_))));
}

#[test]
fn ack_statuses_map_to_applied_rejected_and_unknown_events() {
    let applied = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-1","status":"applied","report_seq":2}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    assert!(matches!(
        ack_event(&topic("ack"), &applied, &command(), "start", 160).unwrap(),
        SimulationEvent::CommandApplied {
            applied: true,
            report_seq: 2,
            ..
        }
    ));

    let rejected = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-1","status":"rejected","reason":"expired"}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    assert!(matches!(
        ack_event(&topic("ack"), &rejected, &command(), "start", 160).unwrap(),
        SimulationEvent::CommandApplied { applied: false, .. }
    ));

    let unknown = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-1","status":"unknown","reason":"connection_lost"}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    assert!(matches!(
        ack_event(&topic("ack"), &unknown, &command(), "start", 160).unwrap(),
        SimulationEvent::CommandUnknown { .. }
    ));
}

#[test]
fn ack_for_another_command_or_session_is_rejected() {
    let ack = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"other","status":"unknown","reason":"connection_lost"}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    assert_eq!(
        ack_event(&topic("ack"), &ack, &command(), "start", 160),
        Err(AdapterError::AckMismatch("command_id"))
    );

    let wrong_kind = Topic {
        kind: TopicKind::Report,
        ..topic("ack")
    };
    assert_eq!(
        ack_event(&wrong_kind, &ack, &command(), "start", 160),
        Err(AdapterError::UnexpectedTopicKind)
    );
}

#[test]
fn protocol_reports_and_ack_drive_the_documented_flow_without_io() {
    let flow_json = r#"
    {
      "schema_version":1,"site_id":"lab","flow_id":"cooling","revision":1,"mode":"single",
      "nodes":[
        {"id":"temp","kind":"sample","point":"sensor-01/temperature","unit":"°C"},
        {"id":"hot","kind":"threshold","above":35,"reset_below":30,"hold_ms":30000,"max_gap_ms":15000},
        {"id":"start","kind":"set","point":"fan-01/power","value":true,"timeout_ms":5000},
        {"id":"spin","kind":"verify","point":"fan-01/rpm","unit":"rpm","op":"ge","value":600},
        {"id":"done","kind":"end","result":"confirmed"},
        {"id":"alarm","kind":"alert","code":"cooling_unconfirmed"}
      ],
      "edges":[
        ["temp.sample","hot.in"],["hot.fire","start.in"],["start.confirmed","spin.in"],
        ["start.failed","alarm.in"],["start.timeout","alarm.in"],["spin.ok","done.in"],["spin.timeout","alarm.in"]
      ]
    }
    "#;
    let mut catalog = PointCatalog::new();
    catalog.insert(
        "sensor-01/temperature",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("°C".into()),
            writable: false,
            range: Some(iota_flow_graph::NumericRange {
                min: -40.0,
                max: 125.0,
            }),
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
            range: Some(iota_flow_graph::NumericRange {
                min: 0.0,
                max: 5000.0,
            }),
        },
    );
    let flow = serde_json::from_str(flow_json).unwrap();
    compile_json(flow_json.as_bytes(), &catalog).unwrap();

    let sensor_manifest = iota_protocol::Manifest {
        revision: 1,
        points: [(
            "temperature".into(),
            iota_protocol::PointSpec {
                r#type: iota_protocol::PointType::Number,
                unit: Some("°C".into()),
                min: Some(-40.0),
                max: Some(125.0),
                access: iota_protocol::Access::R,
            },
        )]
        .into_iter()
        .collect(),
    };
    let fan_manifest = manifest();
    let sensor_topic = parse_topic("iota/v1/lab/sensor-01/report").unwrap();
    let sensor_manifest_topic = parse_topic("iota/v1/lab/sensor-01/manifest").unwrap();
    let fan_report_topic = topic("report");
    let sensor_report = |seq: u64| iota_protocol::Report {
        boot_id: 12,
        seq,
        revision: 1,
        sampled_at_ms: 1790000000000,
        values: [("temperature".into(), json!(36.0))].into_iter().collect(),
    };
    let fan_report = |seq: u64, power: bool, rpm: u64| iota_protocol::Report {
        boot_id: 8,
        seq,
        revision: 1,
        sampled_at_ms: 1790000000000,
        values: [("power".into(), json!(power)), ("rpm".into(), json!(rpm))]
            .into_iter()
            .collect(),
    };
    let mut events = Vec::new();
    for (at_ms, seq) in [(0, 1), (15_000, 2), (30_000, 3)] {
        events.extend(
            report_events(
                &sensor_topic,
                &sensor_report(seq),
                &sensor_manifest,
                &sensor_manifest_topic,
                at_ms,
                if seq == 1 {
                    None
                } else {
                    Some(Cursor::new(12, seq - 1).unwrap())
                },
            )
            .unwrap(),
        );
    }
    let command = command();
    let applied = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-1","status":"applied","report_seq":8}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    events.push(ack_event(&topic("ack"), &applied, &command, "start", 30_100).unwrap());
    events.extend(
        report_events(
            &fan_report_topic,
            &fan_report(8, true, 0),
            &fan_manifest,
            &topic("manifest"),
            30_200,
            None,
        )
        .unwrap(),
    );
    events.extend(
        report_events(
            &fan_report_topic,
            &fan_report(9, true, 1260),
            &fan_manifest,
            &topic("manifest"),
            30_500,
            Some(Cursor::new(8, 8).unwrap()),
        )
        .unwrap(),
    );

    let result = simulate(&flow, &catalog, &events).unwrap();
    assert_eq!(
        result.status,
        SimulationStatus::Ended {
            result: "confirmed".into(),
            at_ms: 30_500,
        }
    );
    assert_eq!(result.actions.len(), 1);
    assert_eq!(result.actions[0].point, "fan-01/power");
}
