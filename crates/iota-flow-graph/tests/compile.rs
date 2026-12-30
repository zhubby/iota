//! Publication-time flow graph validation.

use iota_flow_graph::{
    CompileError, NumericRange, PointBinding, PointCatalog, SimulationError, SimulationEvent,
    SimulationStatus, ValueKind, compile_json, simulate,
};
use serde_json::json;

const FLOW: &str = r#"
{
  "schema_version": 1,
  "site_id": "lab",
  "flow_id": "cooling",
  "revision": 1,
  "mode": "single",
  "nodes": [
    {"id":"temp","kind":"sample","point":"sensor-01/temperature","unit":"°C"},
    {"id":"hot","kind":"threshold","above":35,"reset_below":30,"hold_ms":30000,"max_gap_ms":15000},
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

fn catalog() -> PointCatalog {
    let mut catalog = PointCatalog::new();
    catalog.insert(
        "sensor-01/temperature",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("°C".into()),
            writable: false,
            range: Some(NumericRange {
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
            range: Some(NumericRange {
                min: 0.0,
                max: 5000.0,
            }),
        },
    );
    catalog
}

#[test]
fn compiles_documented_cooling_graph() {
    let compiled = compile_json(FLOW.as_bytes(), &catalog()).expect("valid flow");
    assert_eq!(compiled.site_id, "lab");
    assert_eq!(compiled.flow_id, "cooling");
    assert_eq!(compiled.nodes.len(), 6);
    assert_eq!(compiled.edges.len(), 7);
    assert_eq!(
        compiled.read_points,
        vec!["fan-01/rpm", "sensor-01/temperature"]
    );
    assert_eq!(compiled.write_points, vec!["fan-01/power"]);
}

#[test]
fn rejects_unknown_point_and_unit_mismatch() {
    let unknown = FLOW.replace("fan-01/rpm", "fan-01/unknown");
    assert!(matches!(
        compile_json(unknown.as_bytes(), &catalog()),
        Err(CompileError::UnknownPoint { node, point }) if node == "spin" && point == "fan-01/unknown"
    ));
    let wrong_unit = FLOW.replace("\"unit\":\"rpm\"", "\"unit\":\"°C\"");
    assert!(matches!(
        compile_json(wrong_unit.as_bytes(), &catalog()),
        Err(CompileError::PointMismatch { node, point, .. }) if node == "spin" && point == "fan-01/rpm"
    ));
}

#[test]
fn rejects_read_only_set_and_wrong_value_type() {
    let read_only = FLOW.replace("fan-01/power", "fan-01/rpm");
    assert!(matches!(
        compile_json(read_only.as_bytes(), &catalog()),
        Err(CompileError::PointMismatch { node, point, .. }) if node == "start" && point == "fan-01/rpm"
    ));
    let wrong_type = FLOW.replace("\"value\":true", "\"value\":1");
    assert!(matches!(
        compile_json(wrong_type.as_bytes(), &catalog()),
        Err(CompileError::PointMismatch { node, point, .. }) if node == "start" && point == "fan-01/power"
    ));
}

#[test]
fn rejects_duplicate_edge_missing_branch_and_cycle() {
    let duplicate = FLOW.replace(
        "[\"spin.timeout\",\"alarm.in\"]",
        "[\"spin.timeout\",\"alarm.in\"], [\"spin.timeout\",\"alarm.in\"]",
    );
    assert!(matches!(
        compile_json(duplicate.as_bytes(), &catalog()),
        Err(CompileError::MultipleOutput(output)) if output == "spin.timeout"
    ));

    let missing = FLOW.replace("[\"start.timeout\",\"alarm.in\"],", "");
    assert!(matches!(
        compile_json(missing.as_bytes(), &catalog()),
        Err(CompileError::MissingBranch { node, port }) if node == "start" && port == "timeout"
    ));

    let cycle = FLOW.replace(
        "[\"spin.timeout\",\"alarm.in\"]",
        "[\"spin.timeout\",\"hot.in\"]",
    );
    assert!(matches!(
        compile_json(cycle.as_bytes(), &catalog()),
        Err(CompileError::InvalidEdge(_, _, reason)) if reason.contains("incompatible")
    ));
}

#[test]
fn rejects_missing_success_branches_and_incompatible_ports() {
    let missing_confirmed = FLOW.replace("[\"start.confirmed\",\"spin.in\"],", "");
    assert!(matches!(
        compile_json(missing_confirmed.as_bytes(), &catalog()),
        Err(CompileError::MissingBranch { node, port }) if node == "start" && port == "confirmed"
    ));

    let missing_ok = FLOW.replace("[\"spin.ok\",\"done.in\"],", "");
    assert!(matches!(
        compile_json(missing_ok.as_bytes(), &catalog()),
        Err(CompileError::MissingBranch { node, port }) if node == "spin" && port == "ok"
    ));

    let incompatible = FLOW.replace(
        "[\"hot.fire\",\"start.in\"]",
        "[\"temp.sample\",\"start.in\"]",
    );
    assert!(matches!(
        compile_json(incompatible.as_bytes(), &catalog()),
        Err(CompileError::InvalidEdge(_, _, reason)) if reason.contains("incompatible")
    ));
}

#[test]
fn rejects_duplicate_json_keys_invalid_point_ids_and_out_of_range_verify() {
    let duplicate = FLOW.replace("\"revision\": 1", "\"revision\": 1, \"revision\": 1");
    assert!(matches!(
        compile_json(duplicate.as_bytes(), &catalog()),
        Err(CompileError::InvalidNode { field: "json", reason, .. }) if reason.contains("duplicate JSON key")
    ));

    let invalid_point = FLOW.replace("sensor-01/temperature", "sensor.01/temperature");
    assert!(matches!(
        compile_json(invalid_point.as_bytes(), &catalog()),
        Err(CompileError::InvalidIdentifier { field: "point", .. })
    ));

    let out_of_range = FLOW.replace("\"value\":600", "\"value\":6000");
    assert!(matches!(
        compile_json(out_of_range.as_bytes(), &catalog()),
        Err(CompileError::PointMismatch { node, point, .. }) if node == "spin" && point == "fan-01/rpm"
    ));
}

#[test]
fn rejects_unreachable_and_invalid_identifiers() {
    let unreachable = FLOW.replace(
        "{\"id\":\"alarm\",\"kind\":\"alert\",\"code\":\"cooling_unconfirmed\"}",
        "{\"id\":\"alarm\",\"kind\":\"alert\",\"code\":\"cooling_unconfirmed\"}, {\"id\":\"unused\",\"kind\":\"end\",\"result\":\"unused\"}",
    );
    assert!(matches!(
        compile_json(unreachable.as_bytes(), &catalog()),
        Err(CompileError::Unreachable(node)) if node == "unused"
    ));

    let invalid = FLOW.replace("\"flow_id\": \"cooling\"", "\"flow_id\": \"Cooling\"");
    assert!(matches!(
        compile_json(invalid.as_bytes(), &catalog()),
        Err(CompileError::InvalidIdentifier {
            field: "flow_id",
            ..
        })
    ));
}

#[test]
fn rejects_unsupported_schema_and_threshold_limits() {
    let schema = FLOW.replace("\"schema_version\": 1", "\"schema_version\": 2");
    assert_eq!(
        compile_json(schema.as_bytes(), &catalog()),
        Err(CompileError::SchemaVersion(2))
    );
    let threshold = FLOW.replace("\"reset_below\":30", "\"reset_below\":35");
    assert!(matches!(
        compile_json(threshold.as_bytes(), &catalog()),
        Err(CompileError::InvalidNode { node, field: "above/reset_below", .. }) if node == "hot"
    ));
}

#[test]
fn simulates_success_without_device_write_and_ignores_duplicate_reports() {
    let flow: iota_flow_graph::FlowDefinition = serde_json::from_str(FLOW).expect("flow");
    let events = vec![
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 0,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 1,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 15_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 1,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 15_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 2,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 30_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 3,
        },
        SimulationEvent::CommandApplied {
            boot_id: 1,
            at_ms: 30_100,
            node_id: "start".into(),
            applied: true,
            report_seq: 8,
            reason: None,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 30_200,
            point: "fan-01/power".into(),
            value: json!(true),
            seq: 8,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 30_500,
            point: "fan-01/rpm".into(),
            value: json!(600.0),
            seq: 9,
        },
    ];
    let report = simulate(&flow, &catalog(), &events).expect("simulation");
    assert_eq!(
        report.status,
        SimulationStatus::Ended {
            result: "confirmed".into(),
            at_ms: 30_500
        }
    );
    assert_eq!(report.actions.len(), 1);
    assert_eq!(report.actions[0].point, "fan-01/power");
    assert_eq!(report.ignored_reports.len(), 1);
    assert!(
        report
            .path
            .iter()
            .any(|entry| entry.node_id == "spin" && entry.port == "ok")
    );
}

#[test]
fn simulation_times_out_at_exact_deadline_and_takes_alert_branch() {
    let flow: iota_flow_graph::FlowDefinition = serde_json::from_str(FLOW).expect("flow");
    let events = vec![
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 0,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 1,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 15_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 2,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 30_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 3,
        },
        SimulationEvent::Tick { at_ms: 35_000 },
    ];
    let report = simulate(&flow, &catalog(), &events).expect("simulation");
    assert_eq!(
        report.status,
        SimulationStatus::Alerted {
            code: "cooling_unconfirmed".into(),
            at_ms: 35_000
        }
    );
    assert_eq!(report.actions.len(), 1);
    assert!(
        report
            .path
            .iter()
            .any(|entry| entry.node_id == "start" && entry.port == "timeout")
    );
}

#[test]
fn simulation_resets_hold_after_a_non_triggering_sample() {
    let flow: iota_flow_graph::FlowDefinition = serde_json::from_str(FLOW).expect("flow");
    let events = vec![
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 0,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 1,
        },
        // Between reset_below and above, this is still a valid sample but it
        // must break the sustained-above timer.
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 10_000,
            point: "sensor-01/temperature".into(),
            value: json!(34.0),
            seq: 2,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 20_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 3,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 30_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 4,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 40_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 5,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 50_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 6,
        },
    ];
    let report = simulate(&flow, &catalog(), &events).expect("simulation");
    assert_eq!(report.actions.len(), 1);
    assert_eq!(report.actions[0].at_ms, 50_000);
}

#[test]
fn simulation_rejects_old_session_ack_and_resets_sample_session() {
    let flow: iota_flow_graph::FlowDefinition = serde_json::from_str(FLOW).expect("flow");
    let events = vec![
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 0,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 1,
        },
        SimulationEvent::PointReport {
            boot_id: 2,
            at_ms: 1_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 1,
        },
        SimulationEvent::CommandApplied {
            boot_id: 1,
            at_ms: 2_000,
            node_id: "start".into(),
            applied: true,
            report_seq: 2,
            reason: None,
        },
    ];
    let report = simulate(&flow, &catalog(), &events).expect("simulation");
    assert!(report.actions.is_empty());
    assert!(report.path.iter().any(|entry| {
        entry.node_id == "start" && entry.port == "applied" && entry.reason.contains("without")
    }));
}

#[test]
fn simulation_does_not_accept_effect_report_from_old_fan_session() {
    let flow: iota_flow_graph::FlowDefinition = serde_json::from_str(FLOW).expect("flow");
    let events = vec![
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 0,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 1,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 15_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 2,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 30_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 3,
        },
        SimulationEvent::CommandApplied {
            boot_id: 1,
            at_ms: 30_100,
            node_id: "start".into(),
            applied: true,
            report_seq: 8,
            reason: None,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 30_200,
            point: "fan-01/power".into(),
            value: json!(true),
            seq: 8,
        },
        SimulationEvent::PointReport {
            boot_id: 2,
            at_ms: 30_500,
            point: "fan-01/rpm".into(),
            value: json!(600.0),
            seq: 9,
        },
        SimulationEvent::Tick { at_ms: 35_000 },
    ];
    let report = simulate(&flow, &catalog(), &events).expect("simulation");
    assert_eq!(
        report.status,
        SimulationStatus::Alerted {
            code: "cooling_unconfirmed".into(),
            at_ms: 35_000
        }
    );
}

#[test]
fn simulation_rejects_backwards_time_and_invalid_report() {
    let flow: iota_flow_graph::FlowDefinition = serde_json::from_str(FLOW).expect("flow");
    let backwards = vec![
        SimulationEvent::Tick { at_ms: 10 },
        SimulationEvent::Tick { at_ms: 9 },
    ];
    assert_eq!(
        simulate(&flow, &catalog(), &backwards),
        Err(SimulationError::Clock {
            previous: 10,
            current: 9
        })
    );
    let invalid = vec![SimulationEvent::PointReport {
        boot_id: 0,
        at_ms: 0,
        point: "sensor-01/temperature".into(),
        value: json!(36.0),
        seq: 1,
    }];
    assert!(matches!(
        simulate(&flow, &catalog(), &invalid),
        Err(SimulationError::InvalidReport { point, .. }) if point == "sensor-01/temperature"
    ));
}

#[test]
fn unknown_command_evidence_takes_the_timeout_branch() {
    let flow: iota_flow_graph::FlowDefinition = serde_json::from_str(FLOW).expect("flow");
    let events = vec![
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 0,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 1,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 15_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 2,
        },
        SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: 30_000,
            point: "sensor-01/temperature".into(),
            value: json!(36.0),
            seq: 3,
        },
        SimulationEvent::CommandUnknown {
            boot_id: 1,
            at_ms: 30_100,
            node_id: "start".into(),
            reason: Some("connection_lost".into()),
        },
    ];
    let report = simulate(&flow, &catalog(), &events).unwrap();
    assert_eq!(
        report.status,
        SimulationStatus::Alerted {
            code: "cooling_unconfirmed".into(),
            at_ms: 30_100
        }
    );
    assert!(
        report
            .path
            .iter()
            .any(|entry| entry.node_id == "start" && entry.port == "unknown")
    );
}
