//! Offline contract tests for the v1 protocol decoder.

use iota_core::{Continuity, Cursor, PointValue};
use iota_protocol::{
    Access, AckStatus, DecodeError, Message, PointType, TopicKind, decode, normalize_command,
    normalize_report, parse_topic, validate_command, validate_report,
};
use serde_json::json;

fn manifest() -> iota_protocol::Manifest {
    match decode(
        "iota/v1/lab/fan-01/manifest",
        br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#,
    )
    .expect("manifest")
    {
        Message::Manifest(manifest) => manifest,
        _ => panic!("wrong message"),
    }
}

#[test]
fn parses_topic_and_rejects_cross_namespace() {
    let topic = parse_topic("iota/v1/lab/fan-01/report").expect("topic");
    assert_eq!(topic.kind, TopicKind::Report);
    assert_eq!(topic.site_id, "lab");
    assert_eq!(topic.device_id, "fan-01");
    assert!(matches!(
        parse_topic("iota/v2/lab/fan-01/report"),
        Err(DecodeError::InvalidTopic(_))
    ));
    assert!(matches!(
        parse_topic("iota/v1/Lab/fan-01/report"),
        Err(DecodeError::InvalidIdentifier {
            field: "site_id",
            ..
        })
    ));
    assert!(matches!(
        parse_topic("iota/v1/lab/fan-01/unknown"),
        Err(DecodeError::InvalidTopic(_))
    ));
}

#[test]
fn decodes_manifest_and_rejects_duplicate_or_unknown_fields() {
    let parsed = manifest();
    assert_eq!(parsed.revision, 1);
    assert_eq!(parsed.points["power"].access, Access::Rw);
    assert_eq!(parsed.points["rpm"].r#type, PointType::Number);

    let duplicate =
        br#"{"revision":1,"revision":1,"points":{"power":{"type":"boolean","access":"rw"}}}"#;
    assert!(
        matches!(decode("iota/v1/lab/fan-01/manifest", duplicate), Err(DecodeError::DuplicateField(field)) if field == "revision")
    );
    let unknown =
        br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw","danger":true}}}"#;
    assert!(matches!(
        decode("iota/v1/lab/fan-01/manifest", unknown),
        Err(DecodeError::InvalidJson(_))
    ));
}

#[test]
fn validates_report_values_and_complete_point_set() {
    let good = br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0}}"#;
    let report = match decode("iota/v1/lab/fan-01/report", good).expect("report") {
        Message::Report(report) => report,
        _ => panic!("wrong message"),
    };
    validate_report(&report, &manifest()).expect("valid report");

    let missing = br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false}}"#;
    let missing = match decode("iota/v1/lab/fan-01/report", missing).expect("shape") {
        Message::Report(report) => report,
        _ => panic!("wrong message"),
    };
    assert!(
        matches!(validate_report(&missing, &manifest()), Err(DecodeError::MissingPoint(point)) if point == "rpm")
    );

    let bad_range = br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":-1}}"#;
    let bad_range = match decode("iota/v1/lab/fan-01/report", bad_range).expect("shape") {
        Message::Report(report) => report,
        _ => panic!("wrong message"),
    };
    assert!(
        matches!(validate_report(&bad_range, &manifest()), Err(DecodeError::InvalidValue { point, .. }) if point == "rpm")
    );

    let unknown_point = br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0,"voltage":1}}"#;
    let unknown_point = match decode("iota/v1/lab/fan-01/report", unknown_point).expect("shape") {
        Message::Report(report) => report,
        _ => panic!("wrong message"),
    };
    assert!(
        matches!(validate_report(&unknown_point, &manifest()), Err(DecodeError::UnknownPoint(point)) if point == "voltage")
    );
}

#[test]
fn validates_commands_and_protects_read_only_points() {
    let command: iota_protocol::Command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-fan-007","point":"power","value":true,"expires_at_ms":1790000035000}"#,
    )
    .expect("command")
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    validate_command(&command, &manifest()).expect("valid command");

    let read_only = iota_protocol::Command {
        point: "rpm".into(),
        value: json!(10),
        ..command.clone()
    };
    assert!(
        matches!(validate_command(&read_only, &manifest()), Err(DecodeError::ReadOnlyPoint(point)) if point == "rpm")
    );

    let bad_type = iota_protocol::Command {
        value: json!("on"),
        ..command
    };
    assert!(
        matches!(validate_command(&bad_type, &manifest()), Err(DecodeError::InvalidValue { point, .. }) if point == "power")
    );
}

#[test]
fn validates_ack_status_contract() {
    let applied = decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-fan-007","status":"applied","report_seq":8}"#,
    )
    .expect("ack");
    assert!(matches!(applied, Message::Ack(ack) if ack.status == AckStatus::Applied));

    let missing_seq = decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-fan-007","status":"applied"}"#,
    );
    assert!(
        matches!(missing_seq, Err(DecodeError::InvalidAck(reason)) if reason.contains("report_seq"))
    );

    let rejected = decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-fan-007","status":"rejected","reason":"read_only"}"#,
    );
    assert!(rejected.is_ok());

    let rejected_with_seq = decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-fan-007","status":"rejected","reason":"read_only","report_seq":8}"#,
    );
    assert!(
        matches!(rejected_with_seq, Err(DecodeError::InvalidAck(reason)) if reason.contains("only applied"))
    );
}

#[test]
fn rejects_zero_and_above_safe_integer_counters() {
    for payload in [
        br#"{"boot_id":0,"online":true}"#.as_slice(),
        br#"{"boot_id":9007199254740992,"online":true}"#.as_slice(),
    ] {
        assert!(matches!(
            decode("iota/v1/lab/fan-01/availability", payload),
            Err(DecodeError::InvalidCounter {
                field: "boot_id",
                ..
            })
        ));
    }
}

#[test]
fn rejects_oversized_payload_before_decoding() {
    let payload = vec![b' '; 16 * 1024 + 1];
    assert_eq!(
        decode("iota/v1/lab/fan-01/report", &payload),
        Err(DecodeError::PayloadTooLarge)
    );
}

#[test]
fn normalizes_reports_and_fences_replays_before_runtime() {
    let report = match decode(
        "iota/v1/lab/fan-01/report",
        br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0}}"#,
    )
    .expect("report")
    {
        Message::Report(report) => report,
        _ => panic!("wrong message"),
    };
    let topic = parse_topic("iota/v1/lab/fan-01/report").expect("topic");
    let manifest_topic = parse_topic("iota/v1/lab/fan-01/manifest").expect("manifest topic");
    let (normalized, continuity) =
        normalize_report(&topic, &report, &manifest(), &manifest_topic, None)
            .expect("normalized report");
    assert_eq!(continuity, Continuity::Interrupted);
    assert_eq!(normalized.cursor, Cursor::new(8, 1).unwrap());
    assert_eq!(
        normalized
            .values
            .get(&iota_core::PointKey::new("power").unwrap()),
        Some(&PointValue::Boolean(false))
    );
    assert!(matches!(
        normalize_report(
            &topic,
            &report,
            &manifest(),
            &manifest_topic,
            Some(Cursor::new(8, 1).unwrap())
        ),
        Err(iota_protocol::NormalizeError::Cursor(
            iota_core::ReportError::Replay
        ))
    ));
}

#[test]
fn normalizes_commands_and_rejects_wrong_topic_kind() {
    let command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-fan-007","point":"power","value":true,"expires_at_ms":1790000035000}"#,
    )
    .expect("command")
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    let topic = parse_topic("iota/v1/lab/fan-01/command").expect("topic");
    let manifest_topic = parse_topic("iota/v1/lab/fan-01/manifest").expect("manifest topic");
    let normalized = normalize_command(&topic, &command, &manifest(), &manifest_topic)
        .expect("normalized command");
    assert_eq!(normalized.boot_id, 8);
    assert_eq!(normalized.value, PointValue::Boolean(true));

    let report_topic = parse_topic("iota/v1/lab/fan-01/report").expect("report topic");
    assert_eq!(
        normalize_command(&report_topic, &command, &manifest(), &manifest_topic),
        Err(iota_protocol::NormalizeError::TopicOwnerMismatch)
    );

    let foreign_manifest_topic = parse_topic("iota/v1/lab/sensor-01/manifest").expect("foreign");
    assert_eq!(
        normalize_command(&topic, &command, &manifest(), &foreign_manifest_topic),
        Err(iota_protocol::NormalizeError::TopicOwnerMismatch)
    );
}
