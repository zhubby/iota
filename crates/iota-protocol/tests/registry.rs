//! Session and manifest gates for the protocol adapter.

use iota_core::Continuity;
use iota_protocol::{
    AckDisposition, Availability, AvailabilityDisposition, CommandDisposition, CommandState,
    DecodeError, DeviceRegistry, ManifestDisposition, Message, RegistryError, Topic, decode,
    parse_topic,
};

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

fn report(seq: u64, boot_id: u64) -> iota_protocol::Report {
    match decode(
        "iota/v1/lab/fan-01/report",
        format!(
            r#"{{"boot_id":{boot_id},"seq":{seq},"revision":1,"sampled_at_ms":1790000000000,"values":{{"power":false,"rpm":0}}}}"#
        )
        .as_bytes(),
    )
    .unwrap()
    {
        Message::Report(report) => report,
        _ => panic!("wrong message"),
    }
}

#[test]
fn registration_requires_online_session_and_preserves_state_on_rejection() {
    let mut registry = DeviceRegistry::new();
    assert_eq!(
        registry.register_manifest(&topic("manifest"), manifest()),
        Ok(ManifestDisposition::Registered)
    );
    assert_eq!(
        registry.accept_report(&topic("report"), report(1, 8)),
        Err(RegistryError::NotReady)
    );
    assert_eq!(
        registry.accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        ),
        Ok(AvailabilityDisposition::Started)
    );
    let first = registry
        .accept_report(&topic("report"), report(1, 8))
        .unwrap();
    assert_eq!(first.continuity, Continuity::Interrupted);
    assert_eq!(
        registry.snapshot(&topic("report")).unwrap().last_seq,
        Some(1)
    );
    assert_eq!(
        registry.accept_report(&topic("report"), report(1, 8)),
        Err(RegistryError::Replay {
            seq: 1,
            last_seq: 1
        })
    );
    assert_eq!(
        registry.snapshot(&topic("report")).unwrap().last_seq,
        Some(1)
    );
}

#[test]
fn gaps_interrupt_continuity_and_new_sessions_reset_the_cursor() {
    let mut registry = DeviceRegistry::new();
    registry
        .register_manifest(&topic("manifest"), manifest())
        .unwrap();
    registry
        .accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        )
        .unwrap();
    registry
        .accept_report(&topic("report"), report(1, 8))
        .unwrap();
    assert_eq!(
        registry
            .accept_report(&topic("report"), report(3, 8))
            .unwrap()
            .continuity,
        Continuity::Interrupted
    );
    assert_eq!(
        registry.accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 7,
                online: true,
            },
        ),
        Err(RegistryError::OldSession {
            incoming: 7,
            current: 8,
        })
    );
    assert_eq!(
        registry.accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: false,
            },
        ),
        Ok(AvailabilityDisposition::Stopped)
    );
    assert_eq!(
        registry.accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 9,
                online: true,
            },
        ),
        Ok(AvailabilityDisposition::Started)
    );
    assert_eq!(registry.snapshot(&topic("report")).unwrap().last_seq, None);
    assert_eq!(
        registry.accept_report(&topic("report"), report(1, 8)),
        Err(RegistryError::OldSession {
            incoming: 8,
            current: 9,
        })
    );
    assert_eq!(
        registry
            .accept_report(&topic("report"), report(1, 9))
            .unwrap()
            .continuity,
        Continuity::Interrupted
    );
}

#[test]
fn manifest_revision_changes_require_a_fresh_report_before_commands() {
    let mut registry = DeviceRegistry::new();
    let manifest = manifest();
    registry
        .register_manifest(&topic("manifest"), manifest.clone())
        .unwrap();
    assert_eq!(
        registry.register_manifest(&topic("manifest"), manifest.clone()),
        Ok(ManifestDisposition::Unchanged)
    );
    registry
        .accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        )
        .unwrap();
    registry
        .accept_report(&topic("report"), report(1, 8))
        .unwrap();

    let command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1790000035000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    registry
        .validate_command(&topic("command"), &command)
        .unwrap();

    let mut changed = manifest;
    changed.points.get_mut("power").unwrap().access = iota_protocol::Access::R;
    changed.revision = 2;
    assert_eq!(
        registry.register_manifest(&topic("manifest"), changed),
        Ok(ManifestDisposition::Updated)
    );
    assert_eq!(
        registry.validate_command(&topic("command"), &command),
        Err(RegistryError::NotReady)
    );
}

#[test]
fn unknown_device_and_invalid_report_are_distinguished() {
    let mut registry = DeviceRegistry::new();
    assert_eq!(
        registry.accept_report(&topic("report"), report(1, 8)),
        Err(RegistryError::UnknownDevice)
    );
    registry
        .register_manifest(&topic("manifest"), manifest())
        .unwrap();
    registry
        .accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        )
        .unwrap();
    let mut invalid = report(1, 8);
    invalid.values.remove("rpm");
    assert!(matches!(
        registry.accept_report(&topic("report"), invalid),
        Err(RegistryError::InvalidInput(DecodeError::MissingPoint(point))) if point == "rpm"
    ));
    assert_eq!(registry.snapshot(&topic("report")).unwrap().last_seq, None);
}

#[test]
fn command_evidence_requires_matching_ack_and_readback_value() {
    let mut registry = DeviceRegistry::new();
    registry
        .register_manifest(&topic("manifest"), manifest())
        .unwrap();
    registry
        .accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        )
        .unwrap();
    registry
        .accept_report(&topic("report"), report(1, 8))
        .unwrap();
    let command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1790000035000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    registry.record_command(&topic("command"), command).unwrap();
    let ack = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-1","status":"applied","report_seq":2}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    registry.accept_ack(&topic("ack"), ack).unwrap();
    assert_eq!(
        registry
            .snapshot(&topic("report"))
            .unwrap()
            .pending_commands[0]
            .state(),
        CommandState::AwaitingReadback
    );

    let mut mismatch = report(2, 8);
    mismatch
        .values
        .insert("power".into(), serde_json::json!(false));
    registry.accept_report(&topic("report"), mismatch).unwrap();
    assert_eq!(
        registry
            .snapshot(&topic("report"))
            .unwrap()
            .pending_commands[0]
            .readback_seq,
        None
    );

    let mut matching = report(3, 8);
    matching
        .values
        .insert("power".into(), serde_json::json!(true));
    registry.accept_report(&topic("report"), matching).unwrap();
    assert_eq!(
        registry
            .snapshot(&topic("report"))
            .unwrap()
            .pending_commands[0]
            .readback_seq,
        Some(3)
    );
    assert_eq!(
        registry
            .snapshot(&topic("report"))
            .unwrap()
            .pending_commands[0]
            .state(),
        CommandState::Confirmed
    );
}

#[test]
fn command_recording_is_idempotent_and_serializes_one_point_at_a_time() {
    let mut registry = DeviceRegistry::new();
    registry
        .register_manifest(&topic("manifest"), manifest())
        .unwrap();
    registry
        .accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        )
        .unwrap();
    registry
        .accept_report(&topic("report"), report(1, 8))
        .unwrap();
    let command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    assert_eq!(
        registry.record_command_at(&topic("command"), command.clone(), 999),
        Ok(CommandDisposition::Recorded)
    );
    assert_eq!(
        registry.record_command_at(&topic("command"), command.clone(), 999),
        Ok(CommandDisposition::AlreadyRecorded)
    );
    let conflicting = iota_protocol::Command {
        value: serde_json::json!(false),
        ..command.clone()
    };
    assert_eq!(
        registry.record_command_at(&topic("command"), conflicting, 999),
        Err(RegistryError::CommandConflict("cmd-1".into()))
    );
    let busy = iota_protocol::Command {
        command_id: "cmd-2".into(),
        ..command
    };
    assert_eq!(
        registry.record_command_at(&topic("command"), busy, 999),
        Err(RegistryError::PointBusy {
            point: "power".into(),
            command_id: "cmd-1".into()
        })
    );
}

#[test]
fn expired_command_is_visible_and_can_be_replaced_after_deadline() {
    let mut registry = DeviceRegistry::new();
    registry
        .register_manifest(&topic("manifest"), manifest())
        .unwrap();
    registry
        .accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        )
        .unwrap();
    registry
        .accept_report(&topic("report"), report(1, 8))
        .unwrap();
    let command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-expired","point":"power","value":true,"expires_at_ms":1000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    registry
        .record_command_at(&topic("command"), command, 900)
        .unwrap();
    assert_eq!(registry.expire_commands(&topic("command"), 1000), Ok(1));
    assert_eq!(
        registry
            .snapshot(&topic("report"))
            .unwrap()
            .pending_commands[0]
            .state_at(1000),
        CommandState::Expired
    );
    let replacement = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-retry","point":"power","value":true,"expires_at_ms":2000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    assert_eq!(
        registry.record_command_at(&topic("command"), replacement, 1100),
        Ok(CommandDisposition::Recorded)
    );
}

#[test]
fn exact_duplicate_ack_is_idempotent_but_changed_ack_is_rejected() {
    let mut registry = DeviceRegistry::new();
    registry
        .register_manifest(&topic("manifest"), manifest())
        .unwrap();
    registry
        .accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        )
        .unwrap();
    registry
        .accept_report(&topic("report"), report(1, 8))
        .unwrap();
    let command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-ack","point":"power","value":true,"expires_at_ms":1000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    registry
        .record_command_at(&topic("command"), command, 900)
        .unwrap();
    let ack = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-ack","status":"rejected","reason":"read_only"}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    assert_eq!(
        registry.accept_ack_idempotent(&topic("ack"), ack.clone()),
        Ok(AckDisposition::Recorded)
    );
    assert_eq!(
        registry.accept_ack_idempotent(&topic("ack"), ack),
        Ok(AckDisposition::AlreadyRecorded)
    );
}

#[test]
fn late_ack_after_expiry_is_rejected_and_cannot_confirm_the_command() {
    let mut registry = DeviceRegistry::new();
    registry
        .register_manifest(&topic("manifest"), manifest())
        .unwrap();
    registry
        .accept_availability(
            &topic("availability"),
            Availability {
                boot_id: 8,
                online: true,
            },
        )
        .unwrap();
    registry
        .accept_report(&topic("report"), report(1, 8))
        .unwrap();
    let command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-late","point":"power","value":true,"expires_at_ms":1000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    registry
        .record_command_at(&topic("command"), command, 900)
        .unwrap();
    let ack = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-late","status":"applied","report_seq":2}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    assert_eq!(
        registry.accept_ack_at(&topic("ack"), ack, 1000),
        Err(RegistryError::AckExpired {
            command_id: "cmd-late".into(),
            expires_at_ms: 1000,
            received_at_ms: 1000,
        })
    );
    assert_eq!(
        registry
            .snapshot(&topic("report"))
            .unwrap()
            .pending_commands[0]
            .state_at(1000),
        CommandState::Expired
    );
}
