//! Device adapter contract tests.

use iota_device::{
    ADAPTER_CONTRACT_VERSION, AdapterCapabilities, AdapterContract, AdapterDescriptor,
    AdapterDisposition, AdapterError, AdapterEvent, AdapterFrame, AdapterKind, AdapterLifecycle,
    LinuxAgentBinding, LinuxAgentContract, LinuxAgentError, LinuxAgentHealth, LinuxAgentIpcError,
    LinuxAgentIpcFrame, LinuxAgentIpcIngress, LinuxAgentQueueStatus, LinuxAgentTransport,
    MemoryLinuxAgentIpc, MemorySerialPort, SerialFrameKind, SerialGatewayBinding,
    SerialGatewayContract, SerialGatewayError, SerialGatewayTransport, SerialPortConfig,
    SerialTransportError, SerialWireFrame, SourceEnvelope, SourceIdentity, TransportError,
    encode_command,
};
use iota_protocol::{
    Availability, CommandDisposition, Message, RegistryError, Topic, decode, parse_topic,
};
use std::collections::BTreeSet;

const MANIFEST: &[u8] = br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
const LINUX_MANIFEST: &[u8] = br#"{"revision":1,"points":{"power":{"type":"boolean","access":"r"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
const MANIFEST_TOPIC: &str = "iota/v1/lab/temp-01/manifest";

fn descriptor(capabilities: AdapterCapabilities) -> AdapterDescriptor {
    AdapterDescriptor {
        adapter_id: "test-adapter".into(),
        version: "0.1.0".into(),
        kind: AdapterKind::Test,
        contract_version: ADAPTER_CONTRACT_VERSION,
        max_devices: 2,
        max_points_per_device: 4,
        capabilities,
    }
}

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

fn linux_manifest() -> Message {
    decode("iota/v1/lab/fan-01/manifest", LINUX_MANIFEST).unwrap()
}

fn report(seq: u64) -> iota_protocol::Report {
    match decode(
        "iota/v1/lab/fan-01/report",
        format!(
            r#"{{"boot_id":8,"seq":{seq},"revision":1,"sampled_at_ms":1790000000000,"values":{{"power":false,"rpm":0}}}}"#
        )
        .as_bytes(),
    )
    .unwrap()
    {
        Message::Report(report) => report,
        _ => panic!("wrong message"),
    }
}

fn report_for(device_id: &str, boot_id: u64, seq: u64) -> iota_protocol::Report {
    match decode(
        &format!("iota/v1/lab/{device_id}/report"),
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

fn linux_descriptor() -> AdapterDescriptor {
    AdapterDescriptor {
        adapter_id: "linux-agent".into(),
        version: "0.1.0".into(),
        kind: AdapterKind::LinuxAgent,
        contract_version: ADAPTER_CONTRACT_VERSION,
        max_devices: 4,
        max_points_per_device: 4,
        capabilities: AdapterCapabilities::read_only(),
    }
}

fn linux_binding(device_id: &str, points: &[&str]) -> LinuxAgentBinding {
    LinuxAgentBinding {
        agent_id: "host-01".into(),
        site_id: "lab".into(),
        device_id: device_id.into(),
        points: points
            .iter()
            .map(|point| (*point).into())
            .collect::<BTreeSet<_>>(),
    }
}

#[test]
fn contract_routes_three_message_families_and_preserves_snapshot() {
    let mut contract =
        AdapterContract::new(descriptor(AdapterCapabilities::controllable())).unwrap();
    assert_eq!(contract.lifecycle(), AdapterLifecycle::Created);
    contract.start().unwrap();
    assert_eq!(
        contract
            .ingest(AdapterEvent {
                received_at_ms: 100,
                topic: topic("manifest"),
                message: Message::Manifest(manifest()),
            })
            .unwrap(),
        AdapterDisposition::ManifestRegistered
    );
    assert_eq!(
        contract
            .ingest(AdapterEvent {
                received_at_ms: 110,
                topic: topic("availability"),
                message: Message::Availability(Availability {
                    boot_id: 8,
                    online: true,
                }),
            })
            .unwrap(),
        AdapterDisposition::SessionStarted
    );
    assert_eq!(
        contract
            .ingest(AdapterEvent {
                received_at_ms: 120,
                topic: topic("report"),
                message: Message::Report(report(1)),
            })
            .unwrap(),
        AdapterDisposition::ReportAccepted
    );
    assert_eq!(
        contract.snapshot(&topic("report")).unwrap().last_seq,
        Some(1)
    );
}

#[test]
fn descriptor_and_lifecycle_reject_unsafe_adapter_shapes() {
    let mut invalid = descriptor(AdapterCapabilities::controllable());
    invalid.contract_version = ADAPTER_CONTRACT_VERSION + 1;
    assert_eq!(
        AdapterContract::new(invalid),
        Err(AdapterError::UnsupportedContract(
            ADAPTER_CONTRACT_VERSION + 1
        ))
    );
    let mut contract = AdapterContract::new(descriptor(AdapterCapabilities::read_only())).unwrap();
    assert_eq!(
        contract.ingest(AdapterEvent {
            received_at_ms: 1,
            topic: topic("manifest"),
            message: Message::Manifest(manifest()),
        }),
        Err(AdapterError::InvalidLifecycle)
    );
    contract.start().unwrap();
    contract.stop().unwrap();
    assert_eq!(contract.lifecycle(), AdapterLifecycle::Stopped);
}

#[test]
fn clock_regression_and_point_limit_do_not_mutate_registry() {
    let mut contract = AdapterContract::new(descriptor(AdapterCapabilities::read_only())).unwrap();
    contract.start().unwrap();
    contract
        .ingest(AdapterEvent {
            received_at_ms: 100,
            topic: topic("manifest"),
            message: Message::Manifest(manifest()),
        })
        .unwrap();
    let before = contract.snapshot(&topic("report")).unwrap();
    assert_eq!(
        contract.ingest(AdapterEvent {
            received_at_ms: 99,
            topic: topic("availability"),
            message: Message::Availability(Availability {
                boot_id: 8,
                online: true,
            }),
        }),
        Err(AdapterError::ClockRegression {
            previous: 100,
            incoming: 99,
        })
    );
    assert_eq!(contract.snapshot(&topic("report")).unwrap(), before);
}

#[test]
fn command_submission_exposes_idempotency_and_expiry_without_transport() {
    let mut contract =
        AdapterContract::new(descriptor(AdapterCapabilities::controllable())).unwrap();
    contract.start().unwrap();
    contract
        .ingest(AdapterEvent {
            received_at_ms: 100,
            topic: topic("manifest"),
            message: Message::Manifest(manifest()),
        })
        .unwrap();
    contract
        .ingest(AdapterEvent {
            received_at_ms: 110,
            topic: topic("availability"),
            message: Message::Availability(Availability {
                boot_id: 8,
                online: true,
            }),
        })
        .unwrap();
    contract
        .ingest(AdapterEvent {
            received_at_ms: 120,
            topic: topic("report"),
            message: Message::Report(report(1)),
        })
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
        contract
            .submit_command(130, &topic("command"), command.clone())
            .unwrap(),
        CommandDisposition::Recorded
    );
    assert_eq!(
        contract
            .submit_command(130, &topic("command"), command)
            .unwrap(),
        CommandDisposition::AlreadyRecorded
    );
    assert_eq!(contract.expire_commands(&topic("command"), 1000), Ok(1));
}

#[test]
fn adapter_contract_rejects_ack_received_at_command_deadline() {
    let mut contract =
        AdapterContract::new(descriptor(AdapterCapabilities::controllable())).unwrap();
    contract.start().unwrap();
    contract
        .ingest(AdapterEvent {
            received_at_ms: 100,
            topic: topic("manifest"),
            message: Message::Manifest(manifest()),
        })
        .unwrap();
    contract
        .ingest(AdapterEvent {
            received_at_ms: 110,
            topic: topic("availability"),
            message: Message::Availability(Availability {
                boot_id: 8,
                online: true,
            }),
        })
        .unwrap();
    contract
        .ingest(AdapterEvent {
            received_at_ms: 120,
            topic: topic("report"),
            message: Message::Report(report(1)),
        })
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
    contract
        .submit_command(130, &topic("command"), command)
        .unwrap();

    let ack = match decode(
        "iota/v1/lab/fan-01/ack",
        br#"{"boot_id":8,"command_id":"cmd-late","status":"rejected","reason":"late"}"#,
    )
    .unwrap()
    {
        Message::Ack(ack) => ack,
        _ => panic!("wrong message"),
    };
    assert_eq!(
        contract.ingest(AdapterEvent {
            received_at_ms: 1000,
            topic: topic("ack"),
            message: Message::Ack(ack),
        }),
        Err(AdapterError::Registry(RegistryError::AckExpired {
            command_id: "cmd-late".into(),
            expires_at_ms: 1000,
            received_at_ms: 1000,
        }))
    );
    assert!(
        contract
            .snapshot(&topic("report"))
            .unwrap()
            .pending_commands[0]
            .ack
            .is_none()
    );
}

#[test]
fn transport_frame_decodes_ingress_and_rejects_commands() {
    let frame = AdapterFrame {
        received_at_ms: 42,
        topic: "iota/v1/lab/fan-01/report".into(),
        payload: br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0}}"#.to_vec(),
    };
    let event = frame.decode().unwrap();
    assert_eq!(event.received_at_ms, 42);
    assert_eq!(event.topic, topic("report"));
    assert!(matches!(event.message, Message::Report(_)));

    let command = AdapterFrame {
        received_at_ms: 43,
        topic: "iota/v1/lab/fan-01/command".into(),
        payload: br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1000}"#.to_vec(),
    };
    assert_eq!(command.decode(), Err(TransportError::InboundCommand));
}

#[test]
fn command_encoder_produces_canonical_topic_and_rejects_wrong_kind() {
    let command = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    let encoded = encode_command(&topic("command"), &command).unwrap();
    assert_eq!(encoded.topic, "iota/v1/lab/fan-01/command");
    assert_eq!(encoded.command_id, "cmd-1");
    assert_eq!(encoded.expires_at_ms, 1000);
    assert_eq!(
        decode(&encoded.topic, &encoded.payload),
        Ok(Message::Command(command.clone()))
    );

    assert_eq!(
        encode_command(&topic("report"), &command),
        Err(TransportError::WrongTopicKind {
            expected: iota_protocol::TopicKind::Command,
            actual: iota_protocol::TopicKind::Report,
        })
    );
}

#[test]
fn serial_gateway_and_linux_agent_share_the_same_ingress_boundary() {
    let mut gateway = AdapterContract::new(AdapterDescriptor {
        kind: AdapterKind::SerialGateway,
        ..descriptor(AdapterCapabilities::read_only())
    })
    .unwrap();
    gateway.start().unwrap();
    assert_eq!(
        gateway.ingest_from_source(SourceEnvelope {
            source: SourceIdentity::SerialGateway {
                gateway_id: "gw-01".into(),
                bus_id: "rs485-a".into(),
                address: 7,
            },
            event: AdapterEvent {
                received_at_ms: 10,
                topic: topic("manifest"),
                message: Message::Manifest(manifest()),
            },
        }),
        Ok(AdapterDisposition::ManifestRegistered)
    );

    let mut agent = AdapterContract::new(AdapterDescriptor {
        kind: AdapterKind::LinuxAgent,
        ..descriptor(AdapterCapabilities::read_only())
    })
    .unwrap();
    agent.start().unwrap();
    assert_eq!(
        agent.ingest_from_source(SourceEnvelope {
            source: SourceIdentity::LinuxAgent {
                agent_id: "host-01".into(),
            },
            event: AdapterEvent {
                received_at_ms: 10,
                topic: topic("manifest"),
                message: linux_manifest(),
            },
        }),
        Ok(AdapterDisposition::ManifestRegistered)
    );
}

#[test]
fn mqtt_direct_source_uses_the_same_decoded_ingress_boundary() {
    let mut adapter = AdapterContract::new(AdapterDescriptor {
        kind: AdapterKind::MqttDirect,
        ..descriptor(AdapterCapabilities::read_only())
    })
    .unwrap();
    adapter.start().unwrap();
    assert_eq!(
        adapter.ingest_source_frame(
            SourceIdentity::MqttDirect {
                client_id: "fan-01-client".into(),
            },
            AdapterFrame {
                received_at_ms: 10,
                topic: "iota/v1/lab/fan-01/manifest".into(),
                payload: br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#.to_vec(),
            },
        ),
        Ok(AdapterDisposition::ManifestRegistered)
    );
}

#[test]
fn decoded_frame_rejection_is_before_registry_mutation() {
    let mut adapter = AdapterContract::new(AdapterDescriptor {
        kind: AdapterKind::MqttDirect,
        ..descriptor(AdapterCapabilities::read_only())
    })
    .unwrap();
    adapter.start().unwrap();
    let bad = AdapterFrame {
        received_at_ms: 10,
        topic: "iota/v1/lab/fan-01/command".into(),
        payload: br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1000}"#.to_vec(),
    };
    assert_eq!(
        adapter.ingest_frame(bad),
        Err(AdapterError::Transport(TransportError::InboundCommand))
    );
    assert!(adapter.snapshot(&topic("report")).is_none());
}

#[test]
fn mqtt_source_metadata_is_validated_and_family_bound() {
    let mut adapter = AdapterContract::new(AdapterDescriptor {
        kind: AdapterKind::MqttDirect,
        ..descriptor(AdapterCapabilities::read_only())
    })
    .unwrap();
    adapter.start().unwrap();
    let frame = AdapterFrame {
        received_at_ms: 10,
        topic: "iota/v1/lab/fan-01/manifest".into(),
        payload: br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#.to_vec(),
    };
    assert_eq!(
        adapter.ingest_source_frame(
            SourceIdentity::MqttDirect {
                client_id: "BadClient".into(),
            },
            frame.clone(),
        ),
        Err(AdapterError::InvalidSource("client_id"))
    );
    assert_eq!(
        adapter.ingest_source_frame(
            SourceIdentity::LinuxAgent {
                agent_id: "host-01".into(),
            },
            frame,
        ),
        Err(AdapterError::SourceKindMismatch)
    );
    assert!(adapter.snapshot(&topic("report")).is_none());
}

#[test]
fn stopped_adapter_rejects_frames_before_decoding_or_source_use() {
    let mut adapter = AdapterContract::new(AdapterDescriptor {
        kind: AdapterKind::MqttDirect,
        ..descriptor(AdapterCapabilities::read_only())
    })
    .unwrap();
    adapter.start().unwrap();
    adapter.stop().unwrap();
    assert_eq!(
        adapter.ingest_source_frame(
            SourceIdentity::MqttDirect {
                client_id: "fan-01-client".into(),
            },
            AdapterFrame {
                received_at_ms: 10,
                topic: "malformed".into(),
                payload: b"not-json".to_vec(),
            },
        ),
        Err(AdapterError::InvalidLifecycle)
    );
}

#[test]
fn source_metadata_and_family_mismatches_are_rejected_without_mutation() {
    let mut gateway = AdapterContract::new(AdapterDescriptor {
        kind: AdapterKind::SerialGateway,
        ..descriptor(AdapterCapabilities::read_only())
    })
    .unwrap();
    gateway.start().unwrap();
    let event = AdapterEvent {
        received_at_ms: 10,
        topic: topic("manifest"),
        message: Message::Manifest(manifest()),
    };
    assert_eq!(
        gateway.ingest_from_source(SourceEnvelope {
            source: SourceIdentity::LinuxAgent {
                agent_id: "host-01".into(),
            },
            event: event.clone(),
        }),
        Err(AdapterError::SourceKindMismatch)
    );
    assert_eq!(
        gateway.ingest_from_source(SourceEnvelope {
            source: SourceIdentity::SerialGateway {
                gateway_id: "GW-01".into(),
                bus_id: "rs485-a".into(),
                address: 7,
            },
            event,
        }),
        Err(AdapterError::InvalidSource("gateway_id"))
    );
    assert!(gateway.snapshot(&topic("report")).is_none());
}

fn serial_descriptor() -> AdapterDescriptor {
    AdapterDescriptor {
        kind: AdapterKind::SerialGateway,
        max_devices: 4,
        ..descriptor(AdapterCapabilities::read_only())
    }
}

fn controllable_serial_descriptor() -> AdapterDescriptor {
    AdapterDescriptor {
        kind: AdapterKind::SerialGateway,
        max_devices: 4,
        ..descriptor(AdapterCapabilities::controllable())
    }
}

fn binding(address: u16, device_id: &str) -> SerialGatewayBinding {
    SerialGatewayBinding {
        gateway_id: "gw-01".into(),
        bus_id: "rs485-a".into(),
        address,
        site_id: "lab".into(),
        device_id: device_id.into(),
    }
}

fn serial_event(device_id: &str, received_at_ms: u64, message: Message) -> AdapterEvent {
    AdapterEvent {
        received_at_ms,
        topic: parse_topic(&format!(
            "iota/v1/lab/{device_id}/{}",
            match &message {
                Message::Manifest(_) => "manifest",
                Message::Availability(_) => "availability",
                Message::Report(_) => "report",
                Message::Ack(_) => "ack",
                Message::Command(_) => "command",
            }
        ))
        .unwrap(),
        message,
    }
}

#[test]
fn serial_gateway_keeps_subdevice_sessions_and_sequences_independent() {
    let mut gateway = SerialGatewayContract::new(
        serial_descriptor(),
        "gw-01",
        [binding(7, "temp-01"), binding(8, "temp-02")],
    )
    .unwrap();
    gateway.start().unwrap();

    for (address, device_id, boot_id, at) in [(7, "temp-01", 11, 10), (8, "temp-02", 21, 20)] {
        let source = SourceIdentity::SerialGateway {
            gateway_id: "gw-01".into(),
            bus_id: "rs485-a".into(),
            address,
        };
        assert_eq!(
            gateway.ingest_from_source(
                source.clone(),
                serial_event(device_id, at, Message::Manifest(manifest())),
            ),
            Ok(AdapterDisposition::ManifestRegistered)
        );
        assert_eq!(
            gateway.ingest_from_source(
                source.clone(),
                serial_event(
                    device_id,
                    at + 1,
                    Message::Availability(iota_protocol::Availability {
                        boot_id,
                        online: true,
                    }),
                ),
            ),
            Ok(AdapterDisposition::SessionStarted)
        );
        assert_eq!(
            gateway.ingest_from_source(
                source,
                serial_event(
                    device_id,
                    at + 2,
                    Message::Report(report_for(device_id, boot_id, 1)),
                ),
            ),
            Ok(AdapterDisposition::ReportAccepted)
        );
    }

    let stop_a = SourceIdentity::SerialGateway {
        gateway_id: "gw-01".into(),
        bus_id: "rs485-a".into(),
        address: 7,
    };
    assert_eq!(
        gateway.ingest_from_source(
            stop_a,
            serial_event(
                "temp-01",
                30,
                Message::Availability(iota_protocol::Availability {
                    boot_id: 11,
                    online: false,
                }),
            ),
        ),
        Ok(AdapterDisposition::SessionStopped)
    );
    assert!(!gateway.snapshot("lab", "temp-01").unwrap().online);
    assert_eq!(
        gateway.snapshot("lab", "temp-02").unwrap().last_seq,
        Some(1)
    );

    let source_b = SourceIdentity::SerialGateway {
        gateway_id: "gw-01".into(),
        bus_id: "rs485-a".into(),
        address: 8,
    };
    assert_eq!(
        gateway.ingest_from_source(
            source_b,
            serial_event("temp-02", 31, Message::Report(report_for("temp-02", 21, 2))),
        ),
        Ok(AdapterDisposition::ReportAccepted)
    );
}

#[test]
fn serial_gateway_rejects_unknown_or_conflicting_address_and_identity() {
    assert_eq!(
        SerialGatewayContract::new(
            serial_descriptor(),
            "gw-01",
            [binding(7, "temp-01"), binding(7, "temp-02")],
        ),
        Err(SerialGatewayError::DuplicateAddress {
            bus_id: "rs485-a".into(),
            address: 7,
        })
    );
    assert_eq!(
        SerialGatewayContract::new(
            serial_descriptor(),
            "gw-01",
            [binding(7, "temp-01"), binding(8, "temp-01")],
        ),
        Err(SerialGatewayError::DuplicateDevice {
            site_id: "lab".into(),
            device_id: "temp-01".into(),
        })
    );

    let mut gateway =
        SerialGatewayContract::new(serial_descriptor(), "gw-01", [binding(7, "temp-01")]).unwrap();
    gateway.start().unwrap();
    let event = serial_event("temp-01", 10, Message::Manifest(manifest()));
    assert_eq!(
        gateway.ingest_from_source(
            SourceIdentity::SerialGateway {
                gateway_id: "gw-02".into(),
                bus_id: "rs485-a".into(),
                address: 7,
            },
            event.clone(),
        ),
        Err(SerialGatewayError::GatewayMismatch)
    );
    assert_eq!(
        gateway.ingest_from_source(
            SourceIdentity::SerialGateway {
                gateway_id: "gw-01".into(),
                bus_id: "rs485-a".into(),
                address: 9,
            },
            event.clone(),
        ),
        Err(SerialGatewayError::UnknownAddress {
            bus_id: "rs485-a".into(),
            address: 9,
        })
    );
    assert_eq!(
        gateway.ingest_from_source(
            SourceIdentity::SerialGateway {
                gateway_id: "gw-01".into(),
                bus_id: "rs485-a".into(),
                address: 7,
            },
            serial_event("other-device", 10, Message::Manifest(manifest())),
        ),
        Err(SerialGatewayError::DeviceMismatch {
            bus_id: "rs485-a".into(),
            address: 7,
        })
    );
    assert!(gateway.snapshot("lab", "temp-01").is_none());
}

#[test]
fn serial_gateway_rejects_old_session_and_report_replay_per_subdevice() {
    let mut gateway =
        SerialGatewayContract::new(serial_descriptor(), "gw-01", [binding(7, "temp-01")]).unwrap();
    gateway.start().unwrap();
    let source = SourceIdentity::SerialGateway {
        gateway_id: "gw-01".into(),
        bus_id: "rs485-a".into(),
        address: 7,
    };
    gateway
        .ingest_from_source(
            source.clone(),
            serial_event("temp-01", 10, Message::Manifest(manifest())),
        )
        .unwrap();
    gateway
        .ingest_from_source(
            source.clone(),
            serial_event(
                "temp-01",
                11,
                Message::Availability(iota_protocol::Availability {
                    boot_id: 5,
                    online: true,
                }),
            ),
        )
        .unwrap();
    gateway
        .ingest_from_source(
            source.clone(),
            serial_event("temp-01", 12, Message::Report(report_for("temp-01", 5, 1))),
        )
        .unwrap();
    assert!(matches!(
        gateway.ingest_from_source(
            source.clone(),
            serial_event("temp-01", 13, Message::Report(report_for("temp-01", 5, 1)))
        ),
        Err(SerialGatewayError::Adapter(AdapterError::Registry(
            RegistryError::Replay { .. }
        )))
    ));
    gateway
        .ingest_from_source(
            source.clone(),
            serial_event(
                "temp-01",
                14,
                Message::Availability(iota_protocol::Availability {
                    boot_id: 6,
                    online: true,
                }),
            ),
        )
        .unwrap();
    assert!(matches!(
        gateway.ingest_from_source(
            source,
            serial_event("temp-01", 15, Message::Report(report_for("temp-01", 5, 2)))
        ),
        Err(SerialGatewayError::Adapter(AdapterError::Registry(
            RegistryError::OldSession { .. }
        )))
    ));
}

#[test]
fn linux_agent_allowlist_is_read_only_and_health_is_an_alert() {
    let mut agent = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power", "rpm"])],
    )
    .unwrap();
    assert!(!agent.descriptor().capabilities.commands);
    agent.start().unwrap();
    let source = SourceIdentity::LinuxAgent {
        agent_id: "host-01".into(),
    };
    assert_eq!(
        agent.ingest_from_source(
            source.clone(),
            AdapterEvent {
                received_at_ms: 10,
                topic: parse_topic("iota/v1/lab/fan-01/manifest").unwrap(),
                message: linux_manifest(),
            },
        ),
        Ok(AdapterDisposition::ManifestRegistered)
    );
    assert_eq!(
        agent.report_health(11, LinuxAgentHealth::DiskLow).unwrap(),
        iota_device::LinuxAgentHealthEvent {
            received_at_ms: 11,
            agent_id: "host-01".into(),
            health: LinuxAgentHealth::DiskLow,
        }
    );
    assert!(agent.snapshot("lab", "fan-01").is_some());
}

#[test]
fn linux_agent_ipc_rejects_writable_manifest_without_advancing_device_clock() {
    let contract = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power", "rpm"])],
    )
    .unwrap();
    let mut io = MemoryLinuxAgentIpc::new();
    for (at, payload) in [(20, MANIFEST), (10, LINUX_MANIFEST)] {
        let frame = LinuxAgentIpcFrame::device(at, "iota/v1/lab/fan-01/manifest", payload.to_vec());
        io.push_received(&frame.encode().unwrap());
    }
    let mut transport = LinuxAgentTransport::new(contract, io);
    transport.contract_mut().start().unwrap();
    assert_eq!(
        transport.poll(),
        Err(LinuxAgentIpcError::Contract(
            LinuxAgentError::WritablePoint("power".into())
        ))
    );
    assert!(transport.contract_mut().snapshot("lab", "fan-01").is_none());
    assert!(matches!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::Device {
            disposition: AdapterDisposition::ManifestRegistered,
            ..
        })
    ));
}

#[test]
fn linux_agent_rejects_unknown_agent_device_and_point() {
    let mut agent = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power"])],
    )
    .unwrap();
    agent.start().unwrap();
    let event = AdapterEvent {
        received_at_ms: 10,
        topic: parse_topic("iota/v1/lab/fan-01/manifest").unwrap(),
        message: linux_manifest(),
    };
    assert_eq!(
        agent.ingest_from_source(
            SourceIdentity::LinuxAgent {
                agent_id: "host-02".into(),
            },
            event.clone(),
        ),
        Err(LinuxAgentError::AgentMismatch)
    );
    assert_eq!(
        agent.ingest_from_source(
            SourceIdentity::LinuxAgent {
                agent_id: "host-01".into(),
            },
            AdapterEvent {
                topic: parse_topic("iota/v1/lab/unknown/manifest").unwrap(),
                ..event.clone()
            },
        ),
        Err(LinuxAgentError::UnknownDevice)
    );
    assert_eq!(
        agent.ingest_from_source(
            SourceIdentity::LinuxAgent {
                agent_id: "host-01".into(),
            },
            event,
        ),
        Err(LinuxAgentError::UnknownPoint("rpm".into()))
    );
}

#[test]
fn linux_agent_rejects_controllable_descriptor_and_health_clock_regression() {
    let mut descriptor = linux_descriptor();
    descriptor.capabilities = AdapterCapabilities::controllable();
    assert!(matches!(
        LinuxAgentContract::new(descriptor, "host-01", [linux_binding("fan-01", &["power"])]),
        Err(LinuxAgentError::Adapter(AdapterError::InvalidDescriptor(_)))
    ));
    let mut agent = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power"])],
    )
    .unwrap();
    agent.start().unwrap();
    agent.report_health(20, LinuxAgentHealth::Degraded).unwrap();
    assert_eq!(
        agent.report_health(19, LinuxAgentHealth::DiskLow),
        Err(LinuxAgentError::Adapter(AdapterError::ClockRegression {
            previous: 20,
            incoming: 19,
        }))
    );
}

#[test]
fn linux_agent_device_clocks_are_independent_from_each_other_and_health() {
    let mut agent = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [
            linux_binding("fan-01", &["power", "rpm"]),
            linux_binding("fan-02", &["power", "rpm"]),
        ],
    )
    .unwrap();
    agent.start().unwrap();
    for (device_id, at) in [("fan-01", 100), ("fan-02", 10)] {
        let source = SourceIdentity::LinuxAgent {
            agent_id: "host-01".into(),
        };
        agent
            .ingest_from_source(
                source.clone(),
                AdapterEvent {
                    received_at_ms: at,
                    topic: parse_topic(&format!("iota/v1/lab/{device_id}/manifest")).unwrap(),
                    message: linux_manifest(),
                },
            )
            .unwrap();
        agent
            .ingest_from_source(
                source,
                AdapterEvent {
                    received_at_ms: at + 1,
                    topic: parse_topic(&format!("iota/v1/lab/{device_id}/availability")).unwrap(),
                    message: Message::Availability(Availability {
                        boot_id: 1,
                        online: true,
                    }),
                },
            )
            .unwrap();
    }
    agent.report_health(5, LinuxAgentHealth::DiskLow).unwrap();
    assert!(agent.snapshot("lab", "fan-01").unwrap().online);
    assert!(agent.snapshot("lab", "fan-02").unwrap().online);
}

#[test]
fn linux_agent_ipc_frame_round_trips_and_reassembles_pipelined_input() {
    let device =
        LinuxAgentIpcFrame::device(10, "iota/v1/lab/fan-01/manifest", LINUX_MANIFEST.to_vec());
    let health = LinuxAgentIpcFrame::health(11, LinuxAgentHealth::DiskLow);
    assert_eq!(
        LinuxAgentIpcFrame::decode(&device.encode().unwrap()).unwrap(),
        device
    );
    assert_eq!(
        LinuxAgentIpcFrame::decode(&health.encode().unwrap()).unwrap(),
        health
    );

    let mut decoder = iota_device::LinuxAgentIpcDecoder::new();
    let first = device.encode().unwrap();
    let second = health.encode().unwrap();
    assert!(decoder.push(&first[..5]).unwrap().is_empty());
    let mut combined = first[5..].to_vec();
    combined.extend_from_slice(&second);
    assert_eq!(decoder.push(&combined).unwrap(), vec![device, health]);
}

#[test]
fn linux_agent_queued_alerts_and_receipts_reassemble_with_original_time_and_generation() {
    let boot = 0x0001_0203_0405_0607;
    let queued = LinuxAgentIpcFrame::queued_health(1234, LinuxAgentHealth::DiskLow, boot);
    let ack = LinuxAgentIpcFrame::health_ack(1234, LinuxAgentHealth::DiskLow, boot);
    let bytes = queued.encode().unwrap();
    let receipt = ack.encode().unwrap();
    // IA v1, original alert time, empty topic, nine-byte body and CRC-32.
    assert_eq!(
        &bytes[..18],
        &[b'I', b'A', 1, 3, 0, 0, 0, 0, 0, 0, 4, 210, 0, 0, 0, 0, 0, 9]
    );
    assert_eq!(&bytes[18..27], &[1, 0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(&bytes[27..], &[0x72, 0xb0, 0x98, 0xea]);
    assert_eq!(receipt[3], 4);
    assert_eq!(&receipt[4..27], &bytes[4..27]);
    assert_eq!(&receipt[27..], &[0x43, 0xa8, 0xaf, 0x9d]);
    let mut decoder = iota_device::LinuxAgentIpcDecoder::new();
    assert!(decoder.push(&bytes[..20]).unwrap().is_empty());
    let received = decoder.push(&[&bytes[20..], &receipt].concat()).unwrap();
    assert_eq!(received, [queued, ack]);
    assert!(received.iter().all(|f| f.health_boot_id() == Some(boot)));
}

fn queue_snapshot(boot_id: u64, seq: u64) -> LinuxAgentQueueStatus {
    LinuxAgentQueueStatus {
        boot_id,
        seq,
        pending_count: 2,
        capacity: iota_device::LINUX_AGENT_ALERT_CAPACITY,
        oldest_pending_at_ms: Some(30),
        last_alert_at_ms: Some(40),
        ack_timeout_ms: 5000,
    }
}

#[test]
fn linux_agent_queue_status_requires_a_strict_object_and_valid_envelope() {
    let mut frame = LinuxAgentIpcFrame::queue_status(41, queue_snapshot(7, 1)).unwrap();
    let mut bytes = frame.encode().unwrap();
    assert_eq!(&bytes[..4], b"IA\x01\x05");
    assert_eq!(&bytes[12..14], &[0, 0]);
    assert_eq!(
        &bytes[18..bytes.len() - 4],
        br#"{"boot_id":7,"seq":1,"pending_count":2,"capacity":1024,"oldest_pending_at_ms":30,"last_alert_at_ms":40,"ack_timeout_ms":5000}"#
    );
    assert_eq!(LinuxAgentIpcFrame::decode(&bytes).unwrap(), frame);
    bytes[19] ^= 1;
    assert_eq!(
        LinuxAgentIpcFrame::decode(&bytes),
        Err(LinuxAgentIpcError::CrcMismatch)
    );
    // Use a valid checksum for an invalid capacity to exercise the receiver's
    // own queue validation independently of the encoder.
    let json = String::from_utf8(frame.payload.clone()).unwrap();
    let wrong_capacity = json.replace("1024", "1023");
    bytes.truncate(18);
    bytes.extend_from_slice(wrong_capacity.as_bytes());
    bytes.extend_from_slice(&0xa9b6_4e82_u32.to_be_bytes());
    assert_eq!(
        LinuxAgentIpcFrame::decode(&bytes),
        Err(LinuxAgentIpcError::InvalidField("capacity"))
    );
    frame.topic = "wrong".into();
    assert!(frame.encode().is_err());
    frame.topic.clear();
    frame.health = Some(LinuxAgentHealth::DiskLow);
    assert!(frame.encode().is_err());
    frame.health = None;
    for body in [
        json.replace("{", r#"{"agent_id":"other","#),
        json.replace("{", r#"{"seq":1,"#),
        r#"{"boot_id":7,"seq":1,"pending_count":0,"capacity":1024,"ack_timeout_ms":5000}"#.into(),
        "[7,1,2,1024,30,40,5000]".into(),
        wrong_capacity,
    ] {
        frame.payload = body.into_bytes();
        assert!(frame.encode().is_err());
    }
}

#[test]
fn linux_agent_queue_status_checks_counts_times_and_receipt_deadlines() {
    use iota_protocol::MAX_COUNTER;
    let base = queue_snapshot(7, 1);
    let snapshot = |count, first, last| LinuxAgentQueueStatus {
        pending_count: count,
        oldest_pending_at_ms: first,
        last_alert_at_ms: last,
        ..base
    };
    for status in [
        snapshot(0, None, None),
        snapshot(0, None, Some(10)),
        snapshot(1, Some(1), Some(1)),
        snapshot(1024, Some(1), Some(MAX_COUNTER)),
        LinuxAgentQueueStatus {
            ack_timeout_ms: 1,
            ..base
        },
        LinuxAgentQueueStatus {
            ack_timeout_ms: 86_400_000,
            ..base
        },
    ] {
        // A logical alert time may be ahead of the wall clock.
        let frame = LinuxAgentIpcFrame::queue_status(1, status).unwrap();
        assert_eq!(
            LinuxAgentIpcFrame::decode(&frame.encode().unwrap()).unwrap(),
            frame
        );
    }
    for status in [
        snapshot(0, Some(10), Some(10)),
        snapshot(1, None, Some(10)),
        snapshot(1, Some(10), None),
        snapshot(1, Some(10), Some(20)),
        snapshot(2, Some(10), Some(10)),
        snapshot(2, Some(20), Some(10)),
        snapshot(1025, Some(1), Some(2000)),
        LinuxAgentQueueStatus {
            capacity: 1023,
            ..base
        },
        LinuxAgentQueueStatus {
            ack_timeout_ms: 0,
            ..base
        },
        LinuxAgentQueueStatus {
            ack_timeout_ms: 86_400_001,
            ..base
        },
    ] {
        assert!(LinuxAgentIpcFrame::queue_status(1, status).is_err());
    }
    for value in [0, MAX_COUNTER + 1] {
        assert!(LinuxAgentIpcFrame::queue_status(value, base).is_err());
        for status in [
            queue_snapshot(value, 1),
            queue_snapshot(1, value),
            snapshot(0, None, Some(value)),
            snapshot(1, Some(value), Some(value)),
        ] {
            assert!(LinuxAgentIpcFrame::queue_status(1, status).is_err());
        }
    }
}

#[test]
fn linux_agent_status_reassembles_without_advancing_alert_or_device_clocks() {
    let contract = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power", "rpm"])],
    )
    .unwrap();
    let mut transport = LinuxAgentTransport::new(contract, MemoryLinuxAgentIpc::new());
    let status = queue_snapshot(7, 1);
    let bytes = LinuxAgentIpcFrame::queue_status(50, status)
        .unwrap()
        .encode()
        .unwrap();
    transport.io_mut().push_received(&bytes);
    assert_eq!(
        transport.poll(),
        Err(LinuxAgentIpcError::Contract(LinuxAgentError::Adapter(
            AdapterError::InvalidLifecycle
        )))
    );
    transport.contract_mut().start().unwrap();
    let alert = LinuxAgentIpcFrame::queued_health(30, LinuxAgentHealth::DiskLow, 7);
    let device =
        LinuxAgentIpcFrame::device(10, "iota/v1/lab/fan-01/manifest", LINUX_MANIFEST.to_vec());
    transport.io_mut().push_received(&bytes[..22]);
    assert_eq!(transport.poll().unwrap(), None);
    transport.io_mut().push_received(&bytes[22..]);
    transport.io_mut().push_received(&alert.encode().unwrap());
    transport.io_mut().push_received(&device.encode().unwrap());
    assert_eq!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::QueueStatus {
            reported_at_ms: 50,
            status
        })
    );
    assert!(matches!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::QueuedHealth { boot_id: 7, .. })
    ));
    assert!(matches!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::Device { .. })
    ));
    assert!(transport.io_mut().transmitted().is_empty());
}

#[test]
fn linux_agent_status_rejects_replays_and_mixed_queue_generations_without_advancing() {
    let mut contract = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power", "rpm"])],
    )
    .unwrap();
    contract.start().unwrap();
    let status =
        |boot, seq| LinuxAgentIpcFrame::queue_status(50, queue_snapshot(boot, seq)).unwrap();
    let mut io = MemoryLinuxAgentIpc::new();
    for frame in [
        status(7, 1),
        status(7, 3),
        status(7, 3),
        status(7, 2),
        status(8, 4),
        LinuxAgentIpcFrame::queued_health(80, LinuxAgentHealth::DiskLow, 8),
        status(7, 4),
    ] {
        io.push_received(&frame.encode().unwrap());
    }
    let mut transport = LinuxAgentTransport::new(contract, io);
    for seq in [1, 3] {
        assert_eq!(
            transport.poll().unwrap(),
            Some(LinuxAgentIpcIngress::QueueStatus {
                reported_at_ms: 50,
                status: queue_snapshot(7, seq)
            })
        );
    }
    for field in ["seq", "seq", "boot_id", "boot_id"] {
        assert_eq!(
            transport.poll(),
            Err(LinuxAgentIpcError::InvalidField(field))
        );
    }
    assert_eq!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::QueueStatus {
            reported_at_ms: 50,
            status: queue_snapshot(7, 4)
        })
    );
    let mut io = MemoryLinuxAgentIpc::new();
    for frame in [
        status(6, 8),
        status(7, 5),
        LinuxAgentIpcFrame::queued_health(30, LinuxAgentHealth::DiskLow, 8),
        status(9, 1),
        status(8, 1),
    ] {
        io.push_received(&frame.encode().unwrap());
    }
    let mut next = LinuxAgentTransport::new(transport.into_contract(), io);
    for _ in 0..2 {
        assert_eq!(
            next.poll(),
            Err(LinuxAgentIpcError::InvalidField("boot_id"))
        );
    }
    assert!(matches!(
        next.poll().unwrap(),
        Some(LinuxAgentIpcIngress::QueuedHealth { boot_id: 8, .. })
    ));
    assert_eq!(
        next.poll(),
        Err(LinuxAgentIpcError::InvalidField("boot_id"))
    );
    assert_eq!(
        next.poll().unwrap(),
        Some(LinuxAgentIpcIngress::QueueStatus {
            reported_at_ms: 50,
            status: queue_snapshot(8, 1)
        })
    );
}

#[test]
fn linux_agent_queued_alerts_and_receipts_reject_invalid_counters_and_damaged_bodies() {
    use iota_protocol::MAX_COUNTER;
    let health = LinuxAgentHealth::DiskLow;
    for build in [
        LinuxAgentIpcFrame::queued_health,
        LinuxAgentIpcFrame::health_ack,
    ] {
        for invalid in [0, MAX_COUNTER + 1] {
            assert_eq!(
                build(invalid, health, 1).encode(),
                Err(LinuxAgentIpcError::InvalidField("received_at_ms"))
            );
            assert_eq!(
                build(1, health, invalid).encode(),
                Err(LinuxAgentIpcError::InvalidField("boot_id"))
            );
        }
        let mut frame = build(MAX_COUNTER, health, MAX_COUNTER);
        let mut corrupt = frame.encode().unwrap();
        corrupt[26] ^= 1;
        assert_eq!(
            LinuxAgentIpcFrame::decode(&corrupt),
            Err(LinuxAgentIpcError::CrcMismatch)
        );
        frame.payload.pop();
        assert!(frame.encode().is_err());
    }
    // The CRC is valid for this zero-generation alert.
    let invalid_boot = [
        b'I', b'A', 1, 3, 0, 0, 0, 0, 0, 0, 4, 210, 0, 0, 0, 0, 0, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        0x9f, 0x38, 0x2f, 0x1c,
    ];
    assert_eq!(
        LinuxAgentIpcFrame::decode(&invalid_boot),
        Err(LinuxAgentIpcError::InvalidField("boot_id"))
    );
}

#[test]
fn linux_agent_receipts_are_explicit_outbound_only_and_replay_keeps_its_identity() {
    let mut contract = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("host-disk", &["disk_available_bytes"])],
    )
    .unwrap();
    contract.start().unwrap();
    let health = LinuxAgentHealth::DiskRecovered;
    let event = iota_device::LinuxAgentHealthEvent {
        received_at_ms: 30,
        agent_id: "host-01".into(),
        health,
    };
    for boot_id in [1, 2] {
        let mut io = MemoryLinuxAgentIpc::new();
        for frame in [
            LinuxAgentIpcFrame::health_ack(40, health, boot_id),
            LinuxAgentIpcFrame::queued_health(30, health, boot_id),
            LinuxAgentIpcFrame::queued_health(29, health, boot_id),
        ] {
            io.push_received(&frame.encode().unwrap());
        }
        let mut transport = LinuxAgentTransport::new(contract, io);
        assert_eq!(
            transport.poll(),
            Err(LinuxAgentIpcError::InvalidField("direction"))
        );
        assert_eq!(
            transport.poll().unwrap(),
            Some(LinuxAgentIpcIngress::QueuedHealth {
                event: event.clone(),
                boot_id
            })
        );
        let wrong_agent = iota_device::LinuxAgentHealthEvent {
            agent_id: "other".into(),
            ..event.clone()
        };
        assert_eq!(
            transport.acknowledge_health(&wrong_agent, boot_id),
            Err(LinuxAgentIpcError::Contract(LinuxAgentError::AgentMismatch))
        );
        assert!(transport.io_mut().transmitted().is_empty());
        transport.acknowledge_health(&event, boot_id).unwrap();
        assert_eq!(
            LinuxAgentIpcFrame::decode(transport.io_mut().transmitted()).unwrap(),
            LinuxAgentIpcFrame::health_ack(30, health, boot_id)
        );
        assert_eq!(
            transport.poll(),
            Err(LinuxAgentIpcError::Contract(LinuxAgentError::Adapter(
                AdapterError::ClockRegression {
                    previous: 30,
                    incoming: 29
                }
            )))
        );
        contract = transport.into_contract();
    }
}

#[test]
fn linux_agent_transport_routes_device_frames_and_health_alerts() {
    let contract = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power", "rpm"])],
    )
    .unwrap();
    let mut io = MemoryLinuxAgentIpc::new();
    let manifest =
        LinuxAgentIpcFrame::device(10, "iota/v1/lab/fan-01/manifest", LINUX_MANIFEST.to_vec())
            .encode()
            .unwrap();
    let health = LinuxAgentIpcFrame::health(11, LinuxAgentHealth::DiskLow)
        .encode()
        .unwrap();
    io.push_received(&manifest[..7]);
    let mut transport = LinuxAgentTransport::new(contract, io);
    transport.contract_mut().start().unwrap();
    assert!(transport.poll().unwrap().is_none());
    transport.io_mut().push_received(&manifest[7..]);
    transport.io_mut().push_received(&health);
    assert!(matches!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::Device {
            disposition: AdapterDisposition::ManifestRegistered,
            ..
        })
    ));
    assert_eq!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::Health(
            iota_device::LinuxAgentHealthEvent {
                received_at_ms: 11,
                agent_id: "host-01".into(),
                health: LinuxAgentHealth::DiskLow,
            }
        ))
    );
    assert!(transport.io_mut().transmitted().is_empty());
}

#[test]
fn linux_agent_ipc_rejects_unknown_device_then_processes_known_frame() {
    let contract = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power", "rpm"])],
    )
    .unwrap();
    let unknown =
        LinuxAgentIpcFrame::device(10, "iota/v1/lab/unknown/manifest", LINUX_MANIFEST.to_vec())
            .encode()
            .unwrap();
    let known =
        LinuxAgentIpcFrame::device(11, "iota/v1/lab/fan-01/manifest", LINUX_MANIFEST.to_vec())
            .encode()
            .unwrap();
    let mut io = MemoryLinuxAgentIpc::new();
    io.push_received(&unknown);
    io.push_received(&known);
    let mut transport = LinuxAgentTransport::new(contract, io);
    transport.contract_mut().start().unwrap();
    assert_eq!(
        transport.poll(),
        Err(LinuxAgentIpcError::Contract(LinuxAgentError::UnknownDevice))
    );
    assert!(matches!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::Device {
            disposition: AdapterDisposition::ManifestRegistered,
            ..
        })
    ));
}

#[test]
fn linux_agent_ipc_rejects_crc_and_health_clock_regression() {
    let frame = LinuxAgentIpcFrame::health(20, LinuxAgentHealth::Degraded)
        .encode()
        .unwrap();
    let mut bad_crc = frame.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 1;
    assert_eq!(
        LinuxAgentIpcFrame::decode(&bad_crc),
        Err(LinuxAgentIpcError::CrcMismatch)
    );

    let contract = LinuxAgentContract::new(
        linux_descriptor(),
        "host-01",
        [linux_binding("fan-01", &["power"])],
    )
    .unwrap();
    let mut io = MemoryLinuxAgentIpc::new();
    io.push_received(
        &LinuxAgentIpcFrame::health(20, LinuxAgentHealth::Degraded)
            .encode()
            .unwrap(),
    );
    io.push_received(
        &LinuxAgentIpcFrame::health(19, LinuxAgentHealth::DiskLow)
            .encode()
            .unwrap(),
    );
    let mut transport = LinuxAgentTransport::new(contract, io);
    transport.contract_mut().start().unwrap();
    assert!(matches!(
        transport.poll().unwrap(),
        Some(LinuxAgentIpcIngress::Health(_))
    ));
    assert_eq!(
        transport.poll(),
        Err(LinuxAgentIpcError::Contract(LinuxAgentError::Adapter(
            AdapterError::ClockRegression {
                previous: 20,
                incoming: 19,
            }
        )))
    );
}

#[test]
fn serial_wire_frame_round_trips_with_crc_and_transport_reassembles_half_frame() {
    let frame = SerialWireFrame {
        address: 7,
        kind: SerialFrameKind::Manifest,
        payload: MANIFEST.to_vec(),
    };
    let encoded = frame.encode().unwrap();
    assert_eq!(SerialWireFrame::decode(&encoded).unwrap(), frame);

    let contract =
        SerialGatewayContract::new(serial_descriptor(), "gw-01", [binding(7, "temp-01")]).unwrap();
    let mut port = MemorySerialPort::new();
    port.push_received(&encoded[..3]);
    let mut transport = SerialGatewayTransport::new(contract, port, "rs485-a").unwrap();
    transport.contract_mut().start().unwrap();
    assert!(transport.poll(10).unwrap().is_none());
    let remaining = &encoded[3..];
    transport.port_mut().push_received(remaining);
    let ingress = transport.poll(10).unwrap().unwrap();
    assert_eq!(ingress.disposition, AdapterDisposition::ManifestRegistered);
    assert_eq!(ingress.frame.topic, MANIFEST_TOPIC);

    // A complete frame remains equivalent to the reassembled path.
    let mut complete_port = MemorySerialPort::new();
    complete_port.push_received(&encoded);
    let contract =
        SerialGatewayContract::new(serial_descriptor(), "gw-01", [binding(7, "temp-01")]).unwrap();
    let mut complete = SerialGatewayTransport::new(contract, complete_port, "rs485-a").unwrap();
    complete.contract_mut().start().unwrap();
    let ingress = complete.poll(10).unwrap().unwrap();
    assert_eq!(ingress.disposition, AdapterDisposition::ManifestRegistered);
    assert_eq!(ingress.frame.topic, MANIFEST_TOPIC);
    assert!(!remaining.is_empty());
}

#[test]
fn serial_transport_reassembles_pipelined_frames_and_skips_noise() {
    let first = SerialWireFrame {
        address: 7,
        kind: SerialFrameKind::Manifest,
        payload: MANIFEST.to_vec(),
    }
    .encode()
    .unwrap();
    let second = SerialWireFrame {
        address: 7,
        kind: SerialFrameKind::Availability,
        payload: br#"{"boot_id":8,"online":true}"#.to_vec(),
    }
    .encode()
    .unwrap();
    let mut port = MemorySerialPort::new();
    port.push_received(&[0x00, 0xff, 0x13]);
    port.push_received(&first);
    port.push_received(&second);
    let contract =
        SerialGatewayContract::new(serial_descriptor(), "gw-01", [binding(7, "temp-01")]).unwrap();
    let mut transport = SerialGatewayTransport::new(contract, port, "rs485-a").unwrap();
    transport.contract_mut().start().unwrap();
    assert_eq!(
        transport.poll(10).unwrap().unwrap().disposition,
        AdapterDisposition::ManifestRegistered
    );
    assert_eq!(
        transport.poll(11).unwrap().unwrap().disposition,
        AdapterDisposition::SessionStarted
    );
    assert!(transport.poll(12).unwrap().is_none());
}

#[test]
fn serial_transport_recovers_after_unknown_address() {
    let unknown = SerialWireFrame {
        address: 8,
        kind: SerialFrameKind::Manifest,
        payload: MANIFEST.to_vec(),
    }
    .encode()
    .unwrap();
    let known = SerialWireFrame {
        address: 7,
        kind: SerialFrameKind::Manifest,
        payload: MANIFEST.to_vec(),
    }
    .encode()
    .unwrap();
    let mut port = MemorySerialPort::new();
    port.push_received(&unknown);
    port.push_received(&known);
    let contract =
        SerialGatewayContract::new(serial_descriptor(), "gw-01", [binding(7, "temp-01")]).unwrap();
    let mut transport = SerialGatewayTransport::new(contract, port, "rs485-a").unwrap();
    transport.contract_mut().start().unwrap();
    assert_eq!(
        transport.poll(10),
        Err(SerialTransportError::UnknownAddress(8))
    );
    assert_eq!(
        transport.poll(11).unwrap().unwrap().disposition,
        AdapterDisposition::ManifestRegistered
    );
}

#[test]
fn serial_transport_publishes_idempotent_commands_with_same_wire_payload() {
    let mut gateway = SerialGatewayContract::new(
        controllable_serial_descriptor(),
        "gw-01",
        [binding(7, "temp-01")],
    )
    .unwrap();
    gateway.start().unwrap();
    let source = SourceIdentity::SerialGateway {
        gateway_id: "gw-01".into(),
        bus_id: "rs485-a".into(),
        address: 7,
    };
    gateway
        .ingest_from_source(
            source.clone(),
            serial_event("temp-01", 10, Message::Manifest(manifest())),
        )
        .unwrap();
    gateway
        .ingest_from_source(
            source.clone(),
            serial_event(
                "temp-01",
                11,
                Message::Availability(iota_protocol::Availability {
                    boot_id: 8,
                    online: true,
                }),
            ),
        )
        .unwrap();
    gateway
        .ingest_from_source(
            source,
            serial_event("temp-01", 12, Message::Report(report_for("temp-01", 8, 1))),
        )
        .unwrap();
    let command = match decode(
        "iota/v1/lab/temp-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-serial-1","point":"power","value":true,"expires_at_ms":1000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => panic!("wrong message"),
    };
    let mut port = MemorySerialPort::new();
    let mut transport = SerialGatewayTransport::new(gateway, port, "rs485-a").unwrap();
    assert_eq!(
        transport.publish_command(13, 7, command.clone()).unwrap(),
        CommandDisposition::Recorded
    );
    assert_eq!(
        transport.publish_command(13, 7, command).unwrap(),
        CommandDisposition::AlreadyRecorded
    );
    port = transport.port_mut().clone();
    let bytes = port.transmitted();
    let first_len =
        SERIAL_HEADER_BYTES_FOR_TEST + usize::from(u16::from_be_bytes([bytes[6], bytes[7]])) + 2;
    let first = SerialWireFrame::decode(&bytes[..first_len]).unwrap();
    let second = SerialWireFrame::decode(&bytes[first_len..]).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.kind, SerialFrameKind::Command);
}

const SERIAL_HEADER_BYTES_FOR_TEST: usize = 8;

#[test]
fn serial_port_config_rejects_missing_or_zero_values_without_opening_io() {
    for (field, config) in [
        (
            "path",
            SerialPortConfig {
                path: " ".into(),
                baud_rate: 115_200,
                data_bits: serialport::DataBits::Eight,
                parity: serialport::Parity::None,
                stop_bits: serialport::StopBits::One,
                flow_control: serialport::FlowControl::None,
                timeout_ms: 10,
            },
        ),
        (
            "baud_rate",
            SerialPortConfig {
                path: "/dev/ttyUSB0".into(),
                baud_rate: 0,
                data_bits: serialport::DataBits::Eight,
                parity: serialport::Parity::None,
                stop_bits: serialport::StopBits::One,
                flow_control: serialport::FlowControl::None,
                timeout_ms: 10,
            },
        ),
        (
            "timeout_ms",
            SerialPortConfig {
                path: "/dev/ttyUSB0".into(),
                baud_rate: 115_200,
                data_bits: serialport::DataBits::Eight,
                parity: serialport::Parity::None,
                stop_bits: serialport::StopBits::One,
                flow_control: serialport::FlowControl::None,
                timeout_ms: 0,
            },
        ),
    ] {
        assert_eq!(
            config.validate(),
            Err(SerialTransportError::InvalidConfig(field))
        );
    }
}

#[test]
fn serial_wire_frame_rejects_crc_version_address_kind_and_length_errors() {
    let frame = SerialWireFrame {
        address: 7,
        kind: SerialFrameKind::Report,
        payload: b"payload".to_vec(),
    };
    let encoded = frame.encode().unwrap();
    let mut bad_crc = encoded.clone();
    bad_crc[8] ^= 1;
    assert_eq!(
        SerialWireFrame::decode(&bad_crc),
        Err(SerialTransportError::CrcMismatch)
    );
    let mut bad_version = encoded.clone();
    bad_version[2] = 9;
    assert_eq!(
        SerialWireFrame::decode(&bad_version),
        Err(SerialTransportError::UnsupportedVersion(9))
    );
    let mut bad_address = encoded.clone();
    bad_address[3] = 0;
    bad_address[4] = 0;
    assert_eq!(
        SerialWireFrame::decode(&bad_address),
        Err(SerialTransportError::InvalidAddress)
    );
    let mut bad_kind = encoded.clone();
    bad_kind[5] = 99;
    assert_eq!(
        SerialWireFrame::decode(&bad_kind),
        Err(SerialTransportError::UnknownKind(99))
    );
    let mut bad_length = encoded.clone();
    bad_length[6] = 0;
    bad_length[7] = 100;
    assert_eq!(
        SerialWireFrame::decode(&bad_length),
        Err(SerialTransportError::Incomplete)
    );
}

#[test]
fn serial_transport_rejects_inbound_commands_and_unknown_addresses() {
    let command = SerialWireFrame {
        address: 7,
        kind: SerialFrameKind::Command,
        payload: br#"{"boot_id":1,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1000}"#.to_vec(),
    };
    let mut port = MemorySerialPort::new();
    port.push_received(&command.encode().unwrap());
    let contract =
        SerialGatewayContract::new(serial_descriptor(), "gw-01", [binding(7, "temp-01")]).unwrap();
    let mut transport = SerialGatewayTransport::new(contract, port, "rs485-a").unwrap();
    transport.contract_mut().start().unwrap();
    assert_eq!(
        transport.poll(10),
        Err(SerialTransportError::InboundCommand)
    );

    let unknown = SerialWireFrame {
        address: 8,
        kind: SerialFrameKind::Manifest,
        payload: MANIFEST.to_vec(),
    };
    let mut port = MemorySerialPort::new();
    port.push_received(&unknown.encode().unwrap());
    let contract =
        SerialGatewayContract::new(serial_descriptor(), "gw-01", [binding(7, "temp-01")]).unwrap();
    let mut transport = SerialGatewayTransport::new(contract, port, "rs485-a").unwrap();
    transport.contract_mut().start().unwrap();
    assert_eq!(
        transport.poll(10),
        Err(SerialTransportError::UnknownAddress(8))
    );
}
