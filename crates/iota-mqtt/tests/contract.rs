//! MQTT adapter contract tests using an in-memory broker substitute.

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use std::collections::VecDeque;

use iota_device::{AdapterDisposition, AdapterLifecycle, OutboundCommand};
use iota_mqtt::{
    IOTA_MQTT_QOS, MqttAdapter, MqttAdapterError, MqttConfig, MqttConnection, MqttConnectionError,
    MqttLifecycle, MqttMessage, MqttQos, PublishStatus, RumqttcConnection,
};
use iota_protocol::{Message, TopicKind, decode, parse_topic};
use iota_site_service::SiteService;

const MANIFEST: &[u8] = br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
const AVAILABILITY: &[u8] = br#"{"boot_id":8,"online":true}"#;
const REPORT: &[u8] = br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0}}"#;

#[derive(Debug, Default)]
struct FakeConnection {
    connects: usize,
    disconnects: usize,
    subscriptions: Vec<(String, MqttQos)>,
    incoming: VecDeque<Result<Option<MqttMessage>, MqttConnectionError>>,
    publishes: Vec<(String, Vec<u8>, MqttQos)>,
    publish_results: VecDeque<Result<PublishStatus, MqttConnectionError>>,
}

impl MqttConnection for FakeConnection {
    fn connect(&mut self, _config: &MqttConfig) -> Result<(), MqttConnectionError> {
        self.connects += 1;
        Ok(())
    }

    fn subscribe(&mut self, topic_filter: &str, qos: MqttQos) -> Result<(), MqttConnectionError> {
        self.subscriptions.push((topic_filter.to_owned(), qos));
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<MqttMessage>, MqttConnectionError> {
        self.incoming.pop_front().unwrap_or(Ok(None))
    }

    fn publish(
        &mut self,
        topic: &str,
        payload: &[u8],
        qos: MqttQos,
    ) -> Result<PublishStatus, MqttConnectionError> {
        self.publishes
            .push((topic.to_owned(), payload.to_vec(), qos));
        self.publish_results
            .pop_front()
            .unwrap_or(Ok(PublishStatus::Accepted))
    }

    fn disconnect(&mut self) -> Result<(), MqttConnectionError> {
        self.disconnects += 1;
        Ok(())
    }
}

fn adapter() -> MqttAdapter<FakeConnection> {
    let mut config = MqttConfig::new("mqtt://broker", "lab", "site-client").unwrap();
    config.allow_device("fan-01").unwrap();
    MqttAdapter::new(config, FakeConnection::default()).unwrap()
}

#[test]
fn rumqttc_connect_does_not_claim_an_unreachable_broker_is_running() {
    let config = MqttConfig::new("mqtt://127.0.0.1:1", "lab", "site-client").unwrap();
    let mut connection =
        RumqttcConnection::default().with_connect_timeout(std::time::Duration::from_millis(200));
    let error = connection
        .connect(&config)
        .expect_err("port 1 must not accept MQTT");
    assert!(matches!(
        error,
        MqttConnectionError::Permanent(_) | MqttConnectionError::Retryable(_)
    ));
}

#[test]
fn rumqttc_credential_rotation_updates_only_the_next_connection() {
    let mut connection = RumqttcConnection::new(Some("old-user".into()), Some("old-pass".into()));
    connection.set_credentials(Some("new-user".into()), Some("new-pass".into()));
    let debug = format!("{connection:?}");
    assert!(debug.contains("username: Some(\"<redacted>\")"));
    assert!(debug.contains("password: Some(\"<redacted>\")"));
    assert!(!debug.contains("old-user"));
    assert!(!debug.contains("new-pass"));
}

#[test]
fn config_rejects_a_second_client_identity_in_the_broker_url() {
    assert!(matches!(
        MqttConfig::new(
            "mqtt://127.0.0.1:1883?client_id=other",
            "lab",
            "site-client"
        ),
        Err(iota_mqtt::ConfigError::InvalidField("broker_url"))
    ));
}

#[test]
fn config_rejects_broker_url_userinfo_and_plain_mqtt_tls_downgrade() {
    assert!(matches!(
        MqttConfig::new("mqtt://user:password@broker", "lab", "site-client"),
        Err(iota_mqtt::ConfigError::InvalidField("broker_url"))
    ));

    let config = MqttConfig::new("mqtt://broker", "lab", "site-client")
        .unwrap()
        .with_tls_files("ca.pem", None, None);
    let mut connection = RumqttcConnection::default();
    let error = connection
        .connect(&config)
        .expect_err("TLS material must never be silently ignored for mqtt://");
    assert!(matches!(
        error,
        MqttConnectionError::Permanent(message) if message.contains("tls_paths_require_mqtts")
    ));
}

#[test]
fn adapter_constructor_revalidates_builder_mutations() {
    let config = MqttConfig::new("mqtt://broker", "lab", "site-client")
        .unwrap()
        .with_credential_ref("");
    assert!(matches!(
        MqttAdapter::new(config, FakeConnection::default()),
        Err(MqttAdapterError::Config(_))
    ));
}

fn frame(topic: &str, payload: &[u8]) -> MqttMessage {
    MqttMessage {
        topic: topic.into(),
        payload: payload.to_vec(),
        retained: false,
        qos: IOTA_MQTT_QOS,
    }
}

fn command() -> OutboundCommand {
    let message = match decode(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#,
    )
    .unwrap()
    {
        Message::Command(command) => command,
        _ => unreachable!(),
    };
    iota_device::encode_command(
        &parse_topic("iota/v1/lab/fan-01/command").unwrap(),
        &message,
    )
    .unwrap()
}

#[test]
fn connect_uses_qos_one_for_each_site_subscription_and_reconnects_with_subscriptions() {
    let mut adapter = adapter();
    adapter.connect().unwrap();
    assert_eq!(adapter.lifecycle(), MqttLifecycle::Running);
    assert_eq!(adapter.contract().lifecycle(), AdapterLifecycle::Running);
    assert_eq!(adapter.connection().subscriptions.len(), 4);
    assert!(
        adapter
            .connection()
            .subscriptions
            .iter()
            .all(|(_, qos)| *qos == IOTA_MQTT_QOS)
    );

    adapter
        .connection_mut()
        .incoming
        .push_back(Err(MqttConnectionError::Retryable("broker down".into())));
    assert!(matches!(
        adapter.receive(10),
        Err(MqttAdapterError::Connection(
            MqttConnectionError::Retryable(_)
        ))
    ));
    assert_eq!(adapter.lifecycle(), MqttLifecycle::Reconnecting);
    adapter.reconnect().unwrap();
    assert_eq!(adapter.connection().connects, 2);
    assert_eq!(adapter.connection().subscriptions.len(), 8);
    assert_eq!(adapter.contract().lifecycle(), AdapterLifecycle::Running);
}

#[test]
fn ingress_rejects_wrong_qos_retained_non_manifest_and_cross_scope_topics() {
    let mut adapter = adapter();
    adapter.connect().unwrap();

    let mut wrong_qos = frame("iota/v1/lab/fan-01/manifest", MANIFEST);
    wrong_qos.qos = MqttQos::AtMostOnce;
    adapter
        .connection_mut()
        .incoming
        .push_back(Ok(Some(wrong_qos)));
    assert!(matches!(
        adapter.receive(10),
        Err(MqttAdapterError::WrongQos { .. })
    ));
    assert!(
        adapter
            .contract()
            .snapshot(&parse_topic("iota/v1/lab/fan-01/report").unwrap())
            .is_none()
    );

    let mut retained = frame("iota/v1/lab/fan-01/availability", AVAILABILITY);
    retained.retained = true;
    adapter
        .connection_mut()
        .incoming
        .push_back(Ok(Some(retained)));
    assert!(matches!(
        adapter.receive(11),
        Err(MqttAdapterError::RetainedMessage(TopicKind::Availability))
    ));

    adapter
        .connection_mut()
        .incoming
        .push_back(Ok(Some(frame("iota/v1/other/fan-01/manifest", MANIFEST))));
    assert!(matches!(
        adapter.receive(12),
        Err(MqttAdapterError::UnauthorizedTopic(_))
    ));
    adapter
        .connection_mut()
        .incoming
        .push_back(Ok(Some(frame("iota/v1/lab/other-01/manifest", MANIFEST))));
    assert!(matches!(
        adapter.receive(13),
        Err(MqttAdapterError::UnauthorizedTopic(_))
    ));
}

#[test]
fn inbound_command_and_old_session_are_rejected_without_mutating_contract() {
    let mut adapter = adapter();
    adapter.connect().unwrap();
    adapter.connection_mut().incoming.push_back(Ok(Some(frame(
        "iota/v1/lab/fan-01/command",
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#,
    ))));
    assert!(matches!(
        adapter.receive(10),
        Err(MqttAdapterError::InboundCommand)
    ));

    for (at, topic, payload) in [
        (20, "iota/v1/lab/fan-01/manifest", MANIFEST),
        (21, "iota/v1/lab/fan-01/availability", AVAILABILITY),
        (22, "iota/v1/lab/fan-01/report", REPORT),
    ] {
        adapter
            .connection_mut()
            .incoming
            .push_back(Ok(Some(frame(topic, payload))));
        assert!(adapter.receive(at).unwrap().is_some());
    }
    adapter.connection_mut().incoming.push_back(Ok(Some(frame(
        "iota/v1/lab/fan-01/availability",
        br#"{"boot_id":9,"online":true}"#,
    ))));
    assert_eq!(
        adapter.receive(23).unwrap().unwrap().disposition,
        AdapterDisposition::SessionStarted
    );
    adapter
        .connection_mut()
        .incoming
        .push_back(Ok(Some(frame("iota/v1/lab/fan-01/report", REPORT))));
    assert!(matches!(
        adapter.receive(24),
        Err(MqttAdapterError::Adapter(_))
    ));
}

#[test]
fn receive_frame_can_be_committed_to_site_service_after_adapter_validation() {
    let mut adapter = adapter();
    adapter.connect().unwrap();
    adapter
        .connection_mut()
        .incoming
        .push_back(Ok(Some(frame("iota/v1/lab/fan-01/manifest", MANIFEST))));
    let ingress = adapter.receive_frame(10).unwrap().unwrap();
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut service = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    service.ingest_adapter_frame(ingress.frame).unwrap();
    assert_eq!(service.snapshot(None).devices[0].device_id, "fan-01");
}

#[test]
fn publish_status_is_explicit_and_stop_blocks_all_io() {
    let mut adapter = adapter();
    adapter.connect().unwrap();
    for (at, topic, payload) in [
        (10, "iota/v1/lab/fan-01/manifest", MANIFEST),
        (11, "iota/v1/lab/fan-01/availability", AVAILABILITY),
        (12, "iota/v1/lab/fan-01/report", REPORT),
    ] {
        adapter
            .connection_mut()
            .incoming
            .push_back(Ok(Some(frame(topic, payload))));
        adapter.receive(at).unwrap();
    }
    adapter
        .connection_mut()
        .publish_results
        .push_back(Ok(PublishStatus::Uncertain));
    let result = adapter.publish_command(20, command()).unwrap();
    assert_eq!(result.status, PublishStatus::Uncertain);
    assert_eq!(adapter.connection().publishes[0].2, IOTA_MQTT_QOS);

    adapter.stop().unwrap();
    assert_eq!(adapter.lifecycle(), MqttLifecycle::Stopped);
    assert!(matches!(
        adapter.receive(21),
        Err(MqttAdapterError::InvalidLifecycle { .. })
    ));
    assert!(matches!(
        adapter.publish_command(21, command()),
        Err(MqttAdapterError::InvalidLifecycle { .. })
    ));
    assert!(matches!(
        adapter.reconnect(),
        Err(MqttAdapterError::InvalidLifecycle { .. })
    ));
}

#[test]
fn retryable_publish_error_enters_reconnecting_without_claiming_delivery() {
    let mut adapter = adapter();
    adapter.connect().unwrap();
    for (at, topic, payload) in [
        (10, "iota/v1/lab/fan-01/manifest", MANIFEST),
        (11, "iota/v1/lab/fan-01/availability", AVAILABILITY),
        (12, "iota/v1/lab/fan-01/report", REPORT),
    ] {
        adapter
            .connection_mut()
            .incoming
            .push_back(Ok(Some(frame(topic, payload))));
        adapter.receive(at).unwrap();
    }
    adapter
        .connection_mut()
        .publish_results
        .push_back(Err(MqttConnectionError::Retryable("broker down".into())));
    assert!(matches!(
        adapter.publish_command(20, command()),
        Err(MqttAdapterError::Connection(
            MqttConnectionError::Retryable(_)
        ))
    ));
    assert_eq!(adapter.lifecycle(), MqttLifecycle::Reconnecting);
    assert_eq!(adapter.contract().lifecycle(), AdapterLifecycle::Running);
}

#[test]
fn definite_publish_rejection_does_not_leave_stale_contract_command_evidence() {
    let mut adapter = adapter();
    adapter.connect().unwrap();
    for (at, topic, payload) in [
        (10, "iota/v1/lab/fan-01/manifest", MANIFEST),
        (11, "iota/v1/lab/fan-01/availability", AVAILABILITY),
        (12, "iota/v1/lab/fan-01/report", REPORT),
    ] {
        adapter
            .connection_mut()
            .incoming
            .push_back(Ok(Some(frame(topic, payload))));
        adapter.receive(at).unwrap();
    }
    adapter
        .connection_mut()
        .publish_results
        .push_back(Ok(PublishStatus::Rejected("ACL denied".into())));
    let rejected = adapter.publish_command(20, command()).unwrap();
    assert_eq!(
        rejected.status,
        PublishStatus::Rejected("ACL denied".into())
    );

    let accepted = adapter.publish_command(21, command()).unwrap();
    assert_eq!(
        accepted.disposition,
        iota_protocol::CommandDisposition::Recorded
    );
    assert_eq!(accepted.status, PublishStatus::Accepted);
    assert_eq!(adapter.connection().publishes.len(), 2);
}

#[test]
fn validated_mqtt_frames_and_outbox_dispatch_form_one_site_command_loop() {
    let mut adapter = adapter();
    adapter.connect().unwrap();
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut service = SiteService::open_timescaledb(&db.url, "lab").unwrap();

    // The transport adapter validates each frame before the site service
    // persists it. This is the complete device onboarding path.
    for (received_at_ms, topic, payload) in [
        (100, "iota/v1/lab/fan-01/manifest", MANIFEST),
        (
            110,
            "iota/v1/lab/fan-01/availability",
            br#"{"boot_id":8,"online":true}"#,
        ),
        (120, "iota/v1/lab/fan-01/report", REPORT),
    ] {
        adapter
            .connection_mut()
            .incoming
            .push_back(Ok(Some(frame(topic, payload))));
        let ingress = adapter.receive_frame(received_at_ms).unwrap().unwrap();
        service.ingest_adapter_frame(ingress.frame).unwrap();
    }
    assert!(service.snapshot(None).devices[0].online);
    assert_eq!(service.snapshot(None).devices[0].last_seq, Some(1));

    // A site command is committed to the durable outbox first. The callback
    // then hands the exact stored bytes to the MQTT adapter and records the
    // transport acceptance as Sent.
    service
        .ingest(
            130,
            "iota/v1/lab/fan-01/command",
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-loop","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .unwrap();
    let dispatch = service
        .dispatch_pending(140, 1, |item| {
            let command = OutboundCommand {
                topic: item.topic.clone(),
                payload: item.payload.clone(),
                command_id: item.command_id.clone(),
                expires_at_ms: item.expires_at_ms,
            };
            match adapter.publish_command(140, command).unwrap().status {
                PublishStatus::Accepted => iota_site_service::DispatchOutcome::Sent,
                PublishStatus::Uncertain => iota_site_service::DispatchOutcome::Uncertain,
                PublishStatus::Rejected(_) => iota_site_service::DispatchOutcome::Failed,
            }
        })
        .unwrap();
    assert_eq!(dispatch.claimed, 1);
    assert_eq!(dispatch.records[0].command_id, "cmd-loop");
    assert_eq!(
        service.command("cmd-loop").unwrap().unwrap().state,
        iota_storage::OutboxState::Sent
    );
    assert_eq!(adapter.connection().publishes.len(), 1);

    // The ACK and the first matching read-back report are accepted by the
    // same adapter contract and then committed into the site projection.
    for (received_at_ms, topic, payload) in [
        (
            150,
            "iota/v1/lab/fan-01/ack",
            br#"{"boot_id":8,"command_id":"cmd-loop","status":"applied","report_seq":2}"#.as_slice(),
        ),
        (
            160,
            "iota/v1/lab/fan-01/report",
            br#"{"boot_id":8,"seq":2,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":true,"rpm":0}}"#.as_slice(),
        ),
    ] {
        adapter
            .connection_mut()
            .incoming
            .push_back(Ok(Some(frame(topic, payload))));
        let ingress = adapter.receive_frame(received_at_ms).unwrap().unwrap();
        service.ingest_adapter_frame(ingress.frame).unwrap();
    }
    let command = &service.snapshot(None).devices[0].commands[0];
    assert_eq!(command.command_id, "cmd-loop");
    assert_eq!(command.state, "confirmed");
    assert_eq!(command.ack_status.as_deref(), Some("applied"));
    assert_eq!(command.readback_seq, Some(2));
}

#[test]
fn rejected_mqtt_frames_never_reach_site_persistence() {
    let mut adapter = adapter();
    adapter.connect().unwrap();
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut service = SiteService::open_timescaledb(&db.url, "lab").unwrap();

    adapter
        .connection_mut()
        .incoming
        .push_back(Ok(Some(frame("iota/v1/other/fan-01/manifest", MANIFEST))));
    assert!(matches!(
        adapter.receive_frame(100),
        Err(MqttAdapterError::UnauthorizedTopic(_))
    ));

    for (received_at_ms, topic, payload) in [
        (110, "iota/v1/lab/fan-01/manifest", MANIFEST),
        (
            120,
            "iota/v1/lab/fan-01/availability",
            br#"{"boot_id":8,"online":true}"#,
        ),
        (130, "iota/v1/lab/fan-01/report", REPORT),
    ] {
        adapter
            .connection_mut()
            .incoming
            .push_back(Ok(Some(frame(topic, payload))));
        let ingress = adapter.receive_frame(received_at_ms).unwrap().unwrap();
        service.ingest_adapter_frame(ingress.frame).unwrap();
    }
    let events_before_old_session = service.persisted().unwrap().events.len();

    adapter.connection_mut().incoming.push_back(Ok(Some(frame(
        "iota/v1/lab/fan-01/availability",
        br#"{"boot_id":7,"online":true}"#,
    ))));
    assert!(matches!(
        adapter.receive_frame(140),
        Err(MqttAdapterError::Adapter(_))
    ));
    assert_eq!(
        service.persisted().unwrap().events.len(),
        events_before_old_session
    );
}

#[test]
fn mqtts_requires_a_ca_and_reads_tls_files_before_connecting() {
    let config = MqttConfig::new("mqtts://127.0.0.1:1883", "lab", "tls-client")
        .expect("constructor defers connection requirements to adapter assembly");
    assert!(matches!(
        MqttAdapter::new(config.clone(), FakeConnection::default()),
        Err(MqttAdapterError::Config(
            iota_mqtt::ConfigError::InvalidField("tls_ca_path")
        ))
    ));

    let config = config.with_tls_files("/definitely/missing/iota-ca.pem", None, None);
    let mut connection = RumqttcConnection::default();
    let error = connection
        .connect(&config)
        .expect_err("missing CA files must fail before connecting");
    assert!(matches!(
        error,
        MqttConnectionError::Permanent(message) if message.contains("could not read MQTT TLS CA")
    ));
}

#[test]
fn mqtts_requires_client_certificate_and_private_key_as_a_pair() {
    let config = MqttConfig::new("mqtts://127.0.0.1:1883", "lab", "tls-client")
        .unwrap()
        .with_tls_files(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls-ca.pem"),
            Some(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls-server.pem").into()),
            None,
        );
    let mut connection = RumqttcConnection::default();
    let error = connection
        .connect(&config)
        .expect_err("TLS client certificate and key must be paired");
    assert!(matches!(
        error,
        MqttConnectionError::Permanent(message)
            if message.contains("tls_client_cert_path/tls_client_key_path")
    ));
}
