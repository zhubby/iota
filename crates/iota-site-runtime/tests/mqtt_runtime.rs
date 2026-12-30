//! End-to-end proof for the site MQTT worker over a local `rumqttd` broker.

use std::{
    net::TcpListener,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use iota_assistant::{ApprovalRecord, FlowDraft, SimulationReference, flow_digest};
use iota_broker::{BrokerSettings, spawn_broker};
use iota_flow_graph::{NumericRange, PointBinding, PointCatalog, ValueKind};
use iota_http::shared_service;
use iota_mqtt::{IOTA_MQTT_QOS, MqttConfig, MqttConnection, RumqttcConnection};
use iota_protocol::{Message, decode};
use iota_site_runtime::{FlowRegistration, SiteConfig, SiteProcess};
use iota_site_service::SiteService;
use iota_storage::OutboxState;

const MANIFEST: &[u8] =
    br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
const AVAILABILITY: &[u8] = br#"{"boot_id":8,"online":true}"#;
const REPORT_ONE: &[u8] =
    br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0}}"#;
const REPORT_TWO: &[u8] =
    br#"{"boot_id":8,"seq":2,"revision":1,"sampled_at_ms":1790000001000,"values":{"power":true,"rpm":900}}"#;
const ACK: &[u8] = br#"{"boot_id":8,"command_id":"cmd-runtime","status":"applied","report_seq":2}"#;
const FLOW: &str = r#"
{
  "schema_version": 1,
  "site_id": "lab",
  "flow_id": "cooling",
  "revision": 1,
  "mode": "single",
  "nodes": [
    {"id":"temp","kind":"sample","point":"sensor-01/temperature","unit":"°C"},
    {"id":"hot","kind":"threshold","above":35,"reset_below":30,"hold_ms":100,"max_gap_ms":15000},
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

fn free_port() -> std::net::SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve port");
    let address = listener.local_addr().expect("read port");
    drop(listener);
    address
}

fn temp_database() -> PathBuf {
    static DATABASE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = DATABASE_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "iota-runtime-mqtt-{}-{nonce}.sqlite",
        std::process::id()
    ))
}

fn connect_device(address: std::net::SocketAddr) -> RumqttcConnection {
    connect_device_with_id(address, "device-simulator")
}

fn connect_device_with_id(address: std::net::SocketAddr, client_id: &str) -> RumqttcConnection {
    let config = MqttConfig::new(format!("mqtt://{address}"), "lab", client_id).unwrap();
    let mut connection = RumqttcConnection::default()
        .with_connect_timeout(Duration::from_millis(500))
        .with_receive_timeout(Duration::from_millis(50));
    let mut last_error = None;
    for _ in 0..40 {
        match connection.connect(&config) {
            Ok(()) => return connection,
            Err(error) => {
                last_error = Some(error);
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    panic!("device MQTT connection failed: {last_error:?}");
}

fn wait_until<F>(mut condition: F)
where
    F: FnMut() -> bool,
{
    for _ in 0..240 {
        if condition() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("condition did not become true");
}

fn pump_device(connection: &mut RumqttcConnection) {
    let _ = connection.receive().expect("pump device MQTT event loop");
}

fn wait_for_command(connection: &mut RumqttcConnection) -> iota_protocol::Command {
    for _ in 0..240 {
        if let Some(message) = connection.receive().expect("receive device command") {
            if !message.topic.ends_with("/command") {
                continue;
            }
            return match decode(&message.topic, &message.payload).expect("decode command") {
                Message::Command(command) => command,
                other => panic!("expected command, got {other:?}"),
            };
        }
    }
    panic!("device did not receive a command");
}

fn flow_catalog() -> PointCatalog {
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

fn live_flow_catalog() -> PointCatalog {
    let mut catalog = flow_catalog();
    catalog.insert(
        "fan-01/rpm",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("rpm".into()),
            writable: false,
            range: Some(NumericRange {
                min: 0.0,
                max: f64::MAX,
            }),
        },
    );
    catalog
}

fn seed_published_flow(service: &mut SiteService) {
    service
        .ingest(1, "iota/v1/lab/fan-01/manifest", MANIFEST)
        .expect("fan manifest");
    service
        .ingest(
            2,
            "iota/v1/lab/sensor-01/manifest",
            br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#,
        )
        .expect("sensor manifest");
    service
        .confirm_device("fan-01", 1, "operator-1", 3)
        .expect("confirm fan");
    service
        .confirm_device("sensor-01", 1, "operator-1", 4)
        .expect("confirm sensor");

    let flow: iota_flow_graph::FlowDefinition = serde_json::from_str(FLOW).expect("flow");
    let draft = FlowDraft {
        schema_version: iota_assistant::DRAFT_SCHEMA_VERSION,
        draft_id: "live-cooling-draft".into(),
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        flow: flow.clone(),
        simulation: SimulationReference {
            input_set_id: "cooling-m2b-v1".into(),
            report_id: "offline-run-1".into(),
        },
    };
    let catalog = live_flow_catalog();
    let digest = flow_digest(&flow).expect("flow digest");
    let approval = ApprovalRecord {
        schema_version: iota_assistant::APPROVAL_SCHEMA_VERSION,
        approval_id: "approval-live".into(),
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_id: draft.draft_id.clone(),
        draft_revision: 1,
        flow_revision: 1,
        flow_digest: digest,
        device_binding: vec!["fan-01".into(), "sensor-01".into()],
        simulation: draft.simulation.clone(),
        policy_version: "policy-v1".into(),
        approver_id: "operator-1".into(),
        approved_at_ms: 5,
        expires_at_ms: 4_000_000_000_000,
    };
    let draft_json = serde_json::to_string(&draft).expect("draft json");
    let approval_json = serde_json::to_string(&approval).expect("approval json");
    service
        .save_draft(&draft_json, &catalog, "operator-1", 5)
        .expect("save draft");
    service
        .record_saved_approval(
            &draft.draft_id,
            &approval_json,
            &catalog,
            5,
            "policy-v1",
            "operator-1",
        )
        .expect("record approval");
    service
        .publish_reviewed(
            &approval_json,
            &catalog,
            6,
            "policy-v1",
            "operator-1",
            &catalog.digest(),
        )
        .expect("publish flow");
}

type PublishedRuntime = (
    std::net::SocketAddr,
    iota_http::HealthState,
    iota_http::SharedSiteService,
    tokio::sync::oneshot::Sender<()>,
    thread::JoinHandle<Result<iota_site_runtime::RunReport, iota_site_runtime::RuntimeError>>,
    std::thread::JoinHandle<Result<(), String>>,
    PathBuf,
);

fn start_published_runtime(run_published: bool) -> PublishedRuntime {
    let broker_address = free_port();
    let broker = spawn_broker(BrokerSettings {
        listen: broker_address,
        ..BrokerSettings::default()
    })
    .expect("broker");
    let database = temp_database();
    let shared_service = shared_service(SiteService::open(&database, "lab").expect("service"));
    {
        let mut service = shared_service.lock().expect("seed service");
        seed_published_flow(&mut service);
    }
    let mut config = SiteConfig::default();
    config.site.database_path = database.clone();
    config.http.bind = "127.0.0.1:0".parse().unwrap();
    config.http.run_published = run_published;
    config.mqtt.enabled = true;
    config.mqtt.broker_url = format!("mqtt://{broker_address}");
    config.mqtt.client_id = format!("site-live-{run_published}");
    config.mqtt.allowed_devices = vec!["sensor-01".into(), "fan-01".into()];
    config.mqtt.receive_timeout_ms = 25;
    config.mqtt.connect_timeout_ms = 500;
    config.mqtt.reconnect_backoff_ms = 25;
    config.mqtt.dispatch_interval_ms = 25;
    let process = SiteProcess::new(config).expect("process");
    let health = process.health();
    let runtime_service = shared_service.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let runtime = thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        runtime.block_on(process.run_until_with_shared_service(
            runtime_service,
            iota_http::generate_token().expect("test bearer"),
            async move {
                let _ = shutdown_rx.await;
            },
        ))
    });
    wait_until(|| health.snapshot().mqtt_ready);
    (
        broker_address,
        health,
        shared_service,
        shutdown_tx,
        runtime,
        broker,
        database,
    )
}

fn publish_published_flow_inputs(
    broker_address: std::net::SocketAddr,
) -> (RumqttcConnection, RumqttcConnection) {
    let mut fan = connect_device_with_id(broker_address, "live-fan-simulator");
    fan.subscribe("iota/v1/lab/fan-01/command", IOTA_MQTT_QOS)
        .expect("fan command subscription");
    fan.publish("iota/v1/lab/fan-01/manifest", MANIFEST, IOTA_MQTT_QOS)
        .expect("fan manifest");
    pump_device(&mut fan);
    fan.publish(
        "iota/v1/lab/fan-01/availability",
        AVAILABILITY,
        IOTA_MQTT_QOS,
    )
    .expect("fan availability");
    pump_device(&mut fan);
    fan.publish("iota/v1/lab/fan-01/report", REPORT_ONE, IOTA_MQTT_QOS)
        .expect("fan report");
    pump_device(&mut fan);

    let mut sensor = connect_device_with_id(broker_address, "live-sensor-simulator");
    let sensor_manifest =
        br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#;
    sensor
        .publish(
            "iota/v1/lab/sensor-01/manifest",
            sensor_manifest,
            IOTA_MQTT_QOS,
        )
        .expect("sensor manifest");
    pump_device(&mut sensor);
    sensor
        .publish(
            "iota/v1/lab/sensor-01/availability",
            br#"{"boot_id":2,"online":true}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor availability");
    pump_device(&mut sensor);
    sensor
        .publish(
            "iota/v1/lab/sensor-01/report",
            br#"{"boot_id":2,"seq":1,"revision":1,"sampled_at_ms":1,"values":{"temperature":36}}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor first report");
    pump_device(&mut sensor);
    thread::sleep(Duration::from_millis(150));
    sensor
        .publish(
            "iota/v1/lab/sensor-01/report",
            br#"{"boot_id":2,"seq":2,"revision":1,"sampled_at_ms":2,"values":{"temperature":36}}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor second report");
    pump_device(&mut sensor);
    (fan, sensor)
}

#[test]
fn runtime_ingests_device_frames_and_dispatches_outbox_over_real_mqtt() {
    let broker_address = free_port();
    let broker = spawn_broker(BrokerSettings {
        listen: broker_address,
        ..BrokerSettings::default()
    })
    .expect("broker");
    let database = temp_database();

    let mut config = SiteConfig::default();
    config.site.database_path = database.clone();
    config.http.bind = "127.0.0.1:0".parse().unwrap();
    config.mqtt.enabled = true;
    config.mqtt.broker_url = format!("mqtt://{broker_address}");
    config.mqtt.client_id = "site-runtime".into();
    config.mqtt.allowed_devices = vec!["fan-01".into()];
    config.mqtt.receive_timeout_ms = 25;
    config.mqtt.connect_timeout_ms = 500;
    config.mqtt.reconnect_backoff_ms = 25;
    config.mqtt.dispatch_interval_ms = 25;

    let process = SiteProcess::new(config).expect("process");
    let health = process.health();
    let shared_service = shared_service(SiteService::open(&database, "lab").expect("service"));
    let runtime_service = shared_service.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let runtime = thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        runtime.block_on(process.run_until_with_shared_service(
            runtime_service,
            iota_http::generate_token().expect("test bearer"),
            async move {
                let _ = shutdown_rx.await;
            },
        ))
    });
    for _ in 0..240 {
        if health.snapshot().mqtt_ready {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        health.snapshot().mqtt_ready,
        "health: {:?}",
        health.snapshot()
    );

    let mut device = connect_device(broker_address);
    device
        .subscribe("iota/v1/lab/fan-01/command", IOTA_MQTT_QOS)
        .expect("command subscription");
    device
        .publish("iota/v1/lab/fan-01/manifest", MANIFEST, IOTA_MQTT_QOS)
        .expect("manifest publish");
    pump_device(&mut device);
    thread::sleep(Duration::from_millis(100));
    device
        .publish(
            "iota/v1/lab/fan-01/availability",
            AVAILABILITY,
            IOTA_MQTT_QOS,
        )
        .expect("availability publish");
    pump_device(&mut device);
    thread::sleep(Duration::from_millis(100));
    device
        .publish("iota/v1/lab/fan-01/report", REPORT_ONE, IOTA_MQTT_QOS)
        .expect("report publish");
    pump_device(&mut device);

    wait_until(|| {
        shared_service
            .lock()
            .ok()
            .and_then(|service| service.persisted().ok())
            .is_some_and(|persisted| persisted.events.len() >= 3)
    });
    {
        let service = shared_service.lock().expect("read online service");
        let device = &service.snapshot(None).devices[0];
        assert_eq!(device.device_id, "fan-01");
        assert!(device.online);
        assert_eq!(device.boot_id, Some(8));
        assert_eq!(device.last_seq, Some(1));
    }
    let mut scheduler = shared_service.lock().expect("scheduler service");
    let command_received_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;
    scheduler
        .ingest(
            command_received_at,
            "iota/v1/lab/fan-01/command",
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-runtime","point":"power","value":true,"expires_at_ms":4000000000000}"#,
        )
        .expect("schedule command");
    drop(scheduler);

    wait_until(|| {
        shared_service
            .lock()
            .ok()
            .and_then(|service| service.command("cmd-runtime").ok().flatten())
            .is_some_and(|command| command.state == OutboxState::Sent)
    });
    let delivered = wait_for_command(&mut device);
    assert_eq!(delivered.command_id, "cmd-runtime");
    assert_eq!(delivered.point, "power");
    assert_eq!(delivered.value, serde_json::Value::Bool(true));

    device
        .publish("iota/v1/lab/fan-01/report", REPORT_TWO, IOTA_MQTT_QOS)
        .expect("readback report");
    pump_device(&mut device);
    device
        .publish("iota/v1/lab/fan-01/ack", ACK, IOTA_MQTT_QOS)
        .expect("ack publish");
    pump_device(&mut device);

    wait_until(|| {
        shared_service
            .lock()
            .ok()
            .and_then(|service| service.persisted().ok())
            .is_some_and(|persisted| persisted.events.len() >= 6)
    });
    {
        let final_service = shared_service.lock().expect("read final service");
        let persisted = final_service.persisted().expect("persisted");
        assert!(
            persisted
                .events
                .iter()
                .any(|event| event.topic.ends_with("/ack"))
        );
        assert_eq!(
            final_service.command("cmd-runtime").unwrap().unwrap().state,
            OutboxState::Sent
        );
    }

    shutdown_tx.send(()).expect("shutdown");
    runtime
        .join()
        .expect("runtime join")
        .expect("runtime result");
    device.disconnect().expect("device disconnect");
    drop(broker);
    let _ = std::fs::remove_file(database);
}

#[test]
fn runtime_triggers_registered_flow_and_tracks_completed_run_over_mqtt() {
    let broker_address = free_port();
    let broker = spawn_broker(BrokerSettings {
        listen: broker_address,
        ..BrokerSettings::default()
    })
    .expect("broker");
    let database = temp_database();

    let mut config = SiteConfig::default();
    config.site.database_path = database.clone();
    config.http.bind = "127.0.0.1:0".parse().unwrap();
    config.mqtt.enabled = true;
    config.mqtt.broker_url = format!("mqtt://{broker_address}");
    config.mqtt.client_id = "site-flow-runtime".into();
    config.mqtt.allowed_devices = vec!["sensor-01".into(), "fan-01".into()];
    config.mqtt.receive_timeout_ms = 25;
    config.mqtt.connect_timeout_ms = 500;
    config.mqtt.reconnect_backoff_ms = 25;
    config.mqtt.dispatch_interval_ms = 25;

    let flow = serde_json::from_str(FLOW).expect("flow");
    let mut process = SiteProcess::new(config).expect("process");
    process
        .register_flow(FlowRegistration::new(flow, flow_catalog(), "run-1"))
        .expect("register flow");
    let health = process.health();
    let shared_service = shared_service(SiteService::open(&database, "lab").expect("service"));
    let runtime_service = shared_service.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let runtime = thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        runtime.block_on(process.run_until_with_shared_service(
            runtime_service,
            iota_http::generate_token().expect("test bearer"),
            async move {
                let _ = shutdown_rx.await;
            },
        ))
    });
    wait_until(|| health.snapshot().mqtt_ready);

    let mut fan = connect_device(broker_address);
    fan.subscribe("iota/v1/lab/fan-01/command", IOTA_MQTT_QOS)
        .expect("fan command subscription");
    fan.publish("iota/v1/lab/fan-01/manifest", MANIFEST, IOTA_MQTT_QOS)
        .expect("fan manifest");
    pump_device(&mut fan);
    fan.publish(
        "iota/v1/lab/fan-01/availability",
        AVAILABILITY,
        IOTA_MQTT_QOS,
    )
    .expect("fan availability");
    pump_device(&mut fan);
    fan.publish("iota/v1/lab/fan-01/report", REPORT_ONE, IOTA_MQTT_QOS)
        .expect("fan report");
    pump_device(&mut fan);

    let mut sensor = connect_device_with_id(broker_address, "sensor-simulator");
    sensor
        .publish(
            "iota/v1/lab/sensor-01/manifest",
            br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor manifest");
    pump_device(&mut sensor);
    sensor
        .publish(
            "iota/v1/lab/sensor-01/availability",
            br#"{"boot_id":2,"online":true}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor availability");
    pump_device(&mut sensor);
    sensor
        .publish(
            "iota/v1/lab/sensor-01/report",
            br#"{"boot_id":2,"seq":1,"revision":1,"sampled_at_ms":1,"values":{"temperature":36}}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor first report");
    pump_device(&mut sensor);
    thread::sleep(Duration::from_millis(150));
    sensor
        .publish(
            "iota/v1/lab/sensor-01/report",
            br#"{"boot_id":2,"seq":2,"revision":1,"sampled_at_ms":2,"values":{"temperature":36}}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor second report");
    pump_device(&mut sensor);

    let mut command = None;
    for _ in 0..240 {
        if let Some(message) = fan.receive().expect("receive scheduled command") {
            if message.topic.ends_with("/command") {
                command = match decode(&message.topic, &message.payload).expect("decode command") {
                    Message::Command(command) => Some(command),
                    other => panic!("expected command, got {other:?}"),
                };
                break;
            }
        }
    }
    let command = command.expect("flow did not generate a command");
    assert_eq!(command.command_id, "iota-cooling-1-run-1-7-start");
    assert_eq!(command.point, "power");
    wait_until(|| {
        shared_service
            .lock()
            .ok()
            .and_then(|service| service.command(&command.command_id).ok().flatten())
            .is_some_and(|item| item.state == OutboxState::Sent)
    });

    fan.publish("iota/v1/lab/fan-01/report", REPORT_TWO, IOTA_MQTT_QOS)
        .expect("fan readback report");
    pump_device(&mut fan);
    let ack = format!(
        r#"{{"boot_id":8,"command_id":"{}","status":"applied","report_seq":2}}"#,
        command.command_id
    );
    fan.publish("iota/v1/lab/fan-01/ack", ack.as_bytes(), IOTA_MQTT_QOS)
        .expect("fan ack");
    pump_device(&mut fan);

    wait_until(|| {
        shared_service
            .lock()
            .ok()
            .and_then(|service| service.load_flow_run("cooling", 1, "run-1").ok().flatten())
            .is_some_and(|run| run.state == iota_storage::FlowRunState::Ended)
    });
    let run = shared_service
        .lock()
        .expect("service lock")
        .load_flow_run("cooling", 1, "run-1")
        .expect("load run")
        .expect("run record");
    assert_eq!(run.command_ids, vec![command.command_id.clone()]);
    assert!(run.path.iter().any(|entry| entry.node_id == "done"));

    shutdown_tx.send(()).expect("shutdown");
    runtime
        .join()
        .expect("runtime join")
        .expect("runtime result");
    sensor.disconnect().expect("sensor disconnect");
    fan.disconnect().expect("fan disconnect");
    drop(broker);
    let _ = std::fs::remove_file(database);
}

#[test]
fn runtime_ticks_silent_device_flow_into_timeout_alert() {
    let broker_address = free_port();
    let broker = spawn_broker(BrokerSettings {
        listen: broker_address,
        ..BrokerSettings::default()
    })
    .expect("broker");
    let database = temp_database();

    let mut config = SiteConfig::default();
    config.site.database_path = database.clone();
    config.http.bind = "127.0.0.1:0".parse().unwrap();
    config.mqtt.enabled = true;
    config.mqtt.broker_url = format!("mqtt://{broker_address}");
    config.mqtt.client_id = "site-timeout-runtime".into();
    config.mqtt.allowed_devices = vec!["sensor-01".into(), "fan-01".into()];
    config.mqtt.receive_timeout_ms = 25;
    config.mqtt.connect_timeout_ms = 500;
    config.mqtt.reconnect_backoff_ms = 25;
    config.mqtt.dispatch_interval_ms = 25;

    let timeout_flow = FLOW.replace("\"timeout_ms\":5000", "\"timeout_ms\":100");
    let flow = serde_json::from_str(&timeout_flow).expect("flow");
    let mut process = SiteProcess::new(config).expect("process");
    process
        .register_flow(FlowRegistration::new(flow, flow_catalog(), "run-timeout"))
        .expect("register flow");
    let health = process.health();
    let shared_service = shared_service(SiteService::open(&database, "lab").expect("service"));
    let runtime_service = shared_service.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let runtime = thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        runtime.block_on(process.run_until_with_shared_service(
            runtime_service,
            iota_http::generate_token().expect("test bearer"),
            async move {
                let _ = shutdown_rx.await;
            },
        ))
    });
    wait_until(|| health.snapshot().mqtt_ready);

    let mut fan = connect_device(broker_address);
    fan.subscribe("iota/v1/lab/fan-01/command", IOTA_MQTT_QOS)
        .expect("fan command subscription");
    fan.publish("iota/v1/lab/fan-01/manifest", MANIFEST, IOTA_MQTT_QOS)
        .expect("fan manifest");
    pump_device(&mut fan);
    fan.publish(
        "iota/v1/lab/fan-01/availability",
        AVAILABILITY,
        IOTA_MQTT_QOS,
    )
    .expect("fan availability");
    pump_device(&mut fan);
    fan.publish("iota/v1/lab/fan-01/report", REPORT_ONE, IOTA_MQTT_QOS)
        .expect("fan report");
    pump_device(&mut fan);

    let mut sensor = connect_device_with_id(broker_address, "sensor-timeout-simulator");
    sensor
        .publish(
            "iota/v1/lab/sensor-01/manifest",
            br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor manifest");
    pump_device(&mut sensor);
    sensor
        .publish(
            "iota/v1/lab/sensor-01/availability",
            br#"{"boot_id":2,"online":true}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor availability");
    pump_device(&mut sensor);
    sensor
        .publish(
            "iota/v1/lab/sensor-01/report",
            br#"{"boot_id":2,"seq":1,"revision":1,"sampled_at_ms":1,"values":{"temperature":36}}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor first report");
    pump_device(&mut sensor);
    thread::sleep(Duration::from_millis(150));
    sensor
        .publish(
            "iota/v1/lab/sensor-01/report",
            br#"{"boot_id":2,"seq":2,"revision":1,"sampled_at_ms":2,"values":{"temperature":36}}"#,
            IOTA_MQTT_QOS,
        )
        .expect("sensor second report");
    pump_device(&mut sensor);

    let command = wait_for_command(&mut fan);
    assert_eq!(command.command_id, "iota-cooling-1-run-timeout-7-start");
    wait_until(|| {
        shared_service
            .lock()
            .ok()
            .and_then(|service| {
                service
                    .load_flow_run("cooling", 1, "run-timeout")
                    .ok()
                    .flatten()
            })
            .is_some_and(|run| run.state == iota_storage::FlowRunState::Alerted)
    });

    shutdown_tx.send(()).expect("shutdown");
    runtime
        .join()
        .expect("runtime join")
        .expect("runtime result");
    sensor.disconnect().expect("sensor disconnect");
    fan.disconnect().expect("fan disconnect");
    drop(broker);
    let _ = std::fs::remove_file(database);
}

#[test]
fn persisted_reviewed_flow_runs_only_when_run_published_is_enabled() {
    for run_published in [false, true] {
        let (broker_address, _health, shared_service, shutdown_tx, runtime, broker, database) =
            start_published_runtime(run_published);
        let (mut fan, mut sensor) = publish_published_flow_inputs(broker_address);

        if run_published {
            let command = wait_for_command(&mut fan);
            assert_eq!(command.point, "power");
            wait_until(|| {
                shared_service
                    .lock()
                    .ok()
                    .and_then(|service| service.command(&command.command_id).ok().flatten())
                    .is_some_and(|item| item.state == OutboxState::Sent)
            });
        } else {
            thread::sleep(Duration::from_millis(350));
            assert!(
                shared_service
                    .lock()
                    .expect("service lock")
                    .list_flow_runs()
                    .expect("flow runs")
                    .is_empty()
            );
        }

        shutdown_tx.send(()).expect("shutdown");
        runtime
            .join()
            .expect("runtime join")
            .expect("runtime result");
        sensor.disconnect().expect("sensor disconnect");
        fan.disconnect().expect("fan disconnect");
        drop(broker);
        let _ = std::fs::remove_file(database);
    }
}
