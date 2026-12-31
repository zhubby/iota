//! Standalone disk Agent, loopback MQTT broker and the real TimescaleDB site worker.

#![cfg(unix)]

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use common::TestDb;
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

use iota_broker::{BrokerSettings, spawn_broker};
use iota_device::{LinuxAgentBinding, LinuxAgentHealth as Health, LinuxAgentHealthEvent};
use iota_http::{HealthState, SharedSiteService, shared_service};
use iota_mqtt::{
    IOTA_MQTT_QOS, MqttConfig, MqttConnection, RumqttcConnection,
    agent::{AgentTopics, AlertMessage},
};
use iota_site_runtime::{LinuxAgentMode, RunReport, RuntimeError, SiteConfig, SiteProcess};
use iota_site_service::SiteService;
use serde::Deserialize;
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

const DEADLINE: Duration = Duration::from_secs(10);
const LOW: (u64, u64) = (u64::MAX - 1, u64::MAX);
const RECOVER: (u64, u64) = (1, 2);
const POINT: &str = "disk_available_bytes";

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir.path().join("state"))
        .unwrap();
    fs::create_dir(dir.path().join("sample")).unwrap();
    dir
}

fn free_address() -> SocketAddr {
    TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
}

fn fixture(name: &str) -> String {
    format!(
        "{}/../iota-mqtt/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

struct Agent(Child);

impl Agent {
    fn start(root: &Path, url: &str, (low, recover): (u64, u64)) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_iota-linux-agent"));
        if url.starts_with("mqtts://") {
            command
                .arg("--tls-ca")
                .arg(fixture("mtls-ca.pem"))
                .arg("--tls-client-cert")
                .arg(fixture("mtls-client.pem"))
                .arg("--tls-client-key")
                .arg(fixture("mtls-client.key"));
        }
        Self(
            command
                .env_clear()
                .args(["--mqtt-url", url, "--agent-id", "q8b"])
                .args(["--site-id", "lab", "--device-id", "q8b-disk"])
                .arg("--state-dir")
                .arg(root.join("state"))
                .arg("--disk-path")
                .arg(root.join("sample"))
                .args(["--interval-ms", "50", "--ack-timeout-ms", "750"])
                .arg("--low-bytes")
                .arg(low.to_string())
                .arg("--recover-bytes")
                .arg(recover.to_string())
                .spawn()
                .unwrap(),
        )
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Deserialize)]
struct Checkpoint {
    boot_id: u64,
    pending_alerts: Vec<(u64, Health)>,
}

fn checkpoint(root: &Path) -> Option<Checkpoint> {
    let data = fs::read(root.join("state/state.json")).ok()?;
    Some(serde_json::from_slice(&data).unwrap())
}

fn next_alert(peer: &mut RumqttcConnection, topic: &str) -> AlertMessage {
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        if let Some(message) = peer.receive().unwrap() {
            assert_eq!(message.qos, IOTA_MQTT_QOS);
            assert!(!message.retained);
            if message.topic == topic {
                return AlertMessage::decode(&message.payload).unwrap();
            }
        }
    }
    panic!("timed out waiting for {topic}");
}

#[test]
fn broker_delivery_and_previous_generation_receipt_cannot_drain_the_queue() {
    let dir = directory();
    let root = dir.path();
    let listen = free_address();
    let _broker = spawn_broker(BrokerSettings {
        listen,
        ..BrokerSettings::default()
    })
    .unwrap();
    let url = format!("mqtt://{listen}");
    let topics = AgentTopics::new("lab", "q8b-disk", "q8b").unwrap();
    let config = MqttConfig::new(&url, "lab", "receipt-test").unwrap();
    let mut peer = RumqttcConnection::default()
        .with_connect_timeout(Duration::from_secs(1))
        .with_receive_timeout(Duration::from_millis(50));
    let deadline = Instant::now() + DEADLINE;
    while let Err(error) = peer.connect(&config) {
        assert!(Instant::now() < deadline, "broker connect: {error}");
        thread::sleep(Duration::from_millis(20));
    }
    peer.subscribe(&topics.alert, IOTA_MQTT_QOS).unwrap();
    peer.subscribe(&topics.receipt, IOTA_MQTT_QOS).unwrap();
    let _agent = Agent::start(root, &url, LOW);
    let first = next_alert(&mut peer, &topics.alert);
    assert_eq!(first.code, Health::DiskLow);

    // No site is running. A successful QoS 1 hop must still time out and retry.
    let retry = next_alert(&mut peer, &topics.alert);
    assert!(retry.boot_id > first.boot_id);
    assert_eq!(
        retry,
        AlertMessage {
            boot_id: retry.boot_id,
            ..first
        }
    );
    peer.publish(&topics.receipt, &first.encode().unwrap(), IOTA_MQTT_QOS)
        .unwrap();
    assert_eq!(next_alert(&mut peer, &topics.receipt), first);
    let after_stale = next_alert(&mut peer, &topics.alert);
    assert!(after_stale.boot_id > retry.boot_id);
    assert_eq!(
        after_stale,
        AlertMessage {
            boot_id: after_stale.boot_id,
            ..first
        }
    );
    assert_eq!(
        checkpoint(root).unwrap().pending_alerts,
        [(first.occurred_at_ms, Health::DiskLow)]
    );
}

async fn wait_for(label: &str, mut ready: impl FnMut() -> bool) {
    timeout(DEADLINE, async {
        while !ready() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"));
}

async fn queue(address: SocketAddr) -> Value {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            b"GET /api/v1/sites/lab/linux-agent/queue HTTP/1.1\r\nHost: localhost\r\n\
              Authorization: Bearer test-only\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let (header, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(header.starts_with("HTTP/1.1 200"), "{header}");
    serde_json::from_str(body).unwrap()
}

struct Site {
    service: SharedSiteService,
    health: HealthState,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<RunReport, RuntimeError>>,
}

impl Site {
    fn start(config: &SiteConfig) -> Self {
        let service = shared_service(
            SiteService::open_timescaledb(config.site.timescaledb_config().unwrap().url(), "lab")
                .unwrap(),
        );
        let site = SiteProcess::new(config.clone()).unwrap();
        let health = site.health();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(site.run_until_with_shared_service(
            service.clone(),
            "test-only",
            async move {
                let _ = stopped.await;
            },
        ));
        Self {
            service,
            health,
            stop,
            task,
        }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        timeout(DEADLINE, self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn offline_alerts_survive_agent_restart_and_drain_once_after_site_commit() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = directory();
    let root = dir.path();
    // Reserve a local address with no functioning broker. Sampling must
    // continue while the agent is waiting for the MQTT handshake.
    let idle = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let offline = format!("mqtt://{}", idle.local_addr().unwrap());
    let agent = Agent::start(root, &offline, LOW);
    wait_for("offline disk_low", || {
        checkpoint(root).is_some_and(|c| c.pending_alerts.len() == 1)
    })
    .await;
    fs::rename(root.join("sample"), root.join("moved")).unwrap();
    wait_for("offline sampling failure", || {
        checkpoint(root).is_some_and(|c| c.pending_alerts.len() == 2)
    })
    .await;
    drop(agent);
    drop(idle);
    let saved = checkpoint(root).unwrap();
    let [(low, Health::DiskLow), (failed, Health::Degraded)] = saved.pending_alerts[..] else {
        panic!("unexpected offline backlog: {:?}", saved.pending_alerts);
    };
    assert!(low < failed);
    fs::rename(root.join("moved"), root.join("sample")).unwrap();

    let listen = free_address();
    let _broker = spawn_broker(BrokerSettings {
        listen,
        tls_ca_path: Some(fixture("mtls-ca.pem")),
        tls_cert_path: Some(fixture("mtls-server.pem")),
        tls_key_path: Some(fixture("mtls-server.key")),
        require_client_certificate: true,
        ..BrokerSettings::default()
    })
    .unwrap();
    let url = format!("mqtts://localhost:{}", listen.port());
    let address = free_address();
    let mut service = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    // Recreate the crash window where the first row committed, but no receipt
    // reached the agent. On replay the site must acknowledge the duplicate.
    service
        .record_linux_agent_health(LinuxAgentHealthEvent {
            agent_id: "q8b".into(),
            health: Health::DiskLow,
            received_at_ms: low,
        })
        .unwrap();
    drop(service);
    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    config.http.bind = address;
    config.mqtt.enabled = true;
    config.mqtt.broker_url = url.clone();
    config.mqtt.tls_ca_path = Some(fixture("mtls-ca.pem"));
    config.mqtt.tls_client_cert_path = Some(fixture("mtls-client.pem"));
    config.mqtt.tls_client_key_path = Some(fixture("mtls-client.key"));
    config.mqtt.allowed_devices = vec!["q8b-thermal".into()];
    config.mqtt.reconnect_backoff_ms = 50;
    config.linux_agent.enabled = true;
    config.linux_agent.transport = LinuxAgentMode::Mqtt;
    config.linux_agent.agent_id = "q8b".into();
    config.linux_agent.bindings.push(LinuxAgentBinding {
        agent_id: "q8b".into(),
        site_id: "lab".into(),
        device_id: "q8b-disk".into(),
        points: [POINT.into()].into(),
    });
    let site = Site::start(&config);
    wait_for("site MQTT subscription", || {
        site.health.snapshot().mqtt_ready
    })
    .await;
    let agent = Agent::start(root, &url, RECOVER);
    wait_for("drained queue and current samples", || {
        site.health.snapshot().is_ready()
            && checkpoint(root).is_some_and(|c| c.pending_alerts.is_empty())
            && site
                .service
                .lock()
                .unwrap()
                .snapshot(None)
                .devices
                .iter()
                .any(|d| {
                    d.device_id == "q8b-disk"
                        && d.online
                        && d.last_seq >= Some(3)
                        && d.boot_id > Some(saved.boot_id)
                        && d.points == [POINT]
                        && d.commands.is_empty()
                })
    })
    .await;
    let current = checkpoint(root).unwrap();
    let snapshot = timeout(DEADLINE, async {
        loop {
            let view = queue(address).await;
            if view["queue"]["pending_count"] == 0 && view["queue"]["boot_id"] == current.boot_id {
                break view;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("site observes the final queue update");
    assert_eq!(snapshot["agent_id"], "q8b");
    assert_eq!(snapshot["connected"], true);
    assert_eq!(snapshot["stale"], false);
    assert_eq!(snapshot["queue"]["capacity"], 1024);
    let recovered = snapshot["queue"]["last_alert_at_ms"].as_u64().unwrap();
    assert!(recovered > failed);

    // A site-only restart loses its clean subscription. The still-connected
    // agent must refresh the queue, manifest and online state without a new boot.
    let previous_seq = site.service.lock().unwrap().snapshot(None).devices[0].last_seq;
    site.stop().await;
    let site = Site::start(&config);
    wait_for("same-generation samples after site restart", || {
        let service = site.service.lock().unwrap();
        let device = &service.snapshot(None).devices[0];
        site.health.snapshot().is_ready()
            && device.online
            && device.boot_id == Some(current.boot_id)
            && device.last_seq > previous_seq
    })
    .await;
    let refreshed = timeout(DEADLINE, queue(address)).await.unwrap();
    assert_eq!(refreshed["stale"], false);
    assert_eq!(refreshed["queue"]["boot_id"], current.boot_id);
    assert_eq!(refreshed["queue"]["pending_count"], 0);
    assert_eq!(refreshed["queue"]["last_alert_at_ms"], recovered);

    // An abrupt agent exit must trigger the broker's last will.
    drop(agent);
    wait_for("last will", || {
        !site.service.lock().unwrap().snapshot(None).devices[0].online
    })
    .await;
    site.stop().await;
    let mut reopened = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    let alerts: Vec<_> = reopened
        .linux_agent_health()
        .unwrap()
        .into_iter()
        .filter(|a| !a.code.starts_with("agent_"))
        .map(|a| {
            assert_eq!(a.agent_id, "q8b");
            (a.occurred_at_ms, a.code)
        })
        .collect();
    assert_eq!(
        alerts,
        [
            (low, "disk_low".into()),
            (failed, "degraded".into()),
            (recovered, "disk_recovered".into()),
        ]
    );
    assert!(reopened.claim_commands(0, 1).unwrap().is_empty());
}

#[tokio::test]
async fn live_configuration_read_sample_change_restart_rollback_and_metric_manifest() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    use iota_protocol::configuration::{ConfigAction, ConfigChange, Sampling};
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = || {
        u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    };
    let dir = directory();
    let root = dir.path();
    let listen = free_address();
    let _broker = spawn_broker(BrokerSettings {
        listen,
        ..BrokerSettings::default()
    })
    .unwrap();
    let url = format!("mqtt://{listen}");
    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    config.http.bind = free_address();
    config.mqtt.enabled = true;
    config.mqtt.broker_url = url.clone();
    config.mqtt.allowed_devices = vec!["q8b-thermal".into()];
    config.mqtt.reconnect_backoff_ms = 50;
    config.linux_agent.enabled = true;
    config.linux_agent.transport = LinuxAgentMode::Mqtt;
    config.linux_agent.agent_id = "q8b".into();
    config.linux_agent.remote_configuration = true;
    let points = [
        "disk_available_bytes",
        "disk_total_bytes",
        "disk_used_percent",
        "cpu_usage_percent",
        "cpu_cores",
        "load_1m",
        "load_5m",
        "load_15m",
        "memory_total_bytes",
        "memory_available_bytes",
        "memory_used_percent",
        "network_rx_bytes",
        "network_tx_bytes",
        "temperature_celsius",
        "uptime_seconds",
        "kernel_major",
        "kernel_minor",
    ];
    config.linux_agent.bindings.push(LinuxAgentBinding {
        agent_id: "q8b".into(),
        site_id: "lab".into(),
        device_id: "q8b-disk".into(),
        points: points.into_iter().map(str::to_owned).collect(),
    });
    let start = || {
        Agent(
            Command::new(env!("CARGO_BIN_EXE_iota-linux-agent"))
                .env_clear()
                .args([
                    "--mqtt-url",
                    &url,
                    "--agent-id",
                    "q8b",
                    "--device-id",
                    "q8b-disk",
                    "--interval-ms",
                    "25000",
                    "--host-metrics",
                    "--remote-configuration",
                ])
                .arg("--state-dir")
                .arg(root.join("state"))
                .arg("--disk-path")
                .arg(root.join("sample"))
                .spawn()
                .unwrap(),
        )
    };
    let site = Site::start(&config);
    wait_for("site ready", || site.health.snapshot().mqtt_ready).await;
    let mut agent = start();
    let view = || {
        site.service
            .lock()
            .unwrap()
            .agent_configuration(now())
            .unwrap()
    };
    wait_for("first readback", || view().ready).await;
    let first = view().current.unwrap();
    let initial = first.effective.settings;
    let next = Sampling {
        interval_ms: 20_000,
        low_bytes: 1,
        recover_bytes: 2,
    };
    let send = |id: &str, action: ConfigAction| {
        let current = view().current.unwrap();
        let request = ConfigChange {
            request_id: id.into(),
            boot_id: current.boot_id,
            expected_revision: current.effective.revision,
            action,
        };
        let mut lock = site.service.lock().unwrap();
        let job = lock
            .request_agent_configuration("alice", &request, now())
            .unwrap();
        assert_eq!(
            job,
            lock.request_agent_configuration("alice", &request, now())
                .unwrap()
        );
        assert!(
            lock.request_agent_configuration("bob", &request, now())
                .is_err()
        );
        job.request.job_id
    };
    for (name, action) in [
        ("read", ConfigAction::Read {}),
        ("sample", ConfigAction::Sample {}),
        ("change", ConfigAction::Apply { settings: next }),
        ("rollback", ConfigAction::Rollback {}),
    ] {
        let id = send(name, action);
        wait_for(name, || view().jobs[0].status != "pending").await;
        let job = &view().jobs[0];
        assert_eq!(job.request.job_id, id);
        assert_eq!(job.status, "verified", "{job:?}");
        if name == "sample" {
            let sample = job
                .readback
                .as_ref()
                .unwrap()
                .result
                .unwrap()
                .sample_seq
                .unwrap();
            let snapshot = site.service.lock().unwrap().snapshot(None);
            let device = &snapshot.devices[0];
            assert_eq!(device.last_seq, Some(sample));
            assert!(device.manifest_revision >= 2);
            assert!(device.points.contains(&"disk_total_bytes".into()));
            assert!(device.commands.is_empty());
        }
        if name == "change" {
            let current = view().current.unwrap();
            assert_eq!(current.effective.settings, next);
            assert_eq!(current.effective.previous, Some(initial));
            drop(agent);
            agent = start();
            wait_for("config after restart", || {
                view()
                    .current
                    .is_some_and(|r| r.boot_id > first.boot_id && r.effective == current.effective)
            })
            .await;
        }
    }
    assert_eq!(view().current.unwrap().effective.revision, 3);
    assert_eq!(view().current.unwrap().effective.settings, initial);
    drop(agent);
    site.stop().await;
}
