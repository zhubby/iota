//! Dedicated, read-only MQTT subscriptions for one Linux Agent.
//! The site confirms a queue head only after the durable transaction commits.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use iota_device::{
    AdapterFrame, LINUX_AGENT_IPC_MAX_PAYLOAD, LINUX_AGENT_QUEUE_HEARTBEAT, LinuxAgentContract,
    LinuxAgentIpcFrame, LinuxAgentIpcIngress, LinuxAgentQueueStatus, SourceIdentity,
};
use iota_http::{HealthState, SharedSiteService};
use iota_mqtt::{
    IOTA_MQTT_QOS, MqttConfig, MqttConnection, MqttConnectionError, MqttMessage, PublishStatus,
    RumqttcConnection,
    agent::{AgentTopics, AlertMessage},
};
use iota_protocol::Message;

use super::{
    ConfigError, LinuxAgentSection, MqttSection, RuntimeError, ServiceError, SiteConfig,
    close_agent_sessions, ingest_linux_agent, linux_agent_contract, monotonic_unix_time_ms,
    read_rotated_credentials, read_tls_material_fingerprint, wait_for_worker_stop,
};

const STALE: Duration = LINUX_AGENT_QUEUE_HEARTBEAT.saturating_mul(3);

fn client_id(mqtt: &MqttSection) -> String {
    format!("{}-agent", mqtt.client_id)
}

pub(super) fn validate(config: &SiteConfig) -> Result<(), ConfigError> {
    let [binding] = config.linux_agent.bindings.as_slice() else {
        return Err(ConfigError::Invalid(
            "MQTT Linux Agent requires exactly one binding".into(),
        ));
    };
    if binding.site_id != config.site.id {
        return Err(ConfigError::Invalid(
            "MQTT Linux Agent binding must belong to this site".into(),
        ));
    }
    let mqtt = &config.mqtt;
    if !mqtt.enabled
        || mqtt.allowed_devices.is_empty()
        || mqtt.allowed_devices.contains(&binding.device_id)
    {
        return Err(ConfigError::Invalid(
            "MQTT Linux Agent requires mqtt.enabled=true and an explicit mqtt.allowed_devices excluding its device".into(),
        ));
    }
    if config.linux_agent.remote_configuration
        && mqtt.broker_url.starts_with("mqtts://")
        && (mqtt.tls_client_cert_path.is_none() || mqtt.tls_client_key_path.is_none())
    {
        return Err(ConfigError::Invalid(
            "remote configuration requires mutual TLS outside loopback".into(),
        ));
    }
    if let Some(addr) = mqtt.broker_url.strip_prefix("mqtt://") {
        if !addr
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| a.ip().is_loopback())
        {
            return Err(ConfigError::Invalid(
                "MQTT Linux Agent requires TLS outside loopback".into(),
            ));
        }
    }
    MqttConfig::new(&mqtt.broker_url, &config.site.id, client_id(mqtt))
        .map_err(|e| ConfigError::Invalid(e.to_string()))?;
    Ok(())
}

pub(super) struct Agent {
    broker: MqttConfig,
    mqtt: MqttSection,
    topics: AgentTopics,
    contract: LinuxAgentContract,
    // The persisted device boot is a lower bound, not a closed generation:
    // the Agent can remain connected while this subscriber restarts.
    boot: u64,
    queue: Option<LinuxAgentQueueStatus>,
    heartbeat: Option<Instant>,
    connected_once: bool,
    clock: u64,
}

impl Agent {
    pub(super) fn new(
        config: &SiteConfig,
        closed: &HashMap<String, u64>,
    ) -> Result<Self, RuntimeError> {
        let section = &config.linux_agent;
        let device = &section.bindings[0].device_id;
        let topics = AgentTopics::new(&config.site.id, device, &section.agent_id)
            .map_err(|e| RuntimeError::LinuxAgentWorker(e.to_string()))?;
        let mut contract = linux_agent_contract(section)
            .map_err(|e| RuntimeError::LinuxAgentWorker(e.to_string()))?;
        contract
            .start()
            .map_err(|e| RuntimeError::LinuxAgentWorker(e.to_string()))?;
        let (broker, _, _) = config.mqtt_config(client_id(&config.mqtt))?;
        Ok(Self {
            broker,
            mqtt: config.mqtt.clone(),
            topics,
            contract,
            boot: closed.get(device).copied().unwrap_or(0),
            queue: None,
            heartbeat: None,
            connected_once: false,
            clock: 0,
        })
    }

    pub(super) fn run(
        mut self,
        section: LinuxAgentSection,
        service: SharedSiteService,
        health: HealthState,
        stop: Arc<AtomicBool>,
    ) {
        let mut startup_reported = false;
        while !stop.load(Ordering::Acquire) {
            let result = self.connected(&section, &service, &health, &stop);
            let stopping = stop.load(Ordering::Acquire);
            if let Err(e) = self.disconnected(&section, &service, &health, !stopping) {
                eprintln!("IoTA MQTT Linux Agent session close failed: {e}");
                health.set_database_ready(false);
                break;
            }
            if let Err(e) = result {
                eprintln!("IoTA MQTT Linux Agent worker: {e}");
                if !matches!(e, RuntimeError::MqttWorker(_)) {
                    // As in IPC mode, fail closed on persistence errors. A
                    // restart replays the site before accepting another head.
                    health.set_database_ready(false);
                    break;
                }
            }
            if !stopping && !self.connected_once && !startup_reported {
                if self.record(&service, "agent_startup_failed").is_err() {
                    health.set_database_ready(false);
                    break;
                }
                startup_reported = true;
            }
            wait_for_worker_stop(&stop, Duration::from_millis(self.mqtt.reconnect_backoff_ms));
        }
        health.set_linux_agent_ready(false);
    }

    fn connected(
        &mut self,
        section: &LinuxAgentSection,
        service: &SharedSiteService,
        health: &HealthState,
        stop: &AtomicBool,
    ) -> Result<(), RuntimeError> {
        let names = (
            self.mqtt.username_env.clone(),
            self.mqtt.password_env.clone(),
        );
        let paths = (
            self.mqtt.tls_ca_path.clone(),
            self.mqtt.tls_client_cert_path.clone(),
            self.mqtt.tls_client_key_path.clone(),
        );
        let credentials =
            read_rotated_credentials(&names).map_err(|e| RuntimeError::MqttWorker(e.into()))?;
        let fingerprint = read_tls_material_fingerprint(&paths)
            .ok_or_else(|| RuntimeError::MqttWorker("MQTT TLS material unavailable".into()))?;
        let (username, password) = credentials.clone().unzip();
        let mut connection = RumqttcConnection::new(username, password)
            .with_clean_session(true)
            .with_connect_timeout(Duration::from_millis(self.mqtt.connect_timeout_ms))
            .with_receive_timeout(Duration::from_millis(self.mqtt.receive_timeout_ms.min(250)));
        let transport = |error: MqttConnectionError| RuntimeError::MqttWorker(error.to_string());
        connection.connect(&self.broker).map_err(transport)?;
        for topic in [
            &self.topics.queue,
            &self.topics.alert,
            &self.topics.manifest,
            &self.topics.availability,
            &self.topics.report,
        ]
        .into_iter()
        .chain(
            section
                .remote_configuration
                .then_some(&self.topics.config_report),
        ) {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            connection
                .subscribe(topic, IOTA_MQTT_QOS)
                .map_err(transport)?;
        }
        let mut refreshed = Instant::now();
        let mut poll_configuration = Instant::now();
        while !stop.load(Ordering::Acquire) {
            let message = connection.receive().map_err(transport)?;
            let now = Instant::now();
            if refreshed.elapsed()
                >= Duration::from_millis(self.mqtt.credential_refresh_interval_ms)
            {
                if read_rotated_credentials(&names) != Ok(credentials.clone())
                    || read_tls_material_fingerprint(&paths) != Some(fingerprint)
                {
                    return Err(RuntimeError::MqttWorker("MQTT credentials changed".into()));
                }
                refreshed = now;
            }
            self.expire(now, section, service, health)?;
            if let Some(message) = message {
                if let Some(payload) = self.receive(message, now, section, service, health)? {
                    // No service lock is held at this point. Lost or uncertain
                    // receipts are retried from the durable Agent queue.
                    let status = connection
                        .publish(&self.topics.receipt, &payload, IOTA_MQTT_QOS)
                        .map_err(transport)?;
                    if status != PublishStatus::Accepted {
                        return Err(RuntimeError::MqttWorker("receipt handoff failed".into()));
                    }
                }
            }
            if section.remote_configuration && self.heartbeat.is_some() && now >= poll_configuration
            {
                poll_configuration = now + Duration::from_millis(250);
                let request = service
                    .lock()
                    .map_err(|_| {
                        RuntimeError::LinuxAgentWorker("could not lock site service".into())
                    })?
                    .next_agent_configuration(self.boot, monotonic_unix_time_ms(&mut self.clock))?;
                if let Some(request) = request {
                    let payload = serde_json::to_vec(&request).map_err(|_| {
                        RuntimeError::LinuxAgentWorker("invalid sampler request".into())
                    })?;
                    let status = connection
                        .publish(&self.topics.config_request, &payload, IOTA_MQTT_QOS)
                        .map_err(transport)?;
                    if status != PublishStatus::Accepted {
                        return Err(RuntimeError::MqttWorker(
                            "configuration handoff failed".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn record(&mut self, service: &SharedSiteService, code: &str) -> Result<(), RuntimeError> {
        service
            .lock()
            .map_err(|_| RuntimeError::LinuxAgentWorker("could not lock site service".into()))?
            .record_linux_agent_status(
                self.contract.agent_id(),
                code,
                monotonic_unix_time_ms(&mut self.clock),
            )?;
        Ok(())
    }

    fn disconnected(
        &mut self,
        section: &LinuxAgentSection,
        service: &SharedSiteService,
        health: &HealthState,
        record: bool,
    ) -> Result<(), RuntimeError> {
        health.set_linux_agent_ready(false);
        if self.heartbeat.take().is_some() {
            if section.remote_configuration {
                service
                    .lock()
                    .map_err(|_| {
                        RuntimeError::LinuxAgentWorker("could not lock site service".into())
                    })?
                    .disconnect_agent_configuration();
            }
            close_agent_sessions(service, section, monotonic_unix_time_ms(&mut self.clock))?;
            if record {
                self.record(service, "agent_disconnected")?;
            }
        }
        Ok(())
    }

    fn expire(
        &mut self,
        now: Instant,
        section: &LinuxAgentSection,
        service: &SharedSiteService,
        health: &HealthState,
    ) -> Result<(), RuntimeError> {
        if self
            .heartbeat
            .is_some_and(|last| now.saturating_duration_since(last) >= STALE)
        {
            self.disconnected(section, service, health, true)?;
        }
        Ok(())
    }

    fn receive(
        &mut self,
        message: MqttMessage,
        now: Instant,
        section: &LinuxAgentSection,
        service: &SharedSiteService,
        health: &HealthState,
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        if message.retained
            || message.qos != IOTA_MQTT_QOS
            || message.payload.len() > LINUX_AGENT_IPC_MAX_PAYLOAD
        {
            return Ok(None);
        }
        let at = monotonic_unix_time_ms(&mut self.clock);
        if message.topic == self.topics.queue {
            let Some(queue) = queue_status(&message.payload, at) else {
                return Ok(None);
            };
            if queue.boot_id < self.boot
                || self
                    .queue
                    .is_some_and(|last| last.boot_id == queue.boot_id && queue.seq <= last.seq)
            {
                return Ok(None);
            }
            if self.boot < queue.boot_id {
                self.disconnected(section, service, health, true)?;
            }
            if self.heartbeat.is_none() {
                self.record(
                    service,
                    if self.connected_once {
                        "agent_reconnected"
                    } else {
                        "agent_connected"
                    },
                )?;
                self.connected_once = true;
            }
            self.boot = queue.boot_id;
            self.queue = Some(queue);
            self.heartbeat = Some(now);
            health.set_linux_agent_ready(true);
            // The seven-field MQTT snapshot has no sender timestamp.
            health.observe_linux_agent_queue(queue, at, at);
        } else if message.topic == self.topics.config_report
            && section.remote_configuration
            && self.heartbeat.is_some()
        {
            service
                .lock()
                .map_err(|_| RuntimeError::LinuxAgentWorker("could not lock site service".into()))?
                .record_agent_configuration(self.boot, &message.payload, at)?;
        } else if message.topic == self.topics.alert {
            let Ok(alert) = AlertMessage::decode(&message.payload) else {
                return Ok(None);
            };
            if self.heartbeat.is_none()
                || alert.boot_id != self.boot
                || self.queue.and_then(|q| q.oldest_pending_at_ms) != Some(alert.occurred_at_ms)
            {
                return Ok(None);
            }
            let mut next = self.contract.clone();
            let Ok(event) = next.report_health(alert.occurred_at_ms, alert.code) else {
                return Ok(None);
            };
            ingest_linux_agent(
                service,
                health,
                LinuxAgentIpcIngress::QueuedHealth {
                    event,
                    boot_id: alert.boot_id,
                },
            )?;
            self.contract = next;
            return Ok(Some(message.payload));
        } else if message.topic == self.topics.manifest
            || message.topic == self.topics.availability
            || message.topic == self.topics.report
        {
            let frame = AdapterFrame {
                received_at_ms: at,
                topic: message.topic,
                payload: message.payload,
            };
            let Ok(event) = frame.clone().decode() else {
                return Ok(None);
            };
            match &event.message {
                Message::Manifest(_) => {}
                Message::Availability(state)
                    if self.heartbeat.is_some() && state.boot_id == self.boot => {}
                Message::Report(report)
                    if self.heartbeat.is_some() && report.boot_id == self.boot => {}
                _ => return Ok(None),
            }
            let mut next = self.contract.clone();
            let source = SourceIdentity::LinuxAgent {
                agent_id: self.contract.agent_id().to_owned(),
            };
            let Ok(disposition) = next.ingest_from_source(source, event) else {
                return Ok(None);
            };
            match ingest_linux_agent(
                service,
                health,
                LinuxAgentIpcIngress::Device { frame, disposition },
            ) {
                Ok(_) => self.contract = next,
                // After a subscriber restart the site may know a newer
                // report sequence or manifest than this fresh contract.
                Err(RuntimeError::Service(ServiceError::Storage(
                    iota_storage::StorageError::Site(_),
                ))) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }
}

fn queue_status(payload: &[u8], at: u64) -> Option<LinuxAgentQueueStatus> {
    if !payload.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let status = serde_json::from_slice(payload).ok()?;
    LinuxAgentIpcFrame::queue_status(at, status).ok()?;
    Some(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TestDb;
    use crate::{LinuxAgentMode, load_config_with_environment};
    use iota_device::{LINUX_AGENT_ALERT_CAPACITY, LinuxAgentBinding, LinuxAgentHealth};
    use iota_http::shared_service;
    use iota_mqtt::MqttQos;
    use iota_site_service::SiteService;
    use serde_json::json;

    fn config() -> SiteConfig {
        let mut config = SiteConfig::default();
        config.site.database_url_env = Some("IOTA_TIMESCALE_TEST_URL".into());
        config.mqtt.enabled = true;
        config.mqtt.allowed_devices = vec!["q8b-thermal".into()];
        config.linux_agent.enabled = true;
        config.linux_agent.transport = LinuxAgentMode::Mqtt;
        config.linux_agent.agent_id = "q8b".into();
        config.linux_agent.bindings.push(LinuxAgentBinding {
            agent_id: "q8b".into(),
            site_id: "lab".into(),
            device_id: "q8b-disk".into(),
            points: ["disk_available_bytes".into()].into(),
        });
        config
    }

    fn message(topic: &str, payload: Vec<u8>) -> MqttMessage {
        MqttMessage {
            topic: topic.into(),
            payload,
            retained: false,
            qos: IOTA_MQTT_QOS,
        }
    }

    fn queue(boot_id: u64, seq: u64) -> Vec<u8> {
        serde_json::to_vec(&LinuxAgentQueueStatus {
            boot_id,
            seq,
            pending_count: LINUX_AGENT_ALERT_CAPACITY,
            capacity: LINUX_AGENT_ALERT_CAPACITY,
            oldest_pending_at_ms: Some(100),
            last_alert_at_ms: Some(1200),
            ack_timeout_ms: 5000,
        })
        .unwrap()
    }

    fn alert(boot: u64, at: u64) -> Vec<u8> {
        AlertMessage::new(boot, at, LinuxAgentHealth::DiskLow)
            .encode()
            .unwrap()
    }

    #[test]
    fn configuration_requires_opt_in_fresh_heartbeat_and_exact_scope() {
        use iota_protocol::configuration::AgentTarget;
        let cfg = load_config_with_environment(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../examples/agent-configuration/site.toml"
            ),
            Some(Default::default()),
        )
        .unwrap();
        assert!(cfg.linux_agent.remote_configuration);
        assert_eq!(cfg.linux_agent.bindings[0].points.len(), 17);
        assert!(!SiteConfig::default().linux_agent.remote_configuration);
        let Some(db) = TestDb::new() else { return };
        let service = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
        let target = AgentTarget {
            site_id: "lab".into(),
            device_id: "q8b-disk".into(),
            agent_id: "q8b".into(),
        };
        service
            .lock()
            .unwrap()
            .bind_agent_configuration(Some(target))
            .unwrap();
        let health = HealthState::new();
        let mut fixture = config();
        fixture.linux_agent.remote_configuration = true;
        let mut ipc = fixture.clone();
        ipc.linux_agent.transport = LinuxAgentMode::Ipc;
        assert!(ipc.validate().is_err());
        let mut worker = Agent::new(&fixture, &HashMap::new()).unwrap();
        let topics = worker.topics.clone();
        let now = Instant::now();
        let payload = include_bytes!("../../../examples/agent-configuration/report.json").to_vec();
        let good = message(&topics.config_report, payload.clone());
        let read = || {
            service
                .lock()
                .unwrap()
                .agent_configuration(super::super::unix_time_ms())
                .unwrap()
        };
        let mut send = |msg, config: &SiteConfig| {
            worker
                .receive(msg, now, &config.linux_agent, &service, &health)
                .unwrap()
        };
        send(good.clone(), &fixture);
        assert!(read().current.is_none());
        send(message(&topics.queue, queue(7, 1)), &fixture);
        send(good.clone(), &config());
        for invalid in [
            MqttMessage {
                retained: true,
                ..good.clone()
            },
            MqttMessage {
                qos: MqttQos::AtMostOnce,
                ..good.clone()
            },
            message(&topics.config_request, payload.clone()),
            message(&topics.config_report.replace("q8b-disk", "other"), payload),
            message(&topics.config_report, vec![0; 4097]),
        ] {
            send(invalid, &fixture);
        }
        assert!(read().current.is_none());
        send(good.clone(), &fixture);
        assert!(read().ready);
        send(message(&topics.queue, queue(8, 1)), &fixture);
        send(good, &fixture);
        assert!(!read().ready);
    }

    #[test]
    fn mqtt_requires_dedicated_device_and_site_binding() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("site.toml");
        std::fs::write(
            &path,
            r#"
            [site]
            database_url_env = "IOTA_TIMESCALE_TEST_URL"
            [mqtt]
            enabled = true
            allowed_devices = ["q8b-thermal"]
            [linux_agent]
            enabled = true
            transport = "mqtt"
            agent_id = "q8b"
            [[linux_agent.bindings]]
            site_id = "lab"
            device_id = "q8b-disk"
            agent_id = "q8b"
            points = ["disk_available_bytes"]
        "#,
        )
        .unwrap();
        let loaded = load_config_with_environment(path, Some(Default::default())).unwrap();
        assert_eq!(loaded.linux_agent.transport, LinuxAgentMode::Mqtt);
        assert_eq!(
            SiteConfig::default().linux_agent.transport,
            LinuxAgentMode::Ipc
        );
        assert_ne!(client_id(&loaded.mqtt), loaded.mqtt.client_id);
        let mut cfg = config();
        cfg.mqtt.allowed_devices.clear();
        assert!(cfg.validate().is_err());
        cfg.mqtt.allowed_devices.push("q8b-disk".into());
        assert!(cfg.validate().is_err());
        let mut cfg = config();
        cfg.mqtt.broker_url = "mqtt://192.0.2.1:1883".into();
        assert!(cfg.validate().is_err());
        let mut cfg = config();
        cfg.linux_agent.bindings[0].site_id = "elsewhere".into();
        assert!(cfg.validate().is_err());
        let mut cfg = config();
        let mut extra = cfg.linux_agent.bindings[0].clone();
        extra.device_id = "another".into();
        cfg.linux_agent.bindings.push(extra);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn receipt_requires_a_valid_current_queue_head_and_a_committed_row() {
        let Some(db) = TestDb::new() else { return };
        let service = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
        let mut client = db.client();
        let count = |client: &mut postgres::Client| {
            client
                .query_one(
                    "SELECT count(*) FROM site_health_alerts
                 WHERE site_id='lab' AND agent_id='q8b' AND code='disk_low' AND occurred_at_ms=100",
                    &[],
                )
                .unwrap()
                .get::<_, i64>(0)
        };
        let health = HealthState::new();
        health.configure_linux_agent("lab", "q8b");
        let cfg = config();
        let mut worker = Agent::new(&cfg, &HashMap::new()).unwrap();
        let t = worker.topics.clone();
        let now = Instant::now();
        let mut send = |msg| worker.receive(msg, now, &cfg.linux_agent, &service, &health);
        let first = message(&t.alert, alert(7, 100));
        assert_eq!(send(first.clone()).unwrap(), None);
        for msg in [
            MqttMessage {retained:true, ..message(&t.queue, queue(8,1))},
            MqttMessage {qos:MqttQos::AtMostOnce, ..message(&t.queue, queue(8,1))},
            message(&t.queue.replace("q8b-disk","other"), queue(8,1)),
            message(&t.queue, br#"[8,1,1,1024,100,100,5000]"#.to_vec()),
            message(&t.queue, br#"{"boot_id":8,"seq":1,"pending_count":1,"capacity":1024,"oldest_pending_at_ms":100,"last_alert_at_ms":101,"ack_timeout_ms":5000}"#.to_vec()),
        ] {
            assert_eq!(send(msg).unwrap(), None);
            assert!(!health.snapshot().linux_agent_ready);
        }
        // A full queue may prevent *all* samples until the first receipt.
        assert_eq!(send(message(&t.queue, queue(7, 3))).unwrap(), None);
        assert!(health.snapshot().linux_agent_ready);
        for msg in [
            message(&t.alert, alert(6, 100)),
            message(&t.alert, alert(8, 100)),
            message(&t.alert, alert(7, 101)),
            message(&t.receipt, alert(7, 100)),
            message(&t.alert.replace("/q8b/", "/other/"), alert(7, 100)),
            MqttMessage {
                retained: true,
                ..first.clone()
            },
            MqttMessage {
                qos: MqttQos::AtMostOnce,
                ..first.clone()
            },
        ] {
            assert_eq!(send(msg).unwrap(), None);
        }
        assert_eq!(count(&mut client), 0);
        client
            .batch_execute(
                "CREATE FUNCTION suppress_alert() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RETURN NULL; END $$;
             CREATE TRIGGER suppress BEFORE INSERT ON site_health_alerts
             FOR EACH ROW WHEN (NEW.code='disk_low') EXECUTE FUNCTION suppress_alert();",
            )
            .unwrap();
        assert!(send(first.clone()).is_err());
        assert_eq!(count(&mut client), 0);
        client
            .batch_execute("DROP TRIGGER suppress ON site_health_alerts")
            .unwrap();
        assert_eq!(send(first.clone()).unwrap(), Some(alert(7, 100)));
        assert_eq!(count(&mut client), 1);
        assert_eq!(send(first.clone()).unwrap(), Some(alert(7, 100)));
        send(message(&t.queue, queue(8, 1))).unwrap();
        send(message(&t.queue, queue(7, 42))).unwrap();
        assert_eq!(send(first).unwrap(), None);
        assert_eq!(
            send(message(&t.alert, alert(8, 100))).unwrap(),
            Some(alert(8, 100))
        );
        assert_eq!(count(&mut client), 1);
        assert!(service.lock().unwrap().snapshot(None).devices.is_empty());
    }

    #[test]
    fn heartbeat_deadline_replay_and_restart_in_same_boot() {
        let Some(db) = TestDb::new() else { return };
        let service = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
        let cfg = config();
        let health = HealthState::new();
        health.configure_linux_agent("lab", "q8b");
        let mut worker = Agent::new(&cfg, &HashMap::new()).unwrap();
        let t = worker.topics.clone();
        let now = Instant::now();
        let send = |worker: &mut Agent, msg| {
            worker
                .receive(msg, now, &cfg.linux_agent, &service, &health)
                .unwrap()
        };
        let manifest = message(&t.manifest, br#"{"revision":1,"points":{"disk_available_bytes":{"type":"number","unit":"B","min":0,"access":"r"}}}"#.to_vec());
        let online = message(&t.availability, br#"{"boot_id":7,"online":true}"#.to_vec());
        let report = |boot, seq| {
            message(&t.report, json!({"boot_id":boot,"seq":seq,"revision":1,"sampled_at_ms":123,"values":{"disk_available_bytes":42}}).to_string().into_bytes())
        };
        let snapshot = || service.lock().unwrap().snapshot(None).devices.remove(0);
        send(&mut worker, message(&t.queue, queue(7, 3)));
        send(&mut worker, message(&t.manifest, br#"{"revision":1,"points":{"disk_available_bytes":{"type":"number","unit":"B","min":0,"access":"rw"}}}"#.to_vec()));
        assert!(service.lock().unwrap().snapshot(None).devices.is_empty());
        send(&mut worker, manifest.clone());
        send(&mut worker, online.clone());
        send(&mut worker, report(7, 4));
        send(&mut worker, report(7, 3));
        send(&mut worker, report(6, 99));
        assert_eq!(snapshot().last_seq, Some(4));
        let just_before = now + STALE - Duration::from_millis(1);
        worker
            .receive(
                message(&t.queue, queue(7, 2)),
                just_before,
                &cfg.linux_agent,
                &service,
                &health,
            )
            .unwrap();
        worker
            .expire(just_before, &cfg.linux_agent, &service, &health)
            .unwrap();
        assert!(health.snapshot().linux_agent_ready);
        worker
            .expire(now + STALE, &cfg.linux_agent, &service, &health)
            .unwrap();
        assert!(!health.snapshot().linux_agent_ready);
        assert!(!snapshot().online);
        send(&mut worker, message(&t.queue, queue(7, 3)));
        assert!(!health.snapshot().linux_agent_ready);
        send(&mut worker, message(&t.queue, queue(7, 4)));
        assert!(health.snapshot().linux_agent_ready);
        send(&mut worker, online.clone());
        assert!(snapshot().online);
        let closed = close_agent_sessions(&service, &cfg.linux_agent, 10).unwrap();
        let mut restarted = Agent::new(&cfg, &closed).unwrap();
        health.configure_linux_agent("lab", "q8b");
        send(&mut restarted, message(&t.queue, queue(6, 99)));
        assert!(!health.snapshot().linux_agent_ready);
        send(&mut restarted, message(&t.queue, queue(7, 5)));
        send(&mut restarted, manifest);
        send(&mut restarted, online);
        send(&mut restarted, report(7, 4));
        assert_eq!(snapshot().last_seq, Some(4));
        send(&mut restarted, report(7, 5));
        assert_eq!(snapshot().last_seq, Some(5));
        send(&mut restarted, message(&t.queue, queue(8, 1)));
        assert!(!snapshot().online);
        send(&mut restarted, report(7, 6));
        assert_eq!(snapshot().last_seq, Some(5));
    }
}
