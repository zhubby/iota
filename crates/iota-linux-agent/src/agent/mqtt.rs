//! MQTT transport for the existing disk sampler and durable alert queue.

use super::*;
use iota_mqtt::agent::{AgentTopics, AlertMessage};
use iota_protocol::configuration::{
    AgentTarget, ConfigAction, ConfigReport, ConfigRequest, ConfigResult, Sampling,
};
use rumqttc::{
    AsyncClient, Event, Incoming, LastWill, MqttOptions, QoS, SubscribeReasonCode, Transport,
};
use std::{fs, net::SocketAddr};
use tokio::time::Interval;

const QOS: QoS = QoS::AtLeastOnce;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

fn settings(options: &Options, url: &str) -> Result<MqttOptions> {
    let (scheme, addr) = url.split_once("://").ok_or("expected mqtts://host:port")?;
    if addr.contains(['@', '/', '?', '#']) || addr.is_empty() {
        return Err("MQTT URL must contain only the host and port".into());
    }
    let (host, port) = addr.rsplit_once(':').ok_or("missing MQTT port")?;
    let port: u16 = port.parse()?;
    if host.is_empty() || port == 0 {
        return Err("invalid MQTT endpoint".into());
    }
    let mut mqtt = MqttOptions::new(
        format!("{}-{}-agent", options.site_id, options.device_id),
        host.trim_matches(['[', ']']),
        port,
    );
    match (
        scheme,
        &options.tls_ca,
        &options.tls_client_cert,
        &options.tls_client_key,
    ) {
        ("mqtts", Some(ca), Some(cert), Some(key)) => {
            mqtt.set_transport(Transport::tls(
                fs::read(ca)?,
                Some((fs::read(cert)?, fs::read(key)?)),
                None,
            ));
        }
        ("mqtt", None, None, None) if addr.parse::<SocketAddr>()?.ip().is_loopback() => {}
        _ => return Err("MQTT requires mutual TLS outside loopback tests".into()),
    }
    mqtt.set_clean_session(true)
        .set_keep_alive(Duration::from_secs(10))
        .set_max_packet_size(4096, 16384);
    Ok(mqtt)
}

struct Pending {
    message: AlertMessage,
    deadline: Instant,
}

impl Pending {
    fn accepts(&self, p: &rumqttc::Publish, topics: &AgentTopics, now: Instant) -> bool {
        now < self.deadline
            && p.topic == topics.receipt
            && p.qos == QOS
            && !p.retain
            && AlertMessage::decode(&p.payload) == Ok(self.message)
    }
}

struct Monitor<'a> {
    options: &'a mut Options,
    remote: Option<ConfigReport>,
    topics: AgentTopics,
    state: State,
    ticks: Interval,
    clock: u64,
    sampler: metrics::Sampler,
}

fn apply_settings(options: &mut Options, settings: Sampling) {
    options.interval_ms = settings.interval_ms;
    options.low_bytes = settings.low_bytes;
    options.recover_bytes = settings.recover_bytes;
}

impl Monitor<'_> {
    fn publish_config(&mut self, client: &AsyncClient) -> Result<()> {
        if let Some(remote) = &mut self.remote {
            if remote.seq == MAX_COUNTER {
                return Err("configuration sequence exhausted".into());
            }
            remote.seq += 1;
            client.try_publish(
                &self.topics.config_report,
                QOS,
                false,
                serde_json::to_vec(remote)?,
            )?;
        }
        Ok(())
    }

    fn publish_sample(&mut self, client: &AsyncClient, session: &mut Session<'_>) -> Result<bool> {
        let value = self.sample()?;
        let available = value.is_some();
        for frame in session.sample(self.clock, value, &mut self.state, true)? {
            client.try_publish(frame.topic, QOS, false, frame.payload)?;
        }
        Ok(available)
    }

    fn configure(
        &mut self,
        client: &AsyncClient,
        session: &mut Session<'_>,
        p: &rumqttc::Publish,
        last: &mut Option<ConfigRequest>,
    ) -> Result<()> {
        let Some(mut remote) = self.remote.clone() else {
            return Ok(());
        };
        if p.topic != self.topics.config_request || p.qos != QOS || p.retain {
            return Ok(());
        }
        let Some(request) =
            ConfigRequest::decode(&p.payload, &remote.target, session.boot_id, now_ms()?)
        else {
            return Ok(());
        };
        if let Some(previous) = last {
            if *previous == request {
                return self.publish_config(client);
            }
            if request.job_id <= previous.job_id
                || request.change.request_id == previous.change.request_id
            {
                return Ok(());
            }
        }
        let mut result = ConfigResult {
            job_id: request.job_id,
            accepted: false,
            sample_seq: None,
        };
        if request.change.expected_revision == remote.effective.revision {
            if let Some(next) = remote.effective.next(request.change.action) {
                match request.change.action {
                    ConfigAction::Apply { .. } | ConfigAction::Rollback {} => {
                        self.state
                            .store_configuration(remote.target.clone(), next)?;
                        remote.effective = next;
                        apply_settings(self.options, next.settings);
                        self.ticks = interval(Duration::from_millis(next.settings.interval_ms));
                        self.ticks
                            .set_missed_tick_behavior(MissedTickBehavior::Skip);
                        result.accepted = true;
                    }
                    ConfigAction::Read {} => result.accepted = true,
                    ConfigAction::Sample {} => {
                        if !self.state.is_full() && self.publish_sample(client, session)? {
                            result.accepted = true;
                            result.sample_seq = Some(session.seq);
                        }
                    }
                }
            }
        }
        *last = Some(request);
        remote.result = Some(result);
        self.remote = Some(remote);
        self.publish_config(client)
    }

    fn sample(&mut self) -> Result<Option<metrics::Values>> {
        collect(
            self.options,
            &mut self.state,
            &mut self.clock,
            &mut self.sampler,
        )
    }

    // The board keeps collecting while DNS, TLS, subscription or reconnect is pending.
    async fn offline_until<F: std::future::Future>(&mut self, future: F) -> Result<F::Output> {
        tokio::pin!(future);
        loop {
            tokio::select! {
                result = &mut future => return Ok(result),
                _ = self.ticks.tick(), if !self.state.is_full() => { self.sample()?; }
            }
        }
    }

    async fn connected(&mut self, mut session: Session<'_>, mut mqtt: MqttOptions) -> Result<()> {
        mqtt.set_last_will(LastWill::new(
            &self.topics.availability,
            session.availability(self.clock, false).payload,
            QOS,
            false,
        ));
        let (client, mut events) = AsyncClient::new(mqtt, 32);
        client.try_subscribe(&self.topics.receipt, QOS)?;
        let mut subscriptions = 1;
        let mut last_request = None;
        if let Some(remote) = &mut self.remote {
            remote.boot_id = session.boot_id;
            remote.seq = 0;
            remote.result = None;
            client.try_subscribe(&self.topics.config_request, QOS)?;
            subscriptions += 1;
        }
        let handshake = async {
            loop {
                match events.poll().await? {
                    Event::Incoming(Incoming::SubAck(ack))
                        if ack.return_codes == [SubscribeReasonCode::Success(QOS)] =>
                    {
                        subscriptions -= 1;
                        if subscriptions == 0 {
                            return Ok::<_, Box<dyn Error>>(());
                        }
                    }
                    Event::Incoming(Incoming::SubAck(_)) => {
                        return Err("MQTT receipt subscription denied".into());
                    }
                    _ => {}
                }
            }
        };
        self.offline_until(timeout(CONNECT_TIMEOUT, handshake))
            .await???;
        let mut heartbeat = interval(LINUX_AGENT_QUEUE_HEARTBEAT);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut queue_seq = 0;
        let mut publish_queue = true;
        let mut pending: Option<Pending> = None;
        self.ticks.reset_immediately();
        let publish = |frame: Frame| client.try_publish(frame.topic, QOS, false, frame.payload);
        publish(session.manifest(self.clock, &self.state))?;
        loop {
            if publish_queue {
                queue_seq += 1;
                let status = self
                    .state
                    .queue_status(queue_seq, self.options.ack_timeout_ms);
                client.try_publish(&self.topics.queue, QOS, false, serde_json::to_vec(&status)?)?;
                self.publish_config(&client)?;
                publish_queue = false;
                heartbeat.reset();
            }
            if pending.is_none() {
                if let Some((at, code)) = self.state.pending() {
                    let message = AlertMessage::new(session.boot_id, at, code);
                    client.try_publish(&self.topics.alert, QOS, false, message.encode()?)?;
                    pending = Some(Pending {
                        message,
                        deadline: Instant::now()
                            + Duration::from_millis(self.options.ack_timeout_ms),
                    });
                }
            }
            let deadline = pending.as_ref().map(|p| p.deadline);
            tokio::select! {
                biased;
                _=sleep_until(deadline.unwrap_or_else(Instant::now)),if pending.is_some()=>return Err("MQTT site receipt timed out".into()),
                _=heartbeat.tick()=>{publish_queue=true;}
                event=events.poll()=>{
                    // Broker PUBACK only confirms transport. Dequeue on the
                    // authenticated site's matching, unexpired receipt alone.
                    if let Event::Incoming(Incoming::Publish(p))=event? {
                        if let Some(head)=pending.as_ref().filter(|h|h.accepts(&p,&self.topics,Instant::now())) {
                            let resume=self.state.is_full();
                            self.state.acknowledge((head.message.occurred_at_ms,head.message.code))?;
                            pending=None;
                            publish_queue=true;
                            if resume {self.ticks.reset_immediately();}
                        } else if self.remote.is_some() {
                            let previous=self.state.last_alert_at_ms();
                            self.configure(&client,&mut session,&p,&mut last_request)?;
                            publish_queue=self.state.last_alert_at_ms()!=previous;
                        }
                    }
                }
                _=self.ticks.tick(),if !self.state.is_full()=>{
                    let previous=self.state.last_alert_at_ms();
                    self.publish_sample(&client,&mut session)?;
                    publish_queue=self.state.last_alert_at_ms()!=previous;
                }
            }
        }
    }
}

pub(super) async fn run(options: &mut Options, topic: &str, url: &str) -> Result<()> {
    let topics = AgentTopics::new(
        &options.site_id,
        &options.device_id,
        options.agent_id.as_deref().ok_or("missing agent id")?,
    )?;
    let mqtt = settings(options, url)?;
    let state = State::open(&options.state_dir, topic, &options.disk_path)?;
    let remote = if options.remote_configuration {
        let target = AgentTarget {
            site_id: options.site_id.clone(),
            device_id: options.device_id.clone(),
            agent_id: options.agent_id.clone().ok_or("missing agent id")?,
        };
        let effective = state.configuration(
            &target,
            Sampling {
                interval_ms: options.interval_ms,
                low_bytes: options.low_bytes,
                recover_bytes: options.recover_bytes,
            },
        )?;
        apply_settings(options, effective.settings);
        Some(ConfigReport {
            target,
            boot_id: 0,
            seq: 0,
            effective,
            result: None,
        })
    } else {
        None
    };
    let mut ticks = interval(Duration::from_millis(options.interval_ms));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut monitor = Monitor {
        options,
        remote,
        topics,
        clock: state.last_alert_at_ms(),
        sampler: metrics::Sampler::default(),
        state,
        ticks,
    };
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let work = async {
        loop {
            let session = Session {
                topic,
                boot_id: monitor.state.begin_session()?,
                seq: 0,
                online: false,
            };
            if let Some(remote) = &monitor.remote {
                monitor
                    .state
                    .store_configuration(remote.target.clone(), remote.effective)?;
            }
            if let Err(err) = monitor.connected(session, mqtt.clone()).await {
                // A checkpoint write can fail after a state mutation. Never reuse
                // an in-memory state in that case; recover from disk on restart.
                if err.is::<std::io::Error>() {
                    return Err(err);
                }
                eprintln!("MQTT session ended: {err}");
            }
            monitor
                .offline_until(tokio::time::sleep(Duration::from_secs(1)))
                .await?;
        }
    };
    tokio::select! {
        _=term.recv()=>Ok(()),
        _=interrupt.recv()=>Ok(()),
        res=work=>res,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rumqttc::Publish;

    #[tokio::test]
    async fn sampler_rejects_wrong_topic_qos_retain_replay_and_old_generation() {
        use iota_protocol::configuration::{ConfigChange, EffectiveConfig};
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut options = Options::try_parse_from([
            "agent",
            "--mqtt-url",
            "mqtt://127.0.0.1:1883",
            "--agent-id",
            "q8b",
            "--remote-configuration",
        ])
        .unwrap();
        options.disk_path = dir.path().to_owned();
        let topic = options.topic().unwrap();
        let topics = AgentTopics::new("lab", "host-disk", "q8b").unwrap();
        let target = AgentTarget {
            site_id: "lab".into(),
            device_id: "host-disk".into(),
            agent_id: "q8b".into(),
        };
        let mut state = State::open(dir.path(), &topic, dir.path()).unwrap();
        let boot_id = state.begin_session().unwrap();
        let mut session = Session {
            topic: &topic,
            boot_id,
            seq: 0,
            online: false,
        };
        let request = ConfigRequest {
            target: target.clone(),
            job_id: 1,
            expires_at_ms: now_ms().unwrap() + 10_000,
            change: ConfigChange {
                request_id: "sample-01".into(),
                boot_id,
                expected_revision: 1,
                action: ConfigAction::Sample {},
            },
        };
        let mqtt = settings(&options, "mqtt://127.0.0.1:1883").unwrap();
        let (client, _events) = AsyncClient::new(mqtt, 32);
        let valid = Publish::new(
            &topics.config_request,
            QOS,
            serde_json::to_vec(&request).unwrap(),
        );
        let mut old = request.clone();
        old.change.boot_id += 1;
        let mut monitor = Monitor {
            options: &mut options,
            topics: topics.clone(),
            state,
            remote: Some(ConfigReport {
                target,
                boot_id,
                seq: 0,
                effective: EffectiveConfig {
                    revision: 1,
                    settings: Sampling {
                        interval_ms: 5000,
                        low_bytes: 1,
                        recover_bytes: 2,
                    },
                    previous: None,
                },
                result: None,
            }),
            ticks: interval(Duration::from_secs(5)),
            clock: 0,
            sampler: metrics::Sampler::default(),
        };
        let mut last = None;
        for invalid in [
            Publish {
                retain: true,
                ..valid.clone()
            },
            Publish {
                qos: QoS::AtMostOnce,
                ..valid.clone()
            },
            Publish {
                topic: topics.receipt.clone(),
                ..valid.clone()
            },
            Publish::new(
                &topics.config_request,
                QOS,
                serde_json::to_vec(&old).unwrap(),
            ),
        ] {
            monitor
                .configure(&client, &mut session, &invalid, &mut last)
                .unwrap();
        }
        assert!(last.is_none());
        assert_eq!(session.seq, 0);
        monitor
            .configure(&client, &mut session, &valid, &mut last)
            .unwrap();
        monitor
            .configure(&client, &mut session, &valid, &mut last)
            .unwrap();
        assert_eq!(session.seq, 1);
        assert_eq!(monitor.remote.as_ref().unwrap().seq, 2);
        assert_eq!(
            monitor.remote.as_ref().unwrap().result.unwrap().sample_seq,
            Some(1)
        );
    }

    #[test]
    fn only_the_exact_current_receipt_before_the_deadline_is_accepted() {
        let topics = AgentTopics::new("lab", "q8b-disk", "q8b").unwrap();
        let message = AlertMessage::new(8, 123, LinuxAgentHealth::DiskLow);
        let now = Instant::now();
        let deadline = now + Duration::from_millis(5_000);
        let head = Pending { message, deadline };
        let receipt = Publish::new(&topics.receipt, QOS, message.encode().unwrap());
        assert!(head.accepts(&receipt, &topics, deadline - Duration::from_nanos(1)));
        assert!(!head.accepts(&receipt, &topics, deadline));
        assert!(!head.accepts(&receipt, &topics, deadline + Duration::from_nanos(1)));
        for invalid in [
            Publish {
                retain: true,
                ..receipt.clone()
            },
            Publish {
                qos: QoS::AtMostOnce,
                ..receipt.clone()
            },
            Publish {
                topic: topics.alert.clone(),
                ..receipt.clone()
            },
            Publish {
                topic: "iota/v1/lab/other/agent/q8b/receipt".into(),
                ..receipt.clone()
            },
        ] {
            assert!(!head.accepts(&invalid, &topics, now));
        }
        for different in [
            AlertMessage {
                boot_id: 7,
                ..message
            },
            AlertMessage {
                occurred_at_ms: 124,
                ..message
            },
            AlertMessage {
                code: LinuxAgentHealth::DiskRecovered,
                ..message
            },
        ] {
            let invalid = Publish::new(&topics.receipt, QOS, different.encode().unwrap());
            assert!(!head.accepts(&invalid, &topics, now));
        }
    }
}
