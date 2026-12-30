//! Read-only disk publisher with a durable local alert queue.

mod metrics;
mod mqtt;

use std::{
    error::Error,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::Parser;
use iota_device::{LINUX_AGENT_QUEUE_HEARTBEAT, LinuxAgentHealth, LinuxAgentIpcFrame as Frame};
use iota_protocol::{MAX_COUNTER, parse_topic};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    signal::unix::{SignalKind, signal},
    time::{Instant, MissedTickBehavior, interval, sleep_until, timeout},
};

use crate::{
    listener::Listener,
    state::{Alert, State},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(
    version,
    about = "Publish read-only filesystem space to one IoTA site over MQTT or Unix IPC"
)]
struct Options {
    /// MQTT broker URL. When omitted the agent listens on its Unix socket.
    #[arg(long, conflicts_with_all = ["socket_path", "socket_mode"], requires = "agent_id")]
    mqtt_url: Option<String>,
    /// Site-assigned Linux Agent identity.
    #[arg(long, requires = "mqtt_url")]
    agent_id: Option<String>,
    /// PEM broker CA for MQTT over TLS.
    #[arg(long, requires = "mqtt_url")]
    tls_ca: Option<PathBuf>,
    /// PEM client certificate.
    #[arg(long, requires = "mqtt_url")]
    tls_client_cert: Option<PathBuf>,
    /// PEM client private key.
    #[arg(long, requires = "mqtt_url")]
    tls_client_key: Option<PathBuf>,
    /// Socket in an existing Agent-owned runtime directory.
    #[arg(long, default_value = "/run/iota/linux-agent.sock")]
    socket_path: PathBuf,
    /// Octal socket permissions (0600 or 0660).
    #[arg(long, default_value = "0660", value_parser = parse_mode)]
    socket_mode: u32,
    /// Existing private directory for the session counter and alarm state.
    #[arg(long, default_value = "/var/lib/iota-linux-agent")]
    state_dir: PathBuf,
    #[arg(long, default_value = "lab")]
    site_id: String,
    #[arg(long, default_value = "host-disk")]
    device_id: String,
    /// Absolute path on the monitored filesystem. Only filesystem statistics are read.
    #[arg(long, default_value = "/")]
    disk_path: PathBuf,
    /// Add load, CPU, memory, network, temperature, uptime and kernel counters when available.
    #[arg(long)]
    host_metrics: bool,
    /// Opt in to authenticated MQTT sampling and disk threshold changes.
    #[arg(long, requires = "mqtt_url")]
    remote_configuration: bool,
    /// Time between samples, in milliseconds.
    #[arg(long, default_value_t = 5_000, value_parser = clap::value_parser!(u64).range(1..=86_400_000))]
    interval_ms: u64,
    /// Drop the connection if the site does not confirm a queued alert in time.
    #[arg(long, default_value_t = 5_000, value_parser = clap::value_parser!(u64).range(1..=86_400_000))]
    ack_timeout_ms: u64,
    /// Alert below this many available bytes.
    #[arg(long, default_value_t = 1_073_741_824, value_parser = clap::value_parser!(u64).range(1..))]
    low_bytes: u64,
    /// Clear an existing low-space alert at or above this many bytes.
    #[arg(long, default_value_t = 2_147_483_648)]
    recover_bytes: u64,
}

fn parse_mode(s: &str) -> std::result::Result<u32, &'static str> {
    match s {
        "0600" | "600" => Ok(0o600),
        "0660" | "660" => Ok(0o660),
        _ => Err("expected 0600 or 0660"),
    }
}

impl Options {
    fn topic(&self) -> Result<String> {
        if self.recover_bytes <= self.low_bytes {
            return Err("--recover-bytes must exceed --low-bytes".into());
        }
        if !self.disk_path.is_absolute() {
            return Err("--disk-path must be absolute".into());
        }
        let topic = format!("iota/v1/{}/{}", self.site_id, self.device_id);
        parse_topic(&format!("{topic}/manifest"))?;
        Ok(topic)
    }
}

fn now_ms() -> Result<u64> {
    let ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    if !(1..=MAX_COUNTER).contains(&ms) {
        return Err("system time outside protocol range".into());
    }
    Ok(ms)
}

struct Session<'a> {
    topic: &'a str,
    boot_id: u64,
    seq: u64,
    online: bool,
}

fn collect(
    options: &Options,
    state: &mut State,
    clock: &mut u64,
    sampler: &mut metrics::Sampler,
) -> Result<Option<metrics::Values>> {
    let reading = fs2::statvfs(&options.disk_path);
    *clock = (*clock).max(now_ms()?);
    let available = reading.as_ref().ok().map(fs2::FsStats::available_space);
    let alert = state.observe(*clock, available, options.low_bytes, options.recover_bytes)?;
    if let Some(code) = alert {
        match (code, &reading) {
            (LinuxAgentHealth::Degraded, Err(error)) => eprintln!("disk sampling failed: {error}"),
            (LinuxAgentHealth::DiskLow, Ok(stats)) => {
                let bytes = stats.available_space();
                eprintln!("disk_low: {bytes} bytes available")
            }
            (LinuxAgentHealth::DiskRecovered, Ok(stats)) => {
                let bytes = stats.available_space();
                eprintln!("disk_recovered: {bytes} bytes available")
            }
            _ => {}
        }
    }
    if state.is_full() {
        eprintln!("Agent alert queue full, pausing sampling until a receipt arrives");
    }
    Ok(reading
        .ok()
        .map(|stats| sampler.read(&stats, options.host_metrics)))
}

impl Session<'_> {
    fn device(&self, at: u64, kind: &str, payload: serde_json::Value) -> Frame {
        Frame::device(
            at,
            format!("{}/{kind}", self.topic),
            payload.to_string().into_bytes(),
        )
    }

    fn manifest(&self, at: u64, state: &State) -> Frame {
        let (revision, keys) = state.manifest();
        self.device(
            at,
            "manifest",
            json!({"revision":revision,"points":metrics::manifest(&keys)}),
        )
    }

    fn availability(&self, at: u64, online: bool) -> Frame {
        self.device(
            at,
            "availability",
            json!({"boot_id":self.boot_id, "online":online}),
        )
    }

    fn sample(
        &mut self,
        at: u64,
        values: Option<metrics::Values>,
        state: &mut State,
        repeat_snapshot: bool,
    ) -> Result<Vec<Frame>> {
        let mut frames = Vec::new();
        let changed = if let Some(data) = &values {
            state.bind_manifest(data.keys().map(|name| name.to_string()).collect())?
        } else {
            false
        };
        if changed || repeat_snapshot {
            frames.push(self.manifest(at, state));
        }
        if changed || repeat_snapshot || self.online != values.is_some() {
            self.online = values.is_some();
            frames.push(self.availability(at, self.online));
        }
        if let Some(values) = values {
            if self.seq == MAX_COUNTER {
                return Err("report counter exhausted".into());
            }
            self.seq += 1;
            frames.push(self.device(
                at,
                "report",
                json!({
                    "boot_id":self.boot_id, "seq":self.seq, "revision":state.manifest().0,
                    "sampled_at_ms":at, "values":values
                }),
            ));
        }
        Ok(frames)
    }
}

// A stalled or closed peer must not hold the listener indefinitely.
async fn send(stream: &mut UnixStream, frames: Vec<Frame>) -> Result<bool> {
    let mut bytes = Vec::new();
    for frame in frames {
        bytes.extend(frame.encode()?);
    }
    Ok(matches!(
        timeout(Duration::from_secs(2), stream.write_all(&bytes)).await,
        Ok(Ok(()))
    ))
}

// The only legal inbound message is the exact receipt for the single
// outstanding event. Compare its full encoded bytes, including CRC, across
// reads. Never scan past junk or interpret input as a device command.
struct InFlight {
    alert: Alert,
    expected: Vec<u8>,
    matched: usize,
    deadline: Instant,
}

impl InFlight {
    fn new(alert: Alert, boot_id: u64, wait: Duration) -> Result<Self> {
        Ok(Self {
            alert,
            expected: Frame::health_ack(alert.0, alert.1, boot_id).encode()?,
            matched: 0,
            deadline: Instant::now() + wait,
        })
    }

    fn receive(&mut self, bytes: &[u8], now: Instant) -> std::io::Result<bool> {
        if now >= self.deadline || !self.expected[self.matched..].starts_with(bytes) {
            return Err(std::io::Error::other(
                "invalid or late Agent health receipt",
            ));
        }
        self.matched += bytes.len();
        Ok(self.matched == self.expected.len())
    }
}

pub(crate) async fn run() -> Result<()> {
    let mut options = Options::parse();
    let topic = options.topic()?;
    if let Some(url) = options.mqtt_url.take() {
        return mqtt::run(&mut options, &topic, &url).await;
    }
    let mut state = State::open(&options.state_dir, &topic, &options.disk_path)?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let listener = Listener::bind(&options.socket_path, options.socket_mode)?;
    let mut clock = state.last_alert_at_ms();
    let mut sampler = metrics::Sampler::default();
    let ack_timeout = Duration::from_millis(options.ack_timeout_ms);
    if state.is_full() {
        eprintln!("Agent alert queue full at startup, waiting for a receipt");
    }
    let mut ticks = interval(Duration::from_millis(options.interval_ms));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        // Reserve this generation durably before publishing anything. Sampling
        // and alarm transitions continue even while the site is restarting.
        let boot_id = state.begin_session()?;
        let mut stream = loop {
            tokio::select! {
                _ = term.recv() => return Ok(()),
                _ = interrupt.recv() => return Ok(()),
                incoming = listener.accept() => break incoming?,
                _ = ticks.tick(), if !state.is_full() => { collect(&options, &mut state, &mut clock, &mut sampler)?; }
            }
        };
        let mut session = Session {
            topic: &topic,
            boot_id,
            seq: 0,
            online: false,
        };
        clock = clock.max(now_ms()?);
        if !send(&mut stream, vec![session.manifest(clock, &state)]).await? {
            continue;
        }
        ticks.reset_immediately();
        let mut input = [0; 64];
        let mut in_flight = None;
        let mut queue_seq = 0;
        let mut publish_queue = true;
        let mut heartbeat = interval(LINUX_AGENT_QUEUE_HEARTBEAT);
        loop {
            // Report durable state before sending the next head. A site that
            // has written a receipt cannot infer that the Agent consumed it.
            if publish_queue {
                queue_seq += 1;
                let status = state.queue_status(queue_seq, options.ack_timeout_ms);
                if !send(&mut stream, vec![Frame::queue_status(now_ms()?, status)?]).await? {
                    break;
                }
                publish_queue = false;
                heartbeat.reset();
            }
            if in_flight.is_none() {
                if let Some(alert @ (at, code)) = state.pending() {
                    if !send(&mut stream, vec![Frame::queued_health(at, code, boot_id)]).await? {
                        break;
                    }
                    in_flight = Some(InFlight::new(alert, boot_id, ack_timeout)?);
                }
            }
            let deadline = in_flight.as_ref().map(|pending| pending.deadline);
            tokio::select! {
                biased;
                _ = term.recv() => {}
                _ = interrupt.recv() => {}
                _ = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                    eprintln!("Agent health receipt timed out");
                    break;
                }
                read = stream.read(&mut input) => {
                    let Ok(n @ 1..) = read else { break };
                    let Some(pending) = &mut in_flight else { break };
                    match pending.receive(&input[..n], Instant::now()) {
                        Err(error) => {
                            eprintln!("{error}");
                            break;
                        }
                        Ok(false) => continue,
                        Ok(true) => {
                            let resume = state.is_full();
                            state.acknowledge(pending.alert)?;
                            publish_queue = true;
                            in_flight = None;
                            if resume {
                                eprintln!("Agent alert queue has space, resuming sampling");
                                ticks.reset_immediately();
                            }
                        }
                    }
                    continue;
                }
                _ = heartbeat.tick() => {
                    publish_queue = true;
                    continue;
                }
                _ = ticks.tick(), if !state.is_full() => {
                    let previous = state.last_alert_at_ms();
                    let available = collect(&options, &mut state, &mut clock, &mut sampler)?;
                    publish_queue = state.last_alert_at_ms() != previous;
                    let frames = session.sample(clock, available, &mut state, false)?;
                    if !frames.is_empty() && !send(&mut stream, frames).await? {
                        break;
                    }
                    continue;
                }
            }
            if session.online {
                clock = clock.max(now_ms()?);
                send(&mut stream, vec![session.availability(clock, false)]).await?;
            }
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_thresholds_identifiers_interval_and_permissions() {
        for args in [
            ["--socket-mode", "0666"],
            ["--interval-ms", "0"],
            ["--ack-timeout-ms", "0"],
            ["--low-bytes", "0"],
            ["--recover-bytes", "1073741824"],
            ["--site-id", "wrong/site"],
            ["--device-id", "Bad"],
            ["--disk-path", "relative"],
        ] {
            if let Ok(options) = Options::try_parse_from(["agent", args[0], args[1]]) {
                assert!(options.topic().is_err(), "{args:?}");
            }
        }
    }

    #[test]
    fn only_a_complete_matching_receipt_before_the_original_deadline_counts() {
        use LinuxAgentHealth::{DiskLow, DiskRecovered};
        let new = || InFlight::new((10, DiskLow), 7, Duration::from_secs(1)).unwrap();
        let ack = Frame::health_ack(10, DiskLow, 7).encode().unwrap();
        let mut partial = new();
        let early = partial.deadline - Duration::from_millis(1);
        assert!(!partial.receive(&ack[..4], early).unwrap());
        assert!(partial.receive(&ack[4..], partial.deadline).is_err());
        let mut valid = new();
        for (i, byte) in ack.iter().enumerate() {
            assert_eq!(valid.receive(&[*byte], early).unwrap(), i + 1 == ack.len());
        }
        let mut damaged = ack.clone();
        *damaged.last_mut().unwrap() ^= 1;
        for invalid in [
            Frame::health_ack(10, DiskLow, 6).encode().unwrap(),
            Frame::health_ack(11, DiskLow, 7).encode().unwrap(),
            Frame::health_ack(10, DiskRecovered, 7).encode().unwrap(),
            Frame::queued_health(10, DiskLow, 7).encode().unwrap(),
            damaged,
            ack.repeat(2),
        ] {
            assert!(new().receive(&invalid, early).is_err());
        }
    }
}
