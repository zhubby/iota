//! Exercise the standalone Agent against the real site worker and TimescaleDB store.

#![cfg(unix)]

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use common::TestDb;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
    path::Path,
    process::{Child, Command},
    sync::Arc,
    time::Duration,
};

use iota_device::{
    LinuxAgentBinding, LinuxAgentHealth as Health, LinuxAgentIpcDecoder,
    LinuxAgentIpcFrame as Frame, LinuxAgentIpcKind,
};
use iota_http::{HealthState, SharedSiteService, shared_service};
use iota_site_runtime::{RunReport, RuntimeError, SiteConfig, SiteProcess};
use iota_site_service::SiteService;
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{sleep, timeout},
};

const POINT: &str = "disk_available_bytes";
const DEADLINE: Duration = Duration::from_secs(5);

struct Agent(Child);

impl Agent {
    fn start(root: &Path, low: u64, recover: u64) -> Self {
        Self::with_timeout(root, low, recover, 5000)
    }

    fn with_timeout(root: &Path, low: u64, recover: u64, ack_ms: u64) -> Self {
        Self(
            Command::new(env!("CARGO_BIN_EXE_iota-linux-agent"))
                .env_clear()
                .arg("--socket-path")
                .arg(root.join("agent.sock"))
                .args(["--socket-mode", "0660"])
                .arg("--state-dir")
                .arg(root.join("state"))
                .args(["--site-id", "lab", "--device-id", "host-disk"])
                .arg("--disk-path")
                .arg(root.join("sample"))
                .args(["--interval-ms", "50"])
                .arg("--ack-timeout-ms")
                .arg(ack_ms.to_string())
                .arg("--low-bytes")
                .arg(low.to_string())
                .arg("--recover-bytes")
                .arg(recover.to_string())
                .spawn()
                .expect("start standalone disk Agent"),
        )
    }

    async fn stop(mut self) {
        assert!(self.0.try_wait().unwrap().is_none());
        let signal = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status()
            .expect("send SIGTERM to test Agent");
        assert!(signal.success());
        wait_for("Agent exit", || match self.0.try_wait().unwrap() {
            None => false,
            Some(status) => {
                assert!(status.success(), "Agent exited with {status}");
                true
            }
        })
        .await;
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_for(label: &str, mut check: impl FnMut() -> bool) {
    timeout(DEADLINE, async {
        while !check() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"));
}

fn test_directory() -> tempfile::TempDir {
    // Keep the socket name short on macOS. Agent state lives outside the
    // read-only sample directory, which must remain untouched by the Agent.
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("state"))
        .unwrap();
    fs::DirBuilder::new()
        .mode(0o500)
        .create(root.join("sample"))
        .unwrap();
    dir
}

struct Site {
    health: HealthState,
    service: SharedSiteService,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<RunReport, RuntimeError>>,
}

impl Site {
    fn start(root: &Path, db: &TestDb) -> Self {
        Self::start_on(root, db, "agent.sock")
    }

    fn start_on(root: &Path, db: &TestDb, socket_name: &str) -> Self {
        let socket = root.join(socket_name);
        let mut config = SiteConfig::default();
        config.site.database_url = Some(db.url.clone());
        config.http.bind.set_port(0);
        config.linux_agent.enabled = true;
        config.linux_agent.socket_mode = 0o660;
        config.linux_agent.socket_path = socket.clone();
        config.linux_agent.timeout_ms = 50;
        config.linux_agent.bindings.push(LinuxAgentBinding {
            agent_id: config.linux_agent.agent_id.clone(),
            site_id: config.site.id.clone(),
            device_id: "host-disk".into(),
            points: [POINT.into()].into(),
        });
        let site = SiteProcess::new(config).unwrap();
        let health = site.health();
        let service = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(site.run_until_with_shared_service(
            Arc::clone(&service),
            "test-only",
            async move {
                let _ = stopped.await;
            },
        ));

        Self {
            health,
            service,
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
async fn disk_agent_reports_read_only_samples_and_recovers_across_restart() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = test_directory();
    let root = dir.path();
    let socket = root.join("agent.sock");
    let site = Site::start(root, &db);
    let service = &site.service;
    // Change thresholds between runs instead of consuming disk space.
    let mut boot_ids = Vec::new();
    for (low, recover, alert) in [
        (u64::MAX - 1, u64::MAX, "disk_low"),
        (1, 2, "disk_recovered"),
    ] {
        let mut agent = Agent::start(root, low, recover);
        wait_for(alert, || {
            if let Some(status) = agent.0.try_wait().unwrap() {
                panic!("Agent exited before {alert}: {status}");
            }
            let service = service.lock().unwrap();
            service.snapshot(None).devices.iter().any(|device| {
                device.online
                    && device.last_seq >= Some(3)
                    && device.boot_id > boot_ids.last().copied()
            }) && service
                .linux_agent_health()
                .unwrap()
                .iter()
                .any(|a| a.code == alert)
        })
        .await;
        assert!(site.health.snapshot().is_ready());
        let metadata = fs::symlink_metadata(&socket).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o660);
        let snapshot = service.lock().unwrap().snapshot(None);
        assert_eq!(snapshot.devices.len(), 1);
        let device = &snapshot.devices[0];
        assert_eq!(device.device_id, "host-disk");
        assert_eq!(device.points, [POINT]);
        assert!(device.commands.is_empty());
        boot_ids.push(device.boot_id.unwrap());
        agent.stop().await;
        assert!(!socket.try_exists().unwrap());
        wait_for("site to observe disconnect", || {
            !site.health.snapshot().linux_agent_ready
                && !service.lock().unwrap().snapshot(None).devices[0].online
        })
        .await;
    }
    site.stop().await;
    let mut reopened = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    let alerts = reopened.linux_agent_health().unwrap();
    assert!(alerts.iter().all(|a| a.agent_id == "host-01"));
    let codes: Vec<_> = alerts
        .iter()
        .map(|a| a.code.as_str())
        .filter(|code| !code.starts_with("agent_"))
        .collect();
    assert_eq!(codes, ["disk_low", "disk_recovered"]);
    assert!(alerts.iter().any(|a| a.code == "agent_reconnected"));
    assert!(reopened.claim_commands(0, 1).unwrap().is_empty());
    let mut reports = [0_u64; 2];
    for event in reopened.persisted().unwrap().events {
        let payload: Value = serde_json::from_slice(&event.payload).unwrap();
        match event.topic.as_str() {
            "iota/v1/lab/host-disk/manifest" => {
                let point = &payload["points"][POINT];
                assert_eq!(point["access"], "r");
                assert_eq!(point["type"], "number");
                assert_eq!(point["unit"], "B");
            }
            "iota/v1/lab/host-disk/availability" => {}
            "iota/v1/lab/host-disk/report" => {
                let id = payload["boot_id"].as_u64().unwrap();
                let session = boot_ids.iter().position(|boot| *boot == id).unwrap();
                reports[session] += 1;
                assert_eq!(payload["seq"], reports[session]);
                assert!(payload["values"][POINT].as_u64().unwrap() > 0);
            }
            unexpected => panic!("unexpected event {unexpected}"),
        }
    }
    assert!(reports.iter().all(|count| *count >= 3));
    assert!(fs::read_dir(root.join("sample")).unwrap().next().is_none());
}

#[tokio::test]
async fn missing_path_takes_device_offline_without_inventing_samples_or_recovery() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = test_directory();
    let root = dir.path();
    let sample = root.join("sample");
    let moved = root.join("moved");
    let agent = Agent::start(root, 1, 2);
    let site = Site::start(root, &db);
    let snapshot = || site.service.lock().unwrap().snapshot(None);
    wait_for("first sample", || {
        snapshot()
            .devices
            .first()
            .is_some_and(|d| d.online && d.last_seq.is_some())
    })
    .await;
    fs::rename(&sample, &moved).unwrap();
    wait_for("sampling failure", || {
        let service = site.service.lock().unwrap();
        !service.snapshot(None).devices[0].online
            && service
                .linux_agent_health()
                .unwrap()
                .iter()
                .any(|a| a.code == "degraded")
    })
    .await;
    let offline = snapshot();
    sleep(Duration::from_millis(200)).await;
    assert_eq!(offline, snapshot());
    assert!(!sample.try_exists().unwrap());
    assert!(site.health.snapshot().is_ready());
    fs::rename(&moved, &sample).unwrap();
    wait_for("successful resample in the same session", || {
        let device = &snapshot().devices[0];
        device.online
            && device.boot_id == offline.devices[0].boot_id
            && device.last_seq > offline.devices[0].last_seq
    })
    .await;
    agent.stop().await;
    let alerts = site.service.lock().unwrap().linux_agent_health().unwrap();
    let codes: Vec<_> = alerts
        .iter()
        .map(|a| a.code.as_str())
        .filter(|c| !c.starts_with("agent_"))
        .collect();
    assert_eq!(codes, ["degraded"]);
    site.stop().await;
}

#[tokio::test]
async fn running_agent_renews_session_and_replays_low_alert_once_when_site_restarts() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = test_directory();
    let root = dir.path();
    let agent = Agent::start(root, u64::MAX - 1, u64::MAX);
    let mut boot = None;
    for _ in 0..2 {
        let site = Site::start(root, &db);
        wait_for("fresh session", || {
            let service = site.service.lock().unwrap();
            service
                .snapshot(None)
                .devices
                .first()
                .is_some_and(|d| d.online && d.boot_id > boot && d.last_seq >= Some(2))
                && service
                    .linux_agent_health()
                    .unwrap()
                    .iter()
                    .any(|a| a.code == "disk_low")
        })
        .await;
        boot = site.service.lock().unwrap().snapshot(None).devices[0].boot_id;
        site.stop().await;
    }
    agent.stop().await;
    let reopened = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    assert_eq!(
        reopened
            .linux_agent_health()
            .unwrap()
            .iter()
            .filter(|a| a.code == "disk_low")
            .count(),
        1
    );
    let first_reports = reopened
        .persisted()
        .unwrap()
        .events
        .into_iter()
        .filter(|e| e.topic.ends_with("/report"))
        .map(|e| serde_json::from_slice::<Value>(&e.payload).unwrap())
        .filter(|v| v["seq"] == 1)
        .count();
    assert_eq!(first_reports, 2);
}

#[tokio::test]
async fn agent_closes_session_on_unexpected_input_and_accepts_a_new_reader() {
    let dir = test_directory();
    let root = dir.path();
    let socket = root.join("agent.sock");
    let agent = Agent::start(root, 1, 2);
    timeout(DEADLINE, async {
        let mut previous = 0;
        for _ in 0..2 {
            let mut peer = loop {
                if let Ok(peer) = UnixStream::connect(&socket).await {
                    break peer;
                }
                sleep(Duration::from_millis(10)).await;
            };
            let mut decoder = LinuxAgentIpcDecoder::new();
            let mut buffer = [0; 1024];
            'read: loop {
                let n = peer.read(&mut buffer).await.unwrap();
                assert_ne!(n, 0);
                for frame in decoder.push(&buffer[..n]).unwrap() {
                    if frame.topic.ends_with("/report") {
                        let report: Value = serde_json::from_slice(&frame.payload).unwrap();
                        assert_eq!(report["seq"], 1);
                        let boot = report["boot_id"].as_u64().unwrap();
                        assert!(boot > previous);
                        previous = boot;
                        break 'read;
                    }
                }
            }
            peer.write_all(b"!").await.unwrap();
            while peer.read(&mut buffer).await.unwrap() != 0 {}
        }
    })
    .await
    .expect("disconnect and reconnect within deadline");
    agent.stop().await;
}

#[tokio::test]
async fn first_read_failure_is_recorded_before_site_connects_and_never_reports_zero() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = test_directory();
    let root = dir.path();
    fs::rename(root.join("sample"), root.join("moved")).unwrap();
    let agent = Agent::start(root, 1, 2);
    let mut recorded = None;
    wait_for("an offline sampling failure", || {
        let Some(checkpoint) = fs::read(root.join("state/state.json"))
            .ok()
            .map(|data| serde_json::from_slice::<Value>(&data).unwrap())
        else {
            return false;
        };
        recorded = checkpoint["pending_alerts"][0][0].as_u64();
        recorded.is_some()
    })
    .await;
    let site = Site::start(root, &db);
    wait_for("the original degraded event", || {
        site.service
            .lock()
            .unwrap()
            .linux_agent_health()
            .unwrap()
            .iter()
            .any(|a| a.code == "degraded" && Some(a.occurred_at_ms) == recorded)
    })
    .await;
    let device = &site.service.lock().unwrap().snapshot(None).devices[0];
    assert!(!device.online);
    assert_eq!(device.last_seq, None);
    assert!(device.commands.is_empty());
    fs::rename(root.join("moved"), root.join("sample")).unwrap();
    wait_for("first valid sample", || {
        let service = site.service.lock().unwrap();
        let device = &service.snapshot(None).devices[0];
        device.online && device.last_seq.is_some()
    })
    .await;
    agent.stop().await;
    site.stop().await;
}

fn pending(root: &Path) -> Option<Vec<(u64, Health)>> {
    let bytes = fs::read(root.join("state/state.json")).ok()?;
    let mut json: Value = serde_json::from_slice(&bytes).unwrap();
    Some(serde_json::from_value(json["pending_alerts"].take()).unwrap())
}

async fn wait_pending(root: &Path, count: usize) {
    wait_for("durable pending alert count", || {
        pending(root).is_some_and(|entries| entries.len() == count)
    })
    .await;
}

async fn next_alert(socket: &mut UnixStream, decoder: &mut LinuxAgentIpcDecoder) -> Frame {
    timeout(DEADLINE, async {
        let mut chunk = [0; 1024];
        loop {
            let n = socket.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0, "Agent closed before sending the queued alert");
            let mut queued = decoder
                .push(&chunk[..n])
                .unwrap()
                .into_iter()
                .filter(|frame| frame.kind == LinuxAgentIpcKind::QueuedHealth);
            if let Some(alert) = queued.next() {
                assert!(queued.next().is_none(), "more than one alert in flight");
                return alert;
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn offline_transitions_resume_at_first_unconfirmed_alert_after_both_processes_restart() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = test_directory();
    let root = dir.path();
    let agent = Agent::start(root, u64::MAX - 1, u64::MAX);
    wait_pending(root, 1).await;
    fs::rename(root.join("sample"), root.join("moved")).unwrap();
    wait_pending(root, 2).await;
    agent.stop().await;
    fs::rename(root.join("moved"), root.join("sample")).unwrap();
    let agent = Agent::start(root, 1, 2);
    wait_pending(root, 3).await;
    let backlog = pending(root).unwrap();
    assert_eq!(
        backlog.iter().map(|&(_, code)| code).collect::<Vec<_>>(),
        [Health::DiskLow, Health::Degraded, Health::DiskRecovered]
    );
    assert!(backlog.windows(2).all(|w| w[0].0 < w[1].0));

    // Relay two queued alerts to the actual worker. Deliver the first
    // receipt in fragments, lose the second one after its commit.
    let relay_path = root.join("relay.sock");
    let relay = tokio::net::UnixListener::bind(&relay_path).unwrap();
    fs::set_permissions(&relay_path, fs::Permissions::from_mode(0o660)).unwrap();
    let site = Site::start_on(root, &db, "relay.sock");
    let (mut site_side, _) = timeout(DEADLINE, relay.accept()).await.unwrap().unwrap();
    let mut agent_side = UnixStream::connect(root.join("agent.sock")).await.unwrap();
    let mut decoder = LinuxAgentIpcDecoder::new();
    for (i, &(at, code)) in backlog.iter().take(2).enumerate() {
        let frame = next_alert(&mut agent_side, &mut decoder).await;
        let boot = frame.health_boot_id().unwrap();
        assert_eq!(frame, Frame::queued_health(at, code, boot));
        site_side.write_all(&frame.encode().unwrap()).await.unwrap();
        let expected = Frame::health_ack(at, code, boot).encode().unwrap();
        let mut receipt = vec![0; expected.len()];
        timeout(DEADLINE, site_side.read_exact(&mut receipt))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt, expected);
        if i == 0 {
            agent_side.write_all(&receipt[..7]).await.unwrap();
            assert_eq!(pending(root).unwrap(), backlog);
            agent_side.write_all(&receipt[7..]).await.unwrap();
        }
    }
    assert_eq!(pending(root).unwrap(), backlog[1..]);
    drop(agent_side);
    drop(site_side);
    drop(relay);
    site.stop().await;
    agent.stop().await;
    let agent = Agent::start(root, 1, 2);
    let site = Site::start(root, &db);
    wait_pending(root, 0).await;
    wait_for("current report", || {
        site.service
            .lock()
            .unwrap()
            .snapshot(None)
            .devices
            .first()
            .is_some_and(|d| d.online && d.last_seq.is_some())
    })
    .await;
    agent.stop().await;
    site.stop().await;
    let mut db = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    let alerts = db
        .linux_agent_health()
        .unwrap()
        .into_iter()
        .filter(|a| !a.code.starts_with("agent_"))
        .map(|a| (a.occurred_at_ms, a.code))
        .collect::<Vec<_>>();
    assert_eq!(
        alerts,
        [
            (backlog[0].0, "disk_low".into()),
            (backlog[1].0, "degraded".into()),
            (backlog[2].0, "disk_recovered".into()),
        ]
    );
    assert!(db.claim_commands(0, 1).unwrap().is_empty());
}

#[tokio::test]
async fn timeout_and_previous_session_receipt_leave_unsent_and_inflight_alerts_intact() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = test_directory();
    let root = dir.path();
    let agent = Agent::with_timeout(root, u64::MAX - 1, u64::MAX, 650);
    wait_pending(root, 1).await;
    let socket = root.join("agent.sock");
    let mut first = UnixStream::connect(&socket).await.unwrap();
    let head = next_alert(&mut first, &mut LinuxAgentIpcDecoder::new()).await;
    let boot = head.health_boot_id().unwrap();
    let stale = Frame::health_ack(head.received_at_ms, Health::DiskLow, boot)
        .encode()
        .unwrap();
    // Withhold most of the receipt while sampling creates a second alert.
    first.write_all(&stale[..5]).await.unwrap();
    fs::rename(root.join("sample"), root.join("moved")).unwrap();
    wait_pending(root, 2).await;
    let backlog = pending(root).unwrap();
    let mut rest = Vec::new();
    timeout(DEADLINE, first.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(
        LinuxAgentIpcDecoder::new()
            .push(&rest)
            .unwrap()
            .iter()
            .all(|f| f.health.is_none())
    );
    let mut second = UnixStream::connect(&socket).await.unwrap();
    let retry = next_alert(&mut second, &mut LinuxAgentIpcDecoder::new()).await;
    assert!(retry.health_boot_id().unwrap() > boot);
    assert_eq!(retry.received_at_ms, head.received_at_ms);
    second.write_all(&stale).await.unwrap();
    timeout(DEADLINE, second.read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending(root).unwrap(), backlog);
    let site = Site::start(root, &db);
    wait_pending(root, 0).await;
    assert_eq!(
        site.service
            .lock()
            .unwrap()
            .linux_agent_health()
            .unwrap()
            .iter()
            .filter(|a| !a.code.starts_with("agent_"))
            .count(),
        2
    );
    agent.stop().await;
    site.stop().await;
}

#[tokio::test]
async fn queue_snapshots_follow_durable_changes_even_while_a_receipt_is_pending() {
    use iota_device::LinuxAgentQueueStatus;

    let dir = test_directory();
    let root = dir.path();
    let agent = Agent::with_timeout(root, u64::MAX - 1, u64::MAX, 15000);
    wait_pending(root, 1).await;
    let mut peer = UnixStream::connect(root.join("agent.sock")).await.unwrap();
    let mut decoder = LinuxAgentIpcDecoder::new();
    let mut observed = Vec::new();
    let mut heads = Vec::new();
    let mut buf = [0; 4096];
    timeout(DEADLINE, async {
        while observed.len() < 4 {
            let n = peer.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            for frame in decoder.push(&buf[..n]).unwrap() {
                match frame.kind {
                    LinuxAgentIpcKind::QueueStatus => {
                        let snapshot: LinuxAgentQueueStatus =
                            serde_json::from_slice(&frame.payload).unwrap();
                        let entries = pending(root).unwrap();
                        assert_eq!(snapshot.pending_count as usize, entries.len());
                        assert_eq!(snapshot.oldest_pending_at_ms, entries.first().map(|a| a.0));
                        assert_eq!(snapshot.ack_timeout_ms, 15000);
                        assert_eq!(snapshot.capacity, 1024);
                        assert_eq!(snapshot.seq, observed.len() as u64 + 1);
                        observed.push(snapshot);
                    }
                    LinuxAgentIpcKind::QueuedHealth => {
                        let newest = observed.last().expect("snapshot before queue head");
                        assert_eq!(frame.health_boot_id(), Some(newest.boot_id));
                        assert_eq!(Some(frame.received_at_ms), newest.oldest_pending_at_ms);
                        heads.push(frame);
                        if heads.len() == 1 {
                            // Leave the first alert in flight while another one is persisted.
                            fs::rename(root.join("sample"), root.join("moved")).unwrap();
                        }
                    }
                    LinuxAgentIpcKind::DeviceFrame => {}
                    _ => panic!("unexpected frame"),
                }
                if observed.len() == 2 && heads.len() == 1
                    || observed.len() == 3 && heads.len() == 2
                {
                    let head = heads.last_mut().unwrap();
                    if head.kind == LinuxAgentIpcKind::QueuedHealth {
                        head.kind = LinuxAgentIpcKind::HealthAck;
                        peer.write_all(&head.encode().unwrap()).await.unwrap();
                    }
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(heads.len(), 2);
    assert_eq!(
        observed.iter().map(|s| s.pending_count).collect::<Vec<_>>(),
        [1, 2, 1, 0]
    );
    assert_eq!(
        observed[0].oldest_pending_at_ms,
        observed[1].oldest_pending_at_ms
    );
    assert_eq!(
        observed[2].oldest_pending_at_ms,
        observed[3].last_alert_at_ms
    );
    assert_eq!(observed[3].last_alert_at_ms, Some(heads[1].received_at_ms));
    agent.stop().await;
}
