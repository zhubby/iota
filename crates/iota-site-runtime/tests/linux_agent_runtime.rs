//! Process-level Linux Agent IPC assembly tests.
//!
//! The Unix listener below is an in-process stand-in for an Agent process. It
//! exercises the real framed socket adapter and site worker without touching a
//! host Agent, a device, or a physical socket deployment.

#![cfg(unix)]

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use common::TestDb;
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    os::unix::fs::{PermissionsExt, symlink},
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use iota_device::{LinuxAgentBinding, LinuxAgentHealth, LinuxAgentIpcFrame};
use iota_http::{SharedSiteService, shared_service};
use iota_site_runtime::SiteConfig;
use iota_site_service::SiteService;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const OLD_SESSION_REPORT: &[u8] =
    br#"{"boot_id":1,"seq":99,"revision":1,"sampled_at_ms":21,"values":{"temperature":99}}"#;

fn temporary_path(prefix: &str, suffix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "iota-{prefix}-{}-{clock}-{nonce}.{suffix}",
        std::process::id()
    ))
}

fn wait_for<F>(mut predicate: F)
where
    F: FnMut() -> bool,
{
    for _ in 0..600 {
        if predicate() {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    panic!("condition did not become true");
}

fn wait_for_named<F>(name: &str, mut predicate: F)
where
    F: FnMut() -> bool,
{
    for _ in 0..600 {
        if predicate() {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    panic!("condition did not become true: {name}");
}

async fn wait_for_named_async<F>(name: &str, mut predicate: F)
where
    F: FnMut() -> bool,
{
    for _ in 0..600 {
        if predicate() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("condition did not become true: {name}");
}

// Keep the listener path alive through the worker’s post-connect checks.
// Only the worker should close a rejected session.
fn expect_worker_close(stream: &mut UnixStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(
        stream
            .read(&mut [0])
            .expect("worker closed rejected session"),
        0
    );
}

fn free_http_address() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("reserve HTTP port");
    let address = listener.local_addr().expect("HTTP address");
    drop(listener);
    address
}

async fn readyz_status(address: std::net::SocketAddr) -> (u16, serde_json::Value) {
    get_json(address, "/readyz", false).await
}

async fn get_json(
    address: std::net::SocketAddr,
    path: &str,
    authenticated: bool,
) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(address).await.expect("connect HTTP");
    let auth = if authenticated {
        "Authorization: Bearer test-token\r\n"
    } else {
        ""
    };
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write HTTP request");
    let mut bytes = Vec::new();
    stream
        .read_to_end(&mut bytes)
        .await
        .expect("read HTTP response");
    let response = String::from_utf8(bytes).expect("HTTP response UTF-8");
    let mut lines = response.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .expect("HTTP status")
        .parse()
        .expect("HTTP status number");
    let body = response
        .split_once("\r\n\r\n")
        .map_or("{}", |(_, body)| body);
    (status, serde_json::from_str(body).expect("HTTP JSON"))
}

#[tokio::test]
async fn site_process_ingests_linux_agent_frames_and_persists_health_alerts() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let socket_path = PathBuf::from(format!("/tmp/iota-linux-agent-{}.sock", std::process::id()));
    let _ = fs::remove_file(&socket_path);
    let agent_socket_path = socket_path.clone();
    let (connected_tx, connected_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let agent_thread = thread::spawn(move || {
        let listener = UnixListener::bind(&agent_socket_path).expect("bind test Agent socket");
        let (mut stream, _) = listener.accept().expect("accept site worker");
        connected_tx.send(()).expect("notify accepted worker");
        let manifest = LinuxAgentIpcFrame::device(
            10,
            "iota/v1/lab/host-temp/manifest",
            br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#.to_vec(),
        )
        .encode()
        .expect("encode manifest frame");
        let health = LinuxAgentIpcFrame::health(20, LinuxAgentHealth::DiskLow)
            .encode()
            .expect("encode health frame");
        stream.write_all(&manifest).expect("write manifest frame");
        stream.write_all(&health).expect("write health frame");
        release_rx.recv().expect("release Agent socket");
    });

    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    let http_address = free_http_address();
    config.http.bind = http_address;
    config.linux_agent.enabled = true;
    config.linux_agent.agent_id = "host-01".into();
    config.linux_agent.socket_path = socket_path.clone();
    config.linux_agent.timeout_ms = 50;
    config.linux_agent.bindings = vec![LinuxAgentBinding {
        agent_id: "host-01".into(),
        site_id: "lab".into(),
        device_id: "host-temp".into(),
        points: BTreeSet::from(["temperature".into()]),
    }];
    let process = iota_site_runtime::SiteProcess::new(config).expect("site process");
    let health = process.health();
    let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").expect("site store"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(process.run_until_with_shared_service(
        Arc::clone(&shared),
        "test-token",
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let connected = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if connected_rx.try_recv().is_ok() {
                break true;
            }
            if task.is_finished() {
                break false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or(false);
    if !connected {
        if task.is_finished() {
            let result = task.await.expect("runtime task join");
            release_tx.send(()).expect("release test Agent");
            agent_thread.join().expect("join test Agent");
            panic!("site runtime exited before Agent connection: {result:?}");
        }
        panic!(
            "site worker did not connect to test Agent, health={:?}, socket_exists={}",
            health.snapshot(),
            socket_path.exists()
        );
    }
    wait_for_named("reconnect HTTP ready", || health.snapshot().http_ready);
    wait_for(|| {
        if !health.snapshot().linux_agent_ready {
            return false;
        }
        let Ok(service) = shared.lock() else {
            return false;
        };
        service
            .snapshot(None)
            .devices
            .iter()
            .any(|device| device.device_id == "host-temp")
            && service
                .linux_agent_health()
                .expect("read health alerts")
                .iter()
                .any(|alert| alert.agent_id == "host-01" && alert.code == "disk_low")
    });
    let (status, ready) = readyz_status(http_address).await;
    assert_eq!(status, 200);
    assert_eq!(ready["linux_agent_ready"], true);

    shutdown_tx.send(()).expect("shutdown runtime");
    let report = task.await.expect("runtime task").expect("runtime report");
    assert!(report.linux_agent_ready);
    assert!(!health.snapshot().linux_agent_ready);
    release_tx.send(()).expect("release test Agent");
    agent_thread.join().expect("join test Agent");

    drop(shared);
    let reopened = SiteService::open_timescaledb(&db.url, "lab").expect("reopen site store");
    let alerts = reopened.linux_agent_health().expect("reopen health alerts");
    let disk_alerts: Vec<_> = alerts
        .iter()
        .filter(|alert| alert.code == "disk_low")
        .collect();
    assert_eq!(disk_alerts.len(), 1);
    assert_eq!(disk_alerts[0].agent_id, "host-01");

    let _ = fs::remove_file(socket_path);
}

#[tokio::test]
async fn linux_agent_disconnect_marks_readyz_unready_and_reconnects_once() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let socket_path = PathBuf::from(format!(
        "/tmp/iota-linux-agent-reconnect-{}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&socket_path);
    let (allow_initial_tx, allow_initial_rx) = mpsc::channel();
    let (first_tx, first_rx) = mpsc::channel();
    let (dropped_tx, dropped_rx) = mpsc::channel();
    let (release_first_tx, release_first_rx) = mpsc::channel();
    let (allow_reconnect_tx, allow_reconnect_rx) = mpsc::channel();
    let (second_tx, second_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let agent_socket_path = socket_path.clone();
    let agent_thread = thread::spawn(move || {
        allow_initial_rx.recv().expect("allow initial Agent socket");
        let listener = UnixListener::bind(&agent_socket_path).expect("bind test Agent socket");
        let (mut first, _) = listener.accept().expect("accept first worker connection");
        first_tx.send(()).expect("notify first connection");
        let manifest = LinuxAgentIpcFrame::device(
            10,
            "iota/v1/lab/host-temp/manifest",
            br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#.to_vec(),
        )
        .encode()
        .expect("encode manifest frame");
        first.write_all(&manifest).expect("write first manifest");
        release_first_rx
            .recv()
            .expect("release first Agent connection");
        drop(first);
        drop(listener);
        let _ = fs::remove_file(&agent_socket_path);
        dropped_tx.send(()).expect("notify first disconnect");
        allow_reconnect_rx.recv().expect("allow Agent reconnect");

        let listener = UnixListener::bind(&agent_socket_path).expect("rebind Agent socket");
        let (mut second, _) = listener.accept().expect("accept reconnected worker");
        second_tx.send(()).expect("notify reconnect");
        let health = LinuxAgentIpcFrame::health(30, LinuxAgentHealth::DiskRecovered)
            .encode()
            .expect("encode recovered health");
        second.write_all(&health).expect("write recovered health");
        release_rx.recv().expect("release reconnected Agent");
    });

    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    let http_address = free_http_address();
    config.http.bind = http_address;
    config.linux_agent.enabled = true;
    config.linux_agent.agent_id = "host-01".into();
    config.linux_agent.socket_path = socket_path.clone();
    config.linux_agent.timeout_ms = 50;
    config.linux_agent.bindings = vec![LinuxAgentBinding {
        agent_id: "host-01".into(),
        site_id: "lab".into(),
        device_id: "host-temp".into(),
        points: BTreeSet::from(["temperature".into()]),
    }];
    let process = iota_site_runtime::SiteProcess::new(config).expect("site process");
    let health = process.health();
    let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").expect("site store"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(process.run_until_with_shared_service(
        Arc::clone(&shared),
        "test-token",
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let http_ready = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if health.snapshot().http_ready {
                break true;
            }
            if task.is_finished() {
                break false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or(false);
    if !http_ready {
        let result = task.await.expect("runtime task join");
        release_tx.send(()).expect("release Agent");
        agent_thread.join().expect("join Agent");
        panic!("runtime exited before HTTP ready: {result:?}");
    }
    let (initial_status, initial_ready) = readyz_status(http_address).await;
    assert_eq!(initial_status, 503);
    assert_eq!(initial_ready["linux_agent_ready"], false);
    allow_initial_tx
        .send(())
        .expect("allow initial Agent socket");
    first_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("first Agent connection");
    wait_for_named("reconnect Agent ready", || {
        health.snapshot().linux_agent_ready
    });
    let (connected_status, connected_ready) = readyz_status(http_address).await;
    assert_eq!(connected_status, 200);
    assert_eq!(connected_ready["linux_agent_ready"], true);

    release_first_tx
        .send(())
        .expect("release first Agent connection");
    dropped_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("first Agent stream dropped");
    wait_for_named("disconnect alert and readiness", || {
        if health.snapshot().linux_agent_ready {
            return false;
        }
        let Ok(service) = shared.lock() else {
            return false;
        };
        service
            .linux_agent_health()
            .expect("read lifecycle alerts")
            .iter()
            .any(|alert| alert.code == "agent_disconnected")
    });
    let (disconnected_status, disconnected_ready) = readyz_status(http_address).await;
    assert_eq!(disconnected_status, 503);
    assert_eq!(disconnected_ready["linux_agent_ready"], false);

    allow_reconnect_tx.send(()).expect("allow Agent reconnect");
    second_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("reconnected Agent");
    wait_for_named("reconnected Agent ready", || {
        health.snapshot().linux_agent_ready
    });
    let (reconnected_status, reconnected_ready) = readyz_status(http_address).await;
    assert_eq!(reconnected_status, 200);
    assert_eq!(reconnected_ready["linux_agent_ready"], true);
    {
        let service = shared.lock().expect("service lock");
        let alerts = service.linux_agent_health().expect("lifecycle alerts");
        assert_eq!(
            alerts
                .iter()
                .filter(|alert| alert.code == "agent_disconnected")
                .count(),
            1
        );
        assert_eq!(
            alerts
                .iter()
                .filter(|alert| alert.code == "agent_reconnected")
                .count(),
            1
        );
    }

    shutdown_tx.send(()).expect("shutdown runtime");
    task.await.expect("runtime task").expect("runtime report");
    assert!(!health.snapshot().linux_agent_ready);
    release_tx.send(()).expect("release Agent");
    agent_thread.join().expect("join Agent");
    drop(shared);
    let reopened = SiteService::open_timescaledb(&db.url, "lab").expect("reopen site store");
    let alerts = reopened
        .linux_agent_health()
        .expect("reopen lifecycle alerts");
    assert_eq!(
        alerts
            .iter()
            .filter(|alert| alert.code == "agent_disconnected")
            .count(),
        1
    );
    assert_eq!(
        alerts
            .iter()
            .filter(|alert| alert.code == "agent_reconnected")
            .count(),
        1
    );
    let _ = fs::remove_file(socket_path);
}

#[tokio::test]
async fn linux_agent_reconnect_rejects_old_session_reports_and_recovers() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let socket_path = PathBuf::from(format!(
        "/tmp/iota-linux-agent-old-session-{}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&socket_path);
    let (allow_initial_tx, allow_initial_rx) = mpsc::channel();
    let (first_tx, first_rx) = mpsc::channel();
    let (release_first_tx, release_first_rx) = mpsc::channel();
    let (first_dropped_tx, first_dropped_rx) = mpsc::channel();
    let (allow_bad_tx, allow_bad_rx) = mpsc::channel();
    let (bad_tx, bad_rx) = mpsc::channel();
    let (allow_recovery_tx, allow_recovery_rx) = mpsc::channel();
    let (recovery_tx, recovery_rx) = mpsc::channel();
    let (release_recovery_tx, release_recovery_rx) = mpsc::channel();
    let agent_socket_path = socket_path.clone();
    let agent_thread = thread::spawn(move || {
        allow_initial_rx.recv().expect("allow initial Agent socket");
        let listener = UnixListener::bind(&agent_socket_path).expect("bind initial Agent socket");
        let (mut first, _) = listener.accept().expect("accept initial Agent connection");
        first_tx.send(()).expect("notify initial Agent connection");
        for frame in [
            LinuxAgentIpcFrame::device(
                10,
                "iota/v1/lab/host-temp/manifest",
                br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#.to_vec(),
            ),
            LinuxAgentIpcFrame::device(
                11,
                "iota/v1/lab/host-temp/availability",
                br#"{"boot_id":1,"online":true}"#.to_vec(),
            ),
            LinuxAgentIpcFrame::device(
                12,
                "iota/v1/lab/host-temp/report",
                br#"{"boot_id":1,"seq":1,"revision":1,"sampled_at_ms":11,"values":{"temperature":22}}"#.to_vec(),
            ),
        ] {
            first.write_all(&frame.encode().expect("encode initial frame"))
                .expect("write initial frame");
        }
        release_first_rx
            .recv()
            .expect("release initial Agent connection");
        drop(first);
        drop(listener);
        let _ = fs::remove_file(&agent_socket_path);
        first_dropped_tx
            .send(())
            .expect("notify initial Agent disconnect");

        allow_bad_rx.recv().expect("allow old-session Agent socket");
        let listener = UnixListener::bind(&agent_socket_path).expect("bind old-session socket");
        let (mut old_session, _) = listener.accept().expect("accept old-session connection");
        for frame in [
            LinuxAgentIpcFrame::device(
                20,
                "iota/v1/lab/host-temp/availability",
                br#"{"boot_id":2,"online":true}"#.to_vec(),
            ),
            LinuxAgentIpcFrame::device(
                21,
                "iota/v1/lab/host-temp/report",
                OLD_SESSION_REPORT.to_vec(),
            ),
        ] {
            old_session
                .write_all(&frame.encode().expect("encode old-session frame"))
                .expect("write old-session frame");
        }
        expect_worker_close(&mut old_session);
        drop(old_session);
        drop(listener);
        let _ = fs::remove_file(&agent_socket_path);
        bad_tx.send(()).expect("notify old-session rejection input");

        allow_recovery_rx
            .recv()
            .expect("allow recovered Agent socket");
        let listener = UnixListener::bind(&agent_socket_path).expect("bind recovered socket");
        let (mut recovery, _) = listener.accept().expect("accept recovered connection");
        recovery_tx.send(()).expect("notify recovered connection");
        recovery
            .write_all(
                &LinuxAgentIpcFrame::health(30, LinuxAgentHealth::DiskRecovered)
                    .encode()
                    .expect("encode recovered health"),
            )
            .expect("write recovered health");
        release_recovery_rx
            .recv()
            .expect("release recovered Agent connection");
    });

    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    let http_address = free_http_address();
    config.http.bind = http_address;
    config.linux_agent.enabled = true;
    config.linux_agent.agent_id = "host-01".into();
    config.linux_agent.socket_path = socket_path.clone();
    config.linux_agent.timeout_ms = 50;
    config.linux_agent.bindings = vec![LinuxAgentBinding {
        agent_id: "host-01".into(),
        site_id: "lab".into(),
        device_id: "host-temp".into(),
        points: BTreeSet::from(["temperature".into()]),
    }];
    let process = iota_site_runtime::SiteProcess::new(config).expect("site process");
    let health = process.health();
    let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").expect("site store"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(process.run_until_with_shared_service(
        Arc::clone(&shared),
        "test-token",
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    wait_for_named_async("HTTP listener", || health.snapshot().http_ready).await;
    allow_initial_tx
        .send(())
        .expect("allow initial Agent socket");
    first_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("initial Agent connection");
    wait_for_named_async("initial Agent report persisted", || {
        health.snapshot().linux_agent_ready
            && shared
                .lock()
                .expect("service lock")
                .snapshot(None)
                .devices
                .iter()
                .any(|device| device.device_id == "host-temp" && device.last_seq == Some(1))
    })
    .await;
    {
        let service = shared.lock().expect("service lock");
        let device = service
            .snapshot(None)
            .devices
            .into_iter()
            .find(|device| device.device_id == "host-temp")
            .expect("initial device snapshot");
        assert_eq!(device.boot_id, Some(1));
        assert_eq!(device.last_seq, Some(1));
    }

    release_first_tx
        .send(())
        .expect("release initial Agent connection");
    first_dropped_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("initial Agent disconnect");
    allow_bad_tx.send(()).expect("allow old-session socket");
    bad_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("old-session rejection input");
    wait_for_named_async("old-session rejection readiness", || {
        if health.snapshot().linux_agent_ready {
            return false;
        }
        let Ok(service) = shared.lock() else {
            return false;
        };
        service
            .linux_agent_health()
            .expect("lifecycle alerts")
            .iter()
            .filter(|alert| alert.code == "agent_disconnected")
            .count()
            >= 2
    })
    .await;
    let (unready_status, unready_body) = readyz_status(http_address).await;
    assert_eq!(unready_status, 503);
    assert_eq!(unready_body["linux_agent_ready"], false);
    {
        let service = shared.lock().expect("service lock");
        let events = service.persisted().expect("persisted site").events;
        // Each abrupt loss closes the generation that had announced online.
        assert_eq!(events.len(), 6);
        for (index, boot_id) in [(3, 1), (5, 2)] {
            assert_eq!(events[index].topic, "iota/v1/lab/host-temp/availability");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&events[index].payload).unwrap(),
                serde_json::json!({"boot_id": boot_id, "online": false})
            );
        }
        assert!(
            events
                .iter()
                .all(|event| event.payload.as_slice() != OLD_SESSION_REPORT)
        );
        let device = service
            .snapshot(None)
            .devices
            .into_iter()
            .find(|device| device.device_id == "host-temp")
            .expect("reconnected device snapshot");
        assert_eq!(device.boot_id, Some(2));
        assert!(!device.online);
        assert_eq!(device.last_seq, None);
    }

    allow_recovery_tx
        .send(())
        .expect("allow recovered Agent socket");
    recovery_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("recovered Agent connection");
    wait_for_named_async("recovered Agent ready", || {
        health.snapshot().linux_agent_ready
    })
    .await;
    let (ready_status, ready_body) = readyz_status(http_address).await;
    assert_eq!(ready_status, 200);
    assert_eq!(ready_body["linux_agent_ready"], true);

    shutdown_tx.send(()).expect("shutdown runtime");
    task.await.expect("runtime task").expect("runtime report");
    release_recovery_tx
        .send(())
        .expect("release recovered Agent connection");
    agent_thread.join().expect("join Agent");
    let _ = fs::remove_file(socket_path);
}

#[tokio::test]
async fn linux_agent_bad_crc_marks_unready_and_reconnects() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let socket_path = PathBuf::from(format!(
        "/tmp/iota-linux-agent-bad-crc-{}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&socket_path);
    let (allow_initial_tx, allow_initial_rx) = mpsc::channel();
    let (first_tx, first_rx) = mpsc::channel();
    let (bad_tx, bad_rx) = mpsc::channel();
    let (allow_recovery_tx, allow_recovery_rx) = mpsc::channel();
    let (recovery_tx, recovery_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let agent_socket_path = socket_path.clone();
    let agent_thread = thread::spawn(move || {
        allow_initial_rx.recv().expect("allow initial Agent socket");
        let listener = UnixListener::bind(&agent_socket_path).expect("bind initial Agent socket");
        let (mut first, _) = listener.accept().expect("accept initial Agent connection");
        first_tx.send(()).expect("notify initial Agent connection");
        first.write_all(
            &LinuxAgentIpcFrame::device(
                10,
                "iota/v1/lab/host-temp/manifest",
                br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#.to_vec(),
            )
            .encode()
            .expect("encode manifest"),
        )
        .expect("write manifest");
        let mut malformed = LinuxAgentIpcFrame::health(20, LinuxAgentHealth::Degraded)
            .encode()
            .expect("encode malformed health");
        let last = malformed.len() - 1;
        malformed[last] ^= 1;
        first.write_all(&malformed).expect("write malformed health");
        expect_worker_close(&mut first);
        drop(first);
        drop(listener);
        let _ = fs::remove_file(&agent_socket_path);
        bad_tx.send(()).expect("notify malformed frame");
        allow_recovery_rx
            .recv()
            .expect("allow recovered Agent socket");
        let listener = UnixListener::bind(&agent_socket_path).expect("bind recovered socket");
        let (mut recovery, _) = listener.accept().expect("accept recovered connection");
        recovery_tx.send(()).expect("notify recovered connection");
        recovery
            .write_all(
                &LinuxAgentIpcFrame::health(30, LinuxAgentHealth::DiskRecovered)
                    .encode()
                    .expect("encode recovered health"),
            )
            .expect("write recovered health");
        release_rx
            .recv()
            .expect("release recovered Agent connection");
    });

    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    let http_address = free_http_address();
    config.http.bind = http_address;
    config.linux_agent.enabled = true;
    config.linux_agent.agent_id = "host-01".into();
    config.linux_agent.socket_path = socket_path.clone();
    config.linux_agent.timeout_ms = 50;
    config.linux_agent.bindings = vec![LinuxAgentBinding {
        agent_id: "host-01".into(),
        site_id: "lab".into(),
        device_id: "host-temp".into(),
        points: BTreeSet::from(["temperature".into()]),
    }];
    let process = iota_site_runtime::SiteProcess::new(config).expect("site process");
    let health = process.health();
    let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").expect("site store"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(process.run_until_with_shared_service(
        Arc::clone(&shared),
        "test-token",
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    wait_for_named_async("HTTP listener", || health.snapshot().http_ready).await;
    allow_initial_tx
        .send(())
        .expect("allow initial Agent socket");
    first_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("initial Agent connection");
    bad_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("malformed frame");
    wait_for_named_async("malformed frame readiness", || {
        if health.snapshot().linux_agent_ready {
            return false;
        }
        let Ok(service) = shared.lock() else {
            return false;
        };
        service
            .linux_agent_health()
            .expect("lifecycle alerts")
            .iter()
            .any(|alert| alert.code == "agent_disconnected")
    })
    .await;
    let (unready_status, unready_body) = readyz_status(http_address).await;
    assert_eq!(unready_status, 503);
    assert_eq!(unready_body["linux_agent_ready"], false);

    allow_recovery_tx
        .send(())
        .expect("allow recovered Agent socket");
    recovery_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("recovered Agent connection");
    wait_for_named_async("recovered Agent ready", || {
        health.snapshot().linux_agent_ready
    })
    .await;
    let (ready_status, ready_body) = readyz_status(http_address).await;
    assert_eq!(ready_status, 200);
    assert_eq!(ready_body["linux_agent_ready"], true);

    shutdown_tx.send(()).expect("shutdown runtime");
    task.await.expect("runtime task").expect("runtime report");
    release_tx
        .send(())
        .expect("release recovered Agent connection");
    agent_thread.join().expect("join Agent");
    let _ = fs::remove_file(socket_path);
}

fn alert_codes(shared: &SharedSiteService) -> Vec<String> {
    shared
        .lock()
        .unwrap()
        .linux_agent_health()
        .unwrap()
        .into_iter()
        .map(|alert| alert.code)
        .collect()
}

async fn wait_for_alert(shared: &SharedSiteService, code: &str, count: usize) {
    wait_for_named_async(code, || {
        alert_codes(shared)
            .iter()
            .filter(|c| c.as_str() == code)
            .count()
            >= count
    })
    .await;
}

struct SocketDir(PathBuf);

impl SocketDir {
    fn new() -> Self {
        // Keep the path below the Unix socket address limit on macOS.
        let path = PathBuf::from("/tmp").join(temporary_path("ipc", "d").file_name().unwrap());
        fs::create_dir(&path).expect("create fresh socket directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn socket_config(dir: &SocketDir, db: &TestDb) -> SiteConfig {
    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    config.http.bind = free_http_address();
    config.linux_agent.enabled = true;
    config.linux_agent.socket_path = dir.0.join("agent.sock");
    config.linux_agent.socket_mode = 0o660;
    config.linux_agent.timeout_ms = 50;
    config.linux_agent.bindings = vec![LinuxAgentBinding {
        agent_id: config.linux_agent.agent_id.clone(),
        site_id: config.site.id.clone(),
        device_id: "host-temp".into(),
        points: BTreeSet::from(["temperature".into()]),
    }];
    config
}

#[tokio::test]
async fn restart_closes_only_online_agent_generations_before_serving_devices() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    const MANIFEST: &[u8] =
        br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"C","access":"r"}}}"#;
    let dir = SocketDir::new();
    let config = socket_config(&dir, &db);
    let mut service = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    for device in ["host-temp", "mqtt-temp"] {
        let base = format!("iota/v1/lab/{device}");
        service
            .ingest(10, &format!("{base}/manifest"), MANIFEST)
            .unwrap();
        service
            .ingest(
                10,
                &format!("{base}/availability"),
                br#"{"boot_id":7,"online":true}"#,
            )
            .unwrap();
        service
            .ingest(
                10,
                &format!("{base}/report"),
                br#"{"boot_id":7,"seq":1,"revision":1,"sampled_at_ms":10,"values":{"temperature":23}}"#,
            )
            .unwrap();
    }
    drop(service); // Last committed records remain online after a crash.
    for _ in 0..2 {
        let mut run_config = config.clone();
        run_config.http.bind = free_http_address();
        let address = run_config.http.bind;
        let process = iota_site_runtime::SiteProcess::new(run_config).unwrap();
        let health = process.health();
        let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(process.run_until_with_shared_service(
            Arc::clone(&shared),
            "test-token",
            async move {
                let _ = stopped.await;
            },
        ));
        wait_for_named_async("HTTP listener", || health.snapshot().http_ready).await;
        let (status, view) = get_json(address, "/api/v1/sites/lab/devices", true).await;
        assert_eq!(status, 200);
        assert_eq!(view["last_event_id"], 7);
        let devices = view["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        for device in devices {
            assert_eq!(device["online"], device["device_id"] == "mqtt-temp");
            assert_eq!(device["boot_id"], 7);
            assert_eq!(device["last_seq"], 1);
        }
        assert_eq!(readyz_status(address).await.0, 503);
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
    let reopened = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    let events = reopened.persisted().unwrap().events;
    assert_eq!(events.len(), 7);
    assert_eq!(events[6].topic, "iota/v1/lab/host-temp/availability");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&events[6].payload).unwrap(),
        serde_json::json!({"boot_id": 7, "online": false})
    );
}

#[tokio::test]
async fn a_restarted_site_rejects_the_closed_boot_and_accepts_a_new_generation() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    const MANIFEST: &[u8] =
        br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"C","access":"r"}}}"#;
    const ONLINE: &[u8] = br#"{"boot_id":7,"online":true}"#;
    const MANIFEST_TOPIC: &str = "iota/v1/lab/host-temp/manifest";
    const AVAILABILITY: &str = "iota/v1/lab/host-temp/availability";
    let dir = SocketDir::new();
    let config = socket_config(&dir, &db);
    let mut service = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    service.ingest(10, MANIFEST_TOPIC, MANIFEST).unwrap();
    service.ingest(11, AVAILABILITY, ONLINE).unwrap();
    drop(service);

    let socket = &config.linux_agent.socket_path;
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    fs::set_permissions(socket, fs::Permissions::from_mode(0o660)).unwrap();
    let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
    let process = iota_site_runtime::SiteProcess::new(config).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(process.run_until_with_shared_service(
        Arc::clone(&shared),
        "test-token",
        async move {
            let _ = stopped.await;
        },
    ));
    let listener = &listener;
    let connect = |at, boot: &'static [u8]| async move {
        let (mut peer, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        for frame in [
            LinuxAgentIpcFrame::device(at, MANIFEST_TOPIC, MANIFEST.to_vec()),
            LinuxAgentIpcFrame::device(at + 1, AVAILABILITY, boot.to_vec()),
        ] {
            peer.write_all(&frame.encode().unwrap()).await.unwrap();
        }
        peer
    };
    let first = connect(12, ONLINE).await;
    wait_for_alert(&shared, "agent_disconnected", 1).await;
    drop(first);
    let snapshot = || shared.lock().unwrap().snapshot(None);
    assert!(!snapshot().devices[0].online);
    assert_eq!(snapshot().last_event_id, 4); // Only the repeated manifest committed.
    let _fresh = connect(14, br#"{"boot_id":8,"online":true}"#).await;
    wait_for_named_async("new boot accepted", || snapshot().devices[0].online).await;
    assert_eq!(snapshot().devices[0].boot_id, Some(8));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(!snapshot().devices[0].online);
    assert_eq!(snapshot().last_event_id, 7);
}

#[tokio::test]
async fn linux_agent_startup_failure_tracks_each_cause_once_and_recovers() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = SocketDir::new();
    let config = socket_config(&dir, &db);
    let socket_path = config.linux_agent.socket_path.clone();
    let address = config.http.bind;
    let process = iota_site_runtime::SiteProcess::new(config).unwrap();
    let health = process.health();
    let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(process.run_until_with_shared_service(
        Arc::clone(&shared),
        "test-token",
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    wait_for_alert(&shared, "agent_startup_failed", 1).await;
    assert_eq!(readyz_status(address).await.0, 503);
    fs::write(&socket_path, "unrelated file").unwrap();
    wait_for_alert(&shared, "agent_socket_not_socket", 1).await;
    assert_eq!(fs::read_to_string(&socket_path).unwrap(), "unrelated file");
    fs::remove_file(&socket_path).unwrap();
    let listener = UnixListener::bind(&socket_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).unwrap();
    wait_for_alert(&shared, "agent_socket_permissions_invalid", 1).await;
    // Leave the wrong mode in place for another retry. No connection should
    // even be queued at the listener while permissions are invalid.
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let (status, body) = readyz_status(address).await;
    assert_eq!(status, 503);
    assert_eq!(body["linux_agent_ready"], false);
    assert_eq!(body["database_ready"], true);

    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660)).unwrap();
    wait_for_named_async("connected", || health.snapshot().linux_agent_ready).await;
    let (first, _) = listener.accept().unwrap();
    assert_eq!(readyz_status(address).await.0, 200);

    // The same fault after a successful session starts a new outage. A
    // missing socket during reconnect must never be called a startup failure.
    fs::remove_file(&socket_path).unwrap();
    drop(listener);
    drop(first);
    wait_for_alert(&shared, "agent_disconnected", 1).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    let replacement = UnixListener::bind(&socket_path).unwrap();
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).unwrap();
    wait_for_alert(&shared, "agent_socket_permissions_invalid", 2).await;
    assert_eq!(readyz_status(address).await.0, 503);
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660)).unwrap();
    wait_for_named_async("reconnected", || health.snapshot().linux_agent_ready).await;
    assert_eq!(readyz_status(address).await.0, 200);
    shutdown_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
    drop(shared);
    drop(replacement);

    let reopened = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
    assert_eq!(
        alert_codes(&reopened),
        [
            "agent_startup_failed",
            "agent_socket_not_socket",
            "agent_socket_permissions_invalid",
            "agent_connected",
            "agent_disconnected",
            "agent_socket_permissions_invalid",
            "agent_reconnected",
        ]
    );
    assert!(
        reopened
            .lock()
            .unwrap()
            .persisted()
            .unwrap()
            .events
            .is_empty()
    );
}

#[tokio::test]
async fn linux_agent_permission_denied_is_distinct_and_recovers() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = SocketDir::new();
    let mut config = socket_config(&dir, &db);
    let address = config.http.bind;
    let restricted = dir.0.join("restricted");
    fs::create_dir(&restricted).unwrap();
    let socket_path = restricted.join("agent.sock");
    config.linux_agent.socket_path = socket_path.clone();
    let _listener = UnixListener::bind(&socket_path).unwrap();
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660)).unwrap();
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o000)).unwrap();
    // Privileged test processes can bypass directory search permissions.
    if fs::symlink_metadata(&socket_path).is_ok() {
        fs::set_permissions(&restricted, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("skipping OS access denial on a privileged host");
        return;
    }
    let process = iota_site_runtime::SiteProcess::new(config).unwrap();
    let health = process.health();
    let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(process.run_until_with_shared_service(
        Arc::clone(&shared),
        "test-token",
        async move {
            let _ = shutdown_rx.await;
        },
    ));
    wait_for_alert(&shared, "agent_socket_permission_denied", 1).await;
    assert_eq!(readyz_status(address).await.0, 503);
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o700)).unwrap();
    wait_for_named_async("permission repaired", || {
        health.snapshot().linux_agent_ready
    })
    .await;
    assert_eq!(readyz_status(address).await.0, 200);
    shutdown_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(
        alert_codes(&shared),
        ["agent_socket_permission_denied", "agent_connected"]
    );
}

#[test]
fn linux_agent_rejects_symlink_and_world_write_even_without_exact_mode() {
    use iota_device::{LinuxAgentIpcError, UnixLinuxAgentIpc};
    let dir = SocketDir::new();
    let path = dir.0.join("agent.sock");
    let alias = dir.0.join("alias.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    symlink(&path, &alias).unwrap();
    let timeout = Duration::from_millis(50);
    assert_eq!(
        UnixLinuxAgentIpc::connect(&alias, timeout).unwrap_err(),
        LinuxAgentIpcError::NotSocket
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        UnixLinuxAgentIpc::connect(&path, timeout).unwrap_err(),
        LinuxAgentIpcError::InvalidSocketPermissions
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn queue_http_tracks_reported_depth_across_receipts_disconnect_and_reconnect() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    use iota_device::{LinuxAgentIpcFrame as Frame, LinuxAgentQueueStatus};
    use serde_json::json;
    const QUEUE: &str = "/api/v1/sites/lab/linux-agent/queue";
    const ALERTS: &str = "/api/v1/sites/lab/linux-agent/alerts?code=disk_low";
    let dir = SocketDir::new();
    let config = socket_config(&dir, &db);
    let socket = config.linux_agent.socket_path.clone();
    let address = config.http.bind;
    let shared = shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
    let process = iota_site_runtime::SiteProcess::new(config).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(process.run_until_with_shared_service(
        Arc::clone(&shared),
        "test-token",
        async move {
            let _ = stopped.await;
        },
    ));
    wait_for_alert(&shared, "agent_startup_failed", 1).await;
    let queue = || async {
        let (status, body) = get_json(address, QUEUE, true).await;
        assert_eq!(status, 200);
        body
    };
    assert_eq!(
        queue().await,
        json!({
            "site_id":"lab","agent_id":"host-01","enabled":true,
            "connected":false,"stale":false,"queue":null
        })
    );
    let connect = || async {
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o660)).unwrap();
        let (peer, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        peer
    };
    let mut peer = connect().await;
    wait_for_alert(&shared, "agent_connected", 1).await;
    assert!(queue().await["queue"].is_null());
    let full = LinuxAgentQueueStatus {
        boot_id: 7,
        seq: 1,
        pending_count: 1024,
        capacity: 1024,
        oldest_pending_at_ms: Some(10),
        last_alert_at_ms: Some(1500),
        ack_timeout_ms: 4000,
    };
    let mut frames = Frame::queue_status(1600, full).unwrap().encode().unwrap();
    frames.extend(
        Frame::queued_health(10, LinuxAgentHealth::DiskLow, 7)
            .encode()
            .unwrap(),
    );
    peer.write_all(&frames).await.unwrap();
    let ack = Frame::health_ack(10, LinuxAgentHealth::DiskLow, 7)
        .encode()
        .unwrap();
    let mut received = vec![0; ack.len()];
    tokio::time::timeout(Duration::from_secs(3), peer.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, ack);
    // The site has committed one alert, but the Agent has not confirmed
    // removal. The last reported depth and paused state must still be visible.
    let view = queue().await;
    let received_at = view["queue"]["received_at_ms"].as_u64().unwrap();
    assert!(received_at > 0);
    assert_eq!(
        view,
        json!({
            "site_id":"lab","agent_id":"host-01","enabled":true,"connected":true,"stale":false,
            "queue":{"boot_id":7,"seq":1,"pending_count":1024,"capacity":1024,
                "oldest_pending_at_ms":10,"last_alert_at_ms":1500,"ack_timeout_ms":4000,
                "reported_at_ms":1600,"received_at_ms":received_at,"sampling_paused":true}
        })
    );
    let (status, probe) = readyz_status(address).await;
    assert_eq!(status, 200);
    assert!(probe.get("queue").is_none() && probe.get("agent_id").is_none());
    for path in [QUEUE, ALERTS] {
        assert_eq!(get_json(address, path, false).await.0, 401);
    }
    fs::remove_file(&socket).unwrap();
    drop(peer);
    wait_for_alert(&shared, "agent_disconnected", 1).await;
    let offline = queue().await;
    assert_eq!(offline["queue"], view["queue"]);
    assert_eq!(offline["stale"], true);
    assert_eq!(offline["connected"], false);
    assert_eq!(readyz_status(address).await.0, 503);
    let (status, page) = get_json(address, ALERTS, true).await;
    assert_eq!(status, 200);
    assert_eq!(
        page,
        json!({"items":[{"site_id":"lab","agent_id":"host-01",
        "code":"disk_low","occurred_at_ms":10}],"next_cursor":null})
    );

    let mut peer = connect().await;
    wait_for_alert(&shared, "agent_reconnected", 1).await;
    let waiting = queue().await;
    assert_eq!(waiting["connected"], true);
    assert_eq!(waiting["stale"], true);
    let empty = LinuxAgentQueueStatus {
        boot_id: 8,
        pending_count: 0,
        oldest_pending_at_ms: None,
        ..full
    };
    peer.write_all(&Frame::queue_status(1700, empty).unwrap().encode().unwrap())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let latest = queue().await;
            if latest["stale"] == false {
                assert_eq!(latest["queue"]["pending_count"], 0);
                assert_eq!(latest["queue"]["boot_id"], 8);
                assert_eq!(latest["queue"]["sampling_paused"], false);
                assert!(latest["queue"]["oldest_pending_at_ms"].is_null());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Duplicate seq, different count. A rejected frame cannot replace the last observation.
    fs::remove_file(&socket).unwrap();
    let duplicate = LinuxAgentQueueStatus { boot_id: 8, ..full };
    peer.write_all(
        &Frame::queue_status(1800, duplicate)
            .unwrap()
            .encode()
            .unwrap(),
    )
    .await
    .unwrap();
    wait_for_alert(&shared, "agent_disconnected", 2).await;
    let rejected = queue().await;
    assert_eq!(rejected["stale"], true);
    assert_eq!(rejected["queue"]["pending_count"], 0);
    assert_eq!(rejected["queue"]["reported_at_ms"], 1700);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let mut service = shared.lock().unwrap();
    assert!(service.persisted().unwrap().events.is_empty());
    assert!(service.claim_commands(0, 1).unwrap().is_empty());
}
