//! Exercise the site binary while a configured dependency is unavailable.

#![cfg(unix)]

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

use iota_site_service::SiteService;
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(5);

struct TestSite {
    _dir: tempfile::TempDir,
    child: Child,
    address: SocketAddr,
}

impl TestSite {
    fn start(url: &str, agent_settings: &str) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        fs::write(
            dir.path().join("site.toml"),
            format!(
                r#"
[site]
id = "lab"
database_url_env = "IOTA_TEST_SITE_URL"
[http]
bind = "{address}"
{agent_settings}
"#
            ),
        )
        .unwrap();
        drop(listener);
        let child = Command::new(env!("CARGO_BIN_EXE_iota"))
            .args(["serve", "--config", "site.toml"])
            .current_dir(dir.path())
            .env_clear()
            .env("IOTA_TEST_SITE_URL", url)
            .env("IOTA_SITE_TOKEN", "test-only")
            .spawn()
            .expect("start site");

        Self {
            _dir: dir,
            child,
            address,
        }
    }

    fn stop(mut self) {
        let child = &mut self.child;
        assert!(child.try_wait().unwrap().is_none());
        let signal = Command::new("kill")
            .arg("-TERM")
            .arg(child.id().to_string())
            .status()
            .expect("signal test site");
        assert!(signal.success());
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "site exited with {status}");
                break;
            }
            assert!(Instant::now() < deadline, "site ignored SIGTERM");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for TestSite {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn probe(address: SocketAddr, path: &str, expected_status: &str) -> Value {
    let deadline = Instant::now() + TIMEOUT;
    let mut stream = loop {
        if let Ok(stream) = TcpStream::connect_timeout(&address, Duration::from_millis(100)) {
            break stream;
        }
        assert!(
            Instant::now() < deadline,
            "site did not listen at {address}"
        );
        thread::sleep(Duration::from_millis(10));
    };
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").expect("HTTP response");
    assert_eq!(headers.split_whitespace().nth(1), Some(expected_status));
    serde_json::from_str(body).expect("probe JSON")
}

#[test]
fn site_stays_live_and_handles_sigterm_while_waiting_for_agent() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let site = TestSite::start(
        &db.url,
        r#"
[linux_agent]
enabled = true
agent_id = "host-01"
socket_path = "missing.sock"
socket_mode = 0o660
[[linux_agent.bindings]]
agent_id = "host-01"
site_id = "lab"
device_id = "host-temp"
points = ["temperature"]
"#,
    );
    let address = site.address;
    assert_eq!(probe(address, "/healthz", "200")["status"], "ok");
    // Allow multiple 250 ms retries before checking that the outage is deduplicated.
    thread::sleep(Duration::from_millis(600));
    let ready = probe(address, "/readyz", "503");
    assert_eq!(ready["linux_agent_ready"], false);
    assert_eq!(ready["database_ready"], true);
    site.stop();

    let count: i64 = db
        .client()
        .query_one(
            "SELECT count(*) FROM site_health_alerts WHERE site_id='lab'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(count, 1);
    let reopened = SiteService::open_timescaledb(&db.url, "lab").unwrap();
    let alerts = reopened.linux_agent_health().unwrap();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].agent_id, "host-01");
    assert_eq!(alerts[0].code, "agent_startup_failed");
    assert!(reopened.persisted().unwrap().events.is_empty());
}

#[test]
fn idle_site_loses_readiness_when_its_postgres_session_disconnects() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let tag = format!("iota-probe-{}", &iota_http::generate_token().unwrap()[..32]);
    let url = format!("{}&application_name={tag}", db.url);
    let site = TestSite::start(&url, "");
    let address = site.address;
    assert_eq!(probe(address, "/readyz", "200")["database_ready"], true);

    // A stalled probe has a bounded deadline and must not latch a worker
    // failure. The original connection can still serve traffic after unlock.
    let mut observer = db.client();
    let mut blocked = observer.transaction().unwrap();
    blocked
        .batch_execute("LOCK TABLE iota_schema IN ACCESS EXCLUSIVE MODE")
        .unwrap();
    assert_eq!(probe(address, "/readyz", "503")["database_ready"], false);
    assert_eq!(probe(address, "/healthz", "200")["status"], "ok");
    blocked.commit().unwrap();
    assert_eq!(probe(address, "/readyz", "200")["database_ready"], true);

    // Only terminate the connection opened for this test's child process.
    // An independent connection to the same database stays healthy throughout.
    let disconnected = observer
        .query_one(
            "SELECT pg_terminate_backend(pid, 2500)
             FROM pg_stat_activity
             WHERE datname=current_database() AND usename=current_user
               AND backend_type='client backend' AND pid<>pg_backend_pid()
               AND application_name=$1",
            &[&tag],
        )
        .unwrap()
        .get::<_, bool>(0);
    assert!(disconnected);
    assert_eq!(probe(address, "/readyz", "503")["database_ready"], false);
    assert_eq!(probe(address, "/healthz", "200")["status"], "ok");
    site.stop();

    let restarted = TestSite::start(&db.url, "");
    assert_eq!(
        probe(restarted.address, "/readyz", "200")["database_ready"],
        true
    );
    restarted.stop();
}
