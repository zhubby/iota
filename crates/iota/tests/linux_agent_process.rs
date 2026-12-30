//! Exercise the site binary's signal path while its Linux Agent is unavailable.

#![cfg(unix)]

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use iota_site_service::SiteService;
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(5);

struct TestSite {
    dir: PathBuf,
    child: Option<Child>,
}

impl Drop for TestSite {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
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
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("iota-site-{}-{nonce}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("create isolated site");
    let mut site = TestSite { dir, child: None };
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    fs::write(
        site.dir.join("site.toml"),
        format!(
            r#"
[site]
id = "lab"
database_path = "site.sqlite"
[http]
bind = "{address}"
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
"#
        ),
    )
    .unwrap();
    drop(listener);
    let child = site.child.insert(
        Command::new(env!("CARGO_BIN_EXE_iota"))
            .args(["serve", "--config", "site.toml"])
            .current_dir(&site.dir)
            .env_clear()
            .env("IOTA_SITE_TOKEN", "test-only")
            .spawn()
            .expect("start site"),
    );

    assert_eq!(probe(address, "/healthz", "200")["status"], "ok");
    // Allow multiple 250 ms retries before checking that the outage is deduplicated.
    thread::sleep(Duration::from_millis(600));
    let ready = probe(address, "/readyz", "503");
    assert_eq!(ready["linux_agent_ready"], false);
    assert_eq!(ready["database_ready"], true);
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

    let reopened = SiteService::open(site.dir.join("site.sqlite"), "lab").unwrap();
    let alerts = reopened.linux_agent_health().unwrap();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].agent_id, "host-01");
    assert_eq!(alerts[0].code, "agent_startup_failed");
    assert!(reopened.persisted().unwrap().events.is_empty());
}
