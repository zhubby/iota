//! Process-level device-preflight evidence against an installed Mosquitto.
//!
//! This test uses the repository TLS fixture and a temporary password/ACL
//! policy. It proves the read-only CLI path and protocol payload sequence over
//! a real external Broker process. It remains a simulator test, not physical
//! device acceptance.

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use iota_broker::{MosquittoSettings, MosquittoTlsSettings, render_mosquitto_config};
use iota_mqtt::{IOTA_MQTT_QOS, MqttConfig, MqttConnection, RumqttcConnection};

const MANIFEST: &[u8] =
    br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
const AVAILABILITY: &[u8] = br#"{"boot_id":8,"online":true}"#;
const REPORT: &[u8] =
    br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0}}"#;

fn temp_path(stem: &str, extension: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "iota-preflight-{stem}-{}-{nonce}.{extension}",
        std::process::id()
    ))
}

fn executable(name: &str) -> Option<String> {
    let variable = format!("IOTA_{}_BIN", name.to_ascii_uppercase());
    if let Ok(path) = std::env::var(&variable) {
        if !path.is_empty() {
            return Some(path);
        }
    }
    let output = Command::new("sh")
        .args(["-c", &format!("command -v {name}")])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8(output.stdout).ok()?;
    let path = path.trim();
    (!path.is_empty()).then(|| path.to_owned())
}

fn free_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("reserve port");
    let address = listener.local_addr().expect("read port");
    drop(listener);
    address
}

fn wait_for_listener(address: SocketAddr) -> bool {
    for _ in 0..80 {
        if TcpStream::connect(address).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../iota-mqtt/tests/fixtures")
        .join(name)
}

fn stop_broker(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn device_preflight_reads_a_real_external_broker_sequence_without_publishing() {
    let Some(mosquitto) = executable("mosquitto") else {
        eprintln!("skipping device-preflight process test: mosquitto not installed");
        return;
    };
    let Some(mosquitto_passwd) = executable("mosquitto_passwd") else {
        eprintln!("skipping device-preflight process test: mosquitto_passwd not installed");
        return;
    };

    let address = free_port();
    let acl_path = temp_path("acl", "conf");
    let password_path = temp_path("password", "conf");
    let config_path = temp_path("broker", "conf");
    let log_path = temp_path("broker", "log");
    let password = "iota-preflight-test-password";
    let acl = "# Temporary simulator policy\nuser preflight-simulator\ntopic readwrite iota/v1/lab/fan-01/manifest\ntopic readwrite iota/v1/lab/fan-01/availability\ntopic readwrite iota/v1/lab/fan-01/report\ntopic read iota/v1/lab/fan-01/command\nuser site-publisher\ntopic write iota/v1/lab/+/report\n";
    fs::write(&acl_path, acl).expect("write temporary ACL");
    let password_status = Command::new(&mosquitto_passwd)
        .args(["-b", "-c"])
        .arg(&password_path)
        .args(["preflight-simulator", password])
        .status()
        .expect("run mosquitto_passwd");
    assert!(password_status.success(), "mosquitto_passwd failed");
    let password_status = Command::new(&mosquitto_passwd)
        .args(["-b"])
        .arg(&password_path)
        .args(["site-publisher", password])
        .status()
        .expect("run mosquitto_passwd for publisher");
    assert!(password_status.success(), "mosquitto_passwd failed");

    let settings = MosquittoSettings {
        listen: address,
        acl_file: acl_path.clone(),
        password_file: Some(password_path.clone()),
        tls: Some(MosquittoTlsSettings {
            ca_file: None,
            crl_file: None,
            cert_file: fixture("tls-server.pem"),
            key_file: fixture("tls-server.key"),
            require_client_certificate: false,
            use_identity_as_username: false,
        }),
    };
    fs::write(
        &config_path,
        render_mosquitto_config(&settings).expect("render Mosquitto config"),
    )
    .expect("write Mosquitto config");
    let log = fs::File::create(&log_path).expect("create broker log");
    let broker = Command::new(&mosquitto)
        .args(["-c"])
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .expect("start Mosquitto");
    if !wait_for_listener(address) {
        stop_broker(broker);
        let details = fs::read_to_string(&log_path).unwrap_or_default();
        panic!("Mosquitto did not listen at {address}: {details}");
    }

    let ca = fixture("tls-ca.pem");
    let broker_url = format!("mqtts://localhost:{}", address.port());
    let device_config = MqttConfig::new(broker_url.clone(), "lab", "preflight-device")
        .expect("device config")
        .with_tls_files(ca.to_string_lossy().into_owned(), None, None);
    let mut device =
        RumqttcConnection::new(Some("preflight-simulator".into()), Some(password.into()))
            .with_connect_timeout(Duration::from_millis(700));
    let username_env = "IOTA_PREFLIGHT_TEST_USERNAME";
    let password_env = "IOTA_PREFLIGHT_TEST_PASSWORD";
    let mut preflight = Command::new(env!("CARGO_BIN_EXE_iota"))
        .args([
            "device-preflight",
            "--broker-url",
            &broker_url,
            "--site",
            "lab",
            "--device",
            "fan-01",
            "--ca",
            ca.to_string_lossy().as_ref(),
            "--username-env",
            username_env,
            "--password-env",
            password_env,
            "--timeout-ms",
            "5000",
        ])
        .env(username_env, "preflight-simulator")
        .env(password_env, password)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run device-preflight");
    let stdout = preflight.stdout.take().expect("preflight stdout");
    let mut stdout_reader = BufReader::new(stdout);
    let mut connected_line = String::new();
    stdout_reader
        .read_line(&mut connected_line)
        .expect("read preflight connection line");
    assert!(
        connected_line.contains("read_only=true"),
        "preflight did not reach the read-only subscription stage: {connected_line}"
    );
    device
        .connect(&device_config)
        .expect("simulated device connects");
    for (topic, payload) in [
        ("iota/v1/lab/fan-01/manifest", MANIFEST),
        ("iota/v1/lab/fan-01/availability", AVAILABILITY),
        ("iota/v1/lab/fan-01/report", REPORT),
    ] {
        device
            .publish(topic, payload, IOTA_MQTT_QOS)
            .expect("simulated device publishes");
    }
    // `rumqttc::Client::publish` only queues the packet. Poll the connection
    // so the client drains the queue and receives QoS-1 acknowledgements
    // before disconnecting the simulated device.
    for _ in 0..8 {
        let _ = device.receive().expect("drive simulated device event loop");
    }
    device.disconnect().expect("disconnect simulated device");
    let mut remaining_stdout = String::new();
    stdout_reader
        .read_to_string(&mut remaining_stdout)
        .expect("read preflight output");
    let status = preflight.wait().expect("wait for device-preflight");
    let mut stderr = String::new();
    if let Some(mut pipe) = preflight.stderr.take() {
        pipe.read_to_string(&mut stderr)
            .expect("read preflight errors");
    }
    assert!(
        status.success(),
        "device-preflight failed: stdout={}{} stderr={}",
        connected_line,
        remaining_stdout,
        stderr
    );
    let stdout = format!("{connected_line}{remaining_stdout}");
    assert!(stdout.contains("read_only=true"));
    assert!(stdout.contains("manifest=true availability=true report=true"));
    assert!(stdout.contains("command_published=false"));

    // The same authenticated device principal must not be able to observe a
    // different device namespace. A successful TLS/MQTT connection alone is
    // insufficient evidence of authorization.
    let cross_device_config = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "cross-device-check",
    )
    .expect("cross-device config")
    .with_tls_files(ca.to_string_lossy().into_owned(), None, None);
    let mut cross_device =
        RumqttcConnection::new(Some("preflight-simulator".into()), Some(password.into()))
            .with_connect_timeout(Duration::from_millis(700));
    cross_device
        .connect(&cross_device_config)
        .expect("authorized device principal should reconnect");
    // Mosquitto may acknowledge an unauthorized filter while silently
    // suppressing matching messages. Prove the effective ACL by publishing a
    // sensor report through a separate authorized principal and asserting the
    // device principal cannot observe it.
    cross_device
        .subscribe("iota/v1/lab/sensor-01/report", IOTA_MQTT_QOS)
        .expect("broker may acknowledge an unauthorized filter");
    let publisher_config = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "site-publisher",
    )
    .expect("publisher config")
    .with_tls_files(ca.to_string_lossy().into_owned(), None, None);
    let mut publisher =
        RumqttcConnection::new(Some("site-publisher".into()), Some(password.into()))
            .with_connect_timeout(Duration::from_millis(700));
    publisher
        .connect(&publisher_config)
        .expect("authorized publisher connects");
    publisher
        .publish("iota/v1/lab/sensor-01/report", REPORT, IOTA_MQTT_QOS)
        .expect("authorized publisher sends sensor report");
    for _ in 0..8 {
        let _ = publisher.receive().expect("drive publisher event loop");
    }
    for _ in 0..8 {
        if let Some(message) = cross_device.receive().expect("receive ACL check") {
            assert_ne!(
                message.topic, "iota/v1/lab/sensor-01/report",
                "cross-device ACL leaked a sensor report"
            );
        }
    }
    publisher.disconnect().expect("disconnect publisher");
    cross_device
        .disconnect()
        .expect("disconnect cross-device ACL check");

    stop_broker(broker);
    for path in [acl_path, password_path, config_path, log_path] {
        let _ = fs::remove_file(path);
    }
}
