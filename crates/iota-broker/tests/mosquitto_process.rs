//! Optional process-level proof against an installed Mosquitto Broker.
//!
//! This test is intentionally dependency-aware. CI environments without the
//! `mosquitto` and `mosquitto_passwd` executables skip the process check. The
//! renderer and ACL semantics remain covered by the pure contract tests.

use std::{
    fs,
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use iota_broker::{
    AclPrincipal, BrokerAclPolicy, MosquittoSettings, render_mosquitto_acl, render_mosquitto_config,
};
use iota_mqtt::{IOTA_MQTT_QOS, MqttConfig, MqttConnection, RumqttcConnection};

const REPORT_TOPIC: &str = "iota/v1/lab/fan-01/report";
const COMMAND_TOPIC: &str = "iota/v1/lab/fan-01/command";
const OTHER_COMMAND_TOPIC: &str = "iota/v1/lab/sensor-01/command";

fn temp_path(stem: &str, extension: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "iota-mosquitto-{stem}-{}-{nonce}.{extension}",
        std::process::id()
    ))
}

fn free_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("reserve port");
    let address = listener.local_addr().expect("read port");
    drop(listener);
    address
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

fn wait_for_listener(address: SocketAddr) -> bool {
    for _ in 0..80 {
        if TcpStream::connect(address).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

fn wait_for_log_entry(path: &std::path::Path, entry: &str) -> bool {
    for _ in 0..80 {
        if fs::read_to_string(path)
            .map(|contents| contents.contains(entry))
            .unwrap_or(false)
        {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

fn assert_mosquitto_loaded_config(log_path: &std::path::Path, address: SocketAddr) {
    assert!(
        wait_for_log_entry(log_path, "Config loaded from"),
        "Mosquitto did not report loading its generated configuration: {}",
        fs::read_to_string(log_path).unwrap_or_default()
    );
    let listener = format!("Opening ipv4 listen socket on port {}", address.port());
    assert!(
        wait_for_log_entry(log_path, &listener),
        "Mosquitto did not report its configured listener {address}: {}",
        fs::read_to_string(log_path).unwrap_or_default()
    );
}

fn connect_client(
    address: SocketAddr,
    client_id: &str,
    username: &str,
    password: &str,
) -> RumqttcConnection {
    let config = MqttConfig::new(format!("mqtt://{address}"), "lab", client_id).expect("config");
    let mut connection =
        RumqttcConnection::new(Some(username.to_owned()), Some(password.to_owned()))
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
    panic!("Mosquitto connection failed: {last_error:?}");
}

fn stop_broker(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

struct TemporaryPki {
    root: PathBuf,
    ca: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    rotated_client_cert: PathBuf,
    rotated_client_key: PathBuf,
    crl: PathBuf,
}

impl Drop for TemporaryPki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_openssl(openssl: &str, args: &[String]) {
    let output = Command::new(openssl)
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        output.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn create_temporary_pki(openssl: &str) -> TemporaryPki {
    let root = temp_path("crl-pki", "dir");
    fs::create_dir_all(root.join("newcerts")).expect("create temporary PKI directory");
    fs::write(root.join("serial"), "1000\n").expect("write serial");
    fs::write(root.join("crlnumber"), "1000\n").expect("write CRL number");
    fs::write(root.join("index.txt"), "").expect("write CA index");

    let ca = root.join("ca.pem");
    let ca_key = root.join("ca.key");
    let server_cert = root.join("server.pem");
    let server_key = root.join("server.key");
    let server_csr = root.join("server.csr");
    let client_cert = root.join("client.pem");
    let client_key = root.join("client.key");
    let client_csr = root.join("client.csr");
    let rotated_client_cert = root.join("rotated-client.pem");
    let rotated_client_key = root.join("rotated-client.key");
    let crl = root.join("crl.pem");
    let config = root.join("ca.cnf");
    let config_text = format!(
        "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndir = {}\ndatabase = {}/index.txt\nnew_certs_dir = {}/newcerts\ncertificate = {}/ca.pem\nprivate_key = {}/ca.key\nserial = {}/serial\ncrlnumber = {}/crlnumber\ndefault_days = 30\ndefault_crl_days = 30\ndefault_md = sha256\npolicy = policy_any\nx509_extensions = server_ext\n[ policy_any ]\ncommonName = supplied\n[ server_ext ]\nsubjectAltName = DNS:localhost\n",
        root.display(),
        root.display(),
        root.display(),
        root.display(),
        root.display(),
        root.display(),
        root.display(),
    );
    fs::write(&config, config_text).expect("write OpenSSL CA config");

    run_openssl(
        openssl,
        &[
            "req".into(),
            "-x509".into(),
            "-newkey".into(),
            "rsa:2048".into(),
            "-nodes".into(),
            "-keyout".into(),
            ca_key.display().to_string(),
            "-out".into(),
            ca.display().to_string(),
            "-days".into(),
            "30".into(),
            "-subj".into(),
            "/CN=IoTA CRL test CA".into(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "req".into(),
            "-new".into(),
            "-newkey".into(),
            "rsa:2048".into(),
            "-nodes".into(),
            "-keyout".into(),
            server_key.display().to_string(),
            "-out".into(),
            server_csr.display().to_string(),
            "-subj".into(),
            "/CN=localhost".into(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "ca".into(),
            "-batch".into(),
            "-config".into(),
            config.display().to_string(),
            "-extensions".into(),
            "server_ext".into(),
            "-in".into(),
            server_csr.display().to_string(),
            "-out".into(),
            server_cert.display().to_string(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "req".into(),
            "-new".into(),
            "-newkey".into(),
            "rsa:2048".into(),
            "-nodes".into(),
            "-keyout".into(),
            client_key.display().to_string(),
            "-out".into(),
            client_csr.display().to_string(),
            "-subj".into(),
            "/CN=iota-crl-client".into(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "ca".into(),
            "-batch".into(),
            "-config".into(),
            config.display().to_string(),
            "-in".into(),
            client_csr.display().to_string(),
            "-out".into(),
            client_cert.display().to_string(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "ca".into(),
            "-config".into(),
            config.display().to_string(),
            "-gencrl".into(),
            "-out".into(),
            crl.display().to_string(),
        ],
    );

    TemporaryPki {
        root,
        ca,
        server_cert,
        server_key,
        client_cert,
        client_key,
        rotated_client_cert,
        rotated_client_key,
        crl,
    }
}

fn revoke_temporary_client(openssl: &str, pki: &TemporaryPki) {
    let config = pki.root.join("ca.cnf");
    run_openssl(
        openssl,
        &[
            "ca".into(),
            "-config".into(),
            config.display().to_string(),
            "-revoke".into(),
            pki.client_cert.display().to_string(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "ca".into(),
            "-config".into(),
            config.display().to_string(),
            "-gencrl".into(),
            "-out".into(),
            pki.crl.display().to_string(),
        ],
    );
}

fn issue_rotated_client(openssl: &str, pki: &TemporaryPki) {
    let config = pki.root.join("ca.cnf");
    let csr = pki.root.join("rotated-client.csr");
    run_openssl(
        openssl,
        &[
            "req".into(),
            "-new".into(),
            "-newkey".into(),
            "rsa:2048".into(),
            "-nodes".into(),
            "-keyout".into(),
            pki.rotated_client_key.display().to_string(),
            "-out".into(),
            csr.display().to_string(),
            "-subj".into(),
            "/CN=iota-crl-client".into(),
        ],
    );
    run_openssl(
        openssl,
        &[
            "ca".into(),
            "-batch".into(),
            "-config".into(),
            config.display().to_string(),
            "-in".into(),
            csr.display().to_string(),
            "-out".into(),
            pki.rotated_client_cert.display().to_string(),
        ],
    );
}

#[test]
fn mosquitto_enforces_rendered_acl_for_site_and_device_users() {
    let Some(mosquitto) = executable("mosquitto") else {
        eprintln!("skipping Mosquitto process test: mosquitto not installed");
        return;
    };
    let Some(mosquitto_passwd) = executable("mosquitto_passwd") else {
        eprintln!("skipping Mosquitto process test: mosquitto_passwd not installed");
        return;
    };

    let address = free_port();
    let acl_path = temp_path("acl", "conf");
    let password_path = temp_path("password", "conf");
    let config_path = temp_path("broker", "conf");
    let log_path = temp_path("broker", "log");
    let password = "iota-test-password";
    let policy = BrokerAclPolicy {
        principals: vec![
            AclPrincipal::site_service("site-service", "lab"),
            AclPrincipal::device("fan-01-user", "lab", "fan-01"),
        ],
    };
    fs::write(&acl_path, render_mosquitto_acl(&policy).expect("ACL")).expect("write ACL");
    let password_status = Command::new(&mosquitto_passwd)
        .args(["-b", "-c"])
        .arg(&password_path)
        .args(["site-service", password])
        .status()
        .expect("run mosquitto_passwd");
    assert!(password_status.success(), "mosquitto_passwd failed");
    let password_status = Command::new(&mosquitto_passwd)
        .args(["-b"])
        .arg(&password_path)
        .args(["fan-01-user", password])
        .status()
        .expect("run mosquitto_passwd");
    assert!(password_status.success(), "mosquitto_passwd failed");

    let config = MosquittoSettings {
        listen: address,
        acl_file: acl_path.clone(),
        password_file: Some(password_path.clone()),
        tls: None,
    };
    fs::write(
        &config_path,
        render_mosquitto_config(&config).expect("Mosquitto config"),
    )
    .expect("write Mosquitto config");
    let log = fs::File::create(&log_path).expect("create Mosquitto log");
    let child = Command::new(&mosquitto)
        .args(["-c"])
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .expect("start Mosquitto");
    if !wait_for_listener(address) {
        stop_broker(child);
        let details = fs::read_to_string(&log_path).unwrap_or_default();
        panic!("Mosquitto did not listen at {address}: {details}");
    }
    assert_mosquitto_loaded_config(&log_path, address);

    let mut site = connect_client(address, "site-test", "site-service", password);
    let mut device = connect_client(address, "fan-test", "fan-01-user", password);
    site.subscribe("iota/v1/lab/+/report", IOTA_MQTT_QOS)
        .expect("site report subscription");
    site.publish(COMMAND_TOPIC, b"{}", IOTA_MQTT_QOS)
        .expect("site command publish");
    device
        .subscribe(COMMAND_TOPIC, IOTA_MQTT_QOS)
        .expect("device command subscription");
    device
        .publish(REPORT_TOPIC, b"{}", IOTA_MQTT_QOS)
        .expect("device report publish");
    device
        .subscribe(OTHER_COMMAND_TOPIC, IOTA_MQTT_QOS)
        .expect("broker may acknowledge an unauthorized filter");
    site.publish(OTHER_COMMAND_TOPIC, b"cross-device", IOTA_MQTT_QOS)
        .expect("site command publish");
    for _ in 0..4 {
        if let Some(message) = device.receive().expect("device receive") {
            assert_ne!(
                message.topic, OTHER_COMMAND_TOPIC,
                "ACL leaked another device topic"
            );
        }
    }

    let _ = site.disconnect();
    let _ = device.disconnect();
    stop_broker(child);
    for path in [acl_path, password_path, config_path, log_path] {
        let _ = fs::remove_file(path);
    }
}

#[test]
fn mosquitto_rejects_removed_password_credentials_after_reload() {
    let Some(mosquitto) = executable("mosquitto") else {
        eprintln!("skipping Mosquitto credential revocation test: mosquitto not installed");
        return;
    };
    let Some(mosquitto_passwd) = executable("mosquitto_passwd") else {
        eprintln!("skipping Mosquitto credential revocation test: mosquitto_passwd not installed");
        return;
    };

    let address = free_port();
    let acl_path = temp_path("credential-revocation-acl", "conf");
    let password_path = temp_path("credential-revocation-password", "conf");
    let config_path = temp_path("credential-revocation-broker", "conf");
    let log_path = temp_path("credential-revocation-broker", "log");
    let username = "revocable-site";
    let password = "revocable-password";
    fs::write(
        &acl_path,
        "user revocable-site\ntopic readwrite iota/v1/lab/#\n",
    )
    .expect("write credential revocation ACL");
    let status = Command::new(&mosquitto_passwd)
        .args(["-b", "-c"])
        .arg(&password_path)
        .args([username, password])
        .status()
        .expect("create credential revocation password file");
    assert!(status.success(), "mosquitto_passwd failed");
    let settings = MosquittoSettings {
        listen: address,
        acl_file: acl_path.clone(),
        password_file: Some(password_path.clone()),
        tls: None,
    };
    fs::write(
        &config_path,
        render_mosquitto_config(&settings).expect("render credential revocation config"),
    )
    .expect("write credential revocation config");

    let start_broker = || {
        let log = fs::File::create(&log_path).expect("create credential revocation log");
        let child = Command::new(&mosquitto)
            .args(["-c"])
            .arg(&config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .expect("start credential revocation Broker");
        if !wait_for_listener(address) {
            stop_broker(child);
            panic!(
                "Mosquitto credential revocation listener did not start at {address}: {}",
                fs::read_to_string(&log_path).unwrap_or_default()
            );
        }
        assert_mosquitto_loaded_config(&log_path, address);
        child
    };

    let child = start_broker();
    let mut client = connect_client(address, "revocable-site-client", username, password);
    client
        .disconnect()
        .expect("disconnect before credential removal");
    stop_broker(child);

    let status = Command::new(&mosquitto_passwd)
        .args(["-D"])
        .arg(&password_path)
        .arg(username)
        .status()
        .expect("remove revoked MQTT credential");
    assert!(
        status.success(),
        "mosquitto_passwd credential removal failed"
    );

    let child = start_broker();
    let config = MqttConfig::new(format!("mqtt://{address}"), "lab", "revoked-site-client")
        .expect("revoked credential MQTT config");
    let mut revoked_client =
        RumqttcConnection::new(Some(username.to_owned()), Some(password.to_owned()))
            .with_connect_timeout(Duration::from_millis(700));
    let error = revoked_client
        .connect(&config)
        .expect_err("removed password credential must be rejected");
    assert!(
        matches!(
            error,
            iota_mqtt::MqttConnectionError::Permanent(_)
                | iota_mqtt::MqttConnectionError::Retryable(_)
        ),
        "unexpected removed credential error: {error:?}"
    );
    stop_broker(child);
    for path in [acl_path, password_path, config_path, log_path] {
        let _ = fs::remove_file(path);
    }
}

#[test]
fn mosquitto_requires_client_certificate_and_uses_identity_acl() {
    let Some(mosquitto) = executable("mosquitto") else {
        eprintln!("skipping Mosquitto mTLS process test: mosquitto not installed");
        return;
    };
    let address = free_port();
    let fixture = |name: &str| {
        PathBuf::from(format!(
            "{}/../iota-mqtt/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
    };
    let acl_path = temp_path("mtls-acl", "conf");
    let config_path = temp_path("mtls-broker", "conf");
    let log_path = temp_path("mtls-broker", "log");
    let policy = BrokerAclPolicy {
        principals: vec![AclPrincipal::site_service("iota-test-client", "lab")],
    };
    fs::write(&acl_path, render_mosquitto_acl(&policy).expect("ACL")).expect("write ACL");
    let config = MosquittoSettings {
        listen: address,
        acl_file: acl_path.clone(),
        password_file: None,
        tls: Some(iota_broker::MosquittoTlsSettings {
            ca_file: Some(fixture("mtls-ca.pem")),
            crl_file: None,
            cert_file: fixture("mtls-server.pem"),
            key_file: fixture("mtls-server.key"),
            require_client_certificate: true,
            use_identity_as_username: true,
        }),
    };
    fs::write(
        &config_path,
        render_mosquitto_config(&config).expect("Mosquitto mTLS config"),
    )
    .expect("write Mosquitto mTLS config");
    let log = fs::File::create(&log_path).expect("create Mosquitto log");
    let child = Command::new(&mosquitto)
        .args(["-c"])
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .expect("start Mosquitto");
    if !wait_for_listener(address) {
        stop_broker(child);
        let details = fs::read_to_string(&log_path).unwrap_or_default();
        panic!("Mosquitto mTLS listener did not start at {address}: {details}");
    }
    assert_mosquitto_loaded_config(&log_path, address);

    let no_cert_config = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "mosquitto-no-client-cert",
    )
    .expect("mTLS URL")
    .with_tls_files(
        fixture("mtls-ca.pem").to_string_lossy().into_owned(),
        None,
        None,
    );
    let mut no_cert = RumqttcConnection::default().with_connect_timeout(Duration::from_millis(500));
    assert!(no_cert.connect(&no_cert_config).is_err());

    let cert_config = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "mosquitto-client-cert",
    )
    .expect("mTLS URL")
    .with_tls_files(
        fixture("mtls-ca.pem").to_string_lossy().into_owned(),
        Some(fixture("mtls-client.pem").to_string_lossy().into_owned()),
        Some(fixture("mtls-client.key").to_string_lossy().into_owned()),
    );
    let mut client = RumqttcConnection::default().with_connect_timeout(Duration::from_millis(500));
    let mut last_error = None;
    for _ in 0..40 {
        match client.connect(&cert_config) {
            Ok(()) => break,
            Err(error) => {
                last_error = Some(error);
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    assert!(
        client
            .subscribe("iota/v1/lab/+/report", IOTA_MQTT_QOS)
            .is_ok(),
        "mTLS client certificate should authenticate: {last_error:?}"
    );
    client.disconnect().expect("disconnect mTLS client");
    stop_broker(child);
    for path in [acl_path, config_path, log_path] {
        let _ = fs::remove_file(path);
    }
}

#[test]
fn mosquitto_rejects_a_client_certificate_after_crl_rotation() {
    let Some(mosquitto) = executable("mosquitto") else {
        eprintln!("skipping Mosquitto CRL process test: mosquitto not installed");
        return;
    };
    let Some(openssl) = executable("openssl") else {
        eprintln!("skipping Mosquitto CRL process test: openssl not installed");
        return;
    };

    let pki = create_temporary_pki(&openssl);
    let address = free_port();
    let acl_path = temp_path("crl-acl", "conf");
    let config_path = temp_path("crl-broker", "conf");
    let log_path = temp_path("crl-broker", "log");
    let policy = BrokerAclPolicy {
        principals: vec![AclPrincipal::site_service("iota-crl-client", "lab")],
    };
    fs::write(&acl_path, render_mosquitto_acl(&policy).expect("ACL")).expect("write ACL");
    let settings = MosquittoSettings {
        listen: address,
        acl_file: acl_path.clone(),
        password_file: None,
        tls: Some(iota_broker::MosquittoTlsSettings {
            ca_file: Some(pki.ca.clone()),
            crl_file: Some(pki.crl.clone()),
            cert_file: pki.server_cert.clone(),
            key_file: pki.server_key.clone(),
            require_client_certificate: true,
            use_identity_as_username: true,
        }),
    };
    fs::write(
        &config_path,
        render_mosquitto_config(&settings).expect("Mosquitto CRL config"),
    )
    .expect("write Mosquitto CRL config");

    let start_broker = || {
        let log = fs::File::create(&log_path).expect("create Mosquitto CRL log");
        let child = Command::new(&mosquitto)
            .args(["-c"])
            .arg(&config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .expect("start Mosquitto with CRL");
        if !wait_for_listener(address) {
            stop_broker(child);
            let details = fs::read_to_string(&log_path).unwrap_or_default();
            panic!("Mosquitto CRL listener did not start at {address}: {details}");
        }
        assert_mosquitto_loaded_config(&log_path, address);
        child
    };

    let child = start_broker();
    let client_config = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "mosquitto-crl-client",
    )
    .expect("CRL TLS URL")
    .with_tls_files(
        pki.ca.to_string_lossy().into_owned(),
        Some(pki.client_cert.to_string_lossy().into_owned()),
        Some(pki.client_key.to_string_lossy().into_owned()),
    );
    let mut client = RumqttcConnection::default().with_connect_timeout(Duration::from_millis(700));
    client
        .connect(&client_config)
        .expect("client certificate should connect before revocation");
    client
        .subscribe("iota/v1/lab/+/report", IOTA_MQTT_QOS)
        .expect("identity ACL should permit site report subscription");
    client.disconnect().expect("disconnect before CRL rotation");
    stop_broker(child);

    revoke_temporary_client(&openssl, &pki);
    issue_rotated_client(&openssl, &pki);
    let child = start_broker();
    let mut revoked_client =
        RumqttcConnection::default().with_connect_timeout(Duration::from_millis(700));
    let error = revoked_client
        .connect(&client_config)
        .expect_err("revoked client certificate must fail the TLS handshake");
    assert!(
        matches!(
            error,
            iota_mqtt::MqttConnectionError::Permanent(_)
                | iota_mqtt::MqttConnectionError::Retryable(_)
        ),
        "unexpected revoked certificate error: {error:?}"
    );
    let rotated_config = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "mosquitto-crl-client-rotated",
    )
    .expect("rotated CRL TLS URL")
    .with_tls_files(
        pki.ca.to_string_lossy().into_owned(),
        Some(pki.rotated_client_cert.to_string_lossy().into_owned()),
        Some(pki.rotated_client_key.to_string_lossy().into_owned()),
    );
    let mut rotated_client =
        RumqttcConnection::default().with_connect_timeout(Duration::from_millis(700));
    rotated_client
        .connect(&rotated_config)
        .expect("rotated client certificate should connect");
    rotated_client
        .subscribe("iota/v1/lab/+/report", IOTA_MQTT_QOS)
        .expect("rotated identity ACL should permit site report subscription");
    rotated_client
        .disconnect()
        .expect("disconnect rotated client");
    stop_broker(child);
    for path in [acl_path, config_path, log_path] {
        let _ = fs::remove_file(path);
    }
}
