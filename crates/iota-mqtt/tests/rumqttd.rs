//! Local integration proof for the `rumqttd` and `rumqttc` third-party boundary.

use std::thread;
use std::time::Duration;
use std::{fs, net::TcpListener};

use iota_broker::{BrokerSettings, spawn_broker};
use iota_mqtt::{
    IOTA_MQTT_QOS, MqttConfig, MqttConnection, MqttMessage, MqttQos, RumqttcConnection,
};

#[test]
fn rumqttc_round_trips_a_qos_one_message_through_rumqttd() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve a local test port");
    let address = listener.local_addr().expect("read the reserved port");
    drop(listener);

    let broker = spawn_broker(BrokerSettings {
        listen: address,
        ..BrokerSettings::default()
    })
    .expect("construct the embedded broker");

    let config =
        MqttConfig::new(format!("mqtt://{}", address), "lab", "integration-client").unwrap();
    let mut connection = None;
    let mut last_error = None;
    for _ in 0..40 {
        let mut candidate = RumqttcConnection::default()
            .with_connect_timeout(Duration::from_millis(250))
            .with_receive_timeout(Duration::from_millis(100));
        match candidate.connect(&config) {
            Ok(()) => {
                connection = Some(candidate);
                break;
            }
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_millis(25));
    }
    let mut connection = connection.unwrap_or_else(|| {
        panic!("rumqttd should accept a local MQTT client, last error: {last_error:?}")
    });

    connection
        .subscribe("iota/v1/lab/+/manifest", IOTA_MQTT_QOS)
        .unwrap();
    connection
        .publish(
            "iota/v1/lab/fan-01/manifest",
            br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"}}}"#,
            IOTA_MQTT_QOS,
        )
        .unwrap();

    let mut received = None;
    for _ in 0..20 {
        if let Some(message) = connection.receive().unwrap() {
            received = Some(message);
            break;
        }
    }
    let MqttMessage {
        topic,
        payload,
        retained,
        qos,
    } = received.expect("the broker should route the published message");
    assert_eq!(topic, "iota/v1/lab/fan-01/manifest");
    assert_eq!(
        payload,
        br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"}}}"#
    );
    assert!(!retained);
    assert_eq!(qos, MqttQos::AtLeastOnce);

    connection.disconnect().unwrap();
    drop(broker);
}

#[test]
fn rumqttc_verifies_a_rumqttd_tls_server_certificate_by_hostname() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve a local TLS test port");
    let address = listener.local_addr().expect("read the reserved TLS port");
    drop(listener);

    let fixture = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let broker = spawn_broker(BrokerSettings {
        listen: address,
        tls_ca_path: Some(fixture("mtls-ca.pem")),
        tls_cert_path: Some(fixture("mtls-server.pem")),
        tls_key_path: Some(fixture("mtls-server.key")),
        require_client_certificate: true,
        ..BrokerSettings::default()
    })
    .expect("construct the TLS broker");

    let config = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "tls-integration-client",
    )
    .expect("TLS URL is structurally valid")
    .with_tls_files(
        fixture("mtls-ca.pem"),
        Some(fixture("mtls-client.pem")),
        Some(fixture("mtls-client.key")),
    );
    let mut connection = RumqttcConnection::default()
        .with_connect_timeout(Duration::from_millis(500))
        .with_receive_timeout(Duration::from_millis(50));
    let mut last_error = None;
    let mut connected = false;
    for _ in 0..40 {
        match connection.connect(&config) {
            Ok(()) => {
                connected = true;
                break;
            }
            Err(error) => {
                last_error = Some(error);
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    assert!(
        connected,
        "TLS client could not complete a verified handshake: {last_error:?}"
    );
    connection.disconnect().unwrap();
    drop(broker);
}

#[test]
fn rumqttc_rejects_a_tls_server_when_hostname_does_not_match_certificate() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve a local TLS test port");
    let address = listener.local_addr().expect("read the reserved TLS port");
    drop(listener);

    let fixture = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let broker = spawn_broker(BrokerSettings {
        listen: address,
        tls_ca_path: Some(fixture("mtls-ca.pem")),
        tls_cert_path: Some(fixture("mtls-server.pem")),
        tls_key_path: Some(fixture("mtls-server.key")),
        require_client_certificate: true,
        ..BrokerSettings::default()
    })
    .expect("construct the TLS broker");

    let config = MqttConfig::new(
        format!("mqtts://127.0.0.1:{}", address.port()),
        "lab",
        "tls-hostname-mismatch",
    )
    .expect("TLS URL is structurally valid")
    .with_tls_files(
        fixture("mtls-ca.pem"),
        Some(fixture("mtls-client.pem")),
        Some(fixture("mtls-client.key")),
    );
    let mut connection =
        RumqttcConnection::default().with_connect_timeout(Duration::from_millis(500));
    let error = connection
        .connect(&config)
        .expect_err("hostname mismatch must reject the TLS handshake");
    assert!(
        matches!(
            error,
            iota_mqtt::MqttConnectionError::Permanent(_)
                | iota_mqtt::MqttConnectionError::Retryable(_)
        ),
        "TLS hostname mismatch should fail with a connection error"
    );
    drop(broker);
}

#[test]
fn rumqttc_reloads_tls_ca_files_after_disconnect_before_reconnect() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve a local TLS test port");
    let address = listener.local_addr().expect("read the reserved TLS port");
    drop(listener);

    let fixture = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let ca_path = std::env::temp_dir().join(format!(
        "iota-mqtt-tls-ca-{}-{}.pem",
        std::process::id(),
        address.port()
    ));
    fs::copy(fixture("mtls-ca.pem"), &ca_path).expect("copy test CA to a private temp path");
    let broker = spawn_broker(BrokerSettings {
        listen: address,
        tls_ca_path: Some(fixture("mtls-ca.pem")),
        tls_cert_path: Some(fixture("mtls-server.pem")),
        tls_key_path: Some(fixture("mtls-server.key")),
        require_client_certificate: true,
        ..BrokerSettings::default()
    })
    .expect("construct the TLS broker");

    let config = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "tls-reload-client",
    )
    .expect("TLS URL is structurally valid")
    .with_tls_files(
        ca_path.to_string_lossy().into_owned(),
        Some(fixture("mtls-client.pem")),
        Some(fixture("mtls-client.key")),
    );
    let mut connection =
        RumqttcConnection::default().with_connect_timeout(Duration::from_millis(500));
    let mut connected = false;
    let mut last_error = None;
    for _ in 0..40 {
        match connection.connect(&config) {
            Ok(()) => {
                connected = true;
                break;
            }
            Err(error) => {
                last_error = Some(error);
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    assert!(connected, "initial TLS handshake failed: {last_error:?}");
    connection
        .disconnect()
        .expect("disconnect before rotating CA");
    fs::write(&ca_path, b"rotated CA is intentionally invalid").expect("rotate test CA");
    let error = connection
        .connect(&config)
        .expect_err("reconnect must reload the rotated CA file");
    assert!(matches!(
        error,
        iota_mqtt::MqttConnectionError::Retryable(_) | iota_mqtt::MqttConnectionError::Permanent(_)
    ));
    fs::remove_file(ca_path).expect("remove private test CA");
    drop(broker);
}

#[test]
fn rumqttd_requires_a_client_certificate_when_mtls_is_enabled() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve a local TLS port");
    let address = listener.local_addr().expect("read the TLS port");
    drop(listener);
    let fixture = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let broker = spawn_broker(BrokerSettings {
        listen: address,
        tls_ca_path: Some(fixture("mtls-ca.pem")),
        tls_cert_path: Some(fixture("mtls-server.pem")),
        tls_key_path: Some(fixture("mtls-server.key")),
        require_client_certificate: true,
        ..BrokerSettings::default()
    })
    .expect("construct the mTLS broker");

    let ca = fixture("mtls-ca.pem");
    let config_without_client_cert = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "mtls-without-client-cert",
    )
    .expect("TLS URL")
    .with_tls_files(ca.clone(), None, None);
    let mut without_client_cert =
        RumqttcConnection::default().with_connect_timeout(Duration::from_millis(500));
    assert!(
        without_client_cert
            .connect(&config_without_client_cert)
            .is_err()
    );

    let config_with_client_cert = MqttConfig::new(
        format!("mqtts://localhost:{}", address.port()),
        "lab",
        "mtls-with-client-cert",
    )
    .expect("TLS URL")
    .with_tls_files(
        ca,
        Some(fixture("mtls-client.pem")),
        Some(fixture("mtls-client.key")),
    );
    let mut with_client_cert =
        RumqttcConnection::default().with_connect_timeout(Duration::from_millis(500));
    let mut last_error = None;
    for _ in 0..40 {
        match with_client_cert.connect(&config_with_client_cert) {
            Ok(()) => break,
            Err(error) => {
                last_error = Some(error);
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    assert!(
        with_client_cert.disconnect().is_ok(),
        "client certificate should complete mTLS handshake: {last_error:?}"
    );
    drop(broker);
}
