//! Configuration contract tests for the `rumqttd` broker boundary.

use std::collections::HashMap;
use std::net::SocketAddr;

use iota_broker::{BrokerConfigError, BrokerSettings};
use rumqttd::TlsConfig;

#[test]
fn default_settings_map_to_one_plain_v4_listener() {
    let settings = BrokerSettings::default();
    let config = settings.to_rumqttd_config().unwrap();

    assert_eq!(config.id, 0);
    assert_eq!(config.router.max_connections, 128);
    assert_eq!(config.router.max_segment_size, 1024 * 1024);
    assert_eq!(config.router.max_segment_count, 10);
    assert!(config.v5.is_none());
    assert!(config.ws.is_none());

    let servers = config.v4.expect("v4 listener");
    let server = servers.get("iota").expect("IoTA listener name");
    assert_eq!(server.listen, SocketAddr::from(([127, 0, 0, 1], 1883)));
    assert!(server.tls.is_none());
    assert_eq!(server.connections.max_payload_size, 16 * 1024);
    assert_eq!(server.connections.max_inflight_count, 100);
    assert!(server.connections.auth.is_none());
    assert!(!server.connections.dynamic_filters);
}

#[test]
fn credentials_and_tls_are_forwarded_as_a_complete_group() {
    let mut users = HashMap::new();
    users.insert("device".to_owned(), "private-password".to_owned());
    let settings = BrokerSettings {
        id: 7,
        listen: "0.0.0.0:8883".parse().unwrap(),
        tls_ca_path: Some("/run/iota/ca.pem".into()),
        tls_cert_path: Some("/run/iota/server.pem".into()),
        tls_key_path: Some("/run/iota/server.key".into()),
        require_client_certificate: true,
        users,
        acl: None,
        max_payload_size: 4096,
        max_connections: 32,
        max_segment_size: 8192,
        max_segment_count: 3,
    };

    let config = settings.to_rumqttd_config().unwrap();
    assert_eq!(config.id, 7);
    assert_eq!(config.router.max_connections, 32);
    let server = config.v4.unwrap().remove("iota").unwrap();
    assert_eq!(server.listen, "0.0.0.0:8883".parse().unwrap());
    assert!(matches!(
        server.tls,
        Some(TlsConfig::Rustls {
            capath: Some(ca),
            certpath,
            keypath,
        }) if ca == "/run/iota/ca.pem"
            && certpath == "/run/iota/server.pem"
            && keypath == "/run/iota/server.key"
    ));
    assert_eq!(
        server.connections.auth.unwrap().get("device"),
        Some(&"private-password".to_owned())
    );
}

#[test]
fn client_certificate_authentication_requires_a_ca() {
    let settings = BrokerSettings {
        tls_cert_path: Some("server.pem".into()),
        tls_key_path: Some("server.key".into()),
        require_client_certificate: true,
        ..BrokerSettings::default()
    };
    assert_eq!(
        settings.validate(),
        Err(BrokerConfigError::ClientCertificateRequiresCa)
    );
}

#[test]
fn zero_resource_limits_are_rejected_before_third_party_config_creation() {
    for field in [
        "max_payload_size",
        "max_connections",
        "max_segment_size",
        "max_segment_count",
    ] {
        let mut settings = BrokerSettings::default();
        match field {
            "max_payload_size" => settings.max_payload_size = 0,
            "max_connections" => settings.max_connections = 0,
            "max_segment_size" => settings.max_segment_size = 0,
            "max_segment_count" => settings.max_segment_count = 0,
            _ => unreachable!(),
        }
        assert_eq!(
            settings.validate(),
            Err(BrokerConfigError::NonPositive(field))
        );
    }
}

#[test]
fn tls_paths_and_credentials_have_all_or_none_invariants() {
    let settings = BrokerSettings {
        tls_cert_path: Some("server.pem".into()),
        ..BrokerSettings::default()
    };
    assert_eq!(settings.validate(), Err(BrokerConfigError::IncompleteTls));

    let settings = BrokerSettings {
        tls_ca_path: Some("ca.pem".into()),
        tls_key_path: Some("server.key".into()),
        ..BrokerSettings::default()
    };
    assert_eq!(settings.validate(), Err(BrokerConfigError::IncompleteTls));

    let mut settings = BrokerSettings::default();
    settings.users.insert("device".into(), String::new());
    assert_eq!(settings.validate(), Err(BrokerConfigError::EmptyCredential));
}

#[test]
fn settings_debug_redacts_usernames_and_passwords() {
    let mut settings = BrokerSettings::default();
    settings
        .users
        .insert("device-user".into(), "private-password".into());
    let debug = format!("{settings:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("device-user"));
    assert!(!debug.contains("private-password"));
}
