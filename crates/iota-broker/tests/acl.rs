//! Contract tests for the external Broker ACL renderer.

use iota_broker::{
    AclPrincipal, BrokerAclError, BrokerAclPolicy, MosquittoConfigError, MosquittoSettings,
    MosquittoTlsSettings, render_mosquitto_acl, render_mosquitto_config,
};
use std::{net::SocketAddr, path::PathBuf};

#[test]
fn renders_site_and_device_permissions_without_a_wildcard_grant() {
    let policy = BrokerAclPolicy {
        principals: vec![
            AclPrincipal::site_service("site-service", "lab"),
            AclPrincipal::device("fan-01-user", "lab", "fan-01"),
        ],
    };
    let acl = render_mosquitto_acl(&policy).expect("render ACL");
    assert!(acl.contains("user site-service\ntopic read iota/v1/lab/+/manifest"));
    assert!(acl.contains("topic write iota/v1/lab/+/command"));
    assert!(acl.contains("user fan-01-user\ntopic write iota/v1/lab/fan-01/manifest"));
    assert!(acl.contains("topic read iota/v1/lab/fan-01/command"));
    assert!(!acl.contains("topic readwrite iota/v1/#"));
    assert!(!acl.contains("topic write iota/v1/+/+/command"));
}

#[test]
fn rejects_duplicate_usernames_and_invalid_device_principals() {
    let duplicate = BrokerAclPolicy {
        principals: vec![
            AclPrincipal::site_service("same", "lab"),
            AclPrincipal::device("same", "lab", "fan-01"),
        ],
    };
    assert_eq!(
        render_mosquitto_acl(&duplicate),
        Err(BrokerAclError::DuplicateUsername("same".into()))
    );

    let invalid = BrokerAclPolicy {
        principals: vec![AclPrincipal::device("device", "lab", "Fan-01")],
    };
    assert!(matches!(
        render_mosquitto_acl(&invalid),
        Err(BrokerAclError::InvalidIdentifier {
            field: "device_id",
            ..
        })
    ));
}

#[test]
fn renders_external_mosquitto_tls_acl_configuration() {
    let config = render_mosquitto_config(&MosquittoSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 8883)),
        acl_file: PathBuf::from("/run/iota/acl"),
        password_file: Some(PathBuf::from("/run/iota/passwords")),
        tls: Some(MosquittoTlsSettings {
            ca_file: Some(PathBuf::from("/run/iota/client-ca.pem")),
            crl_file: Some(PathBuf::from("/run/iota/client-crl.pem")),
            cert_file: PathBuf::from("/run/iota/server.pem"),
            key_file: PathBuf::from("/run/iota/server.key"),
            require_client_certificate: true,
            use_identity_as_username: true,
        }),
    })
    .expect("render Mosquitto config");
    assert!(config.contains("allow_anonymous false"));
    assert!(config.contains("require_certificate true"));
    assert!(config.contains("use_identity_as_username true"));
    assert!(config.contains("crlfile /run/iota/client-crl.pem"));
    assert!(config.contains("acl_file /run/iota/acl"));
    assert!(config.contains("password_file /run/iota/passwords"));
}

#[test]
fn external_mosquitto_mtls_requires_a_client_ca() {
    let error = render_mosquitto_config(&MosquittoSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 8883)),
        acl_file: PathBuf::from("acl"),
        password_file: None,
        tls: Some(MosquittoTlsSettings {
            ca_file: None,
            crl_file: None,
            cert_file: PathBuf::from("server.pem"),
            key_file: PathBuf::from("server.key"),
            require_client_certificate: true,
            use_identity_as_username: true,
        }),
    })
    .expect_err("mTLS requires a CA");
    assert_eq!(error, MosquittoConfigError::MissingClientCa);
}
