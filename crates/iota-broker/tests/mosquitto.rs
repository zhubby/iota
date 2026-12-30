//! Contract tests for external Mosquitto configuration rendering.

use std::{net::SocketAddr, path::PathBuf};

use iota_broker::{
    MosquittoConfigError, MosquittoSettings, MosquittoTlsSettings, render_mosquitto_config,
};

fn settings() -> MosquittoSettings {
    MosquittoSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 18883)),
        acl_file: PathBuf::from("/run/iota/mosquitto.acl"),
        password_file: Some(PathBuf::from("/run/iota/mosquitto.passwd")),
        tls: Some(MosquittoTlsSettings {
            ca_file: Some(PathBuf::from("/run/iota/ca.pem")),
            crl_file: Some(PathBuf::from("/run/iota/client-crl.pem")),
            cert_file: PathBuf::from("/run/iota/server.pem"),
            key_file: PathBuf::from("/run/iota/server.key"),
            require_client_certificate: true,
            use_identity_as_username: true,
        }),
    }
}

#[test]
fn renders_acl_password_and_mtls_directives_without_secrets() {
    let rendered = render_mosquitto_config(&settings()).expect("render config");
    assert!(rendered.contains("per_listener_settings true"));
    assert!(rendered.contains("listener 18883 127.0.0.1"));
    assert!(rendered.contains("allow_anonymous false"));
    assert!(rendered.contains("acl_file /run/iota/mosquitto.acl"));
    assert!(rendered.contains("password_file /run/iota/mosquitto.passwd"));
    assert!(rendered.contains("cafile /run/iota/ca.pem"));
    assert!(rendered.contains("require_certificate true"));
    assert!(rendered.contains("use_identity_as_username true"));
    assert!(rendered.contains("crlfile /run/iota/client-crl.pem"));
    assert!(!rendered.contains("private-password"));
    assert!(!rendered.contains("super-secret"));
}

#[test]
fn rejects_plaintext_non_loopback_listener() {
    let mut plain_listener = settings();
    plain_listener.listen = SocketAddr::from(([0, 0, 0, 0], 18883));
    plain_listener.tls = None;
    assert_eq!(
        render_mosquitto_config(&plain_listener),
        Err(MosquittoConfigError::PlaintextListenerRequiresTls)
    );
}

#[test]
fn requires_ca_for_mtls_and_rejects_path_injection() {
    let mut mtls = settings();
    mtls.tls.as_mut().expect("TLS").ca_file = None;
    assert_eq!(
        render_mosquitto_config(&mtls),
        Err(MosquittoConfigError::MissingClientCa)
    );

    let mut injected = settings();
    injected.acl_file = PathBuf::from("/run/iota/acl\nallow_anonymous true");
    assert_eq!(
        render_mosquitto_config(&injected),
        Err(MosquittoConfigError::UnsafePath { field: "acl_file" })
    );
}

#[test]
fn rejects_crl_without_client_certificate_authentication() {
    let mut settings = settings();
    let tls = settings.tls.as_mut().expect("TLS");
    tls.require_client_certificate = false;
    assert_eq!(
        render_mosquitto_config(&settings),
        Err(MosquittoConfigError::CrlRequiresClientCertificate)
    );
}
