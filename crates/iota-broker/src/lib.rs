//! Thin configuration and lifecycle boundary around the mature `rumqttd` broker.
//!
//! IoTA does not reimplement MQTT packet routing. This crate turns an explicit
//! deployment configuration into `rumqttd::Config` and starts the broker in a
//! caller-owned thread. Device authorization remains an operational ACL and an
//! IoTA adapter concern.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::thread::{self, JoinHandle};

use rumqttd::{Broker, Config, ConnectionSettings, RouterConfig, ServerSettings, TlsConfig};
use thiserror::Error;

mod acl;
mod audit;
mod deploy;
mod mosquitto;

pub use acl::{
    AclPrincipal, AclPrincipalKind, BrokerAclError, BrokerAclPolicy, render_mosquitto_acl,
};
pub use audit::{
    CREDENTIAL_AUDIT_SCHEMA_VERSION, CredentialAuditAction, CredentialAuditError,
    CredentialAuditLog, CredentialAuditLogError, CredentialAuditRecord, CredentialAuditResult,
};
pub use deploy::{
    MosquittoDeployer, MosquittoDeploymentError, MosquittoDeploymentStatus, install_mosquitto_acl,
};
pub use mosquitto::{
    MosquittoConfigError, MosquittoSettings, MosquittoTlsSettings, render_mosquitto_config,
};

/// Broker configuration owned by the IoTA deployment layer.
#[derive(Clone, Eq, PartialEq)]
pub struct BrokerSettings {
    /// Broker node identifier.
    pub id: usize,
    /// Plain MQTT listener address.
    pub listen: SocketAddr,
    /// Optional TLS certificate authority bundle.
    pub tls_ca_path: Option<String>,
    /// TLS server certificate path.
    pub tls_cert_path: Option<String>,
    /// TLS server private key path.
    pub tls_key_path: Option<String>,
    /// Require every TLS client to present a certificate signed by `tls_ca_path`.
    pub require_client_certificate: bool,
    /// Static username/password pairs. Secrets must come from private runtime
    /// configuration and must never be committed to the repository.
    pub users: HashMap<String, String>,
    /// Optional per-principal topic ACL policy.
    ///
    /// `rumqttd` 0.20 exposes connection authentication but no general
    /// per-user topic authorization hook. The policy is therefore rendered
    /// for an external ACL-capable broker and is rejected by
    /// [`BrokerSettings::to_rumqttd_config`] instead of being silently
    /// ignored.
    pub acl: Option<BrokerAclPolicy>,
    /// Maximum accepted MQTT payload size.
    pub max_payload_size: usize,
    /// Maximum concurrent Broker connections.
    pub max_connections: usize,
    /// In-memory commit-log segment size.
    pub max_segment_size: usize,
    /// Number of retained commit-log segments.
    pub max_segment_count: usize,
}

impl fmt::Debug for BrokerSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BrokerSettings")
            .field("id", &self.id)
            .field("listen", &self.listen)
            .field("tls_ca_path", &self.tls_ca_path)
            .field("tls_cert_path", &self.tls_cert_path)
            .field("tls_key_path", &self.tls_key_path)
            .field(
                "users",
                &if self.users.is_empty() {
                    None::<&str>
                } else {
                    Some("<redacted>")
                },
            )
            .field("max_payload_size", &self.max_payload_size)
            .field("max_connections", &self.max_connections)
            .field("max_segment_size", &self.max_segment_size)
            .field("max_segment_count", &self.max_segment_count)
            .finish()
    }
}

impl Default for BrokerSettings {
    fn default() -> Self {
        Self {
            id: 0,
            listen: SocketAddr::from(([127, 0, 0, 1], 1883)),
            tls_ca_path: None,
            tls_cert_path: None,
            tls_key_path: None,
            require_client_certificate: false,
            users: HashMap::new(),
            acl: None,
            max_payload_size: 16 * 1024,
            max_connections: 128,
            max_segment_size: 1024 * 1024,
            max_segment_count: 10,
        }
    }
}

/// Errors raised while validating Broker deployment settings.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BrokerConfigError {
    /// A numeric resource limit is zero.
    #[error("broker resource limit must be positive: {0}")]
    NonPositive(&'static str),
    /// TLS configuration has only a subset of its required paths.
    #[error("TLS requires ca, certificate and private key paths together")]
    IncompleteTls,
    /// Client certificate authentication needs a trusted client CA bundle.
    #[error("client certificate authentication requires a TLS CA path")]
    ClientCertificateRequiresCa,
    /// A static credential has an empty username or password.
    #[error("broker credentials must not contain empty usernames or passwords")]
    EmptyCredential,
    /// `rumqttd` cannot enforce the supplied per-topic ACL policy.
    #[error("rumqttd cannot enforce per-user topic ACL; use an ACL-capable external broker")]
    AclRequiresExternalBroker,
    /// A non-loopback listener must protect credentials and topic traffic with TLS.
    #[error("non-loopback MQTT listeners require TLS")]
    PlaintextListenerRequiresTls,
}

impl BrokerSettings {
    /// Validates resource and TLS settings before constructing `rumqttd` data.
    pub fn validate(&self) -> Result<(), BrokerConfigError> {
        for (name, value) in [
            ("max_payload_size", self.max_payload_size),
            ("max_connections", self.max_connections),
            ("max_segment_size", self.max_segment_size),
            ("max_segment_count", self.max_segment_count),
        ] {
            if value == 0 {
                return Err(BrokerConfigError::NonPositive(name));
            }
        }
        if self.tls_cert_path.is_some() != self.tls_key_path.is_some() {
            return Err(BrokerConfigError::IncompleteTls);
        }
        if self.tls_ca_path.is_some()
            && (self.tls_cert_path.is_none() || self.tls_key_path.is_none())
        {
            return Err(BrokerConfigError::IncompleteTls);
        }
        if self.require_client_certificate && self.tls_ca_path.is_none() {
            return Err(BrokerConfigError::ClientCertificateRequiresCa);
        }
        if self
            .users
            .iter()
            .any(|(user, password)| user.is_empty() || password.is_empty())
        {
            return Err(BrokerConfigError::EmptyCredential);
        }
        if !self.listen.ip().is_loopback()
            && self.tls_ca_path.is_none()
            && self.tls_cert_path.is_none()
            && self.tls_key_path.is_none()
        {
            return Err(BrokerConfigError::PlaintextListenerRequiresTls);
        }
        Ok(())
    }

    /// Converts the IoTA settings into the third-party Broker configuration.
    pub fn to_rumqttd_config(&self) -> Result<Config, BrokerConfigError> {
        self.validate()?;
        if self.acl.is_some() {
            return Err(BrokerConfigError::AclRequiresExternalBroker);
        }
        let tls = match (&self.tls_ca_path, &self.tls_cert_path, &self.tls_key_path) {
            (Some(ca), Some(cert), Some(key)) => Some(TlsConfig::Rustls {
                capath: self.require_client_certificate.then(|| ca.clone()),
                certpath: cert.clone(),
                keypath: key.clone(),
            }),
            (None, Some(cert), Some(key)) => Some(TlsConfig::Rustls {
                capath: None,
                certpath: cert.clone(),
                keypath: key.clone(),
            }),
            (None, None, None) => None,
            _ => return Err(BrokerConfigError::IncompleteTls),
        };
        let mut v4 = HashMap::new();
        v4.insert(
            "iota".to_owned(),
            ServerSettings {
                name: "iota-mqtt".to_owned(),
                listen: self.listen,
                tls,
                next_connection_delay_ms: 10,
                connections: ConnectionSettings {
                    connection_timeout_ms: 60_000,
                    max_payload_size: self.max_payload_size,
                    max_inflight_count: 100,
                    auth: (!self.users.is_empty()).then(|| self.users.clone()),
                    external_auth: None,
                    dynamic_filters: false,
                },
            },
        );
        Ok(Config {
            id: self.id,
            router: RouterConfig {
                max_connections: self.max_connections,
                max_outgoing_packet_count: 200,
                max_segment_size: self.max_segment_size,
                max_segment_count: self.max_segment_count,
                custom_segment: None,
                initialized_filters: None,
                shared_subscriptions_strategy: Default::default(),
            },
            v4: Some(v4),
            v5: None,
            ws: None,
            cluster: None,
            console: None,
            bridge: None,
            prometheus: None,
            metrics: None,
        })
    }
}

/// Starts `rumqttd` on a caller-owned background thread.
pub fn spawn_broker(
    settings: BrokerSettings,
) -> Result<JoinHandle<Result<(), String>>, BrokerConfigError> {
    let config = settings.to_rumqttd_config()?;
    Ok(thread::Builder::new()
        .name("iota-rumqttd".to_owned())
        .spawn(move || {
            let mut broker = Broker::new(config);
            broker.start().map_err(|error| error.to_string())
        })
        .expect("thread creation should be available"))
}
