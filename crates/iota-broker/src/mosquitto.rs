//! Configuration rendering for an external Mosquitto Broker.
//!
//! The embedded `rumqttd` Broker cannot enforce general per-user topic ACLs.
//! This module renders a small, explicit Mosquitto configuration that consumes
//! the ACL artifact produced by [`crate::render_mosquitto_acl`]. It does not
//! start a Broker or create password files. Those operations remain owned by
//! the deployment supervisor so secrets never enter the IoTA process config.

use std::{net::SocketAddr, path::PathBuf};

use thiserror::Error;

/// TLS material for an external Mosquitto listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MosquittoTlsSettings {
    /// CA bundle used to authenticate clients when mTLS is required.
    pub ca_file: Option<PathBuf>,
    /// Optional PEM certificate revocation list used to reject revoked client
    /// certificates. The deployment supervisor owns generating and rotating it.
    pub crl_file: Option<PathBuf>,
    /// Server certificate chain.
    pub cert_file: PathBuf,
    /// Server private key.
    pub key_file: PathBuf,
    /// Whether a client certificate is required during the TLS handshake.
    pub require_client_certificate: bool,
    /// Whether the client certificate identity is used as the MQTT username.
    pub use_identity_as_username: bool,
}

/// Deployment settings for an external Mosquitto listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MosquittoSettings {
    /// Listener address exposed by Mosquitto.
    pub listen: SocketAddr,
    /// ACL artifact rendered by [`crate::render_mosquitto_acl`].
    pub acl_file: PathBuf,
    /// Optional Mosquitto password file. The file is created and rotated by a
    /// deployment supervisor, never by this crate.
    pub password_file: Option<PathBuf>,
    /// Optional TLS listener settings. An external listener may be plain only
    /// on loopback, where credentials cannot leave the host network boundary.
    pub tls: Option<MosquittoTlsSettings>,
}

/// Validation failures for an external Mosquitto configuration.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum MosquittoConfigError {
    /// A required path or listener field is empty.
    #[error("Mosquitto {field} must not be empty")]
    EmptyField {
        /// Name of the invalid field.
        field: &'static str,
    },
    /// A path contains control characters that could inject config directives.
    #[error("Mosquitto {field} contains a newline or carriage return")]
    UnsafePath {
        /// Name of the invalid field.
        field: &'static str,
    },
    /// TLS paths were supplied as an incomplete group.
    #[error("Mosquitto TLS requires ca_file, cert_file and key_file together")]
    IncompleteTls,
    /// mTLS cannot be enabled without a client CA.
    #[error("Mosquitto mTLS requires ca_file")]
    MissingClientCa,
    /// A certificate revocation list only has meaning for client certificate
    /// authentication. Rejecting this combination prevents a configured CRL
    /// from being mistaken for an active revocation policy.
    #[error("Mosquitto crl_file requires client certificate authentication")]
    CrlRequiresClientCertificate,
    /// A non-loopback listener must be protected by TLS.
    #[error("non-loopback Mosquitto listeners require TLS")]
    PlaintextListenerRequiresTls,
}

fn validate_path(field: &'static str, path: &std::path::Path) -> Result<(), MosquittoConfigError> {
    if path.as_os_str().is_empty() {
        return Err(MosquittoConfigError::EmptyField { field });
    }
    let value = path.to_string_lossy();
    if value.contains(['\n', '\r']) {
        return Err(MosquittoConfigError::UnsafePath { field });
    }
    Ok(())
}

impl MosquittoSettings {
    /// Validates an external Broker configuration before rendering it.
    pub fn validate(&self) -> Result<(), MosquittoConfigError> {
        validate_path("acl_file", &self.acl_file)?;
        if let Some(password_file) = &self.password_file {
            validate_path("password_file", password_file)?;
        }
        if !self.listen.ip().is_loopback() && self.tls.is_none() {
            return Err(MosquittoConfigError::PlaintextListenerRequiresTls);
        }
        if let Some(tls) = &self.tls {
            validate_path("tls.cert_file", &tls.cert_file)?;
            validate_path("tls.key_file", &tls.key_file)?;
            if tls.require_client_certificate && tls.ca_file.is_none() {
                return Err(MosquittoConfigError::MissingClientCa);
            }
            if tls.crl_file.is_some() && !tls.require_client_certificate {
                return Err(MosquittoConfigError::CrlRequiresClientCertificate);
            }
            if let Some(ca_file) = &tls.ca_file {
                validate_path("tls.ca_file", ca_file)?;
            }
            if let Some(crl_file) = &tls.crl_file {
                validate_path("tls.crl_file", crl_file)?;
            }
        }
        Ok(())
    }
}

/// Renders a complete Mosquitto configuration for one external listener.
///
/// `allow_anonymous false` is unconditional. The ACL file is always included,
/// while a password file and TLS settings are included only when configured.
/// The result contains no password or private key material, only deployment
/// paths supplied by the caller.
pub fn render_mosquitto_config(
    settings: &MosquittoSettings,
) -> Result<String, MosquittoConfigError> {
    settings.validate()?;
    let mut output =
        String::from("# Generated by IoTA. Do not edit.\nper_listener_settings true\n");
    output.push_str(&format!(
        "listener {} {}\n",
        settings.listen.port(),
        settings.listen.ip()
    ));
    output.push_str("allow_anonymous false\n");
    output.push_str("acl_file ");
    output.push_str(&settings.acl_file.to_string_lossy());
    output.push('\n');
    if let Some(password_file) = &settings.password_file {
        output.push_str("password_file ");
        output.push_str(&password_file.to_string_lossy());
        output.push('\n');
    }
    if let Some(tls) = &settings.tls {
        if let Some(ca_file) = &tls.ca_file {
            output.push_str("cafile ");
            output.push_str(&ca_file.to_string_lossy());
            output.push('\n');
        }
        if let Some(crl_file) = &tls.crl_file {
            output.push_str("crlfile ");
            output.push_str(&crl_file.to_string_lossy());
            output.push('\n');
        }
        output.push_str("certfile ");
        output.push_str(&tls.cert_file.to_string_lossy());
        output.push('\n');
        output.push_str("keyfile ");
        output.push_str(&tls.key_file.to_string_lossy());
        output.push('\n');
        if tls.require_client_certificate {
            output.push_str("require_certificate true\n");
            if tls.use_identity_as_username {
                output.push_str("use_identity_as_username true\n");
            }
        }
    }
    Ok(output)
}
