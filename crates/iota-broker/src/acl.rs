//! Declarative topic permissions for a Broker that supports MQTT ACL files.
//!
//! `rumqttd` 0.20 provides connection authentication, but it does not expose a
//! general per-user topic ACL hook.  IoTA therefore keeps the topic policy
//! transport independent and can render it for an external Broker such as
//! Mosquitto.  The embedded `rumqttd` path must not be described as enforcing
//! this policy.

use std::collections::BTreeSet;

use thiserror::Error;

/// The role of one authenticated MQTT principal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AclPrincipalKind {
    /// The site process consumes all device uplinks and sends commands.
    SiteService,
    /// A device publishes only its own uplinks and consumes its own commands.
    Device,
}

/// One authenticated principal in an IoTA topic policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AclPrincipal {
    /// Broker username. Passwords are intentionally absent from this model.
    pub username: String,
    /// IoTA site namespace owned by the principal.
    pub site_id: String,
    /// Device identity for a device principal.
    pub device_id: Option<String>,
    /// Permission role.
    pub kind: AclPrincipalKind,
}

impl AclPrincipal {
    /// Creates the site service principal for one site.
    #[must_use]
    pub fn site_service(username: impl Into<String>, site_id: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            site_id: site_id.into(),
            device_id: None,
            kind: AclPrincipalKind::SiteService,
        }
    }

    /// Creates a device principal for one stable device identity.
    #[must_use]
    pub fn device(
        username: impl Into<String>,
        site_id: impl Into<String>,
        device_id: impl Into<String>,
    ) -> Self {
        Self {
            username: username.into(),
            site_id: site_id.into(),
            device_id: Some(device_id.into()),
            kind: AclPrincipalKind::Device,
        }
    }
}

/// A complete per-user topic policy for one or more IoTA sites.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BrokerAclPolicy {
    /// Authenticated principals. A missing principal is denied by the target
    /// Broker when anonymous access is disabled.
    pub principals: Vec<AclPrincipal>,
}

/// Errors found before an ACL file is rendered.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum BrokerAclError {
    /// A principal field is empty or violates the IoTA identifier grammar.
    #[error("invalid ACL {field} {value:?}")]
    InvalidIdentifier {
        /// Field that failed validation.
        field: &'static str,
        /// Invalid value.
        value: String,
    },
    /// A username appeared more than once and could receive ambiguous rights.
    #[error("duplicate ACL username {0:?}")]
    DuplicateUsername(String),
    /// A device principal has no device identity.
    #[error("device ACL principal must include device_id")]
    MissingDeviceId,
    /// A site principal incorrectly included a device identity.
    #[error("site service ACL principal must not include device_id")]
    UnexpectedDeviceId,
}

fn valid_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 48
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
        })
}

fn validate_policy(policy: &BrokerAclPolicy) -> Result<(), BrokerAclError> {
    let mut usernames = BTreeSet::new();
    for principal in &policy.principals {
        if !valid_identifier(&principal.username) {
            return Err(BrokerAclError::InvalidIdentifier {
                field: "username",
                value: principal.username.clone(),
            });
        }
        if !valid_identifier(&principal.site_id) {
            return Err(BrokerAclError::InvalidIdentifier {
                field: "site_id",
                value: principal.site_id.clone(),
            });
        }
        if !usernames.insert(principal.username.clone()) {
            return Err(BrokerAclError::DuplicateUsername(
                principal.username.clone(),
            ));
        }
        match principal.kind {
            AclPrincipalKind::SiteService => {
                if principal.device_id.is_some() {
                    return Err(BrokerAclError::UnexpectedDeviceId);
                }
            }
            AclPrincipalKind::Device => {
                let Some(device_id) = principal.device_id.as_deref() else {
                    return Err(BrokerAclError::MissingDeviceId);
                };
                if !valid_identifier(device_id) {
                    return Err(BrokerAclError::InvalidIdentifier {
                        field: "device_id",
                        value: device_id.to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Renders a Mosquitto-compatible ACL file.
///
/// The output contains only usernames and topic permissions. Password hashes,
/// TLS settings and the `allow_anonymous false` Broker setting remain owned by
/// the deployment system. MQTT ACL files deny topics that have no matching
/// `read` or `write` rule, so no wildcard catch-all is emitted.
pub fn render_mosquitto_acl(policy: &BrokerAclPolicy) -> Result<String, BrokerAclError> {
    validate_policy(policy)?;
    let mut output = String::from(
        "# Generated by IoTA. Keep allow_anonymous false and configure password_file separately.\n",
    );
    for principal in &policy.principals {
        output.push_str("\nuser ");
        output.push_str(&principal.username);
        output.push('\n');
        match principal.kind {
            AclPrincipalKind::SiteService => {
                let prefix = format!("iota/v1/{}/", principal.site_id);
                output.push_str("topic read ");
                output.push_str(&prefix);
                output.push_str("+/manifest\n");
                for kind in ["availability", "report", "ack"] {
                    output.push_str("topic read ");
                    output.push_str(&prefix);
                    output.push_str("+/");
                    output.push_str(kind);
                    output.push('\n');
                }
                output.push_str("topic write ");
                output.push_str(&prefix);
                output.push_str("+/command\n");
            }
            AclPrincipalKind::Device => {
                let device_id = principal
                    .device_id
                    .as_deref()
                    .expect("validated device ACL principal has device_id");
                let prefix = format!("iota/v1/{}/{}/", principal.site_id, device_id);
                for kind in ["manifest", "availability", "report", "ack"] {
                    output.push_str("topic write ");
                    output.push_str(&prefix);
                    output.push_str(kind);
                    output.push('\n');
                }
                output.push_str("topic read ");
                output.push_str(&prefix);
                output.push_str("command\n");
            }
        }
    }
    Ok(output)
}
