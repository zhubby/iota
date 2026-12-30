//! Site-level process assembly for IoTA.
//!
//! This crate owns deployment concerns such as layered configuration, opening
//! the site's SQLite store, starting the optional embedded broker, binding HTTP,
//! and coordinating process shutdown. Domain crates remain transport and I/O
//! free.

use std::{
    collections::HashMap,
    env, fs,
    hash::{Hash, Hasher},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use axum::Router;
use config::{Config, Environment, File};
use iota_broker::{
    AclPrincipal, BrokerAclPolicy, BrokerConfigError, BrokerSettings, CredentialAuditAction,
    CredentialAuditLog, CredentialAuditRecord, CredentialAuditResult, MosquittoDeployer,
    MosquittoSettings, install_mosquitto_acl, render_mosquitto_acl, spawn_broker,
};
use iota_device::{
    ADAPTER_CONTRACT_VERSION, AdapterCapabilities, AdapterDescriptor, AdapterKind,
    LinuxAgentBinding, LinuxAgentContract,
};
#[cfg(unix)]
use iota_device::{
    LinuxAgentIpcError, LinuxAgentIpcIngress, LinuxAgentTransport, UnixLinuxAgentIpc,
};
use iota_flow_graph::{FlowDefinition, PointCatalog, compile};
use iota_http::{
    HealthState, HttpConfigError, SharedSiteService, UserDirectory, router_with_users,
};
use iota_mqtt::{
    MqttAdapter, MqttAdapterError, MqttConfig, MqttConnectionError, MqttLifecycle, PublishStatus,
    RumqttcConnection,
};
use iota_scheduler::{OnlineScheduler, RuntimeEventBridge, ScheduledEvent};
use iota_site_service::{ServiceError, SiteService};
use iota_storage::{
    FlowCursor, FlowRunPathEntry, FlowRunRecord, FlowRunState, OutboxItem, OutboxState,
    TimescaleDbConfig, TimescaleDbStore,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};

pub mod archive;
mod http_users;
mod metrics;
#[cfg(unix)]
mod mqtt_agent;
pub mod notify;
mod security;
pub use http_users::HttpUser;

/// Configuration for one IoTA site process.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    /// Site identity and durable storage settings.
    pub site: SiteSection,
    /// HTTP listener and token reference settings.
    pub http: HttpSection,
    /// Optional embedded MQTT broker settings.
    pub broker: BrokerSection,
    /// MQTT device transport settings.
    #[serde(default)]
    pub mqtt: MqttSection,
    /// Optional read-only Linux Agent transport.
    #[serde(default)]
    pub linux_agent: LinuxAgentSection,
}

/// How the site receives Linux Agent reports and confirms durable alerts.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LinuxAgentMode {
    /// Connect to the Agent's Unix socket.
    #[default]
    Ipc,
    /// Subscribe to the Agent's exact topics on the configured device broker.
    Mqtt,
}

/// Linux Agent process assembly settings.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct LinuxAgentSection {
    /// Whether the site process should connect to a Linux Agent.
    pub enabled: bool,
    /// IPC by default. MQTT uses the site's broker and credentials.
    pub transport: LinuxAgentMode,
    /// Explicitly enable scoped MQTT configuration of the sampler.
    pub remote_configuration: bool,
    /// Stable agent identity supplied by trusted site configuration.
    pub agent_id: String,
    /// Unix domain socket path used by the Agent process.
    pub socket_path: PathBuf,
    /// IPC connect and read/write timeout in milliseconds.
    pub timeout_ms: u64,
    /// Expected Unix socket permission bits. Zero skips only the exact mode match.
    /// The systemd deployment contract uses `0o660`.
    pub socket_mode: u32,
    /// Read-only device and point allowlist.
    pub bindings: Vec<LinuxAgentBinding>,
}

impl Default for LinuxAgentSection {
    fn default() -> Self {
        Self {
            enabled: false,
            transport: LinuxAgentMode::Ipc,
            remote_configuration: false,
            agent_id: "host-01".to_owned(),
            socket_path: PathBuf::from("/run/iota/linux-agent.sock"),
            timeout_ms: 1_000,
            socket_mode: 0,
            bindings: Vec::new(),
        }
    }
}

/// MQTT adapter and worker settings for one site.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct MqttSection {
    /// Whether the site process should connect to a device broker.
    #[serde(default)]
    pub enabled: bool,
    /// Broker URL without credentials.
    #[serde(default = "default_mqtt_broker_url")]
    pub broker_url: String,
    /// Stable client identity for this site process.
    #[serde(default = "default_mqtt_client_id")]
    pub client_id: String,
    /// Optional environment variable containing the MQTT username.
    #[serde(default)]
    pub username_env: Option<String>,
    /// Optional environment variable containing the MQTT password.
    #[serde(default)]
    pub password_env: Option<String>,
    /// CA certificate path for `mqtts://` broker verification.
    #[serde(default)]
    pub tls_ca_path: Option<String>,
    /// Optional client certificate path for mutual TLS.
    #[serde(default)]
    pub tls_client_cert_path: Option<String>,
    /// Optional client private key path for mutual TLS.
    #[serde(default)]
    pub tls_client_key_path: Option<String>,
    /// Explicit device identities allowed by the adapter.
    #[serde(default)]
    pub allowed_devices: Vec<String>,
    /// Receive wait in milliseconds.
    #[serde(default = "default_mqtt_receive_timeout_ms")]
    pub receive_timeout_ms: u64,
    /// MQTT connection and subscription timeout in milliseconds.
    #[serde(default = "default_mqtt_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Delay between reconnect attempts in milliseconds.
    #[serde(default = "default_mqtt_reconnect_backoff_ms")]
    pub reconnect_backoff_ms: u64,
    /// Delay between outbox dispatch passes in milliseconds.
    #[serde(default = "default_mqtt_dispatch_interval_ms")]
    pub dispatch_interval_ms: u64,
    /// Delay between credential environment refresh checks in milliseconds.
    #[serde(default = "default_mqtt_credential_refresh_interval_ms")]
    pub credential_refresh_interval_ms: u64,
    /// Maximum commands handed off in one pass.
    #[serde(default = "default_mqtt_dispatch_batch_size")]
    pub dispatch_batch_size: u32,
}

fn default_mqtt_broker_url() -> String {
    "mqtt://127.0.0.1:1883".to_owned()
}

fn default_mqtt_client_id() -> String {
    "iota-site".to_owned()
}

const fn default_mqtt_receive_timeout_ms() -> u64 {
    50
}

const fn default_mqtt_connect_timeout_ms() -> u64 {
    5_000
}

const fn default_mqtt_reconnect_backoff_ms() -> u64 {
    500
}

const fn default_mqtt_dispatch_interval_ms() -> u64 {
    100
}

const fn default_mqtt_credential_refresh_interval_ms() -> u64 {
    30_000
}

const fn default_mqtt_dispatch_batch_size() -> u32 {
    32
}

impl Default for MqttSection {
    fn default() -> Self {
        Self {
            enabled: false,
            broker_url: default_mqtt_broker_url(),
            client_id: default_mqtt_client_id(),
            username_env: None,
            password_env: None,
            tls_ca_path: None,
            tls_client_cert_path: None,
            tls_client_key_path: None,
            allowed_devices: Vec::new(),
            receive_timeout_ms: default_mqtt_receive_timeout_ms(),
            connect_timeout_ms: default_mqtt_connect_timeout_ms(),
            reconnect_backoff_ms: default_mqtt_reconnect_backoff_ms(),
            dispatch_interval_ms: default_mqtt_dispatch_interval_ms(),
            credential_refresh_interval_ms: default_mqtt_credential_refresh_interval_ms(),
            dispatch_batch_size: default_mqtt_dispatch_batch_size(),
        }
    }
}

/// Durable storage backend selected by the site process.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseBackend {
    /// SQLite remains available to deterministic tests and local recovery tools.
    #[default]
    Sqlite,
    /// PostgreSQL with the TimescaleDB extension.
    Timescaledb,
}

/// Site identity and durable storage settings.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SiteSection {
    /// Stable site namespace used by protocol topics and storage.
    pub id: String,
    /// SQLite database path.
    pub database_path: PathBuf,
    /// Selected durable storage backend.
    #[serde(default)]
    pub database_backend: DatabaseBackend,
    /// PostgreSQL/TimescaleDB URL. Prefer supplying this through an environment override.
    #[serde(default)]
    pub database_url: Option<String>,
    /// Environment variable containing the PostgreSQL/TimescaleDB URL.
    #[serde(default)]
    pub database_url_env: Option<String>,
    /// Private file containing the PostgreSQL/TimescaleDB URL.
    #[serde(default)]
    pub database_url_file: Option<PathBuf>,
}

/// HTTP deployment settings.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HttpSection {
    /// Explicit HTTP bind address.
    pub bind: SocketAddr,
    /// Per-person identities. When present, replaces the single-token settings.
    #[serde(
        default,
        deserialize_with = "http_users::deserialize_users",
        skip_serializing_if = "Option::is_none"
    )]
    pub users: Option<Vec<HttpUser>>,
    /// Manage users in SQLite after the first import of http.users.
    #[serde(default, deserialize_with = "http_users::deserialize_manage_accounts")]
    pub manage_accounts: bool,
    /// Optional authentication policy for the managed site. Omitted uses the defaults.
    #[serde(
        default,
        deserialize_with = "http_users::strict_table",
        skip_serializing_if = "Option::is_none"
    )]
    pub security: Option<iota_http::AuthPolicy>,
    /// Only these direct peers and proxy hops may supply forwarding information.
    #[serde(
        default,
        deserialize_with = "http_users::strict_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub trusted_proxies: Option<Vec<String>>,
    /// Schedule local full audit snapshots. Omission disables maintenance.
    #[serde(
        default,
        deserialize_with = "http_users::strict_table",
        skip_serializing_if = "Option::is_none"
    )]
    pub audit_archive: Option<archive::ArchivePolicy>,
    /// Authentication alert webhook. Omission disables enqueue and delivery.
    #[serde(
        default,
        deserialize_with = "http_users::strict_table",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_notification: Option<notify::NotificationPolicy>,
    /// Deadlines for newly opened security incidents and optional escalation notifications.
    #[serde(
        default,
        deserialize_with = "http_users::strict_table",
        skip_serializing_if = "Option::is_none"
    )]
    pub escalation: Option<iota_storage::EscalationPolicy>,
    /// Lifetime of newly issued managed credentials, in seconds.
    #[serde(
        default = "default_token_ttl",
        skip_serializing_if = "default_token_lifetime",
        deserialize_with = "http_users::deserialize_seconds"
    )]
    pub token_ttl_secs: u64,
    /// Absolute session lifetime, capped by its primary credential.
    #[serde(
        default = "default_session_ttl",
        skip_serializing_if = "default_session_lifetime",
        deserialize_with = "http_users::deserialize_seconds"
    )]
    pub session_ttl_secs: u64,
    /// Environment variable containing the legacy single-user bearer token.
    pub token_env: String,
    /// Trusted actor identity associated with the bearer token.
    #[serde(default = "default_http_actor_id")]
    pub actor_id: String,
    /// Permission to read approval and alert handling audit records.
    #[serde(default = "default_http_audit_read")]
    pub audit_read: bool,
    /// Explicit permission to acknowledge, annotate and resolve site alerts.
    #[serde(default)]
    pub alert_handle: bool,
    /// Permission to read owned drafts.
    #[serde(default = "default_http_draft_read")]
    pub draft_read: bool,
    /// Permission to create and modify owned drafts.
    #[serde(default)]
    pub draft_edit: bool,
    /// Permission to record approvals.
    #[serde(default)]
    pub approve: bool,
    /// Permission to publish approved flows.
    #[serde(default)]
    pub publish: bool,
    /// Whether reviewed, persisted live flows should be executed by MQTT.
    #[serde(default)]
    pub run_published: bool,
}

fn default_token_ttl() -> u64 {
    iota_http::DEFAULT_TOKEN_TTL_SECS
}
fn default_session_ttl() -> u64 {
    iota_http::DEFAULT_SESSION_TTL_SECS
}

fn default_token_lifetime(seconds: &u64) -> bool {
    *seconds == default_token_ttl()
}

fn default_session_lifetime(seconds: &u64) -> bool {
    *seconds == default_session_ttl()
}

impl Default for HttpSection {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            users: None,
            manage_accounts: false,
            security: None,
            trusted_proxies: None,
            audit_archive: None,
            auth_notification: None,
            escalation: None,
            token_ttl_secs: default_token_ttl(),
            session_ttl_secs: default_session_ttl(),
            token_env: "IOTA_SITE_TOKEN".to_owned(),
            actor_id: default_http_actor_id(),
            audit_read: default_http_audit_read(),
            alert_handle: false,
            draft_read: default_http_draft_read(),
            draft_edit: false,
            approve: false,
            publish: false,
            run_published: false,
        }
    }
}

fn default_http_actor_id() -> String {
    "site-service".to_owned()
}

const fn default_http_audit_read() -> bool {
    true
}

const fn default_http_draft_read() -> bool {
    true
}

/// Embedded broker deployment settings.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BrokerSection {
    /// Whether this process should start an embedded `rumqttd` instance.
    pub enabled: bool,
    /// Broker node identifier.
    pub id: usize,
    /// MQTT listener address.
    pub listen: SocketAddr,
    /// Optional environment variable containing the static username.
    pub username_env: Option<String>,
    /// Optional environment variable containing the static password.
    pub password_env: Option<String>,
    /// Optional output path for a Mosquitto-compatible external Broker ACL.
    /// This artifact is not consumed by the embedded `rumqttd` listener.
    #[serde(default)]
    pub external_acl_path: Option<PathBuf>,
    /// Optional generated Mosquitto configuration path.
    #[serde(default)]
    pub external_config_path: Option<PathBuf>,
    /// External Broker listener value, such as `8883`.
    #[serde(default = "default_external_listener")]
    pub external_listener: String,
    /// External Broker server certificate path.
    #[serde(default)]
    pub external_tls_cert_path: Option<String>,
    /// External Broker server private key path.
    #[serde(default)]
    pub external_tls_key_path: Option<String>,
    /// External Broker client CA path for mTLS.
    #[serde(default)]
    pub external_client_ca_path: Option<String>,
    /// External Broker PEM certificate revocation list path.
    #[serde(default)]
    pub external_tls_crl_path: Option<String>,
    /// Require external Broker clients to present certificates.
    #[serde(default)]
    pub external_require_client_certificate: bool,
    /// Use the verified client certificate identity as the MQTT username.
    /// When enabled, every ACL username must match the certificate identity
    /// issued to that principal by the deployment PKI.
    #[serde(default = "default_external_use_identity_as_username")]
    pub external_use_identity_as_username: bool,
    /// Optional Mosquitto password database path.
    #[serde(default)]
    pub external_password_file: Option<String>,
    /// Whether this process supervises an external Mosquitto child process.
    #[serde(default)]
    pub external_process_enabled: bool,
    /// Mosquitto executable used when external process supervision is enabled.
    #[serde(default = "default_external_executable")]
    pub external_executable: PathBuf,
    /// Optional append-only credential lifecycle audit JSONL path.
    #[serde(default)]
    pub credential_audit_path: Option<PathBuf>,
    /// Username used by the IoTA site process in the external ACL policy.
    #[serde(default)]
    pub acl_site_username: Option<String>,
    /// Device ID to username mappings used by the external ACL policy.
    #[serde(default)]
    pub acl_device_usernames: HashMap<String, String>,
    /// Optional TLS CA path.
    pub tls_ca_path: Option<String>,
    /// Optional TLS certificate path.
    pub tls_cert_path: Option<String>,
    /// Optional TLS private key path.
    pub tls_key_path: Option<String>,
    /// Require clients to present certificates signed by `tls_ca_path`.
    #[serde(default)]
    pub require_client_certificate: bool,
    /// Maximum MQTT payload size.
    pub max_payload_size: usize,
    /// Maximum concurrent broker connections.
    pub max_connections: usize,
    /// In-memory commit-log segment size.
    pub max_segment_size: usize,
    /// Number of retained commit-log segments.
    pub max_segment_count: usize,
}

fn default_external_listener() -> String {
    "8883".to_owned()
}

fn default_external_use_identity_as_username() -> bool {
    true
}

fn default_external_executable() -> PathBuf {
    PathBuf::from("mosquitto")
}

impl Default for SiteConfig {
    fn default() -> Self {
        Self {
            site: SiteSection {
                id: "lab".to_owned(),
                database_path: PathBuf::from("site.sqlite"),
                database_backend: DatabaseBackend::Sqlite,
                database_url: None,
                database_url_env: None,
                database_url_file: None,
            },
            http: HttpSection::default(),
            broker: BrokerSection {
                enabled: false,
                id: 0,
                listen: SocketAddr::from(([127, 0, 0, 1], 1883)),
                username_env: None,
                password_env: None,
                external_acl_path: None,
                external_config_path: None,
                external_listener: default_external_listener(),
                external_tls_cert_path: None,
                external_tls_key_path: None,
                external_client_ca_path: None,
                external_tls_crl_path: None,
                external_require_client_certificate: false,
                external_use_identity_as_username: default_external_use_identity_as_username(),
                external_password_file: None,
                external_process_enabled: false,
                external_executable: default_external_executable(),
                credential_audit_path: None,
                acl_site_username: None,
                acl_device_usernames: HashMap::new(),
                tls_ca_path: None,
                tls_cert_path: None,
                tls_key_path: None,
                require_client_certificate: false,
                max_payload_size: 16 * 1024,
                max_connections: 128,
                max_segment_size: 1024 * 1024,
                max_segment_count: 10,
            },
            mqtt: MqttSection::default(),
            linux_agent: LinuxAgentSection::default(),
        }
    }
}

/// Configuration loading and validation failures.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The layered configuration source failed.
    // Syntax diagnostics may contain entire lines including a private webhook URL.
    #[error("configuration source failed, check file syntax, field names and value types")]
    Source(#[from] config::ConfigError),
    /// The site configuration violates a process invariant.
    #[error("invalid site configuration: {0}")]
    Invalid(String),
}

impl SiteConfig {
    /// Validates values that cannot safely be deferred to an adapter.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.site.id.trim().is_empty() {
            return Err(ConfigError::Invalid("site.id must not be empty".into()));
        }
        match self.site.database_backend {
            DatabaseBackend::Sqlite => {
                if self.site.database_url.is_some()
                    || self.site.database_url_env.is_some()
                    || self.site.database_url_file.is_some()
                {
                    return Err(ConfigError::Invalid(
                        "site.database_url and site.database_url_env require database_backend=timescaledb".into(),
                    ));
                }
            }
            DatabaseBackend::Timescaledb => {
                let sources = [
                    self.site.database_url.is_some(),
                    self.site.database_url_env.is_some(),
                    self.site.database_url_file.is_some(),
                ];
                if sources.iter().filter(|set| **set).count() != 1 {
                    return Err(ConfigError::Invalid(
                        "timescaledb requires exactly one of site.database_url or site.database_url_env".into(),
                    ));
                }
                if self
                    .site
                    .database_url_env
                    .as_deref()
                    .is_some_and(|name| name.trim().is_empty())
                {
                    return Err(ConfigError::Invalid(
                        "site.database_url_env must not be empty".into(),
                    ));
                }
                if self
                    .site
                    .database_url
                    .as_deref()
                    .is_some_and(|url| url.trim().is_empty())
                {
                    return Err(ConfigError::Invalid(
                        "site.database_url must not be empty".into(),
                    ));
                }
                if self
                    .site
                    .database_url_file
                    .as_ref()
                    .is_some_and(|path| path.as_os_str().is_empty())
                {
                    return Err(ConfigError::Invalid(
                        "site.database_url_file must not be empty".into(),
                    ));
                }
                if let Some(url) = self.site.database_url.as_deref() {
                    TimescaleDbConfig::new(url).map_err(|error| {
                        ConfigError::Invalid(format!("site.database_url is invalid: {error}"))
                    })?;
                }
            }
        }
        self.http.validate_users()?;
        if let Some(key) = self
            .http
            .auth_notification
            .as_ref()
            .and_then(|p| p.token_env.as_ref())
        {
            if [
                &self.mqtt.username_env,
                &self.mqtt.password_env,
                &self.broker.username_env,
                &self.broker.password_env,
            ]
            .into_iter()
            .flatten()
            .any(|name| name == key)
            {
                return Err(ConfigError::Invalid(
                    "authentication notification cannot reuse a transport credential".into(),
                ));
            }
        }
        if self.linux_agent.remote_configuration
            && (!self.linux_agent.enabled || self.linux_agent.transport != LinuxAgentMode::Mqtt)
        {
            return Err(ConfigError::Invalid(
                "remote configuration requires an enabled MQTT Linux Agent".into(),
            ));
        }
        if self.linux_agent.enabled {
            #[cfg(not(unix))]
            return Err(ConfigError::Invalid(
                "linux_agent.enabled requires a Unix host".into(),
            ));
            if self.linux_agent.agent_id.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "linux_agent.agent_id must not be empty".into(),
                ));
            }
            if self.linux_agent.bindings.is_empty() {
                return Err(ConfigError::Invalid(
                    "linux_agent.bindings must not be empty when enabled".into(),
                ));
            }
            linux_agent_contract(&self.linux_agent).map_err(|error| {
                ConfigError::Invalid(format!("linux_agent configuration is invalid: {error}"))
            })?;
            if self.linux_agent.transport == LinuxAgentMode::Mqtt {
                #[cfg(unix)]
                mqtt_agent::validate(self)?;
            } else {
                if self.linux_agent.socket_path.as_os_str().is_empty() {
                    return Err(ConfigError::Invalid(
                        "linux_agent.socket_path must not be empty".into(),
                    ));
                }
                if self.linux_agent.timeout_ms == 0 {
                    return Err(ConfigError::Invalid(
                        "linux_agent.timeout_ms must be positive".into(),
                    ));
                }
                if self.linux_agent.socket_mode > 0o777 {
                    return Err(ConfigError::Invalid(
                        "linux_agent.socket_mode must use Unix permission bits".into(),
                    ));
                }
                if self.linux_agent.socket_mode & 0o002 != 0 {
                    return Err(ConfigError::Invalid(
                        "linux_agent.socket_mode must not be world-writable".into(),
                    ));
                }
            }
        }
        let credentials = [
            self.broker.username_env.is_some(),
            self.broker.password_env.is_some(),
        ];
        if credentials[0] != credentials[1] {
            return Err(ConfigError::Invalid(
                "broker.username_env and broker.password_env must be configured together".into(),
            ));
        }
        if !self.broker.enabled && credentials.iter().any(|set| *set) {
            return Err(ConfigError::Invalid(
                "broker credentials require broker.enabled=true".into(),
            ));
        }
        if self.broker.enabled && self.broker.external_acl_path.is_some() {
            return Err(ConfigError::Invalid(
                "broker.external_acl_path cannot be used with embedded rumqttd".into(),
            ));
        }
        if self.broker.external_acl_path.is_none()
            && (self.broker.acl_site_username.is_some()
                || !self.broker.acl_device_usernames.is_empty())
        {
            return Err(ConfigError::Invalid(
                "ACL usernames require broker.external_acl_path".into(),
            ));
        }
        if self.broker.external_config_path.is_some() && self.broker.external_acl_path.is_none() {
            return Err(ConfigError::Invalid(
                "broker.external_config_path requires broker.external_acl_path".into(),
            ));
        }
        if self.broker.external_config_path.is_some()
            && (self.broker.external_tls_cert_path.is_none()
                || self.broker.external_tls_key_path.is_none())
        {
            return Err(ConfigError::Invalid(
                "external Mosquitto config requires external TLS certificate and key".into(),
            ));
        }
        if self.broker.external_process_enabled
            && (self.broker.external_config_path.is_none()
                || self.broker.external_acl_path.is_none())
        {
            return Err(ConfigError::Invalid(
                "external_process_enabled requires external_acl_path and external_config_path"
                    .into(),
            ));
        }
        if self.broker.external_tls_crl_path.is_some()
            && (self.broker.external_config_path.is_none()
                || !self.broker.external_require_client_certificate)
        {
            return Err(ConfigError::Invalid(
                "external_tls_crl_path requires external_config_path and external_require_client_certificate=true".into(),
            ));
        }
        if self.broker.external_require_client_certificate
            && self.broker.external_client_ca_path.is_none()
        {
            return Err(ConfigError::Invalid(
                "external Mosquitto mTLS requires external_client_ca_path".into(),
            ));
        }
        if self.broker.external_require_client_certificate
            && !self.broker.external_use_identity_as_username
            && self.broker.external_password_file.is_none()
        {
            return Err(ConfigError::Invalid(
                "external Mosquitto mTLS without identity usernames requires external_password_file".into(),
            ));
        }
        if self.broker.external_acl_path.is_some()
            && (self.broker.acl_site_username.is_none()
                || self.broker.acl_device_usernames.is_empty())
        {
            return Err(ConfigError::Invalid(
                "external ACL requires acl_site_username and at least one acl_device_usernames entry".into(),
            ));
        }
        if self.broker.require_client_certificate && self.broker.tls_ca_path.is_none() {
            return Err(ConfigError::Invalid(
                "broker.require_client_certificate requires broker.tls_ca_path".into(),
            ));
        }
        let mqtt_credentials = [
            self.mqtt.username_env.is_some(),
            self.mqtt.password_env.is_some(),
        ];
        if mqtt_credentials[0] != mqtt_credentials[1] {
            return Err(ConfigError::Invalid(
                "mqtt.username_env and mqtt.password_env must be configured together".into(),
            ));
        }
        if !self.mqtt.enabled && mqtt_credentials.iter().any(|set| *set) {
            return Err(ConfigError::Invalid(
                "mqtt credentials require mqtt.enabled=true".into(),
            ));
        }
        if self.mqtt.enabled {
            let mut mqtt_config = MqttConfig::new(
                self.mqtt.broker_url.clone(),
                self.site.id.clone(),
                self.mqtt.client_id.clone(),
            )
            .map_err(|error| ConfigError::Invalid(error.to_string()))?;
            for device in &self.mqtt.allowed_devices {
                mqtt_config
                    .allow_device(device.clone())
                    .map_err(|error| ConfigError::Invalid(error.to_string()))?;
            }
            if self.mqtt.receive_timeout_ms == 0
                || self.mqtt.connect_timeout_ms == 0
                || self.mqtt.reconnect_backoff_ms == 0
                || self.mqtt.dispatch_interval_ms == 0
                || self.mqtt.credential_refresh_interval_ms == 0
                || self.mqtt.dispatch_batch_size == 0
            {
                return Err(ConfigError::Invalid(
                    "mqtt worker timing and batch values must be positive".into(),
                ));
            }
            if self.mqtt.broker_url.starts_with("mqtts://") && self.mqtt.tls_ca_path.is_none() {
                return Err(ConfigError::Invalid(
                    "mqtts:// requires mqtt.tls_ca_path".into(),
                ));
            }
            if self.mqtt.broker_url.starts_with("mqtt://")
                && (self.mqtt.tls_ca_path.is_some()
                    || self.mqtt.tls_client_cert_path.is_some()
                    || self.mqtt.tls_client_key_path.is_some())
            {
                return Err(ConfigError::Invalid(
                    "MQTT TLS files require an mqtts:// broker URL".into(),
                ));
            }
            if self.mqtt.tls_client_cert_path.is_some() != self.mqtt.tls_client_key_path.is_some() {
                return Err(ConfigError::Invalid(
                    "mqtt TLS client certificate and key must be configured together".into(),
                ));
            }
        }
        let settings = self.broker_settings()?;
        settings
            .validate()
            .map_err(|error| ConfigError::Invalid(error.to_string()))
    }

    fn broker_settings(&self) -> Result<BrokerSettings, ConfigError> {
        let mut users = HashMap::new();
        match (&self.broker.username_env, &self.broker.password_env) {
            (Some(username_env), Some(password_env)) if self.broker.enabled => {
                let username = env::var(username_env).map_err(|_| {
                    ConfigError::Invalid(format!("environment variable {username_env} is required"))
                })?;
                let password = env::var(password_env).map_err(|_| {
                    ConfigError::Invalid(format!("environment variable {password_env} is required"))
                })?;
                users.insert(username, password);
            }
            _ => {}
        }
        Ok(BrokerSettings {
            id: self.broker.id,
            listen: self.broker.listen,
            tls_ca_path: self.broker.tls_ca_path.clone(),
            tls_cert_path: self.broker.tls_cert_path.clone(),
            tls_key_path: self.broker.tls_key_path.clone(),
            require_client_certificate: self.broker.require_client_certificate,
            users,
            acl: self.broker_acl_policy()?,
            max_payload_size: self.broker.max_payload_size,
            max_connections: self.broker.max_connections,
            max_segment_size: self.broker.max_segment_size,
            max_segment_count: self.broker.max_segment_count,
        })
    }

    fn broker_acl_policy(&self) -> Result<Option<BrokerAclPolicy>, ConfigError> {
        let Some(site_username) = &self.broker.acl_site_username else {
            return Ok(None);
        };
        if self.broker.external_acl_path.is_none() {
            return Ok(None);
        }
        let mut principals = vec![AclPrincipal::site_service(site_username, &self.site.id)];
        let mut devices: Vec<_> = self.broker.acl_device_usernames.iter().collect();
        devices.sort_by(|left, right| left.0.cmp(right.0));
        for (device_id, username) in devices {
            principals.push(AclPrincipal::device(username, &self.site.id, device_id));
        }
        let policy = BrokerAclPolicy { principals };
        render_mosquitto_acl(&policy).map_err(|error| {
            ConfigError::Invalid(format!("external Broker ACL is invalid: {error}"))
        })?;
        Ok(Some(policy))
    }

    fn external_deployer(&self) -> Result<Option<MosquittoDeployer>, RuntimeError> {
        let Some(path) = &self.broker.external_acl_path else {
            return Ok(None);
        };
        let policy = self.broker_acl_policy()?.ok_or_else(|| {
            RuntimeError::AclConfig("external Broker ACL policy is missing".into())
        })?;
        let rendered = render_mosquitto_acl(&policy)
            .map_err(|error| RuntimeError::AclConfig(error.to_string()))?;
        let Some(config_path) = &self.broker.external_config_path else {
            return Err(RuntimeError::AclConfig(
                "external ACL requires external_config_path for deployment".into(),
            ));
        };
        let listen = self
            .broker
            .external_listener
            .parse::<SocketAddr>()
            .or_else(|_| {
                self.broker
                    .external_listener
                    .parse::<u16>()
                    .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            })
            .map_err(|error| {
                RuntimeError::AclConfig(format!("external listener is invalid: {error}"))
            })?;
        let settings = MosquittoSettings {
            listen,
            acl_file: path.clone(),
            password_file: self
                .broker
                .external_password_file
                .clone()
                .map(PathBuf::from),
            tls: Some(iota_broker::MosquittoTlsSettings {
                ca_file: self
                    .broker
                    .external_client_ca_path
                    .clone()
                    .map(PathBuf::from),
                crl_file: self.broker.external_tls_crl_path.clone().map(PathBuf::from),
                cert_file: PathBuf::from(self.broker.external_tls_cert_path.clone().ok_or_else(
                    || RuntimeError::AclConfig("external TLS certificate is missing".into()),
                )?),
                key_file: PathBuf::from(self.broker.external_tls_key_path.clone().ok_or_else(
                    || RuntimeError::AclConfig("external TLS private key is missing".into()),
                )?),
                require_client_certificate: self.broker.external_require_client_certificate,
                use_identity_as_username: self.broker.external_use_identity_as_username,
            }),
        };
        let mut deployer = MosquittoDeployer::new(
            self.broker.external_executable.clone(),
            config_path.clone(),
            settings,
            rendered,
        )
        .map_err(RuntimeError::ExternalBrokerDeployment)?;
        // A disabled account or a replaced shared token may still be present
        // in the supervisor's environment. Never pass either to Mosquitto.
        deployer.exclude_environment([self.http.token_env.clone(), "IOTA_SITE_TOKEN".to_owned()]);
        deployer.exclude_environment(
            self.http
                .users
                .iter()
                .flatten()
                .map(|user| user.token_env.clone()),
        );
        Ok(Some(deployer))
    }

    fn write_external_acl(&self) -> Result<(), RuntimeError> {
        let Some(path) = &self.broker.external_acl_path else {
            return Ok(());
        };
        if self.broker.external_config_path.is_some() {
            let deployer = self.external_deployer()?.ok_or_else(|| {
                RuntimeError::AclConfig("external Broker deployer is unavailable".into())
            })?;
            deployer
                .install_artifacts()
                .map_err(RuntimeError::ExternalBrokerDeployment)?;
        } else {
            let policy = self.broker_acl_policy()?.ok_or_else(|| {
                RuntimeError::AclConfig("external Broker ACL policy is missing".into())
            })?;
            let rendered = render_mosquitto_acl(&policy)
                .map_err(|error| RuntimeError::AclConfig(error.to_string()))?;
            install_mosquitto_acl(path, &rendered).map_err(RuntimeError::AclIo)?;
        }
        Ok(())
    }

    fn mqtt_config(
        &self,
        client_id: String,
    ) -> Result<(MqttConfig, Option<String>, Option<String>), RuntimeError> {
        let mut config = MqttConfig::new(
            self.mqtt.broker_url.clone(),
            self.site.id.clone(),
            client_id,
        )
        .map_err(|error| RuntimeError::MqttConfig(error.to_string()))?;
        if let Some(ca_path) = &self.mqtt.tls_ca_path {
            config = config.with_tls_files(
                ca_path.clone(),
                self.mqtt.tls_client_cert_path.clone(),
                self.mqtt.tls_client_key_path.clone(),
            );
        }
        if let Some(username) = &self.mqtt.username_env {
            let password = self.mqtt.password_env.as_ref().ok_or_else(|| {
                RuntimeError::MqttConfig("mqtt password environment variable missing".into())
            })?;
            let username_value =
                env::var(username).map_err(|_| RuntimeError::MissingMqttCredential {
                    variable: username.clone(),
                })?;
            let password_value =
                env::var(password).map_err(|_| RuntimeError::MissingMqttCredential {
                    variable: password.clone(),
                })?;
            config = config.with_credential_ref(username.clone());
            Ok((config, Some(username_value), Some(password_value)))
        } else {
            Ok((config, None, None))
        }
    }
}

/// Loads a required TOML, JSON or YAML file, then applies `IOTA_CONFIG_*`
/// environment overrides. Nested environment keys use a double underscore,
/// for example `IOTA_CONFIG_HTTP__BIND=127.0.0.1:8081`. The token itself is
/// deliberately excluded from this source and is read only through
/// [`HttpUser::token_env`] or the legacy [`HttpSection::token_env`].
pub fn load_config(path: impl AsRef<Path>) -> Result<SiteConfig, ConfigError> {
    load_config_with_environment(path, None)
}

/// Loads configuration with an optional explicit environment map.
///
/// The explicit map is intended for deterministic tests and supervisors that
/// already own an environment snapshot. Passing `None` reads the process
/// environment through [`config::Environment`].
pub fn load_config_with_environment(
    path: impl AsRef<Path>,
    environment: Option<config::Map<String, String>>,
) -> Result<SiteConfig, ConfigError> {
    load_site_config(path.as_ref(), environment, false)
}

/// Local recovery requires a file that names the target site and database
/// explicitly. Neither process overrides nor default site paths are safe here.
pub fn load_recovery_config(path: impl AsRef<Path>) -> Result<SiteConfig, ConfigError> {
    load_site_config(path.as_ref(), Some(config::Map::new()), true)
}

fn load_site_config(
    path: &Path,
    environment: Option<config::Map<String, String>>,
    recovery: bool,
) -> Result<SiteConfig, ConfigError> {
    let defaults = SiteConfig::default();
    let mut builder = Config::builder();
    if !recovery {
        builder = builder
            .set_default("site.id", defaults.site.id)?
            .set_default(
                "site.database_path",
                defaults.site.database_path.to_string_lossy().into_owned(),
            )?
            .set_default("site.database_backend", "sqlite")?;
    }
    let settings = builder
        .set_default("http.bind", defaults.http.bind.to_string())?
        .set_default("http.token_env", defaults.http.token_env)?
        .set_default("http.actor_id", defaults.http.actor_id)?
        .set_default("http.audit_read", defaults.http.audit_read)?
        .set_default("http.alert_handle", defaults.http.alert_handle)?
        .set_default("http.draft_read", defaults.http.draft_read)?
        .set_default("http.draft_edit", defaults.http.draft_edit)?
        .set_default("http.approve", defaults.http.approve)?
        .set_default("http.publish", defaults.http.publish)?
        .set_default("http.run_published", defaults.http.run_published)?
        .set_default("mqtt.enabled", defaults.mqtt.enabled)?
        .set_default("mqtt.broker_url", defaults.mqtt.broker_url)?
        .set_default("mqtt.client_id", defaults.mqtt.client_id)?
        .set_default("mqtt.tls_ca_path", defaults.mqtt.tls_ca_path)?
        .set_default(
            "mqtt.tls_client_cert_path",
            defaults.mqtt.tls_client_cert_path,
        )?
        .set_default(
            "mqtt.tls_client_key_path",
            defaults.mqtt.tls_client_key_path,
        )?
        .set_default("mqtt.receive_timeout_ms", defaults.mqtt.receive_timeout_ms)?
        .set_default("mqtt.connect_timeout_ms", defaults.mqtt.connect_timeout_ms)?
        .set_default(
            "mqtt.reconnect_backoff_ms",
            defaults.mqtt.reconnect_backoff_ms,
        )?
        .set_default(
            "mqtt.dispatch_interval_ms",
            defaults.mqtt.dispatch_interval_ms,
        )?
        .set_default(
            "mqtt.credential_refresh_interval_ms",
            defaults.mqtt.credential_refresh_interval_ms,
        )?
        .set_default(
            "mqtt.dispatch_batch_size",
            defaults.mqtt.dispatch_batch_size,
        )?
        .set_default("linux_agent.enabled", defaults.linux_agent.enabled)?
        .set_default("linux_agent.transport", "ipc")?
        .set_default("linux_agent.remote_configuration", false)?
        .set_default("linux_agent.agent_id", defaults.linux_agent.agent_id)?
        .set_default(
            "linux_agent.socket_path",
            defaults
                .linux_agent
                .socket_path
                .to_string_lossy()
                .into_owned(),
        )?
        .set_default("linux_agent.timeout_ms", defaults.linux_agent.timeout_ms)?
        .set_default("linux_agent.socket_mode", defaults.linux_agent.socket_mode)?
        .set_default("broker.enabled", defaults.broker.enabled)?
        .set_default("broker.id", defaults.broker.id as u64)?
        .set_default("broker.listen", defaults.broker.listen.to_string())?
        .set_default(
            "broker.require_client_certificate",
            defaults.broker.require_client_certificate,
        )?
        .set_default(
            "broker.max_payload_size",
            defaults.broker.max_payload_size as u64,
        )?
        .set_default(
            "broker.max_connections",
            defaults.broker.max_connections as u64,
        )?
        .set_default(
            "broker.max_segment_size",
            defaults.broker.max_segment_size as u64,
        )?
        .set_default(
            "broker.max_segment_count",
            defaults.broker.max_segment_count as u64,
        )?
        .add_source(File::from(path).required(true))
        .add_source(
            Environment::with_prefix("IOTA_CONFIG")
                .prefix_separator("_")
                .separator("__")
                .try_parsing(true)
                .ignore_empty(true)
                .source(environment),
        )
        .build()?;
    let http = settings.get_table("http")?;
    let config: SiteConfig = settings.try_deserialize()?;
    if !config.http.manage_accounts
        && (http.contains_key("token_ttl_secs") || http.contains_key("session_ttl_secs"))
    {
        return Err(ConfigError::Invalid(
            "HTTP token and session lifetimes require http.manage_accounts=true".into(),
        ));
    }
    config.validate()?;
    Ok(config)
}

/// Errors raised while assembling or running the site process.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// Failed to persist the initial managed security policy.
    #[error("security policy audit unavailable")]
    PolicyAudit,
    /// Configuration loading failed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Opening the site store failed.
    #[error(transparent)]
    Service(#[from] ServiceError),
    /// TimescaleDB could not be opened or passed its schema health check.
    #[error("TimescaleDB startup failed: {0}")]
    TimescaleDb(#[from] iota_storage::TimescaleDbError),
    /// The TimescaleDB foundation is ready, but the full site storage adapter is still being ported.
    #[error("TimescaleDB is configured, but the full site storage adapter is not yet available")]
    TimescaleDbAdapterPending,
    /// HTTP router construction failed.
    #[error(transparent)]
    Http(#[from] HttpConfigError),
    /// Binding or serving HTTP failed.
    #[error("HTTP server failed: {0}")]
    HttpIo(#[from] std::io::Error),
    /// Embedded broker configuration failed.
    #[error(transparent)]
    BrokerConfig(#[from] BrokerConfigError),
    /// External Broker ACL policy is invalid.
    #[error("external Broker ACL configuration failed: {0}")]
    AclConfig(String),
    /// External Broker ACL artifact could not be written.
    #[error("external Broker ACL artifact I/O failed: {0}")]
    AclIo(#[source] std::io::Error),
    /// The blocking TimescaleDB startup task could not be joined.
    #[error("TimescaleDB startup task failed: {0}")]
    TimescaleDbStartup(String),
    /// External Mosquitto deployment failed.
    #[error("external Broker deployment failed: {0}")]
    ExternalBrokerDeployment(#[from] iota_broker::MosquittoDeploymentError),
    /// The embedded broker did not become reachable during startup.
    #[error("embedded MQTT broker did not become reachable at {address}")]
    BrokerUnavailable {
        /// Listener address that did not become reachable.
        address: SocketAddr,
    },
    /// The external Mosquitto listener did not become reachable during startup.
    #[error("external MQTT broker did not become reachable at {address}")]
    ExternalBrokerUnavailable {
        /// Listener address that did not become reachable.
        address: SocketAddr,
    },
    /// The configured token variable was not available.
    #[error("required token environment variable is missing: {variable}")]
    MissingToken {
        /// Name of the environment variable that was not found.
        variable: String,
    },
    /// The configured token variable was empty.
    #[error("token environment variable must not be empty: {variable}")]
    EmptyToken {
        /// Name of the environment variable containing an empty value.
        variable: String,
    },
    /// MQTT adapter configuration could not be constructed.
    #[error("MQTT configuration failed: {0}")]
    MqttConfig(String),
    /// A configured MQTT credential variable was unavailable.
    #[error("required MQTT credential environment variable is missing: {variable}")]
    MissingMqttCredential {
        /// Environment variable that was not available.
        variable: String,
    },
    /// MQTT worker failed while ingesting or dispatching a frame.
    #[error("MQTT worker failed: {0}")]
    MqttWorker(String),
    /// Linux Agent worker could not be started.
    #[error("Linux Agent worker failed: {0}")]
    LinuxAgentWorker(String),
    /// Credential audit log could not be opened.
    #[error("credential audit log failed: {0}")]
    CredentialAudit(#[source] iota_broker::CredentialAuditLogError),
}

/// Observable result of a process run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunReport {
    /// Whether the HTTP listener was bound.
    pub http_bound: bool,
    /// Whether the embedded broker was requested.
    pub broker_enabled: bool,
    /// Whether the embedded broker listener accepted a TCP connection.
    pub broker_listener_ready: bool,
    /// Whether an IoTA MQTT adapter connected and subscribed.
    pub mqtt_adapter_ready: bool,
    /// Whether the configured Linux Agent transport was connected before shutdown.
    pub linux_agent_ready: bool,
    /// Whether the broker has a public cooperative stop API.
    pub broker_graceful_shutdown_supported: bool,
    /// Whether the broker thread had to remain detached after HTTP shutdown.
    pub broker_thread_detached: bool,
    /// Whether an external Mosquitto child process was supervised.
    pub external_broker_enabled: bool,
    /// Whether the supervised external listener accepted a TCP connection.
    pub external_broker_ready: bool,
    /// Whether the external process received a cooperative TERM on shutdown.
    pub external_broker_graceful_shutdown_supported: bool,
}

/// One flow registered with the online scheduler.
#[derive(Clone, Debug)]
pub struct FlowRegistration {
    /// Immutable compiled flow definition.
    pub flow: FlowDefinition,
    /// Point capabilities used to validate and simulate reports.
    pub catalog: PointCatalog,
    /// Stable run identity for this process registration.
    pub run_id: String,
}

impl FlowRegistration {
    /// Creates a flow registration. The catalog must contain every flow point.
    #[must_use]
    pub fn new(flow: FlowDefinition, catalog: PointCatalog, run_id: impl Into<String>) -> Self {
        Self {
            flow,
            catalog,
            run_id: run_id.into(),
        }
    }
}

struct MqttWorker {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

#[cfg(unix)]
struct LinuxAgentWorker {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

#[cfg(unix)]
impl LinuxAgentWorker {
    fn start(
        config: &SiteConfig,
        service: SharedSiteService,
        health: HealthState,
        closed: HashMap<String, u64>,
    ) -> Result<Self, RuntimeError> {
        let section = config.linux_agent.clone();
        let mqtt = (section.transport == LinuxAgentMode::Mqtt)
            .then(|| mqtt_agent::Agent::new(config, &closed))
            .transpose()?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("iota-linux-agent-worker".to_owned())
            .spawn(move || match mqtt {
                Some(agent) => agent.run(section, service, health, worker_stop),
                None => run_linux_agent_worker(section, service, health, worker_stop, closed),
            })
            .map_err(|error| RuntimeError::LinuxAgentWorker(error.to_string()))?;
        Ok(Self { stop, thread })
    }

    fn stop(self, health: &HealthState) {
        health.set_linux_agent_ready(false);
        self.stop.store(true, Ordering::Release);
        let _ = self.thread.join();
    }
}

// A lost IPC stream cannot deliver the Agent's final offline frame. Close only
// the configured devices, keeping their boot and sequence numbers for replay.
// Hold the site lock across the snapshot and the durable writes.
#[cfg(unix)]
fn close_agent_sessions(
    service: &SharedSiteService,
    section: &LinuxAgentSection,
    now_ms: u64,
) -> Result<HashMap<String, u64>, RuntimeError> {
    let mut service = service
        .lock()
        .map_err(|_| RuntimeError::LinuxAgentWorker("could not lock site service".into()))?;
    let mut closed = HashMap::new();
    for device in service.snapshot(None).devices {
        let Some(boot_id) = device.boot_id else {
            continue;
        };
        if !section.bindings.iter().any(|binding| {
            binding.site_id == device.site_id && binding.device_id == device.device_id
        }) {
            continue;
        }
        if device.online {
            service.ingest_live_frame(iota_device::AdapterFrame {
                received_at_ms: now_ms,
                topic: format!(
                    "iota/v1/{}/{}/availability",
                    device.site_id, device.device_id
                ),
                payload: format!(r#"{{"boot_id":{boot_id},"online":false}}"#).into_bytes(),
            })?;
        }
        closed.insert(device.device_id, boot_id);
    }
    Ok(closed)
}

// Within one IPC connection a failed sample may recover in the same
// generation. A replacement connection must advance before accepting data.
#[cfg(unix)]
fn fresh_agent_generation(
    ingress: &LinuxAgentIpcIngress,
    contract: &LinuxAgentContract,
    closed: &mut HashMap<String, u64>,
) -> bool {
    use iota_device::AdapterDisposition::{
        Heartbeat, ReportAccepted, SessionStarted, SessionStopped,
    };
    let LinuxAgentIpcIngress::Device {
        frame,
        disposition: SessionStarted | SessionStopped | Heartbeat | ReportAccepted,
    } = ingress
    else {
        return true;
    };
    if closed.is_empty() {
        return true;
    }
    let Ok(topic) = iota_protocol::parse_topic(&frame.topic) else {
        return false;
    };
    let Some(previous) = closed.get(&topic.device_id) else {
        return true;
    };
    let boot = contract
        .snapshot(&topic.site_id, &topic.device_id)
        .and_then(|device| device.boot_id);
    if boot.is_none_or(|boot| boot <= *previous) {
        return false;
    }
    closed.remove(&topic.device_id);
    true
}

fn linux_agent_contract(
    section: &LinuxAgentSection,
) -> Result<LinuxAgentContract, iota_device::LinuxAgentError> {
    let descriptor = AdapterDescriptor {
        adapter_id: "iota-linux-agent".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        kind: AdapterKind::LinuxAgent,
        contract_version: ADAPTER_CONTRACT_VERSION,
        max_devices: section.bindings.len(),
        max_points_per_device: iota_device::MAX_POINTS_PER_DEVICE,
        capabilities: AdapterCapabilities {
            discovery: true,
            reports: true,
            availability: true,
            commands: false,
            acknowledgements: false,
            cancellation: false,
        },
    };
    LinuxAgentContract::new(
        descriptor,
        section.agent_id.clone(),
        section.bindings.clone(),
    )
}

#[cfg(unix)]
fn linux_agent_connection_alert(
    error: &LinuxAgentIpcError,
    had_connection: bool,
) -> Option<&'static str> {
    match error {
        LinuxAgentIpcError::PermissionDenied => Some("agent_socket_permission_denied"),
        LinuxAgentIpcError::InvalidSocketPermissions => Some("agent_socket_permissions_invalid"),
        LinuxAgentIpcError::NotSocket => Some("agent_socket_not_socket"),
        // An established connection already has an agent_disconnected alert.
        _ if had_connection => None,
        _ => Some("agent_startup_failed"),
    }
}

#[cfg(unix)]
fn run_linux_agent_worker(
    section: LinuxAgentSection,
    service: SharedSiteService,
    health: HealthState,
    stop: Arc<AtomicBool>,
    mut closed: HashMap<String, u64>,
) {
    const RETRY_DELAY: Duration = Duration::from_millis(250);
    let timeout = Duration::from_millis(section.timeout_ms);
    let mut status_clock = 0;
    let mut record = |code: &str| {
        persist_linux_agent_status(
            &service,
            &health,
            &section.agent_id,
            code,
            monotonic_unix_time_ms(&mut status_clock),
        )
    };
    let mut contract = match linux_agent_contract(&section).and_then(|mut contract| {
        contract.start()?;
        Ok(contract)
    }) {
        Ok(contract) => contract,
        Err(error) => {
            eprintln!("IoTA Linux Agent contract start failed: {error}");
            health.set_linux_agent_ready(false);
            record("agent_startup_failed");
            return;
        }
    };
    let mut had_connection = false;
    // Record each distinct cause once per outage, even if the missing socket
    // appears with incorrect permissions while we are retrying.
    let mut reported = std::collections::BTreeSet::new();
    while !stop.load(Ordering::Acquire) {
        let connection = UnixLinuxAgentIpc::connect_with_mode(
            &section.socket_path,
            timeout,
            section.socket_mode,
        );
        if stop.load(Ordering::Acquire) {
            break;
        }
        let io = match connection {
            Ok(io) => io,
            Err(error) => {
                health.set_linux_agent_ready(false);
                if let Some(code) = linux_agent_connection_alert(&error, had_connection) {
                    if reported.insert(code) && !record(code) {
                        return;
                    }
                }
                wait_for_worker_stop(&stop, RETRY_DELAY);
                continue;
            }
        };
        let mut transport = LinuxAgentTransport::new(contract, io);
        let status_code = if had_connection {
            "agent_reconnected"
        } else {
            "agent_connected"
        };
        if !record(status_code) {
            return;
        }
        reported.clear();
        had_connection = true;
        health.set_linux_agent_ready(true);
        while !stop.load(Ordering::Acquire) {
            match transport.poll() {
                Ok(Some(ingress)) => {
                    if !fresh_agent_generation(&ingress, transport.contract_mut(), &mut closed) {
                        eprintln!("IoTA Linux Agent attempted to reuse a closed generation");
                        break;
                    }
                    let committed = ingest_linux_agent(&service, &health, ingress);
                    // Release the site lock before any socket write. A lost
                    // receipt is retriable, even if the insert already committed.
                    match committed {
                        Ok(Some((event, boot_id))) => {
                            if let Err(error) = transport.acknowledge_health(&event, boot_id) {
                                eprintln!("IoTA Linux Agent receipt failed: {error}");
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            eprintln!("IoTA Linux Agent persistence failed: {error}");
                            health.set_database_ready(false);
                            health.set_linux_agent_ready(false);
                            return;
                        }
                    }
                }
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                Err(error) => {
                    eprintln!("IoTA Linux Agent IPC disconnected or rejected input: {error}");
                    break;
                }
            }
        }
        contract = transport.into_contract();
        health.set_linux_agent_ready(false);
        closed = match close_agent_sessions(&service, &section, unix_time_ms()) {
            Ok(closed) => closed,
            Err(error) => {
                eprintln!("IoTA Linux Agent session close failed: {error}");
                health.set_database_ready(false);
                return;
            }
        };
        if stop.load(Ordering::Acquire) {
            break;
        }
        if !record("agent_disconnected") {
            return;
        }
        wait_for_worker_stop(&stop, RETRY_DELAY);
    }
    let _ = contract.stop();
    health.set_linux_agent_ready(false);
}

/// Only a durable queued alert can produce a receipt. Telemetry never
/// waits on the site lock or advances a device or health event cursor.
#[cfg(unix)]
fn ingest_linux_agent(
    service: &SharedSiteService,
    health: &HealthState,
    ingress: LinuxAgentIpcIngress,
) -> Result<Option<(iota_device::LinuxAgentHealthEvent, u64)>, RuntimeError> {
    let lock = || {
        service
            .lock()
            .map_err(|_| RuntimeError::LinuxAgentWorker("could not lock site service".into()))
    };
    match ingress {
        LinuxAgentIpcIngress::QueueStatus {
            reported_at_ms,
            status,
        } => {
            health.observe_linux_agent_queue(status, reported_at_ms, unix_time_ms());
        }
        LinuxAgentIpcIngress::Device { frame, .. } => {
            lock()?.ingest_live_frame(frame)?;
        }
        LinuxAgentIpcIngress::Health(event) => {
            lock()?.record_linux_agent_health_at(event, Some(unix_time_ms()))?
        }
        LinuxAgentIpcIngress::QueuedHealth { event, boot_id } => {
            lock()?.record_linux_agent_health_at(event.clone(), Some(unix_time_ms()))?;
            return Ok(Some((event, boot_id)));
        }
    }
    Ok(None)
}

#[cfg(unix)]
fn persist_linux_agent_status(
    service: &SharedSiteService,
    health: &HealthState,
    agent_id: &str,
    code: &str,
    occurred_at_ms: u64,
) -> bool {
    match service.lock() {
        Ok(mut service) => {
            if let Err(error) = service.record_linux_agent_status(agent_id, code, occurred_at_ms) {
                eprintln!("IoTA Linux Agent status persistence failed: {error}");
                health.set_database_ready(false);
                health.set_linux_agent_ready(false);
                false
            } else {
                true
            }
        }
        Err(_) => {
            eprintln!("IoTA Linux Agent worker could not lock site service");
            health.set_database_ready(false);
            health.set_linux_agent_ready(false);
            false
        }
    }
}

impl MqttWorker {
    fn start(
        config: &SiteConfig,
        service: SharedSiteService,
        health: HealthState,
        flows: Vec<FlowRegistration>,
        audit_log: Option<Arc<CredentialAuditLog>>,
    ) -> Result<Self, RuntimeError> {
        let (mqtt_config, username, password) =
            config.mqtt_config(config.mqtt.client_id.clone())?;
        let allowed_devices = config.mqtt.allowed_devices.clone();
        let receive_timeout = Duration::from_millis(config.mqtt.receive_timeout_ms);
        let connect_timeout = Duration::from_millis(config.mqtt.connect_timeout_ms);
        let reconnect_backoff = Duration::from_millis(config.mqtt.reconnect_backoff_ms);
        let dispatch_interval = Duration::from_millis(config.mqtt.dispatch_interval_ms);
        let credential_refresh_interval =
            Duration::from_millis(config.mqtt.credential_refresh_interval_ms);
        let initial_credentials = username.clone().zip(password.clone());
        let credential_names = (
            config.mqtt.username_env.clone(),
            config.mqtt.password_env.clone(),
        );
        let site_id = config.site.id.clone();
        let tls_paths = (
            config.mqtt.tls_ca_path.clone(),
            config.mqtt.tls_client_cert_path.clone(),
            config.mqtt.tls_client_key_path.clone(),
        );
        let dispatch_batch_size = config.mqtt.dispatch_batch_size;
        let run_published = config.http.run_published;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("iota-mqtt-worker".to_owned())
            .spawn(move || {
                let mut mqtt_config = mqtt_config;
                for device in allowed_devices {
                    if let Err(error) = mqtt_config.allow_device(device) {
                        health.set_mqtt_ready(false);
                        eprintln!("IoTA MQTT worker device configuration failed: {error}");
                        return;
                    }
                }
                let adapter = match MqttAdapter::new(
                    mqtt_config,
                    RumqttcConnection::new(username, password)
                        .with_receive_timeout(receive_timeout)
                        .with_connect_timeout(connect_timeout),
                ) {
                    Ok(adapter) => adapter,
                    Err(error) => {
                        health.set_mqtt_ready(false);
                        eprintln!("IoTA MQTT worker configuration failed: {error}");
                        return;
                    }
                };
                run_mqtt_worker(
                    adapter,
                    service,
                    health,
                    worker_stop,
                    reconnect_backoff,
                    dispatch_interval,
                    credential_refresh_interval,
                    credential_names,
                    initial_credentials,
                    tls_paths,
                    dispatch_batch_size,
                    flows,
                    audit_log,
                    site_id,
                    run_published,
                );
            })
            .map_err(|error| RuntimeError::MqttWorker(error.to_string()))?;
        Ok(Self { stop, thread })
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.thread.join();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_mqtt_worker(
    mut adapter: MqttAdapter<RumqttcConnection>,
    service: SharedSiteService,
    health: HealthState,
    stop: Arc<AtomicBool>,
    reconnect_backoff: Duration,
    dispatch_interval: Duration,
    credential_refresh_interval: Duration,
    credential_names: (Option<String>, Option<String>),
    initial_credentials: Option<(String, String)>,
    tls_paths: (Option<String>, Option<String>, Option<String>),
    dispatch_batch_size: u32,
    flows: Vec<FlowRegistration>,
    audit_log: Option<Arc<CredentialAuditLog>>,
    site_id: String,
    run_published: bool,
) {
    let mut connected = false;
    let mut next_dispatch = std::time::Instant::now();
    let mut next_scheduler = std::time::Instant::now();
    let mut next_credential_refresh = std::time::Instant::now() + credential_refresh_interval;
    let mut credentials = initial_credentials;
    let mut tls_fingerprint = read_tls_material_fingerprint(&tls_paths);
    let mut last_now_ms = 0;
    while !stop.load(Ordering::Acquire) {
        if !connected {
            let next_credentials = match read_rotated_credentials(&credential_names) {
                Ok(next_credentials) => next_credentials,
                Err(error) => {
                    eprintln!("IoTA MQTT credentials revoked while disconnected: {error}");
                    record_credential_audit(
                        audit_log.as_deref(),
                        &site_id,
                        credentials.as_ref(),
                        CredentialAuditAction::Revoked,
                        CredentialAuditResult::Failed,
                        error,
                    );
                    health.set_mqtt_ready(false);
                    let _ = adapter.stop();
                    break;
                }
            };
            if next_credentials != credentials {
                if let Some((username, password)) = next_credentials.clone() {
                    adapter
                        .connection_mut()
                        .set_credentials(Some(username), Some(password));
                }
                credentials = next_credentials;
            }
            if tls_paths.0.is_some() && read_tls_material_fingerprint(&tls_paths).is_none() {
                eprintln!("IoTA MQTT TLS material revoked while disconnected");
                record_credential_audit(
                    audit_log.as_deref(),
                    &site_id,
                    credentials.as_ref(),
                    CredentialAuditAction::Revoked,
                    CredentialAuditResult::Failed,
                    "configured TLS material is unavailable",
                );
                health.set_mqtt_ready(false);
                let _ = adapter.stop();
                break;
            }
            let result = if adapter.lifecycle() == MqttLifecycle::Created {
                adapter.connect()
            } else {
                adapter.reconnect()
            };
            match result {
                Ok(()) => {
                    connected = true;
                    health.set_mqtt_ready(true);
                    next_dispatch = std::time::Instant::now();
                }
                Err(error) => {
                    health.set_mqtt_ready(false);
                    eprintln!("IoTA MQTT worker connection failed: {error}");
                    wait_for_worker_stop(&stop, reconnect_backoff);
                    continue;
                }
            }
        }

        let now_ms = monotonic_unix_time_ms(&mut last_now_ms);
        if std::time::Instant::now() >= next_credential_refresh {
            next_credential_refresh = std::time::Instant::now() + credential_refresh_interval;
            let next_credentials = match read_rotated_credentials(&credential_names) {
                Ok(next_credentials) => next_credentials,
                Err(error) => {
                    eprintln!("IoTA MQTT credentials revoked: {error}");
                    record_credential_audit(
                        audit_log.as_deref(),
                        &site_id,
                        credentials.as_ref(),
                        CredentialAuditAction::Revoked,
                        CredentialAuditResult::Failed,
                        error,
                    );
                    health.set_mqtt_ready(false);
                    let _ = adapter.stop();
                    break;
                }
            };
            if next_credentials != credentials {
                if let Some((username, password)) = next_credentials.clone() {
                    adapter
                        .connection_mut()
                        .set_credentials(Some(username), Some(password));
                    credentials = next_credentials;
                    if let Err(error) = adapter.reconnect() {
                        connected = false;
                        health.set_mqtt_ready(false);
                        eprintln!("IoTA MQTT credential rotation reconnect failed: {error}");
                        continue;
                    }
                    connected = true;
                    health.set_mqtt_ready(true);
                }
            }
            if tls_paths.0.is_some() {
                match read_tls_material_fingerprint(&tls_paths) {
                    Some(next_fingerprint) if Some(next_fingerprint) != tls_fingerprint => {
                        if let Err(error) = adapter.reconnect() {
                            connected = false;
                            health.set_mqtt_ready(false);
                            eprintln!("IoTA MQTT TLS material rotation reconnect failed: {error}");
                            continue;
                        }
                        tls_fingerprint = Some(next_fingerprint);
                        connected = true;
                        health.set_mqtt_ready(true);
                    }
                    None => {
                        eprintln!(
                            "IoTA MQTT TLS material revoked because a configured file is unavailable"
                        );
                        record_credential_audit(
                            audit_log.as_deref(),
                            &site_id,
                            credentials.as_ref(),
                            CredentialAuditAction::Revoked,
                            CredentialAuditResult::Failed,
                            "configured TLS material is unavailable",
                        );
                        health.set_mqtt_ready(false);
                        let _ = adapter.stop();
                        break;
                    }
                    _ => {}
                }
            }
        }
        let mut scheduler_wakeup = false;
        match adapter.receive_frame(now_ms) {
            Ok(Some(frame)) => match service.lock() {
                Ok(mut service) => {
                    if let Err(error) = service.ingest_live_frame(frame.frame) {
                        eprintln!("IoTA MQTT ingress persistence failed: {error}");
                        // The adapter has already accepted the frame in its
                        // in-memory contract. Continuing after a durable
                        // write failure would make duplicate and session
                        // decisions diverge from SQLite. Stop the worker and
                        // let readiness expose the failure until recovery.
                        health.set_database_ready(false);
                        health.set_mqtt_ready(false);
                        break;
                    }
                    scheduler_wakeup = true;
                }
                Err(_) => {
                    eprintln!("IoTA MQTT worker could not lock site service");
                    health.set_database_ready(false);
                    health.set_mqtt_ready(false);
                    break;
                }
            },
            Ok(None) => {}
            Err(MqttAdapterError::Connection(_)) => {
                connected = false;
                health.set_mqtt_ready(false);
                continue;
            }
            Err(error) => {
                // Invalid device payloads and stale sessions are rejected by
                // the adapter contract and do not require reconnecting.
                eprintln!("IoTA MQTT ingress rejected: {error}");
            }
        }

        if scheduler_wakeup || std::time::Instant::now() >= next_scheduler {
            if !flows.is_empty() || run_published {
                match service.lock() {
                    Ok(mut service) => {
                        if !flows.is_empty() {
                            if let Err(error) =
                                run_registered_schedulers(&mut service, &flows, now_ms)
                            {
                                eprintln!("IoTA scheduler pass failed: {error}");
                                health.set_database_ready(false);
                                health.set_mqtt_ready(false);
                                break;
                            }
                        }
                        if run_published {
                            if let Err(error) = run_live_schedulers(&mut service, now_ms) {
                                eprintln!("IoTA live scheduler pass failed: {error}");
                                health.set_database_ready(false);
                                health.set_mqtt_ready(false);
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        eprintln!("IoTA scheduler could not lock site service");
                        health.set_database_ready(false);
                        health.set_mqtt_ready(false);
                        break;
                    }
                }
            }
            next_scheduler = std::time::Instant::now() + dispatch_interval;
        }

        if std::time::Instant::now() >= next_dispatch {
            if !dispatch_commands(
                &mut adapter,
                &service,
                dispatch_batch_size,
                &health,
                &mut connected,
                now_ms,
            ) {
                next_dispatch = std::time::Instant::now() + reconnect_backoff;
            } else {
                next_dispatch = std::time::Instant::now() + dispatch_interval;
            }
        }
    }
    health.set_mqtt_ready(false);
    let _ = adapter.stop();
}

fn read_tls_material_fingerprint(
    paths: &(Option<String>, Option<String>, Option<String>),
) -> Option<u64> {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for path in [&paths.0, &paths.1, &paths.2].into_iter().flatten() {
        path.hash(&mut hasher);
        let bytes = fs::read(path).ok()?;
        bytes.hash(&mut hasher);
    }
    Some(hasher.finish())
}

fn read_rotated_credentials(
    names: &(Option<String>, Option<String>),
) -> Result<Option<(String, String)>, &'static str> {
    let Some((username_name, password_name)) = names.0.as_deref().zip(names.1.as_deref()) else {
        return Ok(None);
    };
    let username =
        env::var(username_name).map_err(|_| "username environment variable is missing")?;
    let password =
        env::var(password_name).map_err(|_| "password environment variable is missing")?;
    validate_rotated_credentials(Some(username), Some(password))
}

fn record_credential_audit(
    audit_log: Option<&CredentialAuditLog>,
    site_id: &str,
    credentials: Option<&(String, String)>,
    action: CredentialAuditAction,
    result: CredentialAuditResult,
    reason: &str,
) {
    let Some(audit_log) = audit_log else {
        return;
    };
    let credential_id = credentials
        .map(|(username, _)| username.as_str())
        .unwrap_or("unavailable");
    let record = CredentialAuditRecord::new(
        site_id,
        "site-service",
        credential_id,
        action,
        result,
        reason,
        format!("mqtt-revocation-{}", unix_time_ms()),
        unix_time_ms(),
    );
    if let Err(error) = audit_log.append(&record) {
        eprintln!("IoTA credential audit append failed: {error}");
    }
}

fn validate_rotated_credentials(
    username: Option<String>,
    password: Option<String>,
) -> Result<Option<(String, String)>, &'static str> {
    let (Some(username), Some(password)) = (username, password) else {
        return Err("configured MQTT credential is missing");
    };
    if username.is_empty() || password.is_empty() {
        return Err("configured MQTT credential is empty");
    }
    Ok(Some((username, password)))
}

fn dispatch_commands(
    adapter: &mut MqttAdapter<RumqttcConnection>,
    service: &SharedSiteService,
    limit: u32,
    health: &HealthState,
    connected: &mut bool,
    now_ms: u64,
) -> bool {
    let claimed = match service.lock() {
        Ok(mut service) => match service
            .expire_commands(now_ms)
            .and_then(|_| service.claim_commands(now_ms, limit))
        {
            Ok(items) => items,
            Err(error) => {
                eprintln!("IoTA MQTT outbox claim failed: {error}");
                return true;
            }
        },
        Err(_) => {
            eprintln!("IoTA MQTT worker could not lock site service");
            *connected = false;
            health.set_mqtt_ready(false);
            return false;
        }
    };
    for (index, item) in claimed.iter().enumerate() {
        match adapter.device_ready_for(&item.topic) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("IoTA MQTT dispatch target not ready {}", item.command_id);
                if !release_claimed_commands(&claimed[index..], service, health) {
                    return false;
                }
                return true;
            }
            Err(error) => {
                eprintln!("IoTA MQTT command target validation failed: {error}");
                match service.lock() {
                    Ok(mut service) => {
                        if let Err(error) =
                            service.finish_command(&item.command_id, OutboxState::Failed)
                        {
                            eprintln!(
                                "IoTA MQTT failed to record rejected command {}: {error}",
                                item.command_id
                            );
                            health.set_database_ready(false);
                            health.set_mqtt_ready(false);
                            return false;
                        }
                    }
                    Err(_) => {
                        eprintln!("IoTA MQTT worker could not lock site service");
                        health.set_database_ready(false);
                        health.set_mqtt_ready(false);
                        return false;
                    }
                }
                continue;
            }
        }
        let outcome = match publish_outbox_item(adapter, now_ms, item) {
            Ok(PublishStatus::Accepted) => OutboxState::Sent,
            Ok(PublishStatus::Uncertain) => OutboxState::Uncertain,
            Ok(PublishStatus::Rejected(_)) => OutboxState::Failed,
            Err(MqttAdapterError::Connection(MqttConnectionError::Uncertain(_))) => {
                *connected = false;
                health.set_mqtt_ready(false);
                OutboxState::Uncertain
            }
            Err(MqttAdapterError::Connection(_)) => {
                *connected = false;
                health.set_mqtt_ready(false);
                // A transport failure after the client accepted the write
                // leaves delivery uncertain. Keep the durable claim visible
                // for reconciliation instead of claiming a definite reject.
                OutboxState::Uncertain
            }
            Err(error) => {
                eprintln!("IoTA MQTT outbox publish rejected: {error}");
                OutboxState::Failed
            }
        };
        match service.lock() {
            Ok(mut service) => {
                if let Err(error) = service.finish_command(&item.command_id, outcome) {
                    eprintln!("IoTA MQTT outbox completion failed: {error}");
                    health.set_database_ready(false);
                    health.set_mqtt_ready(false);
                    return false;
                }
            }
            Err(_) => {
                eprintln!("IoTA MQTT worker could not lock site service");
                health.set_database_ready(false);
                health.set_mqtt_ready(false);
                return false;
            }
        }
        if !*connected {
            // The remaining items were durably claimed before the transport
            // failed. Resolve every claim so a reconnect cannot leave them
            // stranded in `Dispatching` forever.
            for pending in claimed.iter().skip(index + 1) {
                match service.lock() {
                    Ok(mut service) => {
                        if let Err(error) =
                            service.finish_command(&pending.command_id, OutboxState::Uncertain)
                        {
                            eprintln!(
                                "IoTA MQTT unresolved outbox completion failed for {}: {error}",
                                pending.command_id
                            );
                            health.set_database_ready(false);
                            health.set_mqtt_ready(false);
                            return false;
                        }
                    }
                    Err(_) => {
                        eprintln!("IoTA MQTT worker could not lock site service");
                        health.set_database_ready(false);
                        health.set_mqtt_ready(false);
                        return false;
                    }
                }
            }
            return false;
        }
    }
    true
}

fn release_claimed_commands(
    claimed: &[OutboxItem],
    service: &SharedSiteService,
    health: &HealthState,
) -> bool {
    let Ok(mut service) = service.lock() else {
        eprintln!("IoTA MQTT worker could not lock site service");
        health.set_database_ready(false);
        health.set_mqtt_ready(false);
        return false;
    };
    for item in claimed {
        if let Err(error) = service.release_command(&item.command_id) {
            eprintln!(
                "IoTA MQTT could not release command {} while device was offline: {error}",
                item.command_id
            );
            health.set_database_ready(false);
            health.set_mqtt_ready(false);
            return false;
        }
    }
    true
}

fn publish_outbox_item(
    adapter: &mut MqttAdapter<RumqttcConnection>,
    now_ms: u64,
    item: &OutboxItem,
) -> Result<PublishStatus, MqttAdapterError> {
    let command = iota_device::OutboundCommand {
        topic: item.topic.clone(),
        payload: item.payload.clone(),
        command_id: item.command_id.clone(),
        expires_at_ms: item.expires_at_ms,
    };
    Ok(adapter.publish_command(now_ms, command)?.status)
}

fn run_registered_schedulers(
    service: &mut SiteService,
    flows: &[FlowRegistration],
    now_ms: u64,
) -> Result<(), RuntimeError> {
    if flows.is_empty() {
        return Ok(());
    }
    let persisted = service.persisted()?;
    for registration in flows {
        let cursor = service
            .load_flow_cursor(
                &registration.flow.flow_id,
                registration.flow.revision,
                &registration.run_id,
            )?
            .unwrap_or(FlowCursor {
                site_id: registration.flow.site_id.clone(),
                flow_id: registration.flow.flow_id.clone(),
                revision: registration.flow.revision,
                run_id: registration.run_id.clone(),
                last_event_id: 0,
                state: FlowRunState::Running,
            });
        if cursor.state != FlowRunState::Running {
            continue;
        }
        let mut scheduler = OnlineScheduler::new(
            registration.flow.clone(),
            registration.catalog.clone(),
            cursor,
        );
        let mut bridge = RuntimeEventBridge::new();
        let mut scheduled = Vec::new();
        for event in &persisted.events {
            if event.kind == iota_site::SiteEventKind::Command {
                // Commands generated by this flow carry their node in the
                // stable ID. Older/manual commands remain transport evidence
                // and are ignored for flow ACK routing.
                if let Err(iota_scheduler::BridgeError::MissingCommandNode { .. }) = bridge
                    .remember_command_event_for_flow(
                        event,
                        &registration.flow,
                        &registration.run_id,
                    )
                {
                    continue;
                }
            }
            let inputs = bridge
                .ingest_for_catalog(event, &registration.catalog)
                .map_err(|error| RuntimeError::MqttWorker(error.to_string()))?;
            scheduled.extend(inputs);
        }
        if let Some(last_event) = persisted.events.last() {
            let last_input_time = scheduled
                .last()
                .map(|event| simulation_event_time(&event.event))
                .unwrap_or(last_event.received_at_ms);
            if now_ms >= last_input_time {
                scheduled.push(ScheduledEvent {
                    event_id: last_event.event_id,
                    event: iota_flow_graph::SimulationEvent::Tick { at_ms: now_ms },
                });
            }
        }
        if !scheduled.is_empty() {
            let previous_run = service.load_flow_run(
                &registration.flow.flow_id,
                registration.flow.revision,
                &registration.run_id,
            )?;
            let device_revisions = service
                .snapshot(None)
                .devices
                .into_iter()
                .map(|device| (device.device_id, device.manifest_revision))
                .collect();
            let result = scheduler
                .plan_once_with_device_revisions(service, &scheduled, &device_revisions)
                .map_err(|error| RuntimeError::MqttWorker(error.to_string()))?;
            let path = result
                .schedule
                .report
                .path
                .iter()
                .map(|entry| FlowRunPathEntry {
                    at_ms: entry.at_ms,
                    node_id: entry.node_id.clone(),
                    port: entry.port.clone(),
                    reason: entry.reason.clone(),
                })
                .collect();
            let mut command_ids = previous_run
                .as_ref()
                .map_or_else(Vec::new, |record| record.command_ids.clone());
            for command_id in result.command_events.iter().filter_map(|event| {
                match iota_protocol::decode(&event.topic, &event.payload).ok() {
                    Some(iota_protocol::Message::Command(command)) => Some(command.command_id),
                    _ => None,
                }
            }) {
                if !command_ids.contains(&command_id) {
                    command_ids.push(command_id);
                }
            }
            let run = FlowRunRecord {
                site_id: registration.flow.site_id.clone(),
                flow_id: registration.flow.flow_id.clone(),
                revision: registration.flow.revision,
                run_id: registration.run_id.clone(),
                state: result.schedule.next_cursor.state,
                last_event_id: result.schedule.next_cursor.last_event_id,
                trigger_event_id: previous_run
                    .as_ref()
                    .and_then(|record| record.trigger_event_id)
                    .or_else(|| scheduled.first().map(|event| event.event_id)),
                started_at_ms: previous_run.as_ref().map_or_else(
                    || {
                        scheduled
                            .first()
                            .map_or(0, |event| simulation_event_time(&event.event))
                    },
                    |record| record.started_at_ms,
                ),
                path,
                command_ids,
            };
            scheduler
                .commit_plan(service, &result, Some(&run))
                .map_err(|error| RuntimeError::MqttWorker(error.to_string()))?;
        }
    }
    Ok(())
}

/// Runs each persisted reviewed flow from its activation boundary.
fn run_live_schedulers(service: &mut SiteService, now_ms: u64) -> Result<(), RuntimeError> {
    let live_flows = service.live_flows()?;
    if live_flows.is_empty() {
        return Ok(());
    }
    let catalog = service.live_catalog()?;
    let catalog_digest = service.catalog_digest()?;
    let persisted = service.persisted()?;
    let device_revisions = service
        .snapshot(None)
        .devices
        .into_iter()
        .map(|device| (device.device_id, device.manifest_revision))
        .collect();
    for live in live_flows {
        if live.paused {
            continue;
        }
        // A release is bound to the exact confirmed device catalog observed
        // during review. A manifest revision change, device confirmation
        // change, or device removal changes this digest. Keep the activity
        // stored for audit and reconciliation, but refuse to create new
        // command events until it is reviewed and published again.
        if live.catalog_digest != catalog_digest {
            continue;
        }
        let flow: FlowDefinition =
            serde_json::from_str(&live.release.flow_json).map_err(|error| {
                RuntimeError::MqttWorker(format!("live flow decode failed: {error}"))
            })?;
        compile(&flow, &catalog).map_err(|error| {
            RuntimeError::MqttWorker(format!("live flow compile failed: {error}"))
        })?;
        let run_id = format!(
            "live-{}-{}-{}",
            live.generation, live.since_event_id, live.release.revision
        );
        let cursor = service
            .load_flow_cursor(&flow.flow_id, flow.revision, &run_id)?
            .unwrap_or(FlowCursor {
                site_id: flow.site_id.clone(),
                flow_id: flow.flow_id.clone(),
                revision: flow.revision,
                run_id: run_id.clone(),
                last_event_id: live.since_event_id,
                state: FlowRunState::Running,
            });
        if cursor.state != FlowRunState::Running {
            continue;
        }
        let mut scheduler = OnlineScheduler::new(flow.clone(), catalog.clone(), cursor);
        let mut bridge = RuntimeEventBridge::new();
        let mut scheduled = Vec::new();
        for event in &persisted.events {
            if event.kind == iota_site::SiteEventKind::Command {
                if let Err(iota_scheduler::BridgeError::MissingCommandNode { .. }) =
                    bridge.remember_command_event_for_flow(event, &flow, &run_id)
                {
                    continue;
                }
            }
            let inputs = bridge
                .ingest_for_catalog(event, &catalog)
                .map_err(|error| RuntimeError::MqttWorker(error.to_string()))?;
            if event.event_id > live.since_event_id {
                scheduled.extend(inputs);
            }
        }
        if let Some(last_event) = persisted.events.last() {
            if last_event.event_id > live.since_event_id && now_ms >= last_event.received_at_ms {
                scheduled.push(ScheduledEvent {
                    event_id: last_event.event_id,
                    event: iota_flow_graph::SimulationEvent::Tick { at_ms: now_ms },
                });
            }
        }
        if scheduled.is_empty() {
            continue;
        }
        let previous_run = service.load_flow_run(&flow.flow_id, flow.revision, &run_id)?;
        let result = scheduler
            .plan_once_with_device_revisions(service, &scheduled, &device_revisions)
            .map_err(|error| RuntimeError::MqttWorker(error.to_string()))?;
        let path = result
            .schedule
            .report
            .path
            .iter()
            .map(|entry| FlowRunPathEntry {
                at_ms: entry.at_ms,
                node_id: entry.node_id.clone(),
                port: entry.port.clone(),
                reason: entry.reason.clone(),
            })
            .collect();
        let mut command_ids = previous_run
            .as_ref()
            .map_or_else(Vec::new, |record| record.command_ids.clone());
        for command_id in result.command_events.iter().filter_map(|event| {
            match iota_protocol::decode(&event.topic, &event.payload).ok() {
                Some(iota_protocol::Message::Command(command)) => Some(command.command_id),
                _ => None,
            }
        }) {
            if !command_ids.contains(&command_id) {
                command_ids.push(command_id);
            }
        }
        let run = FlowRunRecord {
            site_id: flow.site_id.clone(),
            flow_id: flow.flow_id.clone(),
            revision: flow.revision,
            run_id: run_id.clone(),
            state: result.schedule.next_cursor.state,
            last_event_id: result.schedule.next_cursor.last_event_id,
            trigger_event_id: previous_run
                .as_ref()
                .and_then(|record| record.trigger_event_id)
                .or_else(|| scheduled.first().map(|event| event.event_id)),
            started_at_ms: previous_run.as_ref().map_or_else(
                || {
                    scheduled
                        .first()
                        .map_or(0, |event| simulation_event_time(&event.event))
                },
                |record| record.started_at_ms,
            ),
            path,
            command_ids,
        };
        scheduler
            .commit_plan(service, &result, Some(&run))
            .map_err(|error| RuntimeError::MqttWorker(error.to_string()))?;
    }
    Ok(())
}

fn simulation_event_time(event: &iota_flow_graph::SimulationEvent) -> u64 {
    match event {
        iota_flow_graph::SimulationEvent::PointReport { at_ms, .. }
        | iota_flow_graph::SimulationEvent::CommandApplied { at_ms, .. }
        | iota_flow_graph::SimulationEvent::CommandUnknown { at_ms, .. }
        | iota_flow_graph::SimulationEvent::Tick { at_ms } => *at_ms,
    }
}

fn wait_for_worker_stop(stop: &AtomicBool, duration: Duration) {
    let started = std::time::Instant::now();
    while !stop.load(Ordering::Acquire) && started.elapsed() < duration {
        thread::sleep(Duration::from_millis(10).min(duration.saturating_sub(started.elapsed())));
    }
}

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn monotonic_unix_time_ms(last: &mut u64) -> u64 {
    let now = unix_time_ms();
    if now > *last {
        *last = now;
    }
    *last
}

/// A validated site process assembled from [`SiteConfig`].
pub struct SiteProcess {
    config: SiteConfig,
    config_path: Option<PathBuf>,
    health: HealthState,
    flows: Vec<FlowRegistration>,
}

impl SiteProcess {
    /// Validates configuration and creates lifecycle state.
    pub fn new(config: SiteConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        let health = HealthState::new();
        health.set_site_ready(true);
        if !config.mqtt.enabled {
            health.set_mqtt_ready(true);
        }
        health.set_broker_required(config.broker.enabled || config.broker.external_process_enabled);
        if config.linux_agent.enabled {
            health.configure_linux_agent(&config.site.id, &config.linux_agent.agent_id);
        }
        Ok(Self {
            config,
            config_path: None,
            health,
            flows: Vec::new(),
        })
    }

    /// Load a file-backed process. Managed sites accept Unix SIGHUP for
    /// validated security-only updates from this exact configuration path.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let mut process = Self::new(load_config(path)?)?;
        process.config_path = Some(path.to_owned());
        Ok(process)
    }

    /// Registers a flow that will be evaluated by the online scheduler worker.
    pub fn register_flow(&mut self, registration: FlowRegistration) -> Result<(), ConfigError> {
        if registration.flow.site_id != self.config.site.id || registration.run_id.trim().is_empty()
        {
            return Err(ConfigError::Invalid(
                "flow registration site or run_id is invalid".into(),
            ));
        }
        compile(&registration.flow, &registration.catalog).map_err(|error| {
            ConfigError::Invalid(format!("flow registration is invalid: {error}"))
        })?;
        self.flows.push(registration);
        Ok(())
    }

    /// Returns the shared health state used by the HTTP router.
    #[must_use]
    pub fn health(&self) -> HealthState {
        self.health.clone()
    }

    /// Runs the process until the supplied shutdown future resolves.
    pub async fn run_until<F>(self, shutdown: F) -> Result<RunReport, RuntimeError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        // Keep the static startup contract: invalid credentials must not create a DB.
        let users = if self.config.http.manage_accounts {
            None
        } else {
            Some(self.config.http.directory(&self.config.site.id, None)?)
        };
        let service = match self.config.site.database_backend {
            DatabaseBackend::Sqlite => {
                SiteService::open(&self.config.site.database_path, &self.config.site.id)?
            }
            DatabaseBackend::Timescaledb => {
                let url = self
                    .config
                    .site
                    .database_url
                    .clone()
                    .or_else(|| {
                        self.config
                            .site
                            .database_url_env
                            .as_deref()
                            .and_then(|name| env::var(name).ok())
                    })
                    .or_else(|| {
                        self.config
                            .site
                            .database_url_file
                            .as_ref()
                            .and_then(|path| fs::read_to_string(path).ok())
                    })
                    .ok_or_else(|| {
                        RuntimeError::Config(ConfigError::Invalid(
                            "TimescaleDB URL environment variable is missing".into(),
                        ))
                    })?;
                tokio::task::spawn_blocking(
                    move || -> Result<(), iota_storage::TimescaleDbError> {
                        let url = url.trim().to_owned();
                        let config = TimescaleDbConfig::new(url)?;
                        let mut store = TimescaleDbStore::connect(&config)?;
                        let health = store.health()?;
                        if !health.hypertables_ready {
                            return Err(iota_storage::TimescaleDbError::InvalidSchema(
                                "TimescaleDB hypertables are incomplete".into(),
                            ));
                        }
                        Ok(())
                    },
                )
                .await
                .map_err(|error| RuntimeError::TimescaleDbStartup(error.to_string()))??;
                return Err(RuntimeError::TimescaleDbAdapterPending);
            }
        };
        let shared_service = iota_http::shared_service(service);
        self.run_with_users(shared_service, users, shutdown).await
    }

    /// Runs the process against a caller-owned site service handle.
    ///
    /// HTTP, MQTT and a scheduler can use this entry point to share one
    /// in-memory projection and SQLite connection. This prevents a second
    /// writer from assigning event IDs from a stale projection.
    /// The supplied token is ignored when per-person users are configured.
    pub async fn run_until_with_shared_service<F>(
        self,
        shared_service: SharedSiteService,
        token: impl Into<String>,
        shutdown: F,
    ) -> Result<RunReport, RuntimeError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let users = if self.config.http.manage_accounts {
            None
        } else {
            Some(
                self.config
                    .http
                    .directory(&self.config.site.id, Some(token.into()))?,
            )
        };
        self.run_with_users(shared_service, users, shutdown).await
    }

    async fn run_with_users<F>(
        self,
        shared_service: SharedSiteService,
        users: Option<UserDirectory>,
        shutdown: F,
    ) -> Result<RunReport, RuntimeError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        // On restart never resolve bootstrap variables or a legacy fallback.
        let users = match users {
            Some(users) => users,
            None => {
                let service = shared_service
                    .lock()
                    .map_err(|_| HttpConfigError::AccountInitialization)?;
                if !service.is_file_backed() {
                    return Err(ConfigError::Invalid(
                        "http.manage_accounts requires a file-backed site database".into(),
                    )
                    .into());
                }
                let initialized = service.has_accounts()?;
                drop(service);
                if initialized {
                    UserDirectory::restore_managed(&self.config.site.id)
                } else {
                    self.config.http.directory(&self.config.site.id, None)?
                }
            }
        };
        let security =
            security::SecurityRuntime::prepare(&self.config, self.config_path, &shared_service)?;
        let metric_notifier = metrics::prepare(&shared_service)?;
        let users = security.bind(users)?;
        let mut http_catalog = PointCatalog::new();
        for registration in &self.flows {
            http_catalog.extend(&registration.catalog);
        }
        let app: Router = router_with_users(
            Arc::clone(&shared_service),
            users,
            self.health.clone(),
            http_catalog,
            self.config.http.run_published,
        )?;
        security.audit_startup().await?;
        if !self.config.broker.external_process_enabled {
            self.config.write_external_acl()?;
        }
        let mut external_deployer = if self.config.broker.external_process_enabled {
            self.config.external_deployer()?
        } else {
            None
        };
        let external_broker_ready = if let Some(deployer) = external_deployer.as_mut() {
            let status = deployer
                .start()
                .map_err(RuntimeError::ExternalBrokerDeployment)?;
            let ready = wait_for_external_broker(status.listen).await?;
            if !ready {
                return Err(RuntimeError::ExternalBrokerUnavailable {
                    address: status.listen,
                });
            }
            true
        } else {
            false
        };
        self.health.set_database_ready(true);
        if let Ok(mut service) = shared_service.lock() {
            service.recover_transport_claims()?;
            let linux = &self.config.linux_agent;
            service.bind_agent_configuration(linux.remote_configuration.then(|| {
                iota_protocol::configuration::AgentTarget {
                    site_id: self.config.site.id.clone(),
                    device_id: linux.bindings[0].device_id.clone(),
                    agent_id: linux.agent_id.clone(),
                }
            }))?;
        }
        // Invalidate replayed online flags before either transport or HTTP
        // can observe devices left active by the previous process.
        #[cfg(unix)]
        let closed = if self.config.linux_agent.enabled {
            close_agent_sessions(&shared_service, &self.config.linux_agent, unix_time_ms())?
        } else {
            HashMap::new()
        };
        let listener = TcpListener::bind(self.config.http.bind).await?;
        self.health.set_http_ready(true);

        let broker_thread = if self.config.broker.enabled {
            let settings = self.config.broker_settings()?;
            Some(spawn_broker(settings)?)
        } else {
            None
        };
        let broker_listener_ready = match broker_thread.as_ref() {
            Some(handle) => wait_for_broker(self.config.broker.listen, handle).await?,
            None => false,
        };
        self.health
            .set_broker_listener_ready(broker_listener_ready || external_broker_ready);

        let mqtt_worker = if self.config.mqtt.enabled {
            let audit_log = self
                .config
                .broker
                .credential_audit_path
                .as_ref()
                .map(CredentialAuditLog::open)
                .transpose()
                .map_err(RuntimeError::CredentialAudit)?
                .map(Arc::new);
            Some(MqttWorker::start(
                &self.config,
                Arc::clone(&shared_service),
                self.health.clone(),
                self.flows.clone(),
                audit_log,
            )?)
        } else {
            self.health.set_mqtt_ready(true);
            None
        };

        #[cfg(unix)]
        let linux_agent_worker = if self.config.linux_agent.enabled {
            Some(LinuxAgentWorker::start(
                &self.config,
                Arc::clone(&shared_service),
                self.health.clone(),
                closed,
            )?)
        } else {
            None
        };

        let health = self.health.clone();
        let http = security.serve(listener, app, async move {
            shutdown.await;
            health.begin_shutdown();
            health.set_http_ready(false);
        });
        tokio::select! {
            result=http=>result?,
            ()=metrics::maintain(shared_service,metric_notifier)=>unreachable!(),
        }
        let mqtt_adapter_ready = self.health.snapshot().mqtt_ready;
        if let Some(worker) = mqtt_worker {
            worker.stop();
        }
        let linux_agent_ready = self.health.snapshot().linux_agent_ready;
        #[cfg(unix)]
        if let Some(worker) = linux_agent_worker {
            worker.stop(&self.health);
        }
        if let Some(deployer) = external_deployer.as_mut() {
            deployer
                .stop()
                .map_err(RuntimeError::ExternalBrokerDeployment)?;
        }
        drop(broker_thread);
        Ok(RunReport {
            http_bound: true,
            broker_enabled: self.config.broker.enabled,
            broker_listener_ready,
            mqtt_adapter_ready,
            linux_agent_ready,
            broker_graceful_shutdown_supported: false,
            broker_thread_detached: self.config.broker.enabled,
            external_broker_enabled: self.config.broker.external_process_enabled,
            external_broker_ready,
            external_broker_graceful_shutdown_supported: external_broker_ready,
        })
    }

    /// Runs until SIGINT or SIGTERM is received.
    #[cfg(unix)]
    pub async fn run(self) -> Result<RunReport, RuntimeError> {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).map_err(RuntimeError::HttpIo)?;
        self.run_until(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
        })
        .await
    }

    /// Runs until Ctrl-C is received on platforms without Unix signals.
    #[cfg(not(unix))]
    pub async fn run(self) -> Result<RunReport, RuntimeError> {
        self.run_until(tokio::signal::ctrl_c()).await
    }
}

async fn wait_for_broker(
    address: SocketAddr,
    broker_thread: &std::thread::JoinHandle<Result<(), String>>,
) -> Result<bool, RuntimeError> {
    for _ in 0..20 {
        if TcpStream::connect(address).await.is_ok() {
            return Ok(true);
        }
        if broker_thread.is_finished() {
            return Err(RuntimeError::BrokerUnavailable { address });
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if broker_thread.is_finished() {
        Err(RuntimeError::BrokerUnavailable { address })
    } else {
        Ok(false)
    }
}

async fn wait_for_external_broker(address: SocketAddr) -> Result<bool, RuntimeError> {
    for _ in 0..40 {
        if TcpStream::connect(address).await.is_ok() {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &[u8] =
        br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;

    fn onboard(service: &mut SiteService, device: &str, boot_id: u64, offset: u64) {
        service
            .ingest(offset, &format!("iota/v1/lab/{device}/manifest"), MANIFEST)
            .expect("manifest");
        service
            .ingest(
                offset + 1,
                &format!("iota/v1/lab/{device}/availability"),
                format!(r#"{{"boot_id":{boot_id},"online":true}}"#).as_bytes(),
            )
            .expect("availability");
        service
            .ingest(
                offset + 2,
                &format!("iota/v1/lab/{device}/report"),
                format!(
                    r#"{{"boot_id":{boot_id},"seq":1,"revision":1,"sampled_at_ms":{offset},"values":{{"power":false,"rpm":0}}}}"#
                )
                .as_bytes(),
            )
            .expect("report");
    }

    #[test]
    fn releasing_an_offline_batch_does_not_leave_later_claims_dispatching() {
        let shared = iota_http::shared_service(SiteService::open_in_memory("lab").expect("site"));
        let claimed = {
            let mut service = shared.lock().expect("service lock");
            onboard(&mut service, "fan-01", 1, 100);
            onboard(&mut service, "fan-02", 1, 110);
            service
                .ingest(
                    120,
                    "iota/v1/lab/fan-02/command",
                    br#"{"boot_id":1,"revision":1,"command_id":"cmd-offline","point":"power","value":true,"expires_at_ms":10000}"#,
                )
                .expect("offline command");
            service
                .ingest(
                    121,
                    "iota/v1/lab/fan-01/command",
                    br#"{"boot_id":1,"revision":1,"command_id":"cmd-online","point":"power","value":true,"expires_at_ms":10000}"#,
                )
                .expect("online command");
            service.claim_commands(200, 2).expect("claim batch")
        };
        let health = HealthState::new();
        health.set_database_ready(true);
        health.set_mqtt_ready(true);
        assert!(release_claimed_commands(&claimed, &shared, &health));

        let service = shared.lock().expect("service lock");
        assert_eq!(
            service
                .command("cmd-offline")
                .expect("lookup")
                .unwrap()
                .state,
            OutboxState::Pending
        );
        assert_eq!(
            service
                .command("cmd-online")
                .expect("lookup")
                .unwrap()
                .state,
            OutboxState::Pending
        );
    }

    #[test]
    fn rotated_credentials_are_required_as_a_non_empty_pair() {
        assert_eq!(
            validate_rotated_credentials(
                Some("site-service".to_owned()),
                Some("secret".to_owned())
            )
            .expect("credentials"),
            Some(("site-service".to_owned(), "secret".to_owned()))
        );
        assert!(validate_rotated_credentials(Some("site-service".to_owned()), None).is_err());
        assert!(
            validate_rotated_credentials(Some(String::new()), Some("secret".to_owned())).is_err()
        );
    }
}
