//! MQTT transport adapter for the IoTA device contract.
//!
//! The crate deliberately stops at an injectable connection boundary. It owns
//! MQTT topic authorization, connection lifecycle and the handoff to
//! [`iota_device::AdapterContract`], while a production process supplies the
//! broker client through [`MqttConnection`]. No socket, credential or system
//! clock is accessed here.

use std::collections::BTreeSet;
use std::fmt;

use iota_device::{
    ADAPTER_CONTRACT_VERSION, AdapterCapabilities, AdapterContract, AdapterDescriptor,
    AdapterDisposition, AdapterError, AdapterFrame, AdapterKind, AdapterLifecycle, OutboundCommand,
    SourceIdentity, TransportError, encode_command,
};
use iota_protocol::{
    Command, CommandDisposition, DecodeError, Message, Topic, TopicKind, decode, parse_topic,
};
use thiserror::Error;

pub mod agent;
mod rumqttc_client;

pub use rumqttc_client::RumqttcConnection;

/// A connection-level publish result. Acceptance only means that the broker
/// client accepted the handoff. Device application still requires an ACK and
/// read-back report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublishStatus {
    /// The client accepted the publish for delivery.
    Accepted,
    /// The client cannot determine whether the publish was accepted.
    Uncertain,
    /// The client rejected the publish before device application.
    Rejected(String),
}

/// MQTT delivery level reported by the broker client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MqttQos {
    /// At most once delivery.
    AtMostOnce,
    /// At least once delivery. IoTA handles duplicate delivery explicitly.
    AtLeastOnce,
    /// Exactly once delivery.
    ExactlyOnce,
}

/// Delivery level required by the IoTA v1 MQTT contract.
pub const IOTA_MQTT_QOS: MqttQos = MqttQos::AtLeastOnce;

/// Failure returned by an injected MQTT connection.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum MqttConnectionError {
    /// The operation can be retried after reconnecting.
    #[error("MQTT connection temporarily unavailable: {0}")]
    Retryable(String),
    /// The operation cannot succeed without changing configuration or input.
    #[error("MQTT operation rejected: {0}")]
    Permanent(String),
    /// The operation may have reached the broker, but its result is unknown.
    #[error("MQTT operation outcome is uncertain: {0}")]
    Uncertain(String),
}

/// An MQTT message supplied by the connection implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MqttMessage {
    /// Fully qualified MQTT topic.
    pub topic: String,
    /// UTF-8 IoTA JSON payload.
    pub payload: Vec<u8>,
    /// Whether the broker marked this message as retained.
    pub retained: bool,
    /// Delivery level reported by the broker client.
    pub qos: MqttQos,
}

/// The small broker-client boundary used by [`MqttAdapter`].
///
/// Implementations own sockets, TLS, credentials, reconnect backoff and any
/// async runtime. The adapter only supplies validated topic and payload bytes.
pub trait MqttConnection {
    /// Opens or resumes a broker connection.
    fn connect(&mut self, config: &MqttConfig) -> Result<(), MqttConnectionError>;
    /// Installs one subscription filter.
    fn subscribe(&mut self, topic_filter: &str, qos: MqttQos) -> Result<(), MqttConnectionError>;
    /// Receives the next broker message, if one is ready.
    fn receive(&mut self) -> Result<Option<MqttMessage>, MqttConnectionError>;
    /// Publishes one payload and reports handoff certainty.
    fn publish(
        &mut self,
        topic: &str,
        payload: &[u8],
        qos: MqttQos,
    ) -> Result<PublishStatus, MqttConnectionError>;
    /// Closes the broker connection.
    fn disconnect(&mut self) -> Result<(), MqttConnectionError>;
}

/// Configuration that binds an adapter instance to one site namespace.
#[derive(Clone, Eq, PartialEq)]
pub struct MqttConfig {
    broker_url: String,
    site_id: String,
    client_id: String,
    credential_ref: Option<String>,
    tls_ca_path: Option<String>,
    tls_client_cert_path: Option<String>,
    tls_client_key_path: Option<String>,
    allowed_devices: BTreeSet<String>,
}

impl fmt::Debug for MqttConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MqttConfig")
            .field("broker_url", &self.broker_url)
            .field("site_id", &self.site_id)
            .field("client_id", &self.client_id)
            .field(
                "credential_ref",
                &self.credential_ref.as_ref().map(|_| "<redacted>"),
            )
            .field("tls_ca_path", &self.tls_ca_path)
            .field("tls_client_cert_path", &self.tls_client_cert_path)
            .field("tls_client_key_path", &self.tls_client_key_path)
            .field("allowed_devices", &self.allowed_devices)
            .finish()
    }
}

impl MqttConfig {
    /// Creates a site-bound configuration. Credentials are intentionally
    /// represented only by an opaque reference and are never stored here.
    pub fn new(
        broker_url: impl Into<String>,
        site_id: impl Into<String>,
        client_id: impl Into<String>,
    ) -> Result<Self, ConfigError> {
        let config = Self {
            broker_url: broker_url.into(),
            site_id: site_id.into(),
            client_id: client_id.into(),
            credential_ref: None,
            tls_ca_path: None,
            tls_client_cert_path: None,
            tls_client_key_path: None,
            allowed_devices: BTreeSet::new(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Associates an opaque credential handle with this configuration.
    #[must_use]
    pub fn with_credential_ref(mut self, credential_ref: impl Into<String>) -> Self {
        self.credential_ref = Some(credential_ref.into());
        self
    }

    /// Sets the CA and optional client certificate paths used for `mqtts://`.
    /// Files are loaded on every connection attempt so a reconnect can pick up
    /// a rotated certificate without exposing key material in configuration.
    #[must_use]
    pub fn with_tls_files(
        mut self,
        ca_path: impl Into<String>,
        client_cert_path: Option<String>,
        client_key_path: Option<String>,
    ) -> Self {
        self.tls_ca_path = Some(ca_path.into());
        self.tls_client_cert_path = client_cert_path;
        self.tls_client_key_path = client_key_path;
        self
    }

    /// Restricts ingress and egress to one registered device identity.
    pub fn allow_device(&mut self, device_id: impl Into<String>) -> Result<(), ConfigError> {
        let device_id = device_id.into();
        validate_identifier("device_id", &device_id)?;
        self.allowed_devices.insert(device_id);
        Ok(())
    }

    /// Returns the broker URL without credentials.
    #[must_use]
    pub fn broker_url(&self) -> &str {
        &self.broker_url
    }
    /// Returns the site namespace.
    #[must_use]
    pub fn site_id(&self) -> &str {
        &self.site_id
    }
    /// Returns the client identity.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }
    /// Returns the configured opaque credential reference.
    #[must_use]
    pub fn credential_ref(&self) -> Option<&str> {
        self.credential_ref.as_deref()
    }

    /// Returns the configured TLS CA path, when TLS is enabled.
    #[must_use]
    pub fn tls_ca_path(&self) -> Option<&str> {
        self.tls_ca_path.as_deref()
    }

    /// Returns the configured client certificate path, when mutual TLS is used.
    #[must_use]
    pub fn tls_client_cert_path(&self) -> Option<&str> {
        self.tls_client_cert_path.as_deref()
    }

    /// Returns the configured client private key path, when mutual TLS is used.
    #[must_use]
    pub fn tls_client_key_path(&self) -> Option<&str> {
        self.tls_client_key_path.as_deref()
    }
    /// Returns the explicitly allowed device set.
    #[must_use]
    pub fn allowed_devices(&self) -> &BTreeSet<String> {
        &self.allowed_devices
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !(self.broker_url.starts_with("mqtt://") || self.broker_url.starts_with("mqtts://")) {
            return Err(ConfigError::InvalidField("broker_url"));
        }
        let authority = self
            .broker_url
            .split_once("://")
            .and_then(|(_, rest)| rest.split(['/', '?']).next())
            .unwrap_or_default();
        if authority.contains('@') {
            return Err(ConfigError::InvalidField("broker_url"));
        }
        if self.broker_url.split_once('?').is_some_and(|(_, query)| {
            query
                .split('&')
                .any(|pair| pair.split('=').next().is_some_and(|key| key == "client_id"))
        }) {
            return Err(ConfigError::InvalidField("broker_url"));
        }
        validate_identifier("site_id", &self.site_id)?;
        validate_identifier("client_id", &self.client_id)?;
        if self.client_id.len() > 128 {
            return Err(ConfigError::InvalidField("client_id"));
        }
        if self.credential_ref.as_deref().is_some_and(str::is_empty) {
            return Err(ConfigError::InvalidField("credential_ref"));
        }
        let tls_paths = [
            self.tls_ca_path.as_ref(),
            self.tls_client_cert_path.as_ref(),
            self.tls_client_key_path.as_ref(),
        ];
        if tls_paths[1].is_some() != tls_paths[2].is_some() {
            return Err(ConfigError::InvalidField(
                "tls_client_cert_path/tls_client_key_path",
            ));
        }
        if self.broker_url.starts_with("mqtt://") && tls_paths.iter().any(Option::is_some) {
            return Err(ConfigError::InvalidField("tls_paths_require_mqtts"));
        }
        Ok(())
    }

    fn validate_connection_requirements(&self) -> Result<(), ConfigError> {
        self.validate()?;
        if self.broker_url.starts_with("mqtts://") && self.tls_ca_path.is_none() {
            return Err(ConfigError::InvalidField("tls_ca_path"));
        }
        Ok(())
    }
}

/// Configuration validation failures.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ConfigError {
    /// A required field is empty or outside the identifier grammar.
    #[error("invalid MQTT configuration field: {0}")]
    InvalidField(&'static str),
}

/// Lifecycle of a concrete MQTT adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MqttLifecycle {
    /// No connection attempt has happened.
    Created,
    /// A connection attempt or subscription pass is in progress.
    Connecting,
    /// Connected and subscribed to the site ingress topics.
    Running,
    /// The connection failed and may be retried.
    Reconnecting,
    /// Permanently stopped. No receive, publish or reconnect is allowed.
    Stopped,
}

/// Result of one accepted device ingress message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IngressResult {
    /// Pure adapter-contract disposition.
    pub disposition: AdapterDisposition,
    /// Topic kind after protocol parsing.
    pub kind: TopicKind,
}

/// A broker frame accepted by the adapter contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IngressFrame {
    /// The original validated protocol frame for site persistence.
    pub frame: AdapterFrame,
    /// The adapter-contract disposition.
    pub result: IngressResult,
}

/// Result of one command transport handoff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandPublishResult {
    /// Idempotency result from the adapter contract.
    pub disposition: CommandDisposition,
    /// Broker-client handoff result.
    pub status: PublishStatus,
}

/// MQTT adapter errors with lifecycle and authorization context.
#[derive(Debug, Error)]
pub enum MqttAdapterError {
    /// Configuration is invalid.
    #[error("invalid MQTT configuration: {0}")]
    Config(#[from] ConfigError),
    /// The injected connection failed.
    #[error("MQTT connection failed: {0}")]
    Connection(#[from] MqttConnectionError),
    /// The pure adapter contract rejected the event or command.
    #[error("adapter contract rejected input: {0}")]
    Adapter(#[from] AdapterError),
    /// The frame could not be decoded.
    #[error("MQTT frame rejected: {0}")]
    Transport(#[from] TransportError),
    /// A topic belongs to another site or an unregistered device.
    #[error("MQTT topic is outside the adapter scope: {0}")]
    UnauthorizedTopic(String),
    /// A retained control or session message could replay stale state.
    #[error("retained MQTT message is not allowed for {0:?}")]
    RetainedMessage(TopicKind),
    /// A command payload did not match its envelope metadata.
    #[error("outbound command envelope is inconsistent: {0}")]
    InvalidOutboundCommand(&'static str),
    /// The requested operation is invalid for the current lifecycle.
    #[error("MQTT adapter lifecycle does not permit {operation} while {state:?}")]
    InvalidLifecycle {
        /// Operation that was attempted.
        operation: &'static str,
        /// Lifecycle state at the time of the attempt.
        state: MqttLifecycle,
    },
    /// The adapter received a command from the broker ingress path.
    #[error("inbound MQTT command is egress-only")]
    InboundCommand,
    /// The broker delivered a message at a level outside the v1 contract.
    #[error("MQTT QoS mismatch, expected {expected:?}, got {actual:?}")]
    WrongQos {
        /// Required delivery level.
        expected: MqttQos,
        /// Actual delivery level.
        actual: MqttQos,
    },
}

/// A site-scoped MQTT adapter backed by an injected broker connection.
pub struct MqttAdapter<C> {
    config: MqttConfig,
    connection: C,
    contract: AdapterContract,
    lifecycle: MqttLifecycle,
    connected: bool,
}

impl<C> fmt::Debug for MqttAdapter<C>
where
    C: fmt::Debug,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MqttAdapter")
            .field("config", &self.config)
            .field("connection", &self.connection)
            .field("contract", &self.contract)
            .field("lifecycle", &self.lifecycle)
            .field("connected", &self.connected)
            .finish()
    }
}

impl<C: MqttConnection> MqttAdapter<C> {
    /// Creates a direct-MQTT adapter contract for one site.
    pub fn new(config: MqttConfig, connection: C) -> Result<Self, MqttAdapterError> {
        config.validate_connection_requirements()?;
        let descriptor = AdapterDescriptor {
            adapter_id: "iota-mqtt".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            kind: AdapterKind::MqttDirect,
            contract_version: ADAPTER_CONTRACT_VERSION,
            max_devices: if config.allowed_devices.is_empty() {
                4096
            } else {
                config.allowed_devices.len()
            },
            max_points_per_device: iota_device::MAX_POINTS_PER_DEVICE,
            capabilities: AdapterCapabilities::controllable(),
        };
        Ok(Self {
            config,
            connection,
            contract: AdapterContract::new(descriptor)?,
            lifecycle: MqttLifecycle::Created,
            connected: false,
        })
    }

    /// Returns the site-bound configuration.
    #[must_use]
    pub fn config(&self) -> &MqttConfig {
        &self.config
    }
    /// Returns the pure adapter contract.
    #[must_use]
    pub fn contract(&self) -> &AdapterContract {
        &self.contract
    }
    /// Returns the current lifecycle.
    #[must_use]
    pub const fn lifecycle(&self) -> MqttLifecycle {
        self.lifecycle
    }
    /// Returns the connection object for test inspection or metrics.
    #[must_use]
    pub fn connection(&self) -> &C {
        &self.connection
    }
    /// Returns mutable access to the injected connection.
    pub fn connection_mut(&mut self) -> &mut C {
        &mut self.connection
    }

    /// Reports whether a command target has a registered, online session and
    /// at least one accepted report in the current adapter projection.
    ///
    /// The check is deliberately read-only. A command may remain in the
    /// durable outbox while a device reconnects, then be claimed again after
    /// this readiness gate becomes true.
    pub fn device_ready_for(&self, command_topic: &str) -> Result<bool, MqttAdapterError> {
        let command_topic = parse_topic(command_topic)?;
        self.authorize_topic(&command_topic)?;
        if command_topic.kind != TopicKind::Command {
            return Err(MqttAdapterError::InvalidOutboundCommand(
                "topic kind must be command",
            ));
        }
        let report_topic = Topic {
            site_id: command_topic.site_id,
            device_id: command_topic.device_id,
            kind: TopicKind::Report,
        };
        Ok(self
            .contract
            .snapshot(&report_topic)
            .is_some_and(|snapshot| {
                snapshot.online && snapshot.boot_id.is_some() && snapshot.last_report.is_some()
            }))
    }

    /// Connects and installs the site-scoped subscriptions.
    pub fn connect(&mut self) -> Result<(), MqttAdapterError> {
        self.ensure_lifecycle(
            "connect",
            matches!(
                self.lifecycle,
                MqttLifecycle::Created | MqttLifecycle::Reconnecting
            ),
        )?;
        self.lifecycle = MqttLifecycle::Connecting;
        if let Err(error) = self.connection.connect(&self.config) {
            self.lifecycle = MqttLifecycle::Reconnecting;
            return Err(error.into());
        }
        self.connected = true;
        if let Err(error) = self.subscribe_all() {
            let _ = self.connection.disconnect();
            self.connected = false;
            self.lifecycle = MqttLifecycle::Reconnecting;
            return Err(error);
        }
        self.contract.start()?;
        self.lifecycle = MqttLifecycle::Running;
        Ok(())
    }

    /// Reconnects and re-subscribes after a retryable connection failure.
    pub fn reconnect(&mut self) -> Result<(), MqttAdapterError> {
        self.ensure_lifecycle(
            "reconnect",
            matches!(
                self.lifecycle,
                MqttLifecycle::Reconnecting | MqttLifecycle::Running
            ),
        )?;
        if self.connected {
            let _ = self.connection.disconnect();
            self.connected = false;
        }
        // The pure contract remains running across a transport reconnect, so
        // old-session and duplicate protections survive connection replacement.
        self.lifecycle = MqttLifecycle::Reconnecting;
        self.connect_running()
    }

    fn connect_running(&mut self) -> Result<(), MqttAdapterError> {
        self.lifecycle = MqttLifecycle::Connecting;
        if let Err(error) = self.connection.connect(&self.config) {
            self.lifecycle = MqttLifecycle::Reconnecting;
            return Err(error.into());
        }
        self.connected = true;
        if let Err(error) = self.subscribe_all() {
            let _ = self.connection.disconnect();
            self.connected = false;
            self.lifecycle = MqttLifecycle::Reconnecting;
            return Err(error);
        }
        if self.contract.lifecycle() == AdapterLifecycle::Created {
            self.contract.start()?;
        }
        self.lifecycle = MqttLifecycle::Running;
        Ok(())
    }

    fn subscribe_all(&mut self) -> Result<(), MqttAdapterError> {
        for filter in self.subscription_filters() {
            self.connection.subscribe(&filter, IOTA_MQTT_QOS)?;
        }
        Ok(())
    }

    fn subscription_filters(&self) -> Vec<String> {
        let devices: Vec<String> = if self.config.allowed_devices.is_empty() {
            vec!["+".into()]
        } else {
            self.config.allowed_devices.iter().cloned().collect()
        };
        ["manifest", "availability", "report", "ack"]
            .into_iter()
            .flat_map(|kind| {
                devices.iter().map(move |device| {
                    format!("iota/v1/{}/{}/{}", self.config.site_id, device, kind)
                })
            })
            .collect()
    }

    /// Receives one broker message and routes it through the pure adapter.
    pub fn receive(
        &mut self,
        received_at_ms: u64,
    ) -> Result<Option<IngressResult>, MqttAdapterError> {
        Ok(self
            .receive_frame(received_at_ms)?
            .map(|ingress| ingress.result))
    }

    /// Receives one broker message and returns the original frame after it has
    /// passed topic, payload and adapter-contract validation.
    pub fn receive_frame(
        &mut self,
        received_at_ms: u64,
    ) -> Result<Option<IngressFrame>, MqttAdapterError> {
        self.ensure_lifecycle("receive", self.lifecycle == MqttLifecycle::Running)?;
        let message = match self.connection.receive() {
            Ok(message) => message,
            Err(error) => {
                if matches!(
                    error,
                    MqttConnectionError::Retryable(_) | MqttConnectionError::Uncertain(_)
                ) {
                    self.lifecycle = MqttLifecycle::Reconnecting;
                    self.connected = false;
                }
                return Err(error.into());
            }
        };
        let Some(message) = message else {
            return Ok(None);
        };
        let topic_text = message.topic;
        let topic = parse_topic(&topic_text)?;
        self.authorize_topic(&topic)?;
        if topic.kind == TopicKind::Command {
            return Err(MqttAdapterError::InboundCommand);
        }
        if message.qos != IOTA_MQTT_QOS {
            return Err(MqttAdapterError::WrongQos {
                expected: IOTA_MQTT_QOS,
                actual: message.qos,
            });
        }
        if message.retained && topic.kind != TopicKind::Manifest {
            return Err(MqttAdapterError::RetainedMessage(topic.kind));
        }
        let frame = AdapterFrame {
            received_at_ms,
            topic: topic_text,
            payload: message.payload,
        };
        let event = frame.clone().decode()?;
        let kind = event.topic.kind;
        let disposition = self
            .contract
            .ingest_from_source(iota_device::SourceEnvelope {
                source: SourceIdentity::MqttDirect {
                    client_id: self.config.client_id.clone(),
                },
                event,
            })?;
        Ok(Some(IngressFrame {
            frame,
            result: IngressResult { disposition, kind },
        }))
    }

    /// Records and publishes a validated command at the caller supplied time.
    pub fn publish_command(
        &mut self,
        now_ms: u64,
        command: OutboundCommand,
    ) -> Result<CommandPublishResult, MqttAdapterError> {
        self.ensure_lifecycle("publish", self.lifecycle == MqttLifecycle::Running)?;
        let topic = parse_topic(&command.topic)?;
        self.authorize_topic(&topic)?;
        if topic.kind != TopicKind::Command {
            return Err(MqttAdapterError::InvalidOutboundCommand(
                "topic kind must be command",
            ));
        }
        let message = decode(&command.topic, &command.payload)?;
        let Message::Command(decoded) = message else {
            return Err(MqttAdapterError::InvalidOutboundCommand(
                "payload must be command",
            ));
        };
        if decoded.command_id != command.command_id
            || decoded.expires_at_ms != command.expires_at_ms
        {
            return Err(MqttAdapterError::InvalidOutboundCommand(
                "metadata does not match payload",
            ));
        }
        // Validate against a cloned contract first. The in-memory command
        // evidence is committed only when the transport handoff is accepted
        // or uncertain. A definite pre-device rejection must not leave a
        // stale pending command that blocks the next command for this point.
        let mut candidate = self.contract.clone();
        let disposition = candidate.submit_command(now_ms, &topic, decoded)?;
        let status = match self
            .connection
            .publish(&command.topic, &command.payload, IOTA_MQTT_QOS)
        {
            Ok(status) => {
                if matches!(status, PublishStatus::Accepted | PublishStatus::Uncertain) {
                    self.contract = candidate;
                }
                status
            }
            Err(error) => {
                if matches!(
                    error,
                    MqttConnectionError::Retryable(_) | MqttConnectionError::Uncertain(_)
                ) {
                    // The client cannot prove that the broker did not accept
                    // the write. Keep the command evidence for ACK/read-back
                    // reconciliation under the original command ID.
                    self.contract = candidate;
                    self.lifecycle = MqttLifecycle::Reconnecting;
                    self.connected = false;
                }
                return Err(error.into());
            }
        };
        Ok(CommandPublishResult {
            disposition,
            status,
        })
    }

    /// Encodes, records and publishes a raw command after contract validation.
    pub fn submit_and_publish(
        &mut self,
        now_ms: u64,
        topic: &Topic,
        command: &Command,
    ) -> Result<CommandPublishResult, MqttAdapterError> {
        let outbound = encode_command(topic, command).map_err(MqttAdapterError::Transport)?;
        self.publish_command(now_ms, outbound)
    }

    /// Stops the adapter and prevents future reconnect, receive or publish.
    pub fn stop(&mut self) -> Result<(), MqttAdapterError> {
        if self.lifecycle == MqttLifecycle::Stopped {
            return Err(MqttAdapterError::InvalidLifecycle {
                operation: "stop",
                state: self.lifecycle,
            });
        }
        if self.connected {
            self.connection.disconnect()?;
            self.connected = false;
        }
        if self.contract.lifecycle() == AdapterLifecycle::Running {
            self.contract.stop()?;
        }
        self.lifecycle = MqttLifecycle::Stopped;
        Ok(())
    }

    fn authorize_topic(&self, topic: &Topic) -> Result<(), MqttAdapterError> {
        if topic.site_id != self.config.site_id
            || (!self.config.allowed_devices.is_empty()
                && !self.config.allowed_devices.contains(&topic.device_id))
        {
            return Err(MqttAdapterError::UnauthorizedTopic(format!(
                "iota/v1/{}/{}/{:?}",
                topic.site_id, topic.device_id, topic.kind
            )));
        }
        Ok(())
    }

    fn ensure_lifecycle(
        &self,
        operation: &'static str,
        allowed: bool,
    ) -> Result<(), MqttAdapterError> {
        if allowed {
            Ok(())
        } else {
            Err(MqttAdapterError::InvalidLifecycle {
                operation,
                state: self.lifecycle,
            })
        }
    }
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), ConfigError> {
    let bytes = value.as_bytes();
    let first = bytes.first().is_some_and(|byte| byte.is_ascii_lowercase());
    let rest = bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
    });
    if bytes.is_empty() || bytes.len() > 48 || !first || !rest {
        return Err(ConfigError::InvalidField(field));
    }
    Ok(())
}

impl From<DecodeError> for MqttAdapterError {
    fn from(error: DecodeError) -> Self {
        Self::Transport(TransportError::Decode(error))
    }
}
