//! Transport-independent device adapter contract for IoTA.
//!
//! This crate is an SDK boundary for MQTT, serial/RS485 gateways and Linux
//! agents. It validates adapter metadata and routes already-decoded protocol
//! events through the same registry used by the site domain. The domain
//! contracts do not open sockets or serial devices, read files, access a
//! database or write a device. [`SerialPortIo::open`] is an explicit outer
//! transport constructor for deployments that opt into an OS serial port.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::time::Duration;

use iota_protocol::{
    Command, CommandDisposition, DecodeError, DeviceRegistry, DeviceSnapshot, ManifestDisposition,
    Message, RegistryError, Topic, TopicKind, decode, parse_topic, validate_command_shape,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod linux_agent;
pub use linux_agent::*;

/// The current adapter contract version.
pub const ADAPTER_CONTRACT_VERSION: u16 = 1;

/// The maximum point count a v1 protocol manifest may contain.
pub const MAX_POINTS_PER_DEVICE: usize = 64;

/// One transport frame supplied by an outer MQTT, serial or agent adapter.
///
/// The frame contains no socket or broker handle. `received_at_ms` is assigned
/// by the caller's clock and is used for ordering and audit evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterFrame {
    /// Monotonic receive timestamp supplied by the adapter host.
    pub received_at_ms: u64,
    /// Fully qualified IoTA topic.
    pub topic: String,
    /// Complete protocol JSON payload.
    pub payload: Vec<u8>,
}

impl AdapterFrame {
    /// Decodes an ingress frame into the existing pure adapter event contract.
    ///
    /// Device commands are egress-only and are rejected when received from a
    /// transport. The caller may then pass the event to [`AdapterContract`].
    pub fn decode(self) -> Result<AdapterEvent, TransportError> {
        let topic = parse_topic(&self.topic)?;
        if topic.kind == TopicKind::Command {
            return Err(TransportError::InboundCommand);
        }
        let message = decode(&self.topic, &self.payload)?;
        Ok(AdapterEvent {
            received_at_ms: self.received_at_ms,
            topic,
            message,
        })
    }
}

/// A validated command ready for an outer transport publisher.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundCommand {
    /// Fully qualified command topic.
    pub topic: String,
    /// Canonical JSON payload.
    pub payload: Vec<u8>,
    /// Stable command identity copied from the payload.
    pub command_id: String,
    /// Command expiration copied from the payload.
    pub expires_at_ms: u64,
}

/// Encodes an already registry-validated command for transport handoff.
///
/// Manifest and session checks belong to [`AdapterContract::submit_command`].
/// This function only validates the command shape and the egress topic, then
/// produces bytes for an MQTT-style publisher or another transport adapter.
pub fn encode_command(topic: &Topic, command: &Command) -> Result<OutboundCommand, TransportError> {
    if topic.kind != TopicKind::Command {
        return Err(TransportError::WrongTopicKind {
            expected: TopicKind::Command,
            actual: topic.kind,
        });
    }
    validate_command_shape(command)?;
    let topic = format!("iota/v1/{}/{}/command", topic.site_id, topic.device_id);
    let payload = serde_json::to_vec(command)
        .map_err(|error| TransportError::EncodeJson(error.to_string()))?;
    Ok(OutboundCommand {
        topic,
        payload,
        command_id: command.command_id.clone(),
        expires_at_ms: command.expires_at_ms,
    })
}

/// Minimal transport boundary implemented by concrete adapters.
///
/// Implementations own sockets, broker clients, serial handles or agent IPC.
/// The SDK only exchanges validated frames and outbound command bytes, so the
/// domain and rule kernel stay independent of those I/O choices.
pub trait AdapterTransport {
    /// Receives the next frame, if one is available.
    fn receive(&mut self) -> Result<Option<AdapterFrame>, TransportError>;

    /// Hands a validated outbound command to the concrete transport.
    fn publish(&mut self, command: OutboundCommand) -> Result<(), TransportError>;
}

/// Failures at the transport-neutral encoding boundary.
#[derive(Debug, Error, PartialEq)]
pub enum TransportError {
    /// Topic or payload validation failed before entering the domain.
    #[error("protocol decode failed: {0}")]
    Decode(#[from] DecodeError),
    /// A device command arrived on the ingress path.
    #[error("device commands are egress-only")]
    InboundCommand,
    /// The caller supplied a topic for a different message kind.
    #[error("wrong topic kind, expected {expected:?}, got {actual:?}")]
    WrongTopicKind {
        /// Required topic kind.
        expected: TopicKind,
        /// Supplied topic kind.
        actual: TopicKind,
    },
    /// JSON serialization failed after command validation.
    #[error("command JSON encoding failed: {0}")]
    EncodeJson(String),
}

/// The source family implemented by an adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterKind {
    /// A microcontroller connected directly through MQTT.
    MqttDirect,
    /// A serial or RS485 gateway proxying one or more sub-devices.
    SerialGateway,
    /// A Linux host agent exposing registered points.
    LinuxAgent,
    /// A deterministic test substitute with no external transport.
    Test,
}

/// The physical or host source that produced an ingress event.
///
/// This identity is metadata supplied by the adapter host. It is deliberately
/// transport-neutral so a serial gateway and a Linux Agent can share the same
/// decoded device-message boundary without opening a port or socket here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceIdentity {
    /// A microcontroller connected directly through the MQTT adapter.
    ///
    /// The client identifier is the stable identity provisioned for the
    /// device. It is metadata used by the adapter boundary and does not grant
    /// ownership of a different topic namespace.
    MqttDirect {
        /// Stable MQTT client identity.
        client_id: String,
    },
    /// A sub-device reached through one registered serial or RS485 gateway.
    SerialGateway {
        /// Stable gateway identity.
        gateway_id: String,
        /// Stable bus identity within the gateway.
        bus_id: String,
        /// Protocol address of the sub-device on the bus.
        address: u16,
    },
    /// A Linux host process exposing registered points.
    LinuxAgent {
        /// Stable agent identity.
        agent_id: String,
    },
}

impl SourceIdentity {
    fn kind(&self) -> AdapterKind {
        match self {
            Self::MqttDirect { .. } => AdapterKind::MqttDirect,
            Self::SerialGateway { .. } => AdapterKind::SerialGateway,
            Self::LinuxAgent { .. } => AdapterKind::LinuxAgent,
        }
    }

    fn validate(&self) -> Result<(), AdapterError> {
        match self {
            Self::MqttDirect { client_id } => validate_source_id("client_id", client_id)?,
            Self::SerialGateway {
                gateway_id,
                bus_id,
                address,
            } => {
                validate_source_id("gateway_id", gateway_id)?;
                validate_source_id("bus_id", bus_id)?;
                if *address == 0 {
                    return Err(AdapterError::InvalidSource("address"));
                }
            }
            Self::LinuxAgent { agent_id } => validate_source_id("agent_id", agent_id)?,
        }
        Ok(())
    }
}

/// A decoded message together with the source that delivered it.
///
/// Concrete transports construct this boundary after decoding a frame or
/// agent message. The site runtime only receives validated [`AdapterEvent`]
/// values, keeping serial, RS485 and host I/O outside the domain contract.
#[derive(Clone, Debug, PartialEq)]
pub struct SourceEnvelope {
    /// Source identity and routing metadata.
    pub source: SourceIdentity,
    /// Already-decoded protocol event.
    pub event: AdapterEvent,
}

/// A fixed mapping from one serial/RS485 address to one registered IoTA
/// device.  Mappings are configuration, rather than information that may be
/// supplied by a bus payload.  This prevents a sub-device from claiming a
/// different device identity at runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SerialGatewayBinding {
    /// Gateway identity that owns the bus.
    pub gateway_id: String,
    /// Stable bus identity within the gateway.
    pub bus_id: String,
    /// Protocol address of the sub-device on the bus.
    pub address: u16,
    /// Site that owns the sub-device.
    pub site_id: String,
    /// Stable IoTA device identity assigned to the sub-device.
    pub device_id: String,
}

impl SerialGatewayBinding {
    /// Validates a binding without opening a serial device.
    pub fn validate(&self) -> Result<(), AdapterError> {
        validate_source_id("gateway_id", &self.gateway_id)?;
        validate_source_id("bus_id", &self.bus_id)?;
        validate_source_id("site_id", &self.site_id)?;
        validate_source_id("device_id", &self.device_id)?;
        if self.address == 0 {
            return Err(AdapterError::InvalidSource("address"));
        }
        Ok(())
    }

    fn endpoint(&self) -> SerialEndpoint {
        SerialEndpoint {
            bus_id: self.bus_id.clone(),
            address: self.address,
        }
    }

    fn topic_key(&self) -> (String, String) {
        (self.site_id.clone(), self.device_id.clone())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SerialEndpoint {
    bus_id: String,
    address: u16,
}

/// Errors raised while constructing or routing a serial gateway catalog.
#[derive(Debug, Error, PartialEq)]
pub enum SerialGatewayError {
    /// The binding is malformed.
    #[error("invalid serial gateway binding: {0}")]
    InvalidBinding(&'static str),
    /// Two bindings claim the same physical bus address.
    #[error("serial address {bus_id:?}/{address} is already mapped")]
    DuplicateAddress {
        /// Bus identity.
        bus_id: String,
        /// Claimed address.
        address: u16,
    },
    /// Two addresses claim the same IoTA device identity.
    #[error("device {site_id:?}/{device_id:?} is mapped more than once")]
    DuplicateDevice {
        /// Site identity.
        site_id: String,
        /// Device identity.
        device_id: String,
    },
    /// A frame came from a gateway other than this contract's gateway.
    #[error("serial gateway identity does not match")]
    GatewayMismatch,
    /// The bus address has no pre-registered mapping.
    #[error("serial address {bus_id:?}/{address} is not registered")]
    UnknownAddress {
        /// Bus identity.
        bus_id: String,
        /// Unregistered address.
        address: u16,
    },
    /// The topic device does not match the fixed mapping for this address.
    #[error("serial address {bus_id:?}/{address} is mapped to another device")]
    DeviceMismatch {
        /// Bus identity.
        bus_id: String,
        /// Address whose fixed mapping was violated.
        address: u16,
    },
    /// The underlying transport-neutral contract rejected the event.
    #[error("adapter contract rejected serial input: {0}")]
    Adapter(#[from] AdapterError),
}

/// A transport-neutral serial/RS485 gateway contract.
///
/// The contract owns only a fixed address map and delegates protocol/session
/// validation to [`AdapterContract`].  It deliberately has no serial handle or
/// thread.  Each mapped device keeps independent boot and report state in the
/// shared registry, so a missing or stale sub-device cannot advance another
/// device's session.
#[derive(Clone, Debug, PartialEq)]
pub struct SerialGatewayContract {
    gateway_id: String,
    adapter: AdapterContract,
    bindings: BTreeMap<SerialEndpoint, SerialGatewayBinding>,
    devices: BTreeMap<(String, String), SerialEndpoint>,
}

/// A fixed allowlist for one Linux Agent device.
///
/// The list is supplied by site configuration. Agent payloads cannot add a
/// device or point at runtime, and the list grants read access only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LinuxAgentBinding {
    /// Stable Linux Agent identity.
    pub agent_id: String,
    /// Site that owns the exposed device.
    pub site_id: String,
    /// Stable IoTA device identity.
    pub device_id: String,
    /// Point names the agent is allowed to expose.
    pub points: BTreeSet<String>,
}

impl LinuxAgentBinding {
    /// Validates an allowlist without opening a host resource.
    pub fn validate(&self) -> Result<(), AdapterError> {
        validate_source_id("agent_id", &self.agent_id)?;
        validate_source_id("site_id", &self.site_id)?;
        validate_source_id("device_id", &self.device_id)?;
        if self.points.is_empty() || self.points.len() > MAX_POINTS_PER_DEVICE {
            return Err(AdapterError::InvalidSource("points"));
        }
        for point in &self.points {
            validate_source_id("point", point)?;
        }
        Ok(())
    }

    fn topic_key(&self) -> (String, String) {
        (self.site_id.clone(), self.device_id.clone())
    }
}

/// Host health states emitted by a Linux Agent. They are site alerts only and
/// never grant a device command capability.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum LinuxAgentHealth {
    /// Available disk space crossed the configured low-water mark.
    DiskLow,
    /// Available disk space returned above the configured low-water mark.
    DiskRecovered,
    /// The agent process is degraded and needs operator attention.
    Degraded,
}

/// A read-only host-health event supplied to the site alert boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxAgentHealthEvent {
    /// Monotonic receive timestamp supplied by the caller.
    pub received_at_ms: u64,
    /// Agent identity that emitted the event.
    pub agent_id: String,
    /// Host health status.
    pub health: LinuxAgentHealth,
}

/// Errors raised while routing Linux Agent input through its allowlist.
#[derive(Debug, Error, PartialEq)]
pub enum LinuxAgentError {
    /// The binding is malformed.
    #[error("invalid Linux Agent binding: {0}")]
    InvalidBinding(&'static str),
    /// A binding belongs to another agent identity.
    #[error("Linux Agent identity does not match")]
    AgentMismatch,
    /// The topic does not belong to a pre-registered device.
    #[error("Linux Agent device is not registered")]
    UnknownDevice,
    /// A point is outside the pre-registered read allowlist.
    #[error("Linux Agent point is not registered: {0}")]
    UnknownPoint(String),
    /// Linux Agent manifests may only advertise read-only points.
    #[error("Linux Agent point must be read-only: {0}")]
    WritablePoint(String),
    /// The underlying read-only adapter contract rejected the event.
    #[error("Linux Agent adapter contract rejected input: {0}")]
    Adapter(#[from] AdapterError),
}

/// A transport-neutral, read-only contract for one Linux Agent.
///
/// It owns a pre-registered device and point allowlist and delegates manifest,
/// availability and report validation to [`AdapterContract`]. Host health is
/// returned as an independent alert event. There is intentionally no command
/// submission method and the wrapped descriptor has no command capability.
#[derive(Clone, Debug, PartialEq)]
pub struct LinuxAgentContract {
    agent_id: String,
    adapter: AdapterContract,
    bindings: BTreeMap<(String, String), LinuxAgentBinding>,
    last_health_at_ms: Option<u64>,
    // Last queue generation observed on a previous IPC connection.
    last_queue_boot_id: u64,
}

impl LinuxAgentContract {
    /// Creates a Linux Agent contract from a fixed read-only allowlist.
    pub fn new(
        descriptor: AdapterDescriptor,
        agent_id: impl Into<String>,
        bindings: impl IntoIterator<Item = LinuxAgentBinding>,
    ) -> Result<Self, LinuxAgentError> {
        let agent_id = agent_id.into();
        validate_source_id("agent_id", &agent_id)
            .map_err(|_| LinuxAgentError::InvalidBinding("agent_id"))?;
        if descriptor.kind != AdapterKind::LinuxAgent {
            return Err(LinuxAgentError::Adapter(AdapterError::SourceKindMismatch));
        }
        if descriptor.capabilities.commands || descriptor.capabilities.acknowledgements {
            return Err(LinuxAgentError::Adapter(AdapterError::InvalidDescriptor(
                "Linux Agent must be read-only",
            )));
        }
        let adapter = AdapterContract::new(descriptor)?;
        let mut map = BTreeMap::new();
        for binding in bindings {
            binding.validate().map_err(|error| match error {
                AdapterError::InvalidSource(field) => LinuxAgentError::InvalidBinding(field),
                other => LinuxAgentError::Adapter(other),
            })?;
            if binding.agent_id != agent_id {
                return Err(LinuxAgentError::AgentMismatch);
            }
            let key = binding.topic_key();
            if map.insert(key, binding).is_some() {
                return Err(LinuxAgentError::InvalidBinding("duplicate device"));
            }
        }
        if map.is_empty() {
            return Err(LinuxAgentError::InvalidBinding("bindings"));
        }
        Ok(Self {
            agent_id,
            adapter,
            bindings: map,
            last_health_at_ms: None,
            last_queue_boot_id: 0,
        })
    }

    /// Returns the agent identity.
    #[must_use]
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Returns the underlying read-only descriptor.
    #[must_use]
    pub fn descriptor(&self) -> &AdapterDescriptor {
        self.adapter.descriptor()
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub fn lifecycle(&self) -> AdapterLifecycle {
        self.adapter.lifecycle()
    }

    /// Starts the agent contract.
    pub fn start(&mut self) -> Result<(), LinuxAgentError> {
        self.adapter.start().map_err(Into::into)
    }

    /// Stops the agent contract.
    pub fn stop(&mut self) -> Result<(), LinuxAgentError> {
        self.adapter.stop().map_err(Into::into)
    }

    /// Ingests an allowlisted manifest, availability or report event.
    pub fn ingest_from_source(
        &mut self,
        source: SourceIdentity,
        event: AdapterEvent,
    ) -> Result<AdapterDisposition, LinuxAgentError> {
        let binding = self.resolve(&source, &event.topic.site_id, &event.topic.device_id)?;
        if let Message::Manifest(manifest) = &event.message {
            for (point, spec) in &manifest.points {
                if !binding.points.contains(point) {
                    return Err(LinuxAgentError::UnknownPoint(point.clone()));
                }
                if spec.access.writable() {
                    return Err(LinuxAgentError::WritablePoint(point.clone()));
                }
            }
        }
        if let Message::Report(report) = &event.message {
            if let Some(point) = report
                .values
                .keys()
                .find(|point| !binding.points.contains(*point))
            {
                return Err(LinuxAgentError::UnknownPoint(point.clone()));
            }
        }
        self.adapter
            .ingest_from_source(SourceEnvelope { source, event })
            .map_err(Into::into)
    }

    /// Emits a host-health alert after validating the agent identity and time.
    pub fn report_health(
        &mut self,
        received_at_ms: u64,
        health: LinuxAgentHealth,
    ) -> Result<LinuxAgentHealthEvent, LinuxAgentError> {
        if self.lifecycle() != AdapterLifecycle::Running {
            return Err(LinuxAgentError::Adapter(AdapterError::InvalidLifecycle));
        }
        if let Some(previous) = self.last_health_at_ms {
            if received_at_ms < previous {
                return Err(LinuxAgentError::Adapter(AdapterError::ClockRegression {
                    previous,
                    incoming: received_at_ms,
                }));
            }
        }
        self.last_health_at_ms = Some(received_at_ms);
        Ok(LinuxAgentHealthEvent {
            received_at_ms,
            agent_id: self.agent_id.clone(),
            health,
        })
    }

    /// Returns a read-only snapshot for one allowlisted device.
    #[must_use]
    pub fn snapshot(&self, site_id: &str, device_id: &str) -> Option<DeviceSnapshot> {
        self.bindings
            .get(&(site_id.to_owned(), device_id.to_owned()))?;
        self.adapter.snapshot(&Topic {
            site_id: site_id.to_owned(),
            device_id: device_id.to_owned(),
            kind: TopicKind::Report,
        })
    }

    fn resolve(
        &self,
        source: &SourceIdentity,
        site_id: &str,
        device_id: &str,
    ) -> Result<&LinuxAgentBinding, LinuxAgentError> {
        let SourceIdentity::LinuxAgent { agent_id } = source else {
            return Err(LinuxAgentError::Adapter(AdapterError::SourceKindMismatch));
        };
        source.validate()?;
        if agent_id != &self.agent_id {
            return Err(LinuxAgentError::AgentMismatch);
        }
        self.bindings
            .get(&(site_id.to_owned(), device_id.to_owned()))
            .ok_or(LinuxAgentError::UnknownDevice)
    }
}

impl SerialGatewayContract {
    /// Creates a gateway contract from a fixed, duplicate-free address map.
    pub fn new(
        descriptor: AdapterDescriptor,
        gateway_id: impl Into<String>,
        bindings: impl IntoIterator<Item = SerialGatewayBinding>,
    ) -> Result<Self, SerialGatewayError> {
        let gateway_id = gateway_id.into();
        validate_source_id("gateway_id", &gateway_id)
            .map_err(|_| SerialGatewayError::InvalidBinding("gateway_id"))?;
        if descriptor.kind != AdapterKind::SerialGateway {
            return Err(SerialGatewayError::Adapter(
                AdapterError::SourceKindMismatch,
            ));
        }
        let adapter = AdapterContract::new(descriptor)?;
        let mut map = BTreeMap::new();
        let mut devices = BTreeMap::new();
        for binding in bindings {
            binding.validate()?;
            if binding.gateway_id != gateway_id {
                return Err(SerialGatewayError::GatewayMismatch);
            }
            let endpoint = binding.endpoint();
            if map.contains_key(&endpoint) {
                return Err(SerialGatewayError::DuplicateAddress {
                    bus_id: binding.bus_id,
                    address: binding.address,
                });
            }
            let device_key = binding.topic_key();
            if devices.contains_key(&device_key) {
                return Err(SerialGatewayError::DuplicateDevice {
                    site_id: binding.site_id,
                    device_id: binding.device_id,
                });
            }
            devices.insert(device_key, endpoint.clone());
            map.insert(endpoint, binding);
        }
        Ok(Self {
            gateway_id,
            adapter,
            bindings: map,
            devices,
        })
    }

    /// Returns the gateway identity.
    #[must_use]
    pub fn gateway_id(&self) -> &str {
        &self.gateway_id
    }

    /// Returns the fixed address map.
    pub fn bindings(&self) -> impl Iterator<Item = &SerialGatewayBinding> {
        self.bindings.values()
    }

    /// Returns the underlying adapter descriptor.
    #[must_use]
    pub fn descriptor(&self) -> &AdapterDescriptor {
        self.adapter.descriptor()
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub fn lifecycle(&self) -> AdapterLifecycle {
        self.adapter.lifecycle()
    }

    /// Starts the gateway contract.
    pub fn start(&mut self) -> Result<(), SerialGatewayError> {
        self.adapter.start().map_err(Into::into)
    }

    /// Stops the gateway contract.  No further bus event can mutate state.
    pub fn stop(&mut self) -> Result<(), SerialGatewayError> {
        self.adapter.stop().map_err(Into::into)
    }

    /// Ingests an already decoded event after checking address and topic
    /// ownership.  The event then follows the same manifest, session and
    /// report gates as MQTT devices.
    pub fn ingest_from_source(
        &mut self,
        source: SourceIdentity,
        event: AdapterEvent,
    ) -> Result<AdapterDisposition, SerialGatewayError> {
        let binding = self.resolve(&source, &event.topic.site_id, &event.topic.device_id)?;
        self.adapter
            .ingest_from_source(SourceEnvelope {
                source: SourceIdentity::SerialGateway {
                    gateway_id: binding.gateway_id.clone(),
                    bus_id: binding.bus_id.clone(),
                    address: binding.address,
                },
                event,
            })
            .map_err(Into::into)
    }

    /// Decodes and ingests a serial frame while retaining source metadata.
    pub fn ingest_source_frame(
        &mut self,
        source: SourceIdentity,
        frame: AdapterFrame,
    ) -> Result<AdapterDisposition, SerialGatewayError> {
        let event = frame.decode().map_err(AdapterError::from)?;
        self.ingest_from_source(source, event)
    }

    /// Records a command for one mapped sub-device before transport publish.
    pub fn submit_command(
        &mut self,
        received_at_ms: u64,
        address: u16,
        command: Command,
    ) -> Result<CommandDisposition, SerialGatewayError> {
        let bus_id = self
            .bindings
            .values()
            .find(|binding| binding.address == address)
            .map(|binding| binding.bus_id.clone())
            .ok_or(SerialGatewayError::UnknownAddress {
                bus_id: String::new(),
                address,
            })?;
        self.submit_command_for_bus(received_at_ms, &bus_id, address, command)
    }

    /// Records a command for one mapped sub-device on an explicitly selected
    /// bus.  The bus is part of the identity so equal addresses on separate
    /// buses cannot receive or record one another's commands.
    pub fn submit_command_for_bus(
        &mut self,
        received_at_ms: u64,
        bus_id: &str,
        address: u16,
        command: Command,
    ) -> Result<CommandDisposition, SerialGatewayError> {
        let Some(binding) = self.bindings.get(&SerialEndpoint {
            bus_id: bus_id.to_owned(),
            address,
        }) else {
            return Err(SerialGatewayError::UnknownAddress {
                bus_id: bus_id.to_owned(),
                address,
            });
        };
        let topic = Topic {
            site_id: binding.site_id.clone(),
            device_id: binding.device_id.clone(),
            kind: TopicKind::Command,
        };
        self.adapter
            .submit_command(received_at_ms, &topic, command)
            .map_err(Into::into)
    }

    /// Returns the snapshot for a mapped device, if it has published a
    /// manifest yet.
    #[must_use]
    pub fn snapshot(&self, site_id: &str, device_id: &str) -> Option<DeviceSnapshot> {
        let endpoint = self
            .devices
            .get(&(site_id.to_owned(), device_id.to_owned()))?;
        let binding = self.bindings.get(endpoint)?;
        let topic = Topic {
            site_id: binding.site_id.clone(),
            device_id: binding.device_id.clone(),
            kind: TopicKind::Report,
        };
        self.adapter.snapshot(&topic)
    }

    fn resolve(
        &self,
        source: &SourceIdentity,
        site_id: &str,
        device_id: &str,
    ) -> Result<&SerialGatewayBinding, SerialGatewayError> {
        let SourceIdentity::SerialGateway {
            gateway_id,
            bus_id,
            address,
        } = source
        else {
            return Err(SerialGatewayError::Adapter(
                AdapterError::SourceKindMismatch,
            ));
        };
        source.validate()?;
        if gateway_id != &self.gateway_id {
            return Err(SerialGatewayError::GatewayMismatch);
        }
        let endpoint = SerialEndpoint {
            bus_id: bus_id.clone(),
            address: *address,
        };
        let Some(binding) = self.bindings.get(&endpoint) else {
            return Err(SerialGatewayError::UnknownAddress {
                bus_id: bus_id.clone(),
                address: *address,
            });
        };
        if binding.site_id != site_id || binding.device_id != device_id {
            return Err(SerialGatewayError::DeviceMismatch {
                bus_id: bus_id.clone(),
                address: *address,
            });
        }
        Ok(binding)
    }

    fn resolve_endpoint(
        &self,
        bus_id: &str,
        address: u16,
    ) -> Result<&SerialGatewayBinding, SerialGatewayError> {
        let endpoint = SerialEndpoint {
            bus_id: bus_id.to_owned(),
            address,
        };
        self.bindings
            .get(&endpoint)
            .ok_or_else(|| SerialGatewayError::UnknownAddress {
                bus_id: bus_id.to_owned(),
                address,
            })
    }

    fn ingest_wire(
        &mut self,
        bus_id: &str,
        address: u16,
        kind: SerialFrameKind,
        payload: Vec<u8>,
        received_at_ms: u64,
    ) -> Result<SerialIngress, SerialTransportError> {
        let binding = self.resolve_endpoint(bus_id, address).map_err(|error| {
            if matches!(error, SerialGatewayError::UnknownAddress { .. }) {
                SerialTransportError::UnknownAddress(address)
            } else {
                SerialTransportError::Gateway(error)
            }
        })?;
        let topic_kind = kind.topic_kind()?;
        let topic_suffix = match topic_kind {
            TopicKind::Manifest => "manifest",
            TopicKind::Availability => "availability",
            TopicKind::Report => "report",
            TopicKind::Ack => "ack",
            TopicKind::Command => "command",
        };
        let topic = format!(
            "iota/v1/{}/{}/{}",
            binding.site_id, binding.device_id, topic_suffix
        );
        let frame = AdapterFrame {
            received_at_ms,
            topic,
            payload,
        };
        let source = SourceIdentity::SerialGateway {
            gateway_id: binding.gateway_id.clone(),
            bus_id: binding.bus_id.clone(),
            address: binding.address,
        };
        let disposition = self.ingest_source_frame(source, frame.clone())?;
        Ok(SerialIngress {
            address,
            disposition,
            frame,
        })
    }

    fn submit_command_on_bus(
        &mut self,
        received_at_ms: u64,
        bus_id: &str,
        address: u16,
        command: Command,
    ) -> Result<OutboundSerialFrame, SerialTransportError> {
        let binding = self.resolve_endpoint(bus_id, address).map_err(|error| {
            if matches!(error, SerialGatewayError::UnknownAddress { .. }) {
                SerialTransportError::UnknownAddress(address)
            } else {
                SerialTransportError::Gateway(error)
            }
        })?;
        let topic = Topic {
            site_id: binding.site_id.clone(),
            device_id: binding.device_id.clone(),
            kind: TopicKind::Command,
        };
        let disposition = self
            .adapter
            .submit_command(received_at_ms, &topic, command.clone())?;
        let wire = SerialWireFrame {
            address,
            kind: SerialFrameKind::Command,
            payload: serde_json::to_vec(&command)
                .map_err(|error| SerialTransportError::Encode(error.to_string()))?,
        };
        Ok(OutboundSerialFrame {
            wire,
            topic,
            disposition,
        })
    }
}

/// The wire-level message kind used by a serial/RS485 gateway.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SerialFrameKind {
    /// Device capability manifest.
    Manifest = 1,
    /// Device session availability.
    Availability = 2,
    /// Complete device report.
    Report = 3,
    /// Device acknowledgement.
    Ack = 4,
    /// Platform command sent to a mapped sub-device.
    Command = 5,
}

impl SerialFrameKind {
    fn from_byte(value: u8) -> Result<Self, SerialTransportError> {
        match value {
            1 => Ok(Self::Manifest),
            2 => Ok(Self::Availability),
            3 => Ok(Self::Report),
            4 => Ok(Self::Ack),
            5 => Ok(Self::Command),
            other => Err(SerialTransportError::UnknownKind(other)),
        }
    }

    fn topic_kind(self) -> Result<TopicKind, SerialTransportError> {
        match self {
            Self::Manifest => Ok(TopicKind::Manifest),
            Self::Availability => Ok(TopicKind::Availability),
            Self::Report => Ok(TopicKind::Report),
            Self::Ack => Ok(TopicKind::Ack),
            Self::Command => Err(SerialTransportError::InboundCommand),
        }
    }
}

/// A validated serial wire frame.
///
/// The encoded layout is `0xaa 0x55 | version | address_be | kind | len_be |
/// payload | crc16_le`. The CRC covers version through payload and uses the
/// CRC-16/IBM polynomial with an initial value of `0xffff`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SerialWireFrame {
    /// The configured RS485 address of the sub-device.
    pub address: u16,
    /// The protocol message kind.
    pub kind: SerialFrameKind,
    /// The complete UTF-8 JSON protocol payload.
    pub payload: Vec<u8>,
}

/// Current serial wire format version.
pub const SERIAL_WIRE_VERSION: u8 = 1;
/// Maximum serial payload accepted before protocol decoding.
pub const SERIAL_MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const SERIAL_SYNC: [u8; 2] = [0xaa, 0x55];
const SERIAL_HEADER_BYTES: usize = 8;
const SERIAL_CRC_BYTES: usize = 2;

impl SerialWireFrame {
    /// Encodes a frame with its sync marker, length and CRC.
    pub fn encode(&self) -> Result<Vec<u8>, SerialTransportError> {
        if self.address == 0 {
            return Err(SerialTransportError::InvalidAddress);
        }
        if self.payload.len() > SERIAL_MAX_PAYLOAD_BYTES {
            return Err(SerialTransportError::PayloadTooLarge(self.payload.len()));
        }
        let length = u16::try_from(self.payload.len())
            .map_err(|_| SerialTransportError::PayloadTooLarge(self.payload.len()))?;
        let mut bytes = Vec::with_capacity(SERIAL_HEADER_BYTES + self.payload.len() + 2);
        bytes.extend_from_slice(&SERIAL_SYNC);
        bytes.push(SERIAL_WIRE_VERSION);
        bytes.extend_from_slice(&self.address.to_be_bytes());
        bytes.push(self.kind as u8);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        let crc = serial_crc16(&bytes[2..]);
        bytes.extend_from_slice(&crc.to_le_bytes());
        Ok(bytes)
    }

    /// Decodes one complete frame and rejects trailing or truncated bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, SerialTransportError> {
        if bytes.len() < SERIAL_HEADER_BYTES + SERIAL_CRC_BYTES {
            return Err(SerialTransportError::Incomplete);
        }
        if bytes[..2] != SERIAL_SYNC {
            return Err(SerialTransportError::InvalidSync);
        }
        let version = bytes[2];
        if version != SERIAL_WIRE_VERSION {
            return Err(SerialTransportError::UnsupportedVersion(version));
        }
        let address = u16::from_be_bytes([bytes[3], bytes[4]]);
        if address == 0 {
            return Err(SerialTransportError::InvalidAddress);
        }
        let kind = SerialFrameKind::from_byte(bytes[5])?;
        let length = usize::from(u16::from_be_bytes([bytes[6], bytes[7]]));
        if length > SERIAL_MAX_PAYLOAD_BYTES {
            return Err(SerialTransportError::PayloadTooLarge(length));
        }
        let expected = SERIAL_HEADER_BYTES + length + SERIAL_CRC_BYTES;
        if bytes.len() < expected {
            return Err(SerialTransportError::Incomplete);
        }
        if bytes.len() > expected {
            return Err(SerialTransportError::TrailingBytes);
        }
        let received_crc = u16::from_le_bytes([bytes[expected - 2], bytes[expected - 1]]);
        let calculated_crc = serial_crc16(&bytes[2..expected - 2]);
        if received_crc != calculated_crc {
            return Err(SerialTransportError::CrcMismatch);
        }
        Ok(Self {
            address,
            kind,
            payload: bytes[SERIAL_HEADER_BYTES..expected - 2].to_vec(),
        })
    }
}

fn serial_crc16(bytes: &[u8]) -> u16 {
    let mut crc = 0xffff;
    for byte in bytes {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Errors raised by the serial framing and I/O boundary.
#[derive(Debug, Error, PartialEq)]
pub enum SerialTransportError {
    /// The sync marker is not present at the start of a standalone frame.
    #[error("invalid serial frame sync marker")]
    InvalidSync,
    /// The frame did not contain all declared bytes.
    #[error("serial frame is incomplete")]
    Incomplete,
    /// The wire format version is unsupported.
    #[error("unsupported serial frame version {0}")]
    UnsupportedVersion(u8),
    /// The frame address is zero and cannot identify a sub-device.
    #[error("serial frame address must be non-zero")]
    InvalidAddress,
    /// The frame kind byte is unknown.
    #[error("unknown serial frame kind {0}")]
    UnknownKind(u8),
    /// The frame payload exceeded the adapter limit.
    #[error("serial frame payload has {0} bytes and exceeds the limit")]
    PayloadTooLarge(usize),
    /// The CRC did not match the frame body.
    #[error("serial frame CRC mismatch")]
    CrcMismatch,
    /// A standalone frame contained extra bytes after its declared payload.
    #[error("serial frame has trailing bytes")]
    TrailingBytes,
    /// Commands cannot arrive from the serial ingress path.
    #[error("serial ingress command is egress-only")]
    InboundCommand,
    /// The wire address is not present in the configured bus map.
    #[error("serial address {0} is not registered")]
    UnknownAddress(u16),
    /// The port implementation failed.
    #[error("serial I/O failed: {0}")]
    Io(String),
    /// The concrete serial-port configuration is invalid before opening I/O.
    #[error("invalid serial port configuration field: {0}")]
    InvalidConfig(&'static str),
    /// The gateway contract rejected the decoded event.
    #[error("serial gateway rejected input: {0}")]
    Gateway(#[from] SerialGatewayError),
    /// The generic adapter contract rejected a command or frame.
    #[error("serial adapter rejected input: {0}")]
    Adapter(#[from] AdapterError),
    /// JSON command encoding failed.
    #[error("serial command encoding failed: {0}")]
    Encode(String),
}

/// A port abstraction for a half-duplex serial/RS485 line.
pub trait SerialIo {
    /// Reads currently available bytes into `buffer`, returning zero when no
    /// complete byte is immediately available.
    fn read_available(&mut self, buffer: &mut [u8]) -> Result<usize, SerialTransportError>;

    /// Writes one complete wire frame to the line.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), SerialTransportError>;
}

/// Configuration for a concrete OS serial port.
///
/// Opening a port is explicit and happens only in the outer adapter layer.
/// Tests and replay tools should use [`MemorySerialPort`] or another injected
/// [`SerialIo`] implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SerialPortConfig {
    /// OS device path, such as `/dev/ttyUSB0`.
    pub path: String,
    /// Line speed in symbols per second.
    pub baud_rate: u32,
    /// Number of data bits on the line.
    pub data_bits: serialport::DataBits,
    /// Parity mode on the line.
    pub parity: serialport::Parity,
    /// Number of stop bits on the line.
    pub stop_bits: serialport::StopBits,
    /// Hardware or software flow-control mode.
    pub flow_control: serialport::FlowControl,
    /// Read timeout used by the blocking serialport implementation.
    pub timeout_ms: u64,
}

impl Default for SerialPortConfig {
    fn default() -> Self {
        Self {
            path: String::new(),
            baud_rate: 115_200,
            data_bits: serialport::DataBits::Eight,
            parity: serialport::Parity::None,
            stop_bits: serialport::StopBits::One,
            flow_control: serialport::FlowControl::None,
            timeout_ms: 10,
        }
    }
}

impl SerialPortConfig {
    /// Validates configuration without touching the host device namespace.
    pub fn validate(&self) -> Result<(), SerialTransportError> {
        if self.path.trim().is_empty() {
            return Err(SerialTransportError::InvalidConfig("path"));
        }
        if self.baud_rate == 0 {
            return Err(SerialTransportError::InvalidConfig("baud_rate"));
        }
        if self.timeout_ms == 0 {
            return Err(SerialTransportError::InvalidConfig("timeout_ms"));
        }
        Ok(())
    }
}

/// Concrete blocking serial-port adapter backed by the mature `serialport`
/// crate. It implements the same injected I/O boundary consumed by
/// [`SerialGatewayTransport`], so framing and domain checks remain testable
/// without hardware.
pub struct SerialPortIo {
    port: Box<dyn serialport::SerialPort>,
}

impl std::fmt::Debug for SerialPortIo {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SerialPortIo(..)")
    }
}

impl SerialPortIo {
    /// Opens and configures an OS serial port.
    pub fn open(config: &SerialPortConfig) -> Result<Self, SerialTransportError> {
        config.validate()?;
        let port = serialport::new(&config.path, config.baud_rate)
            .data_bits(config.data_bits)
            .parity(config.parity)
            .stop_bits(config.stop_bits)
            .flow_control(config.flow_control)
            .timeout(Duration::from_millis(config.timeout_ms))
            .open()
            .map_err(|error| SerialTransportError::Io(error.to_string()))?;
        Ok(Self { port })
    }
}

impl SerialIo for SerialPortIo {
    fn read_available(&mut self, buffer: &mut [u8]) -> Result<usize, SerialTransportError> {
        match self.port.read(buffer) {
            Ok(count) => Ok(count),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                Ok(0)
            }
            Err(error) => Err(SerialTransportError::Io(error.to_string())),
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), SerialTransportError> {
        self.port
            .write_all(bytes)
            .map_err(|error| SerialTransportError::Io(error.to_string()))
    }
}

/// A serial ingress event after the wire frame and fixed address map passed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SerialIngress {
    /// The mapped RS485 address.
    pub address: u16,
    /// The adapter contract disposition.
    pub disposition: AdapterDisposition,
    /// The transport-neutral frame handed to the site service.
    pub frame: AdapterFrame,
}

/// The encoded command handed to a serial port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundSerialFrame {
    /// Wire frame to write.
    pub wire: SerialWireFrame,
    /// Canonical command topic used for the registry record.
    pub topic: Topic,
    /// Idempotent registry result for this command.
    pub disposition: CommandDisposition,
}

/// A concrete serial/RS485 transport adapter with injectable I/O.
pub struct SerialGatewayTransport<P> {
    contract: SerialGatewayContract,
    port: P,
    bus_id: String,
    receive_buffer: Vec<u8>,
}

impl<P: SerialIo> SerialGatewayTransport<P> {
    /// Creates a transport for one configured bus. No port is opened here.
    pub fn new(
        contract: SerialGatewayContract,
        port: P,
        bus_id: impl Into<String>,
    ) -> Result<Self, SerialTransportError> {
        let bus_id = bus_id.into();
        if bus_id.is_empty() {
            return Err(SerialTransportError::Io("bus id must not be empty".into()));
        }
        if contract.bindings().all(|binding| binding.bus_id != bus_id) {
            return Err(SerialTransportError::UnknownAddress(0));
        }
        Ok(Self {
            contract,
            port,
            bus_id,
            receive_buffer: Vec::new(),
        })
    }

    /// Returns a mutable gateway contract for lifecycle and state control.
    pub fn contract_mut(&mut self) -> &mut SerialGatewayContract {
        &mut self.contract
    }

    /// Returns the current gateway contract.
    #[must_use]
    pub fn contract(&self) -> &SerialGatewayContract {
        &self.contract
    }

    /// Returns mutable access to the injected port.
    pub fn port_mut(&mut self) -> &mut P {
        &mut self.port
    }

    /// Reads and processes at most one complete frame.
    pub fn poll(
        &mut self,
        received_at_ms: u64,
    ) -> Result<Option<SerialIngress>, SerialTransportError> {
        let mut chunk = [0u8; 4096];
        let count = self.port.read_available(&mut chunk)?;
        self.receive_buffer.extend_from_slice(&chunk[..count]);
        let Some(start) = find_sync(&self.receive_buffer) else {
            if self.receive_buffer.len() > 1 {
                let keep = self.receive_buffer.pop().expect("length checked");
                self.receive_buffer.clear();
                self.receive_buffer.push(keep);
            }
            return Ok(None);
        };
        if start > 0 {
            self.receive_buffer.drain(..start);
        }
        if self.receive_buffer.len() < SERIAL_HEADER_BYTES {
            return Ok(None);
        }
        let length = usize::from(u16::from_be_bytes([
            self.receive_buffer[6],
            self.receive_buffer[7],
        ]));
        if length > SERIAL_MAX_PAYLOAD_BYTES {
            self.receive_buffer.drain(..SERIAL_HEADER_BYTES);
            return Err(SerialTransportError::PayloadTooLarge(length));
        }
        let total = SERIAL_HEADER_BYTES + length + SERIAL_CRC_BYTES;
        if self.receive_buffer.len() < total {
            return Ok(None);
        }
        let bytes: Vec<u8> = self.receive_buffer.drain(..total).collect();
        let wire = SerialWireFrame::decode(&bytes)?;
        self.contract
            .ingest_wire(
                &self.bus_id,
                wire.address,
                wire.kind,
                wire.payload,
                received_at_ms,
            )
            .map(Some)
            .map_err(|error| match error {
                SerialTransportError::Gateway(SerialGatewayError::UnknownAddress {
                    address,
                    ..
                }) => SerialTransportError::UnknownAddress(address),
                other => other,
            })
    }

    /// Records and writes one command using the same command ID and payload.
    ///
    /// An `AlreadyRecorded` result is still written with the original command
    /// envelope. This makes a retry safe while allowing the caller to retain
    /// the idempotency evidence returned by the domain registry.
    pub fn publish_command(
        &mut self,
        received_at_ms: u64,
        address: u16,
        command: Command,
    ) -> Result<CommandDisposition, SerialTransportError> {
        let outbound =
            self.contract
                .submit_command_on_bus(received_at_ms, &self.bus_id, address, command)?;
        let bytes = outbound.wire.encode()?;
        self.port.write_all(&bytes)?;
        Ok(outbound.disposition)
    }
}

fn find_sync(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(SERIAL_SYNC.len())
        .position(|window| window == SERIAL_SYNC)
}

/// An in-memory serial port used by offline tests and deterministic replays.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemorySerialPort {
    received: VecDeque<u8>,
    transmitted: Vec<u8>,
}

impl MemorySerialPort {
    /// Creates an empty in-memory port.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            received: VecDeque::new(),
            transmitted: Vec::new(),
        }
    }

    /// Queues bytes that a future poll will read.
    pub fn push_received(&mut self, bytes: &[u8]) {
        self.received.extend(bytes.iter().copied());
    }

    /// Returns all bytes written by the transport.
    #[must_use]
    pub fn transmitted(&self) -> &[u8] {
        &self.transmitted
    }
}

impl SerialIo for MemorySerialPort {
    fn read_available(&mut self, buffer: &mut [u8]) -> Result<usize, SerialTransportError> {
        let count = buffer.len().min(self.received.len());
        for slot in &mut buffer[..count] {
            *slot = self.received.pop_front().expect("count checked");
        }
        Ok(count)
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), SerialTransportError> {
        self.transmitted.extend_from_slice(bytes);
        Ok(())
    }
}

/// Capabilities declared by an adapter implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdapterCapabilities {
    /// Whether the adapter can publish immutable device manifests.
    pub discovery: bool,
    /// Whether the adapter can publish complete reports.
    pub reports: bool,
    /// Whether the adapter can publish session availability.
    pub availability: bool,
    /// Whether the adapter can deliver platform commands.
    pub commands: bool,
    /// Whether the adapter can publish command acknowledgements.
    pub acknowledgements: bool,
    /// Whether the adapter has an explicit cancellation mechanism.
    pub cancellation: bool,
}

impl AdapterCapabilities {
    /// Capabilities required by a read-only telemetry adapter.
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            discovery: true,
            reports: true,
            availability: true,
            commands: false,
            acknowledgements: false,
            cancellation: false,
        }
    }

    /// Capabilities required by a controllable device adapter.
    #[must_use]
    pub const fn controllable() -> Self {
        Self {
            discovery: true,
            reports: true,
            availability: true,
            commands: true,
            acknowledgements: true,
            cancellation: true,
        }
    }
}

/// Static metadata and resource limits for one adapter implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterDescriptor {
    /// Stable adapter implementation identifier.
    pub adapter_id: String,
    /// Adapter implementation version.
    pub version: String,
    /// Source family.
    pub kind: AdapterKind,
    /// Protocol contract version supported by this adapter.
    pub contract_version: u16,
    /// Maximum number of devices this instance may own.
    pub max_devices: usize,
    /// Maximum points accepted for one device.
    pub max_points_per_device: usize,
    /// Declared message and lifecycle capabilities.
    pub capabilities: AdapterCapabilities,
}

impl AdapterDescriptor {
    /// Validates metadata independently of any transport.
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.adapter_id.is_empty() || self.adapter_id.len() > 48 {
            return Err(AdapterError::InvalidDescriptor("adapter_id length"));
        }
        if self.version.is_empty() || self.version.len() > 64 {
            return Err(AdapterError::InvalidDescriptor("version length"));
        }
        if self.contract_version != ADAPTER_CONTRACT_VERSION {
            return Err(AdapterError::UnsupportedContract(self.contract_version));
        }
        if self.max_devices == 0 || self.max_devices > 4096 {
            return Err(AdapterError::InvalidDescriptor("max_devices"));
        }
        if self.max_points_per_device == 0 || self.max_points_per_device > MAX_POINTS_PER_DEVICE {
            return Err(AdapterError::InvalidDescriptor("max_points_per_device"));
        }
        if !self.capabilities.discovery
            || !self.capabilities.reports
            || !self.capabilities.availability
        {
            return Err(AdapterError::InvalidDescriptor(
                "discovery, reports and availability are required",
            ));
        }
        if self.capabilities.commands != self.capabilities.acknowledgements {
            return Err(AdapterError::InvalidDescriptor(
                "commands and acknowledgements must be paired",
            ));
        }
        if self.capabilities.cancellation && !self.capabilities.commands {
            return Err(AdapterError::InvalidDescriptor(
                "cancellation requires commands",
            ));
        }
        Ok(())
    }
}

/// Lifecycle state of an adapter contract instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterLifecycle {
    /// Constructed and waiting for its transport task to start.
    Created,
    /// Allowed to accept events and commands.
    Running,
    /// No new events or commands may be accepted.
    Stopped,
}

/// One already-decoded event delivered by a transport adapter.
#[derive(Clone, Debug, PartialEq)]
pub struct AdapterEvent {
    /// Monotonic receive timestamp supplied by the adapter host.
    pub received_at_ms: u64,
    /// Fully qualified protocol topic.
    pub topic: Topic,
    /// Decoded protocol message.
    pub message: Message,
}

/// Result of accepting one adapter event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterDisposition {
    /// A new device manifest was registered.
    ManifestRegistered,
    /// An existing manifest was unchanged.
    ManifestUnchanged,
    /// A newer manifest replaced the previous one.
    ManifestUpdated,
    /// A new connection session was started.
    SessionStarted,
    /// A heartbeat refreshed the current session.
    Heartbeat,
    /// A session was stopped.
    SessionStopped,
    /// A report was accepted.
    ReportAccepted,
    /// An acknowledgement was accepted.
    AckAccepted,
}

/// Errors raised by the pure adapter contract.
#[derive(Debug, Error, PartialEq)]
pub enum AdapterError {
    /// Descriptor metadata or resource limits are invalid.
    #[error("invalid adapter descriptor: {0}")]
    InvalidDescriptor(&'static str),
    /// The adapter declared a contract version this SDK does not understand.
    #[error("unsupported adapter contract version {0}")]
    UnsupportedContract(u16),
    /// The lifecycle does not permit the requested operation.
    #[error("adapter lifecycle does not permit this operation")]
    InvalidLifecycle,
    /// Event timestamps must not move backwards within one adapter instance.
    #[error("event time moved backwards from {previous} to {incoming}")]
    ClockRegression {
        /// Previous accepted receive time.
        previous: u64,
        /// Incoming receive time.
        incoming: u64,
    },
    /// The adapter does not have the capability required by an event.
    #[error("adapter capability is not declared for {0}")]
    MissingCapability(&'static str),
    /// Source metadata is malformed or outside the shared contract.
    #[error("invalid source metadata: {0}")]
    InvalidSource(&'static str),
    /// The source family does not match the adapter descriptor.
    #[error("source kind does not match adapter kind")]
    SourceKindMismatch,
    /// A manifest exceeded the adapter's declared point limit.
    #[error("manifest contains {actual} points, adapter limit is {limit}")]
    PointLimit {
        /// Number of points in the incoming manifest.
        actual: usize,
        /// Maximum number declared by the adapter.
        limit: usize,
    },
    /// A new device exceeded the adapter's declared device limit.
    #[error("adapter device limit {0} reached")]
    DeviceLimit(usize),
    /// The protocol registry rejected an event or command.
    #[error("protocol registry rejected input: {0}")]
    Registry(RegistryError),
    /// The transport frame could not be decoded at the adapter boundary.
    #[error("transport frame rejected: {0}")]
    Transport(#[from] TransportError),
}

impl From<RegistryError> for AdapterError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

/// Pure state shared by a concrete transport adapter and its site runtime.
#[derive(Clone, Debug, PartialEq)]
pub struct AdapterContract {
    descriptor: AdapterDescriptor,
    lifecycle: AdapterLifecycle,
    last_received_at_ms: BTreeMap<(String, String), u64>,
    devices: BTreeSet<(String, String)>,
    registry: DeviceRegistry,
}

impl AdapterContract {
    /// Creates a contract instance after validating adapter metadata.
    pub fn new(descriptor: AdapterDescriptor) -> Result<Self, AdapterError> {
        descriptor.validate()?;
        Ok(Self {
            descriptor,
            lifecycle: AdapterLifecycle::Created,
            last_received_at_ms: BTreeMap::new(),
            devices: BTreeSet::new(),
            registry: DeviceRegistry::new(),
        })
    }

    /// Returns the immutable adapter descriptor.
    #[must_use]
    pub fn descriptor(&self) -> &AdapterDescriptor {
        &self.descriptor
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn lifecycle(&self) -> AdapterLifecycle {
        self.lifecycle
    }

    /// Starts the adapter contract.
    pub fn start(&mut self) -> Result<(), AdapterError> {
        if self.lifecycle != AdapterLifecycle::Created {
            return Err(AdapterError::InvalidLifecycle);
        }
        self.lifecycle = AdapterLifecycle::Running;
        Ok(())
    }

    /// Stops the adapter contract and prevents further writes or ingestion.
    pub fn stop(&mut self) -> Result<(), AdapterError> {
        if self.lifecycle != AdapterLifecycle::Running {
            return Err(AdapterError::InvalidLifecycle);
        }
        self.lifecycle = AdapterLifecycle::Stopped;
        Ok(())
    }

    /// Accepts one decoded device event after capability and ordering checks.
    pub fn ingest(&mut self, event: AdapterEvent) -> Result<AdapterDisposition, AdapterError> {
        if self.lifecycle != AdapterLifecycle::Running {
            return Err(AdapterError::InvalidLifecycle);
        }
        let device_key = (event.topic.site_id.clone(), event.topic.device_id.clone());
        if let Some(previous) = self.last_received_at_ms.get(&device_key) {
            if event.received_at_ms < *previous {
                return Err(AdapterError::ClockRegression {
                    previous: *previous,
                    incoming: event.received_at_ms,
                });
            }
        }
        self.require_capability(event.topic.kind)?;
        if let Message::Manifest(manifest) = &event.message {
            if manifest.points.len() > self.descriptor.max_points_per_device {
                return Err(AdapterError::PointLimit {
                    actual: manifest.points.len(),
                    limit: self.descriptor.max_points_per_device,
                });
            }
            let key = (event.topic.site_id.clone(), event.topic.device_id.clone());
            if !self.devices.contains(&key) && self.devices.len() >= self.descriptor.max_devices {
                return Err(AdapterError::DeviceLimit(self.descriptor.max_devices));
            }
        }
        let disposition = self.apply_event(&event.topic, event.message, event.received_at_ms)?;
        self.last_received_at_ms
            .insert(device_key, event.received_at_ms);
        self.devices
            .insert((event.topic.site_id, event.topic.device_id));
        Ok(disposition)
    }

    /// Accepts one event together with a serial/RS485 or Linux Agent source.
    ///
    /// This method validates source metadata and adapter-family ownership
    /// before entering the same pure event path as [`Self::ingest`]. It never
    /// opens a transport and never permits an inbound command message.
    pub fn ingest_from_source(
        &mut self,
        envelope: SourceEnvelope,
    ) -> Result<AdapterDisposition, AdapterError> {
        if self.lifecycle != AdapterLifecycle::Running {
            return Err(AdapterError::InvalidLifecycle);
        }
        envelope.source.validate()?;
        if envelope.source.kind() != self.descriptor.kind {
            return Err(AdapterError::SourceKindMismatch);
        }
        self.ingest(envelope.event)
    }

    /// Decodes and ingests one frame from a transport adapter.
    ///
    /// This is the single frame boundary concrete MQTT, serial and Linux
    /// adapters can use. Decoding occurs before registry mutation, so malformed
    /// topics, payloads and inbound command frames leave the contract state
    /// unchanged.
    pub fn ingest_frame(
        &mut self,
        frame: AdapterFrame,
    ) -> Result<AdapterDisposition, AdapterError> {
        if self.lifecycle != AdapterLifecycle::Running {
            return Err(AdapterError::InvalidLifecycle);
        }
        self.ingest(frame.decode()?)
    }

    /// Decodes and ingests one frame while preserving source metadata.
    ///
    /// Source validation runs before the decoded event enters the registry.
    /// This keeps the source family and lifecycle checks identical for MQTT,
    /// serial gateways and Linux agents.
    pub fn ingest_source_frame(
        &mut self,
        source: SourceIdentity,
        frame: AdapterFrame,
    ) -> Result<AdapterDisposition, AdapterError> {
        if self.lifecycle != AdapterLifecycle::Running {
            return Err(AdapterError::InvalidLifecycle);
        }
        self.ingest_from_source(SourceEnvelope {
            source,
            event: frame.decode()?,
        })
    }

    /// Records a command before the transport adapter sends it.
    pub fn submit_command(
        &mut self,
        received_at_ms: u64,
        topic: &Topic,
        command: Command,
    ) -> Result<CommandDisposition, AdapterError> {
        if self.lifecycle != AdapterLifecycle::Running || !self.descriptor.capabilities.commands {
            return Err(if self.lifecycle == AdapterLifecycle::Running {
                AdapterError::MissingCapability("commands")
            } else {
                AdapterError::InvalidLifecycle
            });
        }
        let device_key = (topic.site_id.clone(), topic.device_id.clone());
        if let Some(previous) = self.last_received_at_ms.get(&device_key) {
            if received_at_ms < *previous {
                return Err(AdapterError::ClockRegression {
                    previous: *previous,
                    incoming: received_at_ms,
                });
            }
        }
        let disposition = self
            .registry
            .record_command_at(topic, command, received_at_ms)?;
        self.last_received_at_ms.insert(device_key, received_at_ms);
        Ok(disposition)
    }

    /// Marks unacknowledged commands at or beyond their deadlines.
    pub fn expire_commands(&mut self, topic: &Topic, now_ms: u64) -> Result<usize, AdapterError> {
        if self.lifecycle != AdapterLifecycle::Running {
            return Err(AdapterError::InvalidLifecycle);
        }
        self.registry
            .expire_commands(topic, now_ms)
            .map_err(AdapterError::Registry)
    }

    /// Returns a read-only snapshot for one registered device.
    #[must_use]
    pub fn snapshot(&self, topic: &Topic) -> Option<DeviceSnapshot> {
        self.registry.snapshot(topic)
    }

    fn require_capability(&self, kind: TopicKind) -> Result<(), AdapterError> {
        let supported = match kind {
            TopicKind::Manifest => self.descriptor.capabilities.discovery,
            TopicKind::Availability => self.descriptor.capabilities.availability,
            TopicKind::Report => self.descriptor.capabilities.reports,
            TopicKind::Ack => self.descriptor.capabilities.acknowledgements,
            TopicKind::Command => self.descriptor.capabilities.commands,
        };
        if supported {
            Ok(())
        } else {
            Err(AdapterError::MissingCapability(match kind {
                TopicKind::Manifest => "discovery",
                TopicKind::Availability => "availability",
                TopicKind::Report => "reports",
                TopicKind::Ack => "acknowledgements",
                TopicKind::Command => "commands",
            }))
        }
    }

    fn apply_event(
        &mut self,
        topic: &Topic,
        message: Message,
        received_at_ms: u64,
    ) -> Result<AdapterDisposition, AdapterError> {
        match message {
            Message::Manifest(manifest) => {
                Ok(match self.registry.register_manifest(topic, manifest)? {
                    ManifestDisposition::Registered => AdapterDisposition::ManifestRegistered,
                    ManifestDisposition::Unchanged => AdapterDisposition::ManifestUnchanged,
                    ManifestDisposition::Updated => AdapterDisposition::ManifestUpdated,
                })
            }
            Message::Availability(availability) => Ok(
                match self.registry.accept_availability(topic, availability)? {
                    iota_protocol::AvailabilityDisposition::Started => {
                        AdapterDisposition::SessionStarted
                    }
                    iota_protocol::AvailabilityDisposition::Heartbeat => {
                        AdapterDisposition::Heartbeat
                    }
                    iota_protocol::AvailabilityDisposition::Stopped => {
                        AdapterDisposition::SessionStopped
                    }
                },
            ),
            Message::Report(report) => {
                self.registry.accept_report(topic, report)?;
                Ok(AdapterDisposition::ReportAccepted)
            }
            Message::Ack(ack) => {
                self.registry.accept_ack_at(topic, ack, received_at_ms)?;
                Ok(AdapterDisposition::AckAccepted)
            }
            Message::Command(_) => Err(AdapterError::MissingCapability("inbound command")),
        }
    }
}

fn validate_source_id(field: &'static str, value: &str) -> Result<(), AdapterError> {
    let bytes = value.as_bytes();
    let valid_first = bytes.first().is_some_and(|byte| byte.is_ascii_lowercase());
    let valid_rest = bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
    });
    if bytes.is_empty() || bytes.len() > 48 || !valid_first || !valid_rest {
        return Err(AdapterError::InvalidSource(field));
    }
    Ok(())
}
