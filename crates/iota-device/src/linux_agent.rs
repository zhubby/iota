//! Length-delimited IPC for a read-only Linux Agent.
//!
//! The transport accepts device frames, health alerts and queue status from one fixed
//! agent identity. It never accepts commands from the agent side. Device
//! frames are routed through [`LinuxAgentContract`] before they are returned
//! to the site service.

use std::collections::VecDeque;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::time::Duration;

use super::{
    AdapterDisposition, AdapterError, AdapterFrame, AdapterLifecycle, LinuxAgentContract,
    LinuxAgentError, LinuxAgentHealth, LinuxAgentHealthEvent, SourceIdentity,
};
use iota_protocol::MAX_COUNTER;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Two-byte synchronization marker for Linux Agent IPC frames.
pub const LINUX_AGENT_IPC_MAGIC: [u8; 2] = *b"IA";
/// Current IPC frame version.
pub const LINUX_AGENT_IPC_VERSION: u8 = 1;
/// Maximum topic size in one IPC frame.
pub const LINUX_AGENT_IPC_MAX_TOPIC: usize = 256;
/// Maximum protocol payload in one IPC frame.
pub const LINUX_AGENT_IPC_MAX_PAYLOAD: usize = 16 * 1024;
/// Maximum number of unconfirmed Linux Agent alerts, including the in-flight head.
pub const LINUX_AGENT_ALERT_CAPACITY: u16 = 1024;
/// Maximum routine interval between queue snapshots, independent of disk sampling.
pub const LINUX_AGENT_QUEUE_HEARTBEAT: Duration = Duration::from_secs(5);
const IPC_HEADER_BYTES: usize = 18;
const IPC_TRAILER_BYTES: usize = 4;

/// Read-only snapshot of the Agent's durable alert queue. Nullable timestamps
/// must be present on the wire so an incomplete snapshot cannot imply an empty queue.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxAgentQueueStatus {
    /// Current IPC connection generation.
    pub boot_id: u64,
    /// Increasing snapshot sequence, independent of device report sequences.
    pub seq: u64,
    /// Unconfirmed alerts including any awaiting a receipt.
    pub pending_count: u16,
    /// Maximum durable queue size.
    pub capacity: u16,
    /// Time of the oldest unconfirmed alert, absent for an empty queue.
    #[serde(deserialize_with = "Option::deserialize")]
    pub oldest_pending_at_ms: Option<u64>,
    /// Last alert time, retained after the queue drains.
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_alert_at_ms: Option<u64>,
    /// Configured receipt deadline in milliseconds.
    pub ack_timeout_ms: u64,
}

impl LinuxAgentQueueStatus {
    fn validate(self, at: u64) -> Result<(), LinuxAgentIpcError> {
        for (name, value) in [
            ("received_at_ms", Some(at)),
            ("boot_id", Some(self.boot_id)),
            ("seq", Some(self.seq)),
            ("oldest_pending_at_ms", self.oldest_pending_at_ms),
            ("last_alert_at_ms", self.last_alert_at_ms),
        ] {
            if value.is_some_and(|v| !(1..=MAX_COUNTER).contains(&v)) {
                return Err(LinuxAgentIpcError::InvalidField(name));
            }
        }
        if self.capacity != LINUX_AGENT_ALERT_CAPACITY || self.pending_count > self.capacity {
            return Err(LinuxAgentIpcError::InvalidField("capacity"));
        }
        if !(1..=86_400_000).contains(&self.ack_timeout_ms) {
            return Err(LinuxAgentIpcError::InvalidField("ack_timeout_ms"));
        }
        // The Agent keeps a logical alert clock that can run ahead of the
        // snapshot time on wall-clock rollback or sub-millisecond transitions.
        match (
            self.pending_count,
            self.oldest_pending_at_ms,
            self.last_alert_at_ms,
        ) {
            (0, None, _) => Ok(()),
            (1, Some(first), Some(last)) if first == last => Ok(()),
            (2.., Some(first), Some(last)) if first < last => Ok(()),
            _ => Err(LinuxAgentIpcError::InvalidField("pending_count")),
        }
    }
}

/// Payload kind carried over the Linux Agent IPC channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LinuxAgentIpcKind {
    /// A complete IoTA device topic and JSON payload.
    DeviceFrame = 1,
    /// A host-health transition that becomes a site-local alert.
    Health = 2,
    /// An Agent alert retained until the site confirms durable storage.
    QueuedHealth = 3,
    /// Site-to-Agent receipt for a queued alert in this connection.
    HealthAck = 4,
    /// Agent-to-site queue telemetry. Never prompts a receipt.
    QueueStatus = 5,
}

impl LinuxAgentIpcKind {
    fn from_byte(value: u8) -> Result<Self, LinuxAgentIpcError> {
        match value {
            1 => Ok(Self::DeviceFrame),
            2 => Ok(Self::Health),
            3 => Ok(Self::QueuedHealth),
            4 => Ok(Self::HealthAck),
            5 => Ok(Self::QueueStatus),
            other => Err(LinuxAgentIpcError::UnknownKind(other)),
        }
    }
}

/// One validated IPC frame before it enters the Linux Agent contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxAgentIpcFrame {
    /// Platform receive timestamp, or original alert time on replay and ACK.
    pub received_at_ms: u64,
    /// Frame kind.
    pub kind: LinuxAgentIpcKind,
    /// Device topic for [`LinuxAgentIpcKind::DeviceFrame`].
    pub topic: String,
    /// Device or queue JSON, or the big-endian connection generation on queued alerts and ACKs.
    pub payload: Vec<u8>,
    /// Host health value for alerts and their receipts.
    pub health: Option<LinuxAgentHealth>,
}

impl LinuxAgentIpcFrame {
    /// Builds a device frame from an already formed IoTA topic and payload.
    pub fn device(received_at_ms: u64, topic: impl Into<String>, payload: Vec<u8>) -> Self {
        Self {
            received_at_ms,
            kind: LinuxAgentIpcKind::DeviceFrame,
            topic: topic.into(),
            payload,
            health: None,
        }
    }

    /// Builds a host-health frame.
    #[must_use]
    pub const fn health(received_at_ms: u64, health: LinuxAgentHealth) -> Self {
        Self {
            received_at_ms,
            kind: LinuxAgentIpcKind::Health,
            topic: String::new(),
            payload: Vec::new(),
            health: Some(health),
        }
    }

    /// Builds a queued alert. Only the connection generation changes on retry.
    #[must_use]
    pub fn queued_health(at: u64, health: LinuxAgentHealth, boot_id: u64) -> Self {
        Self {
            kind: LinuxAgentIpcKind::QueuedHealth,
            payload: boot_id.to_be_bytes().to_vec(),
            ..Self::health(at, health)
        }
    }

    /// Echoes the original alert identity and the current connection generation.
    #[must_use]
    pub fn health_ack(at: u64, health: LinuxAgentHealth, boot_id: u64) -> Self {
        Self {
            kind: LinuxAgentIpcKind::HealthAck,
            ..Self::queued_health(at, health, boot_id)
        }
    }

    /// Builds a one-way snapshot of the Agent's unconfirmed alert queue.
    pub fn queue_status(
        at: u64,
        status: LinuxAgentQueueStatus,
    ) -> Result<Self, LinuxAgentIpcError> {
        status.validate(at)?;
        Ok(Self {
            received_at_ms: at,
            kind: LinuxAgentIpcKind::QueueStatus,
            topic: String::new(),
            payload: serde_json::to_vec(&status)
                .map_err(|_| LinuxAgentIpcError::InvalidField("queue_status"))?,
            health: None,
        })
    }

    fn parse_queue_status(&self) -> Result<LinuxAgentQueueStatus, LinuxAgentIpcError> {
        if self.payload.len() > LINUX_AGENT_IPC_MAX_PAYLOAD {
            return Err(LinuxAgentIpcError::PayloadTooLarge);
        }
        // Serde structs can also deserialize from positional arrays. Require
        // an object so every field is identified by name.
        if !self.topic.is_empty()
            || self.health.is_some()
            || !self.payload.trim_ascii_start().starts_with(b"{")
        {
            return Err(LinuxAgentIpcError::InvalidField("queue_status"));
        }
        let status: LinuxAgentQueueStatus = serde_json::from_slice(&self.payload)
            .map_err(|_| LinuxAgentIpcError::InvalidField("queue_status"))?;
        status.validate(self.received_at_ms)?;
        Ok(status)
    }

    /// Returns the validated generation carried by a queued alert or receipt.
    #[must_use]
    pub fn health_boot_id(&self) -> Option<u64> {
        if !matches!(
            self.kind,
            LinuxAgentIpcKind::QueuedHealth | LinuxAgentIpcKind::HealthAck
        ) {
            return None;
        }
        let boot_id = u64::from_be_bytes(self.payload.as_slice().try_into().ok()?);
        (1..=MAX_COUNTER).contains(&boot_id).then_some(boot_id)
    }

    fn validate_health(&self) -> Result<LinuxAgentHealth, LinuxAgentIpcError> {
        if !self.topic.is_empty() {
            return Err(LinuxAgentIpcError::InvalidField("health"));
        }
        if self.kind == LinuxAgentIpcKind::Health {
            if !self.payload.is_empty() {
                return Err(LinuxAgentIpcError::InvalidField("health"));
            }
        } else if self.health_boot_id().is_none() {
            return Err(LinuxAgentIpcError::InvalidField("boot_id"));
        } else if !(1..=MAX_COUNTER).contains(&self.received_at_ms) {
            return Err(LinuxAgentIpcError::InvalidField("received_at_ms"));
        }
        self.health
            .ok_or(LinuxAgentIpcError::InvalidField("health"))
    }

    /// Encodes one frame using a length-delimited binary envelope.
    pub fn encode(&self) -> Result<Vec<u8>, LinuxAgentIpcError> {
        let mut health_body = [0u8; 9];
        let (topic, payload) = match self.kind {
            LinuxAgentIpcKind::DeviceFrame => {
                if self.topic.is_empty() || self.topic.len() > LINUX_AGENT_IPC_MAX_TOPIC {
                    return Err(LinuxAgentIpcError::InvalidField("topic"));
                }
                if self.payload.len() > LINUX_AGENT_IPC_MAX_PAYLOAD {
                    return Err(LinuxAgentIpcError::PayloadTooLarge);
                }
                (self.topic.as_bytes(), self.payload.as_slice())
            }
            LinuxAgentIpcKind::QueueStatus => {
                self.parse_queue_status()?;
                (&[][..], self.payload.as_slice())
            }
            LinuxAgentIpcKind::Health
            | LinuxAgentIpcKind::QueuedHealth
            | LinuxAgentIpcKind::HealthAck => {
                health_body[0] = match self.validate_health()? {
                    LinuxAgentHealth::DiskLow => 1,
                    LinuxAgentHealth::DiskRecovered => 2,
                    LinuxAgentHealth::Degraded => 3,
                };
                let len = 1 + self.payload.len();
                health_body[1..len].copy_from_slice(&self.payload);
                (&[][..], &health_body[..len])
            }
        };
        let body_len = topic
            .len()
            .checked_add(payload.len())
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(LinuxAgentIpcError::PayloadTooLarge)?;
        let topic_len =
            u16::try_from(topic.len()).map_err(|_| LinuxAgentIpcError::InvalidField("topic"))?;
        let mut bytes =
            Vec::with_capacity(IPC_HEADER_BYTES + body_len as usize + IPC_TRAILER_BYTES);
        bytes.extend_from_slice(&LINUX_AGENT_IPC_MAGIC);
        bytes.push(LINUX_AGENT_IPC_VERSION);
        bytes.push(self.kind as u8);
        bytes.extend_from_slice(&self.received_at_ms.to_be_bytes());
        bytes.extend_from_slice(&topic_len.to_be_bytes());
        bytes.extend_from_slice(&body_len.to_be_bytes());
        bytes.extend_from_slice(topic);
        bytes.extend_from_slice(payload);
        bytes.extend_from_slice(&crc32(&bytes[2..]).to_be_bytes());
        Ok(bytes)
    }

    /// Decodes exactly one complete frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, LinuxAgentIpcError> {
        if bytes.len() < IPC_HEADER_BYTES + IPC_TRAILER_BYTES {
            return Err(LinuxAgentIpcError::Incomplete);
        }
        if bytes[..2] != LINUX_AGENT_IPC_MAGIC {
            return Err(LinuxAgentIpcError::InvalidMagic);
        }
        if bytes[2] != LINUX_AGENT_IPC_VERSION {
            return Err(LinuxAgentIpcError::UnsupportedVersion(bytes[2]));
        }
        let kind = LinuxAgentIpcKind::from_byte(bytes[3])?;
        let received_at_ms = u64::from_be_bytes(bytes[4..12].try_into().expect("fixed header"));
        let topic_len = usize::from(u16::from_be_bytes([bytes[12], bytes[13]]));
        let body_len = usize::try_from(u32::from_be_bytes(
            bytes[14..18].try_into().expect("fixed header"),
        ))
        .map_err(|_| LinuxAgentIpcError::PayloadTooLarge)?;
        if topic_len > LINUX_AGENT_IPC_MAX_TOPIC
            || body_len > LINUX_AGENT_IPC_MAX_TOPIC + LINUX_AGENT_IPC_MAX_PAYLOAD
        {
            return Err(LinuxAgentIpcError::PayloadTooLarge);
        }
        if body_len < topic_len {
            return Err(LinuxAgentIpcError::InvalidField("length"));
        }
        let expected = IPC_HEADER_BYTES + body_len + IPC_TRAILER_BYTES;
        if bytes.len() < expected {
            return Err(LinuxAgentIpcError::Incomplete);
        }
        if bytes.len() != expected {
            return Err(LinuxAgentIpcError::TrailingBytes);
        }
        let received_crc =
            u32::from_be_bytes(bytes[expected - 4..].try_into().expect("fixed trailer"));
        if received_crc != crc32(&bytes[2..expected - 4]) {
            return Err(LinuxAgentIpcError::CrcMismatch);
        }
        let topic_bytes = &bytes[IPC_HEADER_BYTES..IPC_HEADER_BYTES + topic_len];
        let payload = &bytes[IPC_HEADER_BYTES + topic_len..expected - IPC_TRAILER_BYTES];
        match kind {
            LinuxAgentIpcKind::DeviceFrame => {
                let topic = std::str::from_utf8(topic_bytes)
                    .map_err(|_| LinuxAgentIpcError::InvalidField("topic"))?;
                if topic.is_empty() || payload.len() > LINUX_AGENT_IPC_MAX_PAYLOAD {
                    return Err(LinuxAgentIpcError::InvalidField("payload"));
                }
                Ok(Self::device(received_at_ms, topic, payload.to_vec()))
            }
            LinuxAgentIpcKind::QueueStatus => {
                if topic_len != 0 {
                    return Err(LinuxAgentIpcError::InvalidField("topic"));
                }
                let frame = Self {
                    received_at_ms,
                    kind,
                    topic: String::new(),
                    payload: payload.to_vec(),
                    health: None,
                };
                frame.parse_queue_status()?;
                Ok(frame)
            }
            LinuxAgentIpcKind::Health
            | LinuxAgentIpcKind::QueuedHealth
            | LinuxAgentIpcKind::HealthAck => {
                let expected = if kind == LinuxAgentIpcKind::Health {
                    1
                } else {
                    9
                };
                if topic_len != 0 || payload.len() != expected {
                    return Err(LinuxAgentIpcError::InvalidField("health"));
                }
                let health = match payload[0] {
                    1 => LinuxAgentHealth::DiskLow,
                    2 => LinuxAgentHealth::DiskRecovered,
                    3 => LinuxAgentHealth::Degraded,
                    _ => return Err(LinuxAgentIpcError::InvalidField("health")),
                };
                let frame = Self {
                    kind,
                    payload: payload[1..].to_vec(),
                    ..Self::health(received_at_ms, health)
                };
                frame.validate_health()?;
                Ok(frame)
            }
        }
    }
}

/// Incremental decoder for length-delimited Linux Agent IPC bytes.
#[derive(Clone, Debug, Default)]
pub struct LinuxAgentIpcDecoder {
    buffer: Vec<u8>,
}

impl LinuxAgentIpcDecoder {
    /// Creates an empty decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    /// Feeds bytes and returns every complete frame available in the buffer.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<LinuxAgentIpcFrame>, LinuxAgentIpcError> {
        self.buffer.extend_from_slice(bytes);
        let mut frames = Vec::new();
        loop {
            let Some(start) = self
                .buffer
                .windows(2)
                .position(|window| window == LINUX_AGENT_IPC_MAGIC)
            else {
                if self.buffer.last().copied() == Some(LINUX_AGENT_IPC_MAGIC[0]) {
                    let last = self.buffer.len() - 1;
                    self.buffer.drain(..last);
                } else {
                    self.buffer.clear();
                }
                break;
            };
            if start > 0 {
                self.buffer.drain(..start);
            }
            if self.buffer.len() < IPC_HEADER_BYTES {
                break;
            }
            let body_len = usize::try_from(u32::from_be_bytes(
                self.buffer[14..18].try_into().expect("fixed header"),
            ))
            .map_err(|_| LinuxAgentIpcError::PayloadTooLarge)?;
            if body_len > LINUX_AGENT_IPC_MAX_TOPIC + LINUX_AGENT_IPC_MAX_PAYLOAD {
                self.buffer.drain(..2);
                return Err(LinuxAgentIpcError::PayloadTooLarge);
            }
            let total = IPC_HEADER_BYTES + body_len + IPC_TRAILER_BYTES;
            if self.buffer.len() < total {
                break;
            }
            let bytes: Vec<u8> = self.buffer.drain(..total).collect();
            let frame = LinuxAgentIpcFrame::decode(&bytes)?;
            frames.push(frame);
        }
        Ok(frames)
    }
}

/// Read/write boundary for a Linux Agent IPC channel.
pub trait LinuxAgentIpcIo {
    /// Reads currently available bytes into a caller-provided buffer.
    fn read_available(&mut self, buffer: &mut [u8]) -> Result<usize, LinuxAgentIpcError>;
    /// Writes one complete encoded frame.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), LinuxAgentIpcError>;
}

/// In-memory IPC substitute for deterministic tests and offline replay.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MemoryLinuxAgentIpc {
    received: VecDeque<u8>,
    transmitted: Vec<u8>,
}

impl MemoryLinuxAgentIpc {
    /// Creates an empty in-memory channel.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            received: VecDeque::new(),
            transmitted: Vec::new(),
        }
    }

    /// Queues bytes as if they arrived from the agent process.
    pub fn push_received(&mut self, bytes: &[u8]) {
        self.received.extend(bytes.iter().copied());
    }

    /// Returns bytes written to the agent channel.
    #[must_use]
    pub fn transmitted(&self) -> &[u8] {
        &self.transmitted
    }
}

impl LinuxAgentIpcIo for MemoryLinuxAgentIpc {
    fn read_available(&mut self, buffer: &mut [u8]) -> Result<usize, LinuxAgentIpcError> {
        let count = buffer.len().min(self.received.len());
        for slot in &mut buffer[..count] {
            *slot = self.received.pop_front().expect("count checked");
        }
        Ok(count)
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), LinuxAgentIpcError> {
        self.transmitted.extend_from_slice(bytes);
        Ok(())
    }
}

/// A concrete Unix-domain-socket IPC channel for Linux Agent deployments.
#[cfg(unix)]
pub struct UnixLinuxAgentIpc {
    socket: std::os::unix::net::UnixStream,
}

#[cfg(unix)]
impl std::fmt::Debug for UnixLinuxAgentIpc {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("UnixLinuxAgentIpc(..)")
    }
}

#[cfg(unix)]
impl UnixLinuxAgentIpc {
    /// Connects to an already-created local Unix socket.
    pub fn connect(
        path: impl AsRef<std::path::Path>,
        timeout: Duration,
    ) -> Result<Self, LinuxAgentIpcError> {
        Self::connect_with_mode(path, timeout, 0)
    }

    /// Connects only to a socket in a trusted directory. A nonzero mode must
    /// match exactly. Even without a mode, never follow a final symlink or
    /// accept a world-writable socket. This is not peer authentication.
    pub fn connect_with_mode(
        path: impl AsRef<std::path::Path>,
        timeout: Duration,
        mode: u32,
    ) -> Result<Self, LinuxAgentIpcError> {
        use socket2::{Domain, SockAddr, Socket, Type};

        if timeout.is_zero() {
            return Err(LinuxAgentIpcError::InvalidField("timeout"));
        }
        let path = path.as_ref();
        let before = checked_socket(path, mode)?;
        let address = SockAddr::unix(path).map_err(ipc_io_error)?;
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None).map_err(ipc_io_error)?;
        socket
            .connect_timeout(&address, timeout)
            .map_err(ipc_io_error)?;
        // A restart can replace the socket between lookup and connect.
        // Discard that connection before consuming any frames.
        if checked_socket(path, mode)? != before {
            return Err(LinuxAgentIpcError::Io("Agent socket replaced".into()));
        }
        socket
            .set_read_timeout(Some(timeout))
            .map_err(ipc_io_error)?;
        socket
            .set_write_timeout(Some(timeout))
            .map_err(ipc_io_error)?;
        Ok(Self {
            socket: socket.into(),
        })
    }
}

#[cfg(unix)]
fn checked_socket(
    path: &std::path::Path,
    expected_mode: u32,
) -> Result<(u64, u64), LinuxAgentIpcError> {
    let metadata = std::fs::symlink_metadata(path).map_err(ipc_io_error)?;
    if !metadata.file_type().is_socket() {
        return Err(LinuxAgentIpcError::NotSocket);
    }
    let actual = metadata.mode() & 0o7777;
    if actual & 0o7002 != 0 || (expected_mode != 0 && actual != expected_mode) {
        return Err(LinuxAgentIpcError::InvalidSocketPermissions);
    }
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(unix)]
fn ipc_io_error(error: std::io::Error) -> LinuxAgentIpcError {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => LinuxAgentIpcError::PermissionDenied,
        _ => LinuxAgentIpcError::Io(error.to_string()),
    }
}

#[cfg(unix)]
impl LinuxAgentIpcIo for UnixLinuxAgentIpc {
    fn read_available(&mut self, buffer: &mut [u8]) -> Result<usize, LinuxAgentIpcError> {
        match self.socket.read(buffer) {
            Ok(0) => Err(LinuxAgentIpcError::Io(
                "Linux Agent IPC socket closed".into(),
            )),
            Ok(count) => Ok(count),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                Ok(0)
            }
            Err(error) => Err(LinuxAgentIpcError::Io(error.to_string())),
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), LinuxAgentIpcError> {
        self.socket
            .write_all(bytes)
            .map_err(|error| LinuxAgentIpcError::Io(error.to_string()))
    }
}

/// One validated ingress result from a Linux Agent IPC channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinuxAgentIpcIngress {
    /// A device frame ready for `SiteService::ingest_adapter_frame`.
    Device {
        /// Transport-neutral frame.
        frame: AdapterFrame,
        /// Contract disposition.
        disposition: AdapterDisposition,
    },
    /// A host-health event ready for `SiteService::record_linux_agent_health`.
    Health(LinuxAgentHealthEvent),
    /// An alert requiring an explicit receipt after the site transaction commits.
    QueuedHealth {
        /// Stable alert identity, independent of the current connection.
        event: LinuxAgentHealthEvent,
        /// Current Agent connection generation to echo in the receipt.
        boot_id: u64,
    },
    /// A read-only snapshot, independent of device and health event clocks.
    QueueStatus {
        /// Agent time when the snapshot was taken.
        reported_at_ms: u64,
        /// Validated queue metadata for the current connection.
        status: LinuxAgentQueueStatus,
    },
}

/// Concrete Linux Agent IPC transport over an injected channel.
#[derive(Debug)]
pub struct LinuxAgentTransport<I> {
    contract: LinuxAgentContract,
    io: I,
    decoder: LinuxAgentIpcDecoder,
    pending: VecDeque<LinuxAgentIpcFrame>,
    agent_id: String,
    queue_boot_id: Option<u64>,
    queue_seq: u64,
}

impl<I: LinuxAgentIpcIo> LinuxAgentTransport<I> {
    /// Creates a transport bound to the contract's fixed agent identity.
    pub fn new(contract: LinuxAgentContract, io: I) -> Self {
        let agent_id = contract.agent_id().to_owned();
        Self {
            contract,
            io,
            decoder: LinuxAgentIpcDecoder::new(),
            pending: VecDeque::new(),
            agent_id,
            queue_boot_id: None,
            queue_seq: 0,
        }
    }

    /// Returns mutable access to the contract for lifecycle control.
    pub fn contract_mut(&mut self) -> &mut LinuxAgentContract {
        &mut self.contract
    }

    /// Returns mutable access to the injected IPC channel.
    pub fn io_mut(&mut self) -> &mut I {
        &mut self.io
    }

    /// Returns the contract so a reconnect can retain device cursors and
    /// health-clock and queue generation validation across socket generations.
    #[must_use]
    pub fn into_contract(mut self) -> LinuxAgentContract {
        if let Some(boot_id) = self.queue_boot_id {
            self.contract.last_queue_boot_id = boot_id;
        }
        self.contract
    }

    // The first valid kind 3 or 5 frame binds both to one generation. Only
    // commit that binding after all other checks for this frame succeed.
    fn check_queue_generation(&self, boot_id: u64) -> Result<(), LinuxAgentIpcError> {
        if boot_id <= self.contract.last_queue_boot_id
            || self.queue_boot_id.is_some_and(|current| boot_id != current)
        {
            return Err(LinuxAgentIpcError::InvalidField("boot_id"));
        }
        Ok(())
    }

    /// Confirms a queued alert after successful durable insertion or deduplication.
    /// The site must drop this connection on a write failure so the Agent can retry.
    pub fn acknowledge_health(
        &mut self,
        event: &LinuxAgentHealthEvent,
        boot_id: u64,
    ) -> Result<(), LinuxAgentIpcError> {
        if event.agent_id != self.agent_id {
            return Err(LinuxAgentIpcError::Contract(LinuxAgentError::AgentMismatch));
        }
        let ack = LinuxAgentIpcFrame::health_ack(event.received_at_ms, event.health, boot_id);
        self.io.write_all(&ack.encode()?)
    }

    /// Reads and validates one IPC ingress item.
    pub fn poll(&mut self) -> Result<Option<LinuxAgentIpcIngress>, LinuxAgentIpcError> {
        if self.pending.is_empty() {
            let mut chunk = [0u8; 4096];
            let count = self.io.read_available(&mut chunk)?;
            if count == 0 {
                return Ok(None);
            }
            self.pending.extend(self.decoder.push(&chunk[..count])?);
        }
        let Some(frame) = self.pending.pop_front() else {
            return Ok(None);
        };
        match frame.kind {
            LinuxAgentIpcKind::DeviceFrame => {
                let adapter_frame = AdapterFrame {
                    received_at_ms: frame.received_at_ms,
                    topic: frame.topic,
                    payload: frame.payload,
                };
                let disposition = self
                    .contract
                    .ingest_from_source(
                        SourceIdentity::LinuxAgent {
                            agent_id: self.agent_id.clone(),
                        },
                        adapter_frame
                            .clone()
                            .decode()
                            .map_err(LinuxAgentIpcError::Transport)?,
                    )
                    .map_err(LinuxAgentIpcError::Contract)?;
                Ok(Some(LinuxAgentIpcIngress::Device {
                    frame: adapter_frame,
                    disposition,
                }))
            }
            LinuxAgentIpcKind::HealthAck => Err(LinuxAgentIpcError::InvalidField("direction")),
            LinuxAgentIpcKind::QueueStatus => {
                if self.contract.lifecycle() != AdapterLifecycle::Running {
                    return Err(LinuxAgentIpcError::Contract(LinuxAgentError::Adapter(
                        AdapterError::InvalidLifecycle,
                    )));
                }
                let status = frame.parse_queue_status()?;
                self.check_queue_generation(status.boot_id)?;
                if status.seq <= self.queue_seq {
                    return Err(LinuxAgentIpcError::InvalidField("seq"));
                }
                self.queue_boot_id = Some(status.boot_id);
                self.queue_seq = status.seq;
                Ok(Some(LinuxAgentIpcIngress::QueueStatus {
                    reported_at_ms: frame.received_at_ms,
                    status,
                }))
            }
            LinuxAgentIpcKind::Health | LinuxAgentIpcKind::QueuedHealth => {
                let boot_id = frame.health_boot_id();
                if let Some(boot_id) = boot_id {
                    self.check_queue_generation(boot_id)?;
                }
                let health = frame
                    .health
                    .ok_or(LinuxAgentIpcError::InvalidField("health"))?;
                let event = self
                    .contract
                    .report_health(frame.received_at_ms, health)
                    .map_err(LinuxAgentIpcError::Contract)?;
                Ok(Some(match boot_id {
                    Some(boot_id) => {
                        self.queue_boot_id = Some(boot_id);
                        LinuxAgentIpcIngress::QueuedHealth { event, boot_id }
                    }
                    None => LinuxAgentIpcIngress::Health(event),
                }))
            }
        }
    }
}

/// Errors raised by Linux Agent IPC framing and transport.
#[derive(Debug, Error, PartialEq)]
pub enum LinuxAgentIpcError {
    /// Underlying channel I/O failed.
    #[error("Linux Agent IPC I/O failed: {0}")]
    Io(String),
    /// The process could not access the configured Unix socket.
    #[error("Linux Agent IPC socket permission denied")]
    PermissionDenied,
    /// The configured path is a symlink or another non-socket entry.
    #[error("Linux Agent IPC path is not a socket")]
    NotSocket,
    /// Socket permissions are unsafe or differ from the deployment contract.
    #[error("Linux Agent IPC socket permissions are invalid")]
    InvalidSocketPermissions,
    /// Frame magic was invalid.
    #[error("invalid Linux Agent IPC magic")]
    InvalidMagic,
    /// Frame version was unsupported.
    #[error("unsupported Linux Agent IPC version {0}")]
    UnsupportedVersion(u8),
    /// Frame kind was unknown.
    #[error("unknown Linux Agent IPC kind {0}")]
    UnknownKind(u8),
    /// Frame bytes were incomplete.
    #[error("Linux Agent IPC frame is incomplete")]
    Incomplete,
    /// Frame contained trailing bytes.
    #[error("Linux Agent IPC frame has trailing bytes")]
    TrailingBytes,
    /// Frame checksum did not match.
    #[error("Linux Agent IPC CRC mismatch")]
    CrcMismatch,
    /// Frame field was malformed.
    #[error("invalid Linux Agent IPC field: {0}")]
    InvalidField(&'static str),
    /// Frame payload exceeded the configured bound.
    #[error("Linux Agent IPC payload is too large")]
    PayloadTooLarge,
    /// Device payload failed the transport-neutral protocol decoder.
    #[error("Linux Agent protocol transport rejected input: {0}")]
    Transport(super::TransportError),
    /// Linux Agent allowlist or lifecycle rejected the input.
    #[error("Linux Agent contract rejected input: {0}")]
    Contract(LinuxAgentError),
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
