//! Pure, transport-independent site hub contract.
//!
//! [`SiteHub`] accepts already-arrived protocol payloads together with a caller
//! supplied receive time. It validates and applies each message through
//! [`iota_protocol::DeviceRegistry`], then appends an immutable event record.
//! The hub performs no network, clock, database, or filesystem I/O. Its
//! [`PersistedSite`] value is the explicit serialization boundary for an
//! adapter-owned store. Restoring it replays accepted events in event order.

use std::collections::BTreeSet;

use iota_protocol::{
    AckStatus, CommandState, DecodeError, DeviceRegistry, Message, RegistryError, Topic, TopicKind,
    decode, parse_topic,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// The serialization format version for [`PersistedSite`].
pub const PERSISTED_SITE_VERSION: u32 = 1;

/// The protocol event kind accepted by the site hub.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteEventKind {
    /// A device capability manifest.
    Manifest,
    /// A device session availability update.
    Availability,
    /// A complete device report.
    Report,
    /// A platform command recorded before transport delivery.
    Command,
    /// A device acknowledgement.
    Ack,
}

impl SiteEventKind {
    fn from_topic(kind: TopicKind) -> Self {
        match kind {
            TopicKind::Manifest => Self::Manifest,
            TopicKind::Availability => Self::Availability,
            TopicKind::Report => Self::Report,
            TopicKind::Command => Self::Command,
            TopicKind::Ack => Self::Ack,
        }
    }
}

/// One accepted input in the site's append-only event projection.
///
/// `payload` is retained exactly as received so an adapter can persist it and
/// reproduce the same validation result after a restart. It contains protocol
/// data only and must not be used for credentials or unrelated personal data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteEvent {
    /// The site-local monotonic event identifier.
    pub event_id: u64,
    /// Receive time supplied by the caller in Unix milliseconds.
    pub received_at_ms: u64,
    /// The validated protocol event kind.
    pub kind: SiteEventKind,
    /// The fully qualified v1 topic.
    pub topic: String,
    /// The complete JSON payload as received.
    pub payload: Vec<u8>,
}

/// Serializable state handed to a storage adapter.
///
/// The registry itself remains an in-memory domain projection. Persisting the
/// accepted event list gives the adapter a small, versioned boundary and lets
/// [`SiteHub::restore`] rebuild the projection without opening a database in
/// the domain crate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedSite {
    /// Serialization format version.
    pub version: u32,
    /// Accepted events in ascending `event_id` order.
    pub events: Vec<SiteEvent>,
}

/// A read-only, serializable view of one registered device.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceView {
    /// Stable site identity.
    pub site_id: String,
    /// Stable device identity.
    pub device_id: String,
    /// Registered manifest revision.
    pub manifest_revision: u64,
    /// Stable point names in the current manifest.
    pub points: Vec<String>,
    /// Engineering units for the points that declare one.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub units: std::collections::BTreeMap<String, String>,
    /// Current connection generation, if one has announced online.
    pub boot_id: Option<u64>,
    /// Whether the current generation is online.
    pub online: bool,
    /// Last accepted report sequence.
    pub last_seq: Option<u64>,
    /// Last validated sample in this generation. It may predate a disconnect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report: Option<iota_protocol::Report>,
    /// Commands whose evidence remains useful to a caller.
    pub commands: Vec<CommandView>,
}

/// A read-only command evidence view.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandView {
    /// Stable command identity.
    pub command_id: String,
    /// Target point name.
    pub point: String,
    /// Absolute target value.
    pub value: Value,
    /// Connection generation fenced by the command.
    pub boot_id: u64,
    /// Expiration timestamp supplied by the caller.
    pub expires_at_ms: u64,
    /// Best state supported by the acknowledgement and read-back evidence.
    pub state: String,
    /// Matching acknowledgement status, if one was accepted.
    pub ack_status: Option<String>,
    /// First report sequence declared by an applied acknowledgement.
    pub ack_report_seq: Option<u64>,
    /// Accepted report sequence that matched the target value.
    pub readback_seq: Option<u64>,
}

/// A read-only snapshot of the site projection.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteSnapshot {
    /// Last accepted site event identifier.
    pub last_event_id: u64,
    /// Registered device views sorted by site and device identity.
    pub devices: Vec<DeviceView>,
}

/// Errors returned while applying or restoring site events.
#[derive(Debug, Error, PartialEq)]
pub enum SiteError {
    /// Topic parsing or payload validation failed before registry mutation.
    #[error("protocol decode failed: {0}")]
    Decode(DecodeError),
    /// The device registry rejected the semantically valid message.
    #[error("registry rejected event: {0}")]
    Registry(RegistryError),
    /// Receive time moved backwards compared with the last accepted event.
    #[error("receive time {incoming} is earlier than previous event time {previous}")]
    ClockRegression {
        /// Last accepted receive time.
        previous: u64,
        /// Rejected receive time.
        incoming: u64,
    },
    /// A persisted event had an unexpected identifier.
    #[error("persisted event id {incoming} expected {expected}")]
    EventIdMismatch {
        /// Event ID required by the append-only sequence.
        expected: u64,
        /// Event ID found in the persisted input.
        incoming: u64,
    },
    /// The persisted event kind did not match its topic.
    #[error("persisted event kind does not match topic")]
    EventKindMismatch,
    /// A persisted state was written by a newer or unsupported format.
    #[error("unsupported persisted site version {0}")]
    UnsupportedVersion(u32),
}

impl From<DecodeError> for SiteError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<RegistryError> for SiteError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct SiteProjection {
    registry: DeviceRegistry,
    keys: BTreeSet<(String, String)>,
    events: Vec<SiteEvent>,
}

/// A pure site-level event hub around the protocol registry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SiteHub {
    projection: SiteProjection,
}

impl SiteHub {
    /// Creates an empty site hub.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            projection: SiteProjection {
                registry: DeviceRegistry::new(),
                keys: BTreeSet::new(),
                events: Vec::new(),
            },
        }
    }

    /// Applies one protocol input and returns its accepted event record.
    ///
    /// The receive time and event order are supplied by the caller. A rejected
    /// message leaves both the registry and event list unchanged.
    pub fn ingest(
        &mut self,
        received_at_ms: u64,
        topic: &str,
        payload: &[u8],
    ) -> Result<SiteEvent, SiteError> {
        let parsed_topic = parse_topic(topic)?;
        let message = decode(topic, payload)?;
        let kind = SiteEventKind::from_topic(parsed_topic.kind);
        let previous_time = self
            .projection
            .events
            .last()
            .map(|event| event.received_at_ms);
        if let Some(previous) = previous_time {
            if received_at_ms < previous {
                return Err(SiteError::ClockRegression {
                    previous,
                    incoming: received_at_ms,
                });
            }
        }
        self.apply_message(&parsed_topic, message, received_at_ms)?;
        let event_id = self
            .projection
            .events
            .last()
            .map_or(1, |event| event.event_id.saturating_add(1));
        let event = SiteEvent {
            event_id,
            received_at_ms,
            kind,
            topic: topic.to_owned(),
            payload: payload.to_vec(),
        };
        self.projection.events.push(event.clone());
        self.projection
            .keys
            .insert((parsed_topic.site_id, parsed_topic.device_id));
        Ok(event)
    }

    /// Exports the accepted event boundary for adapter-owned persistence.
    #[must_use]
    pub fn persisted(&self) -> PersistedSite {
        PersistedSite {
            version: PERSISTED_SITE_VERSION,
            events: self.projection.events.clone(),
        }
    }

    /// Restores a site projection by replaying a serialized event boundary.
    pub fn restore(persisted: PersistedSite) -> Result<Self, SiteError> {
        if persisted.version != PERSISTED_SITE_VERSION {
            return Err(SiteError::UnsupportedVersion(persisted.version));
        }
        let mut hub = Self::new();
        for event in persisted.events {
            let expected = hub
                .projection
                .events
                .last()
                .map_or(1, |item| item.event_id.saturating_add(1));
            if event.event_id != expected {
                return Err(SiteError::EventIdMismatch {
                    expected,
                    incoming: event.event_id,
                });
            }
            let topic = parse_topic(&event.topic)?;
            if SiteEventKind::from_topic(topic.kind) != event.kind {
                return Err(SiteError::EventKindMismatch);
            }
            let accepted = hub.ingest(event.received_at_ms, &event.topic, &event.payload)?;
            if accepted != event {
                return Err(SiteError::EventKindMismatch);
            }
        }
        Ok(hub)
    }

    /// Returns the current read-only site snapshot.
    #[must_use]
    pub fn snapshot(&self) -> SiteSnapshot {
        self.snapshot_at(None)
    }

    /// Returns a snapshot while evaluating command deadlines at `now_ms`.
    ///
    /// This view is side-effect free. Callers that need to persist expiry as
    /// an event should use the registry's explicit expiry operation.
    #[must_use]
    pub fn snapshot_at(&self, now_ms: Option<u64>) -> SiteSnapshot {
        let devices = self
            .projection
            .keys
            .iter()
            .filter_map(|(site_id, device_id)| {
                let topic = Topic {
                    site_id: site_id.clone(),
                    device_id: device_id.clone(),
                    kind: TopicKind::Report,
                };
                let state = self.projection.registry.snapshot(&topic)?;
                let commands = state
                    .pending_commands
                    .into_iter()
                    .map(|evidence| {
                        let state = command_state_name(
                            now_ms.map_or_else(|| evidence.state(), |now| evidence.state_at(now)),
                        )
                        .to_owned();
                        let ack_status = evidence
                            .ack
                            .as_ref()
                            .map(|ack| ack_status_name(ack.status).to_owned());
                        CommandView {
                            command_id: evidence.command.command_id,
                            point: evidence.command.point,
                            value: evidence.command.value,
                            boot_id: evidence.command.boot_id,
                            expires_at_ms: evidence.command.expires_at_ms,
                            state,
                            ack_status,
                            ack_report_seq: evidence.ack.and_then(|ack| ack.report_seq),
                            readback_seq: evidence.readback_seq,
                        }
                    })
                    .collect();
                Some(DeviceView {
                    site_id: site_id.clone(),
                    device_id: device_id.clone(),
                    manifest_revision: state.manifest.revision,
                    points: state.manifest.points.keys().cloned().collect(),
                    units: state
                        .manifest
                        .points
                        .into_iter()
                        .filter_map(|(name, point)| point.unit.map(|unit| (name, unit)))
                        .collect(),
                    boot_id: state.boot_id,
                    online: state.online,
                    last_seq: state.last_seq,
                    last_report: state.last_report,
                    commands,
                })
            })
            .collect();
        SiteSnapshot {
            last_event_id: self
                .projection
                .events
                .last()
                .map_or(0, |event| event.event_id),
            devices,
        }
    }

    /// Returns the current accepted manifest without rescanning the event log.
    pub fn manifest(&self, site_id: &str, device_id: &str) -> Option<iota_protocol::Manifest> {
        let topic = Topic {
            site_id: site_id.into(),
            device_id: device_id.into(),
            kind: TopicKind::Manifest,
        };
        self.projection
            .registry
            .snapshot(&topic)
            .map(|state| state.manifest)
    }

    /// Returns accepted event records in append order.
    #[must_use]
    pub fn events(&self) -> &[SiteEvent] {
        &self.projection.events
    }

    fn apply_message(
        &mut self,
        topic: &Topic,
        message: Message,
        received_at_ms: u64,
    ) -> Result<(), SiteError> {
        match message {
            Message::Manifest(manifest) => {
                self.projection
                    .registry
                    .register_manifest(topic, manifest)?;
            }
            Message::Availability(availability) => {
                self.projection
                    .registry
                    .accept_availability(topic, availability)?;
            }
            Message::Report(report) => {
                self.projection.registry.accept_report(topic, report)?;
            }
            Message::Command(command) => {
                self.projection
                    .registry
                    .record_command_at(topic, command, received_at_ms)?;
            }
            Message::Ack(ack) => {
                self.projection
                    .registry
                    .accept_ack_at(topic, ack, received_at_ms)?;
            }
        }
        Ok(())
    }
}

fn ack_status_name(status: AckStatus) -> &'static str {
    match status {
        AckStatus::Applied => "applied",
        AckStatus::Rejected => "rejected",
        AckStatus::Unknown => "unknown",
    }
}

fn command_state_name(state: CommandState) -> &'static str {
    match state {
        CommandState::AwaitingAck => "awaiting_ack",
        CommandState::Rejected => "rejected",
        CommandState::Unknown => "unknown",
        CommandState::AwaitingReadback => "awaiting_readback",
        CommandState::Confirmed => "confirmed",
        CommandState::Expired => "expired",
    }
}
