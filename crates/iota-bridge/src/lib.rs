//! Read-only ecosystem bridge projections for IoTA.
//!
//! This crate only projects already committed IoTA site state. It does not
//! connect to Home Assistant, Node-RED, MQTT, a database or a device. The
//! returned values intentionally contain no command topic or write callback.

use iota_protocol::{Message, TopicKind, decode, parse_topic};
use iota_site::{PersistedSite, SiteEvent, SiteEventKind, SiteSnapshot};
use serde::Serialize;
use thiserror::Error;

/// A read-only entity description suitable for an external discovery bridge.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadOnlyEntity {
    /// Stable entity identity derived from the IoTA site and point.
    pub unique_id: String,
    /// Site identity.
    pub site_id: String,
    /// Device identity.
    pub device_id: String,
    /// Stable point name.
    pub point: String,
    /// State topic or external state reference.
    pub state_topic: String,
    /// Explicitly marks this external entity as read-only.
    pub read_only: bool,
}

/// A committed event exposed to a read-only Node-RED style consumer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadOnlyEvent {
    /// Site-local event identifier.
    pub event_id: u64,
    /// Receive time supplied by the site adapter.
    pub received_at_ms: u64,
    /// Stable site identity.
    pub site_id: String,
    /// Stable device identity.
    pub device_id: String,
    /// Read-only event kind.
    pub kind: SiteEventKind,
    /// Original validated protocol topic.
    pub topic: String,
    /// Original protocol payload.
    pub payload: Vec<u8>,
}

/// Errors raised while projecting a committed event boundary.
#[derive(Debug, Error, PartialEq)]
pub enum BridgeError {
    /// The supplied event belongs to a different site.
    #[error("event belongs to another site")]
    SiteMismatch,
    /// The event topic and stored kind disagree.
    #[error("event kind does not match topic")]
    KindMismatch,
    /// A command or unknown event cannot enter a read-only bridge stream.
    #[error("event kind is not allowed on a read-only bridge")]
    WriteEvent,
    /// The event payload could not be decoded again at the bridge boundary.
    #[error("event payload failed protocol decoding: {0}")]
    Decode(#[from] iota_protocol::DecodeError),
}

/// Builds Home Assistant-style read-only entities from a committed snapshot.
///
/// Every entity has a stable ID and state reference. No command topic, service
/// name or write callback is returned, so a bridge cannot use this projection
/// to publish a control message.
pub fn home_assistant_entities(snapshot: &SiteSnapshot) -> Vec<ReadOnlyEntity> {
    let mut entities = Vec::new();
    for device in &snapshot.devices {
        for point in &device.points {
            entities.push(ReadOnlyEntity {
                unique_id: format!("{}:{}:{}", device.site_id, device.device_id, point),
                site_id: device.site_id.clone(),
                device_id: device.device_id.clone(),
                point: point.clone(),
                state_topic: format!("iota/v1/{}/{}/report", device.site_id, device.device_id),
                read_only: true,
            });
        }
    }
    entities
}

/// Converts one non-command committed event to a read-only bridge event.
pub fn node_red_event(site_id: &str, event: &SiteEvent) -> Result<ReadOnlyEvent, BridgeError> {
    let topic = parse_topic(&event.topic)?;
    if topic.site_id != site_id {
        return Err(BridgeError::SiteMismatch);
    }
    if event_kind_from_topic(topic.kind) != event.kind {
        return Err(BridgeError::KindMismatch);
    }
    if topic.kind == TopicKind::Command {
        return Err(BridgeError::WriteEvent);
    }
    let decoded = decode(&event.topic, &event.payload)?;
    if matches!(decoded, Message::Command(_)) {
        return Err(BridgeError::WriteEvent);
    }
    Ok(ReadOnlyEvent {
        event_id: event.event_id,
        received_at_ms: event.received_at_ms,
        site_id: topic.site_id,
        device_id: topic.device_id,
        kind: event.kind,
        topic: event.topic.clone(),
        payload: event.payload.clone(),
    })
}

/// Exports all read-only events in event order and rejects write events.
pub fn node_red_events(
    site_id: &str,
    persisted: &PersistedSite,
) -> Result<Vec<ReadOnlyEvent>, BridgeError> {
    persisted
        .events
        .iter()
        .map(|event| node_red_event(site_id, event))
        .collect()
}

fn event_kind_from_topic(kind: TopicKind) -> SiteEventKind {
    match kind {
        TopicKind::Manifest => SiteEventKind::Manifest,
        TopicKind::Availability => SiteEventKind::Availability,
        TopicKind::Report => SiteEventKind::Report,
        TopicKind::Command => SiteEventKind::Command,
        TopicKind::Ack => SiteEventKind::Ack,
    }
}
