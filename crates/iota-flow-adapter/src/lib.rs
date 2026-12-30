//! Pure conversion from validated protocol messages to flow simulation events.
//!
//! The adapter deliberately accepts already decoded protocol values and a
//! caller-provided receive time. It does not read a broker, database, clock or
//! device. A complete report is expanded into deterministic point events so
//! the flow graph simulator can consume the same values that the protocol
//! registry accepted.

use iota_core::Cursor;
use iota_flow_graph::SimulationEvent;
use iota_protocol::{
    Ack, AckStatus, Command, Manifest, NormalizeError, Report, Topic, TopicKind, normalize_report,
    validate_ack, validate_topic_owner,
};
use serde_json::Value;
use thiserror::Error;

/// Errors while adapting protocol evidence to a flow trace.
#[derive(Debug, Error, PartialEq)]
pub enum AdapterError {
    /// The report could not be normalized against the manifest and cursor.
    #[error("report normalization failed: {0}")]
    Report(#[from] NormalizeError),
    /// The ACK failed protocol-level validation.
    #[error("ack validation failed: {0}")]
    Ack(iota_protocol::DecodeError),
    /// The supplied topic kind does not match the conversion function.
    #[error("unexpected topic kind")]
    UnexpectedTopicKind,
    /// The ACK was for another command or session.
    #[error("ack does not match command evidence: {0}")]
    AckMismatch(&'static str),
}

/// Expands one complete, validated report into deterministic point events.
///
/// The returned vector is ordered by point name because the protocol report's
/// values are stored in a `BTreeMap`. Every point keeps the report's same
/// session and sequence cursor. The previous cursor is checked before any
/// event is returned, so a replay cannot partially enter a flow trace.
pub fn report_events(
    topic: &Topic,
    report: &Report,
    manifest: &Manifest,
    manifest_topic: &Topic,
    at_ms: u64,
    previous: Option<Cursor>,
) -> Result<Vec<SimulationEvent>, AdapterError> {
    if topic.kind != TopicKind::Report {
        return Err(AdapterError::UnexpectedTopicKind);
    }
    let (normalized, _) = normalize_report(topic, report, manifest, manifest_topic, previous)?;
    let device = normalized.device.device_id().as_str();
    let events = normalized
        .values
        .into_iter()
        .map(|(point, value)| SimulationEvent::PointReport {
            boot_id: normalized.cursor.boot_id(),
            at_ms,
            point: format!("{device}/{}", point.as_str()),
            value: domain_value_to_json(value),
            seq: normalized.cursor.seq(),
        })
        .collect();
    Ok(events)
}

/// Converts a command acknowledgement into one flow evidence event.
///
/// `node_id` is supplied by the compiled flow because the protocol command
/// carries a command ID rather than a graph node ID. Rejected commands take
/// the simulator's failed branch. Unknown commands take its explicit unknown
/// evidence path and never become applied.
pub fn ack_event(
    topic: &Topic,
    ack: &Ack,
    command: &Command,
    node_id: impl Into<String>,
    at_ms: u64,
) -> Result<SimulationEvent, AdapterError> {
    if topic.kind != TopicKind::Ack {
        return Err(AdapterError::UnexpectedTopicKind);
    }
    validate_ack(ack).map_err(AdapterError::Ack)?;
    if ack.command_id != command.command_id {
        return Err(AdapterError::AckMismatch("command_id"));
    }
    if ack.boot_id != command.boot_id {
        return Err(AdapterError::AckMismatch("boot_id"));
    }
    let node_id = node_id.into();
    Ok(match ack.status {
        AckStatus::Applied => SimulationEvent::CommandApplied {
            boot_id: ack.boot_id,
            at_ms,
            node_id,
            applied: true,
            report_seq: ack
                .report_seq
                .ok_or(AdapterError::AckMismatch("report_seq"))?,
            reason: ack.reason.clone(),
        },
        AckStatus::Rejected => SimulationEvent::CommandApplied {
            boot_id: ack.boot_id,
            at_ms,
            node_id,
            applied: false,
            report_seq: ack.report_seq.unwrap_or(1),
            reason: ack.reason.clone(),
        },
        AckStatus::Unknown => SimulationEvent::CommandUnknown {
            boot_id: ack.boot_id,
            at_ms,
            node_id,
            reason: ack.reason.clone(),
        },
    })
}

/// Validates that a protocol command and its topic have the expected owner.
///
/// This helper is useful before an adapter associates the command with a
/// compiled graph node. It does not authorize or send the command.
pub fn validate_command_owner(
    topic: &Topic,
    command: &Command,
    site_id: &str,
    device_id: &str,
) -> Result<(), AdapterError> {
    if topic.kind != TopicKind::Command {
        return Err(AdapterError::UnexpectedTopicKind);
    }
    validate_topic_owner(topic, site_id, device_id)
        .map_err(|_| AdapterError::AckMismatch("owner"))?;
    if command.boot_id == 0 || command.revision == 0 {
        return Err(AdapterError::AckMismatch("command counters"));
    }
    Ok(())
}

fn domain_value_to_json(value: iota_core::PointValue) -> Value {
    match value {
        iota_core::PointValue::Number(number) => {
            serde_json::Number::from_f64(number).map_or(Value::Null, Value::Number)
        }
        iota_core::PointValue::Boolean(value) => Value::Bool(value),
    }
}
