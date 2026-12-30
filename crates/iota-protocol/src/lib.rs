//! Strict, transport-independent decoding and validation for IoTA protocol v1.
//!
//! The crate accepts one complete JSON payload at a time. It performs syntax,
//! duplicate-key, identifier, counter, manifest and value checks without doing
//! network, storage or device I/O. Session ordering is deliberately left to the
//! site runtime, which owns the last accepted cursor for each device.

use std::collections::{BTreeMap, BTreeSet};

use iota_core::{
    Continuity, Cursor, DeviceId, DeviceRef, PointKey, PointValue, ReportError, SiteId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub mod configuration;
mod registry;

pub use registry::*;

/// The largest integer that can be represented exactly by all protocol peers.
pub const MAX_COUNTER: u64 = 9_007_199_254_740_991;
/// The maximum encoded payload size accepted by the v1 adapter.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// The maximum number of points in a device manifest.
pub const MAX_POINTS: usize = 64;

/// A topic's message kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicKind {
    /// Device capability declaration.
    Manifest,
    /// Device session or heartbeat state.
    Availability,
    /// A complete device observation.
    Report,
    /// An absolute point write sent to a device.
    Command,
    /// The result of a command.
    Ack,
}

/// A validated IoTA v1 topic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Topic {
    /// The site namespace.
    pub site_id: String,
    /// The stable device identity.
    pub device_id: String,
    /// The message kind selected by the final topic segment.
    pub kind: TopicKind,
}

/// A device point's primitive value type.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum PointType {
    /// IEEE-754 finite number.
    Number,
    /// Boolean value.
    Boolean,
}

/// The direction in which a point may be used.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Platform may only read this point.
    R,
    /// Platform may read and set this point.
    Rw,
}

impl Access {
    /// Returns whether the point accepts a command.
    #[must_use]
    pub const fn writable(self) -> bool {
        matches!(self, Self::Rw)
    }
}

/// One point in an immutable device manifest.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PointSpec {
    /// Primitive value type.
    #[serde(rename = "type")]
    pub r#type: PointType,
    /// Engineering unit, when the point has one.
    pub unit: Option<String>,
    /// Inclusive lower bound for numeric values.
    pub min: Option<f64>,
    /// Inclusive upper bound for numeric values.
    pub max: Option<f64>,
    /// Read or read-write access.
    pub access: Access,
}

/// A validated device capability manifest.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Monotonic manifest revision.
    pub revision: u64,
    /// Point definitions keyed by their stable point name.
    pub points: BTreeMap<String, PointSpec>,
}

/// Device session availability state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Availability {
    /// Connection generation. It must be positive and fit in the protocol counter.
    pub boot_id: u64,
    /// Whether this connection is currently online.
    pub online: bool,
}

/// A complete report from one device and connection generation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// Connection generation.
    pub boot_id: u64,
    /// Monotonic report number within the generation.
    pub seq: u64,
    /// Manifest revision used to encode `values`.
    pub revision: u64,
    /// Device-provided UTC Unix timestamp in milliseconds.
    pub sampled_at_ms: u64,
    /// One value for every readable point in the manifest.
    pub values: BTreeMap<String, Value>,
}

/// An absolute set-point command.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    /// Connection generation the command is fenced to.
    pub boot_id: u64,
    /// Manifest revision the command was compiled against.
    pub revision: u64,
    /// Stable command identity used for deduplication.
    pub command_id: String,
    /// Writable point name.
    pub point: String,
    /// New absolute value.
    pub value: Value,
    /// UTC Unix expiration timestamp in milliseconds.
    pub expires_at_ms: u64,
}

/// Command processing status.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum AckStatus {
    /// The device performed the write.
    Applied,
    /// The device rejected the write before applying it.
    Rejected,
    /// The device cannot determine whether the write happened.
    Unknown,
}

/// A device acknowledgement for one command.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    /// Connection generation that handled the command.
    pub boot_id: u64,
    /// Command identity being acknowledged.
    pub command_id: String,
    /// Processing result.
    pub status: AckStatus,
    /// First report sequence after an applied write.
    pub report_seq: Option<u64>,
    /// Stable rejection or uncertainty reason.
    pub reason: Option<String>,
}

/// A decoded and semantically validated payload.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    /// A manifest payload.
    Manifest(Manifest),
    /// An availability payload.
    Availability(Availability),
    /// A report payload, validated against its manifest by [`Message::validate_report`].
    Report(Report),
    /// A command payload, validated against its manifest by [`Message::validate_command`].
    Command(Command),
    /// An acknowledgement payload.
    Ack(Ack),
}

/// A report after protocol and manifest validation, ready for the domain runtime.
#[derive(Clone, Debug, PartialEq)]
pub struct NormalizedReport {
    /// Stable device identity from the topic.
    pub device: DeviceRef,
    /// Session and report cursor.
    pub cursor: Cursor,
    /// Manifest revision used by the report.
    pub revision: u64,
    /// Device-provided UTC Unix timestamp in milliseconds.
    pub sampled_at_ms: u64,
    /// Validated point values keyed by stable point identity.
    pub values: BTreeMap<PointKey, PointValue>,
}

/// An absolute command after protocol and manifest validation, ready for the domain runtime.
#[derive(Clone, Debug, PartialEq)]
pub struct NormalizedCommand {
    /// Stable device identity from the topic.
    pub device: DeviceRef,
    /// Session generation the command is fenced to.
    pub boot_id: u64,
    /// Manifest revision used by the command.
    pub revision: u64,
    /// Stable command identity.
    pub command_id: String,
    /// Writable point identity.
    pub point: PointKey,
    /// Validated absolute target value.
    pub value: PointValue,
    /// UTC Unix expiration timestamp in milliseconds.
    pub expires_at_ms: u64,
}

/// Errors while converting validated protocol values into domain values.
#[derive(Debug, Error, PartialEq)]
pub enum NormalizeError {
    /// The topic identity is not the expected owner.
    #[error("topic owner mismatch")]
    TopicOwnerMismatch,
    /// The protocol payload failed validation.
    #[error("protocol validation failed: {0}")]
    Protocol(DecodeError),
    /// The domain constructor rejected an already validated value.
    #[error("domain conversion failed: {0}")]
    Domain(String),
    /// The report cursor is invalid, old, duplicated, or out of order.
    #[error("invalid report cursor: {0}")]
    Cursor(ReportError),
}

/// Protocol decoding and validation failures.
#[derive(Clone, Debug, Error, PartialEq)]
pub enum DecodeError {
    /// A topic has the wrong shape or namespace.
    #[error("invalid topic: {0}")]
    InvalidTopic(String),
    /// The payload exceeds the v1 size limit.
    #[error("payload exceeds {MAX_PAYLOAD_BYTES} bytes")]
    PayloadTooLarge,
    /// The payload is not valid JSON or has an unknown field.
    #[error("invalid JSON payload: {0}")]
    InvalidJson(String),
    /// An object contains the same key more than once.
    #[error("duplicate JSON field {0:?}")]
    DuplicateField(String),
    /// A stable identifier violates the protocol grammar.
    #[error("invalid {field} identifier {value:?}")]
    InvalidIdentifier {
        /// Field that failed identifier validation.
        field: &'static str,
        /// Value that violated the identifier grammar.
        value: String,
    },
    /// A counter is zero or above the exact integer limit.
    #[error("invalid {field} counter {value}")]
    InvalidCounter {
        /// Counter field name.
        field: &'static str,
        /// Rejected counter value.
        value: u64,
    },
    /// A manifest revision is invalid or inconsistent.
    #[error("invalid manifest revision {0}")]
    InvalidRevision(u64),
    /// A manifest has too many or no points.
    #[error("manifest must contain between 1 and {MAX_POINTS} points")]
    InvalidPointCount,
    /// A point declaration is inconsistent.
    #[error("invalid point {point:?}: {reason}")]
    InvalidPoint {
        /// Point name whose declaration is invalid.
        point: String,
        /// Human-readable validation reason.
        reason: String,
    },
    /// A report or command references a point absent from its manifest.
    #[error("unknown point {0:?}")]
    UnknownPoint(String),
    /// A report omitted a readable point.
    #[error("report is missing readable point {0:?}")]
    MissingPoint(String),
    /// A command targeted a read-only point.
    #[error("point {0:?} is read-only")]
    ReadOnlyPoint(String),
    /// A point value does not match its declaration.
    #[error("point {point:?} has an invalid value: {reason}")]
    InvalidValue {
        /// Point name whose value is invalid.
        point: String,
        /// Human-readable validation reason.
        reason: String,
    },
    /// An acknowledgement's fields do not match its status.
    #[error("invalid acknowledgement: {0}")]
    InvalidAck(String),
    /// A command identity is empty or too long.
    #[error("invalid command_id")]
    InvalidCommandId,
}

/// Parses and validates an IoTA v1 topic.
///
/// The expected shape is `iota/v1/{site_id}/{device_id}/{kind}`. This parser
/// validates the device and site namespace before any payload is decoded, which
/// prevents a caller from silently attributing a message to another device.
///
/// # Errors
/// Returns [`DecodeError::InvalidTopic`] for an unknown namespace, suffix or
/// malformed identifier.
pub fn parse_topic(topic: &str) -> Result<Topic, DecodeError> {
    let parts: Vec<_> = topic.split('/').collect();
    if parts.len() != 5 || parts[0] != "iota" || parts[1] != "v1" {
        return Err(DecodeError::InvalidTopic(topic.to_owned()));
    }
    validate_identifier("site_id", parts[2])?;
    validate_identifier("device_id", parts[3])?;
    let kind = match parts[4] {
        "manifest" => TopicKind::Manifest,
        "availability" => TopicKind::Availability,
        "report" => TopicKind::Report,
        "command" => TopicKind::Command,
        "ack" => TopicKind::Ack,
        _ => return Err(DecodeError::InvalidTopic(topic.to_owned())),
    };
    Ok(Topic {
        site_id: parts[2].to_owned(),
        device_id: parts[3].to_owned(),
        kind,
    })
}

/// Ensures a topic belongs to the expected site and device.
///
/// # Errors
/// Returns [`DecodeError::InvalidTopic`] when either stable identity differs.
pub fn validate_topic_owner(
    topic: &Topic,
    site_id: &str,
    device_id: &str,
) -> Result<(), DecodeError> {
    if topic.site_id != site_id || topic.device_id != device_id {
        return Err(DecodeError::InvalidTopic(format!(
            "topic belongs to {}/{} but expected {}/{}",
            topic.site_id, topic.device_id, site_id, device_id
        )));
    }
    Ok(())
}

/// Decodes a payload according to the final segment of its topic.
///
/// Payloads are syntactically checked, duplicate object keys are rejected and
/// semantic checks independent of a registered manifest are applied. Call
/// [`validate_report`] or [`validate_command`] before using a report or command.
///
/// # Errors
/// Returns a detailed [`DecodeError`] when the topic or payload is invalid.
pub fn decode(topic: &str, payload: &[u8]) -> Result<Message, DecodeError> {
    let topic = parse_topic(topic)?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(DecodeError::PayloadTooLarge);
    }
    if let Some(field) = find_duplicate_key(payload) {
        return Err(DecodeError::DuplicateField(field));
    }
    match topic.kind {
        TopicKind::Manifest => {
            let manifest: Manifest = parse(payload)?;
            validate_manifest(&manifest)?;
            Ok(Message::Manifest(manifest))
        }
        TopicKind::Availability => {
            let availability: Availability = parse(payload)?;
            validate_availability(&availability)?;
            Ok(Message::Availability(availability))
        }
        TopicKind::Report => {
            let report: Report = parse(payload)?;
            validate_report_shape(&report)?;
            Ok(Message::Report(report))
        }
        TopicKind::Command => {
            let command: Command = parse(payload)?;
            validate_command_shape(&command)?;
            Ok(Message::Command(command))
        }
        TopicKind::Ack => {
            let ack: Ack = parse(payload)?;
            validate_ack(&ack)?;
            Ok(Message::Ack(ack))
        }
    }
}

/// Validates a manifest's point names, types, units and ranges.
///
/// # Errors
/// Returns a specific error for each invalid manifest constraint.
pub fn validate_manifest(manifest: &Manifest) -> Result<(), DecodeError> {
    validate_counter("revision", manifest.revision)?;
    if manifest.points.is_empty() || manifest.points.len() > MAX_POINTS {
        return Err(DecodeError::InvalidPointCount);
    }
    for (name, point) in &manifest.points {
        validate_identifier("point", name)?;
        if point.min.is_some_and(|v| !v.is_finite()) || point.max.is_some_and(|v| !v.is_finite()) {
            return Err(DecodeError::InvalidPoint {
                point: name.clone(),
                reason: "min and max must be finite".into(),
            });
        }
        if let (Some(min), Some(max)) = (point.min, point.max) {
            if min > max {
                return Err(DecodeError::InvalidPoint {
                    point: name.clone(),
                    reason: "min must be less than or equal to max".into(),
                });
            }
        }
        if point.r#type == PointType::Boolean && (point.min.is_some() || point.max.is_some()) {
            return Err(DecodeError::InvalidPoint {
                point: name.clone(),
                reason: "boolean points cannot define numeric bounds".into(),
            });
        }
        if point
            .unit
            .as_deref()
            .is_some_and(|unit| unit.is_empty() || unit.len() > 32)
        {
            return Err(DecodeError::InvalidPoint {
                point: name.clone(),
                reason: "unit must contain 1 to 32 characters".into(),
            });
        }
    }
    Ok(())
}

/// Validates report fields that do not require a manifest.
///
/// # Errors
/// Returns [`DecodeError`] for an invalid cursor, revision, timestamp or empty values.
pub fn validate_report_shape(report: &Report) -> Result<(), DecodeError> {
    validate_counter("boot_id", report.boot_id)?;
    validate_counter("seq", report.seq)?;
    validate_counter("revision", report.revision)?;
    validate_counter("sampled_at_ms", report.sampled_at_ms)?;
    if report.values.is_empty() {
        return Err(DecodeError::InvalidValue {
            point: "values".into(),
            reason: "must contain at least one point".into(),
        });
    }
    for name in report.values.keys() {
        validate_identifier("point", name)?;
    }
    Ok(())
}

/// Validates a report against the manifest it declares.
///
/// Every readable point must appear exactly once, no unknown point is allowed,
/// and all values must match their type and inclusive numeric range.
///
/// # Errors
/// Returns [`DecodeError`] when the report is not compatible with `manifest`.
pub fn validate_report(report: &Report, manifest: &Manifest) -> Result<(), DecodeError> {
    validate_manifest(manifest)?;
    validate_report_shape(report)?;
    if report.revision != manifest.revision {
        return Err(DecodeError::InvalidRevision(report.revision));
    }
    for (name, value) in &report.values {
        let spec = manifest
            .points
            .get(name)
            .ok_or_else(|| DecodeError::UnknownPoint(name.clone()))?;
        validate_value(name, value, spec)?;
    }
    for name in manifest.points.keys() {
        if !report.values.contains_key(name) {
            return Err(DecodeError::MissingPoint(name.clone()));
        }
    }
    Ok(())
}

/// Validates command fields that do not require a manifest.
///
/// # Errors
/// Returns [`DecodeError`] for an invalid cursor, revision, expiry or command ID.
pub fn validate_command_shape(command: &Command) -> Result<(), DecodeError> {
    validate_counter("boot_id", command.boot_id)?;
    validate_counter("revision", command.revision)?;
    validate_counter("expires_at_ms", command.expires_at_ms)?;
    validate_identifier("point", &command.point)?;
    if command.command_id.is_empty() || command.command_id.len() > 128 {
        return Err(DecodeError::InvalidCommandId);
    }
    if command.command_id.chars().any(char::is_control) {
        return Err(DecodeError::InvalidCommandId);
    }
    Ok(())
}

/// Validates a command against its target manifest.
///
/// # Errors
/// Returns [`DecodeError::ReadOnlyPoint`] or [`DecodeError::InvalidValue`] for
/// commands that cannot be safely accepted by the declared point.
pub fn validate_command(command: &Command, manifest: &Manifest) -> Result<(), DecodeError> {
    validate_manifest(manifest)?;
    validate_command_shape(command)?;
    if command.revision != manifest.revision {
        return Err(DecodeError::InvalidRevision(command.revision));
    }
    let spec = manifest
        .points
        .get(&command.point)
        .ok_or_else(|| DecodeError::UnknownPoint(command.point.clone()))?;
    if !spec.access.writable() {
        return Err(DecodeError::ReadOnlyPoint(command.point.clone()));
    }
    validate_value(&command.point, &command.value, spec)
}

/// Converts a validated report into the transport-independent domain input.
///
/// `previous` is the last accepted cursor for this device. Passing it makes
/// duplicate, late, and old-session reports fail before they reach a rule.
pub fn normalize_report(
    topic: &Topic,
    report: &Report,
    manifest: &Manifest,
    manifest_topic: &Topic,
    previous: Option<Cursor>,
) -> Result<(NormalizedReport, Continuity), NormalizeError> {
    if topic.kind != TopicKind::Report {
        return Err(NormalizeError::TopicOwnerMismatch);
    }
    ensure_manifest_owner(topic, manifest_topic)?;
    validate_report(report, manifest).map_err(NormalizeError::Protocol)?;
    let device = normalize_device(topic)?;
    let cursor = Cursor::new(report.boot_id, report.seq).map_err(NormalizeError::Cursor)?;
    let continuity = cursor.after(previous).map_err(NormalizeError::Cursor)?;
    let values = report
        .values
        .iter()
        .map(|(name, value)| {
            let key = PointKey::new(name.clone())
                .map_err(|error| NormalizeError::Domain(error.to_string()))?;
            let value = normalize_value(value).ok_or_else(|| {
                NormalizeError::Domain(format!("point {name:?} is not a scalar domain value"))
            })?;
            Ok((key, value))
        })
        .collect::<Result<BTreeMap<_, _>, NormalizeError>>()?;
    Ok((
        NormalizedReport {
            device,
            cursor,
            revision: report.revision,
            sampled_at_ms: report.sampled_at_ms,
            values,
        },
        continuity,
    ))
}

/// Converts a validated absolute command into the domain command input.
pub fn normalize_command(
    topic: &Topic,
    command: &Command,
    manifest: &Manifest,
    manifest_topic: &Topic,
) -> Result<NormalizedCommand, NormalizeError> {
    if topic.kind != TopicKind::Command {
        return Err(NormalizeError::TopicOwnerMismatch);
    }
    ensure_manifest_owner(topic, manifest_topic)?;
    validate_command(command, manifest).map_err(NormalizeError::Protocol)?;
    let device = normalize_device(topic)?;
    let point = PointKey::new(command.point.clone())
        .map_err(|error| NormalizeError::Domain(error.to_string()))?;
    let value = normalize_value(&command.value).ok_or_else(|| {
        NormalizeError::Domain(format!(
            "point {:?} is not a scalar domain value",
            command.point
        ))
    })?;
    Ok(NormalizedCommand {
        device,
        boot_id: command.boot_id,
        revision: command.revision,
        command_id: command.command_id.clone(),
        point,
        value,
        expires_at_ms: command.expires_at_ms,
    })
}

fn normalize_device(topic: &Topic) -> Result<DeviceRef, NormalizeError> {
    let site = SiteId::new(topic.site_id.clone())
        .map_err(|error| NormalizeError::Domain(error.to_string()))?;
    let device = DeviceId::new(topic.device_id.clone())
        .map_err(|error| NormalizeError::Domain(error.to_string()))?;
    Ok(DeviceRef::new(site, device))
}

fn ensure_manifest_owner(topic: &Topic, manifest_topic: &Topic) -> Result<(), NormalizeError> {
    if manifest_topic.kind != TopicKind::Manifest
        || manifest_topic.site_id != topic.site_id
        || manifest_topic.device_id != topic.device_id
    {
        return Err(NormalizeError::TopicOwnerMismatch);
    }
    Ok(())
}

fn normalize_value(value: &Value) -> Option<PointValue> {
    match value {
        Value::Bool(value) => Some(PointValue::Boolean(*value)),
        Value::Number(value) => value.as_f64().map(PointValue::Number),
        _ => None,
    }
}

/// Validates an acknowledgement's status-dependent fields.
///
/// # Errors
/// Returns [`DecodeError::InvalidAck`] when `report_seq`, `reason` or the
/// command identity does not agree with the status.
pub fn validate_ack(ack: &Ack) -> Result<(), DecodeError> {
    validate_counter("boot_id", ack.boot_id)?;
    if ack.command_id.is_empty()
        || ack.command_id.len() > 128
        || ack.command_id.chars().any(char::is_control)
    {
        return Err(DecodeError::InvalidCommandId);
    }
    if let Some(seq) = ack.report_seq {
        validate_counter("report_seq", seq)?;
    }
    if ack
        .reason
        .as_deref()
        .is_some_and(|reason| reason.is_empty() || reason.len() > 128)
    {
        return Err(DecodeError::InvalidAck(
            "reason must contain 1 to 128 characters".into(),
        ));
    }
    match ack.status {
        AckStatus::Applied if ack.report_seq.is_none() => Err(DecodeError::InvalidAck(
            "applied acknowledgements need report_seq".into(),
        )),
        AckStatus::Applied if ack.reason.is_some() => Err(DecodeError::InvalidAck(
            "applied acknowledgements cannot have reason".into(),
        )),
        AckStatus::Rejected | AckStatus::Unknown if ack.report_seq.is_some() => Err(
            DecodeError::InvalidAck("only applied acknowledgements have report_seq".into()),
        ),
        AckStatus::Rejected | AckStatus::Unknown if ack.reason.is_none() => Err(
            DecodeError::InvalidAck("rejected and unknown acknowledgements need reason".into()),
        ),
        _ => Ok(()),
    }
}

fn validate_availability(availability: &Availability) -> Result<(), DecodeError> {
    validate_counter("boot_id", availability.boot_id)
}

fn validate_counter(field: &'static str, value: u64) -> Result<(), DecodeError> {
    if value == 0 || value > MAX_COUNTER {
        return Err(DecodeError::InvalidCounter { field, value });
    }
    Ok(())
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), DecodeError> {
    let bytes = value.as_bytes();
    let valid_first = bytes.first().is_some_and(|byte| byte.is_ascii_lowercase());
    let valid_rest = bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
    });
    if bytes.is_empty() || bytes.len() > 48 || !valid_first || !valid_rest {
        return Err(DecodeError::InvalidIdentifier {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_value(point: &str, value: &Value, spec: &PointSpec) -> Result<(), DecodeError> {
    match (spec.r#type, value) {
        (PointType::Boolean, Value::Bool(_)) => Ok(()),
        (PointType::Boolean, _) => Err(DecodeError::InvalidValue {
            point: point.into(),
            reason: "expected boolean".into(),
        }),
        (PointType::Number, Value::Number(number)) => {
            let Some(number) = number.as_f64() else {
                return Err(DecodeError::InvalidValue {
                    point: point.into(),
                    reason: "number is outside finite range".into(),
                });
            };
            if !number.is_finite() {
                return Err(DecodeError::InvalidValue {
                    point: point.into(),
                    reason: "number must be finite".into(),
                });
            }
            if spec.min.is_some_and(|min| number < min) || spec.max.is_some_and(|max| number > max)
            {
                return Err(DecodeError::InvalidValue {
                    point: point.into(),
                    reason: "number is outside declared bounds".into(),
                });
            }
            Ok(())
        }
        (PointType::Number, _) => Err(DecodeError::InvalidValue {
            point: point.into(),
            reason: "expected number".into(),
        }),
    }
}

fn parse<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, DecodeError> {
    serde_json::from_slice(payload).map_err(|error| DecodeError::InvalidJson(error.to_string()))
}

/// Returns a duplicate object key if one is present. A malformed document is
/// left to serde_json so that it can return the usual syntax error.
fn find_duplicate_key(input: &[u8]) -> Option<String> {
    let mut scanner = Scanner {
        input,
        index: 0,
        duplicate: None,
    };
    scanner.value().ok()?;
    scanner.duplicate
}

struct Scanner<'a> {
    input: &'a [u8],
    index: usize,
    duplicate: Option<String>,
}

impl<'a> Scanner<'a> {
    fn value(&mut self) -> Result<(), ()> {
        self.whitespace();
        match self.input.get(self.index).copied() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(|_| ()),
            Some(_) => self.primitive(),
            None => Err(()),
        }
    }

    fn object(&mut self) -> Result<(), ()> {
        self.index += 1;
        let mut keys = BTreeSet::new();
        self.whitespace();
        if self.take(b'}') {
            return Ok(());
        }
        loop {
            self.whitespace();
            let key = self.string()?;
            if !keys.insert(key.clone()) && self.duplicate.is_none() {
                self.duplicate = Some(key);
            }
            self.whitespace();
            if !self.take(b':') {
                return Err(());
            }
            self.value()?;
            self.whitespace();
            if self.take(b'}') {
                return Ok(());
            }
            if !self.take(b',') {
                return Err(());
            }
        }
    }

    fn array(&mut self) -> Result<(), ()> {
        self.index += 1;
        self.whitespace();
        if self.take(b']') {
            return Ok(());
        }
        loop {
            self.value()?;
            self.whitespace();
            if self.take(b']') {
                return Ok(());
            }
            if !self.take(b',') {
                return Err(());
            }
        }
    }

    fn string(&mut self) -> Result<String, ()> {
        let start = self.index;
        if !self.take(b'"') {
            return Err(());
        }
        while let Some(byte) = self.input.get(self.index).copied() {
            self.index += 1;
            match byte {
                b'"' => {
                    let raw = &self.input[start..self.index];
                    return serde_json::from_slice(raw).map_err(|_| ());
                }
                b'\\' => {
                    self.index += 1;
                }
                byte if byte < 0x20 => return Err(()),
                _ => {}
            }
        }
        Err(())
    }

    fn primitive(&mut self) -> Result<(), ()> {
        let start = self.index;
        while let Some(byte) = self.input.get(self.index).copied() {
            if byte.is_ascii_whitespace() || matches!(byte, b',' | b']' | b'}') {
                break;
            }
            self.index += 1;
        }
        if self.index == start { Err(()) } else { Ok(()) }
    }

    fn whitespace(&mut self) {
        while self
            .input
            .get(self.index)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.index += 1;
        }
    }

    fn take(&mut self, expected: u8) -> bool {
        if self.input.get(self.index).copied() == Some(expected) {
            self.index += 1;
            true
        } else {
            false
        }
    }
}
