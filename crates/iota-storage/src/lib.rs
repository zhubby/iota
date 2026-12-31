//! PostgreSQL/TimescaleDB adapter for the versioned site projection.
//!
//! The site projection remains pure. This crate owns the database connection,
//! schema migration and transaction that appends an already validated event.
//! It never opens a broker, sends a device command or obtains a wall clock.

use iota_protocol::parse_topic;
use iota_site::{
    PERSISTED_SITE_VERSION, PersistedSite, SiteError, SiteEvent, SiteEventKind, SiteHub,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

mod accounts;
mod alert_audit;
mod alerts;
mod backend;
pub mod configuration;
mod dead_letters;
mod duty;
mod escalation;
pub mod fleet;
mod inbox;
mod incidents;
mod live;
pub mod monitoring;
mod notifications;
mod operations;
mod postgres_store;
mod rotation;
mod security;
mod security_ops;
mod sessions;
pub mod telemetry;
pub mod timescaledb;
pub use accounts::{AccountRecord, valid_actor_id};
pub use alert_audit::{AlertAction, AlertAuditEntry, AlertAuditPage, AlertChange, AlertStatus};
pub use alerts::{
    AlertOverview, AlertOverviewPage, HealthAlertCursor, HealthAlertPage, HealthAlertQuery,
};
pub use backend::SiteStore;
pub use dead_letters::{DeadLetter, DeadLetterPage, NotificationRetry};
pub use duty::{
    AssignmentChange, AssignmentEntry, AssignmentFilter, AssignmentPage, IncidentQuery,
    IncidentStats,
};
pub use escalation::{EscalationNotification, EscalationPolicy};
pub use inbox::{Handover, HandoverPage, PersonalNotification, PersonalNotificationPage};
pub use incidents::{IncidentPage, IncidentSeverity, SecurityIncident};
pub use live::{LiveFlow, ReviewGuard};
pub use notifications::{
    AuthNotification, DEFAULT_NOTIFICATION_ATTEMPTS, MAX_NOTIFICATION_ATTEMPTS,
};
pub use operations::{OperationEntry, OperationPage, OperationStart};
pub use postgres_store::{PostgresSiteStore, PostgresSiteStoreHandle, read_policy_audit};
pub use rotation::{
    DutySchedule, DutyScheduleChange, DutyScheduleEntry, DutySchedulePage, DutyShift,
};
pub use security::{AuthAlert, AuthPolicy, AuthSource};
pub use security_ops::{
    ArchiveStatus, NotificationQueue, PolicyAuditEntry, PolicyAuditPage, PolicyFingerprints,
    PolicyRejection, PolicySummary, SecurityStatus,
};
pub use sessions::SessionInfo;
pub use timescaledb::{
    TIMESCALE_SCHEMA_VERSION, TimescaleDbConfig, TimescaleDbError, TimescaleDbHealth,
    TimescaleDbStore,
};

/// A persisted, unpublished flow draft.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftRecord {
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable draft identity.
    pub draft_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Active flow revision from which this draft was based.
    pub base_revision: u64,
    /// Optimistic draft revision.
    pub draft_revision: u64,
    /// Canonical or validated draft JSON.
    pub draft_json: String,
    /// Draft owner identity.
    pub owner_id: String,
    /// Creation time supplied by the caller.
    pub created_at_ms: u64,
    /// Last update time supplied by the caller.
    pub updated_at_ms: u64,
}

/// The durable audit record left when an unpublished draft is discarded.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftDiscardAuditEntry {
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable draft identity that is permanently sealed after discard.
    pub draft_id: String,
    /// Owner recorded on the draft before it was discarded.
    pub owner_id: String,
    /// Trusted actor that performed the discard.
    pub actor_id: String,
    /// Caller-supplied lifecycle time.
    pub occurred_at_ms: u64,
}

/// A durable, site-local health alert emitted by a read-only host agent.
///
/// Host health is kept outside the device event log because it has no IoTA
/// device topic and can never authorize a device command.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteHealthAlert {
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable Linux Agent identity.
    pub agent_id: String,
    /// Stable health code such as `disk_low` or `disk_recovered`.
    pub code: String,
    /// Caller-supplied receive time.
    pub occurred_at_ms: u64,
}

/// The immutable metadata recorded for one approval audit event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAuditEntry {
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable approval identity.
    pub approval_id: String,
    /// Audit action, such as `approved` or `published`.
    pub action: String,
    /// Flow identity under review.
    pub flow_id: String,
    /// Draft identity under review.
    pub draft_id: String,
    /// Active revision used as the optimistic concurrency base.
    pub base_revision: u64,
    /// Draft revision that was reviewed.
    pub draft_revision: u64,
    /// Candidate flow revision that was reviewed.
    pub flow_revision: u64,
    /// SHA-256 digest of the candidate flow.
    pub flow_digest: String,
    /// Devices covered by the approval.
    pub device_binding: Vec<String>,
    /// Fixed input set used by the offline review.
    pub simulation_input_set_id: String,
    /// Immutable offline report identifier.
    pub simulation_report_id: String,
    /// Authorization policy version used by the approval.
    pub policy_version: String,
    /// Human approver identity.
    pub approver_id: String,
    /// Actor that caused this audit event.
    pub actor_id: String,
    /// Approval issue time or publish time, depending on `action`.
    pub occurred_at_ms: u64,
    /// Exclusive approval expiry boundary.
    pub expires_at_ms: u64,
}

/// The currently active published flow for one site and flow identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveFlowRecord {
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Published flow revision.
    pub revision: u64,
    /// Draft identity that produced this release.
    pub draft_id: String,
    /// Previous active revision used by the release.
    pub base_revision: u64,
    /// SHA-256 digest of the published flow.
    pub flow_digest: String,
    /// Approval consumed by this release.
    pub approval_id: String,
    /// Canonical serialized flow definition.
    pub flow_json: String,
    /// Publish time supplied by the caller.
    pub published_at_ms: u64,
    /// Identity that performed the publish operation.
    pub published_by: String,
}

/// The state of a command in the transport-neutral outbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboxState {
    /// The command is committed and has not been handed to a transport.
    Pending,
    /// A transport worker has claimed the command.
    Dispatching,
    /// The transport accepted the handoff. Device application still requires
    /// a protocol acknowledgement and read-back.
    Sent,
    /// A process boundary occurred after claiming or handing off the command.
    Uncertain,
    /// The caller recorded a terminal transport failure.
    Failed,
    /// The command deadline passed before a transport claim.
    Expired,
}

impl OutboxState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Dispatching => "dispatching",
            Self::Sent => "sent",
            Self::Uncertain => "uncertain",
            Self::Failed => "failed",
            Self::Expired => "expired",
        }
    }

    fn from_str(value: &str) -> Result<Self, StorageError> {
        match value {
            "pending" => Ok(Self::Pending),
            "dispatching" => Ok(Self::Dispatching),
            "sent" => Ok(Self::Sent),
            "uncertain" => Ok(Self::Uncertain),
            "failed" => Ok(Self::Failed),
            "expired" => Ok(Self::Expired),
            other => Err(StorageError::UnknownOutboxState(other.to_owned())),
        }
    }
}

/// A command handed from the committed event log to a transport worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxItem {
    /// Stable site identity.
    pub site_id: String,
    /// Stable command identity.
    pub command_id: String,
    /// Event that created the command.
    pub event_id: u64,
    /// Device command topic.
    pub topic: String,
    /// Exact validated command payload.
    pub payload: Vec<u8>,
    /// Command deadline copied from the payload.
    pub expires_at_ms: u64,
    /// Number of transport claims.
    pub attempts: u64,
    /// Current handoff state.
    pub state: OutboxState,
}

/// The persisted lifecycle state of one flow run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowRunState {
    /// The run may consume new committed events.
    Running,
    /// The run reached a terminal success node.
    Ended,
    /// The run reached a terminal alert node.
    Alerted,
    /// The run is intentionally paused and must not create new actions.
    Paused,
}

impl FlowRunState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Ended => "ended",
            Self::Alerted => "alerted",
            Self::Paused => "paused",
        }
    }
}

/// A versioned event cursor that can be restored by an online scheduler.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FlowCursor {
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Immutable flow definition revision.
    pub revision: u64,
    /// Stable run identity.
    pub run_id: String,
    /// Last committed site event consumed by this run.
    pub last_event_id: u64,
    /// Run lifecycle state.
    pub state: FlowRunState,
}

/// One path decision persisted for a flow run.
///
/// The storage crate intentionally keeps this shape independent from the flow
/// graph crate.  The scheduler converts its domain path entries at the
/// adapter boundary and the JSON-compatible record can therefore be queried
/// without loading a graph definition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FlowRunPathEntry {
    /// Virtual time at which the decision was made.
    pub at_ms: u64,
    /// Stable graph node identity.
    pub node_id: String,
    /// Port selected or consumed.
    pub port: String,
    /// Human-readable deterministic explanation.
    pub reason: String,
}

/// Durable status and evidence for one online flow run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FlowRunRecord {
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Immutable flow definition revision.
    pub revision: u64,
    /// Stable run identity.
    pub run_id: String,
    /// Current lifecycle state.
    pub state: FlowRunState,
    /// Last committed site event consumed by this run.
    pub last_event_id: u64,
    /// Event that first triggered this run, when one exists.
    pub trigger_event_id: Option<u64>,
    /// Receive or virtual time at which this run was created.
    pub started_at_ms: u64,
    /// Deterministic node path accumulated by the scheduler.
    pub path: Vec<FlowRunPathEntry>,
    /// Stable command IDs generated by this run.
    pub command_ids: Vec<String>,
}

/// Errors returned by the PostgreSQL site event adapter.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Invalid device or release metadata.
    #[error("invalid fleet input")]
    InvalidFleet,
    /// The device state or release has changed.
    #[error("fleet transition conflict")]
    FleetConflict,
    /// Expired or unregistered device identity.
    #[error("device access denied")]
    FleetDenied,
    /// Bad time range, identifier or unsupported resolution.
    #[error("invalid telemetry parameters")]
    InvalidTelemetry,
    /// Invalid remote Linux sampler request.
    #[error("invalid Linux Agent configuration request")]
    InvalidAgentConfiguration,
    /// A stale, conflicting or unavailable sampler change.
    #[error("Linux Agent configuration changed or unavailable")]
    AgentConfigurationConflict,
    /// PostgreSQL rejected a schema or transaction operation.
    #[error("postgres operation failed: {0}")]
    Postgres(#[from] postgres::Error),
    /// PostgreSQL/TimescaleDB could not be initialized or passed health checks.
    #[error("TimescaleDB storage failed: {0}")]
    Timescale(#[from] TimescaleDbError),
    /// A concurrent PostgreSQL storage handle was poisoned after a panic.
    #[error("postgres storage handle is unavailable after a prior panic")]
    BackendPoisoned,
    /// The persisted event boundary could not be serialized or decoded.
    #[error("persisted event encoding failed: {0}")]
    Json(#[from] serde_json::Error),
    /// The pure site projection rejected an event boundary or replay input.
    #[error("site projection rejected data: {0}")]
    Site(#[from] SiteError),
    /// A database integer could not represent a domain unsigned integer.
    #[error("database integer is outside the domain range")]
    IntegerRange,
    /// The stored kind string was not a known site event kind.
    #[error("unknown persisted site event kind: {0}")]
    UnknownEventKind(String),
    /// The stored outbox state was not a known state.
    #[error("unknown outbox state: {0}")]
    UnknownOutboxState(String),
    /// A topic or recovery event belongs to a different site than the store operation.
    #[error("topic belongs to another site")]
    SiteMismatch,
    /// A topic could not be parsed before it reached the projection.
    #[error("topic validation failed: {0}")]
    Protocol(#[from] iota_protocol::DecodeError),
    /// The event ID would create a hole or overwrite an existing event.
    #[error("event id {incoming} expected {expected}")]
    EventIdMismatch {
        /// The next event ID in the selected site's log.
        expected: u64,
        /// The event ID supplied by the in-memory projection.
        incoming: u64,
    },
    /// A caller attempted to finish an outbox item with a non-terminal state.
    #[error("invalid outbox state transition")]
    InvalidOutboxTransition,
    /// A health alert requires non-empty site, agent and code identities.
    #[error("health alert identity must not be empty")]
    EmptyHealthAlert,
    /// A health history request has an invalid range, cursor, filter or page size.
    #[error("invalid health alert query")]
    InvalidHealthAlertQuery,
    /// A manual action has invalid identity, note or request metadata.
    #[error("invalid alert action")]
    InvalidAlertAction,
    /// The full alert identity does not exist in the specified site.
    #[error("health alert not found")]
    HealthAlertNotFound,
    /// The request conflicts with a committed action, revision or lifecycle state.
    #[error("alert action conflict")]
    AlertConflict,
    /// The trusted caller supplied incomplete operation metadata.
    #[error("invalid operation audit metadata")]
    InvalidOperation,
    /// A request for operation history has an invalid actor, cursor or page size.
    #[error("invalid operation audit query")]
    InvalidOperationQuery,
    /// Invalid protection policy or inconsistent authentication counters.
    #[error("invalid authentication window or policy")]
    InvalidAuthWindow,
    /// An account change conflicts with the directory, operator or credential history.
    #[error("account change conflict")]
    AccountConflict,
    /// A flow cursor attempted to move backwards.
    #[error("flow cursor moved backwards from {previous} to {incoming}")]
    CursorRegression {
        /// Last committed event previously stored for this run.
        previous: u64,
        /// Event ID supplied by the new checkpoint.
        incoming: u64,
    },
    /// Flow or run identities cannot be empty.
    #[error("flow cursor identity must not be empty")]
    EmptyCursorIdentity,
    /// A flow cursor cannot point beyond the committed site event log.
    #[error("flow cursor event {cursor} is ahead of committed event {last_event}")]
    CursorAheadOfEvents {
        /// Cursor event boundary supplied by the scheduler.
        cursor: u64,
        /// Last event committed for the site.
        last_event: u64,
    },
    /// A flow run record attempted to move backwards.
    #[error("flow run record moved backwards from {previous} to {incoming}")]
    FlowRunRegression {
        /// Previously persisted event boundary.
        previous: u64,
        /// Incoming event boundary.
        incoming: u64,
    },
    /// A run record supplied for an atomic scheduler checkpoint does not
    /// describe the same flow cursor.
    #[error("flow run record does not match its scheduler cursor")]
    FlowRunCursorMismatch,
    /// An approval or audit identity is empty.
    #[error("approval audit identity must not be empty")]
    EmptyApprovalIdentity,
    /// The approval has already been consumed by a release.
    #[error("approval {0} has already been consumed")]
    ApprovalAlreadyConsumed(String),
    /// The approval record is not present for the requested site.
    #[error("approval {0} was not found")]
    ApprovalNotFound(String),
    /// A repeated approval audit identity carries different immutable data.
    #[error("approval audit {0} conflicts with the existing record")]
    ApprovalAuditConflict(String),
    /// A release attempted to publish over a different active revision.
    #[error("active flow revision conflict, expected {expected}, found {actual}")]
    ActiveFlowRevisionConflict {
        /// Revision declared by the release as its parent.
        expected: u64,
        /// Revision currently active in storage.
        actual: u64,
    },
    /// A release attempted to publish an older or equal flow revision.
    #[error("published flow revision must be newer than the active revision")]
    PublishedRevisionConflict,
    /// A release supplied an invalid lifecycle action.
    #[error("invalid approval audit action")]
    InvalidApprovalAction,
    /// The approval was revoked before publication.
    #[error("approval {0} has been revoked")]
    ApprovalRevoked(String),
    /// A draft or owner identity is empty.
    #[error("draft identity must not be empty")]
    EmptyDraftIdentity,
    /// A draft revision did not match the stored revision.
    #[error("draft revision conflict, expected {expected}, found {actual}")]
    DraftRevisionConflict {
        /// Revision supplied by the caller.
        expected: u64,
        /// Revision currently stored.
        actual: u64,
    },
    /// A requested draft was not found.
    #[error("draft {0} was not found")]
    DraftNotFound(String),
    /// A draft identity was permanently discarded and cannot be reused.
    #[error("draft {0} was discarded and cannot be reused")]
    DraftDiscarded(String),
    /// The caller is not the draft owner.
    #[error("draft owner is not authorized")]
    DraftOwnerMismatch,
}

fn validate_approval_audit_entry(entry: &ApprovalAuditEntry) -> Result<(), StorageError> {
    if entry.site_id.is_empty()
        || entry.approval_id.is_empty()
        || entry.action.is_empty()
        || entry.flow_id.is_empty()
        || entry.draft_id.is_empty()
        || entry.flow_digest.is_empty()
        || entry.policy_version.is_empty()
        || entry.approver_id.is_empty()
        || entry.actor_id.is_empty()
        || entry.simulation_input_set_id.is_empty()
        || entry.simulation_report_id.is_empty()
    {
        return Err(StorageError::EmptyApprovalIdentity);
    }
    if !matches!(entry.action.as_str(), "approved" | "published" | "revoked") {
        return Err(StorageError::InvalidApprovalAction);
    }
    if entry.flow_revision == 0
        || (entry.action != "revoked" && entry.expires_at_ms <= entry.occurred_at_ms)
    {
        return Err(StorageError::InvalidApprovalAction);
    }
    Ok(())
}

fn validate_draft_record(draft: &DraftRecord) -> Result<(), StorageError> {
    if draft.site_id.is_empty()
        || draft.draft_id.is_empty()
        || draft.flow_id.is_empty()
        || draft.draft_json.is_empty()
        || draft.owner_id.is_empty()
        || draft.draft_revision == 0
        || draft.updated_at_ms < draft.created_at_ms
    {
        return Err(StorageError::EmptyDraftIdentity);
    }
    Ok(())
}

fn validate_active_flow_record(record: &ActiveFlowRecord) -> Result<(), StorageError> {
    if record.site_id.is_empty()
        || record.flow_id.is_empty()
        || record.revision == 0
        || record.draft_id.is_empty()
        || record.flow_digest.is_empty()
        || record.approval_id.is_empty()
        || record.flow_json.is_empty()
        || record.published_by.is_empty()
        || record.revision <= record.base_revision
    {
        return Err(StorageError::InvalidApprovalAction);
    }
    Ok(())
}

fn to_i64(value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| StorageError::IntegerRange)
}
