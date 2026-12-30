//! SQLite adapter for the versioned [`iota_site::PersistedSite`] boundary.
//!
//! The site projection remains pure. This crate owns the database connection,
//! schema migration and transaction that appends an already validated event.
//! It never opens a broker, sends a device command or obtains a wall clock.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

use iota_protocol::{Message, decode, parse_topic};
use iota_site::{
    PERSISTED_SITE_VERSION, PersistedSite, SiteError, SiteEvent, SiteEventKind, SiteHub,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current SQLite schema version used by the site store.
pub const SCHEMA_VERSION: i64 = 17;
mod accounts;
mod alert_audit;
mod alerts;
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
pub use rotation::{
    DutySchedule, DutyScheduleChange, DutyScheduleEntry, DutySchedulePage, DutyShift,
};
pub use security::{AuthAlert, AuthPolicy, AuthSource};
pub use security_ops::{
    ArchiveStatus, NotificationQueue, PolicyAuditEntry, PolicyAuditPage, PolicyFingerprints,
    PolicyRejection, PolicySummary, SecurityStatus, read_policy_audit,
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

/// Errors returned by the SQLite site event adapter.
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
    /// SQLite rejected a schema or transaction operation.
    #[error("sqlite operation failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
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

/// A transactional SQLite event store for one or more site projections.
///
/// Every event row is immutable. The adapter uses the pure [`SiteHub`] as the
/// source of truth for semantic validation, then appends the accepted event in
/// the same SQLite transaction used by the caller's store. On an insert error,
/// the in-memory hub is restored to its pre-ingest clone.
pub struct SqliteSiteStore {
    connection: Connection,
    metric_destination: Option<String>,
}

impl std::fmt::Debug for SqliteSiteStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteSiteStore")
            .finish_non_exhaustive()
    }
}

impl SqliteSiteStore {
    /// Opens or creates a SQLite database at `path` and applies the schema.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        Self::from_connection(connection)
    }

    /// Open an existing, current site for local administrator recovery or outbox processing.
    /// Never create, bootstrap or migrate a database selected by mistake.
    pub fn open_for_recovery(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA foreign_keys = ON;")?;
        connection.query_row(
            "SELECT COUNT(*) FROM iota_schema HAVING COUNT(*)=1 AND MIN(version)=?1",
            [SCHEMA_VERSION],
            |_| Ok(()),
        )?;
        Ok(Self {
            connection,
            metric_destination: None,
        })
    }

    /// Whether SQLite resolved the main database to a named backing file.
    #[must_use]
    pub fn is_file_backed(&self) -> bool {
        self.connection.path().is_some_and(|path| !path.is_empty())
    }

    /// SQLite's resolved main database for site-local maintenance connections.
    #[must_use]
    pub fn database_path(&self) -> Option<&Path> {
        self.connection
            .path()
            .filter(|path| !path.is_empty())
            .map(Path::new)
    }

    /// Opens an in-memory database for deterministic adapter tests.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let connection = Connection::open_in_memory()?;
        connection.busy_timeout(Duration::from_secs(5))?;
        Self::from_connection(connection)
    }

    fn from_connection(mut connection: Connection) -> Result<Self, StorageError> {
        connection.execute_batch("PRAGMA foreign_keys = ON;")?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS iota_schema (
                 version INTEGER NOT NULL
             );
             INSERT INTO iota_schema(version)
                 SELECT 1
                 WHERE NOT EXISTS (SELECT 1 FROM iota_schema);
             ",
        )?;
        let version: i64 =
            transaction.query_row("SELECT version FROM iota_schema LIMIT 1", [], |row| {
                row.get(0)
            })?;
        validate_schema_version(version)?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS site_events (
                 site_id TEXT NOT NULL,
                 event_id INTEGER NOT NULL,
                 received_at_ms INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 topic TEXT NOT NULL,
                 payload BLOB NOT NULL,
                 PRIMARY KEY(site_id, event_id)
             );
             ",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS site_outbox (
                 site_id TEXT NOT NULL,
                 command_id TEXT NOT NULL,
                 event_id INTEGER NOT NULL,
                 topic TEXT NOT NULL,
                 payload BLOB NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 state TEXT NOT NULL,
                 claimed_at_ms INTEGER,
                 PRIMARY KEY(site_id, command_id),
                 FOREIGN KEY(site_id, event_id)
                     REFERENCES site_events(site_id, event_id)
             );
             ",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS flow_cursors (
                 site_id TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 run_id TEXT NOT NULL,
                 last_event_id INTEGER NOT NULL,
                 state TEXT NOT NULL,
                 PRIMARY KEY(site_id, flow_id, revision, run_id)
             );",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS flow_runs (
                 site_id TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 run_id TEXT NOT NULL,
                 state TEXT NOT NULL,
                 last_event_id INTEGER NOT NULL,
                 trigger_event_id INTEGER,
                 started_at_ms INTEGER NOT NULL,
                 path_json TEXT NOT NULL,
                 command_ids_json TEXT NOT NULL,
                 PRIMARY KEY(site_id, flow_id, revision, run_id)
             );",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS approval_audit (
                 site_id TEXT NOT NULL,
                 audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 approval_id TEXT NOT NULL,
                 action TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 draft_id TEXT NOT NULL,
                 base_revision INTEGER NOT NULL,
                 draft_revision INTEGER NOT NULL,
                 flow_revision INTEGER NOT NULL,
                 flow_digest TEXT NOT NULL,
                 device_binding_json TEXT NOT NULL,
                 simulation_input_set_id TEXT NOT NULL,
                 simulation_report_id TEXT NOT NULL,
                 policy_version TEXT NOT NULL,
                 approver_id TEXT NOT NULL,
                 actor_id TEXT NOT NULL,
                 occurred_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 UNIQUE(site_id, approval_id, action)
             );
             ",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS approval_consumptions (
                 site_id TEXT NOT NULL,
                 approval_id TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 consumed_at_ms INTEGER NOT NULL,
                 consumed_by TEXT NOT NULL,
                 PRIMARY KEY(site_id, approval_id)
             );",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS flow_drafts (
                 site_id TEXT NOT NULL,
                 draft_id TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 base_revision INTEGER NOT NULL,
                 draft_revision INTEGER NOT NULL,
                 draft_json TEXT NOT NULL,
                 owner_id TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY(site_id, draft_id)
             );
             ",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS draft_discard_audit (
                 site_id TEXT NOT NULL,
                 draft_id TEXT NOT NULL,
                 owner_id TEXT NOT NULL,
                 actor_id TEXT NOT NULL,
                 occurred_at_ms INTEGER NOT NULL,
                 PRIMARY KEY(site_id, draft_id)
             );",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS site_health_alerts (
                 site_id TEXT NOT NULL,
                 agent_id TEXT NOT NULL,
                 code TEXT NOT NULL,
                 occurred_at_ms INTEGER NOT NULL,
                 PRIMARY KEY(site_id, agent_id, code, occurred_at_ms)
             );
             CREATE INDEX IF NOT EXISTS site_health_by_time
                 ON site_health_alerts(site_id, occurred_at_ms, agent_id, code);",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS flow_releases (
                 site_id TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 draft_id TEXT NOT NULL,
                 base_revision INTEGER NOT NULL,
                 flow_digest TEXT NOT NULL,
                 approval_id TEXT NOT NULL,
                 flow_json TEXT NOT NULL,
                 published_at_ms INTEGER NOT NULL,
                 published_by TEXT NOT NULL,
                 PRIMARY KEY(site_id, flow_id, revision),
                 UNIQUE(site_id, approval_id)
             );
             CREATE TABLE IF NOT EXISTS active_flows (
                 site_id TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 draft_id TEXT NOT NULL,
                 base_revision INTEGER NOT NULL,
                 flow_digest TEXT NOT NULL,
                 approval_id TEXT NOT NULL,
                 flow_json TEXT NOT NULL,
                 published_at_ms INTEGER NOT NULL,
                 published_by TEXT NOT NULL,
                 PRIMARY KEY(site_id, flow_id)
             );",
        )?;
        configuration::schema(&transaction)?;
        fleet::schema(&transaction)?;
        monitoring::schema(&transaction)?;
        alert_audit::schema(&transaction)?;
        live::schema(&transaction)?;
        operations::schema(&transaction)?;
        accounts::schema(&transaction, version)?;
        sessions::schema(&transaction, version)?;
        security::schema(&transaction, version)?;
        notifications::schema(&transaction, version)?;
        incidents::schema(&transaction, version)?;
        dead_letters::schema(&transaction, version)?;
        security_ops::schema(&transaction, version)?;
        escalation::schema(&transaction, version)?;
        duty::schema(&transaction, version)?;
        rotation::schema(&transaction, version)?;
        inbox::schema(&transaction, version)?;
        migrate_schema(&transaction, version)?;
        transaction.execute_batch(
            "CREATE INDEX IF NOT EXISTS site_history_by_topic ON site_events(site_id,topic,received_at_ms,event_id);
             CREATE INDEX IF NOT EXISTS site_events_received
                 ON site_events(site_id, received_at_ms, event_id);
             CREATE INDEX IF NOT EXISTS site_outbox_pending
                 ON site_outbox(site_id, state, expires_at_ms, event_id);
             CREATE INDEX IF NOT EXISTS approval_audit_lookup
                 ON approval_audit(site_id, approval_id, audit_id);
             CREATE INDEX IF NOT EXISTS flow_drafts_lookup
                 ON flow_drafts(site_id, flow_id, updated_at_ms);",
        )?;
        transaction.commit()?;
        Ok(Self {
            connection,
            metric_destination: None,
        })
    }

    /// Loads a site projection by replaying its committed event rows.
    pub fn load(&self, site_id: &str) -> Result<SiteHub, StorageError> {
        let persisted = self.read_persisted(site_id)?;
        SiteHub::restore(persisted).map_err(StorageError::Site)
    }

    /// Returns the versioned event boundary currently stored for a site.
    pub fn persisted(&self, site_id: &str) -> Result<PersistedSite, StorageError> {
        self.read_persisted(site_id)
    }

    /// Appends one host-health alert idempotently.
    pub fn append_health_alert(&mut self, alert: &SiteHealthAlert) -> Result<(), StorageError> {
        self.append_health_alert_at(alert, None)
    }

    /// Atomically preserve the first receipt time of a newly accepted Agent event.
    pub fn append_health_alert_at(
        &mut self,
        alert: &SiteHealthAlert,
        received: Option<u64>,
    ) -> Result<(), StorageError> {
        if alert.site_id.is_empty() || alert.agent_id.is_empty() || alert.code.is_empty() {
            return Err(StorageError::EmptyHealthAlert);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = params![
            alert.site_id,
            alert.agent_id,
            alert.code,
            to_i64(alert.occurred_at_ms)?
        ];
        let inserted = transaction.execute(
            "INSERT INTO site_health_alerts(
                 site_id, agent_id, code, occurred_at_ms
             ) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(site_id, agent_id, code, occurred_at_ms) DO NOTHING",
            key,
        )?;
        if let (1, Some(at)) = (inserted, received) {
            monitoring::arrival(&transaction, alert, at, self.metric_destination.as_deref())?;
        }
        // A trigger can silently suppress an insert. Only an existing row
        // with the full identity is evidence for a durable receipt.
        transaction.query_row(
            "SELECT 1 FROM site_health_alerts
             WHERE site_id = ?1 AND agent_id = ?2 AND code = ?3 AND occurred_at_ms = ?4",
            key,
            |_| Ok(()),
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Lists host-health alerts in deterministic occurrence order.
    pub fn list_health_alerts(&self, site_id: &str) -> Result<Vec<SiteHealthAlert>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT agent_id, code, occurred_at_ms
             FROM site_health_alerts
             WHERE site_id = ?1
             ORDER BY occurred_at_ms ASC, agent_id ASC, code ASC",
        )?;
        let rows = statement.query_map([site_id], |row| {
            Ok(SiteHealthAlert {
                site_id: site_id.to_owned(),
                agent_id: row.get(0)?,
                code: row.get(1)?,
                occurred_at_ms: to_u64(row.get::<_, i64>(2)?)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StorageError::Sqlite)
    }

    /// Creates or updates a draft with optimistic revision checking.
    pub fn save_draft(&mut self, draft: &DraftRecord) -> Result<(), StorageError> {
        validate_draft_record(draft)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let discarded: Option<i64> = transaction
            .query_row(
                "SELECT 1 FROM draft_discard_audit
                 WHERE site_id = ?1 AND draft_id = ?2",
                params![draft.site_id, draft.draft_id],
                |row| row.get(0),
            )
            .optional()?;
        if discarded.is_some() {
            return Err(StorageError::DraftDiscarded(draft.draft_id.clone()));
        }
        let previous: Option<DraftRecord> = transaction
            .query_row(
                "SELECT flow_id, base_revision, draft_revision, draft_json,
                        owner_id, created_at_ms, updated_at_ms
                 FROM flow_drafts
                 WHERE site_id = ?1 AND draft_id = ?2",
                params![draft.site_id, draft.draft_id],
                |row| {
                    Ok(DraftRecord {
                        site_id: draft.site_id.clone(),
                        draft_id: draft.draft_id.clone(),
                        flow_id: row.get(0)?,
                        base_revision: to_u64(row.get::<_, i64>(1)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        draft_revision: to_u64(row.get::<_, i64>(2)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        draft_json: row.get(3)?,
                        owner_id: row.get(4)?,
                        created_at_ms: to_u64(row.get::<_, i64>(5)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        updated_at_ms: to_u64(row.get::<_, i64>(6)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    })
                },
            )
            .optional()?;
        if let Some(previous) = previous {
            if previous.site_id == draft.site_id
                && previous.draft_id == draft.draft_id
                && previous.flow_id == draft.flow_id
                && previous.base_revision == draft.base_revision
                && previous.draft_revision == draft.draft_revision
                && previous.draft_json == draft.draft_json
                && previous.owner_id == draft.owner_id
            {
                return Ok(());
            }
            if previous.owner_id != draft.owner_id {
                return Err(StorageError::DraftOwnerMismatch);
            }
            if draft.draft_revision != previous.draft_revision.saturating_add(1) {
                return Err(StorageError::DraftRevisionConflict {
                    expected: previous.draft_revision.saturating_add(1),
                    actual: draft.draft_revision,
                });
            }
        } else if draft.draft_revision != 1 {
            return Err(StorageError::DraftRevisionConflict {
                expected: 1,
                actual: draft.draft_revision,
            });
        }
        transaction.execute(
            "INSERT INTO flow_drafts(
                 site_id, draft_id, flow_id, base_revision, draft_revision,
                 draft_json, owner_id, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(site_id, draft_id) DO UPDATE SET
                 flow_id = excluded.flow_id,
                 base_revision = excluded.base_revision,
                 draft_revision = excluded.draft_revision,
                 draft_json = excluded.draft_json,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                draft.site_id,
                draft.draft_id,
                draft.flow_id,
                to_i64(draft.base_revision)?,
                to_i64(draft.draft_revision)?,
                draft.draft_json,
                draft.owner_id,
                to_i64(draft.created_at_ms)?,
                to_i64(draft.updated_at_ms)?,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Loads one draft owned by the requested identity.
    pub fn load_draft(
        &self,
        site_id: &str,
        draft_id: &str,
        owner_id: &str,
    ) -> Result<Option<DraftRecord>, StorageError> {
        self.connection
            .query_row(
                "SELECT flow_id, base_revision, draft_revision, draft_json,
                        owner_id, created_at_ms, updated_at_ms
                 FROM flow_drafts
                 WHERE site_id = ?1 AND draft_id = ?2",
                params![site_id, draft_id],
                |row| {
                    let stored_owner: String = row.get(4)?;
                    if stored_owner != owner_id {
                        return Err(rusqlite::Error::QueryReturnedNoRows);
                    }
                    Ok(DraftRecord {
                        site_id: site_id.to_owned(),
                        draft_id: draft_id.to_owned(),
                        flow_id: row.get(0)?,
                        base_revision: to_u64(row.get::<_, i64>(1)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        draft_revision: to_u64(row.get::<_, i64>(2)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        draft_json: row.get(3)?,
                        owner_id: stored_owner,
                        created_at_ms: to_u64(row.get::<_, i64>(5)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        updated_at_ms: to_u64(row.get::<_, i64>(6)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::Sqlite)
    }

    /// Loads one draft without applying an owner filter for trusted site
    /// service operations such as approval and publish revalidation.
    pub fn load_draft_for_site(
        &self,
        site_id: &str,
        draft_id: &str,
    ) -> Result<Option<DraftRecord>, StorageError> {
        self.connection
            .query_row(
                "SELECT flow_id, base_revision, draft_revision, draft_json,
                        owner_id, created_at_ms, updated_at_ms
                 FROM flow_drafts
                 WHERE site_id = ?1 AND draft_id = ?2",
                params![site_id, draft_id],
                |row| {
                    Ok(DraftRecord {
                        site_id: site_id.to_owned(),
                        draft_id: draft_id.to_owned(),
                        flow_id: row.get(0)?,
                        base_revision: to_u64(row.get::<_, i64>(1)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        draft_revision: to_u64(row.get::<_, i64>(2)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        draft_json: row.get(3)?,
                        owner_id: row.get(4)?,
                        created_at_ms: to_u64(row.get::<_, i64>(5)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        updated_at_ms: to_u64(row.get::<_, i64>(6)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::Sqlite)
    }

    /// Lists drafts owned by one identity.
    pub fn list_drafts(
        &self,
        site_id: &str,
        owner_id: &str,
    ) -> Result<Vec<DraftRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT draft_id, flow_id, base_revision, draft_revision, draft_json,
                    created_at_ms, updated_at_ms
             FROM flow_drafts WHERE site_id = ?1 AND owner_id = ?2
             ORDER BY updated_at_ms DESC, draft_id ASC",
        )?;
        let rows = statement.query_map(params![site_id, owner_id], |row| {
            Ok(DraftRecord {
                site_id: site_id.to_owned(),
                draft_id: row.get(0)?,
                flow_id: row.get(1)?,
                base_revision: to_u64(row.get::<_, i64>(2)?)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                draft_revision: to_u64(row.get::<_, i64>(3)?)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                draft_json: row.get(4)?,
                owner_id: owner_id.to_owned(),
                created_at_ms: to_u64(row.get::<_, i64>(5)?)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                updated_at_ms: to_u64(row.get::<_, i64>(6)?)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StorageError::Sqlite)
    }

    /// Deletes one owned draft and records the lifecycle transition atomically.
    pub fn discard_draft(
        &mut self,
        site_id: &str,
        draft_id: &str,
        owner_id: &str,
        actor_id: &str,
        occurred_at_ms: u64,
    ) -> Result<(), StorageError> {
        if site_id.is_empty() || draft_id.is_empty() || owner_id.is_empty() || actor_id.is_empty() {
            return Err(StorageError::EmptyDraftIdentity);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored_owner: Option<String> = transaction
            .query_row(
                "SELECT owner_id FROM flow_drafts WHERE site_id = ?1 AND draft_id = ?2",
                params![site_id, draft_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(stored_owner) = stored_owner else {
            let discarded: Option<i64> = transaction
                .query_row(
                    "SELECT 1 FROM draft_discard_audit
                     WHERE site_id = ?1 AND draft_id = ?2",
                    params![site_id, draft_id],
                    |row| row.get(0),
                )
                .optional()?;
            if discarded.is_some() {
                return Err(StorageError::DraftDiscarded(draft_id.to_owned()));
            }
            return Err(StorageError::DraftNotFound(draft_id.to_owned()));
        };
        if stored_owner != owner_id {
            return Err(StorageError::DraftOwnerMismatch);
        }
        transaction.execute(
            "DELETE FROM flow_drafts WHERE site_id = ?1 AND draft_id = ?2",
            params![site_id, draft_id],
        )?;
        transaction.execute(
            "INSERT INTO draft_discard_audit(site_id, draft_id, owner_id, actor_id, occurred_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(site_id, draft_id) DO UPDATE SET
                 owner_id = excluded.owner_id,
                 actor_id = excluded.actor_id,
                 occurred_at_ms = excluded.occurred_at_ms",
            params![
                site_id,
                draft_id,
                owner_id,
                actor_id,
                to_i64(occurred_at_ms)?
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Reads the durable discard audit for one draft, if it exists.
    pub fn draft_discard_audit(
        &self,
        site_id: &str,
        draft_id: &str,
    ) -> Result<Option<DraftDiscardAuditEntry>, StorageError> {
        self.connection
            .query_row(
                "SELECT owner_id, actor_id, occurred_at_ms
                 FROM draft_discard_audit
                 WHERE site_id = ?1 AND draft_id = ?2",
                params![site_id, draft_id],
                |row| {
                    Ok(DraftDiscardAuditEntry {
                        site_id: site_id.to_owned(),
                        draft_id: draft_id.to_owned(),
                        owner_id: row.get(0)?,
                        actor_id: row.get(1)?,
                        occurred_at_ms: to_u64(row.get::<_, i64>(2)?)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::Sqlite)
    }

    /// Appends one immutable approval audit record.
    pub fn append_approval_audit(
        &mut self,
        entry: &ApprovalAuditEntry,
    ) -> Result<(), StorageError> {
        validate_approval_audit_entry(entry)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<ApprovalAuditEntry> = transaction
            .query_row(
                "SELECT approval_id, action, flow_id, draft_id, base_revision,
                        draft_revision, flow_revision, flow_digest, device_binding_json,
                        simulation_input_set_id, simulation_report_id, policy_version,
                        approver_id, actor_id, occurred_at_ms, expires_at_ms
                 FROM approval_audit
                 WHERE site_id = ?1 AND approval_id = ?2 AND action = ?3",
                params![entry.site_id, entry.approval_id, entry.action],
                |row| decode_approval_audit_row(&entry.site_id, row),
            )
            .optional()?;
        if let Some(existing) = existing {
            if existing == *entry {
                return Ok(());
            }
            return Err(StorageError::ApprovalAuditConflict(
                entry.approval_id.clone(),
            ));
        }
        insert_approval_audit(&transaction, entry)?;
        transaction.commit()?;
        Ok(())
    }

    /// Lists approval audit records for one site in append order.
    pub fn list_approval_audit(
        &self,
        site_id: &str,
    ) -> Result<Vec<ApprovalAuditEntry>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT approval_id, action, flow_id, draft_id, base_revision,
                    draft_revision, flow_revision, flow_digest, device_binding_json,
                    simulation_input_set_id, simulation_report_id, policy_version,
                    approver_id, actor_id, occurred_at_ms, expires_at_ms
             FROM approval_audit WHERE site_id = ?1 ORDER BY audit_id ASC",
        )?;
        let rows = statement.query_map([site_id], |row| decode_approval_audit_row(site_id, row))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StorageError::Sqlite)
    }

    /// Atomically consumes an approved record and switches the active flow.
    ///
    /// The caller must have performed pure draft and approval validation. This
    /// method performs the durable second check in one SQLite transaction,
    /// including approval existence, single-use consumption and optimistic
    /// active-revision matching. A conflict leaves the active flow and audit
    /// tables unchanged.
    pub fn publish_approved_flow(
        &mut self,
        approval: &ApprovalAuditEntry,
        release: &ActiveFlowRecord,
        published_audit: &ApprovalAuditEntry,
    ) -> Result<(), StorageError> {
        self.publish_guarded(approval, release, published_audit, None)
    }

    /// Atomically compare the document, reserve writes and activate a reviewed release.
    pub fn publish_guarded(
        &mut self,
        approval: &ApprovalAuditEntry,
        release: &ActiveFlowRecord,
        published_audit: &ApprovalAuditEntry,
        guard: Option<&ReviewGuard<'_>>,
    ) -> Result<(), StorageError> {
        validate_approval_audit_entry(approval)?;
        validate_approval_audit_entry(published_audit)?;
        validate_active_flow_record(release)?;
        if approval.action != "approved"
            || published_audit.action != "published"
            || approval.site_id != release.site_id
            || approval.site_id != published_audit.site_id
            || approval.approval_id != release.approval_id
            || approval.approval_id != published_audit.approval_id
            || approval.flow_id != release.flow_id
            || approval.flow_id != published_audit.flow_id
            || approval.draft_id != release.draft_id
            || approval.draft_id != published_audit.draft_id
            || approval.flow_revision != release.revision
            || approval.flow_revision != published_audit.flow_revision
            || approval.flow_digest != release.flow_digest
            || approval.flow_digest != published_audit.flow_digest
        {
            return Err(StorageError::InvalidApprovalAction);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let approved: Option<ApprovalAuditEntry> = transaction
            .query_row(
                "SELECT approval_id, action, flow_id, draft_id, base_revision,
                        draft_revision, flow_revision, flow_digest, device_binding_json,
                        simulation_input_set_id, simulation_report_id, policy_version,
                        approver_id, actor_id, occurred_at_ms, expires_at_ms
                 FROM approval_audit
                 WHERE site_id = ?1 AND approval_id = ?2 AND action = 'approved'",
                params![approval.site_id, approval.approval_id],
                |row| decode_approval_audit_row(&approval.site_id, row),
            )
            .optional()?;
        let Some(approved) = approved else {
            return Err(StorageError::ApprovalNotFound(approval.approval_id.clone()));
        };
        if approved != *approval {
            return Err(StorageError::InvalidApprovalAction);
        }
        let revoked: Option<i64> = transaction
            .query_row(
                "SELECT 1 FROM approval_audit
                 WHERE site_id = ?1 AND approval_id = ?2 AND action = 'revoked'",
                params![approval.site_id, approval.approval_id],
                |row| row.get(0),
            )
            .optional()?;
        if revoked.is_some() {
            return Err(StorageError::ApprovalRevoked(approval.approval_id.clone()));
        }
        let published_at_ms = to_i64(release.published_at_ms)?;
        if published_at_ms < to_i64(approved.occurred_at_ms)?
            || published_at_ms >= to_i64(approved.expires_at_ms)?
        {
            return Err(StorageError::InvalidApprovalAction);
        }
        let consumed: Option<i64> = transaction
            .query_row(
                "SELECT 1 FROM approval_consumptions
                 WHERE site_id = ?1 AND approval_id = ?2",
                params![approval.site_id, approval.approval_id],
                |row| row.get(0),
            )
            .optional()?;
        if consumed.is_some() {
            return Err(StorageError::ApprovalAlreadyConsumed(
                approval.approval_id.clone(),
            ));
        }
        let current: Option<i64> = transaction
            .query_row(
                "SELECT revision FROM active_flows WHERE site_id = ?1 AND flow_id = ?2",
                params![release.site_id, release.flow_id],
                |row| row.get(0),
            )
            .optional()?;
        let current_revision = current.map(to_u64).transpose()?.unwrap_or(0);
        if current_revision != release.base_revision {
            return Err(StorageError::ActiveFlowRevisionConflict {
                expected: release.base_revision,
                actual: current_revision,
            });
        }
        if release.revision <= current_revision {
            return Err(StorageError::PublishedRevisionConflict);
        }
        transaction.execute(
            "INSERT INTO approval_consumptions(
                 site_id, approval_id, flow_id, revision, consumed_at_ms, consumed_by
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                release.site_id,
                release.approval_id,
                release.flow_id,
                to_i64(release.revision)?,
                to_i64(release.published_at_ms)?,
                release.published_by,
            ],
        )?;
        insert_flow_release(&transaction, release)?;
        live::activate(&transaction, release, guard)?;
        transaction.execute(
            "INSERT INTO active_flows(
                 site_id, flow_id, revision, draft_id, base_revision, flow_digest,
                 approval_id, flow_json, published_at_ms, published_by
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(site_id, flow_id) DO UPDATE SET
                 revision = excluded.revision,
                 draft_id = excluded.draft_id,
                 base_revision = excluded.base_revision,
                 flow_digest = excluded.flow_digest,
                 approval_id = excluded.approval_id,
                 flow_json = excluded.flow_json,
                 published_at_ms = excluded.published_at_ms,
                 published_by = excluded.published_by",
            params![
                release.site_id,
                release.flow_id,
                to_i64(release.revision)?,
                release.draft_id,
                to_i64(release.base_revision)?,
                release.flow_digest,
                release.approval_id,
                release.flow_json,
                to_i64(release.published_at_ms)?,
                release.published_by,
            ],
        )?;
        insert_approval_audit(&transaction, published_audit)?;
        transaction.commit()?;
        Ok(())
    }

    /// Appends a revocation audit event for an unused approval atomically.
    pub fn revoke_approval(
        &mut self,
        approval: &ApprovalAuditEntry,
        revoked_audit: &ApprovalAuditEntry,
    ) -> Result<(), StorageError> {
        validate_approval_audit_entry(approval)?;
        validate_approval_audit_entry(revoked_audit)?;
        if approval.action != "approved"
            || revoked_audit.action != "revoked"
            || approval.site_id != revoked_audit.site_id
            || approval.approval_id != revoked_audit.approval_id
            || approval.flow_id != revoked_audit.flow_id
            || approval.draft_id != revoked_audit.draft_id
        {
            return Err(StorageError::InvalidApprovalAction);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: Option<i64> = transaction
            .query_row(
                "SELECT 1 FROM approval_audit
                 WHERE site_id = ?1 AND approval_id = ?2 AND action = 'approved'",
                params![approval.site_id, approval.approval_id],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StorageError::ApprovalNotFound(approval.approval_id.clone()));
        }
        let consumed: Option<i64> = transaction
            .query_row(
                "SELECT 1 FROM approval_consumptions
                 WHERE site_id = ?1 AND approval_id = ?2",
                params![approval.site_id, approval.approval_id],
                |row| row.get(0),
            )
            .optional()?;
        if consumed.is_some() {
            return Err(StorageError::ApprovalAlreadyConsumed(
                approval.approval_id.clone(),
            ));
        }
        let revoked: Option<i64> = transaction
            .query_row(
                "SELECT 1 FROM approval_audit
                 WHERE site_id = ?1 AND approval_id = ?2 AND action = 'revoked'",
                params![approval.site_id, approval.approval_id],
                |row| row.get(0),
            )
            .optional()?;
        if revoked.is_some() {
            return Err(StorageError::ApprovalRevoked(approval.approval_id.clone()));
        }
        insert_approval_audit(&transaction, revoked_audit)?;
        transaction.commit()?;
        Ok(())
    }

    /// Returns the active published flow for a site and flow identity.
    pub fn active_flow(
        &self,
        site_id: &str,
        flow_id: &str,
    ) -> Result<Option<ActiveFlowRecord>, StorageError> {
        self.connection
            .query_row(
                "SELECT revision, draft_id, base_revision, flow_digest, approval_id,
                        flow_json, published_at_ms, published_by
                 FROM active_flows WHERE site_id = ?1 AND flow_id = ?2",
                params![site_id, flow_id],
                |row| {
                    Ok(ActiveFlowRecord {
                        site_id: site_id.to_owned(),
                        flow_id: flow_id.to_owned(),
                        revision: to_u64(row.get::<_, i64>(0)?)?,
                        draft_id: row.get(1)?,
                        base_revision: to_u64(row.get::<_, i64>(2)?)?,
                        flow_digest: row.get(3)?,
                        approval_id: row.get(4)?,
                        flow_json: row.get(5)?,
                        published_at_ms: to_u64(row.get::<_, i64>(6)?)?,
                        published_by: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::Sqlite)
    }

    /// Applies one protocol input to `hub` and commits its accepted event.
    ///
    /// The caller supplies receive time. A rejected domain event creates no
    /// database row. If SQLite rejects the append, the caller's hub is restored
    /// to its state before this method was called.
    pub fn ingest(
        &mut self,
        site_id: &str,
        hub: &mut SiteHub,
        received_at_ms: u64,
        topic: &str,
        payload: &[u8],
    ) -> Result<SiteEvent, StorageError> {
        if parse_topic(topic)?.site_id != site_id {
            return Err(StorageError::SiteMismatch);
        }
        let before = hub.clone();
        let event = hub.ingest(received_at_ms, topic, payload)?;
        let result = self.append_row(site_id, &event);
        if result.is_err() {
            *hub = before;
        }
        result.map(|()| event)
    }

    /// Replaces one site's event log after validating and replaying it first.
    ///
    /// This is the recovery boundary. The existing rows are changed only after
    /// the supplied event list is accepted by the pure projection and the
    /// replacement transaction commits.
    pub fn replace(
        &mut self,
        site_id: &str,
        persisted: &PersistedSite,
    ) -> Result<SiteHub, StorageError> {
        let hub = SiteHub::restore(persisted.clone())?;
        for event in &persisted.events {
            if parse_topic(&event.topic)?.site_id != site_id {
                return Err(StorageError::SiteMismatch);
            }
        }
        let mut command_ids = BTreeSet::new();
        let mut acknowledged_ids = BTreeSet::new();
        for event in &persisted.events {
            match decode(&event.topic, &event.payload)? {
                Message::Command(command) => {
                    command_ids.insert(command.command_id);
                }
                Message::Ack(ack) => {
                    acknowledged_ids.insert(ack.command_id);
                }
                _ => {}
            }
        }
        let transaction = self.connection.transaction()?;
        let mut existing = transaction
            .prepare("SELECT command_id, state, attempts FROM site_outbox WHERE site_id = ?1")?;
        let rows = existing.query_map([site_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut existing_states = BTreeMap::new();
        for row in rows {
            let (command_id, state, attempts) = row?;
            existing_states.insert(command_id, (state, attempts));
        }
        drop(existing);
        transaction.execute("DELETE FROM site_outbox WHERE site_id = ?1", [site_id])?;
        transaction.execute("DELETE FROM site_events WHERE site_id = ?1", [site_id])?;
        for event in &persisted.events {
            insert_event(&transaction, site_id, event)?;
            insert_outbox_if_command(&transaction, site_id, event)?;
        }
        for (command_id, (state, attempts)) in existing_states {
            if command_ids.contains(&command_id) && !acknowledged_ids.contains(&command_id) {
                transaction.execute(
                    "UPDATE site_outbox SET state = ?3, attempts = ?4
                     WHERE site_id = ?1 AND command_id = ?2",
                    params![site_id, command_id, state, attempts],
                )?;
            }
        }
        for command_id in acknowledged_ids {
            transaction.execute(
                "UPDATE site_outbox SET state = 'sent', claimed_at_ms = NULL
                 WHERE site_id = ?1 AND command_id = ?2",
                params![site_id, command_id],
            )?;
        }
        transaction.commit()?;
        Ok(hub)
    }

    /// Returns whether a site has at least one committed event.
    pub fn contains_site(&self, site_id: &str) -> Result<bool, StorageError> {
        let found = self
            .connection
            .query_row(
                "SELECT 1 FROM site_events WHERE site_id = ?1 LIMIT 1",
                [site_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Claims pending commands whose deadline has not passed.
    ///
    /// Claiming is transactional and increments the attempt counter. The
    /// returned item is only a handoff record. The caller still needs a
    /// transport-specific adapter and must reconcile a crash as uncertain.
    pub fn claim_pending(
        &mut self,
        site_id: &str,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<OutboxItem>, StorageError> {
        let now = to_i64(now_ms)?;
        let transaction = self.connection.transaction()?;
        let mut statement = transaction.prepare(
            "SELECT command_id, event_id, topic, payload, expires_at_ms, attempts
             FROM site_outbox
             WHERE site_id = ?1 AND state = 'pending' AND expires_at_ms > ?2
             ORDER BY event_id ASC LIMIT ?3",
        )?;
        let rows = statement.query_map(params![site_id, now, i64::from(limit)], |row| {
            let event_id = to_u64(row.get::<_, i64>(1)?)?;
            let expires_at_ms = to_u64(row.get::<_, i64>(4)?)?;
            let attempts = to_u64(row.get::<_, i64>(5)?)?;
            Ok(OutboxItem {
                site_id: site_id.to_owned(),
                command_id: row.get(0)?,
                event_id,
                topic: row.get(2)?,
                payload: row.get(3)?,
                expires_at_ms,
                attempts,
                state: OutboxState::Pending,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        for item in &mut items {
            transaction.execute(
                "UPDATE site_outbox
                 SET state = 'dispatching', attempts = attempts + 1, claimed_at_ms = ?3
                 WHERE site_id = ?1 AND command_id = ?2 AND state = 'pending'",
                params![site_id, item.command_id, now],
            )?;
            item.attempts = item.attempts.saturating_add(1);
            item.state = OutboxState::Dispatching;
        }
        drop(statement);
        transaction.commit()?;
        Ok(items)
    }

    /// Marks pending commands whose deadlines passed as expired.
    pub fn expire_pending(&mut self, site_id: &str, now_ms: u64) -> Result<u64, StorageError> {
        let changed = self.connection.execute(
            "UPDATE site_outbox SET state = 'expired'
             WHERE site_id = ?1 AND state = 'pending' AND expires_at_ms <= ?2",
            params![site_id, to_i64(now_ms)?],
        )?;
        u64::try_from(changed).map_err(|_| StorageError::IntegerRange)
    }

    /// Reconciles commands left in `dispatching` after a process restart.
    pub fn recover_dispatching(&mut self, site_id: &str) -> Result<u64, StorageError> {
        let changed = self.connection.execute(
            "UPDATE site_outbox SET state = 'uncertain', claimed_at_ms = NULL
             WHERE site_id = ?1 AND state = 'dispatching'",
            [site_id],
        )?;
        u64::try_from(changed).map_err(|_| StorageError::IntegerRange)
    }

    /// Records a transport handoff outcome without claiming device success.
    pub fn finish_dispatch(
        &mut self,
        site_id: &str,
        command_id: &str,
        state: OutboxState,
    ) -> Result<bool, StorageError> {
        if !matches!(
            state,
            OutboxState::Sent | OutboxState::Uncertain | OutboxState::Failed
        ) {
            return Err(StorageError::InvalidOutboxTransition);
        }
        let changed = self.connection.execute(
            "UPDATE site_outbox SET state = ?3, claimed_at_ms = NULL
             WHERE site_id = ?1 AND command_id = ?2
               AND state IN ('dispatching', 'uncertain')",
            params![site_id, command_id, state.as_str()],
        )?;
        Ok(changed == 1)
    }

    /// Returns a claimed command to the pending queue when its transport
    /// target is temporarily unavailable. The attempt counter is preserved.
    pub fn release_dispatch(
        &mut self,
        site_id: &str,
        command_id: &str,
    ) -> Result<bool, StorageError> {
        let changed = self.connection.execute(
            "UPDATE site_outbox SET state = 'pending', claimed_at_ms = NULL
             WHERE site_id = ?1 AND command_id = ?2 AND state = 'dispatching'",
            params![site_id, command_id],
        )?;
        Ok(changed == 1)
    }

    /// Reads the current outbox entry for a command.
    pub fn outbox_item(
        &self,
        site_id: &str,
        command_id: &str,
    ) -> Result<Option<OutboxItem>, StorageError> {
        self.connection
            .query_row(
                "SELECT event_id, topic, payload, expires_at_ms, attempts, state
                 FROM site_outbox WHERE site_id = ?1 AND command_id = ?2",
                params![site_id, command_id],
                |row| {
                    Ok(OutboxItem {
                        site_id: site_id.to_owned(),
                        command_id: command_id.to_owned(),
                        event_id: to_u64(row.get::<_, i64>(0)?)?,
                        topic: row.get(1)?,
                        payload: row.get(2)?,
                        expires_at_ms: to_u64(row.get::<_, i64>(3)?)?,
                        attempts: to_u64(row.get::<_, i64>(4)?)?,
                        state: OutboxState::from_str(&row.get::<_, String>(5)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::Sqlite)
    }

    /// Saves a flow cursor without allowing a consumer to rewind.
    pub fn save_flow_cursor(&mut self, cursor: &FlowCursor) -> Result<(), StorageError> {
        let transaction = self.connection.transaction()?;
        upsert_flow_cursor(&transaction, cursor)?;
        transaction.commit()?;
        Ok(())
    }

    /// Atomically commits a scheduler checkpoint and the command events it
    /// produced.
    ///
    /// `events` are already-decoded site events created by the outer adapter.
    /// This method validates the complete resulting event log through the pure
    /// site projection, then writes the event rows, command outbox entries and
    /// flow cursor in one SQLite transaction. A cursor regression or invalid
    /// event therefore leaves both the event log and outbox unchanged.
    ///
    /// The method does not select actions, derive command payloads, claim an
    /// outbox item or send anything to a device. Those responsibilities remain
    /// with the scheduler and transport adapter respectively.
    pub fn commit_flow_checkpoint(
        &mut self,
        site_id: &str,
        cursor: &FlowCursor,
        events: &[SiteEvent],
    ) -> Result<(), StorageError> {
        self.commit_flow_checkpoint_with_run(site_id, cursor, events, None)
    }

    /// Atomically commits a scheduler checkpoint, command events and an
    /// optional flow run projection.
    ///
    /// The run record is written in the same SQLite transaction as the event
    /// log, outbox and cursor. This prevents a restart from observing an
    /// advanced cursor without the corresponding run evidence.
    pub fn commit_flow_checkpoint_with_run(
        &mut self,
        site_id: &str,
        cursor: &FlowCursor,
        events: &[SiteEvent],
        run: Option<&FlowRunRecord>,
    ) -> Result<(), StorageError> {
        if cursor.site_id != site_id {
            return Err(StorageError::SiteMismatch);
        }
        if let Some(run) = run {
            if run.site_id != site_id
                || run.flow_id != cursor.flow_id
                || run.revision != cursor.revision
                || run.run_id != cursor.run_id
                || run.last_event_id != cursor.last_event_id
                || run.state != cursor.state
            {
                return Err(StorageError::FlowRunCursorMismatch);
            }
        }
        let existing = self.read_persisted(site_id)?;
        let mut expected = match existing.events.last() {
            None => 1,
            Some(event) => event
                .event_id
                .checked_add(1)
                .ok_or(StorageError::IntegerRange)?,
        };
        let mut candidate = existing.clone();
        for event in events {
            if event.event_id != expected {
                return Err(StorageError::EventIdMismatch {
                    expected,
                    incoming: event.event_id,
                });
            }
            if parse_topic(&event.topic)?.site_id != site_id {
                return Err(StorageError::SiteMismatch);
            }
            candidate.events.push(event.clone());
            expected = expected.checked_add(1).ok_or(StorageError::IntegerRange)?;
        }
        // Restore validates the complete candidate before opening the write
        // transaction, so malformed events cannot partially commit.
        SiteHub::restore(candidate.clone())?;
        let last_event = candidate.events.last().map_or(0, |event| event.event_id);
        if cursor.last_event_id > last_event {
            return Err(StorageError::CursorAheadOfEvents {
                cursor: cursor.last_event_id,
                last_event,
            });
        }

        let transaction = self.connection.transaction()?;
        for event in events {
            fleet::check_ingest(&transaction, site_id, &event.topic)?;
            insert_event(&transaction, site_id, event)?;
            insert_outbox_if_command(&transaction, site_id, event)?;
            mark_outbox_sent_if_ack(&transaction, site_id, event)?;
        }
        upsert_flow_cursor(&transaction, cursor)?;
        if let Some(run) = run {
            upsert_flow_run(&transaction, run)?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Loads a flow cursor, if the run has been persisted.
    pub fn load_flow_cursor(
        &self,
        site_id: &str,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowCursor>, StorageError> {
        let revision = to_i64(revision)?;
        self.connection
            .query_row(
                "SELECT last_event_id, state FROM flow_cursors
                 WHERE site_id = ?1 AND flow_id = ?2 AND revision = ?3 AND run_id = ?4",
                params![site_id, flow_id, revision, run_id],
                |row| {
                    let state_name: String = row.get(1)?;
                    let state = serde_json::from_str(&format!("\"{state_name}\""))
                        .map_err(|_| rusqlite::Error::InvalidQuery)?;
                    Ok(FlowCursor {
                        site_id: site_id.to_owned(),
                        flow_id: flow_id.to_owned(),
                        revision: to_u64(revision)?,
                        run_id: run_id.to_owned(),
                        last_event_id: to_u64(row.get::<_, i64>(0)?)?,
                        state,
                    })
                },
            )
            .optional()
            .map_err(StorageError::Sqlite)
    }

    /// Saves one flow run record without allowing its event boundary to rewind.
    pub fn save_flow_run(&mut self, record: &FlowRunRecord) -> Result<(), StorageError> {
        let transaction = self.connection.transaction()?;
        upsert_flow_run(&transaction, record)?;
        transaction.commit()?;
        Ok(())
    }

    /// Loads one flow run record, if it exists.
    pub fn load_flow_run(
        &self,
        site_id: &str,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowRunRecord>, StorageError> {
        let revision = to_i64(revision)?;
        self.connection
            .query_row(
                "SELECT state, last_event_id, trigger_event_id, started_at_ms,
                        path_json, command_ids_json
                 FROM flow_runs
                 WHERE site_id = ?1 AND flow_id = ?2 AND revision = ?3 AND run_id = ?4",
                params![site_id, flow_id, revision, run_id],
                |row| {
                    let state_name: String = row.get(0)?;
                    let state = serde_json::from_str(&format!("\"{state_name}\""))
                        .map_err(|_| rusqlite::Error::InvalidQuery)?;
                    let path_json: String = row.get(4)?;
                    let command_ids_json: String = row.get(5)?;
                    Ok(FlowRunRecord {
                        site_id: site_id.to_owned(),
                        flow_id: flow_id.to_owned(),
                        revision: to_u64(revision)?,
                        run_id: run_id.to_owned(),
                        state,
                        last_event_id: to_u64(row.get::<_, i64>(1)?)?,
                        trigger_event_id: row.get::<_, Option<i64>>(2)?.map(to_u64).transpose()?,
                        started_at_ms: to_u64(row.get::<_, i64>(3)?)?,
                        path: serde_json::from_str(&path_json)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        command_ids: serde_json::from_str(&command_ids_json)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::Sqlite)
    }

    /// Lists all flow runs for one site in stable identity order.
    pub fn list_flow_runs(&self, site_id: &str) -> Result<Vec<FlowRunRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT flow_id, revision, run_id, state, last_event_id,
                    trigger_event_id, started_at_ms, path_json, command_ids_json
             FROM flow_runs WHERE site_id = ?1
             ORDER BY flow_id ASC, revision ASC, run_id ASC",
        )?;
        let rows = statement.query_map([site_id], |row| {
            let state_name: String = row.get(3)?;
            let state = serde_json::from_str(&format!("\"{state_name}\""))
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            let path_json: String = row.get(7)?;
            let command_ids_json: String = row.get(8)?;
            Ok(FlowRunRecord {
                site_id: site_id.to_owned(),
                flow_id: row.get(0)?,
                revision: to_u64(row.get::<_, i64>(1)?)?,
                run_id: row.get(2)?,
                state,
                last_event_id: to_u64(row.get::<_, i64>(4)?)?,
                trigger_event_id: row.get::<_, Option<i64>>(5)?.map(to_u64).transpose()?,
                started_at_ms: to_u64(row.get::<_, i64>(6)?)?,
                path: serde_json::from_str(&path_json)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                command_ids: serde_json::from_str(&command_ids_json)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StorageError::Sqlite)
    }

    fn append_row(&mut self, site_id: &str, event: &SiteEvent) -> Result<(), StorageError> {
        let transaction = self.connection.transaction()?;
        let last: Option<i64> = transaction.query_row(
            "SELECT MAX(event_id) FROM site_events WHERE site_id = ?1",
            [site_id],
            |row| row.get(0),
        )?;
        let expected = match last {
            None => 1,
            Some(value) => to_u64(value)?
                .checked_add(1)
                .ok_or(StorageError::IntegerRange)?,
        };
        if event.event_id != expected {
            return Err(StorageError::EventIdMismatch {
                expected,
                incoming: event.event_id,
            });
        }
        fleet::check_ingest(&transaction, site_id, &event.topic)?;
        insert_event(&transaction, site_id, event)?;
        monitoring::ingest(
            &transaction,
            site_id,
            event,
            self.metric_destination.as_deref(),
        )?;
        insert_outbox_if_command(&transaction, site_id, event)?;
        mark_outbox_sent_if_ack(&transaction, site_id, event)?;
        transaction.commit()?;
        Ok(())
    }

    fn read_persisted(&self, site_id: &str) -> Result<PersistedSite, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT event_id, received_at_ms, kind, topic, payload
             FROM site_events WHERE site_id = ?1 ORDER BY event_id ASC",
        )?;
        let rows = statement.query_map([site_id], |row| {
            let event_id = to_u64(row.get::<_, i64>(0)?)?;
            let received_at_ms = to_u64(row.get::<_, i64>(1)?)?;
            let kind_name: String = row.get(2)?;
            let kind = serde_json::from_str(&format!("\"{kind_name}\""))
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            let topic = row.get(3)?;
            let payload = row.get(4)?;
            Ok(SiteEvent {
                event_id,
                received_at_ms,
                kind,
                topic,
                payload,
            })
        })?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(PersistedSite {
            version: PERSISTED_SITE_VERSION,
            events,
        })
    }
}

fn migrate_schema(transaction: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    validate_schema_version(version)?;

    // Older databases may contain the original event/outbox tables without
    // columns added by later releases. `CREATE TABLE IF NOT EXISTS` cannot
    // repair those tables, so add only the fixed, known columns here. New
    // tables are already created by `from_connection` above.
    let legacy_columns = [
        (
            "site_events",
            "received_at_ms",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        ("site_events", "kind", "TEXT NOT NULL DEFAULT 'report'"),
        ("site_events", "topic", "TEXT NOT NULL DEFAULT ''"),
        ("site_events", "payload", "BLOB NOT NULL DEFAULT X''"),
        ("site_outbox", "event_id", "INTEGER NOT NULL DEFAULT 0"),
        ("site_outbox", "topic", "TEXT NOT NULL DEFAULT ''"),
        ("site_outbox", "payload", "BLOB NOT NULL DEFAULT X''"),
        ("site_outbox", "expires_at_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("site_outbox", "attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("site_outbox", "state", "TEXT NOT NULL DEFAULT 'pending'"),
        ("site_outbox", "claimed_at_ms", "INTEGER"),
        ("flow_cursors", "revision", "INTEGER NOT NULL DEFAULT 1"),
        ("flow_cursors", "run_id", "TEXT NOT NULL DEFAULT ''"),
        (
            "flow_cursors",
            "last_event_id",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        ("flow_cursors", "state", "TEXT NOT NULL DEFAULT 'running'"),
        ("flow_runs", "revision", "INTEGER NOT NULL DEFAULT 1"),
        ("flow_runs", "run_id", "TEXT NOT NULL DEFAULT ''"),
        ("flow_runs", "state", "TEXT NOT NULL DEFAULT 'running'"),
        ("flow_runs", "last_event_id", "INTEGER NOT NULL DEFAULT 0"),
        ("flow_runs", "trigger_event_id", "INTEGER"),
        ("flow_runs", "started_at_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("flow_runs", "path_json", "TEXT NOT NULL DEFAULT '[]'"),
        (
            "flow_runs",
            "command_ids_json",
            "TEXT NOT NULL DEFAULT '[]'",
        ),
        ("approval_audit", "actor_id", "TEXT NOT NULL DEFAULT ''"),
        ("flow_drafts", "owner_id", "TEXT NOT NULL DEFAULT ''"),
        ("flow_drafts", "created_at_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("flow_drafts", "updated_at_ms", "INTEGER NOT NULL DEFAULT 0"),
    ];
    for (table, column, definition) in legacy_columns {
        ensure_column(transaction, table, column, definition)?;
    }
    if version != SCHEMA_VERSION {
        transaction.execute("UPDATE iota_schema SET version = ?1", [SCHEMA_VERSION])?;
        // A trigger can silently suppress the version update. Never commit new
        // account tables under an old version that would permit older readers.
        transaction.query_row(
            "SELECT 1 FROM iota_schema WHERE version = ?1",
            [SCHEMA_VERSION],
            |_| Ok(()),
        )?;
    }
    Ok(())
}

fn validate_schema_version(version: i64) -> Result<(), StorageError> {
    if version <= 0 || version > SCHEMA_VERSION {
        return Err(StorageError::Sqlite(rusqlite::Error::InvalidQuery));
    }
    Ok(())
}

fn ensure_column(
    transaction: &Transaction<'_>,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), StorageError> {
    let exists: Option<i64> = transaction
        .query_row(
            &format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"),
            [column],
            |row| row.get(0),
        )
        .optional()?;
    if exists.is_none() {
        transaction.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {definition}"
        ))?;
    }
    Ok(())
}

fn insert_event(
    transaction: &Transaction<'_>,
    site_id: &str,
    event: &SiteEvent,
) -> Result<(), StorageError> {
    let kind = match event.kind {
        SiteEventKind::Manifest => "manifest",
        SiteEventKind::Availability => "availability",
        SiteEventKind::Report => "report",
        SiteEventKind::Command => "command",
        SiteEventKind::Ack => "ack",
    };
    let event_id = to_i64(event.event_id)?;
    let received_at_ms = to_i64(event.received_at_ms)?;
    transaction.execute(
        "INSERT INTO site_events(site_id, event_id, received_at_ms, kind, topic, payload)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            site_id,
            event_id,
            received_at_ms,
            kind,
            event.topic,
            event.payload
        ],
    )?;
    Ok(())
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

fn insert_approval_audit(
    transaction: &Transaction<'_>,
    entry: &ApprovalAuditEntry,
) -> Result<(), StorageError> {
    transaction.execute(
        "INSERT INTO approval_audit(
             site_id, approval_id, action, flow_id, draft_id, base_revision,
             draft_revision, flow_revision, flow_digest, device_binding_json,
             simulation_input_set_id, simulation_report_id, policy_version,
             approver_id, actor_id, occurred_at_ms, expires_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                   ?13, ?14, ?15, ?16, ?17)",
        params![
            entry.site_id,
            entry.approval_id,
            entry.action,
            entry.flow_id,
            entry.draft_id,
            to_i64(entry.base_revision)?,
            to_i64(entry.draft_revision)?,
            to_i64(entry.flow_revision)?,
            entry.flow_digest,
            serde_json::to_string(&entry.device_binding)?,
            entry.simulation_input_set_id,
            entry.simulation_report_id,
            entry.policy_version,
            entry.approver_id,
            entry.actor_id,
            to_i64(entry.occurred_at_ms)?,
            to_i64(entry.expires_at_ms)?,
        ],
    )?;
    Ok(())
}

fn decode_approval_audit_row(
    site_id: &str,
    row: &rusqlite::Row<'_>,
) -> Result<ApprovalAuditEntry, rusqlite::Error> {
    let device_binding_json: String = row.get(8)?;
    Ok(ApprovalAuditEntry {
        site_id: site_id.to_owned(),
        approval_id: row.get(0)?,
        action: row.get(1)?,
        flow_id: row.get(2)?,
        draft_id: row.get(3)?,
        base_revision: to_u64(row.get::<_, i64>(4)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        draft_revision: to_u64(row.get::<_, i64>(5)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        flow_revision: to_u64(row.get::<_, i64>(6)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        flow_digest: row.get(7)?,
        device_binding: serde_json::from_str(&device_binding_json)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        simulation_input_set_id: row.get(9)?,
        simulation_report_id: row.get(10)?,
        policy_version: row.get(11)?,
        approver_id: row.get(12)?,
        actor_id: row.get(13)?,
        occurred_at_ms: to_u64(row.get::<_, i64>(14)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        expires_at_ms: to_u64(row.get::<_, i64>(15)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
    })
}

fn insert_flow_release(
    transaction: &Transaction<'_>,
    record: &ActiveFlowRecord,
) -> Result<(), StorageError> {
    transaction.execute(
        "INSERT INTO flow_releases(
             site_id, flow_id, revision, draft_id, base_revision, flow_digest,
             approval_id, flow_json, published_at_ms, published_by
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            record.site_id,
            record.flow_id,
            to_i64(record.revision)?,
            record.draft_id,
            to_i64(record.base_revision)?,
            record.flow_digest,
            record.approval_id,
            record.flow_json,
            to_i64(record.published_at_ms)?,
            record.published_by,
        ],
    )?;
    Ok(())
}

fn upsert_flow_cursor(
    transaction: &Transaction<'_>,
    cursor: &FlowCursor,
) -> Result<(), StorageError> {
    if cursor.flow_id.is_empty() || cursor.run_id.is_empty() {
        return Err(StorageError::EmptyCursorIdentity);
    }
    let revision = to_i64(cursor.revision)?;
    let last_event_id = to_i64(cursor.last_event_id)?;
    let state = cursor.state.as_str();
    let previous: Option<i64> = transaction
        .query_row(
            "SELECT last_event_id FROM flow_cursors
             WHERE site_id = ?1 AND flow_id = ?2 AND revision = ?3 AND run_id = ?4",
            params![cursor.site_id, cursor.flow_id, revision, cursor.run_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(previous) = previous {
        let previous = to_u64(previous).map_err(|_| StorageError::IntegerRange)?;
        if cursor.last_event_id < previous {
            return Err(StorageError::CursorRegression {
                previous,
                incoming: cursor.last_event_id,
            });
        }
    }
    transaction.execute(
        "INSERT INTO flow_cursors(
             site_id, flow_id, revision, run_id, last_event_id, state
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(site_id, flow_id, revision, run_id) DO UPDATE SET
             last_event_id = excluded.last_event_id,
             state = excluded.state",
        params![
            cursor.site_id,
            cursor.flow_id,
            revision,
            cursor.run_id,
            last_event_id,
            state,
        ],
    )?;
    Ok(())
}

fn upsert_flow_run(
    transaction: &Transaction<'_>,
    record: &FlowRunRecord,
) -> Result<(), StorageError> {
    if record.site_id.is_empty() || record.flow_id.is_empty() || record.run_id.is_empty() {
        return Err(StorageError::EmptyCursorIdentity);
    }
    let revision = to_i64(record.revision)?;
    let last_event_id = to_i64(record.last_event_id)?;
    let trigger_event_id = record.trigger_event_id.map(to_i64).transpose()?;
    let path_json = serde_json::to_string(&record.path)?;
    let command_ids_json = serde_json::to_string(&record.command_ids)?;
    let previous: Option<i64> = transaction
        .query_row(
            "SELECT last_event_id FROM flow_runs
             WHERE site_id = ?1 AND flow_id = ?2 AND revision = ?3 AND run_id = ?4",
            params![record.site_id, record.flow_id, revision, record.run_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(previous) = previous {
        let previous = to_u64(previous)?;
        if record.last_event_id < previous {
            return Err(StorageError::FlowRunRegression {
                previous,
                incoming: record.last_event_id,
            });
        }
    }
    transaction.execute(
        "INSERT INTO flow_runs(
             site_id, flow_id, revision, run_id, state, last_event_id,
             trigger_event_id, started_at_ms, path_json, command_ids_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(site_id, flow_id, revision, run_id) DO UPDATE SET
             state = excluded.state,
             last_event_id = excluded.last_event_id,
             trigger_event_id = COALESCE(flow_runs.trigger_event_id, excluded.trigger_event_id),
             started_at_ms = MIN(flow_runs.started_at_ms, excluded.started_at_ms),
             path_json = excluded.path_json,
             command_ids_json = excluded.command_ids_json",
        params![
            record.site_id,
            record.flow_id,
            revision,
            record.run_id,
            record.state.as_str(),
            last_event_id,
            trigger_event_id,
            to_i64(record.started_at_ms)?,
            path_json,
            command_ids_json,
        ],
    )?;
    Ok(())
}

fn insert_outbox_if_command(
    transaction: &Transaction<'_>,
    site_id: &str,
    event: &SiteEvent,
) -> Result<(), StorageError> {
    if event.kind != SiteEventKind::Command {
        return Ok(());
    }
    let Message::Command(command) = decode(&event.topic, &event.payload)? else {
        return Err(StorageError::Protocol(
            iota_protocol::DecodeError::InvalidTopic(
                "command event did not decode as command".into(),
            ),
        ));
    };
    transaction.execute(
        "INSERT OR IGNORE INTO site_outbox(
             site_id, command_id, event_id, topic, payload, expires_at_ms,
             attempts, state, claimed_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 'pending', NULL)",
        params![
            site_id,
            command.command_id,
            to_i64(event.event_id)?,
            event.topic,
            event.payload,
            to_i64(command.expires_at_ms)?,
        ],
    )?;
    Ok(())
}

fn mark_outbox_sent_if_ack(
    transaction: &Transaction<'_>,
    site_id: &str,
    event: &SiteEvent,
) -> Result<(), StorageError> {
    if event.kind != SiteEventKind::Ack {
        return Ok(());
    }
    let Message::Ack(ack) = decode(&event.topic, &event.payload)? else {
        return Err(StorageError::Protocol(
            iota_protocol::DecodeError::InvalidTopic(
                "ack event did not decode as acknowledgement".into(),
            ),
        ));
    };
    transaction.execute(
        "UPDATE site_outbox SET state = 'sent', claimed_at_ms = NULL
         WHERE site_id = ?1 AND command_id = ?2",
        params![site_id, ack.command_id],
    )?;
    Ok(())
}

fn to_i64(value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| StorageError::IntegerRange)
}

fn to_u64(value: i64) -> Result<u64, rusqlite::Error> {
    u64::try_from(value).map_err(|_| rusqlite::Error::InvalidQuery)
}
