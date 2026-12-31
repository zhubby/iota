//! PostgreSQL/TimescaleDB foundation for the site storage migration.
//!
//! Site startup may initialize the schema. Local maintenance tools only
//! validate an existing database and never run initialization SQL.

use std::str::FromStr;

use postgres::{Client, GenericClient, NoTls};
use thiserror::Error;

/// Schema version for a newly initialized PostgreSQL site database.
pub const TIMESCALE_SCHEMA_VERSION: i64 = 1;

/// Serializes idempotent schema bootstrap across site processes sharing one
/// database. The lock is held only while the preflight and DDL transaction run.
const BOOTSTRAP_LOCK_KEY: i64 = 0x_494f_5441_4253_5450;

/// Tables that form the empty PostgreSQL storage contract.  Keeping this list
/// next to the bootstrap SQL gives the readiness check a single, reviewable
/// manifest.  A backend is not ready when a future migration accidentally
/// leaves one of these objects out of a new database.
const REQUIRED_TABLES: &[&str] = &[
    "iota_schema",
    "site_events",
    "site_event_identity",
    "site_outbox",
    "flow_cursors",
    "flow_runs",
    "approval_audit",
    "approval_consumptions",
    "flow_drafts",
    "draft_discard_audit",
    "site_health_alerts",
    "flow_releases",
    "active_flows",
    "account_revisions",
    "account_token_deadlines",
    "http_sessions",
    "http_auth_history",
    "http_auth_limits",
    "agent_config_state",
    "agent_config_jobs",
    "http_auth_notifications",
    "notification_dead_letters",
    "notification_retries",
    "security_incidents",
    "security_incident_audit",
    "security_escalation_policy",
    "security_escalation_events",
    "security_incident_assignments",
    "security_duty_schedules",
    "security_handovers",
    "security_personal_notifications",
    "security_archive_status",
    "security_policy_audit",
    "site_health_alert_audit",
    "fleet_devices",
    "fleet_releases",
    "fleet_jobs",
    "fleet_history",
    "confirmed_devices",
    "live_flows",
    "live_writers",
    "control_audit",
    "metric_rules",
    "metric_journal",
    "alert_arrivals",
    "operation_audit",
    "operation_results",
    "telemetry_samples",
];

const REQUIRED_VIEWS: &[&str] = &["current_http_accounts", "valid_http_sessions"];

const REQUIRED_INDEXES: &[&str] = &[
    "site_events_lookup",
    "site_events_received",
    "site_outbox_pending",
    "site_health_by_time",
    "telemetry_samples_lookup",
    "metric_journal_lookup",
];

const REQUIRED_COLUMNS: &[(&str, &str)] = &[
    ("iota_schema", "version"),
    ("site_events", "site_id"),
    ("site_events", "event_id"),
    ("site_events", "received_at"),
    ("site_outbox", "command_id"),
    ("flow_cursors", "last_event_id"),
    ("flow_runs", "path_json"),
    ("site_health_alerts", "occurred_at_ms"),
    ("site_health_alerts", "received_at"),
    ("telemetry_samples", "observed_at"),
    ("telemetry_samples", "observed_at_ms"),
    ("alert_arrivals", "arrived_at"),
    ("alert_arrivals", "occurred"),
    ("alert_arrivals", "received"),
    ("metric_journal", "recorded_at"),
    ("metric_journal", "at_ms"),
    ("metric_journal", "body"),
    ("account_revisions", "token_hash"),
    ("http_sessions", "token_hash"),
    ("security_incidents", "ack_due_at_ms"),
    ("fleet_devices", "device"),
    ("operation_audit", "recorded_at_ms"),
];

const HYPERTABLE_COLUMNS: &[(&str, &str)] = &[
    ("site_events", "received_at"),
    ("telemetry_samples", "observed_at"),
    ("alert_arrivals", "arrived_at"),
    ("metric_journal", "recorded_at"),
];

/// A validated PostgreSQL connection target.
#[derive(Clone, Eq, PartialEq)]
pub struct TimescaleDbConfig {
    url: String,
}

impl std::fmt::Debug for TimescaleDbConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TimescaleDbConfig")
            .field("url", &redact_url(&self.url))
            .finish()
    }
}

fn redact_url(url: &str) -> String {
    if postgres::Config::from_str(url).is_err() {
        return "<invalid>".to_owned();
    }
    "<postgresql connection hidden>".to_owned()
}

impl TimescaleDbConfig {
    /// Validates and retains a PostgreSQL connection string.
    pub fn new(url: impl Into<String>) -> Result<Self, TimescaleDbError> {
        let url = url.into();
        if url.trim().is_empty() {
            return Err(TimescaleDbError::InvalidUrl("database URL is empty".into()));
        }
        let parsed = postgres::Config::from_str(&url).map_err(|_| {
            TimescaleDbError::InvalidUrl("invalid PostgreSQL connection string".into())
        })?;
        if parsed.get_hosts().is_empty() {
            return Err(TimescaleDbError::InvalidUrl(
                "database host is missing".into(),
            ));
        }
        Ok(Self { url })
    }

    /// Returns the connection string for the database client.
    ///
    /// Callers must treat this value as secret material because a URL may carry
    /// a password. The storage adapter never logs it.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }
}

/// A synchronous TimescaleDB connection used by process adapters.
pub struct TimescaleDbStore {
    client: Client,
}

impl std::fmt::Debug for TimescaleDbStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TimescaleDbStore")
            .field("backend", &"postgresql/timescaledb")
            .finish_non_exhaustive()
    }
}

/// A database health and schema read-back result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimescaleDbHealth {
    /// PostgreSQL server version string.
    pub server_version: String,
    /// Installed TimescaleDB extension version.
    pub timescaledb_version: String,
    /// Schema version recorded by IoTA.
    pub schema_version: i64,
    /// Whether all time-series hypertables exist.
    pub hypertables_ready: bool,
}

/// Errors from the PostgreSQL/TimescaleDB foundation.
#[derive(Debug, Error)]
pub enum TimescaleDbError {
    /// The supplied URL is not a valid PostgreSQL connection string.
    #[error("invalid TimescaleDB URL: {0}")]
    InvalidUrl(String),
    /// PostgreSQL rejected a connection or SQL operation.
    #[error("TimescaleDB operation failed: {0}")]
    Postgres(#[from] postgres::Error),
    /// The required TimescaleDB extension was not installed by the server.
    #[error("TimescaleDB extension is unavailable")]
    ExtensionUnavailable,
    /// The database was initialized with a schema version this binary cannot use.
    #[error("unsupported TimescaleDB schema version {0}")]
    UnsupportedSchema(i64),
    /// The database schema is structurally invalid.
    #[error("invalid TimescaleDB schema: {0}")]
    InvalidSchema(String),
}

impl TimescaleDbStore {
    /// Connects to an existing PostgreSQL/TimescaleDB server and initializes an
    /// empty IoTA schema. Existing application data is never imported.
    pub fn connect(config: &TimescaleDbConfig) -> Result<Self, TimescaleDbError> {
        let mut client = Client::connect(config.url(), NoTls)?;
        client.query_one("SELECT pg_advisory_lock($1)", &[&BOOTSTRAP_LOCK_KEY])?;
        let bootstrap = (|| {
            ensure_timescaledb_available(&mut client)?;
            preflight_schema(&mut client)?;
            Self::initialize(&mut client)
        })();
        let unlock = client.execute("SELECT pg_advisory_unlock($1)", &[&BOOTSTRAP_LOCK_KEY]);
        bootstrap?;
        unlock?;
        Ok(Self { client })
    }

    /// Open a maintenance connection without creating, repairing or migrating any objects.
    pub fn connect_existing(config: &TimescaleDbConfig) -> Result<Self, TimescaleDbError> {
        let mut client = Client::connect(config.url(), NoTls)?;
        Self::validate_existing(&mut client)?;
        Ok(Self { client })
    }

    /// Verify the selected schema using the caller's connection or read-only snapshot.
    pub fn validate_existing(client: &mut impl GenericClient) -> Result<(), TimescaleDbError> {
        if !Self::read_health(client)?.hypertables_ready {
            return Err(TimescaleDbError::InvalidSchema(
                "missing or incompatible hypertable dimensions".into(),
            ));
        }
        Ok(())
    }

    /// Transfers the initialized PostgreSQL client to a higher-level adapter.
    ///
    /// The caller owns the client after this method returns. No connection
    /// string or credential is copied into the adapter's diagnostics.
    pub fn into_client(self) -> Client {
        self.client
    }

    /// Returns a health snapshot after checking the extension and hypertable.
    pub fn health(&mut self) -> Result<TimescaleDbHealth, TimescaleDbError> {
        Self::read_health(&mut self.client)
    }

    fn read_health(client: &mut impl GenericClient) -> Result<TimescaleDbHealth, TimescaleDbError> {
        let extension = client
            .query_opt(
                "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'",
                &[],
            )?
            .ok_or(TimescaleDbError::ExtensionUnavailable)?;
        validate_schema(client)?;
        let schema_version = current_version(client)?;
        let hypertables = client.query_one(
            "SELECT COUNT(*) = $1
             FROM (
                 SELECT * FROM (VALUES
                     ('site_events'::text, 'received_at'::text),
                     ('telemetry_samples'::text, 'observed_at'::text),
                     ('alert_arrivals'::text, 'arrived_at'::text),
                     ('metric_journal'::text, 'recorded_at'::text)
                 ) AS expected(hypertable_name, column_name)
             ) expected
             JOIN timescaledb_information.hypertables h
               ON h.hypertable_schema = current_schema()
              AND h.hypertable_name = expected.hypertable_name
             JOIN timescaledb_information.dimensions d
               ON d.hypertable_schema = h.hypertable_schema
              AND d.hypertable_name = h.hypertable_name
              AND d.dimension_number = 1
              AND d.column_name = expected.column_name",
            &[&(HYPERTABLE_COLUMNS.len() as i64)],
        )?;
        Ok(TimescaleDbHealth {
            server_version: client
                .query_one("SELECT current_setting('server_version')", &[])?
                .get(0),
            timescaledb_version: extension.get(0),
            schema_version,
            hypertables_ready: hypertables.get(0),
        })
    }

    fn initialize(client: &mut Client) -> Result<(), TimescaleDbError> {
        let mut transaction = client.transaction()?;
        transaction.batch_execute(
            "CREATE EXTENSION IF NOT EXISTS timescaledb;
             CREATE TABLE IF NOT EXISTS iota_schema (
                 singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
                 version BIGINT NOT NULL CHECK (version > 0)
             );
             INSERT INTO iota_schema(singleton, version)
                 SELECT TRUE, 1
                 WHERE NOT EXISTS (SELECT 1 FROM iota_schema WHERE singleton);
             CREATE TABLE IF NOT EXISTS site_events (
                 site_id TEXT NOT NULL,
                 event_id BIGINT NOT NULL,
                 received_at_ms BIGINT NOT NULL CHECK (received_at_ms >= 0),
                 received_at TIMESTAMPTZ NOT NULL,
                 kind TEXT NOT NULL,
                 topic TEXT NOT NULL,
                 payload BYTEA NOT NULL,
                 PRIMARY KEY(site_id, event_id, received_at)
             );
             CREATE TABLE IF NOT EXISTS site_event_identity (
                 site_id TEXT NOT NULL,
                 event_id BIGINT NOT NULL,
                 PRIMARY KEY(site_id, event_id)
             );
             CREATE OR REPLACE FUNCTION iota_reserve_event_identity()
             RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 INSERT INTO site_event_identity(site_id, event_id)
                 VALUES (NEW.site_id, NEW.event_id)
                 ON CONFLICT DO NOTHING;
                 IF NOT FOUND THEN
                     RAISE EXCEPTION 'duplicate IoTA event identity (% , %)', NEW.site_id, NEW.event_id
                         USING ERRCODE = '23505';
                 END IF;
                 RETURN NEW;
             END;
             $$;
             DROP TRIGGER IF EXISTS site_events_reserve_identity ON site_events;
             CREATE TRIGGER site_events_reserve_identity
                 BEFORE INSERT ON site_events
                 FOR EACH ROW EXECUTE FUNCTION iota_reserve_event_identity();
             CREATE INDEX IF NOT EXISTS site_events_lookup
                 ON site_events(site_id, topic, received_at, event_id);
             CREATE TABLE IF NOT EXISTS site_outbox (
                 site_id TEXT NOT NULL,
                 command_id TEXT NOT NULL,
                 event_id BIGINT NOT NULL,
                 topic TEXT NOT NULL,
                 payload BYTEA NOT NULL,
                 expires_at_ms BIGINT NOT NULL,
                 attempts BIGINT NOT NULL DEFAULT 0,
                 state TEXT NOT NULL,
                 claimed_at_ms BIGINT,
                 PRIMARY KEY(site_id, command_id),
                 FOREIGN KEY(site_id, event_id)
                 REFERENCES site_event_identity(site_id, event_id)
             );
             CREATE TABLE IF NOT EXISTS flow_cursors (
                 site_id TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 revision BIGINT NOT NULL,
                 run_id TEXT NOT NULL,
                 last_event_id BIGINT NOT NULL,
                 state TEXT NOT NULL,
                 PRIMARY KEY(site_id, flow_id, revision, run_id)
             );
             CREATE TABLE IF NOT EXISTS flow_runs (
                 site_id TEXT NOT NULL,
                 flow_id TEXT NOT NULL,
                 revision BIGINT NOT NULL,
                 run_id TEXT NOT NULL,
                 state TEXT NOT NULL,
                 last_event_id BIGINT NOT NULL,
                 trigger_event_id BIGINT,
                 started_at_ms BIGINT NOT NULL,
                 path_json JSONB NOT NULL,
                 command_ids_json JSONB NOT NULL,
                 PRIMARY KEY(site_id, flow_id, revision, run_id)
             );
             CREATE TABLE IF NOT EXISTS site_health_alerts (
                 site_id TEXT NOT NULL,
                 agent_id TEXT NOT NULL,
                 code TEXT NOT NULL,
                 occurred_at_ms BIGINT NOT NULL,
                 received_at TIMESTAMPTZ NOT NULL,
                 PRIMARY KEY(site_id, agent_id, code, occurred_at_ms)
             );
             CREATE INDEX IF NOT EXISTS site_health_by_time
                 ON site_health_alerts(site_id, occurred_at_ms, agent_id, code);
             CREATE TABLE IF NOT EXISTS telemetry_samples (
                 site_id TEXT NOT NULL,
                 device_id TEXT NOT NULL,
                 point TEXT NOT NULL,
                 observed_at TIMESTAMPTZ NOT NULL,
                 observed_at_ms BIGINT NOT NULL CHECK (observed_at_ms >= 0),
                 value DOUBLE PRECISION,
                 payload JSONB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS telemetry_samples_lookup
                 ON telemetry_samples(site_id, device_id, point, observed_at);
             CREATE TABLE IF NOT EXISTS alert_arrivals (
                 site TEXT NOT NULL,
                 agent TEXT NOT NULL,
                 code TEXT NOT NULL,
                 occurred BIGINT NOT NULL CHECK (occurred >= 0),
                 received BIGINT NOT NULL CHECK (received >= 0),
                 arrived_at TIMESTAMPTZ NOT NULL,
                 payload JSONB NOT NULL,
                 PRIMARY KEY(site, agent, code, occurred, arrived_at)
             );
             CREATE TABLE IF NOT EXISTS metric_journal (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY,
                 site TEXT NOT NULL,
                 device TEXT NOT NULL,
                 at_ms BIGINT NOT NULL CHECK (at_ms >= 0),
                 body JSONB NOT NULL,
                 state TEXT NOT NULL,
                 destination TEXT,
                 attempts BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                 due BIGINT NOT NULL DEFAULT 0 CHECK (due >= 0),
                 recorded_at TIMESTAMPTZ NOT NULL,
                 PRIMARY KEY(id, recorded_at)
             );
             CREATE INDEX IF NOT EXISTS metric_journal_lookup
                 ON metric_journal(site, device, recorded_at);

             CREATE TABLE IF NOT EXISTS approval_audit (
                 site_id TEXT NOT NULL, audit_id BIGINT GENERATED BY DEFAULT AS IDENTITY,
                 approval_id TEXT NOT NULL, action TEXT NOT NULL, flow_id TEXT NOT NULL,
                 draft_id TEXT NOT NULL, base_revision BIGINT NOT NULL,
                 draft_revision BIGINT NOT NULL, flow_revision BIGINT NOT NULL,
                 flow_digest TEXT NOT NULL, device_binding_json JSONB NOT NULL,
                 simulation_input_set_id TEXT NOT NULL, simulation_report_id TEXT NOT NULL,
                 policy_version TEXT NOT NULL, approver_id TEXT NOT NULL, actor_id TEXT NOT NULL,
                 occurred_at_ms BIGINT NOT NULL, expires_at_ms BIGINT NOT NULL,
                 PRIMARY KEY(site_id, audit_id), UNIQUE(site_id, approval_id, action)
             );
             CREATE TABLE IF NOT EXISTS approval_consumptions (
                 site_id TEXT NOT NULL, approval_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                 revision BIGINT NOT NULL, consumed_at_ms BIGINT NOT NULL, consumed_by TEXT NOT NULL,
                 PRIMARY KEY(site_id, approval_id)
             );
             CREATE TABLE IF NOT EXISTS flow_drafts (
                 site_id TEXT NOT NULL, draft_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                 base_revision BIGINT NOT NULL, draft_revision BIGINT NOT NULL,
                 draft_json JSONB NOT NULL, owner_id TEXT NOT NULL,
                 created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL,
                 PRIMARY KEY(site_id, draft_id)
             );
             CREATE TABLE IF NOT EXISTS draft_discard_audit (
                 site_id TEXT NOT NULL, draft_id TEXT NOT NULL, owner_id TEXT NOT NULL,
                 actor_id TEXT NOT NULL, occurred_at_ms BIGINT NOT NULL,
                 PRIMARY KEY(site_id, draft_id)
             );
             CREATE TABLE IF NOT EXISTS flow_releases (
                 site_id TEXT NOT NULL, flow_id TEXT NOT NULL, revision BIGINT NOT NULL,
                 draft_id TEXT NOT NULL, base_revision BIGINT NOT NULL, flow_digest TEXT NOT NULL,
                 approval_id TEXT NOT NULL, flow_json JSONB NOT NULL, published_at_ms BIGINT NOT NULL,
                 published_by TEXT NOT NULL, PRIMARY KEY(site_id, flow_id, revision),
                 UNIQUE(site_id, approval_id)
             );
             CREATE TABLE IF NOT EXISTS active_flows (
                 site_id TEXT NOT NULL, flow_id TEXT NOT NULL, revision BIGINT NOT NULL,
                 draft_id TEXT NOT NULL, base_revision BIGINT NOT NULL, flow_digest TEXT NOT NULL,
                 approval_id TEXT NOT NULL, flow_json JSONB NOT NULL, published_at_ms BIGINT NOT NULL,
                 published_by TEXT NOT NULL, PRIMARY KEY(site_id, flow_id)
             );
             CREATE TABLE IF NOT EXISTS account_revisions (
                 site_id TEXT NOT NULL, actor_id TEXT NOT NULL, revision BIGINT NOT NULL CHECK(revision > 0),
                 roles_json JSONB NOT NULL, enabled BOOLEAN NOT NULL,
                 token_hash BYTEA CHECK(token_hash IS NULL OR octet_length(token_hash) = 32),
                 action TEXT NOT NULL, operator_id TEXT, recorded_at_ms BIGINT,
                 PRIMARY KEY(site_id, actor_id, revision)
             );
             CREATE TABLE IF NOT EXISTS account_token_deadlines (
                 site_id TEXT NOT NULL, token_hash BYTEA NOT NULL,
                 expires_at_ms BIGINT CHECK(expires_at_ms > 0), PRIMARY KEY(site_id, token_hash)
             );
             CREATE OR REPLACE VIEW current_http_accounts AS
             SELECT a.site_id, a.actor_id, a.roles_json, a.enabled, a.token_hash, a.revision,
                    d.expires_at_ms
             FROM account_revisions a
             LEFT JOIN account_token_deadlines d ON d.site_id=a.site_id AND d.token_hash=a.token_hash
             WHERE a.revision=(SELECT max(x.revision) FROM account_revisions x
                               WHERE x.site_id=a.site_id AND x.actor_id=a.actor_id);
             CREATE TABLE IF NOT EXISTS http_sessions (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site_id TEXT NOT NULL,
                 actor_id TEXT NOT NULL, parent_hash BYTEA NOT NULL CHECK(octet_length(parent_hash)=32),
                 token_hash BYTEA NOT NULL CHECK(octet_length(token_hash)=32),
                 created_at_ms BIGINT NOT NULL, expires_at_ms BIGINT NOT NULL,
                 revoked_at_ms BIGINT, UNIQUE(site_id, token_hash),
                 FOREIGN KEY(site_id, parent_hash) REFERENCES account_token_deadlines(site_id, token_hash)
             );
             CREATE OR REPLACE VIEW valid_http_sessions AS
             SELECT a.actor_id,a.roles_json,a.enabled,a.token_hash,a.revision,a.expires_at_ms,
                    s.id,s.created_at_ms,s.expires_at_ms AS session_end,s.site_id,
                    s.token_hash AS verifier
             FROM http_sessions s JOIN current_http_accounts a
               ON a.site_id=s.site_id AND a.actor_id=s.actor_id AND a.token_hash=s.parent_hash
             WHERE a.enabled AND s.revoked_at_ms IS NULL AND s.expires_at_ms<=a.expires_at_ms;
             CREATE TABLE IF NOT EXISTS http_auth_history (
                 site_id TEXT NOT NULL, first_at_ms BIGINT NOT NULL, last_at_ms BIGINT NOT NULL,
                 failures BIGINT NOT NULL, window_secs BIGINT NOT NULL,
                 alert_threshold BIGINT NOT NULL, sources_json JSONB NOT NULL,
                 other_failures BIGINT NOT NULL, PRIMARY KEY(site_id, first_at_ms)
             );
             CREATE TABLE IF NOT EXISTS http_auth_limits (
                 site_id TEXT NOT NULL, source TEXT NOT NULL, expires_at_ms BIGINT NOT NULL,
                 failures BIGINT NOT NULL, PRIMARY KEY(site_id, source)
             );
             CREATE TABLE IF NOT EXISTS agent_config_state (
                 site_id TEXT NOT NULL, device_id TEXT NOT NULL, agent_id TEXT NOT NULL,
                 report JSONB NOT NULL, received_at_ms BIGINT NOT NULL,
                 PRIMARY KEY(site_id, device_id, agent_id)
             );
             CREATE TABLE IF NOT EXISTS agent_config_jobs (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site_id TEXT NOT NULL,
                 device_id TEXT NOT NULL, agent_id TEXT NOT NULL, actor_id TEXT NOT NULL,
                 request_id TEXT NOT NULL, change_json JSONB NOT NULL, expected JSONB NOT NULL,
                 created_at_ms BIGINT NOT NULL, expires_at_ms BIGINT NOT NULL, boot_id BIGINT NOT NULL,
                 status TEXT NOT NULL DEFAULT 'pending', attempts BIGINT NOT NULL DEFAULT 0,
                 next_at_ms BIGINT NOT NULL, finished_at_ms BIGINT, readback JSONB,
                 UNIQUE(site_id, request_id)
             );
             CREATE UNIQUE INDEX IF NOT EXISTS agent_config_one_pending
                 ON agent_config_jobs(site_id, device_id, agent_id) WHERE status='pending';
             CREATE TABLE IF NOT EXISTS security_incidents (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY, site_id TEXT NOT NULL,
                 kind TEXT NOT NULL, reference BIGINT, first_at_ms BIGINT NOT NULL,
                 opened_at_ms BIGINT NOT NULL DEFAULT 0, last_at_ms BIGINT NOT NULL,
                 occurrences BIGINT NOT NULL, recovered_at_ms BIGINT, severity TEXT NOT NULL DEFAULT 'warning',
                 ack_due_at_ms BIGINT NOT NULL DEFAULT 0, escalated_at_ms BIGINT,
                 resolution_secs BIGINT NOT NULL DEFAULT 3600, resolution_due_at_ms BIGINT,
                 resolution_escalated_at_ms BIGINT, next_escalation_at_ms BIGINT,
                 PRIMARY KEY(site_id, id), UNIQUE(site_id, kind, reference)
             );
             CREATE TABLE IF NOT EXISTS security_incident_audit (
                 site_id TEXT NOT NULL, incident_id BIGINT NOT NULL, revision BIGINT NOT NULL,
                 action TEXT NOT NULL, actor_id TEXT NOT NULL, recorded_at_ms BIGINT NOT NULL,
                 request_id TEXT NOT NULL, note TEXT NOT NULL,
                 PRIMARY KEY(site_id, incident_id, revision), UNIQUE(site_id, request_id),
                 FOREIGN KEY(site_id, incident_id) REFERENCES security_incidents(site_id, id)
             );
             CREATE TABLE IF NOT EXISTS security_escalation_policy (
                 site_id TEXT PRIMARY KEY, high_ack_secs BIGINT NOT NULL,
                 warning_ack_secs BIGINT NOT NULL, resolution_secs BIGINT NOT NULL,
                 destination TEXT, enabled_at_ms BIGINT
             );
             CREATE TABLE IF NOT EXISTS security_escalation_events (
                 site_id TEXT NOT NULL, incident_id BIGINT NOT NULL, stage TEXT NOT NULL,
                 deadline_ms BIGINT NOT NULL, severity TEXT NOT NULL, delivered_at_ms BIGINT,
                 PRIMARY KEY(site_id, incident_id, stage),
                 FOREIGN KEY(site_id, incident_id) REFERENCES security_incidents(site_id, id)
             );
             CREATE TABLE IF NOT EXISTS security_incident_assignments (
                 site_id TEXT NOT NULL, incident_id BIGINT NOT NULL, revision BIGINT NOT NULL,
                 actor_id TEXT NOT NULL, assignee_id TEXT, recorded_at_ms BIGINT NOT NULL,
                 request_id TEXT NOT NULL, reason TEXT NOT NULL DEFAULT 'manual',
                 schedule_revision BIGINT, shift_start_ms BIGINT,
                 PRIMARY KEY(site_id, incident_id, revision), UNIQUE(site_id, request_id),
                 FOREIGN KEY(site_id, incident_id) REFERENCES security_incidents(site_id, id)
             );
             CREATE TABLE IF NOT EXISTS security_duty_schedules (
                 site_id TEXT NOT NULL, revision BIGINT NOT NULL, actor_id TEXT NOT NULL,
                 recorded_at_ms BIGINT NOT NULL, enabled BOOLEAN NOT NULL, starts_at_ms BIGINT NOT NULL,
                 shift_secs BIGINT NOT NULL, members_json JSONB NOT NULL, request_id TEXT NOT NULL,
                 PRIMARY KEY(site_id, revision), UNIQUE(site_id, request_id)
             );
             CREATE TABLE IF NOT EXISTS security_handovers (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site_id TEXT NOT NULL,
                 incident_id BIGINT NOT NULL, revision BIGINT NOT NULL,
                 UNIQUE(site_id, incident_id, revision)
             );
             CREATE TABLE IF NOT EXISTS security_personal_notifications (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site_id TEXT NOT NULL,
                 actor_id TEXT NOT NULL, incident_id BIGINT NOT NULL, revision BIGINT NOT NULL,
                 kind TEXT NOT NULL, recorded_at_ms BIGINT NOT NULL, read_at_ms BIGINT,
                 UNIQUE(site_id, incident_id, revision, kind)
             );
             CREATE TABLE IF NOT EXISTS notification_dead_letters (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site_id TEXT NOT NULL,
                 incident_id BIGINT NOT NULL, first_at_ms BIGINT NOT NULL, triggered_at_ms BIGINT NOT NULL,
                 dead_at_ms BIGINT NOT NULL, attempts BIGINT NOT NULL, reason TEXT NOT NULL,
                 escalation_stage TEXT, UNIQUE(site_id, id),
                 FOREIGN KEY(site_id, incident_id) REFERENCES security_incidents(site_id, id)
             );
             CREATE TABLE IF NOT EXISTS notification_retries (
                 site_id TEXT NOT NULL, dead_letter_id BIGINT NOT NULL, actor_id TEXT NOT NULL,
                 recorded_at_ms BIGINT NOT NULL, request_id TEXT NOT NULL,
                 PRIMARY KEY(site_id, dead_letter_id), UNIQUE(site_id, request_id)
             );
             CREATE TABLE IF NOT EXISTS http_auth_notifications (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site_id TEXT NOT NULL,
                 first_at_ms BIGINT NOT NULL, destination TEXT NOT NULL, triggered_at_ms BIGINT NOT NULL,
                 due_at_ms BIGINT NOT NULL, attempts BIGINT NOT NULL DEFAULT 0,
                 leased BOOLEAN NOT NULL DEFAULT FALSE, dead_letter_id BIGINT,
                 round_start BIGINT NOT NULL DEFAULT 0, final_lease BOOLEAN NOT NULL DEFAULT FALSE,
                 incident_id BIGINT, escalation_stage TEXT, auth_start BIGINT,
                 UNIQUE(site_id, incident_id, escalation_stage)
             );
             -- Earlier v1 queues used the opening time as the identity for
             -- every job. Both escalation stages share that time. Preserve
             -- pending deliveries and their leases while correcting the key.
             DO $queue$
             BEGIN
                 IF EXISTS (SELECT 1 FROM pg_constraint
                     WHERE conrelid='http_auth_notifications'::regclass
                       AND conname='http_auth_notifications_site_id_first_at_ms_key') THEN
                     ALTER TABLE http_auth_notifications
                         DROP CONSTRAINT http_auth_notifications_site_id_first_at_ms_key;
                     UPDATE http_auth_notifications SET auth_start=first_at_ms, incident_id=NULL
                         WHERE escalation_stage IS NULL;
                 END IF;
             END $queue$;
             CREATE UNIQUE INDEX IF NOT EXISTS auth_notifications_window
                 ON http_auth_notifications(site_id, auth_start);
             CREATE TABLE IF NOT EXISTS security_archive_status (
                 site_id TEXT PRIMARY KEY, last_success_at_ms BIGINT, last_failure_at_ms BIGINT,
                 consecutive_failures BIGINT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS security_policy_audit (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site_id TEXT NOT NULL,
                 recorded_at_ms BIGINT NOT NULL, source TEXT NOT NULL, revision BIGINT NOT NULL,
                 reason TEXT, before_json JSONB, after_json JSONB, changed_json JSONB NOT NULL,
                 fingerprints JSONB
             );
             CREATE TABLE IF NOT EXISTS site_health_alert_audit (
                 site_id TEXT NOT NULL, agent_id TEXT NOT NULL, code TEXT NOT NULL,
                 occurred_at_ms BIGINT NOT NULL, revision BIGINT NOT NULL, action TEXT NOT NULL,
                 actor_id TEXT NOT NULL, recorded_at_ms BIGINT NOT NULL,
                 request_id TEXT NOT NULL, note TEXT NOT NULL,
                 PRIMARY KEY(site_id, agent_id, code, occurred_at_ms, revision),
                 UNIQUE(site_id, request_id),
                 FOREIGN KEY(site_id, agent_id, code, occurred_at_ms)
                     REFERENCES site_health_alerts(site_id, agent_id, code, occurred_at_ms)
             );
             CREATE TABLE IF NOT EXISTS fleet_devices (
                 site TEXT NOT NULL, device TEXT NOT NULL, cohort TEXT NOT NULL, arch TEXT NOT NULL,
                 state TEXT NOT NULL, code_hash BYTEA, code_until BIGINT, pubkey TEXT,
                 cert_until BIGINT, serial TEXT, last_seen BIGINT, seq BIGINT NOT NULL DEFAULT 0,
                 installed TEXT, PRIMARY KEY(site, device)
             );
             CREATE TABLE IF NOT EXISTS fleet_releases (
                 site TEXT NOT NULL, version TEXT NOT NULL, arch TEXT NOT NULL, sha256 TEXT NOT NULL,
                 signature TEXT NOT NULL, payload TEXT NOT NULL, published BIGINT NOT NULL,
                 PRIMARY KEY(site, version, arch)
             );
             CREATE TABLE IF NOT EXISTS fleet_jobs (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site TEXT NOT NULL, device TEXT NOT NULL, cohort TEXT NOT NULL,
                 arch TEXT NOT NULL, version TEXT NOT NULL, stage TEXT NOT NULL, changed BIGINT NOT NULL,
                 UNIQUE(site, device, version)
             );
             CREATE TABLE IF NOT EXISTS fleet_history (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site TEXT NOT NULL, device TEXT NOT NULL,
                 action TEXT NOT NULL, detail TEXT NOT NULL, at_ms BIGINT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS confirmed_devices (
                 site_id TEXT NOT NULL, device_id TEXT NOT NULL, revision BIGINT NOT NULL,
                 PRIMARY KEY(site_id, device_id)
             );
             CREATE TABLE IF NOT EXISTS live_flows (
                 site_id TEXT NOT NULL, flow_id TEXT NOT NULL, revision BIGINT NOT NULL,
                 paused BOOLEAN NOT NULL, since_event_id BIGINT NOT NULL, generation BIGINT NOT NULL,
                 catalog_digest TEXT NOT NULL, PRIMARY KEY(site_id, flow_id),
                 FOREIGN KEY(site_id, flow_id, revision) REFERENCES flow_releases(site_id, flow_id, revision)
             );
             CREATE TABLE IF NOT EXISTS live_writers (
                 site_id TEXT NOT NULL, point TEXT NOT NULL, flow_id TEXT NOT NULL,
                 PRIMARY KEY(site_id, point)
             );
             CREATE TABLE IF NOT EXISTS control_audit (
                 site_id TEXT NOT NULL, subject TEXT NOT NULL, revision BIGINT NOT NULL,
                 action TEXT NOT NULL, actor TEXT NOT NULL, at_ms BIGINT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS metric_rules (
                 site TEXT NOT NULL, id TEXT NOT NULL, device TEXT NOT NULL, spec JSONB NOT NULL,
                 active BOOLEAN NOT NULL DEFAULT FALSE, last_seen BIGINT NOT NULL,
                 PRIMARY KEY(site, id)
             );
             CREATE TABLE IF NOT EXISTS operation_audit (
                 id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, site_id TEXT NOT NULL,
                 actor_id TEXT NOT NULL, roles_json JSONB NOT NULL, action TEXT NOT NULL,
                 resource TEXT NOT NULL, recorded_at_ms BIGINT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS operation_results (
                 id BIGINT PRIMARY KEY REFERENCES operation_audit(id),
                 status_code INTEGER NOT NULL, target TEXT
             );
             CREATE INDEX IF NOT EXISTS site_events_received
                 ON site_events(site_id, received_at_ms, event_id);
             CREATE INDEX IF NOT EXISTS site_outbox_pending
                 ON site_outbox(site_id, state, expires_at_ms, event_id);
             CREATE INDEX IF NOT EXISTS http_sessions_owner
                 ON http_sessions(site_id, actor_id, expires_at_ms) WHERE revoked_at_ms IS NULL;
             CREATE INDEX IF NOT EXISTS http_auth_expiry ON http_auth_limits(site_id, expires_at_ms);
             CREATE INDEX IF NOT EXISTS security_policy_site ON security_policy_audit(site_id, id);
             CREATE INDEX IF NOT EXISTS incidents_opened ON security_incidents(site_id, opened_at_ms);
             CREATE UNIQUE INDEX IF NOT EXISTS one_archive_outage
                 ON security_incidents(site_id)
                 WHERE kind = 'archive_failure' AND recovered_at_ms IS NULL;
             CREATE INDEX IF NOT EXISTS handover_history ON security_handovers(site_id, id);
             CREATE INDEX IF NOT EXISTS inbox_by_owner ON security_personal_notifications(site_id, actor_id, id);
             CREATE INDEX IF NOT EXISTS inbox_unread ON security_personal_notifications(site_id, actor_id, id)
                 WHERE read_at_ms IS NULL;
             CREATE INDEX IF NOT EXISTS fleet_inflight ON fleet_jobs(site, device) WHERE stage IN ('pending','installing');
             CREATE UNIQUE INDEX IF NOT EXISTS fleet_inflight_unique ON fleet_jobs(site, device) WHERE stage IN ('pending','installing');
             CREATE INDEX IF NOT EXISTS metric_by_device ON metric_rules(site, device);
             CREATE INDEX IF NOT EXISTS operation_site ON operation_audit(site_id, id);
             CREATE INDEX IF NOT EXISTS operation_actor ON operation_audit(site_id, actor_id, id);
             SELECT create_hypertable('site_events', 'received_at', if_not_exists => TRUE);
             SELECT create_hypertable('telemetry_samples', 'observed_at', if_not_exists => TRUE);
             SELECT create_hypertable('alert_arrivals', 'arrived_at', if_not_exists => TRUE);
             SELECT create_hypertable('metric_journal', 'recorded_at', if_not_exists => TRUE);
             ",
        )?;
        transaction.batch_execute(include_str!("audit_guards.sql"))?;
        current_version(&mut transaction)?;
        validate_schema(&mut transaction)?;
        transaction.commit()?;
        Ok(())
    }
}

/// Validate the schema object manifest after bootstrap and on every readiness
/// probe. `CREATE TABLE IF NOT EXISTS` cannot repair a table created with an
/// incompatible shape, so this check fails closed instead of letting a partial
/// migration run with ambiguous semantics.
fn validate_schema(client: &mut impl GenericClient) -> Result<(), TimescaleDbError> {
    let rows = client.query(
        "SELECT table_name FROM information_schema.tables
         WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
        &[],
    )?;
    let present: std::collections::HashSet<String> = rows
        .iter()
        .map(|row| row.get::<_, String>(0))
        .filter(|name| REQUIRED_TABLES.contains(&name.as_str()))
        .collect();
    let missing: Vec<&str> = REQUIRED_TABLES
        .iter()
        .copied()
        .filter(|name| !present.contains(*name))
        .collect();
    if !missing.is_empty() {
        return Err(TimescaleDbError::InvalidSchema(format!(
            "missing required table(s): {}",
            missing.join(", ")
        )));
    }
    let views = client.query(
        "SELECT table_name FROM information_schema.views
         WHERE table_schema = current_schema()",
        &[],
    )?;
    let missing_views: Vec<&str> = REQUIRED_VIEWS
        .iter()
        .copied()
        .filter(|name| !views.iter().any(|row| row.get::<_, String>(0) == *name))
        .collect();
    if !missing_views.is_empty() {
        return Err(TimescaleDbError::InvalidSchema(format!(
            "missing required view(s): {}",
            missing_views.join(", ")
        )));
    }
    let columns = client.query(
        "SELECT table_name, column_name FROM information_schema.columns
         WHERE table_schema = current_schema()",
        &[],
    )?;
    let missing_columns: Vec<String> = REQUIRED_COLUMNS
        .iter()
        .filter(|(table, column)| {
            !columns
                .iter()
                .any(|row| row.get::<_, String>(0) == *table && row.get::<_, String>(1) == *column)
        })
        .map(|(table, column)| format!("{table}.{column}"))
        .collect();
    if !missing_columns.is_empty() {
        return Err(TimescaleDbError::InvalidSchema(format!(
            "missing required column(s): {}",
            missing_columns.join(", ")
        )));
    }
    let indexes = client.query(
        "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()",
        &[],
    )?;
    let missing_indexes: Vec<&str> = REQUIRED_INDEXES
        .iter()
        .copied()
        .filter(|name| !indexes.iter().any(|row| row.get::<_, String>(0) == *name))
        .collect();
    if !missing_indexes.is_empty() {
        return Err(TimescaleDbError::InvalidSchema(format!(
            "missing required index(es): {}",
            missing_indexes.join(", ")
        )));
    }
    Ok(())
}

/// Check prerequisites before opening the bootstrap transaction. This keeps a
/// future or malformed database from being changed while it is being rejected.
fn ensure_timescaledb_available(client: &mut impl GenericClient) -> Result<(), TimescaleDbError> {
    let available: Option<String> = client
        .query_opt(
            "SELECT name FROM pg_available_extensions WHERE name = 'timescaledb'",
            &[],
        )?
        .map(|row| row.get(0));
    if available.is_none() {
        return Err(TimescaleDbError::ExtensionUnavailable);
    }
    Ok(())
}

/// Reject an existing incompatible schema before any application DDL runs.
fn preflight_schema(client: &mut impl GenericClient) -> Result<(), TimescaleDbError> {
    let exists: bool = client
        .query_one(
            "SELECT EXISTS(
             SELECT 1 FROM information_schema.tables
             WHERE table_schema = current_schema()
               AND table_name = 'iota_schema'
               AND table_type = 'BASE TABLE'
         )",
            &[],
        )?
        .get(0);
    if !exists {
        return Ok(());
    }
    current_version(client)?;
    Ok(())
}

pub(super) fn current_version(client: &mut impl GenericClient) -> Result<i64, TimescaleDbError> {
    let rows = client.query("SELECT singleton, version FROM iota_schema", &[])?;
    if rows.len() != 1 || !rows[0].try_get::<_, bool>(0)? {
        return Err(TimescaleDbError::InvalidSchema(
            "iota_schema must contain exactly one singleton row".into(),
        ));
    }
    let version = rows[0].try_get::<_, i64>(1)?;
    if version != TIMESCALE_SCHEMA_VERSION {
        return Err(TimescaleDbError::UnsupportedSchema(version));
    }
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::{
        REQUIRED_COLUMNS, REQUIRED_TABLES, REQUIRED_VIEWS, TIMESCALE_SCHEMA_VERSION,
        TimescaleDbConfig,
    };

    #[test]
    fn config_rejects_empty_url() {
        assert!(TimescaleDbConfig::new(" ").is_err());
    }

    #[test]
    fn config_accepts_postgres_url_without_logging_credentials() {
        let config = TimescaleDbConfig::new("postgresql://iota:secret@db:5432/iota").unwrap();
        assert_eq!(config.url(), "postgresql://iota:secret@db:5432/iota");
        assert_eq!(TIMESCALE_SCHEMA_VERSION, 1);
        assert!(!format!("{config:?}").contains("secret"));
    }

    #[test]
    fn schema_manifest_is_unique_and_covers_time_columns() {
        let mut tables = REQUIRED_TABLES.to_vec();
        tables.sort_unstable();
        assert!(tables.windows(2).all(|pair| pair[0] != pair[1]));
        assert!(REQUIRED_VIEWS.contains(&"current_http_accounts"));
        assert!(REQUIRED_COLUMNS.contains(&("site_events", "received_at")));
        assert!(REQUIRED_COLUMNS.contains(&("metric_journal", "recorded_at")));
    }
}
