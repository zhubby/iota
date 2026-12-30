//! PostgreSQL/TimescaleDB foundation for the site storage migration.
//!
//! This module deliberately owns only the database connection and empty-schema
//! bootstrap. The existing SQLite adapter remains available to the compatibility
//! and recovery tools until each site-storage operation has been ported. A
//! runtime selecting this backend therefore gets an explicit, empty TimescaleDB
//! database and never silently opens the SQLite file.

use std::str::FromStr;

use postgres::{Client, NoTls};
use thiserror::Error;

/// Schema version for a newly initialized PostgreSQL site database.
pub const TIMESCALE_SCHEMA_VERSION: i64 = 1;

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
        let parsed = postgres::Config::from_str(&url)
            .map_err(|error| TimescaleDbError::InvalidUrl(error.to_string()))?;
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
        Self::initialize(&mut client)?;
        Ok(Self { client })
    }

    /// Returns a health snapshot after checking the extension and hypertable.
    pub fn health(&mut self) -> Result<TimescaleDbHealth, TimescaleDbError> {
        let extension = self
            .client
            .query_opt(
                "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'",
                &[],
            )?
            .ok_or(TimescaleDbError::ExtensionUnavailable)?;
        let versions = self.client.query("SELECT version FROM iota_schema", &[])?;
        if versions.len() != 1 {
            return Err(TimescaleDbError::InvalidSchema(
                "iota_schema must contain exactly one row".into(),
            ));
        }
        let schema_version = versions[0].get::<_, i64>(0);
        if schema_version != TIMESCALE_SCHEMA_VERSION {
            return Err(TimescaleDbError::UnsupportedSchema(schema_version));
        }
        let hypertable_names = [
            "site_events",
            "telemetry_samples",
            "alert_arrivals",
            "metric_journal",
        ];
        let hypertables = self.client.query_one(
            "SELECT COUNT(*) = 4
             FROM timescaledb_information.hypertables
             WHERE hypertable_schema = current_schema()
               AND hypertable_name = ANY($1)",
            &[&&hypertable_names[..]],
        )?;
        Ok(TimescaleDbHealth {
            server_version: self
                .client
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
                 received_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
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
                 site_id TEXT NOT NULL,
                 alert_key TEXT NOT NULL,
                 arrived_at TIMESTAMPTZ NOT NULL,
                 payload JSONB NOT NULL,
                 PRIMARY KEY(site_id, alert_key, arrived_at)
             );
             CREATE TABLE IF NOT EXISTS metric_journal (
                 site_id TEXT NOT NULL,
                 metric_id TEXT NOT NULL,
                 recorded_at TIMESTAMPTZ NOT NULL,
                 payload JSONB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS metric_journal_lookup
                 ON metric_journal(site_id, metric_id, recorded_at);
             SELECT create_hypertable('site_events', 'received_at', if_not_exists => TRUE);
             SELECT create_hypertable('telemetry_samples', 'observed_at', if_not_exists => TRUE);
             SELECT create_hypertable('alert_arrivals', 'arrived_at', if_not_exists => TRUE);
             SELECT create_hypertable('metric_journal', 'recorded_at', if_not_exists => TRUE);
             ",
        )?;
        let versions = transaction.query("SELECT version FROM iota_schema", &[])?;
        if versions.len() != 1 {
            return Err(TimescaleDbError::InvalidSchema(
                "iota_schema must contain exactly one row".into(),
            ));
        }
        let version: i64 = versions[0].get(0);
        if version != TIMESCALE_SCHEMA_VERSION {
            return Err(TimescaleDbError::UnsupportedSchema(version));
        }
        transaction.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{TIMESCALE_SCHEMA_VERSION, TimescaleDbConfig};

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
}
