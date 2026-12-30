//! Operations planning, isolated recovery contracts and migration rehearsal.
//!
//! Planning and recovery validation remain side-effect free. The migration
//! rehearsal is the explicit exception. It opens the source database read-only
//! and writes only caller-provided isolated backup and rehearsal paths. It
//! never connects a transport or enables device commands.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use iota_protocol::parse_topic;
use iota_site::{PersistedSite, SiteHub};
use iota_storage::FlowCursor;
use rusqlite::{Connection, types::ValueRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// The current operations-contract schema version.
pub const OPS_SCHEMA_VERSION: u32 = 1;

/// A production-like SQLite migration rehearsal request.
///
/// The rehearsal always operates on an isolated copy of `source_path`. The
/// live source is opened read-only for the backup step and is never replaced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationRehearsal {
    /// Existing site database to copy into the rehearsal workspace.
    pub source_path: PathBuf,
    /// Isolated path where the migration is attempted.
    pub rehearsal_path: PathBuf,
    /// Isolated path where the pre-migration backup is written.
    pub backup_path: PathBuf,
    /// When true, the rehearsal introduces a schema conflict after the copy,
    /// verifies that migration fails, and restores the rehearsal database from
    /// the backup.
    pub inject_failure: bool,
}

/// Result of a migration rehearsal and its rollback check.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MigrationRehearsalReport {
    /// SHA-256 fingerprint of the source schema and rows.
    pub source_sha256: String,
    /// SHA-256 fingerprint of the backup schema and rows.
    pub backup_sha256: String,
    /// SHA-256 fingerprint after a successful migration or rollback.
    pub final_sha256: String,
    /// Whether the rehearsal completed the migration path.
    pub migrated: bool,
    /// Whether the failure-injected path restored the exact backup bytes.
    pub rolled_back: bool,
    /// Whether a migration failure was deliberately injected.
    pub failure_injected: bool,
    /// Schema version observed in the source snapshot.
    pub source_schema_version: u64,
    /// Schema version copied into the pre-migration backup.
    pub backup_schema_version: u64,
    /// Schema version observed after migration or rollback.
    pub final_schema_version: u64,
    /// Number of schema objects in the source snapshot.
    pub source_object_count: u64,
    /// Number of schema objects in the pre-migration backup.
    pub backup_object_count: u64,
    /// Number of schema objects after migration or rollback.
    pub final_object_count: u64,
    /// Number of data rows in the source snapshot.
    pub source_row_count: u64,
    /// Number of data rows in the pre-migration backup.
    pub backup_row_count: u64,
    /// Number of data rows after migration or rollback.
    pub final_row_count: u64,
}

/// Errors raised while rehearsing a SQLite migration.
#[derive(Debug, Error)]
pub enum MigrationRehearsalError {
    /// A filesystem operation failed.
    #[error("migration rehearsal filesystem operation failed: {0}")]
    Io(#[from] std::io::Error),
    /// A SQLite operation failed.
    #[error("migration rehearsal sqlite operation failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The storage adapter rejected the migration.
    #[error("migration rehearsal storage operation failed: {0}")]
    Storage(#[from] iota_storage::StorageError),
    /// The source and isolated paths must be distinct.
    #[error("migration rehearsal paths must be distinct")]
    SamePath,
    /// An output path already exists and must not be overwritten.
    #[error("migration rehearsal output path already exists: {0}")]
    ExistingTarget(PathBuf),
    /// The isolated path was not restored to the backup after failure.
    #[error("migration rollback did not restore the backup bytes")]
    RollbackMismatch,
    /// The injected failure did not cause the migration to fail.
    #[error("migration failure injection did not fail the migration")]
    FailureNotInjected,
}

impl MigrationRehearsal {
    /// Runs the isolated migration rehearsal and returns its evidence report.
    pub fn run(&self) -> Result<MigrationRehearsalReport, MigrationRehearsalError> {
        if let Some(parent) = self.rehearsal_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = self.backup_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let source_target = normalized_target(&self.source_path)?;
        if source_target == normalized_target(&self.rehearsal_path)?
            || source_target == normalized_target(&self.backup_path)?
            || normalized_target(&self.rehearsal_path)? == normalized_target(&self.backup_path)?
            || same_file_if_existing(&self.source_path, &self.rehearsal_path)?
            || same_file_if_existing(&self.source_path, &self.backup_path)?
            || same_file_if_existing(&self.rehearsal_path, &self.backup_path)?
        {
            return Err(MigrationRehearsalError::SamePath);
        }
        if target_exists(&self.rehearsal_path) {
            return Err(MigrationRehearsalError::ExistingTarget(
                self.rehearsal_path.clone(),
            ));
        }
        if target_exists(&self.backup_path) {
            return Err(MigrationRehearsalError::ExistingTarget(
                self.backup_path.clone(),
            ));
        }
        let source = Connection::open_with_flags(
            &self.source_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        // Hold one read transaction through the backup and source fingerprint
        // so both describe the same SQLite snapshot, including databases that
        // use a WAL journal.
        source.execute_batch("BEGIN DEFERRED")?;
        source.backup(rusqlite::MAIN_DB, &self.backup_path, None)?;
        let source_fingerprint = database_fingerprint_connection(&source)?;
        fs::copy(&self.backup_path, &self.rehearsal_path)?;
        let backup_fingerprint = database_fingerprint(&self.backup_path)?;
        if backup_fingerprint != source_fingerprint {
            return Err(MigrationRehearsalError::RollbackMismatch);
        }
        if self.inject_failure {
            // Replace one legacy table in the isolated copy with a view. The
            // real migration then fails when it tries to add a missing column
            // to that view. This exercises the same transaction and rollback
            // boundary as a production migration failure.
            let injected = Connection::open(&self.rehearsal_path)?;
            injected.execute_batch(
                "DROP TABLE flow_runs;
                 CREATE VIEW flow_runs AS SELECT 1 AS existing;",
            )?;
            drop(injected);
            if iota_storage::SqliteSiteStore::open(&self.rehearsal_path).is_ok() {
                return Err(MigrationRehearsalError::FailureNotInjected);
            }
            fs::copy(&self.backup_path, &self.rehearsal_path)?;
            if fs::read(&self.rehearsal_path)? != fs::read(&self.backup_path)? {
                return Err(MigrationRehearsalError::RollbackMismatch);
            }
            let final_fingerprint = database_fingerprint(&self.rehearsal_path)?;
            if final_fingerprint != backup_fingerprint {
                return Err(MigrationRehearsalError::RollbackMismatch);
            }
            return Ok(MigrationRehearsalReport {
                source_sha256: source_fingerprint.sha256.clone(),
                backup_sha256: backup_fingerprint.sha256.clone(),
                final_sha256: final_fingerprint.sha256.clone(),
                migrated: false,
                rolled_back: true,
                failure_injected: true,
                source_schema_version: source_fingerprint.schema_version,
                backup_schema_version: backup_fingerprint.schema_version,
                final_schema_version: final_fingerprint.schema_version,
                source_object_count: source_fingerprint.object_count,
                backup_object_count: backup_fingerprint.object_count,
                final_object_count: final_fingerprint.object_count,
                source_row_count: source_fingerprint.row_count,
                backup_row_count: backup_fingerprint.row_count,
                final_row_count: final_fingerprint.row_count,
            });
        }
        iota_storage::SqliteSiteStore::open(&self.rehearsal_path)?;
        let final_fingerprint = database_fingerprint(&self.rehearsal_path)?;
        Ok(MigrationRehearsalReport {
            source_sha256: source_fingerprint.sha256,
            backup_sha256: backup_fingerprint.sha256,
            final_sha256: final_fingerprint.sha256,
            migrated: true,
            rolled_back: false,
            failure_injected: false,
            source_schema_version: source_fingerprint.schema_version,
            backup_schema_version: backup_fingerprint.schema_version,
            final_schema_version: final_fingerprint.schema_version,
            source_object_count: source_fingerprint.object_count,
            backup_object_count: backup_fingerprint.object_count,
            final_object_count: final_fingerprint.object_count,
            source_row_count: source_fingerprint.row_count,
            backup_row_count: backup_fingerprint.row_count,
            final_row_count: final_fingerprint.row_count,
        })
    }
}

fn target_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn same_file_if_existing(left: &Path, right: &Path) -> Result<bool, MigrationRehearsalError> {
    if !left.exists() || !right.exists() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        let left = fs::metadata(left)?;
        let right = fs::metadata(right)?;
        Ok(left.dev() == right.dev() && left.ino() == right.ino())
    }
    #[cfg(windows)]
    {
        let left = fs::metadata(left)?;
        let right = fs::metadata(right)?;
        match (
            left.volume_serial_number(),
            left.file_index(),
            right.volume_serial_number(),
            right.file_index(),
        ) {
            (Some(left_volume), Some(left_index), Some(right_volume), Some(right_index)) => {
                Ok(left_volume == right_volume && left_index == right_index)
            }
            _ => Ok(false),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (left, right);
        Ok(false)
    }
}

fn normalized_target(path: &Path) -> Result<PathBuf, MigrationRehearsalError> {
    if path.exists() {
        return Ok(fs::canonicalize(path)?);
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("migration path has no file name"))?;
    Ok(parent.join(file_name))
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DatabaseFingerprint {
    sha256: String,
    schema_version: u64,
    object_count: u64,
    row_count: u64,
}

fn database_fingerprint(path: &Path) -> Result<DatabaseFingerprint, MigrationRehearsalError> {
    let connection = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    database_fingerprint_connection(&connection)
}

fn database_fingerprint_connection(
    connection: &Connection,
) -> Result<DatabaseFingerprint, MigrationRehearsalError> {
    let schema_version =
        connection.query_row("SELECT version FROM iota_schema LIMIT 1", [], |row| {
            row.get::<_, i64>(0)
        })?;
    let schema_version = u64::try_from(schema_version)
        .map_err(|_| std::io::Error::other("negative SQLite schema version"))?;
    let mut canonical = Vec::new();
    let mut object_count = 0_u64;
    let mut row_count = 0_u64;
    let mut objects = connection.prepare(
        "SELECT type, name, tbl_name, COALESCE(sql, '')
         FROM sqlite_master
         WHERE name NOT LIKE 'sqlite_%'
         ORDER BY type, name, tbl_name, sql",
    )?;
    let rows = objects.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;
    for row in rows {
        let (object_type, name, table_name, sql) = row?;
        object_count = object_count.saturating_add(1);
        append_field(&mut canonical, b"object");
        append_field(&mut canonical, object_type.as_bytes());
        append_field(&mut canonical, name.as_bytes());
        append_field(&mut canonical, table_name.as_bytes());
        append_field(&mut canonical, sql.as_bytes());
        if object_type != "table" {
            continue;
        }
        let quoted = quote_identifier(&name);
        let order_by = table_order_by(connection, &name)?;
        let query = if order_by.is_empty() {
            format!("SELECT * FROM {quoted}")
        } else {
            format!("SELECT * FROM {quoted} ORDER BY {order_by}")
        };
        let mut statement = connection.prepare(&query)?;
        let columns = statement.column_count();
        let mut data_rows = statement.query([])?;
        while let Some(data_row) = data_rows.next()? {
            row_count = row_count.saturating_add(1);
            append_field(&mut canonical, b"row");
            for index in 0..columns {
                append_value(&mut canonical, data_row.get_ref(index)?);
            }
        }
    }
    let digest = Sha256::digest(&canonical);
    Ok(DatabaseFingerprint {
        sha256: format!("sha256:{digest:x}"),
        schema_version,
        object_count,
        row_count,
    })
}

fn table_order_by(connection: &Connection, table: &str) -> Result<String, MigrationRehearsalError> {
    let mut statement = connection.prepare(&format!(
        "SELECT name FROM pragma_table_info({}) ORDER BY cid",
        quote_sql_string(table)
    ))?;
    let columns = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(columns
        .iter()
        .map(|column| quote_identifier(column))
        .collect::<Vec<_>>()
        .join(", "))
}

fn quote_sql_string(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn append_field(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u64).to_le_bytes());
    output.extend_from_slice(value);
}

fn append_value(output: &mut Vec<u8>, value: ValueRef<'_>) {
    match value {
        ValueRef::Null => append_field(output, b"null"),
        ValueRef::Integer(value) => {
            append_field(output, b"integer");
            append_field(output, &value.to_le_bytes());
        }
        ValueRef::Real(value) => {
            append_field(output, b"real");
            append_field(output, &value.to_bits().to_le_bytes());
        }
        ValueRef::Text(value) => {
            append_field(output, b"text");
            append_field(output, value);
        }
        ValueRef::Blob(value) => {
            append_field(output, b"blob");
            append_field(output, value);
        }
    }
}

/// A deterministic capacity-run definition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityPlan {
    /// Operations contract version.
    pub schema_version: u32,
    /// Stable plan identity.
    pub plan_id: String,
    /// Site authorization boundary.
    pub site_id: String,
    /// Number of simulated devices.
    pub device_count: u64,
    /// Complete report interval for each device.
    pub report_interval_ms: u64,
    /// Exact run duration. It must be divisible by the report interval.
    pub duration_ms: u64,
}

impl CapacityPlan {
    /// Validates the plan and returns the exact total reports expected.
    pub fn validate(&self) -> Result<u64, CapacityError> {
        if self.schema_version != OPS_SCHEMA_VERSION {
            return Err(CapacityError::SchemaVersion);
        }
        validate_id("plan_id", &self.plan_id)?;
        validate_id("site_id", &self.site_id)?;
        if self.device_count == 0 {
            return Err(CapacityError::ZeroField("device_count"));
        }
        if self.report_interval_ms == 0 {
            return Err(CapacityError::ZeroField("report_interval_ms"));
        }
        if self.duration_ms == 0 {
            return Err(CapacityError::ZeroField("duration_ms"));
        }
        if self.duration_ms % self.report_interval_ms != 0 {
            return Err(CapacityError::DurationNotDivisible);
        }
        let reports_per_device = self.duration_ms / self.report_interval_ms;
        self.device_count
            .checked_mul(reports_per_device)
            .ok_or(CapacityError::CountOverflow)
    }

    /// Returns the exact total report count after validation.
    pub fn expected_reports(&self) -> Result<u64, CapacityError> {
        self.validate()
    }
}

/// One fault injected into a capacity or recovery drill.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultKind {
    /// A duplicate report is presented to the ingress contract.
    DuplicateReport,
    /// An older report sequence is presented after a newer one.
    OutOfOrderReport,
    /// Input delivery is paused for a bounded interval.
    TransportPause,
    /// The site process is restarted and state is restored.
    ProcessRestart,
    /// The data volume reaches a low-watermark condition.
    DiskLowWatermark,
    /// Recovery is performed with external command delivery disabled.
    IsolatedRecovery,
}

/// One timestamped fault-drill step.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FaultStep {
    /// Virtual time at which this fault begins.
    pub at_ms: u64,
    /// Fault injected at that time.
    pub kind: FaultKind,
}

/// A deterministic fault-drill definition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FaultDrill {
    /// Operations contract version.
    pub schema_version: u32,
    /// Capacity plan this drill belongs to.
    pub plan_id: String,
    /// Ordered drill steps.
    pub steps: Vec<FaultStep>,
}

impl FaultDrill {
    /// Validates the drill against its capacity plan.
    pub fn validate_against(&self, plan: &CapacityPlan) -> Result<(), DrillError> {
        plan.validate().map_err(DrillError::Capacity)?;
        if self.schema_version != OPS_SCHEMA_VERSION {
            return Err(DrillError::SchemaVersion);
        }
        validate_id("plan_id", &self.plan_id).map_err(DrillError::Capacity)?;
        if self.plan_id != plan.plan_id {
            return Err(DrillError::PlanMismatch);
        }
        if self.steps.is_empty() {
            return Err(DrillError::EmptySteps);
        }
        let mut previous = None;
        for step in &self.steps {
            if step.at_ms > plan.duration_ms {
                return Err(DrillError::StepOutsidePlan(step.at_ms));
            }
            if previous.is_some_and(|previous| step.at_ms < previous) {
                return Err(DrillError::StepOrder);
            }
            previous = Some(step.at_ms);
        }
        if !self
            .steps
            .iter()
            .any(|step| step.kind == FaultKind::IsolatedRecovery)
        {
            return Err(DrillError::MissingIsolationStep);
        }
        Ok(())
    }
}

/// A metadata-only recovery bundle for an isolated restore rehearsal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryBundle {
    /// Operations contract version.
    pub schema_version: u32,
    /// Site authorization boundary.
    pub site_id: String,
    /// Capture time supplied by the caller.
    pub captured_at_ms: u64,
    /// Must remain true until an operator explicitly completes reconciliation.
    pub external_writes_blocked: bool,
    /// Versioned site event boundary.
    pub site: PersistedSite,
    /// Flow cursors captured with the site event boundary.
    pub cursors: Vec<FlowCursor>,
}

impl RecoveryBundle {
    /// Validates the bundle for an isolated restore rehearsal.
    ///
    /// This method only replays and checks in-memory values. It does not write
    /// a database, replace a live site, claim commands or enable transport.
    pub fn validate_for_isolated_restore(&self) -> Result<(), RecoveryError> {
        if self.schema_version != OPS_SCHEMA_VERSION {
            return Err(RecoveryError::SchemaVersion);
        }
        validate_id("site_id", &self.site_id).map_err(RecoveryError::InvalidId)?;
        if !self.external_writes_blocked {
            return Err(RecoveryError::ExternalWritesMustBeBlocked);
        }
        if self.site.version != iota_site::PERSISTED_SITE_VERSION {
            return Err(RecoveryError::Site(
                iota_site::SiteError::UnsupportedVersion(self.site.version),
            ));
        }
        for event in &self.site.events {
            let topic = parse_topic(&event.topic).map_err(RecoveryError::Protocol)?;
            if topic.site_id != self.site_id {
                return Err(RecoveryError::SiteMismatch);
            }
        }
        SiteHub::restore(self.site.clone()).map_err(RecoveryError::Site)?;
        let last_event_id = self.site.events.last().map_or(0, |event| event.event_id);
        let mut identities = BTreeSet::new();
        for cursor in &self.cursors {
            if cursor.site_id != self.site_id {
                return Err(RecoveryError::SiteMismatch);
            }
            if cursor.flow_id.is_empty() || cursor.run_id.is_empty() {
                return Err(RecoveryError::EmptyCursorIdentity);
            }
            if cursor.last_event_id > last_event_id {
                return Err(RecoveryError::CursorAhead {
                    cursor: cursor.last_event_id,
                    last_event: last_event_id,
                });
            }
            if !identities.insert((
                cursor.flow_id.clone(),
                cursor.revision,
                cursor.run_id.clone(),
            )) {
                return Err(RecoveryError::DuplicateCursor);
            }
        }
        Ok(())
    }
}

/// Errors from capacity plan validation.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum CapacityError {
    /// The schema is unsupported.
    #[error("unsupported operations schema version")]
    SchemaVersion,
    /// An identifier is empty or violates the stable ID grammar.
    #[error("invalid {field} identifier")]
    InvalidId {
        /// Field that violated the stable identifier grammar.
        field: &'static str,
    },
    /// A required numeric field is zero.
    #[error("{0} must be positive")]
    ZeroField(&'static str),
    /// The duration cannot produce an exact deterministic report count.
    #[error("duration must be divisible by report interval")]
    DurationNotDivisible,
    /// The report count does not fit in a u64.
    #[error("expected report count overflowed")]
    CountOverflow,
}

/// Errors from fault drill validation.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum DrillError {
    /// The capacity plan is invalid.
    #[error("capacity plan invalid: {0}")]
    Capacity(CapacityError),
    /// The schema is unsupported.
    #[error("unsupported operations schema version")]
    SchemaVersion,
    /// The drill references another plan.
    #[error("fault drill plan does not match capacity plan")]
    PlanMismatch,
    /// The drill has no steps.
    #[error("fault drill must contain at least one step")]
    EmptySteps,
    /// A step is outside the plan duration.
    #[error("fault step at {0} ms is outside the capacity plan")]
    StepOutsidePlan(u64),
    /// Steps are not in nondecreasing time order.
    #[error("fault steps must be in nondecreasing time order")]
    StepOrder,
    /// Isolation is required before restore.
    #[error("fault drill must include isolated recovery")]
    MissingIsolationStep,
}

/// Errors from isolated recovery bundle validation.
#[derive(Debug, Error, PartialEq)]
pub enum RecoveryError {
    /// The schema is unsupported.
    #[error("unsupported operations schema version")]
    SchemaVersion,
    /// An identifier is malformed.
    #[error("invalid identifier: {0:?}")]
    InvalidId(CapacityError),
    /// A live external write path was included in an isolated restore bundle.
    #[error("external writes must be blocked for isolated restore")]
    ExternalWritesMustBeBlocked,
    /// The persisted site boundary could not be restored.
    #[error("site restore failed: {0}")]
    Site(iota_site::SiteError),
    /// A protocol topic could not be parsed.
    #[error("invalid event topic: {0}")]
    Protocol(iota_protocol::DecodeError),
    /// An event or cursor belongs to another site.
    #[error("recovery bundle crosses site boundary")]
    SiteMismatch,
    /// A cursor identity is empty.
    #[error("flow cursor identity must not be empty")]
    EmptyCursorIdentity,
    /// A cursor points beyond the event boundary.
    #[error("cursor {cursor} is ahead of last event {last_event}")]
    CursorAhead {
        /// Cursor event boundary.
        cursor: u64,
        /// Last event available in the bundle.
        last_event: u64,
    },
    /// A cursor identity appears more than once.
    #[error("recovery bundle contains a duplicate flow cursor")]
    DuplicateCursor,
}

fn validate_id(field: &'static str, value: &str) -> Result<(), CapacityError> {
    let bytes = value.as_bytes();
    let valid_first = bytes.first().is_some_and(|byte| byte.is_ascii_lowercase());
    let valid_rest = bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
    });
    if bytes.is_empty() || bytes.len() > 48 || !valid_first || !valid_rest {
        return Err(CapacityError::InvalidId { field });
    }
    Ok(())
}
