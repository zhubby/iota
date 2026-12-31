//! Side-effect-free capacity planning, fault drills and isolated restore validation.
//!
//! Recovery validates a captured event boundary and its flow cursors in memory.
//! Database backup, restoration and schema checks belong to the storage tooling.

use std::collections::BTreeSet;

use iota_protocol::parse_topic;
use iota_site::{PersistedSite, SiteHub};
use iota_storage::FlowCursor;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Operations document format, versioned independently of the TimescaleDB schema.
pub const OPS_SCHEMA_VERSION: u32 = 1;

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
