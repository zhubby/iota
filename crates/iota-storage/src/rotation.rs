//! Site-local, fixed-duration shifts. All comparisons use the caller's clock.
use serde::{Deserialize, Serialize};

/// Full replacement of a site's ordered rotation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DutyScheduleChange {
    /// Last observed version, zero on first publication.
    pub expected_revision: u64,
    /// Suspend automation without disturbing existing assignments when false.
    pub enabled: bool,
    /// First instant of the first shift, in Unix milliseconds.
    pub starts_at_ms: u64,
    /// Fixed duration in whole seconds.
    pub shift_secs: u64,
    /// Distinct site-local actors in rotation order.
    pub members: Vec<String>,
    /// Idempotency key within the site's schedule history.
    pub request_id: String,
}

/// A committed schedule revision with its author and request key.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DutyScheduleEntry {
    /// Monotonic version.
    pub revision: u64,
    /// Publishing administrator.
    pub actor_id: String,
    /// Server publication time.
    pub recorded_at_ms: u64,
    /// Automation switch.
    pub enabled: bool,
    /// UTC rotation anchor.
    pub starts_at_ms: u64,
    /// Elapsed seconds per shift.
    pub shift_secs: u64,
    /// Ordered roster.
    pub members: Vec<String>,
    /// Site-local replay key.
    pub request_id: String,
}

/// Nominal and eligible holder for a half-open shift.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct DutyShift {
    /// Inclusive start.
    pub starts_at_ms: u64,
    /// Exclusive end.
    pub ends_at_ms: u64,
    /// Nominal roster member.
    pub scheduled_id: String,
    /// First eligible member starting at the nominal position.
    pub assignee_id: Option<String>,
}

/// Current schedule and coverage preview.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct DutySchedule {
    /// Zero until configured.
    pub revision: u64,
    /// Automatic assignment is enabled.
    pub enabled: bool,
    /// First shift anchor in Unix milliseconds.
    pub starts_at_ms: u64,
    /// Shift duration in seconds.
    pub shift_secs: u64,
    /// Published roster.
    pub members: Vec<String>,
    /// Coverage now, absent when stopped or before the first shift.
    pub current: Option<DutyShift>,
    /// Following shift, projected using credentials known at query time.
    pub next: Option<DutyShift>,
}

/// Newest published revisions first.
#[derive(Debug, Serialize)]
pub struct DutySchedulePage {
    /// Schedule revisions.
    pub items: Vec<DutyScheduleEntry>,
    /// Exclusive cursor.
    pub next_before_revision: Option<u64>,
}
