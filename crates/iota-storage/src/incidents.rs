//! Site-local security incidents. Automatic recovery and human resolution are
//! separate facts, and a retried command never appends a second audit entry.

use serde::{Deserialize, Serialize};

use super::{AlertStatus, StorageError};

/// Current urgency, independent of automatic recovery and manual handling.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    /// Policy rejection or failed notification delivery.
    Warning,
    /// Authentication or archive failures, or an overdue warning.
    High,
    /// Dead letter, overdue high-severity incident or missed resolution deadline.
    Critical,
}

/// A security incident summary without operator notes or private destination details.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SecurityIncident {
    /// Stable database identifier. All lookups also require the site.
    pub id: u64,
    /// Authentication, notification, archive or rejected-policy event.
    pub kind: String,
    /// Authentication window's starting time, policy audit ID, or None for archives.
    pub reference: Option<u64>,
    /// Start of the originating window or first failed attempt.
    pub first_at_ms: u64,
    /// Time of the threshold crossing or first failure used for response metrics.
    pub opened_at_ms: u64,
    /// Latest observed failure.
    pub last_at_ms: u64,
    /// Window failure count or number of related failures.
    pub occurrences: u64,
    /// First successful automatic retry, if known.
    pub recovered_at_ms: Option<u64>,
    /// Current urgency after any escalations or dead-letter transition.
    pub severity: IncidentSeverity,
    /// Acknowledgement deadline fixed at incident creation.
    pub ack_due_at_ms: u64,
    /// Deadline missed before acknowledgement, even after later resolution.
    pub escalated_at_ms: Option<u64>,
    /// Resolution deadline fixed at the first acknowledgement.
    pub resolution_due_at_ms: Option<u64>,
    /// Deadline missed before resolution, even after later resolution.
    pub resolution_escalated_at_ms: Option<u64>,
    /// Latest manual state.
    pub status: AlertStatus,
    /// Latest human action revision. Zero until acknowledged.
    pub revision: u64,
    /// Last designated operator, retained as evidence after resolution.
    pub assignee_id: Option<String>,
    /// Independent assignment revision. Zero until the first assignment.
    pub assignment_revision: u64,
}

/// One page in descending incident creation order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IncidentPage {
    /// Matching incident summaries.
    pub items: Vec<SecurityIncident>,
    /// Exclusive pagination cursor if more results exist.
    pub next_before_id: Option<u64>,
}
pub(super) fn upper_bound(before: Option<u64>, limit: u16) -> Result<i64, StorageError> {
    if !(1..=200).contains(&limit) || before.is_some_and(|n| n == 0 || i64::try_from(n).is_err()) {
        return Err(StorageError::InvalidHealthAlertQuery);
    }
    Ok(before.map_or(i64::MAX, |n| (n - 1) as i64))
}
