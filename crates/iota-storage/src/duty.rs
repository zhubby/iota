//! Assignment history is independent of incident handling. Reassigning an
//! incident never acknowledges it, grants authority or resets its deadlines.

use serde::{Deserialize, Serialize};

use super::{AccountRecord, AlertStatus, IncidentSeverity};

/// Selector evaluated against the most recent assignment.
#[derive(Clone, Copy, Debug)]
pub enum AssignmentFilter<'a> {
    /// Include incidents assigned to this actor.
    AssignedTo(&'a str),
    /// Include incidents without an assignee, including explicit releases.
    Unassigned,
}

/// All conditions are applied before limiting the page size.
pub struct IncidentQuery<'a> {
    /// Latest manual handling state.
    pub status: Option<AlertStatus>,
    /// Current incident severity.
    pub severity: Option<IncidentSeverity>,
    /// Whether a missed human deadline has been recorded.
    pub escalated: Option<bool>,
    /// Current assignment scope.
    pub assignment: Option<AssignmentFilter<'a>>,
    /// Exclusive incident ID cursor.
    pub before_id: Option<u64>,
    /// Requested page size.
    pub limit: u16,
}

/// Assignment command. An explicit null releases the current assignment.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentChange {
    /// Managed operator to assign, or null to release.
    #[serde(deserialize_with = "Option::deserialize")]
    pub assignee_id: Option<String>,
    /// Expected latest assignment revision, independent of handling revision.
    pub expected_revision: u64,
    /// Idempotency key scoped to this site's assignment commands.
    pub request_id: String,
}

/// Immutable evidence for one assignment, handoff or release.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentEntry {
    /// Monotonic revision within this incident, starting at one.
    pub revision: u64,
    /// Authenticated operator who changed the assignment.
    pub actor_id: String,
    /// Assigned operator, or null after release.
    #[serde(deserialize_with = "Option::deserialize")]
    pub assignee_id: Option<String>,
    /// Time of the original commit, in Unix milliseconds.
    pub recorded_at_ms: u64,
    /// Idempotency key chosen by the caller.
    pub request_id: String,
}

/// Latest changes first, independent of clock adjustments.
#[derive(Debug, Serialize)]
pub struct AssignmentPage {
    /// Assignment history for one incident.
    pub items: Vec<AssignmentEntry>,
    /// Exclusive cursor or None for the final page.
    pub next_before_revision: Option<u64>,
}

/// Site-local incident timings grouped by opening time.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct IncidentStats {
    /// All incidents opened in the query interval.
    pub total: u64,
    /// Awaiting acknowledgement.
    pub open: u64,
    /// Acknowledged but unresolved.
    pub acknowledged: u64,
    /// Resolved by an operator.
    pub resolved: u64,
    /// Unresolved incidents with no current assignment.
    pub unassigned: u64,
    /// Missed acknowledgement deadlines, including past misses.
    pub ack_overdue: u64,
    /// Missed resolution deadlines, including past misses.
    pub resolution_overdue: u64,
    /// Mean opening-to-acknowledgement time across completed acknowledgements.
    pub avg_ack_ms: Option<u64>,
    /// Mean acknowledgement-to-resolution time across completed resolutions.
    pub avg_resolution_ms: Option<u64>,
}

pub(super) fn eligible(account: &AccountRecord, now_ms: u64) -> bool {
    let has = |name: &str| account.roles.iter().any(|role| role == name);
    account.active_at(now_ms) && (has("admin") || has("auditor") && has("operator"))
}
