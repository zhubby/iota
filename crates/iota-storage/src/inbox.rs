//! Assignment evidence and private, site-local notifications. No external recipients.
use serde::Serialize;

/// Immutable assignment evidence with the previous and next responsible accounts.
#[derive(Debug, Serialize, Eq, PartialEq)]
pub struct Handover {
    /// Site history cursor.
    pub id: u64,
    /// Source incident.
    pub incident_id: u64,
    /// Incident assignment revision.
    pub revision: u64,
    /// Trusted human or system origin.
    pub actor_id: String,
    /// Prior holder.
    pub previous_assignee_id: Option<String>,
    /// New holder, absent for a release.
    pub assignee_id: Option<String>,
    /// Manual, automatic, rotation, or unavailable.
    pub reason: String,
    /// Roster revision used by the scheduler.
    pub schedule_revision: Option<u64>,
    /// Inclusive shift boundary for automatic assignments.
    pub shift_start_ms: Option<u64>,
    /// Commit time.
    pub recorded_at_ms: u64,
    /// Original request or system action identifier.
    pub request_id: String,
}

/// One page of handovers, latest first.
#[derive(Debug, Serialize)]
pub struct HandoverPage {
    /// Matching actions.
    pub items: Vec<Handover>,
    /// Exclusive cursor.
    pub next_before_id: Option<u64>,
}

/// Private notification metadata, excluding all other accounts and incident notes.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PersonalNotification {
    /// Message identifier.
    pub id: u64,
    /// Relevant incident.
    pub incident_id: u64,
    /// Assigned, handed off, acknowledgement overdue, or resolution overdue.
    pub kind: String,
    /// Handoff time or original missed deadline.
    pub recorded_at_ms: u64,
    /// First successful read acknowledgement.
    pub read_at_ms: Option<u64>,
}

/// A consistent view of the authenticated actor's messages.
#[derive(Debug, Serialize)]
pub struct PersonalNotificationPage {
    /// Matching messages, newest first.
    pub items: Vec<PersonalNotification>,
    /// Exclusive cursor.
    pub next_before_id: Option<u64>,
    /// Total unread across all pages.
    pub unread_count: u64,
}
