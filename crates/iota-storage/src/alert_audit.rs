//! Human handling of durable alerts. The IPC receipt path never writes this log.

use serde::{Deserialize, Serialize};

/// An operator's action on a single site-local alert.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAction {
    /// Take responsibility for an open alert.
    Acknowledge,
    /// Append a progress note without closing the alert.
    Note,
    /// Complete handling and leave a resolution.
    Resolve,
}

impl AlertAction {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Acknowledge => "acknowledge",
            Self::Note => "note",
            Self::Resolve => "resolve",
        }
    }

    pub(super) fn status(self) -> AlertStatus {
        match self {
            Self::Acknowledge | Self::Note => AlertStatus::Acknowledged,
            Self::Resolve => AlertStatus::Resolved,
        }
    }
}

/// Current human handling state, independent of transport delivery.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    /// No actions yet.
    Open,
    /// Acknowledged, possibly with progress notes.
    Acknowledged,
    /// Handling is complete. No further action is permitted.
    Resolved,
}

/// Request fields supplied by a caller. Actor and recording time come from the service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertChange {
    /// Requested state transition or note.
    pub action: AlertAction,
    /// Revision observed by the operator, zero for an open alert.
    pub expected_revision: u64,
    /// Site-local idempotency key.
    pub request_id: String,
    /// Operator text, optional only for acknowledgement.
    #[serde(default)]
    pub note: String,
}

/// One immutable operation, ordered by per-alert revision even across clock changes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AlertAuditEntry {
    /// Revision after the operation.
    pub revision: u64,
    /// Committed action.
    pub action: AlertAction,
    /// Authenticated operator.
    pub actor_id: String,
    /// Recording time supplied by the trusted caller.
    pub recorded_at_ms: u64,
    /// Site-local idempotency key.
    pub request_id: String,
    /// Original operator text.
    pub note: String,
    /// Resulting state.
    pub status: AlertStatus,
}

/// A bounded, newest-revision-first audit page for one alert.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AlertAuditPage {
    /// Committed operations.
    pub items: Vec<AlertAuditEntry>,
    /// Exclusive revision boundary for the next page, when present.
    pub next_before_revision: Option<u64>,
}

pub(super) fn valid_request_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl AlertChange {
    pub(super) fn matches_entry(&self, entry: &AlertAuditEntry, actor_id: &str) -> bool {
        entry.actor_id == actor_id
            && entry.action == self.action
            && entry.note == self.note
            && entry.revision == self.expected_revision + 1
    }

    pub(super) fn permits(&self, revision: u64, status: AlertStatus) -> bool {
        self.expected_revision == revision
            && matches!(
                (status, self.action),
                (AlertStatus::Open, AlertAction::Acknowledge)
                    | (
                        AlertStatus::Acknowledged,
                        AlertAction::Note | AlertAction::Resolve
                    )
            )
    }

    pub(super) fn is_valid(&self) -> bool {
        self.expected_revision < i64::MAX as u64
            && valid_request_id(&self.request_id)
            && self.note.chars().count() <= 1000
            && self
                .note
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            && (self.action == AlertAction::Acknowledge || !self.note.trim().is_empty())
    }
}
