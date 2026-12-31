//! Append-only audit of authenticated attempts. A missing outcome means unknown,
//! including a possible interruption after the business transaction committed.

use serde::Serialize;

/// Trusted request metadata captured before running an operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationStart {
    /// Stable identity from the authenticated request.
    pub actor_id: String,
    /// Roles held at request time. Empty for a legacy single-token account.
    pub roles: Vec<String>,
    /// Server-defined action name.
    pub action: String,
    /// Server-defined resource template, excluding request data and query parameters.
    pub resource: String,
    /// Time supplied by the trusted caller, in Unix milliseconds.
    pub recorded_at_ms: u64,
}

/// An operation and, when known, the single response recorded for it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationEntry {
    /// Monotonic database correlation ID.
    pub id: u64,
    /// Site authorization boundary.
    pub site_id: String,
    /// Metadata remains available if the request did not finish.
    #[serde(flatten)]
    pub start: OperationStart,
    /// Response status, or None if no response was recorded.
    pub status_code: Option<u16>,
    /// Optional validated business identifier for a successful operation.
    pub target: Option<String>,
}

/// One bounded page, ordered by decreasing operation ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationPage {
    /// Matching operations.
    pub items: Vec<OperationEntry>,
    /// Exclusive cursor for the next page, present only when more rows match.
    pub next_before_id: Option<u64>,
}
