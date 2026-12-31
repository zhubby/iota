//! Site-scoped browser sessions.
use serde::Serialize;

/// Public session information. The verifier and parent digest never leave PostgreSQL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionInfo {
    /// Non-secret handle, unique within the database.
    pub id: u64,
    /// Permanent account identifier.
    pub actor_id: String,
    /// Creation time in Unix milliseconds.
    pub created_at_ms: u64,
    /// Exclusive deadline capped by the parent token.
    pub expires_at_ms: u64,
}
