//! Immutable evidence for exhausted notification rounds. A manual retry only
//! releases the original outbox row. No URL or payload is accepted from a user.

use serde::Serialize;

/// One exhausted delivery round, without its destination or message content.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct DeadLetter {
    /// Stable identity for just this exhausted round.
    pub id: u64,
    /// Failure incident or the original incident for an escalation.
    pub incident_id: u64,
    /// Authentication window start or incident opening time.
    pub first_at_ms: u64,
    /// Threshold crossing or missed deadline that enqueued the event.
    pub triggered_at_ms: u64,
    /// Final failed attempt or its lease expiry.
    pub dead_at_ms: u64,
    /// Cumulative claims across rounds. Never reused as a lease generation.
    pub attempts: u64,
    /// Redacted cause, delivery_failed or lease_expired.
    pub reason: String,
    /// Original endpoint is currently enabled.
    pub retryable: bool,
    /// Only present for an escalation notification, ack or resolution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escalation_stage: Option<String>,
}

/// Outstanding dead letters in reverse entry order.
#[derive(Debug, Serialize)]
pub struct DeadLetterPage {
    /// Dead letters still held for this site.
    pub items: Vec<DeadLetter>,
    /// Exclusive cursor, absent on the final page.
    pub next_before_id: Option<u64>,
}

/// Receipt for one durable requeue, independent of later delivery outcomes.
#[derive(Debug, Serialize, Eq, PartialEq)]
pub struct NotificationRetry {
    /// Dead letter released.
    pub id: u64,
    /// Related failure incident.
    pub incident_id: u64,
    /// Caller-supplied site-local retry key.
    pub request_id: String,
    /// Authenticated handler.
    pub actor_id: String,
    /// Site timestamp of the first successful request.
    pub recorded_at_ms: u64,
}

// The caller holds the same immediate transaction that checks the lease.
