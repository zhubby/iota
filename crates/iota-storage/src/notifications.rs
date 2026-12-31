//! Durable, destination-bound outbox for authentication and escalation notifications.

/// Total automatic attempts in a round, including its initial delivery.
pub const DEFAULT_NOTIFICATION_ATTEMPTS: u64 = 5;
/// Hard upper bound on a single delivery round.
pub const MAX_NOTIFICATION_ATTEMPTS: u64 = 100;

/// Immutable data for a single leased delivery. No IPs, request headers or credentials.
#[derive(Debug)]
pub struct AuthNotification {
    /// Site that raised this alert.
    pub site_id: String,
    /// Authentication window start or incident opening time.
    pub first_at_ms: u64,
    /// Threshold crossing time or missed deadline.
    pub triggered_at_ms: u64,
    /// Duration configured when the window opened.
    pub window_secs: u64,
    /// Number of failures at the instant this alert was emitted.
    pub alert_threshold: u64,
    pub(crate) escalation: Option<super::EscalationNotification>,
    pub(crate) queue_id: i64,
    pub(crate) destination: String,
    pub(crate) attempt: u64,
    pub(crate) claimed_at_ms: u64,
    pub(crate) round_attempt: u64,
    pub(crate) final_lease: bool,
}

impl AuthNotification {
    /// The incident and stage are fixed for the lifetime of the lease.
    pub fn escalation(&self) -> Option<&super::EscalationNotification> {
        self.escalation.as_ref()
    }

    /// A failure or lease expiry will hold this round for manual intervention.
    pub fn is_final_attempt(&self) -> bool {
        self.final_lease
    }
}
