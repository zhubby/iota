//! Each incident keeps its original time budget. The active policy controls
//! whether a missed deadline can enqueue a message for an approved destination.
use serde::{Deserialize, Serialize};

/// Site escalation policy, measured in whole seconds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct EscalationPolicy {
    /// Acknowledgement time for authentication and archive incidents.
    pub high_ack_secs: u64,
    /// Acknowledgement time for policy and notification incidents.
    pub warning_ack_secs: u64,
    /// Time between acknowledgement and resolution.
    pub resolution_secs: u64,
    /// Send deadline misses through the configured notification webhook.
    pub notify: bool,
}

impl Default for EscalationPolicy {
    fn default() -> Self {
        Self {
            high_ack_secs: 300,
            warning_ack_secs: 900,
            resolution_secs: 3600,
            notify: false,
        }
    }
}

impl EscalationPolicy {
    /// Reject disabled timers, reversed priorities, and excessive intervals.
    pub fn is_valid(self) -> bool {
        (1..=86_400).contains(&self.high_ack_secs)
            && (self.high_ack_secs..=86_400).contains(&self.warning_ack_secs)
            && (1..=2_592_000).contains(&self.resolution_secs)
    }
}

/// Stable, non-personal payload for an escalated incident.
#[derive(Debug)]
pub struct EscalationNotification {
    /// Site-local incident identifier.
    pub incident_id: u64,
    /// Missed deadline, ack or resolution.
    pub stage: String,
    /// Source incident category.
    pub kind: String,
    /// Severity at the time of escalation.
    pub severity: String,
}
