//! Device rules and their durable transition journal. No wall clock or delivery I/O.
use serde::{Deserialize, Serialize};
use serde_json::Value;
/// How a live measurement changes the rule's state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// Enter at or above the threshold.
    High,
    /// Enter at or below the threshold.
    Low,
    /// Trigger after this many seconds without an online heartbeat or report.
    Offline,
}

/// Revision-checked, single-device alert policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MetricRule {
    /// Site-local unique name.
    pub id: String,
    /// Expected revision. Zero creates a new rule.
    pub revision: u64,
    /// Manifest owner.
    pub device_id: String,
    /// Empty for offline rules.
    pub point: String,
    /// Direction of the comparison.
    pub condition: Condition,
    /// Inclusive trigger level or silence duration in seconds.
    pub threshold: f64,
    /// Inclusive exit level, zero for offline rules.
    pub recovery: f64,
    /// Either warning or critical.
    pub severity: String,
    /// False suspends evaluation.
    pub enabled: bool,
    /// Journal transitions without sending a notification until this instant.
    pub muted_until_ms: u64,
}

/// One leased notification. A stale completion cannot consume a newer lease.
#[derive(Debug)]
pub struct MetricDelivery {
    /// Journal identity.
    pub id: i64,
    /// Current lease generation.
    pub attempt: i64,
    /// Stable and credential-free payload.
    pub body: Value,
}
