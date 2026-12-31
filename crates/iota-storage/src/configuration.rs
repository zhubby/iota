//! Durable sampler configuration requests, confirmed readbacks and bounded retries.

use iota_protocol::configuration::{AgentTarget, ConfigReport, ConfigRequest};
use serde::Serialize;

/// One request with stable identity and immutable terminal evidence.
#[derive(Debug, Clone, Serialize, Eq, PartialEq)]
pub struct ConfigJob {
    /// Request sent verbatim over MQTT.
    pub request: ConfigRequest,
    /// Pending, verified, rejected, mismatch, session_changed or timeout.
    pub status: String,
    /// Dispatch attempts, including lost handoffs.
    pub attempts: u64,
    /// Site creation time.
    pub created_at_ms: u64,
    /// First terminal time.
    pub finished_at_ms: Option<u64>,
    /// Verified or rejected board readback.
    pub readback: Option<ConfigReport>,
}

/// Readback history for the configured sampler.
#[derive(Default, Serialize)]
pub struct AgentConfiguration {
    /// Active binding or disabled.
    pub target: Option<AgentTarget>,
    /// A fresh live report has been observed in this boot.
    pub ready: bool,
    /// Latest board-reported policy. May be stale.
    pub current: Option<ConfigReport>,
    /// Last accepted readback time.
    pub received_at_ms: Option<u64>,
    /// Up to 25 recent requests.
    pub jobs: Vec<ConfigJob>,
}
