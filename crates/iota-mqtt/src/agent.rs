//! Exact, device-scoped MQTT topics and durable Linux Agent alert receipts.
//! Receipts have the same identity as alerts but are authorized separately.

use iota_device::LinuxAgentHealth;
use iota_protocol::{DecodeError, MAX_COUNTER, parse_topic};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// No wildcard subscriptions or command permissions are needed by either peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentTopics {
    /// Read-only device definition.
    pub manifest: String,
    /// Session status and MQTT last will.
    pub availability: String,
    /// Current disk space.
    pub report: String,
    /// Snapshot of the durable queue, including the in-flight head.
    pub queue: String,
    /// One pending alert from the queue head.
    pub alert: String,
    /// Site-to-agent confirmation of a durable alert, never a device command.
    pub receipt: String,
    /// Optional, narrowly scoped sampling policy requests.
    pub config_request: String,
    /// Optional effective policy readbacks.
    pub config_report: String,
}

impl AgentTopics {
    /// Bind the three telemetry and three agent topics to validated identifiers.
    pub fn new(site_id: &str, device_id: &str, agent_id: &str) -> Result<Self, DecodeError> {
        let root = format!("iota/v1/{site_id}/{device_id}");
        let manifest = format!("{root}/manifest");
        parse_topic(&manifest)?;
        // The agent and device identifiers use the same protocol grammar.
        parse_topic(&format!("iota/v1/{site_id}/{agent_id}/manifest"))?;
        let agent = format!("{root}/agent/{agent_id}");
        Ok(Self {
            manifest,
            availability: format!("{root}/availability"),
            report: format!("{root}/report"),
            queue: format!("{agent}/queue"),
            alert: format!("{agent}/alert"),
            receipt: format!("{agent}/receipt"),
            config_request: format!("{agent}/configuration/request"),
            config_report: format!("{agent}/configuration/report"),
        })
    }
}

/// Strict wire representation. Keep the checkpoint's existing serde format
/// independent of the public lower-case alarm codes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAlert {
    boot_id: u64,
    occurred_at_ms: u64,
    code: String,
}

/// Invalid alert or receipt. No payload data is included in error messages.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum AlertError {
    /// Malformed or over-sized JSON object.
    #[error("invalid Linux Agent alert object")]
    Format,
    /// Unknown health code.
    #[error("unknown Linux Agent alert code")]
    Code,
    /// Counter or timestamp outside the IoTA protocol range.
    #[error("invalid Linux Agent generation or alert timestamp")]
    Range,
}

/// Identity echoed by the site only after a successful durable commit.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct AlertMessage {
    /// Current connection generation. Changes on retry after reconnect.
    pub boot_id: u64,
    /// Original persistent occurrence time. Stable across retries.
    pub occurred_at_ms: u64,
    /// Host health event, independent of the device command path.
    pub code: LinuxAgentHealth,
}

impl AlertMessage {
    /// Construct an alert. Encoding and decoding both validate counters.
    pub const fn new(boot_id: u64, occurred_at_ms: u64, code: LinuxAgentHealth) -> Self {
        Self {
            boot_id,
            occurred_at_ms,
            code,
        }
    }

    fn checked(self) -> Result<Self, AlertError> {
        if !(1..=MAX_COUNTER).contains(&self.boot_id)
            || !(1..=MAX_COUNTER).contains(&self.occurred_at_ms)
        {
            return Err(AlertError::Range);
        }
        Ok(self)
    }

    /// Encode the alert, or the corresponding receipt on its separate topic.
    pub fn encode(&self) -> Result<Vec<u8>, AlertError> {
        self.checked()?;
        let code = match self.code {
            LinuxAgentHealth::DiskLow => "disk_low",
            LinuxAgentHealth::DiskRecovered => "disk_recovered",
            LinuxAgentHealth::Degraded => "degraded",
        };
        serde_json::to_vec(&WireAlert {
            code: code.to_owned(),
            boot_id: self.boot_id,
            occurred_at_ms: self.occurred_at_ms,
        })
        .map_err(|_| AlertError::Format)
    }

    /// Reject positional arrays, duplicate keys, unknown fields and codes.
    pub fn decode(payload: &[u8]) -> Result<Self, AlertError> {
        if payload.len() > 256 || !payload.trim_ascii_start().starts_with(b"{") {
            return Err(AlertError::Format);
        }
        let wire: WireAlert = serde_json::from_slice(payload).map_err(|_| AlertError::Format)?;
        let code = match wire.code.as_str() {
            "disk_low" => LinuxAgentHealth::DiskLow,
            "disk_recovered" => LinuxAgentHealth::DiskRecovered,
            "degraded" => LinuxAgentHealth::Degraded,
            _ => return Err(AlertError::Code),
        };
        Self::new(wire.boot_id, wire.occurred_at_ms, code).checked()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topics_bind_all_three_identifiers() {
        let t = AgentTopics::new("lab", "q8b-disk", "q8b").unwrap();
        assert_eq!(t.receipt, "iota/v1/lab/q8b-disk/agent/q8b/receipt");
        assert_ne!(t.receipt, t.alert);
        assert_eq!(t.report, "iota/v1/lab/q8b-disk/report");
        for id in ["", "+", "#", "bad/path", "q8b+", "A"] {
            assert!(AgentTopics::new("lab", "q8b-disk", id).is_err());
            assert!(AgentTopics::new("lab", id, "q8b").is_err());
            assert!(AgentTopics::new(id, "q8b-disk", "q8b").is_err());
        }
    }

    #[test]
    fn receipts_are_strict_and_generation_bound() {
        use LinuxAgentHealth::*;
        for code in [DiskLow, DiskRecovered, Degraded] {
            let a = AlertMessage::new(1, MAX_COUNTER, code);
            assert_eq!(AlertMessage::decode(&a.encode().unwrap()).unwrap(), a);
            assert_ne!(a, AlertMessage::new(2, MAX_COUNTER, code));
            assert_eq!(
                AlertMessage::new(0, 1, code).encode(),
                Err(AlertError::Range)
            );
        }
        for invalid in [
            r#"[1,2,"disk_low"]"#,
            r#"{"boot_id":1,"occurred_at_ms":0,"code":"disk_low"}"#,
            r#"{"boot_id":9007199254740992,"occurred_at_ms":2,"code":"degraded"}"#,
            r#"{"boot_id":1,"occurred_at_ms":2,"code":"command"}"#,
            r#"{"boot_id":1,"occurred_at_ms":2,"code":"disk_low","boot_id":1}"#,
            r#"{"boot_id":1,"occurred_at_ms":2,"code":"disk_low","agent_id":"other"}"#,
        ] {
            assert!(AlertMessage::decode(invalid.as_bytes()).is_err());
        }
    }
}
