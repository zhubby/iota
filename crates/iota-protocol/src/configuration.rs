//! Bounded configuration channel for one Linux sampler. This protocol cannot
//! represent arbitrary point writes, commands, paths or credential changes.

use super::{MAX_COUNTER, find_duplicate_key, validate_identifier};
use serde::{Deserialize, Serialize};

/// Maximum bytes in a control or readback frame.
pub const MAX_CONFIG_BYTES: usize = 2048;
/// Fixed request lifetime measured from the site's trusted clock.
pub const CONFIG_TTL_MS: u64 = 15_000;

/// Identity bound to the exact MQTT topics by both peers.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgentTarget {
    /// Owning site.
    pub site_id: String,
    /// Registered logical host device.
    pub device_id: String,
    /// Host agent.
    pub agent_id: String,
}

impl AgentTarget {
    /// Require valid v1 identifiers.
    pub fn valid(&self) -> bool {
        [&self.site_id, &self.device_id, &self.agent_id]
            .iter()
            .all(|s| validate_identifier("id", s).is_ok())
    }
}

/// The entire set of remotely mutable settings.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Sampling {
    /// Period in milliseconds.
    pub interval_ms: u64,
    /// Enter low space strictly below this many bytes.
    pub low_bytes: u64,
    /// Leave low space at or above this many bytes.
    pub recover_bytes: u64,
}

impl Sampling {
    /// Bound sampling cost, counter precision and hysteresis at both peers.
    pub fn valid(&self) -> bool {
        (1_000..=3_600_000).contains(&self.interval_ms)
            && self.low_bytes > 0
            && self.low_bytes < self.recover_bytes
            && self.recover_bytes <= MAX_COUNTER
    }
}

/// Exactly one action per request.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigAction {
    /// Atomically replace all settings.
    Apply {
        /// Complete desired values.
        settings: Sampling,
    },
    /// Reapply the previous confirmed settings as a new revision.
    Rollback {},
    /// Take one fresh sample.
    Sample {},
    /// Return current effective settings without changing them.
    Read {},
}

/// Caller-supplied idempotency and optimistic fencing.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConfigChange {
    /// Site-wide idempotency key.
    pub request_id: String,
    /// Expected current boot, never rebound across reconnects.
    pub boot_id: u64,
    /// Last observed settings revision.
    pub expected_revision: u64,
    /// Single bounded action.
    pub action: ConfigAction,
}

fn counter(value: u64) -> bool {
    (1..=MAX_COUNTER).contains(&value)
}

impl ConfigChange {
    /// Validate the HTTP and MQTT input identically.
    pub fn valid(&self) -> bool {
        (1..=64).contains(&self.request_id.len())
            && self
                .request_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            && counter(self.boot_id)
            && counter(self.expected_revision)
            && match self.action {
                ConfigAction::Apply { settings } => settings.valid(),
                _ => true,
            }
    }
}

/// Authoritative board settings, including one confirmed rollback point.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EffectiveConfig {
    /// Monotonic version, including rollbacks.
    pub revision: u64,
    /// Live settings.
    pub settings: Sampling,
    /// Previous version if there was a change.
    pub previous: Option<Sampling>,
}

impl EffectiveConfig {
    /// Check a readback or local checkpoint.
    pub fn valid(&self) -> bool {
        counter(self.revision)
            && self.settings.valid()
            && self.previous.is_none_or(|p| p.valid() && self.revision > 1)
    }

    /// Pure transition, shared by the Agent and site for readback verification.
    pub fn next(&self, action: ConfigAction) -> Option<Self> {
        let settings = match action {
            ConfigAction::Read {} | ConfigAction::Sample {} => return Some(*self),
            ConfigAction::Apply { settings } => settings,
            ConfigAction::Rollback {} => self.previous?,
        };
        (self.revision < MAX_COUNTER && settings.valid() && settings != self.settings).then(|| {
            Self {
                revision: self.revision + 1,
                settings,
                previous: Some(self.settings),
            }
        })
    }
}

/// Server-generated command envelope.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConfigRequest {
    /// Exact target.
    pub target: AgentTarget,
    /// Monotonic site outbox sequence.
    pub job_id: u64,
    /// Server-selected absolute expiration, exclusive.
    pub expires_at_ms: u64,
    /// Submitted action, request key, and generation.
    pub change: ConfigChange,
}

fn decode<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Option<T> {
    if payload.len() > MAX_CONFIG_BYTES || !payload.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    if find_duplicate_key(payload).is_some() {
        return None;
    }
    fn no_arrays(v: &serde_json::Value) -> bool {
        !v.is_array() && v.as_object().is_none_or(|obj| obj.values().all(no_arrays))
    }
    if !no_arrays(&value) {
        return None;
    }
    serde_json::from_value(value).ok()
}

impl ConfigRequest {
    /// Validate the envelope against the subscribed scope, generation and clock.
    pub fn decode(payload: &[u8], target: &AgentTarget, boot: u64, now: u64) -> Option<Self> {
        let req: Self = decode(payload)?;
        (&req.target == target
            && target.valid()
            && counter(req.job_id)
            && req.change.valid()
            && req.change.boot_id == boot
            && counter(req.expires_at_ms)
            && now < req.expires_at_ms
            && req.expires_at_ms - now <= CONFIG_TTL_MS)
            .then_some(req)
    }
}

/// Last request result. A sample names the corresponding device report.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConfigResult {
    /// Issuing site outbox sequence.
    pub job_id: u64,
    /// Successful local operation.
    pub accepted: bool,
    /// Sequence for a successful immediate sample.
    pub sample_seq: Option<u64>,
}

/// Live board state, independent of the alert receipt stream.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConfigReport {
    /// Exact target.
    pub target: AgentTarget,
    /// Current connection.
    pub boot_id: u64,
    /// Strictly increasing readback sequence in this connection.
    pub seq: u64,
    /// Settings actually in force.
    pub effective: EffectiveConfig,
    /// Repeated on heartbeat in case a result was lost.
    pub result: Option<ConfigResult>,
}

impl ConfigReport {
    /// Validate shape, scope, generation and values before persisting.
    pub fn decode(payload: &[u8], target: &AgentTarget, boot: u64) -> Option<Self> {
        let report: Self = decode(payload)?;
        (&report.target == target
            && target.valid()
            && counter(boot)
            && report.boot_id == boot
            && counter(report.seq)
            && report.effective.valid()
            && report.result.is_none_or(|r| {
                counter(r.job_id) && r.sample_seq.is_none_or(|seq| r.accepted && counter(seq))
            }))
        .then_some(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_configuration_inputs_and_half_open_deadline() {
        let payload = include_bytes!("../../../examples/agent-configuration/request.json");
        let target = AgentTarget {
            site_id: "lab".into(),
            device_id: "q8b-disk".into(),
            agent_id: "q8b".into(),
        };
        let parse = |bytes: &[u8], boot, now| ConfigRequest::decode(bytes, &target, boot, now);
        let request = parse(payload, 7, 1000).unwrap();
        assert_eq!(
            request.change.action,
            ConfigAction::Apply {
                settings: Sampling {
                    interval_ms: 5000,
                    low_bytes: 1073741824,
                    recover_bytes: 2147483648
                }
            }
        );
        assert!(parse(payload, 7, 15999).is_some());
        assert!(parse(payload, 7, 16000).is_none());
        assert!(parse(payload, 7, 999).is_none());
        assert!(parse(payload, 8, 1000).is_none());
        assert!(parse(&vec![b' '; MAX_CONFIG_BYTES + 1], 7, 1000).is_none());
        let text = serde_json::to_string(&request).unwrap();
        for (old, new) in [
            ("q8b-disk", "other"),
            ("lab", "other"),
            ("apply", "write"),
            ("\"interval_ms\":5000", "\"interval_ms\":999"),
            (
                "\"interval_ms\":5000",
                "\"interval_ms\":5000,\"interval_ms\":2000",
            ),
            (
                "\"interval_ms\":5000",
                "\"path\":\"/\",\"interval_ms\":5000",
            ),
            ("2147483648", "1073741824"),
            ("\"boot_id\":7", "\"boot_id\":0"),
            ("\"job_id\":1", "\"job_id\":9007199254740992"),
            ("\"job_id\":1", "\"job_id\":1,\"command\":true"),
        ] {
            let bad = text.replace(old, new);
            assert_ne!(bad, text);
            assert!(parse(bad.as_bytes(), 7, 1000).is_none(), "{bad}");
        }
        let report = include_bytes!("../../../examples/agent-configuration/report.json");
        let read = ConfigReport::decode(report, &target, 7).unwrap();
        assert_eq!(read.effective.revision, 2);
        assert_eq!(
            read.effective
                .next(ConfigAction::Rollback {})
                .unwrap()
                .revision,
            3
        );
        assert!(ConfigReport::decode(report, &target, 6).is_none());
    }
}
