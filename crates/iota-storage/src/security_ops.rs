//! Site-local security monitoring and immutable, credential-free policy history.

use serde::{Deserialize, Serialize};

use super::{EscalationPolicy, StorageError};

/// Delivery counts. Due, in-flight, waiting, paused and dead letters partition the queue.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct NotificationQueue {
    /// All outstanding jobs for the site.
    pub total: u64,
    /// Active destination and ready to lease, including expired non-final leases.
    pub due: u64,
    /// Active destination and a delivery awaiting settlement or final lease cleanup.
    pub in_flight: u64,
    /// Active destination and deferred by backoff or an old deadline.
    pub waiting: u64,
    /// Disabled or bound to a different endpoint.
    pub paused: u64,
    /// Exhausted deliveries held until an authorized manual retry.
    pub dead_letters: u64,
    /// Jobs with at least one earlier unsuccessful or abandoned attempt.
    pub retried: u64,
    /// Oldest outstanding threshold crossing, including paused jobs.
    pub oldest_at_ms: Option<u64>,
    /// Earliest active claim deadline, including lease expiry.
    pub next_due_at_ms: Option<u64>,
    /// Highest attempt count among outstanding jobs.
    pub max_attempts: u64,
}

/// Automatic archive results persist across restarts and disabling the schedule.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct ArchiveStatus {
    /// Latest completed automatic snapshot and retention pass.
    pub last_success_at_ms: Option<u64>,
    /// Last failed attempt, even after recovery.
    pub last_failure_at_ms: Option<u64>,
    /// Consecutive failures since the last successful write.
    pub consecutive_failures: u64,
}

/// One site-scoped read with no destination or file identifiers.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct SecurityStatus {
    /// Current outbox.
    pub queue: NotificationQueue,
    /// Automatic archive health.
    pub archive: ArchiveStatus,
    /// Effective deadlines for new incidents and the notification switch.
    pub escalation: EscalationPolicy,
}

/// Allowlisted effective settings. Never accepts arbitrary configuration values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySummary {
    /// Fixed-window length.
    pub window_secs: u64,
    /// Site-wide authentication alert threshold.
    pub alert_threshold: u64,
    /// Per-source limit.
    pub source_limit: u64,
    /// Lifetime of new primary tokens.
    pub token_ttl_secs: u64,
    /// Lifetime of new sessions.
    pub session_ttl_secs: u64,
    /// Count of trusted networks.
    pub trusted_proxy_count: usize,
    /// Whether new notifications are enabled.
    pub notifications_enabled: bool,
    /// Delivery timeout when enabled.
    pub notification_timeout_secs: Option<u64>,
    /// Attempt budget per delivery round. Omitted in older snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_max_attempts: Option<u64>,
    /// Time to acknowledge high-severity incidents, absent before schema 16.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_ack_secs: Option<u64>,
    /// Time to acknowledge warning incidents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning_ack_secs: Option<u64>,
    /// Resolution budget captured at incident creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_secs: Option<u64>,
    /// Whether human deadline misses notify the configured receiver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_notify: Option<bool>,
    /// Whether the webhook uses dedicated authentication.
    pub notification_authenticated: bool,
    /// Automatic archive interval if enabled.
    pub archive_interval_secs: Option<u64>,
    /// Configured count limit if enabled.
    pub archive_keep_last: Option<usize>,
    /// Configured age limit if enabled.
    pub archive_max_age_days: Option<u64>,
}

/// Private comparison data for fields whose values are never exposed to auditors.
#[derive(Clone, Deserialize, Serialize)]
pub struct PolicyFingerprints {
    /// Digest of validated proxy rules in configuration order.
    pub trusted_proxies: [u8; 32],
    /// Digest of the destination setting, never a credential.
    pub notification_url: [u8; 32],
    /// Digest of the variable name, never the referenced value.
    pub notification_token_env: [u8; 32],
    /// Digest of the output directory setting.
    pub archive_directory: [u8; 32],
}

// Decode both snapshots into allowlisted types first. Only the names of
// changed settings are public, including for private comparison digests.
pub(super) fn changed_policy_fields(
    before: PolicySummary,
    private: PolicyFingerprints,
    after: &PolicySummary,
    fingerprints: &PolicyFingerprints,
) -> Result<Vec<String>, StorageError> {
    let mut changed = Vec::new();
    for (old, new) in [
        (serde_json::to_value(before)?, serde_json::to_value(after)?),
        (
            serde_json::to_value(private)?,
            serde_json::to_value(fingerprints)?,
        ),
    ] {
        let old = old.as_object().ok_or(StorageError::InvalidOperation)?;
        let new = new.as_object().ok_or(StorageError::InvalidOperation)?;
        for key in old
            .keys()
            .chain(new.keys().filter(|key| !old.contains_key(*key)))
        {
            if old.get(key) != new.get(key) {
                changed.push(key.clone());
            }
        }
    }
    Ok(changed)
}

/// Bounded failure categories. Do not forward parser errors or file contents.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRejection {
    /// Configuration source or validation failed.
    InvalidConfig,
    /// Changed settings outside the reload allowlist.
    RestartRequired,
    /// Could not prepare all services or resolve credentials.
    PreparationFailed,
}

impl PolicyRejection {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid_config",
            Self::RestartRequired => "restart_required",
            Self::PreparationFailed => "preparation_failed",
        }
    }
}

/// Sanitized policy decision, in commit order across site restarts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAuditEntry {
    /// Durable database correlation ID.
    pub id: u64,
    /// Site process timestamp.
    pub recorded_at_ms: u64,
    /// Trusted source: startup or sighup.
    pub source: String,
    /// Applied or rejected.
    pub outcome: String,
    /// Process-local effective revision following the decision.
    pub revision: u64,
    /// Failure category when rejected.
    pub reason: Option<PolicyRejection>,
    /// Names of changed settings, excluding credential material.
    pub changed_fields: Vec<String>,
    /// Previous effective policy, if known.
    pub before: Option<PolicySummary>,
    /// Newly accepted policy, absent for rejected candidates.
    pub after: Option<PolicySummary>,
}

/// A bounded page of policy decisions.
#[derive(Debug, Serialize)]
pub struct PolicyAuditPage {
    /// Newest first.
    pub items: Vec<PolicyAuditEntry>,
    /// Exclusive cursor for the next page.
    pub next_before_id: Option<u64>,
}
