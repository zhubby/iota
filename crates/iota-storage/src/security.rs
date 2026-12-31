//! Persistent rate limits for resolved authentication sources and a separate site-wide audit history.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

// Keep a bounded set of peers in a single alert. The independent limiter tracks
// more peers and shares a fallback bucket under pressure, never evicting a ban.
pub(super) const MAX_SOURCES: usize = 16;
pub(super) const MAX_BUCKETS: i64 = 4096;

/// Site HTTP authentication policy. Durations are in whole seconds.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AuthPolicy {
    /// Duration of each fixed window from its first failure.
    pub window_secs: u64,
    /// Number of failures across the site required to surface an alert.
    pub alert_threshold: u64,
    /// Number of failed attempts allowed per peer before returning 429.
    pub source_limit: u64,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            window_secs: 60,
            alert_threshold: 5,
            source_limit: 10,
        }
    }
}

impl AuthPolicy {
    /// Keep durations and counters bounded even when constructed programmatically.
    pub fn is_valid(self) -> bool {
        (1..=3600).contains(&self.window_secs)
            && (1..=10_000).contains(&self.alert_threshold)
            && (1..=10_000).contains(&self.source_limit)
    }
}

/// Failure count attributed to the resolved client IP, without port or raw headers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSource {
    /// Canonical IPv4 or IPv6 address resolved by the HTTP adapter.
    pub source: IpAddr,
    /// Number of failed authentications observed in this site window.
    pub failures: u64,
}

/// Site-wide authentication history, with the policy used at the time.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct AuthAlert {
    /// First failure in this window.
    pub first_at_ms: u64,
    /// Most recent failure in this window.
    pub last_at_ms: u64,
    /// Total failed authentications.
    pub failures: u64,
    /// Original window duration in seconds.
    pub window_secs: u64,
    /// Original threshold for this alert.
    pub alert_threshold: u64,
    /// First distinct authentication sources seen in the window.
    pub sources: Vec<AuthSource>,
    /// Legacy, unknown and additional peers beyond the detail limit.
    pub other_failures: u64,
}
