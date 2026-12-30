//! Immutable per-request authentication settings, supplied by the site process.

use std::sync::Arc;

use serde::Serialize;

use super::{AuthPolicy, HttpConfigError, TrustedProxies, auth::Lifetimes, valid_lifetimes};

/// Non-sensitive automatic snapshot settings visible to auditors.
#[derive(Clone, Copy, Serialize)]
pub struct ArchiveSchedule {
    /// Minimum time between successful snapshots.
    pub interval_secs: u64,
    /// Maximum number of verified snapshots to retain.
    pub keep_last: usize,
    /// Maximum snapshot age in days.
    pub max_age_days: u64,
}

/// One validated revision. No webhook URL, access token or file path reaches HTTP.
#[derive(Clone, Default)]
pub struct SecurityPolicy {
    pub(super) policy: AuthPolicy,
    pub(super) lifetimes: Lifetimes,
    pub(super) proxies: TrustedProxies,
    pub(super) destination: Option<String>,
    pub(super) archive: Option<ArchiveSchedule>,
    pub(super) revision: u64,
}

impl SecurityPolicy {
    /// Build a policy for a managed site. Lifetimes are in seconds.
    pub fn new(
        policy: AuthPolicy,
        token_secs: u64,
        session_secs: u64,
        proxies: TrustedProxies,
    ) -> Result<Self, HttpConfigError> {
        if !policy.is_valid() {
            return Err(HttpConfigError::InvalidAuthPolicy);
        }
        if !valid_lifetimes(token_secs, session_secs) {
            return Err(HttpConfigError::InvalidLifetime);
        }
        Ok(Self {
            policy,
            lifetimes: Lifetimes {
                token_ms: token_secs * 1000,
                session_ms: session_secs * 1000,
            },
            proxies,
            ..Self::default()
        })
    }

    /// Attach a process-local revision, opaque destination ID and archive schedule.
    #[must_use]
    pub fn with_services(
        mut self,
        revision: u64,
        destination: Option<String>,
        archive: Option<ArchiveSchedule>,
    ) -> Self {
        self.revision = revision;
        self.destination = destination;
        self.archive = archive;
        self
    }
}

pub(super) type PolicySource = Arc<dyn Fn() -> Arc<SecurityPolicy> + Send + Sync>;
