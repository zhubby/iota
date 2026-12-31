//! Site-scoped Linux enrollment and immutable signed release repository.
use serde::{Deserialize, Serialize};
/// Board software only, never a path or a shell command.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// Immutable release label.
    pub version: String,
    /// Linux machine architecture.
    pub arch: String,
    /// Lowercase digest of the binary.
    pub sha256: String,
    /// Detached signature of the release descriptor, base64.
    pub signature: String,
    /// Base64-encoded program.
    pub payload: String,
}
/// Constrained administrator operations.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Management {
    /// Create a dormant device.
    Register {
        /// Stable local identity.
        device_id: String,
        /// Logical rollout cohort.
        group: String,
        /// Linux architecture.
        arch: String,
    },
    /// Replace a lost or expired activation code.
    Reissue {
        /// Dormant device or active device being re-enrolled.
        device_id: String,
    },
    /// Move to another cohort.
    Move {
        /// Board identity.
        device_id: String,
        /// New membership.
        group: String,
    },
    /// Irreversibly invalidate credentials and pending jobs.
    Retire {
        /// Board identity.
        device_id: String,
    },
    /// Enqueue at most the requested number of eligible boards.
    Rollout {
        /// Signed label.
        version: String,
        /// Target architecture.
        arch: String,
        /// Current cohort.
        group: String,
        /// Maximum batch size.
        limit: u32,
    },
}
/// Signed device actions.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceAction {
    /// Check in, returning only the assigned job metadata.
    Poll,
    /// Read the pending binary.
    Download {
        /// Site assignment.
        job_id: i64,
    },
    /// Record installation progress.
    Progress {
        /// Site assignment.
        job_id: i64,
        /// Allowed transition target.
        stage: String,
    },
    /// Request a replacement certificate with a fresh key.
    Rotate {
        /// New public-key request.
        csr: String,
    },
}
/// Public identity derived by the trusted CA adapter.
pub struct Certificate {
    /// Unique X.509 serial.
    pub serial: String,
    /// Verified public key.
    pub pubkey: String,
    /// Exclusive expiry time.
    pub until: u64,
}
/// Strict single-line identifier for signed release descriptors and X.509 subjects.
pub fn valid_label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
pub(crate) fn arch_ok(s: &str) -> bool {
    matches!(s, "x86_64" | "aarch64" | "armv7l" | "riscv64")
}
