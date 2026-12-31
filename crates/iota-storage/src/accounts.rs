//! Site-local account revisions. Authorization uses only the latest revision.
//! Previous digests are retained solely to prevent credential reuse.

/// One revision of a site account, including its private credential verifier.
/// Deliberately neither serializable nor printable. Use a separate public projection.
#[derive(Clone, Eq, PartialEq)]
pub struct AccountRecord {
    /// Permanent, case-sensitive identity within a site.
    pub actor_id: String,
    /// Complete role assignment at this revision.
    pub roles: Vec<String>,
    /// Whether this account may be used.
    pub enabled: bool,
    /// Digest of the only accepted bearer token, absent after revocation.
    pub token_hash: Option<[u8; 32]>,
    /// Exclusive UTC deadline for this credential. Old v10 tokens fail closed until upgraded.
    pub token_expires_at_ms: Option<u64>,
    /// Per-account revision, starting at one.
    pub revision: u64,
}

/// Validates a stable identity used for managed accounts and their audit trail.
#[must_use]
pub fn valid_actor_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
}

impl AccountRecord {
    /// A missing deadline, a disabled identity, or the deadline itself denies access.
    pub fn active_at(&self, now_ms: u64) -> bool {
        self.enabled
            && self.token_hash.is_some()
            && self.token_expires_at_ms.is_some_and(|end| now_ms < end)
    }
}
