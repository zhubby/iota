use super::*;

/// Approved execution state, persisted independently of the process lifetime.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LiveFlow {
    /// Immutable released graph.
    pub release: ActiveFlowRecord,
    /// No new commands while suspended.
    pub paused: bool,
    /// Ignore triggers up to and including this event.
    pub since_event_id: u64,
    /// Advances on each release, pause or resume.
    pub generation: u64,
    /// Confirmed capabilities at review time.
    pub catalog_digest: String,
}

/// Inputs checked again under the publication write lock.
pub struct ReviewGuard<'a> {
    /// Exact document used for simulation.
    pub draft_json: &'a str,
    /// Approved capability digest.
    pub catalog_digest: &'a str,
    /// Site event high-water mark.
    pub last_event_id: u64,
    /// Confirmations observed by the reviewer.
    pub confirmations: BTreeMap<String, u64>,
    /// Exclusive write reservations for this graph.
    pub writes: &'a [String],
}
