//! Time-bounded read models over the validated replay log.
use serde::Serialize;

/// Numeric summary for one point. Booleans map to zero and one.
#[derive(Debug, Serialize)]
pub struct History {
    /// Device identity.
    pub device_id: String,
    /// Manifest point.
    pub point: String,
    /// Inclusive receipt time.
    pub from_ms: u64,
    /// Exclusive receipt time.
    pub to_ms: u64,
    /// Total number of underlying samples.
    pub count: u64,
    /// Smallest observation.
    pub min: Option<f64>,
    /// Largest observation.
    pub max: Option<f64>,
    /// Sample-weighted mean.
    pub avg: Option<f64>,
    /// Earliest sample in event order.
    pub first: Option<f64>,
    /// Latest sample in event order.
    pub last: Option<f64>,
    /// Aggregates split on discontinuities.
    pub series: Vec<Bucket>,
    /// Latest state at the left edge and subsequent changes.
    pub connections: Vec<ConnectionState>,
}

/// Nonempty time bin.
#[derive(Debug, Serialize)]
pub struct Bucket {
    /// Receipt of first sample in bin.
    pub at_ms: u64,
    /// Latest receipt in bin.
    pub end_ms: u64,
    /// Connection generation.
    pub boot_id: u64,
    /// Manifest revision.
    pub revision: u64,
    /// Discontinuous segment within the query.
    pub segment: u64,
    /// Lowest value.
    pub min: f64,
    /// Highest value.
    pub max: f64,
    /// Mean value.
    pub avg: f64,
    /// Sample count.
    pub count: u64,
}

/// A change of last known transport state.
#[derive(Debug, Serialize)]
pub struct ConnectionState {
    /// Actual receipt, possibly earlier than the query.
    pub at_ms: u64,
    /// Last known state.
    pub online: bool,
    /// Agent connection generation.
    pub boot_id: u64,
}

/// Query restricted to a single site, device and point.
#[derive(Clone)]
pub struct HistoryQuery<'a> {
    /// Owning site.
    pub site: &'a str,
    /// Device identifier.
    pub device: &'a str,
    /// Point identifier.
    pub point: &'a str,
    /// Inclusive start.
    pub from: u64,
    /// Exclusive end.
    pub to: u64,
    /// Requested time resolution.
    pub buckets: u32,
}

pub(super) fn valid_id(id: &str) -> bool {
    iota_protocol::parse_topic(&format!("iota/v1/lab/{id}/report")).is_ok()
}

pub(super) fn numeric(value: &serde_json::Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_bool().map(f64::from))
}
