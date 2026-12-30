//! Time-bounded read models over the validated replay log.
use super::{SqliteSiteStore, StorageError, to_i64, to_u64};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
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

impl SqliteSiteStore {
    /// Reads using the current store, including in-memory databases.
    pub fn history(&self, query: HistoryQuery<'_>) -> Result<History, StorageError> {
        query.read(&self.connection)
    }
}

impl HistoryQuery<'_> {
    /// Avoid holding the live ingestion mutex for a long time-series query.
    pub fn read_file(&self, path: &std::path::Path) -> Result<History, StorageError> {
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        self.read(&connection)
    }

    fn read(&self, conn: &Connection) -> Result<History, StorageError> {
        let Self {
            site,
            device,
            point,
            from,
            to,
            buckets,
        } = *self;
        if !valid_id(site)
            || !valid_id(device)
            || !valid_id(point)
            || from >= to
            || to - from > 31 * 86_400_000
            || !(1..=1440).contains(&buckets)
            || to > i64::MAX as u64
        {
            return Err(StorageError::InvalidTelemetry);
        }
        let mut result = History {
            device_id: device.to_string(),
            point: point.to_string(),
            from_ms: from,
            to_ms: to,
            count: 0,
            min: None,
            max: None,
            avg: None,
            first: None,
            last: None,
            series: Vec::new(),
            connections: Vec::new(),
        };
        let prefix = format!("iota/v1/{site}/{device}");
        let availability = format!("{prefix}/availability");
        let report = format!("{prefix}/report");
        let step = (to - from).div_ceil(u64::from(buckets));
        let tx = conn.unchecked_transaction()?;
        let prior = tx
            .query_row(
                "SELECT received_at_ms, json_extract(CAST(payload AS TEXT),'$.online'),
                  json_extract(CAST(payload AS TEXT),'$.boot_id')
           FROM site_events WHERE site_id=?1 AND topic=?2 AND received_at_ms<?3
           ORDER BY received_at_ms DESC,event_id DESC LIMIT 1",
                params![site, availability, to_i64(from)?],
                |r| {
                    Ok(ConnectionState {
                        at_ms: to_u64(r.get(0)?)?,
                        online: r.get(1)?,
                        boot_id: to_u64(r.get(2)?)?,
                    })
                },
            )
            .optional()?;
        result.connections.extend(prior);
        // UNION ALL allows SQLite to merge both covering index scans in event order.
        let mut stmt = tx.prepare(
            "SELECT received_at_ms,event_id,CAST(payload AS TEXT),1 FROM site_events
             WHERE site_id=?1 AND topic=?2 AND received_at_ms>=?4 AND received_at_ms<?5
             UNION ALL
             SELECT received_at_ms,event_id,CAST(payload AS TEXT),0 FROM site_events
             WHERE site_id=?1 AND topic=?3 AND received_at_ms>=?4 AND received_at_ms<?5
             ORDER BY 1,2 LIMIT 2000001",
        )?;
        let mut rows = stmt.query(params![
            site,
            report,
            availability,
            to_i64(from)?,
            to_i64(to)?
        ])?;
        let mut previous = None;
        let mut segment = 0;
        let mut seen = 0;
        while let Some(row) = rows.next()? {
            seen += 1;
            if seen > 2_000_000 {
                return Err(StorageError::InvalidTelemetry);
            }
            let at_ms = to_u64(row.get(0)?)?;
            let data: serde_json::Value = serde_json::from_str(
                row.get_ref(2)?
                    .as_str()
                    .map_err(|_| StorageError::InvalidTelemetry)?,
            )?;
            let boot_id = data["boot_id"]
                .as_u64()
                .ok_or(StorageError::InvalidTelemetry)?;
            if !row.get::<_, bool>(3)? {
                let online = data["online"]
                    .as_bool()
                    .ok_or(StorageError::InvalidTelemetry)?;
                if result
                    .connections
                    .last()
                    .is_none_or(|last| last.online != online || last.boot_id != boot_id)
                {
                    if result.connections.len() >= 4096 {
                        return Err(StorageError::InvalidTelemetry);
                    }
                    result.connections.push(ConnectionState {
                        at_ms,
                        online,
                        boot_id,
                    });
                    previous = None;
                }
                continue;
            }
            let Some(value) = numeric(&data["values"][point]) else {
                previous = None;
                continue;
            };
            let revision = data["revision"]
                .as_u64()
                .ok_or(StorageError::InvalidTelemetry)?;
            let seq = data["seq"].as_u64().ok_or(StorageError::InvalidTelemetry)?;
            if previous != Some((boot_id, revision, seq)) {
                segment += 1
            }
            previous = Some((boot_id, revision, seq.saturating_add(1)));
            result.count += 1;
            result.first.get_or_insert(value);
            result.last = Some(value);
            result.min = Some(result.min.unwrap_or(value).min(value));
            result.max = Some(result.max.unwrap_or(value).max(value));
            result.avg = Some(mean(result.avg.unwrap_or(value), value, result.count));
            if let Some(bin) = result.series.last_mut().filter(|bin| {
                bin.segment == segment && (bin.at_ms - from) / step == (at_ms - from) / step
            }) {
                bin.count += 1;
                bin.end_ms = at_ms;
                bin.min = bin.min.min(value);
                bin.max = bin.max.max(value);
                bin.avg = mean(bin.avg, value, bin.count);
            } else {
                if result.series.len() >= 4096 {
                    return Err(StorageError::InvalidTelemetry);
                }
                result.series.push(Bucket {
                    at_ms,
                    end_ms: at_ms,
                    boot_id,
                    revision,
                    segment,
                    min: value,
                    max: value,
                    avg: value,
                    count: 1,
                });
            }
        }
        Ok(result)
    }
}
fn mean(old: f64, next: f64, n: u64) -> f64 {
    if old.is_sign_positive() == next.is_sign_positive() {
        old + (next - old) / n as f64
    } else {
        old * ((n - 1) as f64 / n as f64) + next / n as f64
    }
}
pub(super) fn numeric(value: &serde_json::Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_bool().map(f64::from))
}
