//! Persistent rate limits for resolved authentication sources and a separate site-wide audit history.
use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{SqliteSiteStore, StorageError, to_i64, to_u64};

// Keep a bounded set of peers in a single alert. The independent limiter tracks
// more peers and shares a fallback bucket under pressure, never evicting a ban.
const MAX_SOURCES: usize = 16;
const MAX_BUCKETS: i64 = 4096;
const FALLBACK: &str = "*";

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

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 12 {
        tx.execute_batch(
            "CREATE TABLE http_auth_history (
                site_id TEXT NOT NULL, first_at_ms INTEGER NOT NULL CHECK(first_at_ms>=0),
                last_at_ms INTEGER NOT NULL CHECK(last_at_ms>=first_at_ms),
                failures INTEGER NOT NULL CHECK(failures>0),
                window_secs INTEGER NOT NULL CHECK(window_secs BETWEEN 1 AND 3600),
                alert_threshold INTEGER NOT NULL CHECK(alert_threshold BETWEEN 1 AND 10000),
                sources_json TEXT NOT NULL, other_failures INTEGER NOT NULL CHECK(other_failures BETWEEN 0 AND failures),
                PRIMARY KEY(site_id,first_at_ms)
             ) WITHOUT ROWID;
             CREATE TABLE http_auth_limits (
                site_id TEXT NOT NULL, source TEXT NOT NULL,
                expires_at_ms INTEGER NOT NULL, failures INTEGER NOT NULL CHECK(failures>0),
                PRIMARY KEY(site_id,source)
             ) WITHOUT ROWID;
             CREATE INDEX http_auth_expiry ON http_auth_limits(site_id,expires_at_ms);"
        )?;
        if version == 11 {
            tx.execute_batch(
                "INSERT INTO http_auth_history
                 SELECT site_id,first_at_ms,last_at_ms,failures,60,5,'[]',failures FROM http_auth_windows;
                 DROP TABLE http_auth_windows;"
            )?;
        }
    }
    tx.prepare("SELECT source,expires_at_ms,failures FROM http_auth_limits LIMIT 0")?;
    tx.prepare("SELECT site_id,first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures FROM http_auth_history LIMIT 0")?;
    Ok(())
}

fn source_key(peer: Option<IpAddr>) -> String {
    peer.map_or_else(|| "unknown".to_owned(), |ip| ip.to_canonical().to_string())
}

fn active_bucket(
    db: &Connection,
    site: &str,
    source: &str,
    now: i64,
) -> Result<Option<(i64, u64)>, StorageError> {
    Ok(db.query_row(
        "SELECT expires_at_ms, failures FROM http_auth_limits WHERE site_id=?1 AND source=?2 AND expires_at_ms>?3",
        params![site,source,now], |row| Ok((row.get(0)?,to_u64(row.get(1)?)?))
    ).optional()?)
}

// Keep overflow peers together for the full window. Releasing an unrelated
// individual slot must not reset an overflow peer's existing limit.
fn bucket<'a>(
    db: &Connection,
    site: &str,
    source: &'a str,
    now: i64,
) -> Result<&'a str, StorageError> {
    if active_bucket(db, site, source, now)?.is_some() {
        return Ok(source);
    }
    if active_bucket(db, site, FALLBACK, now)?.is_some() {
        return Ok(FALLBACK);
    }
    let full: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM http_auth_limits
         WHERE site_id=?1 AND expires_at_ms>?2 AND source!='*' LIMIT 1 OFFSET ?3)",
        params![site, now, MAX_BUCKETS - 1],
        |row| row.get(0),
    )?;
    Ok(if full { FALLBACK } else { source })
}

fn read_window(row: &rusqlite::Row<'_>) -> Result<AuthAlert, StorageError> {
    Ok(AuthAlert {
        first_at_ms: to_u64(row.get(0)?)?,
        last_at_ms: to_u64(row.get(1)?)?,
        failures: to_u64(row.get(2)?)?,
        window_secs: to_u64(row.get(3)?)?,
        alert_threshold: to_u64(row.get(4)?)?,
        sources: serde_json::from_str(&row.get::<_, String>(5)?)?,
        other_failures: to_u64(row.get(6)?)?,
    })
}

impl SqliteSiteStore {
    /// Remaining delay, rounded up to seconds. A blocked request never extends it.
    pub fn auth_retry_after(
        &self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<Option<u64>, StorageError> {
        if !policy.is_valid() {
            return Err(StorageError::InvalidAuthWindow);
        }
        let now = to_i64(now)?;
        let key = source_key(peer);
        // An existing individual counter always takes precedence over overflow.
        let state = self
            .connection
            .query_row(
                "SELECT expires_at_ms, failures FROM http_auth_limits
             WHERE site_id=?1 AND source IN (?2,?3) AND expires_at_ms>?4
             ORDER BY source=?2 DESC LIMIT 1",
                params![site, key, FALLBACK, now],
                |row| Ok((row.get::<_, i64>(0)?, to_u64(row.get(1)?)?)),
            )
            .optional()?;
        Ok(state
            .filter(|(_, count)| *count >= policy.source_limit)
            .map(|(end, _)| ((end - now) as u64).div_ceil(1000)))
    }

    /// Records an unattributed failure with the default policy.
    pub fn record_auth_failure(&mut self, site: &str, now: u64) -> Result<(), StorageError> {
        self.record_peer_failure(site, None, now, AuthPolicy::default())
    }

    /// Update the persistent peer counter and site evidence in one transaction.
    pub fn record_peer_failure(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<(), StorageError> {
        self.record_peer_failure_with_notification(site, peer, now, policy, None)
    }

    /// Also enqueue one notification when this failure first reaches the
    /// window's threshold. The destination is the endpoint digest, never its URL.
    pub fn record_peer_failure_with_notification(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
        destination: Option<&str>,
    ) -> Result<(), StorageError> {
        if !policy.is_valid() {
            return Err(StorageError::InvalidAuthWindow);
        }
        let now_ms = to_i64(now)?;
        let ttl = policy.window_secs * 1000;
        let end = to_i64(now.checked_add(ttl).ok_or(StorageError::IntegerRange)?)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM http_auth_limits WHERE site_id=?1 AND expires_at_ms<=?2",
            params![site, now_ms],
        )?;
        let key = source_key(peer);
        let source = bucket(&tx, site, &key, now_ms)?;
        let written = tx.execute(
            "INSERT INTO http_auth_limits(site_id,source,expires_at_ms,failures) VALUES(?1,?2,?3,1)
             ON CONFLICT(site_id,source) DO UPDATE SET failures=failures+1",
            params![site, source, end],
        )?;
        if written != 1 {
            return Err(StorageError::InvalidAuthWindow);
        }
        let previous = {
            let mut stmt=tx.prepare(
                "SELECT first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures
                 FROM http_auth_history WHERE site_id=?1 AND first_at_ms<=?2 ORDER BY first_at_ms DESC LIMIT 1")?;
            let mut rows = stmt.query(params![site, now_ms])?;
            rows.next()?.map(read_window).transpose()?
        };
        let mut window = previous
            .filter(|w| {
                w.first_at_ms == now
                    || (w.window_secs == policy.window_secs
                        && w.alert_threshold == policy.alert_threshold
                        && now - w.first_at_ms < ttl)
            })
            .unwrap_or(AuthAlert {
                first_at_ms: now,
                last_at_ms: now,
                failures: 0,
                window_secs: policy.window_secs,
                alert_threshold: policy.alert_threshold,
                sources: Vec::new(),
                other_failures: 0,
            });
        window.failures += 1;
        window.last_at_ms = window.last_at_ms.max(now);
        if let Some(source) = peer.map(|ip| ip.to_canonical()) {
            if let Some(known) = window.sources.iter_mut().find(|s| s.source == source) {
                known.failures += 1;
            } else if window.sources.len() < MAX_SOURCES {
                window.sources.push(AuthSource {
                    source,
                    failures: 1,
                });
            } else {
                window.other_failures += 1;
            }
        } else {
            window.other_failures += 1;
        }
        let written=tx.execute(
            "INSERT INTO http_auth_history(site_id,first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(site_id,first_at_ms) DO UPDATE SET last_at_ms=excluded.last_at_ms, failures=excluded.failures,
                sources_json=excluded.sources_json, other_failures=excluded.other_failures",
            params![site,to_i64(window.first_at_ms)?,to_i64(window.last_at_ms)?,to_i64(window.failures)?,to_i64(window.window_secs)?,
                to_i64(window.alert_threshold)?,serde_json::to_string(&window.sources)?,to_i64(window.other_failures)?])?;
        if written != 1 {
            return Err(StorageError::InvalidAuthWindow);
        }
        if let Some(destination) = destination.filter(|_| window.failures == window.alert_threshold)
        {
            super::notifications::enqueue(&tx, site, destination, &window)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Show alerts from the most recent 100 windows, preserving older rows for archive.
    pub fn auth_alerts(&self, site: &str) -> Result<Vec<AuthAlert>, StorageError> {
        let mut stmt=self.connection.prepare(
            "SELECT * FROM (SELECT first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures
             FROM http_auth_history WHERE site_id=?1 ORDER BY first_at_ms DESC LIMIT 100)
             WHERE failures>=alert_threshold ORDER BY first_at_ms DESC")?;
        let mut rows = stmt.query([site])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(read_window(row)?);
        }
        Ok(items)
    }
}
