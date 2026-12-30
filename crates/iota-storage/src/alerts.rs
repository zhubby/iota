//! Bounded, site-scoped reads over the immutable health alert identity.

use rusqlite::params;
use serde::{Deserialize, Serialize};

use super::{
    AlertAction, AlertStatus, SiteHealthAlert, SqliteSiteStore, StorageError, to_i64, to_u64,
};

/// Exclusive position in descending occurrence order, including all tie breakers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthAlertCursor {
    /// Original occurrence time, preserved during replay.
    pub occurred_at_ms: u64,
    /// Agent identity within the queried site.
    pub agent_id: String,
    /// Health or connection lifecycle code.
    pub code: String,
}

/// Filters for one page of durable site-local alerts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthAlertQuery {
    /// Exact agent identity, if supplied.
    pub agent_id: Option<String>,
    /// Exact health or connection lifecycle code, if supplied.
    pub code: Option<String>,
    /// Inclusive lower time bound.
    pub from_ms: Option<u64>,
    /// Inclusive upper time bound.
    pub to_ms: Option<u64>,
    /// Last returned identity from a previous page.
    pub before: Option<HealthAlertCursor>,
    /// Page size in 1..=200, default 50.
    pub limit: u16,
}

impl Default for HealthAlertQuery {
    fn default() -> Self {
        Self {
            agent_id: None,
            code: None,
            from_ms: None,
            to_ms: None,
            before: None,
            limit: 50,
        }
    }
}

impl HealthAlertQuery {
    /// Validates the request before binding integer values to SQLite.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let end = self.to_ms.unwrap_or(i64::MAX as u64);
        (1..=200).contains(&self.limit)
            && self.from_ms.unwrap_or(0) <= end
            && i64::try_from(end).is_ok()
            && self
                .agent_id
                .as_ref()
                .is_none_or(|id| !id.trim().is_empty())
            && self
                .code
                .as_ref()
                .is_none_or(|code| !code.trim().is_empty())
            && self.before.as_ref().is_none_or(|cursor| {
                i64::try_from(cursor.occurred_at_ms).is_ok()
                    && !cursor.agent_id.trim().is_empty()
                    && !cursor.code.trim().is_empty()
            })
    }
}

/// One newest-first page of health alerts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HealthAlertPage {
    /// Matching rows in descending time, agent and code order.
    pub items: Vec<SiteHealthAlert>,
    /// Exclusive boundary for the next page, only when more rows exist.
    pub next_cursor: Option<HealthAlertCursor>,
}

/// Original identity plus current handling state, without any private audit text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AlertOverview {
    /// Site authorization boundary.
    pub site_id: String,
    /// Original Agent identity.
    pub agent_id: String,
    /// Original alert code.
    pub code: String,
    /// Original occurrence time.
    pub occurred_at_ms: u64,
    /// Latest committed handling state.
    pub status: AlertStatus,
    /// Latest revision, or zero for an open alert.
    pub revision: u64,
}

/// A bounded page of alert summaries, ordered by original occurrence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AlertOverviewPage {
    /// Matching summaries.
    pub items: Vec<AlertOverview>,
    /// Exclusive boundary for the next page, when present.
    pub next_cursor: Option<HealthAlertCursor>,
}

impl SqliteSiteStore {
    /// Reads at most one extra row to determine whether another page exists.
    pub fn query_health_alerts(
        &self,
        site_id: &str,
        query: &HealthAlertQuery,
    ) -> Result<HealthAlertPage, StorageError> {
        let page = self.query_alert_overview(site_id, query, None)?;
        let items = page
            .items
            .into_iter()
            .map(|row| SiteHealthAlert {
                site_id: row.site_id,
                occurred_at_ms: row.occurred_at_ms,
                agent_id: row.agent_id,
                code: row.code,
            })
            .collect();
        Ok(HealthAlertPage {
            items,
            next_cursor: page.next_cursor,
        })
    }

    /// Filters the latest audit state before applying the limit. Ordering depends only
    /// on the immutable alert identity, even when an operator's clock moves backwards.
    pub fn query_alert_overview(
        &self,
        site_id: &str,
        query: &HealthAlertQuery,
        status: Option<AlertStatus>,
    ) -> Result<AlertOverviewPage, StorageError> {
        if !query.is_valid() {
            return Err(StorageError::InvalidHealthAlertQuery);
        }
        let cursor = query.before.as_ref();
        let before = cursor.map(|c| c.occurred_at_ms);
        let end = query
            .to_ms
            .into_iter()
            .chain(before)
            .min()
            .unwrap_or(i64::MAX as u64);
        let state_filter = match status {
            None => "",
            Some(AlertStatus::Open) => "AND a.action IS NULL",
            Some(AlertStatus::Acknowledged) => "AND a.action IN ('acknowledge', 'note')",
            Some(AlertStatus::Resolved) => "AND a.action='resolve'",
        };
        let mut statement = self.connection.prepare(&format!(
            "SELECT h.occurred_at_ms, h.agent_id, h.code, a.action, coalesce(a.revision,0)
             FROM site_health_alerts h
             LEFT JOIN site_health_alert_audit a
               ON a.site_id=h.site_id AND a.agent_id=h.agent_id AND a.code=h.code
              AND a.occurred_at_ms=h.occurred_at_ms AND a.revision = (
                   SELECT max(x.revision) FROM site_health_alert_audit x
                   WHERE x.site_id=h.site_id AND x.agent_id=h.agent_id AND x.code=h.code
                     AND x.occurred_at_ms=h.occurred_at_ms)
             WHERE h.site_id = ?1 AND h.occurred_at_ms BETWEEN ?2 AND ?3
               AND (?4 IS NULL OR h.agent_id = ?4)
               AND (?5 IS NULL OR h.code = ?5)
               AND (?6 IS NULL OR (h.occurred_at_ms, h.agent_id, h.code) < (?6, ?7, ?8))
               {state_filter}
             ORDER BY h.occurred_at_ms DESC, h.agent_id DESC, h.code DESC
             LIMIT ?9"
        ))?;
        let rows = statement.query_map(
            params![
                site_id,
                to_i64(query.from_ms.unwrap_or(0))?,
                to_i64(end)?,
                query.agent_id,
                query.code,
                before.map(to_i64).transpose()?,
                cursor.map(|c| &c.agent_id),
                cursor.map(|c| &c.code),
                query.limit + 1
            ],
            |row| {
                let status = match row.get::<_, Option<String>>(3)? {
                    Some(action) => AlertAction::decode(&action)?.status(),
                    None => AlertStatus::Open,
                };
                Ok(AlertOverview {
                    site_id: site_id.to_owned(),
                    status,
                    revision: to_u64(row.get(4)?)?,
                    occurred_at_ms: to_u64(row.get(0)?)?,
                    agent_id: row.get(1)?,
                    code: row.get(2)?,
                })
            },
        )?;
        let mut items = rows.collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if items.len() > usize::from(query.limit) {
            items.pop();
            items.last().map(|item| HealthAlertCursor {
                occurred_at_ms: item.occurred_at_ms,
                agent_id: item.agent_id.clone(),
                code: item.code.clone(),
            })
        } else {
            None
        };
        Ok(AlertOverviewPage { items, next_cursor })
    }
}
