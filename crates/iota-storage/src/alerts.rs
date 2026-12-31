//! Bounded, site-scoped reads over the immutable health alert identity.

use serde::{Deserialize, Serialize};

use super::{AlertStatus, SiteHealthAlert};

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
    /// Validates the request before binding integer values to PostgreSQL.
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
