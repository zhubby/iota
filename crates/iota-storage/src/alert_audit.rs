//! Human handling of durable alerts. The IPC receipt path never writes this log.

use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{SiteHealthAlert, SqliteSiteStore, StorageError, to_i64, to_u64};

/// An operator's action on a single site-local alert.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAction {
    /// Take responsibility for an open alert.
    Acknowledge,
    /// Append a progress note without closing the alert.
    Note,
    /// Complete handling and leave a resolution.
    Resolve,
}

impl AlertAction {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Acknowledge => "acknowledge",
            Self::Note => "note",
            Self::Resolve => "resolve",
        }
    }

    pub(super) fn decode(value: &str) -> rusqlite::Result<Self> {
        match value {
            "acknowledge" => Ok(Self::Acknowledge),
            "note" => Ok(Self::Note),
            "resolve" => Ok(Self::Resolve),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }

    pub(super) fn status(self) -> AlertStatus {
        match self {
            Self::Acknowledge | Self::Note => AlertStatus::Acknowledged,
            Self::Resolve => AlertStatus::Resolved,
        }
    }
}

/// Current human handling state, independent of transport delivery.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    /// No actions yet.
    Open,
    /// Acknowledged, possibly with progress notes.
    Acknowledged,
    /// Handling is complete. No further action is permitted.
    Resolved,
}

/// Request fields supplied by a caller. Actor and recording time come from the service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertChange {
    /// Requested state transition or note.
    pub action: AlertAction,
    /// Revision observed by the operator, zero for an open alert.
    pub expected_revision: u64,
    /// Site-local idempotency key.
    pub request_id: String,
    /// Operator text, optional only for acknowledgement.
    #[serde(default)]
    pub note: String,
}

/// One immutable operation, ordered by per-alert revision even across clock changes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AlertAuditEntry {
    /// Revision after the operation.
    pub revision: u64,
    /// Committed action.
    pub action: AlertAction,
    /// Authenticated operator.
    pub actor_id: String,
    /// Recording time supplied by the trusted caller.
    pub recorded_at_ms: u64,
    /// Site-local idempotency key.
    pub request_id: String,
    /// Original operator text.
    pub note: String,
    /// Resulting state.
    pub status: AlertStatus,
}

/// A bounded, newest-revision-first audit page for one alert.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AlertAuditPage {
    /// Committed operations.
    pub items: Vec<AlertAuditEntry>,
    /// Exclusive revision boundary for the next page, when present.
    pub next_before_revision: Option<u64>,
}

pub(super) fn schema(tx: &Transaction<'_>) -> Result<(), StorageError> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS site_health_alert_audit (
             site_id TEXT NOT NULL, agent_id TEXT NOT NULL, code TEXT NOT NULL,
             occurred_at_ms INTEGER NOT NULL,
             revision INTEGER NOT NULL CHECK(revision > 0),
             action TEXT NOT NULL CHECK(action IN ('acknowledge', 'note', 'resolve')),
             actor_id TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL,
             request_id TEXT NOT NULL, note TEXT NOT NULL,
             PRIMARY KEY(site_id, agent_id, code, occurred_at_ms, revision),
             UNIQUE(site_id, request_id),
             FOREIGN KEY(site_id, agent_id, code, occurred_at_ms)
               REFERENCES site_health_alerts(site_id, agent_id, code, occurred_at_ms)
         ) WITHOUT ROWID;
         CREATE TRIGGER IF NOT EXISTS alert_audit_no_update BEFORE UPDATE ON site_health_alert_audit
         BEGIN SELECT RAISE(ABORT, 'immutable alert audit'); END;
         CREATE TRIGGER IF NOT EXISTS alert_audit_no_delete BEFORE DELETE ON site_health_alert_audit
         BEGIN SELECT RAISE(ABORT, 'immutable alert audit'); END;
         CREATE TRIGGER IF NOT EXISTS alert_audit_no_replace BEFORE INSERT ON site_health_alert_audit
         WHEN EXISTS(SELECT 1 FROM site_health_alert_audit
                     WHERE site_id = NEW.site_id AND request_id = NEW.request_id)
           OR EXISTS(SELECT 1 FROM site_health_alert_audit
                     WHERE site_id = NEW.site_id AND agent_id = NEW.agent_id AND code = NEW.code
                       AND occurred_at_ms = NEW.occurred_at_ms AND revision = NEW.revision)
         BEGIN SELECT RAISE(ABORT, 'immutable alert audit'); END;",
    )?;
    Ok(())
}

fn require_alert(connection: &Connection, alert: &SiteHealthAlert) -> Result<(), StorageError> {
    if alert.site_id.trim().is_empty()
        || alert.agent_id.trim().is_empty()
        || alert.code.trim().is_empty()
        || i64::try_from(alert.occurred_at_ms).is_err()
    {
        return Err(StorageError::InvalidAlertAction);
    }
    connection
        .query_row(
            "SELECT 1 FROM site_health_alerts
         WHERE site_id=?1 AND agent_id=?2 AND code=?3 AND occurred_at_ms=?4",
            params![
                alert.site_id,
                alert.agent_id,
                alert.code,
                to_i64(alert.occurred_at_ms)?
            ],
            |_| Ok(()),
        )
        .optional()?
        .ok_or(StorageError::HealthAlertNotFound)
}

pub(super) fn audit_entry(row: &Row<'_>) -> rusqlite::Result<AlertAuditEntry> {
    let action = AlertAction::decode(&row.get::<_, String>("action")?)?;
    Ok(AlertAuditEntry {
        revision: to_u64(row.get("revision")?)?,
        action,
        actor_id: row.get("actor_id")?,
        recorded_at_ms: to_u64(row.get("recorded_at_ms")?)?,
        request_id: row.get("request_id")?,
        note: row.get("note")?,
        status: action.status(),
    })
}

pub(super) fn valid_request_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl AlertChange {
    pub(super) fn matches_entry(&self, entry: &AlertAuditEntry, actor_id: &str) -> bool {
        entry.actor_id == actor_id
            && entry.action == self.action
            && entry.note == self.note
            && entry.revision == self.expected_revision + 1
    }

    pub(super) fn permits(&self, revision: u64, status: AlertStatus) -> bool {
        self.expected_revision == revision
            && matches!(
                (status, self.action),
                (AlertStatus::Open, AlertAction::Acknowledge)
                    | (
                        AlertStatus::Acknowledged,
                        AlertAction::Note | AlertAction::Resolve
                    )
            )
    }

    pub(super) fn is_valid(&self) -> bool {
        self.expected_revision < i64::MAX as u64
            && valid_request_id(&self.request_id)
            && self.note.chars().count() <= 1000
            && self
                .note
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            && (self.action == AlertAction::Acknowledge || !self.note.trim().is_empty())
    }
}

impl SqliteSiteStore {
    /// Serializes concurrent writers and replays an identical request with its original time.
    pub fn record_alert_action(
        &mut self,
        alert: &SiteHealthAlert,
        change: &AlertChange,
        actor_id: &str,
        recorded_at_ms: u64,
    ) -> Result<AlertAuditEntry, StorageError> {
        if !change.is_valid() || actor_id.trim().is_empty() {
            return Err(StorageError::InvalidAlertAction);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_alert(&tx, alert)?;
        let occurred = to_i64(alert.occurred_at_ms)?;
        let previous = tx
            .query_row(
                "SELECT * FROM site_health_alert_audit WHERE site_id=?1 AND request_id=?2",
                params![alert.site_id, change.request_id],
                |row| {
                    Ok((
                        row.get::<_, String>("agent_id")? == alert.agent_id
                            && row.get::<_, String>("code")? == alert.code
                            && row.get::<_, i64>("occurred_at_ms")? == occurred,
                        audit_entry(row)?,
                    ))
                },
            )
            .optional()?;
        if let Some((same_alert, entry)) = previous {
            if !same_alert || !change.matches_entry(&entry, actor_id) {
                return Err(StorageError::AlertConflict);
            }
            tx.commit()?;
            return Ok(entry);
        }

        let (revision, status) = tx
            .query_row(
                "SELECT revision, action FROM site_health_alert_audit
             WHERE site_id=?1 AND agent_id=?2 AND code=?3 AND occurred_at_ms=?4
             ORDER BY revision DESC LIMIT 1",
                params![alert.site_id, alert.agent_id, alert.code, occurred],
                |row| {
                    Ok((
                        to_u64(row.get(0)?)?,
                        AlertAction::decode(&row.get::<_, String>(1)?)?.status(),
                    ))
                },
            )
            .optional()?
            .unwrap_or((0, AlertStatus::Open));
        if !change.permits(revision, status) {
            return Err(StorageError::AlertConflict);
        }

        tx.execute(
            "INSERT INTO site_health_alert_audit (
                 site_id, agent_id, code, occurred_at_ms, revision, action, actor_id,
                 recorded_at_ms, request_id, note
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                alert.site_id,
                alert.agent_id,
                alert.code,
                occurred,
                to_i64(revision + 1)?,
                change.action.as_str(),
                actor_id,
                to_i64(recorded_at_ms)?,
                change.request_id,
                change.note
            ],
        )?;
        // A suppressed insert must never be reported as a successful acknowledgement.
        let entry = tx.query_row(
            "SELECT * FROM site_health_alert_audit WHERE site_id=?1 AND request_id=?2",
            params![alert.site_id, change.request_id],
            audit_entry,
        )?;
        tx.commit()?;
        Ok(entry)
    }

    /// Reads one bounded page of audit history, excluding the cursor revision itself.
    pub fn alert_audit(
        &self,
        alert: &SiteHealthAlert,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, StorageError> {
        if !(1..=200).contains(&limit)
            || before_revision.is_some_and(|n| n == 0 || i64::try_from(n).is_err())
        {
            return Err(StorageError::InvalidHealthAlertQuery);
        }
        require_alert(&self.connection, alert)?;
        let mut statement = self.connection.prepare(
            "SELECT * FROM site_health_alert_audit
             WHERE site_id=?1 AND agent_id=?2 AND code=?3 AND occurred_at_ms=?4 AND revision<=?5
             ORDER BY revision DESC LIMIT ?6",
        )?;
        let upper = before_revision.map_or(i64::MAX as u64, |n| n - 1);
        let mut items = statement
            .query_map(
                params![
                    alert.site_id,
                    alert.agent_id,
                    alert.code,
                    to_i64(alert.occurred_at_ms)?,
                    to_i64(upper)?,
                    limit + 1
                ],
                audit_entry,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let next_before_revision = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.revision)
        } else {
            None
        };
        Ok(AlertAuditPage {
            items,
            next_before_revision,
        })
    }
}
