//! Append-only audit of authenticated attempts. A missing outcome means unknown,
//! including a possible interruption after the business transaction committed.

use rusqlite::{Transaction, params};
use serde::Serialize;

use super::{SqliteSiteStore, StorageError, to_i64, to_u64};

/// Trusted request metadata captured before running an operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationStart {
    /// Stable identity from the authenticated request.
    pub actor_id: String,
    /// Roles held at request time. Empty for a legacy single-token account.
    pub roles: Vec<String>,
    /// Server-defined action name.
    pub action: String,
    /// Server-defined resource template, excluding request data and query parameters.
    pub resource: String,
    /// Time supplied by the trusted caller, in Unix milliseconds.
    pub recorded_at_ms: u64,
}

/// An operation and, when known, the single response recorded for it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationEntry {
    /// Monotonic database correlation ID.
    pub id: u64,
    /// Site authorization boundary.
    pub site_id: String,
    /// Metadata remains available if the request did not finish.
    #[serde(flatten)]
    pub start: OperationStart,
    /// Response status, or None if no response was recorded.
    pub status_code: Option<u16>,
    /// Optional validated business identifier for a successful operation.
    pub target: Option<String>,
}

/// One bounded page, ordered by decreasing operation ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationPage {
    /// Matching operations.
    pub items: Vec<OperationEntry>,
    /// Exclusive cursor for the next page, present only when more rows match.
    pub next_before_id: Option<u64>,
}

pub(super) fn schema(tx: &Transaction<'_>) -> Result<(), StorageError> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS operation_audit (
             id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id > 0),
             site_id TEXT NOT NULL,
             actor_id TEXT NOT NULL,
             roles_json TEXT NOT NULL,
             action TEXT NOT NULL,
             resource TEXT NOT NULL,
             recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms >= 0)
         );
         CREATE INDEX IF NOT EXISTS operation_site ON operation_audit(site_id, id);
         CREATE INDEX IF NOT EXISTS operation_actor ON operation_audit(site_id, actor_id, id);
         CREATE TABLE IF NOT EXISTS operation_results (
             id INTEGER PRIMARY KEY REFERENCES operation_audit(id),
             status_code INTEGER NOT NULL CHECK(status_code BETWEEN 100 AND 599),
             target TEXT CHECK(target IS NULL OR status_code BETWEEN 200 AND 299)
         );",
    )?;
    // REPLACE may bypass DELETE triggers when recursive triggers are disabled.
    for table in ["operation_audit", "operation_results"] {
        tx.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS {table}_no_update BEFORE UPDATE ON {table}
             BEGIN SELECT RAISE(ABORT, 'immutable operation'); END;
             CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table}
             BEGIN SELECT RAISE(ABORT, 'immutable operation'); END;
             CREATE TRIGGER IF NOT EXISTS {table}_no_replace BEFORE INSERT ON {table}
             WHEN EXISTS(SELECT 1 FROM {table} WHERE id=NEW.id)
             BEGIN SELECT RAISE(ABORT, 'immutable operation'); END;"
        ))?;
    }
    Ok(())
}

impl SqliteSiteStore {
    /// Persists one attempt before the caller proceeds. A suppressed INSERT
    /// fails instead of returning the previous request's correlation ID.
    pub fn begin_operation(
        &mut self,
        site_id: &str,
        start: &OperationStart,
    ) -> Result<u64, StorageError> {
        if site_id.trim().is_empty()
            || start.actor_id.trim().is_empty()
            || start.roles.iter().any(|role| role.trim().is_empty())
            || start.action.trim().is_empty()
            || start.resource.trim().is_empty()
        {
            return Err(StorageError::InvalidOperation);
        }
        let id = self
            .connection
            .prepare(
                "INSERT INTO operation_audit
                 (site_id, actor_id, roles_json, action, resource, recorded_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .insert(params![
                site_id,
                start.actor_id,
                serde_json::to_string(&start.roles)?,
                start.action,
                start.resource,
                to_i64(start.recorded_at_ms)?
            ])?;
        Ok(to_u64(id)?)
    }

    /// Appends the result only if the operation belongs to this site. The primary
    /// key enforces one result per attempt even across concurrent connections.
    pub fn finish_operation(
        &mut self,
        site_id: &str,
        id: u64,
        status_code: u16,
        target: Option<&str>,
    ) -> Result<(), StorageError> {
        self.connection
            .prepare(
                "INSERT INTO operation_results(id, status_code, target)
                 SELECT id, ?3, ?4 FROM operation_audit WHERE site_id=?1 AND id=?2",
            )?
            .insert(params![site_id, to_i64(id)?, status_code, target])?;
        Ok(())
    }

    /// Filters by site and optionally by exact actor identity before paginating.
    pub fn operations(
        &self,
        site_id: &str,
        actor_id: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<OperationPage, StorageError> {
        if !(1..=100).contains(&limit)
            || before_id.is_some_and(|id| id == 0 || i64::try_from(id).is_err())
            || actor_id.is_some_and(|actor| actor.trim().is_empty())
        {
            return Err(StorageError::InvalidOperationQuery);
        }
        // Keep both filters indexable, even for sparse actor histories.
        let actor_filter = if actor_id.is_some() {
            "AND a.actor_id=?4"
        } else {
            ""
        };
        let mut statement = self.connection.prepare(&format!(
            "SELECT a.id, a.actor_id, a.roles_json, a.action, a.resource, a.recorded_at_ms,
                    r.status_code, r.target
             FROM operation_audit a LEFT JOIN operation_results r ON r.id=a.id
             WHERE a.site_id=?1 AND a.id<=?2 {actor_filter} ORDER BY a.id DESC LIMIT ?3"
        ))?;
        let upper = before_id.map_or(i64::MAX as u64, |id| id - 1);
        let mut rows = if let Some(actor) = actor_id {
            statement.query(params![site_id, to_i64(upper)?, limit + 1, actor])?
        } else {
            statement.query(params![site_id, to_i64(upper)?, limit + 1])?
        };
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(OperationEntry {
                id: to_u64(row.get(0)?)?,
                site_id: site_id.to_owned(),
                start: OperationStart {
                    actor_id: row.get(1)?,
                    roles: serde_json::from_str(&row.get::<_, String>(2)?)?,
                    action: row.get(3)?,
                    resource: row.get(4)?,
                    recorded_at_ms: to_u64(row.get(5)?)?,
                },
                status_code: row.get(6)?,
                target: row.get(7)?,
            });
        }
        let next_before_id = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(OperationPage {
            items,
            next_before_id,
        })
    }
}
