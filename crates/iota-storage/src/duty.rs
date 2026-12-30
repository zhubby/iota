//! Assignment history is independent of incident handling. Reassigning an
//! incident never acknowledges it, grants authority or resets its deadlines.

use rusqlite::{OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    AccountRecord, AlertStatus, IncidentSeverity, SqliteSiteStore, StorageError,
    alert_audit::valid_request_id, incidents, to_i64, to_u64, valid_actor_id,
};

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 16 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS security_incident_assignments (
                site_id TEXT NOT NULL, incident_id INTEGER NOT NULL,
                revision INTEGER NOT NULL CHECK(revision>0),
                actor_id TEXT NOT NULL, assignee_id TEXT,
                recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms>=0),
                request_id TEXT NOT NULL,
                PRIMARY KEY(site_id,incident_id,revision), UNIQUE(site_id,request_id),
                FOREIGN KEY(site_id,incident_id) REFERENCES security_incidents(site_id,id)
             ) WITHOUT ROWID;
             CREATE TRIGGER IF NOT EXISTS incident_assignment_no_update
             BEFORE UPDATE ON security_incident_assignments
             BEGIN SELECT RAISE(ABORT,'immutable incident assignment'); END;
             CREATE TRIGGER IF NOT EXISTS incident_assignment_no_delete
             BEFORE DELETE ON security_incident_assignments
             BEGIN SELECT RAISE(ABORT,'immutable incident assignment'); END;
             CREATE TRIGGER IF NOT EXISTS incident_assignment_append
             BEFORE INSERT ON security_incident_assignments
             WHEN NEW.revision != 1 + coalesce((SELECT max(revision) FROM security_incident_assignments
                    WHERE site_id=NEW.site_id AND incident_id=NEW.incident_id),0)
               OR EXISTS(SELECT 1 FROM security_incident_assignments
                    WHERE site_id=NEW.site_id AND request_id=NEW.request_id)
             BEGIN SELECT RAISE(ABORT,'conflicting incident assignment'); END;
             CREATE INDEX IF NOT EXISTS incidents_opened ON security_incidents(site_id,opened_at_ms);",
        )?;
    }
    tx.prepare(
        "SELECT site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id
         FROM security_incident_assignments LIMIT 0",
    )?;
    Ok(())
}

/// Selector evaluated against the most recent assignment.
#[derive(Clone, Copy, Debug)]
pub enum AssignmentFilter<'a> {
    /// Include incidents assigned to this actor.
    AssignedTo(&'a str),
    /// Include incidents without an assignee, including explicit releases.
    Unassigned,
}

/// All conditions are applied before limiting the page size.
pub struct IncidentQuery<'a> {
    /// Latest manual handling state.
    pub status: Option<AlertStatus>,
    /// Current incident severity.
    pub severity: Option<IncidentSeverity>,
    /// Whether a missed human deadline has been recorded.
    pub escalated: Option<bool>,
    /// Current assignment scope.
    pub assignment: Option<AssignmentFilter<'a>>,
    /// Exclusive incident ID cursor.
    pub before_id: Option<u64>,
    /// Requested page size.
    pub limit: u16,
}

/// Assignment command. An explicit null releases the current assignment.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentChange {
    /// Managed operator to assign, or null to release.
    #[serde(deserialize_with = "Option::deserialize")]
    pub assignee_id: Option<String>,
    /// Expected latest assignment revision, independent of handling revision.
    pub expected_revision: u64,
    /// Idempotency key scoped to this site's assignment commands.
    pub request_id: String,
}

/// Immutable evidence for one assignment, handoff or release.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentEntry {
    /// Monotonic revision within this incident, starting at one.
    pub revision: u64,
    /// Authenticated operator who changed the assignment.
    pub actor_id: String,
    /// Assigned operator, or null after release.
    #[serde(deserialize_with = "Option::deserialize")]
    pub assignee_id: Option<String>,
    /// Time of the original commit, in Unix milliseconds.
    pub recorded_at_ms: u64,
    /// Idempotency key chosen by the caller.
    pub request_id: String,
}

/// Latest changes first, independent of clock adjustments.
#[derive(Debug, Serialize)]
pub struct AssignmentPage {
    /// Assignment history for one incident.
    pub items: Vec<AssignmentEntry>,
    /// Exclusive cursor or None for the final page.
    pub next_before_revision: Option<u64>,
}

/// Site-local incident timings grouped by opening time.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct IncidentStats {
    /// All incidents opened in the query interval.
    pub total: u64,
    /// Awaiting acknowledgement.
    pub open: u64,
    /// Acknowledged but unresolved.
    pub acknowledged: u64,
    /// Resolved by an operator.
    pub resolved: u64,
    /// Unresolved incidents with no current assignment.
    pub unassigned: u64,
    /// Missed acknowledgement deadlines, including past misses.
    pub ack_overdue: u64,
    /// Missed resolution deadlines, including past misses.
    pub resolution_overdue: u64,
    /// Mean opening-to-acknowledgement time across completed acknowledgements.
    pub avg_ack_ms: Option<u64>,
    /// Mean acknowledgement-to-resolution time across completed resolutions.
    pub avg_resolution_ms: Option<u64>,
}

fn entry(row: &Row<'_>) -> rusqlite::Result<AssignmentEntry> {
    Ok(AssignmentEntry {
        revision: to_u64(row.get("revision")?)?,
        actor_id: row.get("actor_id")?,
        assignee_id: row.get("assignee_id")?,
        recorded_at_ms: to_u64(row.get("recorded_at_ms")?)?,
        request_id: row.get("request_id")?,
    })
}

pub(super) fn eligible(account: &AccountRecord, now_ms: u64) -> bool {
    let has = |name: &str| account.roles.iter().any(|role| role == name);
    account.active_at(now_ms) && (has("admin") || has("auditor") && has("operator"))
}

impl SqliteSiteStore {
    /// Active managed accounts allowed to handle security incidents, in ID order.
    pub fn on_call_actors(&self, site: &str, now_ms: u64) -> Result<Vec<String>, StorageError> {
        Ok(self
            .accounts(site)?
            .into_iter()
            .filter(|account| eligible(account, now_ms))
            .map(|account| account.actor_id)
            .collect())
    }

    /// Assign a site-local handler. Revalidate both identities under the write
    /// lock. A replay returns its original receipt even after a later handoff.
    pub fn assign_security_incident(
        &mut self,
        site: &str,
        id: u64,
        change: &AssignmentChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<AssignmentEntry, StorageError> {
        if !valid_actor_id(actor_id)
            || !valid_request_id(&change.request_id)
            || change.expected_revision >= i64::MAX as u64
            || change
                .assignee_id
                .as_deref()
                .is_some_and(|id| !valid_actor_id(id))
        {
            return Err(StorageError::InvalidAlertAction);
        }
        // Reuse account() on this connection, inside the immediate transaction.
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if !self
            .account(site, actor_id)?
            .is_some_and(|a| a.revision == actor_revision && eligible(&a, now_ms))
        {
            return Err(StorageError::AccountConflict);
        }
        let (_, status) = incidents::require_incident(&tx, site, id)?;
        let previous = tx
            .query_row(
                "SELECT * FROM security_incident_assignments WHERE site_id=?1 AND request_id=?2",
                params![site, change.request_id],
                |row| Ok((to_u64(row.get("incident_id")?)?, entry(row)?)),
            )
            .optional()?;
        if let Some((original, receipt)) = previous {
            if original != id
                || receipt.actor_id != actor_id
                || receipt.revision != change.expected_revision + 1
                || receipt.assignee_id != change.assignee_id
            {
                return Err(StorageError::AlertConflict);
            }
            tx.commit()?;
            return Ok(receipt);
        }
        let incident = to_i64(id)?;
        let (revision, current) = tx
            .query_row(
                "SELECT revision,assignee_id FROM security_incident_assignments
             WHERE site_id=?1 AND incident_id=?2 ORDER BY revision DESC LIMIT 1",
                params![site, incident],
                |r| Ok((to_u64(r.get(0)?)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()?
            .unwrap_or_default();
        if status == AlertStatus::Resolved
            || revision != change.expected_revision
            || current == change.assignee_id
        {
            return Err(StorageError::AlertConflict);
        }
        if let Some(target) = &change.assignee_id {
            if !self
                .account(site, target)?
                .is_some_and(|a| eligible(&a, now_ms))
            {
                return Err(StorageError::AlertConflict);
            }
        }
        let now = to_i64(now_ms)?;
        incidents::advance_due(&tx, site, now, Some(incident))?;
        if tx.execute(
            "INSERT INTO security_incident_assignments
                 (site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                site,
                incident,
                to_i64(revision + 1)?,
                actor_id,
                change.assignee_id,
                now,
                change.request_id
            ],
        )? != 1
        {
            return Err(StorageError::InvalidOperation);
        }
        let receipt = tx.query_row(
            "SELECT * FROM security_incident_assignments WHERE site_id=?1 AND request_id=?2",
            params![site, change.request_id],
            entry,
        )?;
        tx.commit()?;
        Ok(receipt)
    }

    /// Read one page of assignment history, without consulting present-day roles.
    pub fn incident_assignments(
        &self,
        site: &str,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AssignmentPage, StorageError> {
        let upper = incidents::upper_bound(before_revision, limit)?;
        incidents::require_incident(&self.connection, site, id)?;
        let mut stmt = self.connection.prepare(
            "SELECT * FROM security_incident_assignments WHERE site_id=?1 AND incident_id=?2
             AND revision<=?3 ORDER BY revision DESC LIMIT ?4",
        )?;
        let mut items = stmt
            .query_map(params![site, to_i64(id)?, upper, limit + 1], entry)?
            .collect::<Result<Vec<_>, _>>()?;
        let next_before_revision = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.revision)
        } else {
            None
        };
        Ok(AssignmentPage {
            items,
            next_before_revision,
        })
    }

    /// Measure all site incidents opened in [from_ms, to_ms). Use each stage's
    /// first and last action so that notes and reassignments cannot skew means.
    pub fn incident_stats(
        &self,
        site: &str,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<IncidentStats, StorageError> {
        if to_ms.is_some_and(|end| end <= from_ms.unwrap_or(0))
            || from_ms
                .into_iter()
                .chain(to_ms)
                .any(|v| i64::try_from(v).is_err())
        {
            return Err(StorageError::InvalidOperationQuery);
        }
        let mean = |n: Option<i64>| n.map(to_u64).transpose();
        Ok(self.connection.query_row(
            "SELECT count(*),
                count(*) FILTER (WHERE ack.revision IS NULL),
                count(*) FILTER (WHERE ack.revision IS NOT NULL AND last.action!='resolve'),
                count(*) FILTER (WHERE last.action='resolve'),
                count(*) FILTER (WHERE last.action IS NOT 'resolve' AND duty.assignee_id IS NULL),
                count(*) FILTER (WHERE i.escalated_at_ms IS NOT NULL OR
                    (ack.revision IS NULL AND i.ack_due_at_ms<=?4)),
                count(*) FILTER (WHERE i.resolution_escalated_at_ms IS NOT NULL OR
                    (last.action IS NOT 'resolve' AND i.resolution_due_at_ms<=?4)),
                CAST(avg(max(0,ack.recorded_at_ms-i.opened_at_ms)) AS INTEGER),
                CAST(avg(max(0,last.recorded_at_ms-ack.recorded_at_ms))
                    FILTER (WHERE last.action='resolve') AS INTEGER)
             FROM security_incidents i
             LEFT JOIN security_incident_audit ack
               ON ack.site_id=i.site_id AND ack.incident_id=i.id AND ack.revision=1
             LEFT JOIN security_incident_audit last
               ON last.site_id=i.site_id AND last.incident_id=i.id AND last.revision=(
                   SELECT max(revision) FROM security_incident_audit
                   WHERE site_id=i.site_id AND incident_id=i.id)
             LEFT JOIN security_incident_assignments duty
               ON duty.site_id=i.site_id AND duty.incident_id=i.id AND duty.revision=(
                   SELECT max(revision) FROM security_incident_assignments
                   WHERE site_id=i.site_id AND incident_id=i.id)
             WHERE i.site_id=?1 AND i.opened_at_ms>=?2 AND (?3 IS NULL OR i.opened_at_ms<?3)",
            params![
                site,
                to_i64(from_ms.unwrap_or_default())?,
                to_ms.map(to_i64).transpose()?,
                to_i64(now_ms)?
            ],
            |row| {
                Ok(IncidentStats {
                    total: to_u64(row.get(0)?)?,
                    open: to_u64(row.get(1)?)?,
                    acknowledged: to_u64(row.get(2)?)?,
                    resolved: to_u64(row.get(3)?)?,
                    unassigned: to_u64(row.get(4)?)?,
                    ack_overdue: to_u64(row.get(5)?)?,
                    resolution_overdue: to_u64(row.get(6)?)?,
                    avg_ack_ms: mean(row.get(7)?)?,
                    avg_resolution_ms: mean(row.get(8)?)?,
                })
            },
        )?)
    }
}
