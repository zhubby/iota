//! Site-local security incidents. Automatic recovery and human resolution are
//! separate facts, and a retried command never appends a second audit entry.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    AlertAction, AlertAuditEntry, AlertAuditPage, AlertChange, AlertStatus, AssignmentFilter,
    IncidentQuery, SqliteSiteStore, StorageError, alert_audit::audit_entry, ensure_column, to_i64,
    to_u64, valid_actor_id,
};

/// Current urgency, independent of automatic recovery and manual handling.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    /// Policy rejection or failed notification delivery.
    Warning,
    /// Authentication or archive failures, or an overdue warning.
    High,
    /// Dead letter, overdue high-severity incident or missed resolution deadline.
    Critical,
}

impl IncidentSeverity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    fn decode(value: &str) -> rusqlite::Result<Self> {
        match value {
            "warning" => Ok(Self::Warning),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

const HIGH_ACK_MS: i64 = 5 * 60_000;
const WARNING_ACK_MS: i64 = 15 * 60_000;
const RESOLUTION_MS: i64 = 60 * 60_000;

/// A security incident summary without operator notes or private destination details.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SecurityIncident {
    /// Stable database identifier. All lookups also require the site.
    pub id: u64,
    /// Authentication, notification, archive or rejected-policy event.
    pub kind: String,
    /// Authentication window's starting time, policy audit ID, or None for archives.
    pub reference: Option<u64>,
    /// Start of the originating window or first failed attempt.
    pub first_at_ms: u64,
    /// Time of the threshold crossing or first failure used for response metrics.
    pub opened_at_ms: u64,
    /// Latest observed failure.
    pub last_at_ms: u64,
    /// Window failure count or number of related failures.
    pub occurrences: u64,
    /// First successful automatic retry, if known.
    pub recovered_at_ms: Option<u64>,
    /// Current urgency after any escalations or dead-letter transition.
    pub severity: IncidentSeverity,
    /// Acknowledgement deadline fixed at incident creation.
    pub ack_due_at_ms: u64,
    /// Deadline missed before acknowledgement, even after later resolution.
    pub escalated_at_ms: Option<u64>,
    /// Resolution deadline fixed at the first acknowledgement.
    pub resolution_due_at_ms: Option<u64>,
    /// Deadline missed before resolution, even after later resolution.
    pub resolution_escalated_at_ms: Option<u64>,
    /// Latest manual state.
    pub status: AlertStatus,
    /// Latest human action revision. Zero until acknowledged.
    pub revision: u64,
    /// Last designated operator, retained as evidence after resolution.
    pub assignee_id: Option<String>,
    /// Independent assignment revision. Zero until the first assignment.
    pub assignment_revision: u64,
}

/// One page in descending incident creation order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IncidentPage {
    /// Matching incident summaries.
    pub items: Vec<SecurityIncident>,
    /// Exclusive pagination cursor if more results exist.
    pub next_before_id: Option<u64>,
}

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 14 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS security_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id>0),
                site_id TEXT NOT NULL, kind TEXT NOT NULL
                    CHECK(kind IN ('auth_failure','archive_failure','notification_failure','policy_rejected')),
                reference INTEGER CHECK(reference>=0),
                first_at_ms INTEGER NOT NULL CHECK(first_at_ms>=0),
                last_at_ms INTEGER NOT NULL CHECK(last_at_ms>=first_at_ms),
                occurrences INTEGER NOT NULL CHECK(occurrences>0),
                recovered_at_ms INTEGER CHECK(recovered_at_ms>=last_at_ms),
                CHECK((kind='archive_failure')=(reference IS NULL)),
                UNIQUE(site_id,id), UNIQUE(site_id,kind,reference)
             );
             CREATE UNIQUE INDEX IF NOT EXISTS one_archive_outage ON security_incidents(site_id)
                WHERE kind='archive_failure' AND recovered_at_ms IS NULL;
             CREATE TABLE IF NOT EXISTS security_incident_audit (
                site_id TEXT NOT NULL, incident_id INTEGER NOT NULL,
                revision INTEGER NOT NULL CHECK(revision>0),
                action TEXT NOT NULL CHECK(action IN ('acknowledge','note','resolve')),
                actor_id TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms>=0),
                request_id TEXT NOT NULL, note TEXT NOT NULL,
                PRIMARY KEY(site_id,incident_id,revision), UNIQUE(site_id,request_id),
                FOREIGN KEY(site_id,incident_id) REFERENCES security_incidents(site_id,id)
             ) WITHOUT ROWID;
             CREATE TRIGGER IF NOT EXISTS incident_audit_no_update BEFORE UPDATE ON security_incident_audit
                BEGIN SELECT RAISE(ABORT,'immutable incident audit'); END;
             CREATE TRIGGER IF NOT EXISTS incident_audit_no_delete BEFORE DELETE ON security_incident_audit
                BEGIN SELECT RAISE(ABORT,'immutable incident audit'); END;
             CREATE TRIGGER IF NOT EXISTS incident_audit_no_replace BEFORE INSERT ON security_incident_audit
                WHEN EXISTS(SELECT 1 FROM security_incident_audit WHERE site_id=NEW.site_id AND
                    incident_id=NEW.incident_id AND revision=NEW.revision)
                  OR EXISTS(SELECT 1 FROM security_incident_audit WHERE site_id=NEW.site_id AND request_id=NEW.request_id)
                BEGIN SELECT RAISE(ABORT,'immutable incident audit'); END;
             INSERT INTO security_incidents(site_id,kind,reference,first_at_ms,last_at_ms,occurrences)
                SELECT site_id,'auth_failure',first_at_ms,first_at_ms,last_at_ms,failures
                FROM http_auth_history WHERE failures>=alert_threshold ORDER BY site_id,first_at_ms
                ON CONFLICT(site_id,kind,reference) DO NOTHING;",
        )?;
    }
    if version < 15 {
        migrate_deadlines(tx)?;
    }

    tx.prepare(
        "SELECT id,site_id,kind,reference,first_at_ms,last_at_ms,occurrences,recovered_at_ms,
        severity,ack_due_at_ms,escalated_at_ms,resolution_due_at_ms,resolution_escalated_at_ms,
        next_escalation_at_ms FROM security_incidents LIMIT 0",
    )?;
    tx.prepare("SELECT site_id,incident_id,revision,action,actor_id,recorded_at_ms,request_id,note FROM security_incident_audit LIMIT 0")?;
    // The first failure may already meet the configured threshold. Subsequent
    // failures update the same window's facts without changing the human state.
    for (suffix, operation) in [("insert", "INSERT"), ("update", "UPDATE OF failures")] {
        tx.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS security_auth_{suffix} AFTER {operation} ON http_auth_history
             WHEN NEW.failures>=NEW.alert_threshold
             BEGIN
                INSERT INTO security_incidents(site_id,kind,reference,first_at_ms,last_at_ms,occurrences)
                VALUES(NEW.site_id,'auth_failure',NEW.first_at_ms,NEW.first_at_ms,NEW.last_at_ms,NEW.failures)
                ON CONFLICT(site_id,kind,reference) DO UPDATE
                    SET last_at_ms=excluded.last_at_ms,occurrences=excluded.occurrences;
                SELECT RAISE(ABORT,'security incident not recorded') WHERE changes()!=1;
             END;"
        ))?;
    }
    Ok(())
}

fn migrate_deadlines(tx: &Transaction<'_>) -> Result<(), StorageError> {
    for (name, definition) in [
        (
            "severity",
            "TEXT NOT NULL DEFAULT 'warning' CHECK(severity IN ('warning','high','critical'))",
        ),
        (
            "ack_due_at_ms",
            "INTEGER NOT NULL DEFAULT 0 CHECK(ack_due_at_ms>=0)",
        ),
        (
            "escalated_at_ms",
            "INTEGER CHECK(escalated_at_ms=ack_due_at_ms)",
        ),
        (
            "resolution_due_at_ms",
            "INTEGER CHECK(resolution_due_at_ms>=0)",
        ),
        (
            "resolution_escalated_at_ms",
            "INTEGER CHECK(resolution_escalated_at_ms=resolution_due_at_ms)",
        ),
        (
            "next_escalation_at_ms",
            "INTEGER CHECK(next_escalation_at_ms>=0)",
        ),
    ] {
        ensure_column(tx, "security_incidents", name, definition)?;
    }

    // A retained notification gives the exact threshold time. Older windows
    // without that evidence use the last failure as a conservative upper bound.
    // No wall clock is consulted: unfinished work is caught up by the next sweep.
    tx.execute_batch(&format!(
        "UPDATE security_incidents AS i SET
            ack_due_at_ms=min({max},CASE kind
               WHEN 'auth_failure' THEN coalesce((
                   SELECT n.triggered_at_ms FROM http_auth_notifications n
                   WHERE n.site_id=i.site_id AND n.first_at_ms=i.reference
               ),last_at_ms)+{HIGH_ACK_MS}
               WHEN 'archive_failure' THEN first_at_ms+{HIGH_ACK_MS}
               ELSE first_at_ms+{WARNING_ACK_MS} END),
            resolution_due_at_ms=(
               SELECT min({max},a.recorded_at_ms+{RESOLUTION_MS}) FROM security_incident_audit a
               WHERE a.site_id=i.site_id AND a.incident_id=i.id AND a.revision=1)
          WHERE ack_due_at_ms=0;
         UPDATE security_incidents AS i SET
            escalated_at_ms=CASE WHEN EXISTS(
                SELECT 1 FROM security_incident_audit a WHERE a.site_id=i.site_id
                AND a.incident_id=i.id AND a.revision=1 AND a.recorded_at_ms>=i.ack_due_at_ms
            ) THEN ack_due_at_ms END,
            resolution_escalated_at_ms=CASE WHEN EXISTS(
                SELECT 1 FROM security_incident_audit a WHERE a.site_id=i.site_id
                AND a.incident_id=i.id AND a.revision>1 AND a.recorded_at_ms>=i.resolution_due_at_ms
            ) THEN resolution_due_at_ms END;
         UPDATE security_incidents AS i SET
            severity=CASE
                WHEN resolution_escalated_at_ms IS NOT NULL THEN 'critical'
                WHEN kind IN ('auth_failure','archive_failure') THEN
                    CASE WHEN escalated_at_ms IS NULL THEN 'high' ELSE 'critical' END
                WHEN escalated_at_ms IS NOT NULL THEN 'high' ELSE 'warning' END,
            next_escalation_at_ms=CASE
                WHEN resolution_due_at_ms IS NULL THEN ack_due_at_ms
                WHEN resolution_escalated_at_ms IS NULL AND NOT EXISTS(
                  SELECT 1 FROM security_incident_audit a WHERE a.site_id=i.site_id
                  AND a.incident_id=i.id AND a.action='resolve'
                ) THEN resolution_due_at_ms END;
         CREATE INDEX IF NOT EXISTS incident_due ON security_incidents(site_id,next_escalation_at_ms)
            WHERE next_escalation_at_ms IS NOT NULL;",
        max = i64::MAX,
    ))?;
    tx.query_row(
        "SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM security_incidents WHERE ack_due_at_ms=0)",
        [],
        |_| Ok(()),
    )?;
    Ok(())
}

/// Dead-letter urgency is independent of missed deadlines. Never pretend that
/// an acknowledgement was overdue solely because automatic attempts ran out.
pub(super) fn mark_dead_letter(
    tx: &Transaction<'_>,
    site: &str,
    first_at_ms: u64,
) -> Result<(), StorageError> {
    let count = tx.execute(
        "UPDATE security_incidents SET severity='critical'
         WHERE site_id=?1 AND kind='notification_failure' AND reference=?2 AND recovered_at_ms IS NULL",
        params![site, to_i64(first_at_ms)?],
    )?;
    if count != 1 {
        return Err(StorageError::InvalidOperation);
    }
    Ok(())
}

/// Coalesce automatic retries while keeping unrelated events independent.
pub(super) fn raise(
    tx: &Transaction<'_>,
    site: &str,
    kind: &str,
    reference: Option<u64>,
    now_ms: u64,
) -> Result<(), StorageError> {
    let written = tx.execute(
        "INSERT INTO security_incidents(site_id,kind,reference,first_at_ms,last_at_ms,occurrences)
         VALUES(?1,?2,?3,?4,?4,1)
         ON CONFLICT DO UPDATE SET last_at_ms=max(last_at_ms,excluded.last_at_ms),
             occurrences=occurrences+1 WHERE recovered_at_ms IS NULL",
        params![
            site,
            kind,
            reference.map(to_i64).transpose()?,
            to_i64(now_ms)?
        ],
    )?;
    if written != 1 {
        return Err(StorageError::InvalidOperation);
    }
    Ok(())
}

pub(super) fn recover_archive(
    tx: &Transaction<'_>,
    site: &str,
    now_ms: u64,
) -> Result<(), StorageError> {
    recover(tx, site, "archive_failure", None, now_ms)
}

pub(super) fn recover_notification(
    tx: &Transaction<'_>,
    site: &str,
    first_at_ms: u64,
    now_ms: u64,
) -> Result<(), StorageError> {
    recover(tx, site, "notification_failure", Some(first_at_ms), now_ms)
}

fn recover(
    tx: &Transaction<'_>,
    site: &str,
    kind: &str,
    reference: Option<u64>,
    now_ms: u64,
) -> Result<(), StorageError> {
    let active = tx
        .query_row(
            "SELECT id FROM security_incidents WHERE site_id=?1 AND kind=?2
             AND reference IS ?3 AND recovered_at_ms IS NULL",
            params![site, kind, reference.map(to_i64).transpose()?],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    if let Some(id) = active {
        let changed = tx.execute(
            "UPDATE security_incidents SET recovered_at_ms=max(?2,last_at_ms) WHERE id=?1",
            params![id, to_i64(now_ms)?],
        )?;
        if changed != 1 {
            return Err(StorageError::InvalidOperation);
        }
    }
    Ok(())
}

pub(super) fn upper_bound(before: Option<u64>, limit: u16) -> Result<i64, StorageError> {
    if !(1..=200).contains(&limit) || before.is_some_and(|n| n == 0 || i64::try_from(n).is_err()) {
        return Err(StorageError::InvalidHealthAlertQuery);
    }
    Ok(before.map_or(i64::MAX, |n| (n - 1) as i64))
}

fn state(action: Option<String>) -> rusqlite::Result<AlertStatus> {
    action
        .as_deref()
        .map(AlertAction::decode)
        .transpose()
        .map(|a| a.map_or(AlertStatus::Open, AlertAction::status))
}

pub(super) fn require_incident(
    db: &Connection,
    site: &str,
    id: u64,
) -> Result<(u64, AlertStatus), StorageError> {
    if id == 0 || i64::try_from(id).is_err() {
        return Err(StorageError::InvalidAlertAction);
    }
    db.query_row(
        "SELECT coalesce(a.revision,0),a.action FROM security_incidents i
         LEFT JOIN security_incident_audit a ON a.site_id=i.site_id AND a.incident_id=i.id
         WHERE i.site_id=?1 AND i.id=?2 ORDER BY a.revision DESC LIMIT 1",
        params![site, to_i64(id)?],
        |row| Ok((to_u64(row.get(0)?)?, state(row.get(1)?)?)),
    )
    .optional()?
    .ok_or(StorageError::HealthAlertNotFound)
}

// Recheck deadlines under the same write lock as human actions. On restart
// retain the original deadline as evidence, even if the sweep is much later.
pub(super) fn advance_due(
    tx: &Transaction<'_>,
    site: &str,
    now: i64,
    id: Option<i64>,
) -> Result<u64, StorageError> {
    super::inbox::notify_due(tx, site, now, id)?;
    super::escalation::enqueue_due(tx, site, now, id)?;
    let changed = tx.execute(
        "UPDATE security_incidents SET
            severity=CASE WHEN resolution_due_at_ms IS NULL AND severity='warning'
                THEN 'high' ELSE 'critical' END,
            escalated_at_ms=CASE WHEN resolution_due_at_ms IS NULL
                THEN ack_due_at_ms ELSE escalated_at_ms END,
            resolution_escalated_at_ms=resolution_due_at_ms,
            next_escalation_at_ms=NULL
         WHERE site_id=?1 AND next_escalation_at_ms<=?2 AND (?3 IS NULL OR id=?3)",
        params![site, now, id],
    )?;
    // A RAISE(IGNORE) must not allow a late acknowledgement to erase a miss.
    if pending(tx, site, now, id)? {
        return Err(StorageError::InvalidOperation);
    }
    Ok(changed as u64)
}

fn pending(db: &Connection, site: &str, now: i64, id: Option<i64>) -> Result<bool, StorageError> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM security_incidents
         WHERE site_id=?1 AND next_escalation_at_ms<=?2 AND (?3 IS NULL OR id=?3))",
        params![site, now, id],
        |row| row.get(0),
    )?)
}

impl SqliteSiteStore {
    /// Escalate outstanding deadlines at or before the supplied time. The
    /// indexed idle check does not contend with the site's SQLite writer.
    pub fn escalate_security_incidents(
        &mut self,
        site: &str,
        now_ms: u64,
    ) -> Result<u64, StorageError> {
        let now = to_i64(now_ms)?;
        if !pending(&self.connection, site, now, None)? {
            return Ok(0);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = advance_due(&tx, site, now, None)?;
        tx.commit()?;
        Ok(changed)
    }

    /// Read summaries by site and current status, filtering before pagination.
    pub fn security_incidents(
        &self,
        site: &str,
        status: Option<AlertStatus>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, StorageError> {
        self.security_incidents_filtered(site, status, None, None, before_id, limit)
    }

    /// Filter by current urgency and whether either human deadline was missed.
    pub fn security_incidents_filtered(
        &self,
        site: &str,
        status: Option<AlertStatus>,
        severity: Option<IncidentSeverity>,
        escalated: Option<bool>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, StorageError> {
        self.query_incidents(
            site,
            IncidentQuery {
                status,
                severity,
                escalated,
                assignment: None,
                before_id,
                limit,
            },
        )
    }

    /// Include assignment scope in the same query as the severity and status.
    pub fn query_incidents(
        &self,
        site: &str,
        query: IncidentQuery<'_>,
    ) -> Result<IncidentPage, StorageError> {
        let IncidentQuery {
            status,
            severity,
            escalated,
            assignment,
            before_id,
            limit,
        } = query;
        let upper = upper_bound(before_id, limit)?;
        let (unassigned, assignee) = match assignment {
            None => (false, None),
            Some(AssignmentFilter::Unassigned) => (true, None),
            Some(AssignmentFilter::AssignedTo(actor)) => (false, Some(actor)),
        };
        let filter = match status {
            None => "",
            Some(AlertStatus::Open) => "AND a.action IS NULL",
            Some(AlertStatus::Acknowledged) => "AND a.action IN ('acknowledge','note')",
            Some(AlertStatus::Resolved) => "AND a.action='resolve'",
        };
        let mut stmt = self.connection.prepare(&format!(
            "SELECT i.id,i.kind,i.reference,i.first_at_ms,i.last_at_ms,i.occurrences,
                 i.recovered_at_ms,a.action,coalesce(a.revision,0),i.severity,i.ack_due_at_ms,
                 i.escalated_at_ms,i.resolution_due_at_ms,i.resolution_escalated_at_ms,
                 d.assignee_id,coalesce(d.revision,0),i.opened_at_ms
             FROM security_incidents i LEFT JOIN security_incident_audit a
               ON a.site_id=i.site_id AND a.incident_id=i.id AND a.revision=(
                   SELECT max(x.revision) FROM security_incident_audit x
                   WHERE x.site_id=i.site_id AND x.incident_id=i.id)
             LEFT JOIN security_incident_assignments d
               ON d.site_id=i.site_id AND d.incident_id=i.id AND d.revision=(
                   SELECT max(x.revision) FROM security_incident_assignments x
                   WHERE x.site_id=i.site_id AND x.incident_id=i.id)
             WHERE i.site_id=?1 AND i.id<=?2 {filter}
                AND (?4 IS NULL OR i.severity=?4)
                AND (?5 IS NULL OR (i.escalated_at_ms IS NOT NULL OR i.resolution_escalated_at_ms IS NOT NULL)=?5)
                AND (NOT ?6 OR d.assignee_id IS NULL)
                AND (?7 IS NULL OR d.assignee_id=?7)
             ORDER BY i.id DESC LIMIT ?3"
        ))?;
        let mut items = stmt
            .query_map(
                params![
                    site,
                    upper,
                    limit + 1,
                    severity.map(IncidentSeverity::as_str),
                    escalated,
                    unassigned,
                    assignee,
                ],
                |row| {
                    Ok(SecurityIncident {
                        id: to_u64(row.get(0)?)?,
                        kind: row.get(1)?,
                        reference: row.get::<_, Option<i64>>(2)?.map(to_u64).transpose()?,
                        first_at_ms: to_u64(row.get(3)?)?,
                        last_at_ms: to_u64(row.get(4)?)?,
                        occurrences: to_u64(row.get(5)?)?,
                        recovered_at_ms: row.get::<_, Option<i64>>(6)?.map(to_u64).transpose()?,
                        status: state(row.get(7)?)?,
                        revision: to_u64(row.get(8)?)?,
                        severity: IncidentSeverity::decode(&row.get::<_, String>(9)?)?,
                        ack_due_at_ms: to_u64(row.get(10)?)?,
                        escalated_at_ms: row.get::<_, Option<i64>>(11)?.map(to_u64).transpose()?,
                        resolution_due_at_ms: row
                            .get::<_, Option<i64>>(12)?
                            .map(to_u64)
                            .transpose()?,
                        resolution_escalated_at_ms: row
                            .get::<_, Option<i64>>(13)?
                            .map(to_u64)
                            .transpose()?,
                        assignee_id: row.get(14)?,
                        assignment_revision: to_u64(row.get(15)?)?,
                        opened_at_ms: to_u64(row.get(16)?)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let next_before_id = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(IncidentPage {
            items,
            next_before_id,
        })
    }

    /// Commit or replay a site-scoped, revision-checked manual action.
    pub fn handle_security_incident(
        &mut self,
        site: &str,
        id: u64,
        change: &AlertChange,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<AlertAuditEntry, StorageError> {
        if !change.is_valid() || !valid_actor_id(actor_id) {
            return Err(StorageError::InvalidAlertAction);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (revision, status) = require_incident(&tx, site, id)?;
        let previous = tx
            .query_row(
                "SELECT * FROM security_incident_audit WHERE site_id=?1 AND request_id=?2",
                params![site, change.request_id],
                |row| Ok((to_u64(row.get("incident_id")?)?, audit_entry(row)?)),
            )
            .optional()?;
        if let Some((original, entry)) = previous {
            if original != id || !change.matches_entry(&entry, actor_id) {
                return Err(StorageError::AlertConflict);
            }
            tx.commit()?;
            return Ok(entry);
        }
        if !change.permits(revision, status) {
            return Err(StorageError::AlertConflict);
        }
        let now = to_i64(now_ms)?;
        let incident_id = to_i64(id)?;
        advance_due(&tx, site, now, Some(incident_id))?;
        let scheduled = match change.action {
            AlertAction::Acknowledge => tx.execute(
                "UPDATE security_incidents SET resolution_due_at_ms=min(9223372036854775807,?3+resolution_secs*1000),
                  next_escalation_at_ms=min(9223372036854775807,?3+resolution_secs*1000)
                 WHERE site_id=?1 AND id=?2 AND resolution_due_at_ms IS NULL",
                params![site, incident_id, now],
            )?,
            AlertAction::Resolve => tx.execute(
                "UPDATE security_incidents SET next_escalation_at_ms=NULL WHERE site_id=?1 AND id=?2",
                params![site, incident_id],
            )?,
            AlertAction::Note => 1,
        };
        if scheduled != 1 {
            return Err(StorageError::InvalidOperation);
        }
        tx.execute(
            "INSERT INTO security_incident_audit
                (site_id,incident_id,revision,action,actor_id,recorded_at_ms,request_id,note)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                site,
                incident_id,
                to_i64(revision + 1)?,
                change.action.as_str(),
                actor_id,
                now,
                change.request_id,
                change.note
            ],
        )?;
        let entry = tx.query_row(
            "SELECT * FROM security_incident_audit WHERE site_id=?1 AND request_id=?2",
            params![site, change.request_id],
            audit_entry,
        )?;
        tx.commit()?;
        Ok(entry)
    }

    /// Read handling history by descending revision, independent of clock drift.
    pub fn security_incident_audit(
        &self,
        site: &str,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, StorageError> {
        let upper = upper_bound(before_revision, limit)?;
        require_incident(&self.connection, site, id)?;
        let mut stmt = self.connection.prepare(
            "SELECT * FROM security_incident_audit WHERE site_id=?1 AND incident_id=?2
             AND revision<=?3 ORDER BY revision DESC LIMIT ?4",
        )?;
        let mut items = stmt
            .query_map(params![site, to_i64(id)?, upper, limit + 1], audit_entry)?
            .collect::<Result<Vec<_>, _>>()?;
        let next_before_revision = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|entry| entry.revision)
        } else {
            None
        };
        Ok(AlertAuditPage {
            items,
            next_before_revision,
        })
    }
}
