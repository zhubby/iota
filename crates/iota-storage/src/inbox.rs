//! Assignment evidence and private, site-local notifications. No external recipients.
use rusqlite::{OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::Serialize;

use super::{SqliteSiteStore, StorageError, incidents, to_i64, to_u64};

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 17 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS security_handovers(
                id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT NOT NULL,
                incident_id INTEGER NOT NULL, revision INTEGER NOT NULL,
                UNIQUE(site_id,incident_id,revision),
                FOREIGN KEY(site_id,incident_id,revision) REFERENCES security_incident_assignments(site_id,incident_id,revision)
             );
             CREATE INDEX IF NOT EXISTS handover_history ON security_handovers(site_id,id);
             INSERT INTO security_handovers(site_id,incident_id,revision)
                SELECT site_id,incident_id,revision FROM security_incident_assignments
                ORDER BY recorded_at_ms,incident_id,revision;
             CREATE TRIGGER IF NOT EXISTS handover_no_update BEFORE UPDATE ON security_handovers
             BEGIN SELECT RAISE(ABORT,'immutable handover'); END;
             CREATE TRIGGER IF NOT EXISTS handover_no_delete BEFORE DELETE ON security_handovers
             BEGIN SELECT RAISE(ABORT,'immutable handover'); END;
             CREATE TRIGGER IF NOT EXISTS handover_no_replace BEFORE INSERT ON security_handovers
             WHEN EXISTS(SELECT 1 FROM security_handovers WHERE id=NEW.id OR
                (site_id=NEW.site_id AND incident_id=NEW.incident_id AND revision=NEW.revision))
             BEGIN SELECT RAISE(ABORT,'immutable handover'); END;
             CREATE TABLE IF NOT EXISTS security_personal_notifications(
                id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT NOT NULL,
                actor_id TEXT NOT NULL, incident_id INTEGER NOT NULL, revision INTEGER NOT NULL,
                kind TEXT NOT NULL CHECK(kind IN ('assigned','handed_off','ack_overdue','resolution_overdue')),
                recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms>=0),
                read_at_ms INTEGER CHECK(read_at_ms>=recorded_at_ms),
                UNIQUE(site_id,incident_id,revision,kind),
                FOREIGN KEY(site_id,incident_id,revision) REFERENCES security_incident_assignments(site_id,incident_id,revision)
             );
             CREATE INDEX IF NOT EXISTS inbox_by_owner ON security_personal_notifications(site_id,actor_id,id);
             CREATE INDEX IF NOT EXISTS inbox_unread ON security_personal_notifications(site_id,actor_id,id) WHERE read_at_ms IS NULL;
             CREATE TRIGGER IF NOT EXISTS inbox_first_read BEFORE UPDATE ON security_personal_notifications
             WHEN OLD.read_at_ms IS NOT NULL OR NEW.read_at_ms IS NULL
               OR OLD.id!=NEW.id OR OLD.site_id!=NEW.site_id OR OLD.actor_id!=NEW.actor_id
               OR OLD.incident_id!=NEW.incident_id OR OLD.revision!=NEW.revision
               OR OLD.kind!=NEW.kind OR OLD.recorded_at_ms!=NEW.recorded_at_ms
             BEGIN SELECT RAISE(ABORT,'immutable personal notification'); END;
             CREATE TRIGGER IF NOT EXISTS assignment_handover AFTER INSERT ON security_incident_assignments
             BEGIN
                INSERT INTO security_handovers(site_id,incident_id,revision)
                    VALUES(NEW.site_id,NEW.incident_id,NEW.revision);
                SELECT RAISE(ABORT,'missing handover') WHERE changes()!=1;
                INSERT INTO security_personal_notifications(site_id,actor_id,incident_id,revision,kind,recorded_at_ms)
                    SELECT NEW.site_id,a.assignee_id,NEW.incident_id,NEW.revision,'handed_off',NEW.recorded_at_ms
                    FROM security_incident_assignments a WHERE a.site_id=NEW.site_id AND a.incident_id=NEW.incident_id
                     AND a.revision=NEW.revision-1 AND a.assignee_id IS NOT NULL;
                SELECT RAISE(ABORT,'missing handoff notification') WHERE changes()!=(EXISTS(
                    SELECT 1 FROM security_incident_assignments a WHERE a.site_id=NEW.site_id AND a.incident_id=NEW.incident_id
                     AND a.revision=NEW.revision-1 AND a.assignee_id IS NOT NULL));
                INSERT INTO security_personal_notifications(site_id,actor_id,incident_id,revision,kind,recorded_at_ms)
                    SELECT NEW.site_id,NEW.assignee_id,NEW.incident_id,NEW.revision,'assigned',NEW.recorded_at_ms
                    WHERE NEW.assignee_id IS NOT NULL;
                SELECT RAISE(ABORT,'missing assignment notification') WHERE changes()!=(NEW.assignee_id IS NOT NULL);
             END;"
        )?;
    }
    tx.prepare("SELECT site_id,incident_id,revision,id FROM security_handovers LIMIT 0")?;
    tx.prepare("SELECT site_id,actor_id,incident_id,id,kind,revision,recorded_at_ms,read_at_ms FROM security_personal_notifications LIMIT 0")?;
    Ok(())
}

// Called once per deadline transaction, independently of external delivery.
// The owner at the time the deadline is settled receives the notification.
pub(super) fn notify_due(
    tx: &Transaction<'_>,
    site: &str,
    now: i64,
    id: Option<i64>,
) -> Result<(), StorageError> {
    let due = "FROM security_incidents i JOIN security_incident_assignments a
        ON a.site_id=i.site_id AND a.incident_id=i.id AND a.revision=(
            SELECT max(revision) FROM security_incident_assignments WHERE site_id=i.site_id AND incident_id=i.id)
        WHERE i.site_id=?1 AND i.next_escalation_at_ms<=?2 AND (?3 IS NULL OR i.id=?3)
            AND a.assignee_id IS NOT NULL";
    let expected: i64 = tx.query_row(
        &format!("SELECT count(*) {due}"),
        params![site, now, id],
        |r| r.get(0),
    )?;
    if expected == 0 {
        return Ok(());
    }
    let written = tx.execute(
        &format!(
        "INSERT INTO security_personal_notifications(site_id,actor_id,incident_id,revision,kind,recorded_at_ms)
         SELECT i.site_id,a.assignee_id,i.id,a.revision,
            CASE WHEN i.resolution_due_at_ms IS NULL THEN 'ack_overdue' ELSE 'resolution_overdue' END,
            i.next_escalation_at_ms {due}"
        ),
        params![site, now, id],
    )?;
    if written as i64 != expected {
        return Err(StorageError::InvalidOperation);
    }
    Ok(())
}

/// Immutable assignment evidence with the previous and next responsible accounts.
#[derive(Debug, Serialize, Eq, PartialEq)]
pub struct Handover {
    /// Site history cursor.
    pub id: u64,
    /// Source incident.
    pub incident_id: u64,
    /// Incident assignment revision.
    pub revision: u64,
    /// Trusted human or system origin.
    pub actor_id: String,
    /// Prior holder.
    pub previous_assignee_id: Option<String>,
    /// New holder, absent for a release.
    pub assignee_id: Option<String>,
    /// Manual, automatic, rotation, or unavailable.
    pub reason: String,
    /// Roster revision used by the scheduler.
    pub schedule_revision: Option<u64>,
    /// Inclusive shift boundary for automatic assignments.
    pub shift_start_ms: Option<u64>,
    /// Commit time.
    pub recorded_at_ms: u64,
    /// Original request or system action identifier.
    pub request_id: String,
}

/// One page of handovers, latest first.
#[derive(Debug, Serialize)]
pub struct HandoverPage {
    /// Matching actions.
    pub items: Vec<Handover>,
    /// Exclusive cursor.
    pub next_before_id: Option<u64>,
}

/// Private notification metadata, excluding all other accounts and incident notes.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PersonalNotification {
    /// Message identifier.
    pub id: u64,
    /// Relevant incident.
    pub incident_id: u64,
    /// Assigned, handed off, acknowledgement overdue, or resolution overdue.
    pub kind: String,
    /// Handoff time or original missed deadline.
    pub recorded_at_ms: u64,
    /// First successful read acknowledgement.
    pub read_at_ms: Option<u64>,
}

/// A consistent view of the authenticated actor's messages.
#[derive(Debug, Serialize)]
pub struct PersonalNotificationPage {
    /// Matching messages, newest first.
    pub items: Vec<PersonalNotification>,
    /// Exclusive cursor.
    pub next_before_id: Option<u64>,
    /// Total unread across all pages.
    pub unread_count: u64,
}

fn message(row: &Row<'_>) -> rusqlite::Result<PersonalNotification> {
    Ok(PersonalNotification {
        id: to_u64(row.get("id")?)?,
        incident_id: to_u64(row.get("incident_id")?)?,
        kind: row.get("kind")?,
        recorded_at_ms: to_u64(row.get("recorded_at_ms")?)?,
        read_at_ms: row
            .get::<_, Option<i64>>("read_at_ms")?
            .map(to_u64)
            .transpose()?,
    })
}

impl SqliteSiteStore {
    /// Read site-wide handoffs in stable reverse insertion order.
    pub fn duty_handovers(
        &self,
        site: &str,
        before: Option<u64>,
        limit: u16,
    ) -> Result<HandoverPage, StorageError> {
        let upper = incidents::upper_bound(before, limit)?;
        let mut stmt = self.connection.prepare(
            "SELECT h.id,a.incident_id,a.revision,a.actor_id,p.assignee_id,a.assignee_id,a.reason,
                       a.schedule_revision,a.shift_start_ms,a.recorded_at_ms,a.request_id
             FROM security_handovers h JOIN security_incident_assignments a
               ON a.site_id=h.site_id AND a.incident_id=h.incident_id AND a.revision=h.revision
             LEFT JOIN security_incident_assignments p ON p.site_id=a.site_id AND p.incident_id=a.incident_id
               AND p.revision=a.revision-1
             WHERE h.site_id=?1 AND h.id<=?2 ORDER BY h.id DESC LIMIT ?3")?;
        let mut items = stmt
            .query_map(params![site, upper, limit + 1], |r| {
                Ok(Handover {
                    id: to_u64(r.get(0)?)?,
                    incident_id: to_u64(r.get(1)?)?,
                    revision: to_u64(r.get(2)?)?,
                    actor_id: r.get(3)?,
                    previous_assignee_id: r.get(4)?,
                    assignee_id: r.get(5)?,
                    reason: r.get(6)?,
                    schedule_revision: r.get::<_, Option<i64>>(7)?.map(to_u64).transpose()?,
                    shift_start_ms: r.get::<_, Option<i64>>(8)?.map(to_u64).transpose()?,
                    recorded_at_ms: to_u64(r.get(9)?)?,
                    request_id: r.get(10)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let next_before_id = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|i| i.id)
        } else {
            None
        };
        Ok(HandoverPage {
            items,
            next_before_id,
        })
    }

    /// Return only the caller's messages, without side effects.
    pub fn personal_notifications(
        &self,
        site: &str,
        actor: &str,
        unread: bool,
        before: Option<u64>,
        limit: u16,
    ) -> Result<PersonalNotificationPage, StorageError> {
        let upper = incidents::upper_bound(before, limit)?;
        let tx = self.connection.unchecked_transaction()?;
        let unread_count = tx.query_row(
            "SELECT count(*) FROM security_personal_notifications
            WHERE site_id=?1 AND actor_id=?2 AND read_at_ms IS NULL",
            params![site, actor],
            |r| to_u64(r.get(0)?),
        )?;
        let mut items = tx
            .prepare(
                "SELECT * FROM security_personal_notifications WHERE site_id=?1 AND actor_id=?2
                    AND id<=?3 AND (NOT ?4 OR read_at_ms IS NULL) ORDER BY id DESC LIMIT ?5",
            )?
            .query_map(params![site, actor, upper, unread, limit + 1], message)?
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit()?;
        let next_before_id = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|i| i.id)
        } else {
            None
        };
        Ok(PersonalNotificationPage {
            items,
            next_before_id,
            unread_count,
        })
    }

    /// Mark an owned message read exactly once, without disclosing other inboxes.
    pub fn read_personal_notification(
        &mut self,
        site: &str,
        actor: &str,
        id: u64,
        now_ms: u64,
    ) -> Result<PersonalNotification, StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = to_i64(id)?;
        let mut item = tx
            .query_row(
                "SELECT * FROM security_personal_notifications
                 WHERE site_id=?1 AND actor_id=?2 AND id=?3",
                params![site, actor, key],
                message,
            )
            .optional()?
            .ok_or(StorageError::HealthAlertNotFound)?;
        if item.read_at_ms.is_none() {
            let time = now_ms.max(item.recorded_at_ms);
            if tx.execute(
                "UPDATE security_personal_notifications SET read_at_ms=?4
                WHERE site_id=?1 AND actor_id=?2 AND id=?3 AND read_at_ms IS NULL",
                params![site, actor, key, to_i64(time)?],
            )? != 1
            {
                return Err(StorageError::InvalidOperation);
            }
            item.read_at_ms = Some(time);
        }
        tx.commit()?;
        Ok(item)
    }
}
