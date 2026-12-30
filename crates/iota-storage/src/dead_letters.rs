//! Immutable evidence for exhausted notification rounds. A manual retry only
//! releases the original outbox row. No URL or payload is accepted from a user.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;

use super::{
    SqliteSiteStore, StorageError, alert_audit::valid_request_id, incidents, to_i64, to_u64,
    valid_actor_id,
};

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 15 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS notification_dead_letters (
                id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id>0),
                site_id TEXT NOT NULL, incident_id INTEGER NOT NULL,
                first_at_ms INTEGER NOT NULL CHECK(first_at_ms>=0),
                triggered_at_ms INTEGER NOT NULL CHECK(triggered_at_ms>=first_at_ms),
                dead_at_ms INTEGER NOT NULL CHECK(dead_at_ms>=triggered_at_ms),
                attempts INTEGER NOT NULL CHECK(attempts>0),
                reason TEXT NOT NULL CHECK(reason IN ('delivery_failed','lease_expired')),
                UNIQUE(site_id,id), UNIQUE(site_id,first_at_ms,attempts),
                FOREIGN KEY(site_id,incident_id) REFERENCES security_incidents(site_id,id)
             );
             CREATE TABLE IF NOT EXISTS notification_retries (
                site_id TEXT NOT NULL, dead_letter_id INTEGER NOT NULL,
                actor_id TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms>=0),
                request_id TEXT NOT NULL, PRIMARY KEY(site_id,dead_letter_id),
                UNIQUE(site_id,request_id),
                FOREIGN KEY(site_id,dead_letter_id) REFERENCES notification_dead_letters(site_id,id)
             ) WITHOUT ROWID;",
        )?;
        let table = "http_auth_notifications";
        super::ensure_column(
            tx,
            table,
            "dead_letter_id",
            "INTEGER REFERENCES notification_dead_letters(id)",
        )?;
        super::ensure_column(
            tx,
            table,
            "round_start",
            "INTEGER NOT NULL DEFAULT 0 CHECK(round_start>=0 AND round_start<=attempts)",
        )?;
        super::ensure_column(
            tx,
            table,
            "final_lease",
            "INTEGER NOT NULL DEFAULT 0 CHECK(final_lease IN (0,1))",
        )?;
    }
    tx.prepare("SELECT id,site_id,incident_id,first_at_ms,triggered_at_ms,dead_at_ms,attempts,reason FROM notification_dead_letters LIMIT 0")?;
    tx.prepare("SELECT site_id,dead_letter_id,actor_id,recorded_at_ms,request_id FROM notification_retries LIMIT 0")?;
    tx.prepare(
        "SELECT dead_letter_id,round_start,final_lease FROM http_auth_notifications LIMIT 0",
    )?;
    Ok(())
}

// v15 keyed both the queue and dead letters by authentication window. An
// incident can share that timestamp and can miss two independent deadlines.
// Rebuild the three related tables child-first, inside the schema transaction.
pub(super) fn migrate_queue(tx: &Transaction<'_>) -> Result<(), StorageError> {
    tx.execute_batch(
        "CREATE TEMP TABLE saved_queue AS SELECT site_id,first_at_ms,destination,triggered_at_ms,
             due_at_ms,attempts,leased,dead_letter_id,round_start,final_lease FROM http_auth_notifications;
         CREATE TEMP TABLE saved_letters AS SELECT id,site_id,incident_id,first_at_ms,
             triggered_at_ms,dead_at_ms,attempts,reason FROM notification_dead_letters;
         CREATE TEMP TABLE saved_retries AS SELECT site_id,dead_letter_id,actor_id,recorded_at_ms,request_id
             FROM notification_retries;
         DROP TABLE http_auth_notifications;
         DROP TABLE notification_retries;
         DROP TABLE notification_dead_letters;
         CREATE TABLE notification_dead_letters (
            id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id>0),
            site_id TEXT NOT NULL, incident_id INTEGER NOT NULL,
            first_at_ms INTEGER NOT NULL CHECK(first_at_ms>=0),
            triggered_at_ms INTEGER NOT NULL CHECK(triggered_at_ms>=0 AND (escalation_stage IS NOT NULL OR triggered_at_ms>=first_at_ms)),
            dead_at_ms INTEGER NOT NULL CHECK(dead_at_ms>=triggered_at_ms),
            attempts INTEGER NOT NULL CHECK(attempts>0),
            reason TEXT NOT NULL CHECK(reason IN ('delivery_failed','lease_expired')),
            escalation_stage TEXT CHECK(escalation_stage IN ('ack','resolution')),
            UNIQUE(site_id,id),
            FOREIGN KEY(site_id,incident_id) REFERENCES security_incidents(site_id,id),
            FOREIGN KEY(site_id,incident_id,escalation_stage)
                REFERENCES security_escalation_events(site_id,incident_id,stage)
         );
         CREATE UNIQUE INDEX letter_round ON notification_dead_letters(
            site_id,incident_id,coalesce(escalation_stage,''),attempts);
         CREATE TABLE notification_retries (
            site_id TEXT NOT NULL, dead_letter_id INTEGER NOT NULL,
            actor_id TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms>=0),
            request_id TEXT NOT NULL, PRIMARY KEY(site_id,dead_letter_id),
            UNIQUE(site_id,request_id),
            FOREIGN KEY(site_id,dead_letter_id) REFERENCES notification_dead_letters(site_id,id)
         ) WITHOUT ROWID;
         CREATE TABLE http_auth_notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site_id TEXT NOT NULL, first_at_ms INTEGER NOT NULL CHECK(first_at_ms>=0),
            destination TEXT NOT NULL CHECK(length(destination)=64),
            triggered_at_ms INTEGER NOT NULL CHECK(triggered_at_ms>=0 AND (escalation_stage IS NOT NULL OR triggered_at_ms>=first_at_ms)),
            due_at_ms INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
            leased INTEGER NOT NULL DEFAULT 0 CHECK(leased IN (0,1)),
            dead_letter_id INTEGER REFERENCES notification_dead_letters(id),
            round_start INTEGER NOT NULL DEFAULT 0 CHECK(round_start>=0 AND round_start<=attempts),
            final_lease INTEGER NOT NULL DEFAULT 0 CHECK(final_lease IN (0,1)),
            incident_id INTEGER, escalation_stage TEXT CHECK(escalation_stage IN ('ack','resolution')),
            auth_start INTEGER GENERATED ALWAYS AS (CASE WHEN incident_id IS NULL THEN first_at_ms END),
            CHECK((incident_id IS NULL)=(escalation_stage IS NULL)),
            UNIQUE(site_id,auth_start), UNIQUE(site_id,incident_id,escalation_stage),
            FOREIGN KEY(site_id,auth_start) REFERENCES http_auth_history(site_id,first_at_ms),
            FOREIGN KEY(site_id,incident_id,escalation_stage)
                REFERENCES security_escalation_events(site_id,incident_id,stage)
         );
         INSERT INTO notification_dead_letters(id,site_id,incident_id,first_at_ms,triggered_at_ms,dead_at_ms,attempts,reason)
            SELECT * FROM saved_letters;
         INSERT INTO notification_retries SELECT * FROM saved_retries;
         INSERT INTO http_auth_notifications(site_id,first_at_ms,destination,triggered_at_ms,
            due_at_ms,attempts,leased,dead_letter_id,round_start,final_lease) SELECT * FROM saved_queue;
         DROP TABLE saved_queue;
         DROP TABLE saved_letters;
         DROP TABLE saved_retries;"
    )?;
    for (table, collision) in [
        (
            "notification_dead_letters",
            "id=NEW.id OR (site_id=NEW.site_id AND incident_id=NEW.incident_id AND escalation_stage IS NEW.escalation_stage AND attempts=NEW.attempts)",
        ),
        (
            "notification_retries",
            "site_id=NEW.site_id AND (dead_letter_id=NEW.dead_letter_id OR request_id=NEW.request_id)",
        ),
    ] {
        tx.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS {table}_no_update BEFORE UPDATE ON {table}
                  BEGIN SELECT RAISE(ABORT,'immutable notification history'); END;
                 CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table}
                  BEGIN SELECT RAISE(ABORT,'immutable notification history'); END;
                 CREATE TRIGGER IF NOT EXISTS {table}_no_replace BEFORE INSERT ON {table}
                  WHEN EXISTS(SELECT 1 FROM {table} WHERE {collision})
                  BEGIN SELECT RAISE(ABORT,'immutable notification history'); END;"
        ))?;
    }
    tx.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS held_notifications ON http_auth_notifications(site_id,dead_letter_id)
                           WHERE dead_letter_id IS NOT NULL;
                         CREATE INDEX IF NOT EXISTS expiring_notifications ON http_auth_notifications(site_id,due_at_ms)
                           WHERE final_lease=1;
                         CREATE INDEX IF NOT EXISTS deliverable_notifications ON http_auth_notifications(site_id,destination,due_at_ms,first_at_ms)
                           WHERE dead_letter_id IS NULL AND final_lease=0;")?;
    Ok(())
}

/// One exhausted delivery round, without its destination or message content.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct DeadLetter {
    /// Stable identity for just this exhausted round.
    pub id: u64,
    /// Failure incident or the original incident for an escalation.
    pub incident_id: u64,
    /// Authentication window start or incident opening time.
    pub first_at_ms: u64,
    /// Threshold crossing or missed deadline that enqueued the event.
    pub triggered_at_ms: u64,
    /// Final failed attempt or its lease expiry.
    pub dead_at_ms: u64,
    /// Cumulative claims across rounds. Never reused as a lease generation.
    pub attempts: u64,
    /// Redacted cause, delivery_failed or lease_expired.
    pub reason: String,
    /// Original endpoint is currently enabled.
    pub retryable: bool,
    /// Only present for an escalation notification, ack or resolution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escalation_stage: Option<String>,
}

/// Outstanding dead letters in reverse entry order.
#[derive(Debug, Serialize)]
pub struct DeadLetterPage {
    /// Dead letters still held for this site.
    pub items: Vec<DeadLetter>,
    /// Exclusive cursor, absent on the final page.
    pub next_before_id: Option<u64>,
}

/// Receipt for one durable requeue, independent of later delivery outcomes.
#[derive(Debug, Serialize, Eq, PartialEq)]
pub struct NotificationRetry {
    /// Dead letter released.
    pub id: u64,
    /// Related failure incident.
    pub incident_id: u64,
    /// Caller-supplied site-local retry key.
    pub request_id: String,
    /// Authenticated handler.
    pub actor_id: String,
    /// Site timestamp of the first successful request.
    pub recorded_at_ms: u64,
}

// The caller holds the same immediate transaction that checks the lease.
pub(super) fn hold(
    tx: &Transaction<'_>,
    site: &str,
    queue_id: i64,
    at: u64,
    reason: &str,
) -> Result<(), StorageError> {
    let auth_start = tx.query_row(
        "SELECT auth_start FROM http_auth_notifications WHERE site_id=?1 AND id=?2
          AND dead_letter_id IS NULL AND final_lease=1 AND leased=1",
        params![site, queue_id],
        |r| r.get::<_, Option<i64>>(0),
    )?;
    if let Some(first) = auth_start {
        let first = to_u64(first)?;
        incidents::raise(tx, site, "notification_failure", Some(first), at)?;
        incidents::mark_dead_letter(tx, site, first)?;
    }
    let id = tx
        .prepare(
            "INSERT INTO notification_dead_letters(
                site_id,incident_id,first_at_ms,triggered_at_ms,dead_at_ms,attempts,reason,escalation_stage)
             SELECT n.site_id,coalesce(n.incident_id,i.id),n.first_at_ms,n.triggered_at_ms,
                    ?3,n.attempts,?4,n.escalation_stage
             FROM http_auth_notifications n LEFT JOIN security_incidents i
               ON i.site_id=n.site_id AND i.kind='notification_failure' AND i.reference=n.auth_start
             WHERE n.site_id=?1 AND n.id=?2 AND n.dead_letter_id IS NULL
               AND n.final_lease=1 AND n.leased=1",
        )?
        .insert(params![site, queue_id, to_i64(at)?, reason])?;
    if tx.execute(
        "UPDATE http_auth_notifications SET leased=0,final_lease=0,dead_letter_id=?3
        WHERE site_id=?1 AND id=?2 AND dead_letter_id IS NULL AND final_lease=1",
        params![site, queue_id, id],
    )? != 1
    {
        return Err(StorageError::InvalidAuthWindow);
    }
    Ok(())
}

impl SqliteSiteStore {
    /// Sweep abandoned final attempts even if delivery is now disabled. Recheck
    /// inside the write transaction, so a settled or retried lease cannot be held.
    pub fn expire_notification_leases(
        &self,
        site: &str,
        now_ms: u64,
    ) -> Result<usize, StorageError> {
        let now = to_i64(now_ms)?;
        let query = "SELECT id,due_at_ms FROM http_auth_notifications
                     WHERE site_id=?1 AND final_lease=1 AND due_at_ms<=?2
                     ORDER BY due_at_ms,id LIMIT 100";
        if self
            .connection
            .query_row(query, params![site, now], |_| Ok(()))
            .optional()?
            .is_none()
        {
            return Ok(0);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let expired = tx
            .prepare(query)?
            .query_map(params![site, now], |r| {
                Ok((r.get::<_, i64>(0)?, to_u64(r.get(1)?)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for &(queue_id, due) in &expired {
            hold(&tx, site, queue_id, due, "lease_expired")?;
        }
        tx.commit()?;
        Ok(expired.len())
    }

    /// Read outstanding dead letters only. Destination matching happens in SQLite.
    pub fn notification_dead_letters(
        &self,
        site: &str,
        destination: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<DeadLetterPage, StorageError> {
        if !(1..=200).contains(&limit)
            || before_id.is_some_and(|n| n == 0 || i64::try_from(n).is_err())
        {
            return Err(StorageError::InvalidOperationQuery);
        }
        let mut stmt = self.connection.prepare(
            "SELECT d.id,d.incident_id,d.first_at_ms,d.triggered_at_ms,d.dead_at_ms,
                    d.attempts,d.reason,n.destination IS ?2 AND (n.incident_id IS NULL OR
                     n.destination IS (SELECT destination FROM security_escalation_policy WHERE site_id=?1)),
                    d.escalation_stage
             FROM http_auth_notifications n JOIN notification_dead_letters d
               ON d.site_id=n.site_id AND d.id=n.dead_letter_id
             WHERE n.site_id=?1 AND n.dead_letter_id<=?3 ORDER BY n.dead_letter_id DESC LIMIT ?4",
        )?;
        let mut items = stmt
            .query_map(
                params![
                    site,
                    destination,
                    before_id.map_or(i64::MAX, |id| (id - 1) as i64),
                    limit + 1
                ],
                |r| {
                    Ok(DeadLetter {
                        id: to_u64(r.get(0)?)?,
                        incident_id: to_u64(r.get(1)?)?,
                        first_at_ms: to_u64(r.get(2)?)?,
                        triggered_at_ms: to_u64(r.get(3)?)?,
                        dead_at_ms: to_u64(r.get(4)?)?,
                        attempts: to_u64(r.get(5)?)?,
                        reason: r.get(6)?,
                        retryable: r.get(7)?,
                        escalation_stage: r.get(8)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let next_before_id = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|v| v.id)
        } else {
            None
        };
        Ok(DeadLetterPage {
            items,
            next_before_id,
        })
    }

    /// Requeue only the named, still-held generation for the active destination.
    /// A matching replay returns the prior receipt even after successful delivery.
    pub fn retry_notification(
        &mut self,
        site: &str,
        id: u64,
        destination: Option<&str>,
        request_id: &str,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<NotificationRetry, StorageError> {
        if !valid_request_id(request_id)
            || !valid_actor_id(actor_id)
            || id == 0
            || i64::try_from(id).is_err()
        {
            return Err(StorageError::InvalidAlertAction);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let incident_id = tx
            .query_row(
                "SELECT incident_id FROM notification_dead_letters WHERE site_id=?1 AND id=?2",
                params![site, to_i64(id)?],
                |r| to_u64(r.get(0)?),
            )
            .optional()?
            .ok_or(StorageError::HealthAlertNotFound)?;
        let existing = tx
            .query_row(
                "SELECT dead_letter_id,actor_id,recorded_at_ms FROM notification_retries
             WHERE site_id=?1 AND request_id=?2",
                params![site, request_id],
                |r| {
                    Ok((
                        to_u64(r.get(0)?)?,
                        r.get::<_, String>(1)?,
                        to_u64(r.get(2)?)?,
                    ))
                },
            )
            .optional()?;
        let recorded_at_ms = if let Some((original, actor, at)) = existing {
            if original != id || actor != actor_id {
                return Err(StorageError::AlertConflict);
            }
            at
        } else {
            // A clock rollback must not allow a new claim before the event existed.
            if tx.execute(
                "UPDATE http_auth_notifications
                 SET round_start=attempts,dead_letter_id=NULL,due_at_ms=max(triggered_at_ms,?4)
                 WHERE site_id=?1 AND dead_letter_id=?2 AND destination=?3 AND leased=0 AND final_lease=0
                   AND (incident_id IS NULL OR destination=(
                        SELECT destination FROM security_escalation_policy WHERE site_id=?1))",
                params![site, to_i64(id)?, destination, to_i64(now_ms)?],
            )? != 1 {
                return Err(StorageError::AlertConflict);
            }
            if tx.execute(
                "INSERT INTO notification_retries(site_id,dead_letter_id,actor_id,recorded_at_ms,request_id)
                 VALUES(?1,?2,?3,?4,?5)",
                params![site, to_i64(id)?, actor_id, to_i64(now_ms)?, request_id],
            )? != 1 {
                return Err(StorageError::InvalidOperation);
            }
            now_ms
        };
        tx.commit()?;
        Ok(NotificationRetry {
            id,
            incident_id,
            request_id: request_id.into(),
            actor_id: actor_id.into(),
            recorded_at_ms,
        })
    }
}
