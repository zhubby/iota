//! Durable, destination-bound outbox for authentication and escalation notifications.

use rusqlite::{OptionalExtension, Transaction, params};

use super::{AuthAlert, SqliteSiteStore, StorageError, to_i64, to_u64};

/// Total automatic attempts in a round, including its initial delivery.
pub const DEFAULT_NOTIFICATION_ATTEMPTS: u64 = 5;
/// Hard upper bound on a single delivery round.
pub const MAX_NOTIFICATION_ATTEMPTS: u64 = 100;

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 13 {
        // Never backfill from pre-existing history. A notification is authorized
        // by the destination configured when the threshold is first reached.
        tx.execute_batch(
            "CREATE TABLE http_auth_notifications (
                site_id TEXT NOT NULL, first_at_ms INTEGER NOT NULL,
                destination TEXT NOT NULL CHECK(length(destination)=64),
                triggered_at_ms INTEGER NOT NULL CHECK(triggered_at_ms>=first_at_ms),
                due_at_ms INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
                PRIMARY KEY(site_id,first_at_ms),
                FOREIGN KEY(site_id,first_at_ms) REFERENCES http_auth_history(site_id,first_at_ms)
             ) WITHOUT ROWID;
             CREATE INDEX http_auth_notifications_due
             ON http_auth_notifications(site_id,destination,due_at_ms,first_at_ms);",
        )?;
    }
    if version < 14 {
        // v13 stored only the next deadline. An old retry and an old lease
        // cannot be distinguished, so preserve the deadline without guessing.
        super::ensure_column(
            tx,
            "http_auth_notifications",
            "leased",
            "INTEGER NOT NULL DEFAULT 0 CHECK(leased IN (0,1))",
        )?;
    }
    tx.prepare(
        "SELECT site_id,first_at_ms,destination,triggered_at_ms,due_at_ms,attempts,leased
         FROM http_auth_notifications LIMIT 0",
    )?;
    Ok(())
}

pub(super) fn enqueue(
    tx: &Transaction<'_>,
    site: &str,
    destination: &str,
    window: &AuthAlert,
) -> Result<(), StorageError> {
    if destination.len() != 64
        || !destination
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(StorageError::InvalidAuthWindow);
    }
    let written = tx.execute(
        "INSERT INTO http_auth_notifications(site_id,first_at_ms,destination,triggered_at_ms,due_at_ms)
         VALUES(?1,?2,?3,?4,?4)",
        params![site, to_i64(window.first_at_ms)?, destination, to_i64(window.last_at_ms)?],
    )?;
    if written != 1 {
        return Err(StorageError::InvalidAuthWindow);
    }
    Ok(())
}

/// Immutable data for a single leased delivery. No IPs, request headers or credentials.
#[derive(Debug)]
pub struct AuthNotification {
    /// Site that raised this alert.
    pub site_id: String,
    /// Authentication window start or incident opening time.
    pub first_at_ms: u64,
    /// Threshold crossing time or missed deadline.
    pub triggered_at_ms: u64,
    /// Duration configured when the window opened.
    pub window_secs: u64,
    /// Number of failures at the instant this alert was emitted.
    pub alert_threshold: u64,
    escalation: Option<super::EscalationNotification>,
    queue_id: i64,
    destination: String,
    attempt: u64,
    claimed_at_ms: u64,
    round_attempt: u64,
    final_lease: bool,
}

impl AuthNotification {
    /// The incident and stage are fixed for the lifetime of the lease.
    pub fn escalation(&self) -> Option<&super::EscalationNotification> {
        self.escalation.as_ref()
    }

    /// A failure or lease expiry will hold this round for manual intervention.
    pub fn is_final_attempt(&self) -> bool {
        self.final_lease
    }
}

impl SqliteSiteStore {
    /// Lease one due notification for 60 seconds. This exceeds the HTTP timeout.
    /// If a worker exits mid-delivery, a subsequent worker can retry the same event.
    pub fn claim_auth_notification(
        &self,
        site: &str,
        destination: &str,
        now_ms: u64,
    ) -> Result<Option<AuthNotification>, StorageError> {
        self.claim_auth_notification_with_limit(
            site,
            destination,
            now_ms,
            DEFAULT_NOTIFICATION_ATTEMPTS,
        )
    }

    /// Read the budget at claim time. A final lease remains final after a reload.
    pub fn claim_auth_notification_with_limit(
        &self,
        site: &str,
        destination: &str,
        now_ms: u64,
        max_attempts: u64,
    ) -> Result<Option<AuthNotification>, StorageError> {
        if !(1..=MAX_NOTIFICATION_ATTEMPTS).contains(&max_attempts) {
            return Err(StorageError::InvalidAuthWindow);
        }
        let now = to_i64(now_ms)?;
        self.expire_notification_leases(site, now_ms)?;
        // No write lock on an idle poll. Compare-and-swap the attempt counter
        // and due date below in case another worker also read this candidate.
        let candidate = self
            .connection
            .query_row(
                "SELECT n.first_at_ms,n.triggered_at_ms,coalesce(w.window_secs,0),
                        coalesce(w.alert_threshold,0),n.attempts,n.round_start,n.id,
                        n.incident_id,n.escalation_stage,i.kind,e.severity
                 FROM http_auth_notifications n
                 LEFT JOIN http_auth_history w ON w.site_id=n.site_id AND w.first_at_ms=n.auth_start
                 LEFT JOIN security_incidents i ON i.site_id=n.site_id AND i.id=n.incident_id
                 LEFT JOIN security_escalation_events e ON e.site_id=n.site_id
                    AND e.incident_id=n.incident_id AND e.stage=n.escalation_stage
                 WHERE n.site_id=?1 AND n.destination=?2 AND n.due_at_ms<=?3
                   AND n.dead_letter_id IS NULL AND n.final_lease=0
                   AND (n.incident_id IS NULL OR n.destination=(
                      SELECT destination FROM security_escalation_policy WHERE site_id=?1))
                 ORDER BY n.due_at_ms,n.first_at_ms,n.id LIMIT 1",
                params![site, destination, now],
                |row| {
                    let attempt = to_u64(row.get(4)?)? + 1;
                    let round_attempt = attempt
                        .checked_sub(to_u64(row.get(5)?)?)
                        .filter(|n| *n > 0)
                        .ok_or(rusqlite::Error::InvalidQuery)?;
                    Ok(AuthNotification {
                        site_id: site.to_owned(),
                        first_at_ms: to_u64(row.get(0)?)?,
                        triggered_at_ms: to_u64(row.get(1)?)?,
                        window_secs: to_u64(row.get(2)?)?,
                        alert_threshold: to_u64(row.get(3)?)?,
                        queue_id: row.get(6)?,
                        escalation: match row.get::<_, Option<i64>>(7)? {
                            Some(id) => Some(super::EscalationNotification {
                                incident_id: to_u64(id)?,
                                stage: row.get(8)?,
                                kind: row.get(9)?,
                                severity: row.get(10)?,
                            }),
                            None => None,
                        },
                        destination: destination.to_owned(),
                        attempt,
                        round_attempt,
                        final_lease: round_attempt >= max_attempts,
                        claimed_at_ms: now_ms,
                    })
                },
            )
            .optional()?;
        let Some(job) = candidate else {
            return Ok(None);
        };
        let lease_end = now.checked_add(60_000).ok_or(StorageError::IntegerRange)?;
        let claimed = self.connection.execute(
            "UPDATE http_auth_notifications SET attempts=?4,due_at_ms=?5,leased=1,final_lease=?7
             WHERE site_id=?1 AND id=?2 AND destination=?3 AND attempts=?4-1
               AND due_at_ms<=?6 AND dead_letter_id IS NULL AND final_lease=0 AND round_start=?8
               AND (incident_id IS NULL OR destination=(
                    SELECT destination FROM security_escalation_policy WHERE site_id=?1))",
            params![
                site,
                job.queue_id,
                destination,
                to_i64(job.attempt)?,
                lease_end,
                now,
                job.final_lease,
                to_i64(job.attempt - job.round_attempt)?,
            ],
        )?;
        Ok((claimed == 1).then_some(job))
    }

    /// Acknowledge one successful delivery, or schedule exponential backoff
    /// from five seconds to one hour. A superseded lease cannot settle a retry.
    pub fn finish_auth_notification(
        &self,
        job: AuthNotification,
        delivered: bool,
    ) -> Result<(), StorageError> {
        let queue_id = job.queue_id;
        let attempt = to_i64(job.attempt)?;
        let tx =
            Transaction::new_unchecked(&self.connection, rusqlite::TransactionBehavior::Immediate)?;
        if !delivered && job.final_lease {
            // An old worker must never settle a later round, even if the user
            // has requeued the very same event and its new lease is final too.
            tx.query_row(
                "SELECT 1 FROM http_auth_notifications WHERE site_id=?1 AND id=?2
                 AND destination=?3 AND attempts=?4 AND leased=1 AND final_lease=1 AND dead_letter_id IS NULL",
                params![job.site_id, queue_id, job.destination, attempt],
                |_| Ok(()),
            )
            .optional()?
            .ok_or(StorageError::InvalidAuthWindow)?;
            super::dead_letters::hold(
                &tx,
                &job.site_id,
                queue_id,
                job.claimed_at_ms,
                "delivery_failed",
            )?;
            tx.commit()?;
            return Ok(());
        }
        let changed = if delivered {
            tx.execute(
                "DELETE FROM http_auth_notifications
                 WHERE site_id=?1 AND id=?2 AND destination=?3 AND attempts=?4 AND leased=1",
                params![job.site_id, queue_id, job.destination, attempt],
            )?
        } else {
            let delay = (5_000_u64 << (job.round_attempt - 1).min(10)).min(3_600_000);
            let due = to_i64(job.claimed_at_ms.saturating_add(delay))?;
            tx.execute(
                "UPDATE http_auth_notifications SET due_at_ms=?5,leased=0
                 WHERE site_id=?1 AND id=?2 AND destination=?3 AND attempts=?4 AND leased=1",
                params![job.site_id, queue_id, job.destination, attempt, due],
            )?
        };
        if changed != 1 {
            return Err(StorageError::InvalidAuthWindow);
        }
        if let Some(event) = &job.escalation {
            // Escalation failures use the same retry budget, but must not
            // recursively create a notification_failure incident.
            if delivered
                && tx.execute(
                    "UPDATE security_escalation_events SET delivered_at_ms=?4
                 WHERE site_id=?1 AND incident_id=?2 AND stage=?3 AND delivered_at_ms IS NULL",
                    params![
                        job.site_id,
                        to_i64(event.incident_id)?,
                        event.stage,
                        to_i64(job.claimed_at_ms)?
                    ],
                )? != 1
            {
                return Err(StorageError::InvalidOperation);
            }
        } else if delivered {
            super::incidents::recover_notification(
                &tx,
                &job.site_id,
                job.first_at_ms,
                job.claimed_at_ms,
            )?;
        } else {
            super::incidents::raise(
                &tx,
                &job.site_id,
                "notification_failure",
                Some(job.first_at_ms),
                job.claimed_at_ms,
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}
