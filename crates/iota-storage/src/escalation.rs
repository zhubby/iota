//! Each incident keeps its original time budget. The active policy controls
//! whether a missed deadline can enqueue a message for an approved destination.
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use super::{StorageError, ensure_column, to_i64, to_u64};

/// Site escalation policy, measured in whole seconds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct EscalationPolicy {
    /// Acknowledgement time for authentication and archive incidents.
    pub high_ack_secs: u64,
    /// Acknowledgement time for policy and notification incidents.
    pub warning_ack_secs: u64,
    /// Time between acknowledgement and resolution.
    pub resolution_secs: u64,
    /// Send deadline misses through the configured notification webhook.
    pub notify: bool,
}

impl Default for EscalationPolicy {
    fn default() -> Self {
        Self {
            high_ack_secs: 300,
            warning_ack_secs: 900,
            resolution_secs: 3600,
            notify: false,
        }
    }
}

impl EscalationPolicy {
    /// Reject disabled timers, reversed priorities, and excessive intervals.
    pub fn is_valid(self) -> bool {
        (1..=86_400).contains(&self.high_ack_secs)
            && (self.high_ack_secs..=86_400).contains(&self.warning_ack_secs)
            && (1..=2_592_000).contains(&self.resolution_secs)
    }
}

/// Stable, non-personal payload for an escalated incident.
#[derive(Debug)]
pub struct EscalationNotification {
    /// Site-local incident identifier.
    pub incident_id: u64,
    /// Missed deadline, ack or resolution.
    pub stage: String,
    /// Source incident category.
    pub kind: String,
    /// Severity at the time of escalation.
    pub severity: String,
}

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 16 {
        ensure_column(
            tx,
            "security_incidents",
            "opened_at_ms",
            "INTEGER NOT NULL DEFAULT 0 CHECK(opened_at_ms>=0)",
        )?;
        ensure_column(
            tx,
            "security_incidents",
            "resolution_secs",
            "INTEGER NOT NULL DEFAULT 3600 CHECK(resolution_secs BETWEEN 1 AND 2592000)",
        )?;
        tx.execute_batch(
            "DROP TRIGGER IF EXISTS incident_deadlines;
             UPDATE security_incidents SET opened_at_ms=CASE WHEN kind='auth_failure'
               THEN max(first_at_ms,ack_due_at_ms-300000) ELSE first_at_ms END;
             CREATE TABLE IF NOT EXISTS security_escalation_policy (
                site_id TEXT PRIMARY KEY, high_ack_secs INTEGER NOT NULL,
                warning_ack_secs INTEGER NOT NULL, resolution_secs INTEGER NOT NULL,
                destination TEXT, enabled_at_ms INTEGER,
                CHECK((destination IS NULL)=(enabled_at_ms IS NULL)),
                CHECK(length(destination)=64),
                CHECK(high_ack_secs BETWEEN 1 AND warning_ack_secs AND warning_ack_secs<=86400),
                CHECK(resolution_secs BETWEEN 1 AND 2592000)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS security_escalation_events (
                site_id TEXT NOT NULL, incident_id INTEGER NOT NULL,
                stage TEXT NOT NULL CHECK(stage IN ('ack','resolution')),
                deadline_ms INTEGER NOT NULL CHECK(deadline_ms>=0),
                severity TEXT NOT NULL CHECK(severity IN ('high','critical')),
                delivered_at_ms INTEGER CHECK(delivered_at_ms>=deadline_ms),
                PRIMARY KEY(site_id,incident_id,stage),
                FOREIGN KEY(site_id,incident_id) REFERENCES security_incidents(site_id,id)
             ) WITHOUT ROWID;",
        )?;
        super::dead_letters::migrate_queue(tx)?;
    }
    // A delivery receipt can be added once. The incident, stage, deadline and
    // severity are immutable even after the queue row has been removed.
    tx.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS escalation_no_update BEFORE UPDATE ON security_escalation_events
         WHEN OLD.delivered_at_ms IS NOT NULL OR NEW.delivered_at_ms IS NULL
            OR OLD.site_id!=NEW.site_id OR OLD.incident_id!=NEW.incident_id
            OR OLD.stage!=NEW.stage OR OLD.deadline_ms!=NEW.deadline_ms OR OLD.severity!=NEW.severity
         BEGIN SELECT RAISE(ABORT,'immutable escalation'); END;
         CREATE TRIGGER IF NOT EXISTS escalation_no_delete BEFORE DELETE ON security_escalation_events
         BEGIN SELECT RAISE(ABORT,'immutable escalation'); END;
         CREATE TRIGGER IF NOT EXISTS escalation_no_replace BEFORE INSERT ON security_escalation_events
         WHEN EXISTS(SELECT 1 FROM security_escalation_events
            WHERE site_id=NEW.site_id AND incident_id=NEW.incident_id AND stage=NEW.stage)
         BEGIN SELECT RAISE(ABORT,'immutable escalation'); END;",
    )?;
    // An auth window starts before the threshold crossing. Only its initial
    // incident INSERT captures the threshold time, never subsequent failures.
    let high = "NEW.kind IN ('auth_failure','archive_failure')";
    let due = format!(
        "min({},NEW.last_at_ms+1000*CASE WHEN {high}
            THEN coalesce((SELECT high_ack_secs FROM security_escalation_policy WHERE site_id=NEW.site_id),300)
            ELSE coalesce((SELECT warning_ack_secs FROM security_escalation_policy WHERE site_id=NEW.site_id),900) END)",
        i64::MAX,
    );
    tx.execute_batch(&format!(
        "CREATE TRIGGER IF NOT EXISTS incident_deadlines AFTER INSERT ON security_incidents
         BEGIN
            UPDATE security_incidents SET
                severity=CASE WHEN {high} THEN 'high' ELSE 'warning' END,
                opened_at_ms=NEW.last_at_ms,
                resolution_secs=coalesce((SELECT resolution_secs FROM security_escalation_policy
                    WHERE site_id=NEW.site_id),3600),
                ack_due_at_ms={due}, next_escalation_at_ms={due}
                WHERE id=NEW.id;
            SELECT RAISE(ABORT,'incident deadline missing') WHERE changes()!=1;
         END;"
    ))?;
    tx.prepare("SELECT opened_at_ms,resolution_secs FROM security_incidents LIMIT 0")?;
    tx.prepare("SELECT high_ack_secs,warning_ack_secs,resolution_secs,destination,enabled_at_ms FROM security_escalation_policy LIMIT 0")?;
    tx.prepare("SELECT incident_id,stage,deadline_ms,severity,delivered_at_ms FROM security_escalation_events LIMIT 0")?;
    tx.prepare("SELECT id,incident_id,escalation_stage FROM http_auth_notifications LIMIT 0")?;
    tx.prepare("SELECT escalation_stage FROM notification_dead_letters LIMIT 0")?;
    Ok(())
}

pub(super) fn active(tx: &Transaction<'_>, site: &str) -> Result<EscalationPolicy, StorageError> {
    Ok(tx
        .query_row(
            "SELECT high_ack_secs,warning_ack_secs,resolution_secs,destination IS NOT NULL
        FROM security_escalation_policy WHERE site_id=?1",
            [site],
            |r| {
                Ok(EscalationPolicy {
                    high_ack_secs: to_u64(r.get(0)?)?,
                    warning_ack_secs: to_u64(r.get(1)?)?,
                    resolution_secs: to_u64(r.get(2)?)?,
                    notify: r.get(3)?,
                })
            },
        )
        .optional()?
        .unwrap_or_default())
}

// Called inside the policy audit transaction. A restart with the same endpoint
// preserves the activation instant, so offline deadlines can be caught up.
pub(super) fn activate(
    tx: &Transaction<'_>,
    site: &str,
    now: u64,
    policy: EscalationPolicy,
    destination: Option<&str>,
) -> Result<(), StorageError> {
    let destination = destination.filter(|_| policy.notify);
    if !policy.is_valid()
        || (policy.notify
            && destination
                .is_none_or(|d| d.len() != 64 || !d.bytes().all(|c| c.is_ascii_hexdigit())))
    {
        return Err(StorageError::InvalidOperation);
    }
    // Settle deadlines reached under the previous policy before switching
    // destinations, even if the periodic sweep has not run yet.
    super::incidents::advance_due(tx, site, to_i64(now)?, None)?;
    let changed = tx.execute(
        "INSERT INTO security_escalation_policy(site_id,high_ack_secs,warning_ack_secs,resolution_secs,destination,enabled_at_ms)
         VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(site_id) DO UPDATE SET
          high_ack_secs=excluded.high_ack_secs,warning_ack_secs=excluded.warning_ack_secs,
          resolution_secs=excluded.resolution_secs,destination=excluded.destination,
          enabled_at_ms=CASE WHEN destination=excluded.destination THEN enabled_at_ms ELSE excluded.enabled_at_ms END",
        params![
            site,
            to_i64(policy.high_ack_secs)?,
            to_i64(policy.warning_ack_secs)?,
            to_i64(policy.resolution_secs)?,
            destination,
            destination.map(|_| to_i64(now)).transpose()?,
        ],
    )?;
    if changed != 1 {
        return Err(StorageError::InvalidOperation);
    }
    Ok(())
}

// Called under the same IMMEDIATE transaction as the deadline update. Stage
// and severity are frozen before any acknowledgement can change the incident.
pub(super) fn enqueue_due(
    tx: &Transaction<'_>,
    site: &str,
    now: i64,
    id: Option<i64>,
) -> Result<(), StorageError> {
    let Some((destination, enabled)) = tx
        .query_row(
            "SELECT destination,enabled_at_ms FROM security_escalation_policy
         WHERE site_id=?1 AND destination IS NOT NULL",
            [site],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()?
    else {
        return Ok(());
    };
    let due = "FROM security_incidents WHERE site_id=?1 AND next_escalation_at_ms BETWEEN ?2 AND ?3
               AND (?4 IS NULL OR id=?4)";
    let expected: i64 = tx.query_row(
        &format!("SELECT count(*) {due}"),
        params![site, enabled, now, id],
        |r| r.get(0),
    )?;
    if expected == 0 {
        return Ok(());
    }
    let stage = "CASE WHEN resolution_due_at_ms IS NULL THEN 'ack' ELSE 'resolution' END";
    let written = tx.execute(
        &format!(
            "INSERT INTO security_escalation_events(site_id,incident_id,stage,deadline_ms,severity)
             SELECT site_id,id,{stage},next_escalation_at_ms,
                CASE WHEN resolution_due_at_ms IS NULL AND severity='warning' THEN 'high' ELSE 'critical' END {due}"
        ),
        params![site, enabled, now, id],
    )?;
    let queued = tx.execute(
        &format!(
            "INSERT INTO http_auth_notifications(site_id,first_at_ms,destination,triggered_at_ms,due_at_ms,incident_id,escalation_stage)
             SELECT site_id,opened_at_ms,?5,next_escalation_at_ms,next_escalation_at_ms,id,{stage} {due}"
        ),
        params![site, enabled, now, id, destination],
    )?;
    if written as i64 != expected || queued != written {
        return Err(StorageError::InvalidOperation);
    }
    Ok(())
}
