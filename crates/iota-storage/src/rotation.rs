//! Site-local, fixed-duration shifts. All comparisons use the caller's clock.
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSiteStore, StorageError, alert_audit::valid_request_id, duty::eligible, ensure_column,
    incidents, to_i64, to_u64, valid_actor_id,
};

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 17 {
        let table = "security_incident_assignments";
        ensure_column(
            tx,
            table,
            "reason",
            "TEXT NOT NULL DEFAULT 'manual' CHECK(reason IN ('manual','automatic','rotation','unavailable'))",
        )?;
        ensure_column(
            tx,
            table,
            "schedule_revision",
            "INTEGER CHECK(schedule_revision>0)",
        )?;
        ensure_column(
            tx,
            table,
            "shift_start_ms",
            "INTEGER CHECK(shift_start_ms>=0)",
        )?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS security_duty_schedules(
                site_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
                actor_id TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms>=0),
                enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), starts_at_ms INTEGER NOT NULL CHECK(starts_at_ms>=0),
                shift_secs INTEGER NOT NULL CHECK(shift_secs BETWEEN 60 AND 604800),
                members_json TEXT NOT NULL, request_id TEXT NOT NULL,
                PRIMARY KEY(site_id,revision), UNIQUE(site_id,request_id)
             ) WITHOUT ROWID;
             CREATE TRIGGER IF NOT EXISTS schedule_append BEFORE INSERT ON security_duty_schedules
             WHEN NEW.revision!=1+coalesce((SELECT max(revision) FROM security_duty_schedules WHERE site_id=NEW.site_id),0)
                OR EXISTS(SELECT 1 FROM security_duty_schedules WHERE site_id=NEW.site_id AND request_id=NEW.request_id)
             BEGIN SELECT RAISE(ABORT,'conflicting schedule'); END;
             CREATE TRIGGER IF NOT EXISTS schedule_no_update BEFORE UPDATE ON security_duty_schedules
             BEGIN SELECT RAISE(ABORT,'immutable schedule'); END;
             CREATE TRIGGER IF NOT EXISTS schedule_no_delete BEFORE DELETE ON security_duty_schedules
             BEGIN SELECT RAISE(ABORT,'immutable schedule'); END;
             CREATE TRIGGER IF NOT EXISTS assignment_origin BEFORE INSERT ON security_incident_assignments
             WHEN CASE WHEN NEW.reason='manual' THEN NEW.schedule_revision IS NOT NULL OR NEW.shift_start_ms IS NOT NULL
                    OR NEW.actor_id='@rotation'
                ELSE NEW.actor_id!='@rotation' OR NEW.shift_start_ms IS NULL
                    OR NOT EXISTS(SELECT 1 FROM security_duty_schedules WHERE site_id=NEW.site_id
                      AND revision=NEW.schedule_revision AND enabled=1 AND starts_at_ms<=NEW.shift_start_ms
                      AND (NEW.shift_start_ms-starts_at_ms)%(shift_secs*1000)=0
                      AND NEW.recorded_at_ms-NEW.shift_start_ms BETWEEN 0 AND shift_secs*1000-1)
                END
             BEGIN SELECT RAISE(ABORT,'invalid assignment origin'); END;"
        )?;
    }
    tx.prepare("SELECT site_id,revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id FROM security_duty_schedules LIMIT 0")?;
    tx.prepare(
        "SELECT reason,schedule_revision,shift_start_ms FROM security_incident_assignments LIMIT 0",
    )?;
    Ok(())
}

/// Full replacement of a site's ordered rotation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DutyScheduleChange {
    /// Last observed version, zero on first publication.
    pub expected_revision: u64,
    /// Suspend automation without disturbing existing assignments when false.
    pub enabled: bool,
    /// First instant of the first shift, in Unix milliseconds.
    pub starts_at_ms: u64,
    /// Fixed duration in whole seconds.
    pub shift_secs: u64,
    /// Distinct site-local actors in rotation order.
    pub members: Vec<String>,
    /// Idempotency key within the site's schedule history.
    pub request_id: String,
}

/// A committed schedule revision with its author and request key.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DutyScheduleEntry {
    /// Monotonic version.
    pub revision: u64,
    /// Publishing administrator.
    pub actor_id: String,
    /// Server publication time.
    pub recorded_at_ms: u64,
    /// Automation switch.
    pub enabled: bool,
    /// UTC rotation anchor.
    pub starts_at_ms: u64,
    /// Elapsed seconds per shift.
    pub shift_secs: u64,
    /// Ordered roster.
    pub members: Vec<String>,
    /// Site-local replay key.
    pub request_id: String,
}

/// Nominal and eligible holder for a half-open shift.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct DutyShift {
    /// Inclusive start.
    pub starts_at_ms: u64,
    /// Exclusive end.
    pub ends_at_ms: u64,
    /// Nominal roster member.
    pub scheduled_id: String,
    /// First eligible member starting at the nominal position.
    pub assignee_id: Option<String>,
}

/// Current schedule and coverage preview.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct DutySchedule {
    /// Zero until configured.
    pub revision: u64,
    /// Automatic assignment is enabled.
    pub enabled: bool,
    /// First shift anchor in Unix milliseconds.
    pub starts_at_ms: u64,
    /// Shift duration in seconds.
    pub shift_secs: u64,
    /// Published roster.
    pub members: Vec<String>,
    /// Coverage now, absent when stopped or before the first shift.
    pub current: Option<DutyShift>,
    /// Following shift, projected using credentials known at query time.
    pub next: Option<DutyShift>,
}

/// Newest published revisions first.
#[derive(Debug, Serialize)]
pub struct DutySchedulePage {
    /// Schedule revisions.
    pub items: Vec<DutyScheduleEntry>,
    /// Exclusive cursor.
    pub next_before_revision: Option<u64>,
}

fn valid_roster(enabled: bool, members: &[String]) -> bool {
    (!enabled || !members.is_empty())
        && members.len() <= 64
        && members
            .iter()
            .enumerate()
            .all(|(i, m)| valid_actor_id(m) && !members[..i].contains(m))
}

fn entry(row: &Row<'_>) -> rusqlite::Result<DutyScheduleEntry> {
    let members: Vec<String> = serde_json::from_str(&row.get::<_, String>("members_json")?)
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let enabled = row.get("enabled")?;
    if !valid_roster(enabled, &members) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(DutyScheduleEntry {
        revision: to_u64(row.get("revision")?)?,
        actor_id: row.get("actor_id")?,
        recorded_at_ms: to_u64(row.get("recorded_at_ms")?)?,
        enabled,
        starts_at_ms: to_u64(row.get("starts_at_ms")?)?,
        shift_secs: to_u64(row.get("shift_secs")?)?,
        members,
        request_id: row.get("request_id")?,
    })
}

fn latest(tx: &Connection, site: &str) -> Result<Option<DutyScheduleEntry>, StorageError> {
    Ok(tx
        .query_row(
            "SELECT * FROM security_duty_schedules WHERE site_id=?1 ORDER BY revision DESC LIMIT 1",
            [site],
            entry,
        )
        .optional()?)
}

impl SqliteSiteStore {
    fn shift(
        &self,
        site: &str,
        plan: &DutyScheduleEntry,
        at: u64,
    ) -> Result<DutyShift, StorageError> {
        let duration = plan.shift_secs * 1000;
        let index = (at - plan.starts_at_ms) / duration;
        let start = plan.starts_at_ms + index * duration;
        let offset = (index % plan.members.len() as u64) as usize;
        let mut assignee_id = None;
        for id in plan.members[offset..].iter().chain(&plan.members[..offset]) {
            if self.account(site, id)?.is_some_and(|a| eligible(&a, at)) {
                assignee_id = Some(id.clone());
                break;
            }
        }
        Ok(DutyShift {
            starts_at_ms: start,
            ends_at_ms: start + duration,
            scheduled_id: plan.members[offset].clone(),
            assignee_id,
        })
    }

    /// Read both shifts and the eligible accounts from a single snapshot.
    pub fn duty_schedule(&self, site: &str, now_ms: u64) -> Result<DutySchedule, StorageError> {
        to_i64(now_ms)?;
        let tx = self.connection.unchecked_transaction()?;
        let Some(plan) = latest(&tx, site)? else {
            return Ok(DutySchedule {
                revision: 0,
                enabled: false,
                starts_at_ms: 0,
                shift_secs: 28800,
                members: vec![],
                current: None,
                next: None,
            });
        };
        let current = (plan.enabled && now_ms >= plan.starts_at_ms)
            .then(|| self.shift(site, &plan, now_ms))
            .transpose()?;
        let next_at = current.as_ref().map_or(plan.starts_at_ms, |s| s.ends_at_ms);
        let next = plan
            .enabled
            .then(|| self.shift(site, &plan, next_at))
            .transpose()?;
        tx.commit()?;
        Ok(DutySchedule {
            revision: plan.revision,
            enabled: plan.enabled,
            starts_at_ms: plan.starts_at_ms,
            shift_secs: plan.shift_secs,
            members: plan.members,
            current,
            next,
        })
    }

    /// Publish once, checking administrator authority and roster eligibility under the write lock.
    pub fn set_duty_schedule(
        &mut self,
        site: &str,
        change: &DutyScheduleChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<DutyScheduleEntry, StorageError> {
        if !valid_actor_id(actor_id)
            || !valid_request_id(&change.request_id)
            || change.expected_revision >= i64::MAX as u64
            || !(60..=604800).contains(&change.shift_secs)
            || change.starts_at_ms > 253_402_300_799_999
            || !valid_roster(change.enabled, &change.members)
        {
            return Err(StorageError::InvalidAlertAction);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if !self.account(site, actor_id)?.is_some_and(|a| {
            a.revision == actor_revision
                && a.active_at(now_ms)
                && a.roles.iter().any(|r| r == "admin")
        }) {
            return Err(StorageError::AccountConflict);
        }
        if let Some(old) = tx
            .query_row(
                "SELECT * FROM security_duty_schedules WHERE site_id=?1 AND request_id=?2",
                params![site, change.request_id],
                entry,
            )
            .optional()?
        {
            if old.actor_id != actor_id
                || old.revision != change.expected_revision + 1
                || old.enabled != change.enabled
                || old.starts_at_ms != change.starts_at_ms
                || old.shift_secs != change.shift_secs
                || old.members != change.members
            {
                return Err(StorageError::AlertConflict);
            }
            tx.commit()?;
            return Ok(old);
        }
        if latest(&tx, site)?.map_or(0, |p| p.revision) != change.expected_revision {
            return Err(StorageError::AlertConflict);
        }
        for id in &change.members {
            if !self
                .account(site, id)?
                .is_some_and(|a| !change.enabled || eligible(&a, now_ms))
            {
                return Err(StorageError::AlertConflict);
            }
        }
        let revision = to_i64(change.expected_revision + 1)?;
        if tx.execute(
            "INSERT INTO security_duty_schedules(site_id,revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                site, revision, actor_id, to_i64(now_ms)?, change.enabled,
                to_i64(change.starts_at_ms)?, to_i64(change.shift_secs)?,
                serde_json::to_string(&change.members)?, change.request_id,
            ],
        )? != 1
        {
            return Err(StorageError::InvalidOperation);
        }
        let plan = latest(&tx, site)?.ok_or(StorageError::InvalidOperation)?;
        self.apply_rotation(&tx, site, &plan, now_ms)?;
        tx.commit()?;
        Ok(plan)
    }

    /// Read immutable schedule revisions, using an exclusive cursor.
    pub fn duty_schedule_history(
        &self,
        site: &str,
        before: Option<u64>,
        limit: u16,
    ) -> Result<DutySchedulePage, StorageError> {
        let upper = incidents::upper_bound(before, limit)?;
        let mut stmt = self.connection.prepare(
             "SELECT * FROM security_duty_schedules WHERE site_id=?1 AND revision<=?2 ORDER BY revision DESC LIMIT ?3")?;
        let mut items = stmt
            .query_map(params![site, upper, limit + 1], entry)?
            .collect::<Result<Vec<_>, _>>()?;
        let next_before_revision = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|e| e.revision)
        } else {
            None
        };
        Ok(DutySchedulePage {
            items,
            next_before_revision,
        })
    }

    /// Reconcile unfinished work at startup and on the site's maintenance tick.
    pub fn rotate_duty(&mut self, site: &str, now_ms: u64) -> Result<u64, StorageError> {
        if latest(&self.connection, site)?.is_none_or(|s| !s.enabled || now_ms < s.starts_at_ms) {
            return Ok(0);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let plan = latest(&tx, site)?.ok_or(StorageError::InvalidOperation)?;
        let changed = self.apply_rotation(&tx, site, &plan, now_ms)?;
        tx.commit()?;
        Ok(changed)
    }

    fn apply_rotation(
        &self,
        tx: &Transaction<'_>,
        site: &str,
        plan: &DutyScheduleEntry,
        now_ms: u64,
    ) -> Result<u64, StorageError> {
        if !plan.enabled || now_ms < plan.starts_at_ms || now_ms < plan.recorded_at_ms {
            return Ok(0);
        }
        let now = to_i64(now_ms)?;
        let shift = self.shift(site, plan, now_ms)?;
        // A delayed tick must never take work back from a newer shift.
        // Manual assignments and releases remain under human control.
        let mut stmt = tx.prepare(
            "SELECT i.id,coalesce(d.revision,0),d.assignee_id,d.schedule_revision,d.shift_start_ms
             FROM security_incidents i
             LEFT JOIN security_incident_assignments d ON d.site_id=i.site_id AND d.incident_id=i.id
                AND d.revision=(SELECT max(revision) FROM security_incident_assignments
                                WHERE site_id=i.site_id AND incident_id=i.id)
             WHERE i.site_id=?1 AND i.opened_at_ms<=?2
                AND (d.revision IS NULL OR (d.reason!='manual' AND d.recorded_at_ms<=?2))
                AND d.assignee_id IS NOT ?3
                AND NOT EXISTS(SELECT 1 FROM security_incident_audit a WHERE a.site_id=i.site_id
                    AND a.incident_id=i.id AND a.action='resolve')
             ORDER BY i.id LIMIT 200",
        )?;
        let changes = stmt
            .query_map(params![site, now, shift.assignee_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if changes.is_empty() {
            return Ok(0);
        }
        let start = to_i64(shift.starts_at_ms)?;
        let schedule = to_i64(plan.revision)?;
        incidents::advance_due(tx, site, now, None)?;
        for (id, rev, previous, old_schedule, old_start) in &changes {
            let reason = if *rev == 0 {
                "automatic"
            } else if shift.assignee_id.is_none()
                || previous.is_none()
                || (*old_schedule == Some(schedule) && *old_start == Some(start))
            {
                "unavailable"
            } else {
                "rotation"
            };
            let revision = rev + 1;
            if tx.execute(
                "INSERT INTO security_incident_assignments(site_id,incident_id,revision,actor_id,assignee_id,
                      recorded_at_ms,request_id,reason,schedule_revision,shift_start_ms)
                 VALUES(?1,?2,?3,'@rotation',?4,?5,?6,?7,?8,?9)",
                params![
                    site, id, revision, shift.assignee_id, now, format!("@rotation/{id}/{revision}"),
                    reason, schedule, start,
                ],
            )? != 1
            {
                return Err(StorageError::InvalidOperation);
            }
        }
        Ok(changes.len() as u64)
    }
}
