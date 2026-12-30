//! Site-local security monitoring and immutable, credential-free policy history.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    EscalationPolicy, SqliteSiteStore, StorageError, escalation, incidents, to_i64, to_u64,
};

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 14 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS security_archive_status (
                site_id TEXT PRIMARY KEY, last_success_at_ms INTEGER, last_failure_at_ms INTEGER,
                consecutive_failures INTEGER NOT NULL CHECK(consecutive_failures>=0)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS security_policy_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id>0),
                site_id TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms>=0),
                source TEXT NOT NULL CHECK(source IN ('startup','sighup')),
                revision INTEGER NOT NULL CHECK(revision>0),
                reason TEXT CHECK(reason IN ('invalid_config','restart_required','preparation_failed')),
                before_json TEXT, after_json TEXT, changed_json TEXT NOT NULL,
                fingerprints TEXT,
                CHECK((reason IS NULL)=(after_json IS NOT NULL)),
                CHECK((reason IS NULL)=(fingerprints IS NOT NULL))
             );
             CREATE INDEX IF NOT EXISTS security_policy_site ON security_policy_audit(site_id,id);
             CREATE TRIGGER IF NOT EXISTS security_policy_no_update BEFORE UPDATE ON security_policy_audit
                BEGIN SELECT RAISE(ABORT,'immutable policy audit'); END;
             CREATE TRIGGER IF NOT EXISTS security_policy_no_delete BEFORE DELETE ON security_policy_audit
                BEGIN SELECT RAISE(ABORT,'immutable policy audit'); END;
             CREATE TRIGGER IF NOT EXISTS security_policy_no_replace BEFORE INSERT ON security_policy_audit
                WHEN EXISTS(SELECT 1 FROM security_policy_audit WHERE id=NEW.id)
                BEGIN SELECT RAISE(ABORT,'immutable policy audit'); END;",
        )?;
    }
    tx.prepare("SELECT site_id,last_success_at_ms,last_failure_at_ms,consecutive_failures FROM security_archive_status LIMIT 0")?;
    tx.prepare("SELECT id,site_id,recorded_at_ms,source,revision,reason,before_json,after_json,changed_json,fingerprints FROM security_policy_audit LIMIT 0")?;
    Ok(())
}

/// Delivery counts. Due, in-flight, waiting, paused and dead letters partition the queue.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct NotificationQueue {
    /// All outstanding jobs for the site.
    pub total: u64,
    /// Active destination and ready to lease, including expired non-final leases.
    pub due: u64,
    /// Active destination and a delivery awaiting settlement or final lease cleanup.
    pub in_flight: u64,
    /// Active destination and deferred by backoff or an old deadline.
    pub waiting: u64,
    /// Disabled or bound to a different endpoint.
    pub paused: u64,
    /// Exhausted deliveries held until an authorized manual retry.
    pub dead_letters: u64,
    /// Jobs with at least one earlier unsuccessful or abandoned attempt.
    pub retried: u64,
    /// Oldest outstanding threshold crossing, including paused jobs.
    pub oldest_at_ms: Option<u64>,
    /// Earliest active claim deadline, including lease expiry.
    pub next_due_at_ms: Option<u64>,
    /// Highest attempt count among outstanding jobs.
    pub max_attempts: u64,
}

/// Automatic archive results persist across restarts and disabling the schedule.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct ArchiveStatus {
    /// Latest completed automatic snapshot and retention pass.
    pub last_success_at_ms: Option<u64>,
    /// Last failed attempt, even after recovery.
    pub last_failure_at_ms: Option<u64>,
    /// Consecutive failures since the last successful write.
    pub consecutive_failures: u64,
}

/// One site-scoped read with no destination or file identifiers.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct SecurityStatus {
    /// Current outbox.
    pub queue: NotificationQueue,
    /// Automatic archive health.
    pub archive: ArchiveStatus,
    /// Effective deadlines for new incidents and the notification switch.
    pub escalation: EscalationPolicy,
}

/// Allowlisted effective settings. Never accepts arbitrary configuration values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySummary {
    /// Fixed-window length.
    pub window_secs: u64,
    /// Site-wide authentication alert threshold.
    pub alert_threshold: u64,
    /// Per-source limit.
    pub source_limit: u64,
    /// Lifetime of new primary tokens.
    pub token_ttl_secs: u64,
    /// Lifetime of new sessions.
    pub session_ttl_secs: u64,
    /// Count of trusted networks.
    pub trusted_proxy_count: usize,
    /// Whether new notifications are enabled.
    pub notifications_enabled: bool,
    /// Delivery timeout when enabled.
    pub notification_timeout_secs: Option<u64>,
    /// Attempt budget per delivery round. Omitted in older snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_max_attempts: Option<u64>,
    /// Time to acknowledge high-severity incidents, absent before schema 16.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_ack_secs: Option<u64>,
    /// Time to acknowledge warning incidents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning_ack_secs: Option<u64>,
    /// Resolution budget captured at incident creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_secs: Option<u64>,
    /// Whether human deadline misses notify the configured receiver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_notify: Option<bool>,
    /// Whether the webhook uses dedicated authentication.
    pub notification_authenticated: bool,
    /// Automatic archive interval if enabled.
    pub archive_interval_secs: Option<u64>,
    /// Configured count limit if enabled.
    pub archive_keep_last: Option<usize>,
    /// Configured age limit if enabled.
    pub archive_max_age_days: Option<u64>,
}

/// Private comparison data for fields whose values are never exposed to auditors.
#[derive(Clone, Deserialize, Serialize)]
pub struct PolicyFingerprints {
    /// Digest of validated proxy rules in configuration order.
    pub trusted_proxies: [u8; 32],
    /// Digest of the destination setting, never a credential.
    pub notification_url: [u8; 32],
    /// Digest of the variable name, never the referenced value.
    pub notification_token_env: [u8; 32],
    /// Digest of the output directory setting.
    pub archive_directory: [u8; 32],
}

/// Bounded failure categories. Do not forward parser errors or file contents.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRejection {
    /// Configuration source or validation failed.
    InvalidConfig,
    /// Changed settings outside the reload allowlist.
    RestartRequired,
    /// Could not prepare all services or resolve credentials.
    PreparationFailed,
}

impl PolicyRejection {
    fn name(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid_config",
            Self::RestartRequired => "restart_required",
            Self::PreparationFailed => "preparation_failed",
        }
    }
}

/// Sanitized policy decision, in commit order across site restarts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAuditEntry {
    /// Durable database correlation ID.
    pub id: u64,
    /// Site process timestamp.
    pub recorded_at_ms: u64,
    /// Trusted source: startup or sighup.
    pub source: String,
    /// Applied or rejected.
    pub outcome: String,
    /// Process-local effective revision following the decision.
    pub revision: u64,
    /// Failure category when rejected.
    pub reason: Option<PolicyRejection>,
    /// Names of changed settings, excluding credential material.
    pub changed_fields: Vec<String>,
    /// Previous effective policy, if known.
    pub before: Option<PolicySummary>,
    /// Newly accepted policy, absent for rejected candidates.
    pub after: Option<PolicySummary>,
}

/// A bounded page of policy decisions.
#[derive(Debug, Serialize)]
pub struct PolicyAuditPage {
    /// Newest first.
    pub items: Vec<PolicyAuditEntry>,
    /// Exclusive cursor for the next page.
    pub next_before_id: Option<u64>,
}

fn optional_time(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Option<u64>> {
    row.get::<_, Option<i64>>(column)?.map(to_u64).transpose()
}

impl SqliteSiteStore {
    /// Read delivery and archive state from the same database snapshot.
    pub fn security_status(
        &self,
        site: &str,
        destination: Option<&str>,
        now_ms: u64,
    ) -> Result<SecurityStatus, StorageError> {
        let tx = self.connection.unchecked_transaction()?;
        let queue = tx.query_row(
            "WITH jobs AS (
               SELECT *,destination IS ?2 AND (incident_id IS NULL OR destination IS (
                  SELECT destination FROM security_escalation_policy WHERE site_id=?1)) AS active
               FROM http_auth_notifications WHERE site_id=?1)
             SELECT count(*),
                count(*) FILTER (WHERE dead_letter_id IS NULL AND active AND due_at_ms<=?3 AND final_lease=0),
                count(*) FILTER (WHERE dead_letter_id IS NULL AND active AND leased=1
                                  AND (due_at_ms>?3 OR final_lease=1)),
                count(*) FILTER (WHERE dead_letter_id IS NULL AND active AND due_at_ms>?3 AND leased=0),
                count(*) FILTER (WHERE dead_letter_id IS NULL AND NOT active),
                count(*) FILTER (WHERE dead_letter_id IS NULL AND NOT (final_lease=1 AND due_at_ms<=?3)
                                  AND (attempts>1 OR (attempts=1 AND (leased=0 OR due_at_ms<=?3)))),
                min(triggered_at_ms), min(due_at_ms) FILTER (WHERE dead_letter_id IS NULL AND active
                                  AND NOT (final_lease=1 AND due_at_ms<=?3)),
                coalesce(max(attempts),0), count(dead_letter_id)
             FROM jobs",
            params![site, destination, to_i64(now_ms)?],
            |row| {
                Ok(NotificationQueue {
                    total: to_u64(row.get(0)?)?,
                    due: to_u64(row.get(1)?)?,
                    in_flight: to_u64(row.get(2)?)?,
                    waiting: to_u64(row.get(3)?)?,
                    paused: to_u64(row.get(4)?)?,
                    retried: to_u64(row.get(5)?)?,
                    oldest_at_ms: optional_time(row, 6)?,
                    next_due_at_ms: optional_time(row, 7)?,
                    max_attempts: to_u64(row.get(8)?)?,
                    dead_letters: to_u64(row.get(9)?)?,
                })
            },
        )?;
        let archive = tx
            .query_row(
                "SELECT last_success_at_ms,last_failure_at_ms,consecutive_failures
            FROM security_archive_status WHERE site_id=?1",
                [site],
                |row| {
                    Ok(ArchiveStatus {
                        last_success_at_ms: optional_time(row, 0)?,
                        last_failure_at_ms: optional_time(row, 1)?,
                        consecutive_failures: to_u64(row.get(2)?)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_default();
        let escalation = escalation::active(&tx, site)?;
        tx.commit()?;
        Ok(SecurityStatus {
            queue,
            archive,
            escalation,
        })
    }

    /// Commit an actual archive attempt and the corresponding outage transition together.
    pub fn record_archive_result(
        &mut self,
        site: &str,
        now_ms: u64,
        success: bool,
    ) -> Result<(), StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = to_i64(now_ms)?;
        let written=tx.execute("INSERT INTO security_archive_status(site_id,last_success_at_ms,last_failure_at_ms,consecutive_failures)
            VALUES(?1,?2,?3,?4) ON CONFLICT(site_id) DO UPDATE SET
            last_success_at_ms=coalesce(excluded.last_success_at_ms,last_success_at_ms),
            last_failure_at_ms=coalesce(excluded.last_failure_at_ms,last_failure_at_ms),
            consecutive_failures=CASE WHEN ?4=0 THEN 0 ELSE consecutive_failures+1 END",
            params![site,success.then_some(now),(!success).then_some(now),i64::from(!success)])?;
        if written != 1 {
            return Err(StorageError::InvalidOperation);
        }
        if success {
            incidents::recover_archive(&tx, site, now_ms)?;
        } else {
            incidents::raise(&tx, site, "archive_failure", None, now_ms)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Persist the decision before exposing a new revision. Revision one on an
    /// accepted decision identifies a startup, including a process restart.
    pub fn record_policy_decision(
        &mut self,
        site: &str,
        now_ms: u64,
        revision: u64,
        decision: Result<(&PolicySummary, &PolicyFingerprints), PolicyRejection>,
    ) -> Result<u64, StorageError> {
        self.record_policy_with_destination(site, now_ms, revision, decision, None)
    }

    /// Apply the escalation settings in the same transaction as the accepted
    /// policy audit. Only a validated endpoint digest may enable notifications.
    pub fn record_policy_with_destination(
        &mut self,
        site: &str,
        now_ms: u64,
        revision: u64,
        decision: Result<(&PolicySummary, &PolicyFingerprints), PolicyRejection>,
        destination: Option<&str>,
    ) -> Result<u64, StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous = tx
            .query_row(
                "SELECT after_json,fingerprints FROM security_policy_audit
            WHERE site_id=?1 AND reason IS NULL ORDER BY id DESC LIMIT 1",
                [site],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let mut changed = Vec::new();
        if let (Some((before, private)), Ok((after, fingerprints))) = (&previous, decision) {
            let before: PolicySummary = serde_json::from_str(before)?;
            let private: PolicyFingerprints = serde_json::from_str(private)?;
            for (old, new) in [
                (serde_json::to_value(before)?, serde_json::to_value(after)?),
                (
                    serde_json::to_value(private)?,
                    serde_json::to_value(fingerprints)?,
                ),
            ] {
                let old = old.as_object().ok_or(StorageError::InvalidOperation)?;
                let new = new.as_object().ok_or(StorageError::InvalidOperation)?;
                for key in old
                    .keys()
                    .chain(new.keys().filter(|key| !old.contains_key(*key)))
                {
                    if old.get(key) != new.get(key) {
                        changed.push(key.clone());
                    }
                }
            }
        }
        let reason = decision.err().map(PolicyRejection::name);
        let source = if revision == 1 && reason.is_none() {
            "startup"
        } else {
            "sighup"
        };
        let after = decision
            .ok()
            .map(|(v, _)| serde_json::to_string(v))
            .transpose()?;
        let fingerprints = decision
            .ok()
            .map(|(_, v)| serde_json::to_string(v))
            .transpose()?;
        let id=tx.prepare("INSERT INTO security_policy_audit
            (site_id,recorded_at_ms,source,revision,reason,before_json,after_json,changed_json,fingerprints)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)")?.insert(params![site,to_i64(now_ms)?,source,to_i64(revision)?,reason,
                previous.map(|(before,_)|before),after,serde_json::to_string(&changed)?,fingerprints])?;
        let id = to_u64(id)?;
        if let Ok((settings, _)) = decision {
            let defaults = EscalationPolicy::default();
            let policy = EscalationPolicy {
                high_ack_secs: settings.high_ack_secs.unwrap_or(defaults.high_ack_secs),
                warning_ack_secs: settings
                    .warning_ack_secs
                    .unwrap_or(defaults.warning_ack_secs),
                resolution_secs: settings.resolution_secs.unwrap_or(defaults.resolution_secs),
                notify: settings.escalation_notify.unwrap_or(false),
            };
            escalation::activate(
                &tx,
                site,
                now_ms,
                policy,
                destination.filter(|_| settings.notifications_enabled),
            )?;
        } else {
            incidents::raise(&tx, site, "policy_rejected", Some(id), now_ms)?;
        }
        tx.commit()?;
        Ok(id)
    }

    /// Read only safe policy fields. Private comparison digests stay in SQLite.
    pub fn policy_audit(
        &self,
        site: &str,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<PolicyAuditPage, StorageError> {
        if !(1..=200).contains(&limit)
            || before_id.is_some_and(|n| n == 0 || i64::try_from(n).is_err())
        {
            return Err(StorageError::InvalidOperationQuery);
        }
        let mut stmt = self.connection.prepare(
            "SELECT id,recorded_at_ms,source,revision,reason,before_json,after_json,changed_json
            FROM security_policy_audit WHERE site_id=?1 AND id<=?2 ORDER BY id DESC LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![
            site,
            before_id.map_or(i64::MAX, |n| (n - 1) as i64),
            limit + 1
        ])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(read_policy_audit(row)?);
        }
        let next_before_id = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|v| v.id)
        } else {
            None
        };
        Ok(PolicyAuditPage {
            items,
            next_before_id,
        })
    }
}

/// Decode a policy row for the API or the read-only export transaction.
pub fn read_policy_audit(row: &rusqlite::Row<'_>) -> Result<PolicyAuditEntry, StorageError> {
    let reason = row
        .get::<_, Option<String>>(4)?
        .map(|s| serde_json::from_value(serde_json::Value::String(s)))
        .transpose()?;
    Ok(PolicyAuditEntry {
        id: to_u64(row.get(0)?)?,
        recorded_at_ms: to_u64(row.get(1)?)?,
        source: row.get(2)?,
        revision: to_u64(row.get(3)?)?,
        reason,
        outcome: if reason.is_some() {
            "rejected"
        } else {
            "applied"
        }
        .into(),
        before: row
            .get::<_, Option<String>>(5)?
            .map(|s| serde_json::from_str(&s))
            .transpose()?,
        after: row
            .get::<_, Option<String>>(6)?
            .map(|s| serde_json::from_str(&s))
            .transpose()?,
        changed_fields: serde_json::from_str(&row.get::<_, String>(7)?)?,
    })
}
