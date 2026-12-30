//! Device rules and their durable transition journal. No wall clock or delivery I/O.
use super::{
    SiteEvent, SiteEventKind, SqliteSiteStore, StorageError, Transaction, TransactionBehavior,
    telemetry::{numeric, valid_id},
    to_i64, to_u64,
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) fn schema(tx: &Transaction<'_>) -> Result<(), StorageError> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS metric_rules(
      site TEXT NOT NULL,id TEXT NOT NULL,device TEXT NOT NULL,spec TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 0,last_seen INTEGER NOT NULL,
      PRIMARY KEY(site,id));
      CREATE INDEX IF NOT EXISTS metric_by_device ON metric_rules(site,device);
      CREATE TABLE IF NOT EXISTS metric_journal(
        id INTEGER PRIMARY KEY AUTOINCREMENT,site TEXT NOT NULL,device TEXT NOT NULL,
        at_ms INTEGER NOT NULL,body TEXT NOT NULL,state TEXT NOT NULL,
        destination TEXT,attempts INTEGER NOT NULL DEFAULT 0,due INTEGER NOT NULL DEFAULT 0);
      CREATE INDEX IF NOT EXISTS metric_timeline ON metric_journal(site,at_ms,id);
      CREATE INDEX IF NOT EXISTS metric_due ON metric_journal(site,destination,state,due,id);
      CREATE TABLE IF NOT EXISTS alert_arrivals(
        site TEXT NOT NULL,agent TEXT NOT NULL,code TEXT NOT NULL,occurred INTEGER NOT NULL,
        received INTEGER NOT NULL,PRIMARY KEY(site,agent,code,occurred));",
    )?;
    Ok(())
}

/// How a live measurement changes the rule's state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// Enter at or above the threshold.
    High,
    /// Enter at or below the threshold.
    Low,
    /// Trigger after this many seconds without an online heartbeat or report.
    Offline,
}

/// Revision-checked, single-device alert policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MetricRule {
    /// Site-local unique name.
    pub id: String,
    /// Expected revision. Zero creates a new rule.
    pub revision: u64,
    /// Manifest owner.
    pub device_id: String,
    /// Empty for offline rules.
    pub point: String,
    /// Direction of the comparison.
    pub condition: Condition,
    /// Inclusive trigger level or silence duration in seconds.
    pub threshold: f64,
    /// Inclusive exit level, zero for offline rules.
    pub recovery: f64,
    /// Either warning or critical.
    pub severity: String,
    /// False suspends evaluation.
    pub enabled: bool,
    /// Journal transitions without sending a notification until this instant.
    pub muted_until_ms: u64,
}

impl MetricRule {
    fn validate(&self, now: u64) -> Result<(), StorageError> {
        let valid = match self.condition {
            Condition::High => valid_id(&self.point) && self.recovery < self.threshold,
            Condition::Low => valid_id(&self.point) && self.recovery > self.threshold,
            Condition::Offline => {
                self.point.is_empty()
                    && self.recovery == 0.0
                    && self.threshold.fract() == 0.0
                    && (5.0..=86400.0).contains(&self.threshold)
            }
        };
        if !valid
            || !valid_id(&self.id)
            || !valid_id(&self.device_id)
            || !self.threshold.is_finite()
            || !self.recovery.is_finite()
            || !matches!(self.severity.as_str(), "warning" | "critical")
            || self.muted_until_ms > now.saturating_add(31 * 86400000)
        {
            return Err(StorageError::InvalidTelemetry);
        }
        Ok(())
    }

    fn evaluate(&self, active: bool, value: f64) -> bool {
        match (self.condition, active) {
            (Condition::High, false) => value >= self.threshold,
            (Condition::High, true) => value > self.recovery,
            (Condition::Low, false) => value <= self.threshold,
            (Condition::Low, true) => value < self.recovery,
            (Condition::Offline, _) => value >= self.threshold,
        }
    }
}

fn journal(
    tx: &Transaction<'_>,
    site: &str,
    device: &str,
    at: u64,
    body: Value,
    destination: Option<&str>,
    muted: bool,
) -> Result<(), StorageError> {
    let state = if muted {
        "muted"
    } else if destination.is_some() {
        "pending"
    } else {
        "local"
    };
    tx.execute(
        "INSERT INTO metric_journal(site,device,at_ms,body,state,destination) VALUES(?,?,?,?,?,?)",
        params![
            site,
            device,
            to_i64(at)?,
            body.to_string(),
            state,
            destination
        ],
    )?;
    Ok(())
}

pub(super) fn arrival(
    tx: &Transaction<'_>,
    alert: &super::SiteHealthAlert,
    received: u64,
    destination: Option<&str>,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO alert_arrivals VALUES(?,?,?,?,?)",
        params![
            alert.site_id,
            alert.agent_id,
            alert.code,
            to_i64(alert.occurred_at_ms)?,
            to_i64(received)?
        ],
    )?;
    journal(
        tx,
        &alert.site_id,
        &alert.agent_id,
        received,
        json!({"source":"agent","code":alert.code,
        "occurred_at_ms":alert.occurred_at_ms,"severity":if alert.code=="disk_recovered"{"recovery"}else{"warning"}}),
        destination,
        false,
    )
}

struct Evaluation<'a> {
    tx: &'a Transaction<'a>,
    site: &'a str,
    at: u64,
    destination: Option<&'a str>,
}
impl Evaluation<'_> {
    // The deadline wins ties, even when a stalled worker or a restart lets a
    // fresh heartbeat arrive before the next timer poll.
    fn advance(&self, rule: &MetricRule, active: bool, last: u64) -> Result<bool, StorageError> {
        if active {
            return Ok(true);
        }
        let elapsed = self.at.saturating_sub(last);
        if elapsed < rule.threshold as u64 * 1000 {
            return Ok(false);
        }
        self.observe(rule, false, elapsed as f64 / 1000., None)?;
        Ok(true)
    }

    fn observe(
        &self,
        rule: &MetricRule,
        active: bool,
        value: f64,
        event: Option<u64>,
    ) -> Result<(), StorageError> {
        let next = rule.evaluate(active, value);
        if next == active {
            return Ok(());
        }
        let occurred = if rule.condition == Condition::Offline && next {
            self.at
                .saturating_sub((value * 1000.).round() as u64)
                .saturating_add(rule.threshold as u64 * 1000)
        } else {
            self.at
        };
        self.tx.execute(
            "UPDATE metric_rules SET active=?3 WHERE site=?1 AND id=?2",
            params![self.site, rule.id, next],
        )?;
        journal(
            self.tx,
            self.site,
            &rule.device_id,
            self.at,
            json!({
               "source":"rule","rule":rule.id,"revision":rule.revision,"point":rule.point,
               "condition":rule.condition,"threshold":rule.threshold,"recovery":rule.recovery,
               "code":if next{"triggered"}else{"recovered"},"severity":rule.severity,
               "value":value,"event_id":event,"occurred_at_ms":occurred
            }),
            self.destination,
            occurred < rule.muted_until_ms,
        )
    }
}

fn rules(
    tx: &Transaction<'_>,
    site: &str,
    device: Option<&str>,
) -> Result<Vec<(MetricRule, bool, u64)>, StorageError> {
    let mut statement=tx.prepare("SELECT spec,active,last_seen FROM metric_rules WHERE site=?1 AND (?2 IS NULL OR device=?2) ORDER BY id")?;
    let mut rows = statement.query(params![site, device])?;
    let mut result = Vec::new();
    while let Some(r) = rows.next()? {
        result.push((
            serde_json::from_str(&r.get::<_, String>(0)?)?,
            r.get(1)?,
            to_u64(r.get(2)?)?,
        ));
    }
    Ok(result)
}

pub(super) fn ingest(
    tx: &Transaction<'_>,
    site: &str,
    event: &SiteEvent,
    destination: Option<&str>,
) -> Result<(), StorageError> {
    if !matches!(
        event.kind,
        SiteEventKind::Availability | SiteEventKind::Report
    ) {
        return Ok(());
    }
    let device = super::parse_topic(&event.topic)?.device_id;
    let rules = rules(tx, site, Some(&device))?;
    if rules.is_empty() {
        return Ok(());
    }
    let data: Value = serde_json::from_slice(&event.payload)?;
    let ctx = Evaluation {
        tx,
        site,
        at: event.received_at_ms,
        destination,
    };
    for (rule, active, last) in rules {
        if !rule.enabled || ctx.at < last {
            continue;
        }
        if rule.condition == Condition::Offline {
            let active = ctx.advance(&rule, active, last)?;
            if data["online"] == false {
                continue;
            }
            tx.execute(
                "UPDATE metric_rules SET last_seen=?3 WHERE site=?1 AND id=?2",
                params![site, rule.id, to_i64(ctx.at)?],
            )?;
            ctx.observe(&rule, active, 0., Some(event.event_id))?;
        } else if let Some(value) = numeric(&data["values"][&rule.point]) {
            ctx.observe(&rule, active, value, Some(event.event_id))?;
        }
    }
    Ok(())
}

/// One leased notification. A stale completion cannot consume a newer lease.
#[derive(Debug)]
pub struct MetricDelivery {
    /// Journal identity.
    pub id: i64,
    /// Current lease generation.
    pub attempt: i64,
    /// Stable and credential-free payload.
    pub body: Value,
}

impl SqliteSiteStore {
    /// Set the opt-in destination fingerprint for future transitions only.
    pub fn bind_metric_destination(&mut self, key: Option<String>) {
        self.metric_destination = key
    }

    /// Create or update one rule, preserving state across mute changes.
    pub fn save_metric_rule(
        &mut self,
        site: &str,
        mut rule: MetricRule,
        now: u64,
    ) -> Result<MetricRule, StorageError> {
        rule.validate(now)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let all = rules(&tx, site, None)?;
        let current = all.iter().find(|(old, _, _)| old.id == rule.id);
        if current.map_or(0, |(old, _, _)| old.revision) != rule.revision {
            return Err(StorageError::AlertConflict);
        }
        if current.is_none() && all.len() >= 128 {
            return Err(StorageError::InvalidTelemetry);
        }
        let mut active = false;
        let mut seen = now;
        if let Some((old, was_active, last)) = current {
            if old.device_id != rule.device_id
                || old.point != rule.point
                || old.condition != rule.condition
            {
                return Err(StorageError::InvalidTelemetry);
            }
            if old.enabled && rule.enabled {
                active = *was_active;
                if rule.condition != Condition::Offline || rule.threshold == old.threshold || active
                {
                    seen = *last
                }
            }
            if *was_active && !rule.enabled {
                journal(
                    &tx,
                    site,
                    &rule.device_id,
                    now,
                    json!({"source":"rule","rule":rule.id,"point":rule.point,
                    "code":"disabled","revision":rule.revision,"occurred_at_ms":now}),
                    None,
                    false,
                )?;
            }
        }
        rule.revision += 1;
        tx.execute("INSERT INTO metric_rules(site,id,device,spec,active,last_seen) VALUES(?,?,?,?,?,?)
            ON CONFLICT(site,id) DO UPDATE SET spec=excluded.spec,active=excluded.active,last_seen=excluded.last_seen",
            params![site,rule.id,rule.device_id,serde_json::to_string(&rule)?,active,to_i64(seen)?])?;
        tx.commit()?;
        Ok(rule)
    }

    /// Advance offline timers using the supplied live station time only.
    pub fn tick_metric_rules(&mut self, site: &str, now: u64) -> Result<(), StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ctx = Evaluation {
            tx: &tx,
            site,
            at: now,
            destination: self.metric_destination.as_deref(),
        };
        for (rule, active, last) in rules(&tx, site, None)? {
            if rule.enabled && rule.condition == Condition::Offline && !active {
                ctx.advance(&rule, false, last)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns rule state and the latest 200 matching journal entries.
    pub fn monitoring(
        &self,
        site: &str,
        from: u64,
        to: u64,
        device: Option<&str>,
    ) -> Result<Value, StorageError> {
        if from >= to || to > i64::MAX as u64 || device.is_some_and(|d| !valid_id(d)) {
            return Err(StorageError::InvalidTelemetry);
        }
        let tx = self.connection.unchecked_transaction()?;
        let policies: Vec<_> = rules(&tx, site, None)?
            .into_iter()
            .map(|(rule, active, seen)| json!({"rule":rule,"active":active,"last_seen_ms":seen}))
            .collect();
        let mut stmt = tx.prepare(
            "SELECT id,device,at_ms,body,state,attempts,destination FROM metric_journal
          WHERE site=?1 AND at_ms>=?2 AND at_ms<?3 AND (?4 IS NULL OR device=?4)
          ORDER BY at_ms DESC,id DESC LIMIT 201",
        )?;
        let mut rows = stmt.query(params![site, to_i64(from)?, to_i64(to)?, device])?;
        let mut events = Vec::new();
        while let Some(row) = rows.next()? {
            let mut event: Value = serde_json::from_str(&row.get::<_, String>(3)?)?;
            event["id"] = row.get::<_, i64>(0)?.into();
            event["device_id"] = row.get::<_, String>(1)?.into();
            event["received_at_ms"] = row.get::<_, i64>(2)?.into();
            let state = row.get::<_, String>(4)?;
            event["delivery"] = if state == "pending"
                && row.get::<_, Option<String>>(6)? != self.metric_destination
            {
                "paused".into()
            } else {
                state.into()
            };
            event["attempts"] = row.get::<_, i64>(5)?.into();
            events.push(event);
        }
        let truncated = events.len() > 200;
        events.truncate(200);
        Ok(
            json!({"rules":policies,"events":events,"truncated":truncated,"delivery_enabled":self.metric_destination.is_some()}),
        )
    }

    /// Take one due event. Stale claims expire in 30 seconds.
    pub fn claim_metric(
        &mut self,
        site: &str,
        now: u64,
    ) -> Result<Option<MetricDelivery>, StorageError> {
        let Some(destination) = self.metric_destination.as_deref() else {
            return Ok(None);
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row=tx.query_row("SELECT id,device,at_ms,body,attempts FROM metric_journal WHERE site=?1 AND destination=?2
           AND state='pending' AND due<=?3 ORDER BY id LIMIT 1",params![site,destination,to_i64(now)?],
           |r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?))).optional()?;
        let Some((id, device, at, body, attempts)) = row else {
            return Ok(None);
        };
        let body: Value = serde_json::from_str(&body)?;
        if attempts >= 5 {
            tx.execute("UPDATE metric_journal SET state='failed' WHERE id=?", [id])?;
            tx.commit()?;
            return Ok(None);
        }
        tx.execute(
            "UPDATE metric_journal SET attempts=attempts+1,due=?2 WHERE id=?1",
            params![id, to_i64(now.saturating_add(30000))?],
        )?;
        tx.commit()?;
        Ok(Some(MetricDelivery {
            id,
            attempt: attempts + 1,
            body: json!({"event":"iota.metric.v1","site_id":site,
            "device_id":device,"journal_id":id,"received_at_ms":at,"detail":body}),
        }))
    }

    /// Acknowledge only the current claim. Retry with bounded exponential delay.
    pub fn finish_metric(
        &mut self,
        site: &str,
        job: &MetricDelivery,
        ok: bool,
        now: u64,
    ) -> Result<(), StorageError> {
        let state = if ok {
            "sent"
        } else if job.attempt >= 5 {
            "failed"
        } else {
            "pending"
        };
        let due = now.saturating_add(1000u64 << job.attempt.clamp(1, 5));
        if self.connection.execute("UPDATE metric_journal SET state=?4,due=?5 WHERE site=?1 AND id=?2 AND attempts=?3 AND state='pending' AND destination=?6",
            params![site,job.id,job.attempt,state,to_i64(due)?,self.metric_destination])?!=1{return Err(StorageError::AlertConflict)}
        Ok(())
    }
}
