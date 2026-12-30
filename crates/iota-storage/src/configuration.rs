//! Durable sampler configuration requests, confirmed readbacks and bounded retries.

use super::*;
use iota_protocol::{
    MAX_COUNTER,
    configuration::{
        AgentTarget, CONFIG_TTL_MS, ConfigAction, ConfigChange, ConfigReport, ConfigRequest,
        EffectiveConfig,
    },
};

pub(super) fn schema(tx: &Transaction<'_>) -> Result<(), StorageError> {
    tx.execute_batch(
    "CREATE TABLE IF NOT EXISTS agent_config_state(
        site_id TEXT NOT NULL, device_id TEXT NOT NULL, agent_id TEXT NOT NULL,
        report TEXT NOT NULL, received_at_ms INTEGER NOT NULL,
        PRIMARY KEY(site_id,device_id,agent_id));
     CREATE TABLE IF NOT EXISTS agent_config_jobs(
        id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT NOT NULL, device_id TEXT NOT NULL, agent_id TEXT NOT NULL,
        actor_id TEXT NOT NULL, request_id TEXT NOT NULL, change_json TEXT NOT NULL, expected TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, boot_id INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
        next_at_ms INTEGER NOT NULL, finished_at_ms INTEGER, readback TEXT,
        UNIQUE(site_id, request_id));
     CREATE UNIQUE INDEX IF NOT EXISTS agent_config_one_pending ON agent_config_jobs(site_id,device_id,agent_id) WHERE status='pending';
     CREATE INDEX IF NOT EXISTS agent_config_history ON agent_config_jobs(site_id,device_id,agent_id,id DESC);")?;
    Ok(())
}

/// One request with stable identity and immutable terminal evidence.
#[derive(Debug, Clone, Serialize, Eq, PartialEq)]
pub struct ConfigJob {
    /// Request sent verbatim over MQTT.
    pub request: ConfigRequest,
    /// Pending, verified, rejected, mismatch, session_changed or timeout.
    pub status: String,
    /// Dispatch attempts, including lost handoffs.
    pub attempts: u64,
    /// Site creation time.
    pub created_at_ms: u64,
    /// First terminal time.
    pub finished_at_ms: Option<u64>,
    /// Verified or rejected board readback.
    pub readback: Option<ConfigReport>,
}

/// Readback history for the configured sampler.
#[derive(Default, Serialize)]
pub struct AgentConfiguration {
    /// Active binding or disabled.
    pub target: Option<AgentTarget>,
    /// A fresh live report has been observed in this boot.
    pub ready: bool,
    /// Latest board-reported policy. May be stale.
    pub current: Option<ConfigReport>,
    /// Last accepted readback time.
    pub received_at_ms: Option<u64>,
    /// Up to 25 recent requests.
    pub jobs: Vec<ConfigJob>,
}

fn readback(db: &Connection, t: &AgentTarget) -> Result<Option<(ConfigReport, u64)>, StorageError> {
    let row:Option<(String,u64)>=db.query_row("SELECT report,received_at_ms FROM agent_config_state WHERE site_id=? AND device_id=? AND agent_id=?",
        params![t.site_id,t.device_id,t.agent_id],|r|Ok((r.get(0)?,to_u64(r.get(1)?)?))).optional()?;
    row.map(|(json, at)| Ok((serde_json::from_str(&json)?, at)))
        .transpose()
}

fn close_expired(
    db: &Connection,
    t: &AgentTarget,
    boot: Option<u64>,
    now: u64,
) -> Result<(), StorageError> {
    db.execute("UPDATE agent_config_jobs SET status=CASE WHEN expires_at_ms<=?4 THEN 'timeout' ELSE 'session_changed' END,
       finished_at_ms=min(expires_at_ms,?4) WHERE site_id=?1 AND device_id=?2 AND agent_id=?3 AND status='pending'
       AND (expires_at_ms<=?4 OR boot_id<>?5)",params![t.site_id,t.device_id,t.agent_id,to_i64(now)?,boot.map(to_i64).transpose()?])?;
    Ok(())
}

fn job(db: &Connection, id: u64) -> Result<ConfigJob, StorageError> {
    let (site_id,device_id,agent_id,change,expires_at_ms,status,attempts,created_at_ms,finished_at_ms,report)=db.query_row(
        "SELECT site_id,device_id,agent_id,change_json,expires_at_ms,status,attempts,created_at_ms,finished_at_ms,readback FROM agent_config_jobs WHERE id=?",
        [to_i64(id)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get::<_,String>(3)?,to_u64(r.get(4)?)?,r.get(5)?,to_u64(r.get(6)?)?,to_u64(r.get(7)?)?,r.get::<_,Option<i64>>(8)?.map(to_u64).transpose()?,r.get::<_,Option<String>>(9)?)))?;
    Ok(ConfigJob {
        request: ConfigRequest {
            target: AgentTarget {
                site_id,
                device_id,
                agent_id,
            },
            job_id: id,
            expires_at_ms,
            change: serde_json::from_str(&change)?,
        },
        status,
        attempts,
        created_at_ms,
        finished_at_ms,
        readback: report.as_deref().map(serde_json::from_str).transpose()?,
    })
}

fn fresh(at: u64, now: u64) -> bool {
    now >= at && now - at < CONFIG_TTL_MS
}

impl SqliteSiteStore {
    /// Read only the current target's latest observations and action history.
    pub fn agent_configuration(
        &mut self,
        t: &AgentTarget,
        live: Option<u64>,
        now: u64,
    ) -> Result<AgentConfiguration, StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        close_expired(&tx, t, live, now)?;
        let mut view = AgentConfiguration {
            target: Some(t.clone()),
            ..Default::default()
        };
        if let Some((current, at)) = readback(&tx, t)? {
            view.ready = Some(current.boot_id) == live && fresh(at, now);
            view.current = Some(current);
            view.received_at_ms = Some(at);
        }
        let ids=tx.prepare("SELECT id FROM agent_config_jobs WHERE site_id=? AND device_id=? AND agent_id=? ORDER BY id DESC LIMIT 25")?
            .query_map(params![t.site_id,t.device_id,t.agent_id],|r|to_u64(r.get(0)?))?.collect::<Result<Vec<_>,_>>()?;
        view.jobs = ids
            .into_iter()
            .map(|id| job(&tx, id))
            .collect::<Result<_, _>>()?;
        tx.commit()?;
        Ok(view)
    }

    /// Compare the trusted target, idempotency key, generation and revision in one transaction.
    pub fn request_agent_configuration(
        &mut self,
        t: &AgentTarget,
        actor: &str,
        change: &ConfigChange,
        live: Option<u64>,
        now: u64,
    ) -> Result<ConfigJob, StorageError> {
        if !change.valid()
            || !t.valid()
            || actor.is_empty()
            || now == 0
            || now > MAX_COUNTER - CONFIG_TTL_MS
        {
            return Err(StorageError::InvalidAgentConfiguration);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        close_expired(&tx, t, live, now)?;
        let prior: Option<(u64, String)> = tx
            .query_row(
                "SELECT id,actor_id FROM agent_config_jobs WHERE site_id=? AND request_id=?",
                params![t.site_id, change.request_id],
                |r| Ok((to_u64(r.get(0)?)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((id, owner)) = prior {
            let original = job(&tx, id)?;
            if actor != owner || original.request.target != *t || original.request.change != *change
            {
                return Err(StorageError::AgentConfigurationConflict);
            }
            tx.commit()?;
            return Ok(original);
        }
        let (r, at) = readback(&tx, t)?.ok_or(StorageError::AgentConfigurationConflict)?;
        if Some(change.boot_id) != live
            || r.boot_id != change.boot_id
            || r.effective.revision != change.expected_revision
            || !fresh(at, now)
        {
            return Err(StorageError::AgentConfigurationConflict);
        }
        let expected = r
            .effective
            .next(change.action)
            .ok_or(StorageError::AgentConfigurationConflict)?;
        let count=tx.execute("INSERT INTO agent_config_jobs(site_id,device_id,agent_id,actor_id,request_id,change_json,expected,created_at_ms,expires_at_ms,boot_id,next_at_ms)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?8) ON CONFLICT DO NOTHING",
            params![t.site_id,t.device_id,t.agent_id,actor,change.request_id,serde_json::to_string(change)?,serde_json::to_string(&expected)?,to_i64(now)?,to_i64(now+CONFIG_TTL_MS)?,to_i64(change.boot_id)?])?;
        if count != 1 {
            return Err(StorageError::AgentConfigurationConflict);
        }
        let result = job(&tx, to_u64(tx.last_insert_rowid())?)?;
        if result.request.job_id > MAX_COUNTER {
            return Err(StorageError::IntegerRange);
        }
        tx.commit()?;
        Ok(result)
    }

    /// Claim the pending request at most once per second. No transaction spans network I/O.
    pub fn next_agent_configuration(
        &mut self,
        t: &AgentTarget,
        boot: u64,
        now: u64,
    ) -> Result<Option<ConfigRequest>, StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        close_expired(&tx, t, Some(boot), now)?;
        let id:Option<u64>=tx.query_row("UPDATE agent_config_jobs SET attempts=attempts+1,next_at_ms=?4+1000
            WHERE site_id=?1 AND device_id=?2 AND agent_id=?3 AND status='pending' AND next_at_ms<=?4 AND boot_id=?5 RETURNING id",
            params![t.site_id,t.device_id,t.agent_id,to_i64(now)?,to_i64(boot)?],|r|to_u64(r.get(0)?)).optional()?;
        let request = id.map(|id| job(&tx, id)).transpose()?.map(|j| j.request);
        tx.commit()?;
        Ok(request)
    }

    /// Accept strict live readbacks only. Never convert a timed-out job to success.
    pub fn record_agent_configuration(
        &mut self,
        r: &ConfigReport,
        sample_received_at_ms: Option<u64>,
        now: u64,
    ) -> Result<bool, StorageError> {
        let t = &r.target;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((prior, _)) = readback(&tx, t)? {
            if r.boot_id < prior.boot_id
                || (r.boot_id == prior.boot_id && r.seq <= prior.seq)
                || r.effective.revision < prior.effective.revision
                || (r.effective.revision == prior.effective.revision
                    && r.effective != prior.effective)
            {
                return Ok(false);
            }
        }
        close_expired(&tx, t, Some(r.boot_id), now)?;
        let json = serde_json::to_string(r)?;
        tx.execute("INSERT INTO agent_config_state VALUES(?,?,?,?,?) ON CONFLICT(site_id,device_id,agent_id) DO UPDATE SET report=excluded.report,received_at_ms=excluded.received_at_ms",
            params![t.site_id,t.device_id,t.agent_id,json,to_i64(now)?])?;
        if let Some(result) = r.result {
            let expected:Option<(String,String,u64)>=tx.query_row("SELECT expected,change_json,created_at_ms FROM agent_config_jobs WHERE id=? AND site_id=? AND device_id=? AND agent_id=? AND status='pending' AND boot_id=? AND attempts>0",
                params![to_i64(result.job_id)?,t.site_id,t.device_id,t.agent_id,to_i64(r.boot_id)?],|row|Ok((row.get(0)?,row.get(1)?,to_u64(row.get(2)?)?))).optional()?;
            if let Some((expected, change, created_at_ms)) = expected {
                let expected: EffectiveConfig = serde_json::from_str(&expected)?;
                let change: ConfigChange = serde_json::from_str(&change)?;
                let sample = matches!(change.action, ConfigAction::Sample {});
                let status = if !result.accepted {
                    "rejected"
                } else if expected != r.effective || sample != result.sample_seq.is_some() {
                    "mismatch"
                } else if !sample || sample_received_at_ms.is_some_and(|at| at >= created_at_ms) {
                    "verified"
                } else {
                    "pending"
                };
                if status != "pending" {
                    tx.execute("UPDATE agent_config_jobs SET status=?,finished_at_ms=?,readback=? WHERE id=?",params![status,to_i64(now)?,json,to_i64(result.job_id)?])?;
                }
            }
        }
        tx.commit()?;
        Ok(true)
    }
}
