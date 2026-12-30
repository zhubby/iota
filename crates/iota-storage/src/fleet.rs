//! Site-scoped Linux enrollment and immutable signed release repository.
use super::{SqliteSiteStore, StorageError, to_i64};
use StorageError::{FleetConflict as Conflict, FleetDenied as Denied, InvalidFleet as Invalid};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, StorageError>;

pub(super) fn schema(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "
    CREATE TABLE IF NOT EXISTS fleet_devices(
      site TEXT NOT NULL, device TEXT NOT NULL, cohort TEXT NOT NULL, arch TEXT NOT NULL,
      state TEXT NOT NULL, code_hash BLOB, code_until INTEGER, pubkey TEXT, cert_until INTEGER,
      serial TEXT, last_seen INTEGER, seq INTEGER NOT NULL DEFAULT 0, installed TEXT,
      PRIMARY KEY(site,device));
    CREATE TABLE IF NOT EXISTS fleet_releases(
      site TEXT NOT NULL, version TEXT NOT NULL, arch TEXT NOT NULL, sha256 TEXT NOT NULL,
      signature TEXT NOT NULL, payload TEXT NOT NULL, published INTEGER NOT NULL,
      PRIMARY KEY(site,version,arch));
    CREATE TABLE IF NOT EXISTS fleet_jobs(
      id INTEGER PRIMARY KEY,site TEXT NOT NULL,device TEXT NOT NULL,cohort TEXT NOT NULL,
      arch TEXT NOT NULL,version TEXT NOT NULL,stage TEXT NOT NULL,changed INTEGER NOT NULL,
      UNIQUE(site,device,version));
    CREATE UNIQUE INDEX IF NOT EXISTS fleet_inflight ON fleet_jobs(site,device)
      WHERE stage IN ('pending','installing');
    CREATE TABLE IF NOT EXISTS fleet_history(
      id INTEGER PRIMARY KEY,site TEXT NOT NULL,device TEXT NOT NULL,action TEXT NOT NULL,
      detail TEXT NOT NULL,at_ms INTEGER NOT NULL);",
    )?;
    Ok(())
}

/// DB operations scoped by the site service.
pub struct Fleet<'a> {
    db: &'a mut Connection,
    site: &'a str,
}
impl SqliteSiteStore {
    /// Bind to one trusted site.
    pub fn fleet<'a>(&'a mut self, site: &'a str) -> Fleet<'a> {
        Fleet {
            db: &mut self.connection,
            site,
        }
    }
}

/// Board software only, never a path or a shell command.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// Immutable release label.
    pub version: String,
    /// Linux machine architecture.
    pub arch: String,
    /// Lowercase digest of the binary.
    pub sha256: String,
    /// Detached signature of the release descriptor, base64.
    pub signature: String,
    /// Base64-encoded program.
    pub payload: String,
}
/// Constrained administrator operations.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Management {
    /// Create a dormant device.
    Register {
        /// Stable local identity.
        device_id: String,
        /// Logical rollout cohort.
        group: String,
        /// Linux architecture.
        arch: String,
    },
    /// Replace a lost or expired activation code.
    Reissue {
        /// Dormant device or active device being re-enrolled.
        device_id: String,
    },
    /// Move to another cohort.
    Move {
        /// Board identity.
        device_id: String,
        /// New membership.
        group: String,
    },
    /// Irreversibly invalidate credentials and pending jobs.
    Retire {
        /// Board identity.
        device_id: String,
    },
    /// Enqueue at most the requested number of eligible boards.
    Rollout {
        /// Signed label.
        version: String,
        /// Target architecture.
        arch: String,
        /// Current cohort.
        group: String,
        /// Maximum batch size.
        limit: u32,
    },
}
/// Signed device actions.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceAction {
    /// Check in, returning only the assigned job metadata.
    Poll,
    /// Read the pending binary.
    Download {
        /// Site assignment.
        job_id: i64,
    },
    /// Record installation progress.
    Progress {
        /// Site assignment.
        job_id: i64,
        /// Allowed transition target.
        stage: String,
    },
    /// Request a replacement certificate with a fresh key.
    Rotate {
        /// New public-key request.
        csr: String,
    },
}
/// Public identity derived by the trusted CA adapter.
pub struct Certificate {
    /// Unique X.509 serial.
    pub serial: String,
    /// Verified public key.
    pub pubkey: String,
    /// Exclusive expiry time.
    pub until: u64,
}
/// Strict single-line identifier for signed release descriptors and X.509 subjects.
pub fn valid_label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
fn arch_ok(s: &str) -> bool {
    matches!(s, "x86_64" | "aarch64" | "armv7l" | "riscv64")
}
fn changed(n: usize) -> Result<()> {
    if n == 1 { Ok(()) } else { Err(Conflict) }
}
fn log(
    tx: &Transaction<'_>,
    site: &str,
    device: &str,
    kind: &str,
    detail: &str,
    now: u64,
) -> Result<()> {
    tx.execute(
        "INSERT INTO fleet_history(site,device,action,detail,at_ms) VALUES(?,?,?,?,?)",
        params![site, device, kind, detail, to_i64(now)?],
    )?;
    Ok(())
}
/// Check inside the append or scheduler transaction to prevent retirement races.
/// A legacy adapter with no registry entry keeps its own allowlist policy.
pub(super) fn check_ingest(tx: &Transaction<'_>, site: &str, topic: &str) -> Result<()> {
    let device = iota_protocol::parse_topic(topic)?.device_id;
    let denied: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_devices WHERE site=? AND device=? AND state!='active')",
        params![site, device],
        |r| r.get(0),
    )?;
    if denied { Err(Denied) } else { Ok(()) }
}

impl Fleet<'_> {
    /// Current inventory, diagnostics, releases and last 200 job and identity events.
    pub fn view(&self) -> Result<Value> {
        let list = |sql: &str| -> Result<Vec<Value>> {
            let mut stmt = self.db.prepare(sql)?;
            let keys = stmt
                .column_names()
                .iter()
                .map(|k| k.to_string())
                .collect::<Vec<_>>();
            let mut result = Vec::new();
            let mut rows = stmt.query([self.site])?;
            while let Some(row) = rows.next()? {
                let mut item = json!({});
                for (index, key) in keys.iter().enumerate() {
                    item[key] = match row.get::<_, rusqlite::types::Value>(index)? {
                        rusqlite::types::Value::Integer(v) => json!(v),
                        rusqlite::types::Value::Text(v) => json!(v),
                        rusqlite::types::Value::Null => Value::Null,
                        _ => return Err(Invalid),
                    };
                }
                result.push(item);
            }
            Ok(result)
        };
        Ok(json!({"site_id":self.site,
            "devices":list("SELECT device AS device_id,cohort,arch,state,code_until,cert_until,serial,last_seen,installed FROM fleet_devices WHERE site=? ORDER BY device")?,
            "releases":list("SELECT version,arch,sha256,published FROM fleet_releases WHERE site=? ORDER BY published DESC")?,
            "jobs":list("SELECT id,device,cohort,version,arch,stage,changed FROM fleet_jobs WHERE site=? ORDER BY changed DESC,id DESC LIMIT 200")?,
            "history":list("SELECT device,action,detail,at_ms FROM fleet_history WHERE site=? ORDER BY id DESC LIMIT 200")?}))
    }
    /// Execute an authorized administration operation. Only a token hash enters SQLite.
    pub fn manage(&mut self, op: &Management, hash: Option<&[u8; 32]>, now: u64) -> Result<Value> {
        use Management::*;
        let site = self.site;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut response = json!({});
        let (device, kind, detail) = match op {
            Register {
                device_id: id,
                group,
                arch,
            } => {
                if !valid_label(id)
                    || !valid_label(group)
                    || !arch_ok(arch)
                    || !super::telemetry::valid_id(id)
                {
                    return Err(Invalid);
                }
                changed(tx.execute("INSERT OR IGNORE INTO fleet_devices(site,device,cohort,arch,state) VALUES(?,?,?,?,'pending')",params![site,id,group,arch])?)?;
                (id, "register", group.clone())
            }
            Reissue { device_id: id } => {
                changed(tx.execute("UPDATE fleet_devices SET state='pending',pubkey=NULL,serial=NULL,cert_until=NULL WHERE site=? AND device=? AND state!='retired'",params![site,id])?)?;
                (id, "reissue", String::new())
            }
            Move {
                device_id: id,
                group,
            } => {
                if !valid_label(group) {
                    return Err(Invalid);
                }
                changed(tx.execute("UPDATE fleet_devices SET cohort=? WHERE site=? AND device=? AND state!='retired' AND NOT EXISTS(SELECT 1 FROM fleet_jobs WHERE site=? AND device=? AND stage IN ('pending','installing'))",params![group,site,id,site,id])?)?;
                (id, "move", group.clone())
            }
            Retire { device_id: id } => {
                changed(tx.execute("UPDATE fleet_devices SET state='retired',pubkey=NULL,code_hash=NULL,code_until=NULL WHERE site=? AND device=? AND state!='retired'",params![site,id])?)?;
                (id, "retire", String::new())
            }
            Rollout {
                group,
                version,
                arch,
                limit,
            } => {
                if !(1..=100).contains(limit)
                    || !valid_label(group)
                    || !valid_label(version)
                    || !arch_ok(arch)
                {
                    return Err(Invalid);
                }
                let count=tx.execute("INSERT INTO fleet_jobs(site,device,cohort,arch,version,stage,changed)
                    SELECT d.site,d.device,d.cohort,d.arch,r.version,'pending',?1 FROM fleet_devices d JOIN fleet_releases r ON r.site=d.site AND r.version=?2 AND r.arch=d.arch
                    WHERE d.site=?3 AND d.cohort=?4 AND d.arch=?5 AND d.state='active' AND d.cert_until>?1
                    AND NOT EXISTS(SELECT 1 FROM fleet_jobs j WHERE j.site=d.site AND j.device=d.device AND (j.version=?2 OR j.stage IN ('pending','installing')))
                    ORDER BY d.device LIMIT ?6",params![to_i64(now)?,version,site,group,arch,limit])?;
                if count == 0 {
                    return Err(Conflict);
                }
                response["count"] = json!(count);
                (group, "rollout", format!("{version} {arch} × {count}"))
            }
        };
        if matches!(op, Register { .. } | Reissue { .. } | Retire { .. }) {
            tx.execute("UPDATE fleet_jobs SET stage='cancelled',changed=? WHERE site=? AND device=? AND stage IN ('pending','installing')",params![to_i64(now)?,site,device])?;
            tx.execute("UPDATE site_outbox SET state='failed' WHERE site_id=? AND topic=? AND state='pending'",params![site,format!("iota/v1/{site}/{device}/command")])?;
        }
        if matches!(op, Register { .. } | Reissue { .. }) {
            let until = now.checked_add(900_000).ok_or(Invalid)?;
            changed(tx.execute(
                "UPDATE fleet_devices SET code_hash=?, code_until=? WHERE site=? AND device=?",
                params![hash.ok_or(Invalid)?, to_i64(until)?, site, device],
            )?)?;
            response["code_until"] = json!(until);
        }
        response["target"] = json!(device);
        log(&tx, site, device, kind, &detail, now)?;
        tx.commit()?;
        Ok(response)
    }
    /// Persist bytes only after the trusted caller has verified the release signature.
    pub fn store_verified(&mut self, p: &Package, now: u64) -> Result<()> {
        if !valid_label(&p.version) || !arch_ok(&p.arch) || p.payload.is_empty() {
            return Err(Invalid);
        }
        changed(self.db.execute("INSERT OR IGNORE INTO fleet_releases(site,version,arch,sha256,signature,payload,published) VALUES(?,?,?,?,?,?,?)",
            params![self.site,p.version,p.arch,p.sha256,p.signature,p.payload,to_i64(now)?])?)
    }
    /// Cheap preflight before an expensive signing operation.
    pub fn can_activate(&self, id: &str, hash: &[u8; 32], now: u64) -> Result<()> {
        let valid:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM fleet_devices WHERE site=? AND device=? AND state='pending' AND code_hash=? AND code_until>?)",params![self.site,id,hash,to_i64(now)?],|r|r.get(0))?;
        if valid { Ok(()) } else { Err(Denied) }
    }
    /// Consume once, again checking expiry and code at commit time.
    pub fn activate(
        &mut self,
        id: &str,
        hash: &[u8; 32],
        cert: &Certificate,
        now: u64,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n=tx.execute("UPDATE fleet_devices SET state='active',code_hash=NULL,code_until=NULL,pubkey=?,serial=?,cert_until=?,seq=0,last_seen=? WHERE site=? AND device=? AND state='pending' AND code_hash=? AND code_until>?",
            params![cert.pubkey,cert.serial,to_i64(cert.until)?,to_i64(now)?,self.site,id,hash,to_i64(now)?])?;
        if n != 1 {
            return Err(Denied);
        }
        log(&tx, self.site, id, "activate", &cert.serial, now)?;
        tx.commit()?;
        Ok(())
    }
    /// Obtain a pinned public key for an unexpired identity and a fresh counter.
    pub fn verification_key(&self, id: &str, serial: &str, seq: u64, now: u64) -> Result<String> {
        self.db.query_row("SELECT pubkey FROM fleet_devices WHERE site=? AND device=? AND serial=? AND state='active' AND cert_until>? AND seq<?",params![self.site,id,serial,to_i64(now)?,to_i64(seq)?],|r|r.get(0)).optional()?.ok_or(Denied)
    }
    /// Re-check pinned serial and monotonically increasing counter under the same lock as the action.
    pub fn device_action(
        &mut self,
        id: &str,
        serial: &str,
        seq: u64,
        op: &DeviceAction,
        cert: Option<&Certificate>,
        now: u64,
    ) -> Result<Value> {
        let site = self.site;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute("UPDATE fleet_devices SET seq=?,last_seen=? WHERE site=? AND device=? AND serial=? AND state='active' AND cert_until>? AND seq<?",
            params![to_i64(seq)?,to_i64(now)?,site,id,serial,to_i64(now)?,to_i64(seq)?])?!=1{return Err(Denied)}
        let mut out = json!({});
        match op {
            DeviceAction::Rotate { .. } => {
                let c = cert.ok_or(Invalid)?;
                changed(tx.execute("UPDATE fleet_devices SET serial=?,pubkey=?,cert_until=?,seq=0 WHERE site=? AND device=? AND pubkey!=?",
                    params![c.serial,c.pubkey,to_i64(c.until)?,site,id,c.pubkey])?)?;
                log(&tx, site, id, "rotate", &c.serial, now)?;
            }
            DeviceAction::Poll => {
                let job=tx.query_row("SELECT id,version,arch,stage FROM fleet_jobs WHERE site=? AND device=? AND stage IN ('pending','installing')",
                    params![site,id],|r|Ok(json!({"id":r.get::<_,i64>(0)?,"version":r.get::<_,String>(1)?,"arch":r.get::<_,String>(2)?,"stage":r.get::<_,String>(3)?}))).optional()?;
                out["job"] = json!(job);
            }
            DeviceAction::Download { job_id } => {
                let pack=tx.query_row("SELECT r.version,r.arch,r.sha256,r.signature,r.payload FROM fleet_releases r JOIN fleet_jobs j ON j.site=r.site AND j.version=r.version AND j.arch=r.arch WHERE j.site=? AND j.device=? AND j.id=? AND j.stage='pending'",
                    params![site,id,job_id],|r|Ok(Package{version:r.get(0)?,arch:r.get(1)?,sha256:r.get(2)?,signature:r.get(3)?,payload:r.get(4)?})).optional()?.ok_or(Denied)?;
                out = json!(pack);
            }
            DeviceAction::Progress { job_id, stage } => {
                let from = match stage.as_str() {
                    "installing" | "rejected" => "pending",
                    "healthy" | "rolled_back" | "failed" => "installing",
                    _ => return Err(Invalid),
                };
                let n=tx.execute("UPDATE fleet_jobs SET stage=?,changed=? WHERE site=? AND device=? AND id=? AND stage=?",params![stage,to_i64(now)?,site,id,job_id,from])?;
                if n == 0 {
                    let same:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM fleet_jobs WHERE site=? AND device=? AND id=? AND stage=?)",params![site,id,job_id,stage],|r|r.get(0))?;
                    if !same {
                        return Err(Conflict);
                    }
                } else {
                    if stage == "healthy" {
                        tx.execute("UPDATE fleet_devices SET installed=(SELECT version FROM fleet_jobs WHERE id=?) WHERE site=? AND device=?",params![job_id,site,id])?;
                    }
                    log(&tx, site, id, stage, &job_id.to_string(), now)?;
                }
            }
        }
        tx.commit()?;
        Ok(out)
    }
}
