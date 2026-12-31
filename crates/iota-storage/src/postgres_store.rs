//! PostgreSQL transactions for the durable site store.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use postgres::{Client, GenericClient, Row, Transaction};
use serde_json::Value;

use super::configuration::{AgentConfiguration, ConfigJob};
use super::dead_letters::{DeadLetter, DeadLetterPage, NotificationRetry};
use super::duty::{
    AssignmentChange, AssignmentEntry, AssignmentFilter, AssignmentPage, IncidentQuery,
    IncidentStats, eligible,
};
use super::escalation::EscalationPolicy;
use super::fleet::{Certificate, DeviceAction, Management, Package, arch_ok, valid_label};
use super::inbox::{Handover, HandoverPage, PersonalNotification, PersonalNotificationPage};
use super::monitoring::{Condition, MetricDelivery, MetricRule};
use super::rotation::{
    DutySchedule, DutyScheduleChange, DutyScheduleEntry, DutySchedulePage, DutyShift,
};
use super::security_ops::{
    ArchiveStatus, NotificationQueue, PolicyAuditEntry, PolicyAuditPage, PolicyFingerprints,
    PolicyRejection, PolicySummary, SecurityStatus,
};
use super::telemetry::{
    Bucket, ConnectionState, History, HistoryQuery, numeric, valid_id as valid_metric_id,
};
use super::{
    AccountRecord, AlertAction, AlertAuditEntry, AlertAuditPage, AlertChange, AlertOverview,
    AlertOverviewPage, AlertStatus, AuthAlert, AuthPolicy, AuthSource, FlowCursor, FlowRunRecord,
    FlowRunState, HealthAlertCursor, HealthAlertPage, HealthAlertQuery, IncidentPage,
    IncidentSeverity, LiveFlow, OutboxItem, OutboxState, PersistedSite, SecurityIncident,
    SessionInfo, SiteEvent, SiteEventKind, SiteHealthAlert, SiteHub, StorageError,
    TimescaleDbConfig, TimescaleDbStore, parse_topic, to_i64, valid_actor_id,
};
use iota_protocol::configuration::{
    AgentTarget, CONFIG_TTL_MS, ConfigAction, ConfigChange, ConfigReport, ConfigRequest,
    EffectiveConfig,
};
use iota_protocol::{MAX_COUNTER, Message, decode};

use super::alert_audit::valid_request_id;

/// PostgreSQL adapter for the core durable site event paths.
pub struct PostgresSiteStore {
    client: Client,
    metric_destination: Option<String>,
}

/// Thread-safe handle used by the backend-neutral site service.
///
/// The PostgreSQL client is synchronous and owns one connection. The mutex
/// serializes adapter calls while preserving each method's transaction
/// boundary. Query methods in [`SiteStore`](super::SiteStore) can therefore
/// use an immutable service reference safely.
pub struct PostgresSiteStoreHandle {
    inner: std::sync::Mutex<Option<PostgresSiteStore>>,
}

// The synchronous postgres client drives its own Tokio runtime, even when
// connecting and closing. Never enter it directly from an async worker.
fn run_postgres<T: Send>(operation: impl FnOnce() -> T + Send) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Err(_) => operation(),
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(operation),
        // Single-threaded runtimes do not support block_in_place.
        Ok(_) => std::thread::scope(|scope| {
            scope
                .spawn(operation)
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        }),
    }
}

impl Drop for PostgresSiteStoreHandle {
    fn drop(&mut self) {
        let store = self
            .inner
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        run_postgres(move || drop(store));
    }
}

impl std::fmt::Debug for PostgresSiteStoreHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresSiteStoreHandle")
            .field("backend", &"postgresql/timescaledb")
            .finish_non_exhaustive()
    }
}

impl PostgresSiteStoreHandle {
    /// Connects to an initialized TimescaleDB site database.
    pub fn connect(config: &TimescaleDbConfig) -> Result<Self, StorageError> {
        run_postgres(|| PostgresSiteStore::connect(config).map(Self::from_store))
    }

    /// Wraps an existing PostgreSQL adapter.
    pub fn from_store(store: PostgresSiteStore) -> Self {
        Self {
            inner: std::sync::Mutex::new(Some(store)),
        }
    }

    /// Read the schema marker through the same session that commits site writes.
    pub fn check_ready(&self) -> Result<(), StorageError> {
        self.with_mut(|store| {
            super::timescaledb::current_version(&mut store.client)?;
            Ok(())
        })
    }

    /// Executes one adapter operation while holding the connection lock.
    pub(crate) fn with_mut<T: Send>(
        &self,
        operation: impl FnOnce(&mut PostgresSiteStore) -> Result<T, StorageError> + Send,
    ) -> Result<T, StorageError> {
        run_postgres(|| {
            let mut store = self
                .inner
                .lock()
                .map_err(|_| StorageError::BackendPoisoned)?;
            operation(store.as_mut().ok_or(StorageError::BackendPoisoned)?)
        })
    }
}

impl std::fmt::Debug for PostgresSiteStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresSiteStore")
            .field("backend", &"postgresql/timescaledb")
            .finish_non_exhaustive()
    }
}

impl PostgresSiteStore {
    /// Connects to TimescaleDB and verifies the complete empty schema before
    /// returning a core storage adapter.
    pub fn connect(config: &TimescaleDbConfig) -> Result<Self, StorageError> {
        Ok(Self {
            client: TimescaleDbStore::connect(config)?.into_client(),
            metric_destination: None,
        })
    }

    /// Builds an adapter around an already initialized PostgreSQL client.
    pub fn from_client(client: Client) -> Self {
        Self {
            client,
            metric_destination: None,
        }
    }

    /// Returns the site-scoped fleet projection.
    pub fn fleet_view(&mut self, site: &str) -> Result<Value, StorageError> {
        let mut devices = Vec::new();
        for row in self.client.query(
            "SELECT device,cohort,arch,state,code_until,cert_until,serial,last_seen,installed
             FROM fleet_devices WHERE site=$1 ORDER BY device",
            &[&site],
        )? {
            devices.push(serde_json::json!({
                "device_id": row.get::<_, String>(0),
                "cohort": row.get::<_, String>(1),
                "arch": row.get::<_, String>(2),
                "state": row.get::<_, String>(3),
                "code_until": row.get::<_, Option<i64>>(4).map(from_i64).transpose()?,
                "cert_until": row.get::<_, Option<i64>>(5).map(from_i64).transpose()?,
                "serial": row.get::<_, Option<String>>(6),
                "last_seen": row.get::<_, Option<i64>>(7).map(from_i64).transpose()?,
                "installed": row.get::<_, Option<String>>(8),
            }));
        }
        let mut releases = Vec::new();
        for row in self.client.query(
            "SELECT version,arch,sha256,published FROM fleet_releases WHERE site=$1 ORDER BY published DESC",
            &[&site],
        )? {
            releases.push(serde_json::json!({
                "version": row.get::<_, String>(0),
                "arch": row.get::<_, String>(1),
                "sha256": row.get::<_, String>(2),
                "published": from_i64(row.get(3))?,
            }));
        }
        let mut jobs = Vec::new();
        for row in self.client.query(
            "SELECT id,device,cohort,version,arch,stage,changed FROM fleet_jobs
             WHERE site=$1 ORDER BY changed DESC,id DESC LIMIT 200",
            &[&site],
        )? {
            jobs.push(serde_json::json!({
                "id": row.get::<_, i64>(0),
                "device": row.get::<_, String>(1),
                "cohort": row.get::<_, String>(2),
                "version": row.get::<_, String>(3),
                "arch": row.get::<_, String>(4),
                "stage": row.get::<_, String>(5),
                "changed": from_i64(row.get(6))?,
            }));
        }
        let mut history = Vec::new();
        for row in self.client.query(
            "SELECT device,action,detail,at_ms FROM fleet_history
             WHERE site=$1 ORDER BY id DESC LIMIT 200",
            &[&site],
        )? {
            history.push(serde_json::json!({
                "device": row.get::<_, String>(0),
                "action": row.get::<_, String>(1),
                "detail": row.get::<_, String>(2),
                "at_ms": from_i64(row.get(3))?,
            }));
        }
        Ok(serde_json::json!({
            "site_id": site,
            "devices": devices,
            "releases": releases,
            "jobs": jobs,
            "history": history,
        }))
    }

    /// Executes an administrator fleet operation atomically.
    pub fn fleet_manage(
        &mut self,
        site: &str,
        operation: &Management,
        token_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<Value, StorageError> {
        use Management::*;
        let mut tx = self.client.transaction()?;
        let mut response = serde_json::json!({});
        let (device, kind, detail) = match operation {
            Register {
                device_id,
                group,
                arch,
            } => {
                if !valid_label(device_id)
                    || !valid_label(group)
                    || !arch_ok(arch)
                    || !super::telemetry::valid_id(device_id)
                {
                    return Err(StorageError::InvalidFleet);
                }
                if tx.execute(
                    "INSERT INTO fleet_devices(site,device,cohort,arch,state)
                     VALUES($1,$2,$3,$4,'pending') ON CONFLICT DO NOTHING",
                    &[&site, device_id, group, arch],
                )? != 1
                {
                    return Err(StorageError::FleetConflict);
                }
                (device_id.as_str(), "register", group.clone())
            }
            Reissue { device_id } => {
                if tx.execute(
                    "UPDATE fleet_devices SET state='pending',pubkey=NULL,serial=NULL,cert_until=NULL
                     WHERE site=$1 AND device=$2 AND state!='retired'",
                    &[&site, device_id],
                )? != 1 { return Err(StorageError::FleetConflict); }
                (device_id.as_str(), "reissue", String::new())
            }
            Move { device_id, group } => {
                if !valid_label(group) {
                    return Err(StorageError::InvalidFleet);
                }
                if tx.execute(
                    "UPDATE fleet_devices SET cohort=$3 WHERE site=$1 AND device=$2
                     AND state!='retired' AND NOT EXISTS(
                       SELECT 1 FROM fleet_jobs WHERE site=$1 AND device=$2
                       AND stage IN ('pending','installing'))",
                    &[&site, device_id, group],
                )? != 1
                {
                    return Err(StorageError::FleetConflict);
                }
                (device_id.as_str(), "move", group.clone())
            }
            Retire { device_id } => {
                if tx.execute(
                    "UPDATE fleet_devices SET state='retired',pubkey=NULL,code_hash=NULL,code_until=NULL
                     WHERE site=$1 AND device=$2 AND state!='retired'",
                    &[&site, device_id],
                )? != 1 { return Err(StorageError::FleetConflict); }
                (device_id.as_str(), "retire", String::new())
            }
            Rollout {
                version,
                arch,
                group,
                limit,
            } => {
                if !(1..=100).contains(limit)
                    || !valid_label(group)
                    || !valid_label(version)
                    || !arch_ok(arch)
                {
                    return Err(StorageError::InvalidFleet);
                }
                let count = tx.execute(
                    "INSERT INTO fleet_jobs(site,device,cohort,arch,version,stage,changed)
                     SELECT d.site,d.device,d.cohort,d.arch,r.version,'pending',$1
                     FROM fleet_devices d JOIN fleet_releases r
                       ON r.site=d.site AND r.version=$2 AND r.arch=d.arch
                     WHERE d.site=$3 AND d.cohort=$4 AND d.arch=$5 AND d.state='active'
                       AND d.cert_until>$1
                       AND NOT EXISTS(SELECT 1 FROM fleet_jobs j WHERE j.site=d.site AND j.device=d.device
                         AND (j.version=$2 OR j.stage IN ('pending','installing')))
                     ORDER BY d.device LIMIT $6",
                    &[&to_i64(now_ms)?, version, &site, group, arch, &i64::from(*limit)],
                )?;
                if count == 0 {
                    return Err(StorageError::FleetConflict);
                }
                response["count"] = serde_json::json!(count);
                (
                    group.as_str(),
                    "rollout",
                    format!("{version} {arch} × {count}"),
                )
            }
        };
        let now = to_i64(now_ms)?;
        if matches!(operation, Register { .. } | Reissue { .. } | Retire { .. }) {
            tx.execute(
                "UPDATE fleet_jobs SET stage='cancelled',changed=$1 WHERE site=$2 AND device=$3
                 AND stage IN ('pending','installing')",
                &[&now, &site, &device],
            )?;
            tx.execute(
                "UPDATE site_outbox SET state='failed' WHERE site_id=$1 AND topic=$2 AND state='pending'",
                &[&site, &format!("iota/v1/{site}/{device}/command")],
            )?;
        }
        response["target"] = serde_json::json!(device);
        if matches!(operation, Register { .. } | Reissue { .. }) {
            let until = now_ms
                .checked_add(900_000)
                .ok_or(StorageError::InvalidFleet)?;
            let hash = token_hash.ok_or(StorageError::InvalidFleet)?;
            if tx.execute(
                "UPDATE fleet_devices SET code_hash=$1,code_until=$2 WHERE site=$3 AND device=$4",
                &[&&hash[..], &to_i64(until)?, &site, &device],
            )? != 1
            {
                return Err(StorageError::FleetConflict);
            }
            response["code_until"] = serde_json::json!(until);
        }
        tx.execute(
            "INSERT INTO fleet_history(site,device,action,detail,at_ms) VALUES($1,$2,$3,$4,$5)",
            &[&site, &device, &kind, &detail, &now],
        )?;
        tx.commit()?;
        Ok(response)
    }

    /// Persists a release after signature verification by the caller.
    pub fn fleet_store_verified(
        &mut self,
        site: &str,
        package: &Package,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        if !valid_label(&package.version) || !arch_ok(&package.arch) || package.payload.is_empty() {
            return Err(StorageError::InvalidFleet);
        }
        if self.client.execute(
            "INSERT INTO fleet_releases(site,version,arch,sha256,signature,payload,published)
             VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
            &[
                &site,
                &package.version,
                &package.arch,
                &package.sha256,
                &package.signature,
                &package.payload,
                &to_i64(now_ms)?,
            ],
        )? != 1
        {
            return Err(StorageError::FleetConflict);
        }
        Ok(())
    }

    /// Checks an activation code without consuming it.
    pub fn fleet_can_activate(
        &mut self,
        site: &str,
        device_id: &str,
        token_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let valid: bool = self
            .client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM fleet_devices WHERE site=$1 AND device=$2
             AND state='pending' AND code_hash=$3 AND code_until>$4)",
                &[&site, &device_id, &&token_hash[..], &to_i64(now_ms)?],
            )?
            .get(0);
        if valid {
            Ok(())
        } else {
            Err(StorageError::FleetDenied)
        }
    }

    /// Consumes an activation code and stores the issued certificate.
    pub fn fleet_activate(
        &mut self,
        site: &str,
        device_id: &str,
        token_hash: &[u8; 32],
        certificate: &Certificate,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let mut tx = self.client.transaction()?;
        if tx.execute(
            "UPDATE fleet_devices SET state='active',code_hash=NULL,code_until=NULL,pubkey=$1,
             serial=$2,cert_until=$3,seq=0,last_seen=$4
             WHERE site=$5 AND device=$6 AND state='pending' AND code_hash=$7 AND code_until>$4",
            &[
                &certificate.pubkey,
                &certificate.serial,
                &to_i64(certificate.until)?,
                &to_i64(now_ms)?,
                &site,
                &device_id,
                &&token_hash[..],
            ],
        )? != 1
        {
            return Err(StorageError::FleetDenied);
        }
        tx.execute(
            "INSERT INTO fleet_history(site,device,action,detail,at_ms) VALUES($1,$2,'activate',$3,$4)",
            &[&site, &device_id, &certificate.serial, &to_i64(now_ms)?],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Returns a pinned public key for an unexpired identity and fresh counter.
    pub fn fleet_verification_key(
        &mut self,
        site: &str,
        device_id: &str,
        serial: &str,
        sequence: u64,
        now_ms: u64,
    ) -> Result<String, StorageError> {
        self.client
            .query_opt(
                "SELECT pubkey FROM fleet_devices WHERE site=$1 AND device=$2 AND serial=$3
             AND state='active' AND cert_until>$4 AND seq<$5",
                &[
                    &site,
                    &device_id,
                    &serial,
                    &to_i64(now_ms)?,
                    &to_i64(sequence)?,
                ],
            )?
            .and_then(|r| r.get::<_, Option<String>>(0))
            .ok_or(StorageError::FleetDenied)
    }

    /// Applies a signed device action under the same transaction as sequence checking.
    #[expect(clippy::too_many_arguments, reason = "match the SiteStore signature")]
    pub fn fleet_device_action(
        &mut self,
        site: &str,
        device_id: &str,
        serial: &str,
        sequence: u64,
        action: &DeviceAction,
        certificate: Option<&Certificate>,
        now_ms: u64,
    ) -> Result<Value, StorageError> {
        let mut tx = self.client.transaction()?;
        if tx.execute(
            "UPDATE fleet_devices SET seq=$1,last_seen=$2 WHERE site=$3 AND device=$4 AND serial=$5
             AND state='active' AND cert_until>$2 AND seq<$1",
            &[
                &to_i64(sequence)?,
                &to_i64(now_ms)?,
                &site,
                &device_id,
                &serial,
            ],
        )? != 1
        {
            return Err(StorageError::FleetDenied);
        }
        let mut output = serde_json::json!({});
        match action {
            DeviceAction::Rotate { .. } => {
                let cert = certificate.ok_or(StorageError::InvalidFleet)?;
                if tx.execute(
                    "UPDATE fleet_devices SET serial=$1,pubkey=$2,cert_until=$3,seq=0
                     WHERE site=$4 AND device=$5 AND pubkey!=$2",
                    &[
                        &cert.serial,
                        &cert.pubkey,
                        &to_i64(cert.until)?,
                        &site,
                        &device_id,
                    ],
                )? != 1
                {
                    return Err(StorageError::FleetConflict);
                }
                tx.execute(
                    "INSERT INTO fleet_history(site,device,action,detail,at_ms) VALUES($1,$2,'rotate',$3,$4)",
                    &[&site, &device_id, &cert.serial, &to_i64(now_ms)?],
                )?;
            }
            DeviceAction::Poll => {
                let job = tx.query_opt(
                    "SELECT id,version,arch,stage FROM fleet_jobs WHERE site=$1 AND device=$2
                     AND stage IN ('pending','installing')",
                    &[&site, &device_id],
                )?.map(|r| serde_json::json!({"id":r.get::<_,i64>(0),"version":r.get::<_,String>(1),"arch":r.get::<_,String>(2),"stage":r.get::<_,String>(3)}));
                output["job"] = job.unwrap_or(Value::Null);
            }
            DeviceAction::Download { job_id } => {
                let row = tx.query_opt(
                    "SELECT r.version,r.arch,r.sha256,r.signature,r.payload FROM fleet_releases r
                     JOIN fleet_jobs j ON j.site=r.site AND j.version=r.version AND j.arch=r.arch
                     WHERE j.site=$1 AND j.device=$2 AND j.id=$3 AND j.stage='pending'",
                    &[&site, &device_id, job_id],
                )?.ok_or(StorageError::FleetDenied)?;
                output = serde_json::to_value(Package {
                    version: row.get(0),
                    arch: row.get(1),
                    sha256: row.get(2),
                    signature: row.get(3),
                    payload: row.get(4),
                })?;
            }
            DeviceAction::Progress { job_id, stage } => {
                let from = match stage.as_str() {
                    "installing" | "rejected" => "pending",
                    "healthy" | "rolled_back" | "failed" => "installing",
                    _ => return Err(StorageError::InvalidFleet),
                };
                let changed = tx.execute(
                    "UPDATE fleet_jobs SET stage=$1,changed=$2 WHERE site=$3 AND device=$4 AND id=$5 AND stage=$6",
                    &[stage, &to_i64(now_ms)?, &site, &device_id, job_id, &from],
                )?;
                if changed == 0 {
                    let same: bool = tx.query_one(
                        "SELECT EXISTS(SELECT 1 FROM fleet_jobs WHERE site=$1 AND device=$2 AND id=$3 AND stage=$4)",
                        &[&site, &device_id, job_id, stage],
                    )?.get(0);
                    if !same {
                        return Err(StorageError::FleetConflict);
                    }
                } else {
                    if stage == "healthy" {
                        tx.execute(
                            "UPDATE fleet_devices SET installed=(SELECT version FROM fleet_jobs WHERE id=$1)
                             WHERE site=$2 AND device=$3",
                            &[job_id, &site, &device_id],
                        )?;
                    }
                    tx.execute(
                        "INSERT INTO fleet_history(site,device,action,detail,at_ms) VALUES($1,$2,$3,$4,$5)",
                        &[&site, &device_id, stage, &job_id.to_string(), &to_i64(now_ms)?],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(output)
    }

    /// Checks whether the site has an initialized managed account directory.
    pub fn has_accounts(&mut self, site_id: &str) -> Result<bool, StorageError> {
        Ok(self
            .client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM account_revisions WHERE site_id = $1)",
                &[&site_id],
            )?
            .get(0))
    }

    /// Reads the latest account revision for one site-local identity.
    pub fn account(
        &mut self,
        site_id: &str,
        actor_id: &str,
    ) -> Result<Option<AccountRecord>, StorageError> {
        self.client
            .query_opt(
                "SELECT actor_id, roles_json, enabled, token_hash, revision, expires_at_ms
             FROM current_http_accounts WHERE site_id = $1 AND actor_id = $2",
                &[&site_id, &actor_id],
            )?
            .map(|row| pg_account_row(&row))
            .transpose()
    }

    /// Resolves a token digest against the current enabled account revision.
    pub fn account_by_token(
        &mut self,
        site_id: &str,
        digest: &[u8; 32],
    ) -> Result<Option<AccountRecord>, StorageError> {
        self.client
            .query_opt(
                "SELECT actor_id, roles_json, enabled, token_hash, revision, expires_at_ms
             FROM current_http_accounts WHERE site_id = $1 AND token_hash = $2 AND enabled",
                &[&site_id, &&digest[..]],
            )?
            .map(|row| pg_account_row(&row))
            .transpose()
    }

    /// Reads all current account revisions for one site.
    pub fn accounts(&mut self, site_id: &str) -> Result<Vec<AccountRecord>, StorageError> {
        let rows = self.client.query(
            "SELECT first.actor_id, a.roles_json, a.enabled, a.token_hash, a.revision, a.expires_at_ms
             FROM account_revisions first
             JOIN current_http_accounts a ON a.site_id = first.site_id AND a.actor_id = first.actor_id
             WHERE first.site_id = $1 AND first.revision = 1 ORDER BY first.actor_id",
            &[&site_id],
        )?;
        let accounts = rows
            .into_iter()
            .map(|row| pg_account_row(&row))
            .collect::<Result<Vec<_>, _>>()?;
        if !accounts.is_empty() && !accounts.iter().any(pg_usable_admin) {
            return Err(StorageError::AccountConflict);
        }
        Ok(accounts)
    }

    /// Imports the initial managed account directory exactly once.
    pub fn initialize_accounts(
        &mut self,
        site_id: &str,
        records: &[AccountRecord],
    ) -> Result<(), StorageError> {
        let mut ids = std::collections::HashSet::new();
        if site_id.trim().is_empty()
            || site_id == "*"
            || !records.iter().any(pg_usable_admin)
            || records
                .iter()
                .any(|r| r.revision != 1 || !ids.insert(&r.actor_id))
        {
            return Err(StorageError::AccountConflict);
        }
        let mut tx = self.client.transaction()?;
        lock_accounts(&mut tx, site_id)?;
        let exists: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM account_revisions WHERE site_id = $1)",
                &[&site_id],
            )?
            .get(0);
        if exists {
            return Err(StorageError::AccountConflict);
        }
        for record in records {
            pg_append_account(&mut tx, site_id, record, "account.bootstrap", None, None)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Appends an authenticated account revision under the admin invariant.
    pub fn change_account(
        &mut self,
        site_id: &str,
        record: &AccountRecord,
        operator: &str,
        operator_revision: u64,
        action: &str,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let mut tx = self.client.transaction()?;
        lock_accounts(&mut tx, site_id)?;
        let accounts = pg_accounts_tx(&mut tx, site_id)?;
        let previous = accounts.iter().find(|r| r.actor_id == record.actor_id);
        let operator_ok = accounts.iter().any(|r| {
            r.actor_id == operator
                && r.revision == operator_revision
                && pg_usable_admin(r)
                && pg_active_at(r, now_ms)
        });
        let keeps_admin = record.roles.iter().any(|r| r == "admin")
            && record.enabled
            && record.token_hash.is_some();
        let another_admin = accounts.iter().any(|r| {
            r.actor_id != record.actor_id && pg_usable_admin(r) && pg_active_at(r, now_ms)
        });
        if record.actor_id == operator
            || !operator_ok
            || !pg_follows(record, previous, action)
            || (!keeps_admin && !another_admin)
        {
            return Err(StorageError::AccountConflict);
        }
        pg_append_account(
            &mut tx,
            site_id,
            record,
            action,
            Some(operator),
            Some(now_ms),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fills deadlines left pending by an older account schema migration.
    pub fn ensure_token_expiry(&mut self, site: &str, end: u64) -> Result<(), StorageError> {
        self.client.execute("UPDATE account_token_deadlines SET expires_at_ms = $2 WHERE site_id = $1 AND expires_at_ms IS NULL", &[&site, &to_i64(end)?])?;
        Ok(())
    }

    /// Replaces an existing enabled administrator credential during local recovery.
    /// The account revision and operation audit commit together.
    pub fn recover_admin(
        &mut self,
        site: &str,
        id: &str,
        expected: u64,
        digest: [u8; 32],
        end: u64,
        now: u64,
    ) -> Result<(), StorageError> {
        let mut tx = self.client.transaction()?;
        lock_accounts(&mut tx, site)?;
        let accounts = pg_accounts_tx(&mut tx, site)?;
        let mut admin = accounts
            .into_iter()
            .find(|account| {
                account.actor_id == id
                    && account.enabled
                    && account.roles.iter().any(|role| role == "admin")
                    && account.revision == expected
            })
            .ok_or(StorageError::AccountConflict)?;
        admin.revision = expected
            .checked_add(1)
            .ok_or(StorageError::AccountConflict)?;
        admin.token_hash = Some(digest);
        admin.token_expires_at_ms = Some(end);
        pg_append_account(
            &mut tx,
            site,
            &admin,
            "account.issue",
            Some("@local-recovery"),
            Some(now),
        )?;
        let roles = serde_json::json!([]);
        let operation_id: i64 = tx
            .query_one(
                "INSERT INTO operation_audit
                 (site_id, actor_id, roles_json, action, resource, recorded_at_ms)
                 VALUES ($1, '@local-recovery', $2, 'account.recover', 'cli/recover-admin', $3)
                 RETURNING id",
                &[&site, &roles, &to_i64(now)?],
            )?
            .get(0);
        let inserted = tx.execute(
            "INSERT INTO operation_results(id, status_code, target)
             VALUES ($1, 200, $2)",
            &[&operation_id, &id],
        )?;
        if inserted != 1 {
            return Err(StorageError::InvalidOperation);
        }
        tx.commit()?;
        Ok(())
    }

    /// Creates a browser session from the current primary credential.
    pub fn create_session(
        &mut self,
        site: &str,
        actor: &str,
        parent: &[u8; 32],
        digest: &[u8; 32],
        now: u64,
        end: u64,
    ) -> Result<SessionInfo, StorageError> {
        let mut tx = self.client.transaction()?;
        let end_i = to_i64(end)?;
        let valid: bool = tx.query_one(
            "SELECT EXISTS(SELECT 1 FROM current_http_accounts WHERE site_id=$1 AND actor_id=$2 AND enabled AND token_hash=$3 AND expires_at_ms >= $4)
             AND NOT EXISTS(SELECT 1 FROM account_token_deadlines WHERE site_id=$1 AND token_hash=$5
                            UNION ALL SELECT 1 FROM http_sessions WHERE site_id=$1 AND token_hash=$5)",
            &[&site, &actor, &&parent[..], &end_i, &&digest[..]],
        )?.get(0);
        if !valid || end <= now {
            return Err(StorageError::AccountConflict);
        }
        let id: i64 = tx.query_one(
            "INSERT INTO http_sessions(site_id,actor_id,parent_hash,token_hash,created_at_ms,expires_at_ms)
             VALUES($1,$2,$3,$4,$5,$6) RETURNING id",
            &[&site, &actor, &&parent[..], &&digest[..], &to_i64(now)?, &end_i],
        )?.get(0);
        tx.commit()?;
        Ok(SessionInfo {
            id: from_i64(id)?,
            actor_id: actor.to_owned(),
            created_at_ms: now,
            expires_at_ms: end,
        })
    }

    /// Resolves a session and its current account grants in one snapshot.
    pub fn session_by_token(
        &mut self,
        site: &str,
        digest: &[u8; 32],
        now: u64,
    ) -> Result<Option<(SessionInfo, AccountRecord)>, StorageError> {
        self.client.query_opt(
            "SELECT actor_id,roles_json,enabled,token_hash,revision,expires_at_ms,id,created_at_ms,session_end
             FROM valid_http_sessions WHERE site_id=$1 AND verifier=$2 AND created_at_ms <= $3 AND session_end > $3",
            &[&site, &&digest[..], &to_i64(now)?],
        )?.map(|row| Ok((pg_session_row(&row)?, pg_account_row_at(&row, 0)?))).transpose()
    }

    /// Lists currently valid sessions, optionally scoped to one account.
    pub fn sessions(
        &mut self,
        site: &str,
        owner: Option<&str>,
        now: u64,
    ) -> Result<Vec<SessionInfo>, StorageError> {
        let rows = self.client.query(
            "SELECT actor_id,id,created_at_ms,session_end FROM valid_http_sessions
             WHERE site_id=$1 AND ($2::TEXT IS NULL OR actor_id=$2) AND created_at_ms <= $3 AND session_end > $3 ORDER BY id DESC",
            &[&site, &owner, &to_i64(now)?],
        )?;
        rows.iter().map(pg_session_row).collect()
    }

    /// Revokes one currently valid session under its site and owner boundary.
    pub fn revoke_session(
        &mut self,
        site: &str,
        id: u64,
        owner: Option<&str>,
        now: u64,
    ) -> Result<bool, StorageError> {
        Ok(self.client.execute(
            "UPDATE http_sessions SET revoked_at_ms=$4 WHERE id=$1 AND id IN
             (SELECT id FROM valid_http_sessions WHERE id=$1 AND site_id=$2 AND ($3::TEXT IS NULL OR actor_id=$3)
              AND created_at_ms <= $4 AND session_end > $4)",
            &[&to_i64(id)?, &site, &owner, &to_i64(now)?],
        )? == 1)
    }

    /// Persists one authenticated attempt before the caller proceeds.
    ///
    /// The operation metadata is immutable and the returned identity is the
    /// database-generated correlation id.  The caller-supplied site remains
    /// the authorization boundary for all later reads and result writes.
    pub fn begin_operation(
        &mut self,
        site_id: &str,
        start: &super::OperationStart,
    ) -> Result<u64, StorageError> {
        if site_id.trim().is_empty()
            || start.actor_id.trim().is_empty()
            || start.roles.iter().any(|role| role.trim().is_empty())
            || start.action.trim().is_empty()
            || start.resource.trim().is_empty()
        {
            return Err(StorageError::InvalidOperation);
        }
        let roles = serde_json::to_value(&start.roles)?;
        let row = self.client.query_one(
            "INSERT INTO operation_audit
             (site_id, actor_id, roles_json, action, resource, recorded_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id",
            &[
                &site_id,
                &start.actor_id,
                &roles,
                &start.action,
                &start.resource,
                &to_i64(start.recorded_at_ms)?,
            ],
        )?;
        from_i64(row.get(0))
    }

    /// Appends the single result belonging to a site-scoped operation.
    ///
    /// Missing operations affect zero rows. The primary key rejects duplicate results.
    pub fn finish_operation(
        &mut self,
        site_id: &str,
        id: u64,
        status_code: u16,
        target: Option<&str>,
    ) -> Result<(), StorageError> {
        if site_id.trim().is_empty()
            || id == 0
            || !(100..=599).contains(&status_code)
            || (target.is_some() && !(200..=299).contains(&status_code))
        {
            return Err(StorageError::InvalidOperation);
        }
        let changed = self.client.execute(
            "INSERT INTO operation_results(id, status_code, target)
             SELECT id, $3, $4 FROM operation_audit
             WHERE site_id = $1 AND id = $2",
            &[&site_id, &to_i64(id)?, &i32::from(status_code), &target],
        )?;
        if changed != 1 {
            return Err(StorageError::InvalidOperation);
        }
        Ok(())
    }

    /// Lists immutable operation attempts in decreasing id order.
    ///
    /// `before_id` is exclusive.  One extra row is fetched to derive the next
    /// cursor without exposing rows from another site or actor.
    pub fn operations(
        &mut self,
        site_id: &str,
        actor_id: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<super::OperationPage, StorageError> {
        if !(1..=100).contains(&limit)
            || before_id.is_some_and(|id| id == 0 || i64::try_from(id).is_err())
            || actor_id.is_some_and(|actor| actor.trim().is_empty())
        {
            return Err(StorageError::InvalidOperationQuery);
        }
        let upper = before_id.map_or(i64::MAX, |id| to_i64(id).expect("validated cursor") - 1);
        let fetch_limit = i64::from(limit) + 1;
        let rows = self.client.query(
            "SELECT a.id, a.actor_id, a.roles_json, a.action, a.resource,
                    a.recorded_at_ms, r.status_code, r.target
             FROM operation_audit a
             LEFT JOIN operation_results r ON r.id = a.id
             WHERE a.site_id = $1 AND a.id <= $2
               AND ($3::TEXT IS NULL OR a.actor_id = $3)
             ORDER BY a.id DESC
             LIMIT $4",
            &[&site_id, &upper, &actor_id, &fetch_limit],
        )?;
        let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
        for row in rows {
            let roles_json: Value = row.get(2);
            let roles = serde_json::from_value::<Vec<String>>(roles_json)?;
            let status_code = row
                .get::<_, Option<i32>>(6)
                .map(|value| u16::try_from(value).map_err(|_| StorageError::InvalidOperation))
                .transpose()?;
            items.push(super::OperationEntry {
                id: from_i64(row.get(0))?,
                site_id: site_id.to_owned(),
                start: super::OperationStart {
                    actor_id: row.get(1),
                    roles,
                    action: row.get(3),
                    resource: row.get(4),
                    recorded_at_ms: from_i64(row.get(5))?,
                },
                status_code,
                target: row.get(7),
            });
        }
        let next_before_id = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(super::OperationPage {
            items,
            next_before_id,
        })
    }

    /// Returns the remaining source rate-limit delay, rounded up to seconds.
    pub fn auth_retry_after(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<Option<u64>, StorageError> {
        if !policy.is_valid() {
            return Err(StorageError::InvalidAuthWindow);
        }
        let now = to_i64(now)?;
        let source = pg_source_key(peer);
        let mut tx = self.client.transaction()?;
        let row = tx.query_opt(
            "SELECT expires_at_ms, failures FROM http_auth_limits
             WHERE site_id=$1 AND source IN ($2,$3) AND expires_at_ms>$4
             ORDER BY (source=$2) DESC LIMIT 1",
            &[&site, &source, &"*", &now],
        )?;
        Ok(row.and_then(|row| {
            let failures: i64 = row.get(1);
            if failures < i64::try_from(policy.source_limit).ok()? {
                return None;
            }
            let end: i64 = row.get(0);
            Some(((end - now).max(0) as u64).div_ceil(1000))
        }))
    }

    /// Records one authentication failure with optional threshold notification.
    pub fn record_auth_failure(&mut self, site: &str, now: u64) -> Result<(), StorageError> {
        self.record_peer_failure(site, None, now, AuthPolicy::default())
    }

    /// Records a failure using the configured source limiter.
    pub fn record_peer_failure(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<(), StorageError> {
        self.record_peer_failure_with_notification(site, peer, now, policy, None)
    }

    /// Records a failure and optionally queues a threshold notification.
    pub fn record_peer_failure_with_notification(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
        destination: Option<&str>,
    ) -> Result<(), StorageError> {
        if !policy.is_valid() {
            return Err(StorageError::InvalidAuthWindow);
        }
        let now_i = to_i64(now)?;
        let end = to_i64(
            now.checked_add(
                policy
                    .window_secs
                    .checked_mul(1000)
                    .ok_or(StorageError::IntegerRange)?,
            )
            .ok_or(StorageError::IntegerRange)?,
        )?;
        let mut tx = self.client.transaction()?;
        // Serialize the first failure too, before there is a window row to lock.
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 2))",
            &[&site],
        )?;
        tx.execute(
            "DELETE FROM http_auth_limits WHERE site_id=$1 AND expires_at_ms<=$2",
            &[&site, &now_i],
        )?;
        let key = pg_source_key(peer);
        let source: String = tx.query_one(
            "SELECT CASE
               WHEN EXISTS(SELECT 1 FROM http_auth_limits WHERE site_id=$1 AND source=$2) THEN $2
               WHEN EXISTS(SELECT 1 FROM http_auth_limits WHERE site_id=$1 AND source='*')
                 OR EXISTS(SELECT 1 FROM http_auth_limits WHERE site_id=$1 LIMIT 1 OFFSET $3) THEN '*'
               ELSE $2 END",
            &[&site, &key, &(super::security::MAX_BUCKETS - 1)],
        )?.try_get(0)?;
        if tx.execute(
            "INSERT INTO http_auth_limits(site_id,source,expires_at_ms,failures)
             VALUES($1,$2,$3,1) ON CONFLICT(site_id,source)
             DO UPDATE SET failures=http_auth_limits.failures+1",
            &[&site, &source, &end],
        )? != 1
        {
            return Err(StorageError::InvalidAuthWindow);
        }
        let previous = tx.query_opt(
            "SELECT first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures
             FROM http_auth_history WHERE site_id=$1 AND first_at_ms<=$2 ORDER BY first_at_ms DESC LIMIT 1",
            &[&site, &now_i],
        )?.as_ref().map(pg_auth_alert_row).transpose()?;
        let mut window = previous
            .filter(|w| {
                w.first_at_ms == now
                    || (w.window_secs == policy.window_secs
                        && w.alert_threshold == policy.alert_threshold
                        && now - w.first_at_ms < policy.window_secs * 1000)
            })
            .unwrap_or(AuthAlert {
                first_at_ms: now,
                last_at_ms: now,
                failures: 0,
                window_secs: policy.window_secs,
                alert_threshold: policy.alert_threshold,
                sources: Vec::new(),
                other_failures: 0,
            });
        window.failures = window
            .failures
            .checked_add(1)
            .ok_or(StorageError::IntegerRange)?;
        window.last_at_ms = window.last_at_ms.max(now);
        if let Some(ip) = peer.map(|ip| ip.to_canonical()) {
            if let Some(item) = window.sources.iter_mut().find(|v| v.source == ip) {
                item.failures += 1;
            } else if window.sources.len() < super::security::MAX_SOURCES {
                window.sources.push(AuthSource {
                    source: ip,
                    failures: 1,
                });
            } else {
                window.other_failures += 1;
            }
        } else {
            window.other_failures += 1;
        }
        let first = to_i64(window.first_at_ms)?;
        let last = to_i64(window.last_at_ms)?;
        let failures = to_i64(window.failures)?;
        let sources = serde_json::to_value(&window.sources)?;
        if tx.execute(
            "INSERT INTO http_auth_history(site_id,first_at_ms,last_at_ms,failures,window_secs,
                                          alert_threshold,sources_json,other_failures)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8)
             ON CONFLICT(site_id,first_at_ms) DO UPDATE SET
                last_at_ms=EXCLUDED.last_at_ms,failures=EXCLUDED.failures,
                sources_json=EXCLUDED.sources_json,other_failures=EXCLUDED.other_failures",
            &[
                &site,
                &first,
                &last,
                &failures,
                &to_i64(window.window_secs)?,
                &to_i64(window.alert_threshold)?,
                &sources,
                &to_i64(window.other_failures)?,
            ],
        )? != 1
        {
            return Err(StorageError::InvalidAuthWindow);
        }
        if window.failures >= window.alert_threshold {
            // Freeze the policy at the threshold crossing. Later failures only
            // update the evidence, never the handling state or deadline.
            let defaults = EscalationPolicy::default();
            let written = tx.execute(
                "INSERT INTO security_incidents
                    (site_id,kind,reference,first_at_ms,opened_at_ms,last_at_ms,occurrences,
                     severity,ack_due_at_ms,next_escalation_at_ms,resolution_secs)
                 SELECT $1,'auth_failure',$2,$2,$3,$3,$4,'high',due,due,resolution
                 FROM (SELECT LEAST(9223372036854775807, ($3::bigint)::numeric +
                            COALESCE(high_ack_secs,$5)*1000)::bigint AS due,
                            COALESCE(resolution_secs,$6) AS resolution
                       FROM (VALUES(1)) seed(x)
                       LEFT JOIN security_escalation_policy ON site_id=$1) policy
                 ON CONFLICT(site_id,kind,reference) DO UPDATE SET
                     last_at_ms=EXCLUDED.last_at_ms,occurrences=EXCLUDED.occurrences",
                &[
                    &site,
                    &first,
                    &last,
                    &failures,
                    &to_i64(defaults.high_ack_secs)?,
                    &to_i64(defaults.resolution_secs)?,
                ],
            )?;
            if written != 1 {
                return Err(StorageError::InvalidAuthWindow);
            }
        }
        if let Some(dest) = destination.filter(|_| window.failures == window.alert_threshold) {
            if dest.len() != 64
                || !dest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            {
                return Err(StorageError::InvalidAuthWindow);
            }
            if tx.execute(
                "INSERT INTO http_auth_notifications
                    (site_id,first_at_ms,auth_start,destination,triggered_at_ms,due_at_ms)
                 VALUES($1,$2,$2,$3,$4,$4)",
                &[&site, &first, &dest, &last],
            )? != 1
            {
                return Err(StorageError::InvalidAuthWindow);
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns recent authentication alert windows.
    pub fn auth_alerts(&mut self, site: &str) -> Result<Vec<AuthAlert>, StorageError> {
        let rows = self.client.query("SELECT * FROM (
            SELECT first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures
            FROM http_auth_history WHERE site_id=$1 ORDER BY first_at_ms DESC LIMIT 100
        ) recent WHERE failures>=alert_threshold ORDER BY first_at_ms DESC", &[&site])?;
        rows.iter().map(pg_auth_alert_row).collect()
    }

    /// Creates or updates a draft with optimistic revision checking.
    pub fn save_draft(&mut self, draft: &super::DraftRecord) -> Result<(), StorageError> {
        super::validate_draft_record(draft)?;
        let json: Value = serde_json::from_str(&draft.draft_json)?;
        let mut tx = self.client.transaction()?;
        lock_draft(&mut tx, &draft.site_id, &draft.draft_id)?;
        if tx
            .query_opt(
                "SELECT 1 FROM draft_discard_audit WHERE site_id=$1 AND draft_id=$2",
                &[&draft.site_id, &draft.draft_id],
            )?
            .is_some()
        {
            return Err(StorageError::DraftDiscarded(draft.draft_id.clone()));
        }
        let previous = tx.query_opt(
            "SELECT flow_id,base_revision,draft_revision,draft_json,owner_id,created_at_ms,updated_at_ms FROM flow_drafts WHERE site_id=$1 AND draft_id=$2",
            &[&draft.site_id, &draft.draft_id],
        )?;
        if let Some(row) = previous {
            let old = draft_from_row(&draft.site_id, &draft.draft_id, &row)?;
            if old.flow_id == draft.flow_id
                && old.base_revision == draft.base_revision
                && old.draft_revision == draft.draft_revision
                && row.get::<_, Value>(3) == json
                && old.owner_id == draft.owner_id
            {
                tx.commit()?;
                return Ok(());
            }
            if old.owner_id != draft.owner_id {
                return Err(StorageError::DraftOwnerMismatch);
            }
            let expected = old.draft_revision.saturating_add(1);
            if draft.draft_revision != expected {
                return Err(StorageError::DraftRevisionConflict {
                    expected,
                    actual: draft.draft_revision,
                });
            }
        } else if draft.draft_revision != 1 {
            return Err(StorageError::DraftRevisionConflict {
                expected: 1,
                actual: draft.draft_revision,
            });
        }
        tx.execute("INSERT INTO flow_drafts(site_id,draft_id,flow_id,base_revision,draft_revision,draft_json,owner_id,created_at_ms,updated_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(site_id,draft_id) DO UPDATE SET flow_id=EXCLUDED.flow_id,base_revision=EXCLUDED.base_revision,draft_revision=EXCLUDED.draft_revision,draft_json=EXCLUDED.draft_json,updated_at_ms=EXCLUDED.updated_at_ms", &[&draft.site_id,&draft.draft_id,&draft.flow_id,&to_i64(draft.base_revision)?,&to_i64(draft.draft_revision)?,&json,&draft.owner_id,&to_i64(draft.created_at_ms)?,&to_i64(draft.updated_at_ms)?])?;
        tx.commit()?;
        Ok(())
    }

    /// Loads an owned draft for one site.
    pub fn load_draft(
        &mut self,
        site_id: &str,
        draft_id: &str,
        owner_id: &str,
    ) -> Result<Option<super::DraftRecord>, StorageError> {
        let row = self.client.query_opt("SELECT flow_id,base_revision,draft_revision,draft_json,owner_id,created_at_ms,updated_at_ms FROM flow_drafts WHERE site_id=$1 AND draft_id=$2 AND owner_id=$3", &[&site_id,&draft_id,&owner_id])?;
        row.map(|r| draft_from_row(site_id, draft_id, &r))
            .transpose()
    }

    /// Loads a draft without applying an owner filter.
    pub fn load_draft_for_site(
        &mut self,
        site_id: &str,
        draft_id: &str,
    ) -> Result<Option<super::DraftRecord>, StorageError> {
        let row = self.client.query_opt("SELECT flow_id,base_revision,draft_revision,draft_json,owner_id,created_at_ms,updated_at_ms FROM flow_drafts WHERE site_id=$1 AND draft_id=$2", &[&site_id,&draft_id])?;
        row.map(|r| draft_from_row(site_id, draft_id, &r))
            .transpose()
    }

    /// Lists drafts owned by one actor.
    pub fn list_drafts(
        &mut self,
        site_id: &str,
        owner_id: &str,
    ) -> Result<Vec<super::DraftRecord>, StorageError> {
        let rows = self.client.query("SELECT draft_id,flow_id,base_revision,draft_revision,draft_json,owner_id,created_at_ms,updated_at_ms FROM flow_drafts WHERE site_id=$1 AND owner_id=$2 ORDER BY updated_at_ms DESC,draft_id ASC", &[&site_id,&owner_id])?;
        rows.iter()
            .map(|r| draft_from_row_list(site_id, r))
            .collect()
    }

    /// Discards an owned draft and records its immutable audit entry.
    pub fn discard_draft(
        &mut self,
        site_id: &str,
        draft_id: &str,
        owner_id: &str,
        actor_id: &str,
        occurred_at_ms: u64,
    ) -> Result<(), StorageError> {
        if site_id.is_empty() || draft_id.is_empty() || owner_id.is_empty() || actor_id.is_empty() {
            return Err(StorageError::EmptyDraftIdentity);
        }
        let mut tx = self.client.transaction()?;
        lock_draft(&mut tx, site_id, draft_id)?;
        let owner = tx.query_opt(
            "SELECT owner_id FROM flow_drafts WHERE site_id=$1 AND draft_id=$2",
            &[&site_id, &draft_id],
        )?;
        let Some(owner_row) = owner else {
            if tx
                .query_opt(
                    "SELECT 1 FROM draft_discard_audit WHERE site_id=$1 AND draft_id=$2",
                    &[&site_id, &draft_id],
                )?
                .is_some()
            {
                return Err(StorageError::DraftDiscarded(draft_id.to_owned()));
            }
            return Err(StorageError::DraftNotFound(draft_id.to_owned()));
        };
        let stored: String = owner_row.get(0);
        if stored != owner_id {
            return Err(StorageError::DraftOwnerMismatch);
        }
        tx.execute(
            "DELETE FROM flow_drafts WHERE site_id=$1 AND draft_id=$2",
            &[&site_id, &draft_id],
        )?;
        tx.execute("INSERT INTO draft_discard_audit(site_id,draft_id,owner_id,actor_id,occurred_at_ms) VALUES($1,$2,$3,$4,$5) ON CONFLICT(site_id,draft_id) DO UPDATE SET owner_id=EXCLUDED.owner_id,actor_id=EXCLUDED.actor_id,occurred_at_ms=EXCLUDED.occurred_at_ms", &[&site_id,&draft_id,&owner_id,&actor_id,&to_i64(occurred_at_ms)?])?;
        tx.commit()?;
        Ok(())
    }

    /// Reads the immutable discard audit entry for one draft.
    pub fn draft_discard_audit(
        &mut self,
        site_id: &str,
        draft_id: &str,
    ) -> Result<Option<super::DraftDiscardAuditEntry>, StorageError> {
        let row = self.client.query_opt("SELECT owner_id,actor_id,occurred_at_ms FROM draft_discard_audit WHERE site_id=$1 AND draft_id=$2", &[&site_id,&draft_id])?;
        row.map(|r| {
            Ok(super::DraftDiscardAuditEntry {
                site_id: site_id.to_owned(),
                draft_id: draft_id.to_owned(),
                owner_id: r.get(0),
                actor_id: r.get(1),
                occurred_at_ms: from_i64(r.get(2))?,
            })
        })
        .transpose()
    }

    /// Appends one immutable approval audit record idempotently.
    pub fn append_approval_audit(
        &mut self,
        entry: &super::ApprovalAuditEntry,
    ) -> Result<(), StorageError> {
        super::validate_approval_audit_entry(entry)?;
        let mut tx = self.client.transaction()?;
        let existing = tx.query_opt(
            "SELECT approval_id, action, flow_id, draft_id, base_revision,
                    draft_revision, flow_revision, flow_digest, device_binding_json,
                    simulation_input_set_id, simulation_report_id, policy_version,
                    approver_id, actor_id, occurred_at_ms, expires_at_ms
             FROM approval_audit
             WHERE site_id=$1 AND approval_id=$2 AND action=$3",
            &[&entry.site_id, &entry.approval_id, &entry.action],
        )?;
        if let Some(row) = existing {
            if pg_decode_approval(&entry.site_id, &row)? == *entry {
                tx.commit()?;
                return Ok(());
            }
            return Err(StorageError::ApprovalAuditConflict(
                entry.approval_id.clone(),
            ));
        }
        pg_insert_approval(&mut tx, entry)?;
        tx.commit()?;
        Ok(())
    }

    /// Lists approval audit records in append order for one site.
    pub fn list_approval_audit(
        &mut self,
        site_id: &str,
    ) -> Result<Vec<super::ApprovalAuditEntry>, StorageError> {
        let rows = self.client.query(
            "SELECT approval_id, action, flow_id, draft_id, base_revision,
                    draft_revision, flow_revision, flow_digest, device_binding_json,
                    simulation_input_set_id, simulation_report_id, policy_version,
                    approver_id, actor_id, occurred_at_ms, expires_at_ms
             FROM approval_audit WHERE site_id=$1 ORDER BY audit_id ASC",
            &[&site_id],
        )?;
        rows.iter()
            .map(|row| pg_decode_approval(site_id, row))
            .collect()
    }

    /// Atomically consumes an approval and switches the active flow revision.
    pub fn publish_approved_flow(
        &mut self,
        approval: &super::ApprovalAuditEntry,
        release: &super::ActiveFlowRecord,
        published_audit: &super::ApprovalAuditEntry,
    ) -> Result<(), StorageError> {
        self.publish_guarded(approval, release, published_audit, None)
    }

    /// Publishes a reviewed release with a second durable validation under one transaction.
    pub fn publish_guarded(
        &mut self,
        approval: &super::ApprovalAuditEntry,
        release: &super::ActiveFlowRecord,
        published_audit: &super::ApprovalAuditEntry,
        guard: Option<&super::ReviewGuard<'_>>,
    ) -> Result<(), StorageError> {
        super::validate_approval_audit_entry(approval)?;
        super::validate_approval_audit_entry(published_audit)?;
        super::validate_active_flow_record(release)?;
        if approval.action != "approved"
            || published_audit.action != "published"
            || approval.site_id != release.site_id
            || approval.site_id != published_audit.site_id
            || approval.approval_id != release.approval_id
            || approval.approval_id != published_audit.approval_id
            || approval.flow_id != release.flow_id
            || approval.flow_id != published_audit.flow_id
            || approval.draft_id != release.draft_id
            || approval.draft_id != published_audit.draft_id
            || approval.flow_revision != release.revision
            || approval.flow_revision != published_audit.flow_revision
            || approval.flow_digest != release.flow_digest
            || approval.flow_digest != published_audit.flow_digest
        {
            return Err(StorageError::InvalidApprovalAction);
        }
        let mut tx = self.client.transaction()?;
        // Serialize publication attempts for one site and flow. Without a
        // durable row to lock before the first release, two fresh publishers
        // can both pass the revision check and race into the release primary
        // key. The advisory lock lets the losing transaction observe the
        // committed approval consumption and return the domain conflict.
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1 || ':' || $2, 3))",
            &[&approval.site_id, &approval.flow_id],
        )?;
        let approved = tx
            .query_opt(
                "SELECT approval_id, action, flow_id, draft_id, base_revision,
                    draft_revision, flow_revision, flow_digest, device_binding_json,
                    simulation_input_set_id, simulation_report_id, policy_version,
                    approver_id, actor_id, occurred_at_ms, expires_at_ms
             FROM approval_audit
             WHERE site_id=$1 AND approval_id=$2 AND action='approved'
             FOR UPDATE",
                &[&approval.site_id, &approval.approval_id],
            )?
            .ok_or_else(|| StorageError::ApprovalNotFound(approval.approval_id.clone()))?;
        if pg_decode_approval(&approval.site_id, &approved)? != *approval {
            return Err(StorageError::InvalidApprovalAction);
        }
        if tx.query_opt(
            "SELECT 1 FROM approval_audit WHERE site_id=$1 AND approval_id=$2 AND action='revoked'",
            &[&approval.site_id, &approval.approval_id],
        )?.is_some() {
            return Err(StorageError::ApprovalRevoked(approval.approval_id.clone()));
        }
        let published_at = to_i64(release.published_at_ms)?;
        if published_at < to_i64(approval.occurred_at_ms)?
            || published_at >= to_i64(approval.expires_at_ms)?
        {
            return Err(StorageError::InvalidApprovalAction);
        }
        if tx
            .query_opt(
                "SELECT 1 FROM approval_consumptions WHERE site_id=$1 AND approval_id=$2",
                &[&approval.site_id, &approval.approval_id],
            )?
            .is_some()
        {
            return Err(StorageError::ApprovalAlreadyConsumed(
                approval.approval_id.clone(),
            ));
        }
        let current_revision = tx
            .query_opt(
                "SELECT revision FROM active_flows WHERE site_id=$1 AND flow_id=$2",
                &[&release.site_id, &release.flow_id],
            )?
            .map(|row| from_i64(row.get(0)))
            .transpose()?
            .unwrap_or(0);
        if current_revision != release.base_revision {
            return Err(StorageError::ActiveFlowRevisionConflict {
                expected: release.base_revision,
                actual: current_revision,
            });
        }
        if release.revision <= current_revision {
            return Err(StorageError::PublishedRevisionConflict);
        }
        // live_flows has an immediate foreign key to flow_releases. Insert the
        // immutable release before activating the live projection in either
        // guarded or unguarded publication.
        pg_insert_flow_release(&mut tx, release)?;
        if let Some(guard) = guard {
            let event_high_water: i64 = tx
                .query_one(
                    "SELECT COALESCE(MAX(event_id),0) FROM site_events WHERE site_id=$1",
                    &[&release.site_id],
                )?
                .get(0);
            if from_i64(event_high_water)? != guard.last_event_id {
                return Err(StorageError::PublishedRevisionConflict);
            }
            let confirmations = tx
                .query(
                    "SELECT device_id, revision FROM confirmed_devices WHERE site_id=$1",
                    &[&release.site_id],
                )?
                .into_iter()
                .map(|row| Ok((row.get::<_, String>(0), from_i64(row.get(1))?)))
                .collect::<Result<BTreeMap<_, _>, StorageError>>()?;
            if confirmations != guard.confirmations {
                return Err(StorageError::PublishedRevisionConflict);
            }
            let draft_json: Value = tx.query_opt(
                "SELECT draft_json FROM flow_drafts WHERE site_id=$1 AND draft_id=$2 AND flow_id=$3 FOR UPDATE",
                &[&release.site_id, &release.draft_id, &release.flow_id],
            )?.ok_or(StorageError::PublishedRevisionConflict)?.get(0);
            if draft_json != serde_json::from_str::<Value>(guard.draft_json)? {
                return Err(StorageError::PublishedRevisionConflict);
            }
            tx.execute(
                "DELETE FROM live_writers WHERE site_id=$1 AND flow_id=$2",
                &[&release.site_id, &release.flow_id],
            )?;
            for point in guard.writes {
                if tx
                    .query_opt(
                        "SELECT 1 FROM live_writers WHERE site_id=$1 AND point=$2 AND flow_id<>$3",
                        &[&release.site_id, point, &release.flow_id],
                    )?
                    .is_some()
                {
                    return Err(StorageError::PublishedRevisionConflict);
                }
                if tx.execute(
                    "INSERT INTO live_writers(site_id,point,flow_id) VALUES($1,$2,$3)
                     ON CONFLICT(site_id,point) DO NOTHING",
                    &[&release.site_id, point, &release.flow_id],
                )? == 0
                {
                    return Err(StorageError::PublishedRevisionConflict);
                }
            }
            tx.execute(
                "INSERT INTO live_flows(site_id,flow_id,revision,paused,since_event_id,generation,catalog_digest)
                 VALUES($1,$2,$3,FALSE,$4,1,$5)
                 ON CONFLICT(site_id,flow_id) DO UPDATE SET revision=EXCLUDED.revision,
                    paused=FALSE,since_event_id=EXCLUDED.since_event_id,
                    generation=live_flows.generation+1,catalog_digest=EXCLUDED.catalog_digest",
                &[&release.site_id, &release.flow_id, &to_i64(release.revision)?, &to_i64(guard.last_event_id)?, &guard.catalog_digest],
            )?;
        } else if tx
            .query_opt(
                "SELECT 1 FROM live_flows WHERE site_id=$1 AND flow_id=$2",
                &[&release.site_id, &release.flow_id],
            )?
            .is_some()
        {
            return Err(StorageError::PublishedRevisionConflict);
        }
        tx.execute(
            "INSERT INTO approval_consumptions(site_id,approval_id,flow_id,revision,consumed_at_ms,consumed_by)
             VALUES($1,$2,$3,$4,$5,$6)",
            &[&release.site_id, &release.approval_id, &release.flow_id, &to_i64(release.revision)?, &published_at, &release.published_by],
        )?;
        tx.execute(
            "INSERT INTO active_flows(site_id,flow_id,revision,draft_id,base_revision,flow_digest,approval_id,flow_json,published_at_ms,published_by)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             ON CONFLICT(site_id,flow_id) DO UPDATE SET revision=EXCLUDED.revision,draft_id=EXCLUDED.draft_id,
               base_revision=EXCLUDED.base_revision,flow_digest=EXCLUDED.flow_digest,approval_id=EXCLUDED.approval_id,
               flow_json=EXCLUDED.flow_json,published_at_ms=EXCLUDED.published_at_ms,published_by=EXCLUDED.published_by",
            &[&release.site_id, &release.flow_id, &to_i64(release.revision)?, &release.draft_id,
              &to_i64(release.base_revision)?, &release.flow_digest, &release.approval_id,
              &serde_json::from_str::<Value>(&release.flow_json)?, &published_at, &release.published_by],
        )?;
        pg_insert_approval(&mut tx, published_audit)?;
        tx.commit()?;
        Ok(())
    }

    /// Appends a revocation audit event for an unused approval.
    pub fn revoke_approval(
        &mut self,
        approval: &super::ApprovalAuditEntry,
        revoked_audit: &super::ApprovalAuditEntry,
    ) -> Result<(), StorageError> {
        super::validate_approval_audit_entry(approval)?;
        super::validate_approval_audit_entry(revoked_audit)?;
        if approval.action != "approved"
            || revoked_audit.action != "revoked"
            || approval.site_id != revoked_audit.site_id
            || approval.approval_id != revoked_audit.approval_id
            || approval.flow_id != revoked_audit.flow_id
            || approval.draft_id != revoked_audit.draft_id
        {
            return Err(StorageError::InvalidApprovalAction);
        }
        let mut tx = self.client.transaction()?;
        if tx.query_opt(
            "SELECT 1 FROM approval_audit WHERE site_id=$1 AND approval_id=$2 AND action='approved' FOR UPDATE",
            &[&approval.site_id, &approval.approval_id],
        )?.is_none() {
            return Err(StorageError::ApprovalNotFound(approval.approval_id.clone()));
        }
        if tx
            .query_opt(
                "SELECT 1 FROM approval_consumptions WHERE site_id=$1 AND approval_id=$2",
                &[&approval.site_id, &approval.approval_id],
            )?
            .is_some()
        {
            return Err(StorageError::ApprovalAlreadyConsumed(
                approval.approval_id.clone(),
            ));
        }
        if tx.query_opt(
            "SELECT 1 FROM approval_audit WHERE site_id=$1 AND approval_id=$2 AND action='revoked'",
            &[&approval.site_id, &approval.approval_id],
        )?.is_some() {
            return Err(StorageError::ApprovalRevoked(approval.approval_id.clone()));
        }
        pg_insert_approval(&mut tx, revoked_audit)?;
        tx.commit()?;
        Ok(())
    }

    /// Returns the active published flow for one site and flow identity.
    pub fn active_flow(
        &mut self,
        site_id: &str,
        flow_id: &str,
    ) -> Result<Option<super::ActiveFlowRecord>, StorageError> {
        let row = self.client.query_opt(
            "SELECT revision,draft_id,base_revision,flow_digest,approval_id,flow_json,published_at_ms,published_by
             FROM active_flows WHERE site_id=$1 AND flow_id=$2",
            &[&site_id, &flow_id],
        )?;
        row.map(|row| {
            Ok(super::ActiveFlowRecord {
                site_id: site_id.to_owned(),
                flow_id: flow_id.to_owned(),
                revision: from_i64(row.get(0))?,
                draft_id: row.get(1),
                base_revision: from_i64(row.get(2))?,
                flow_digest: row.get(3),
                approval_id: row.get(4),
                flow_json: serde_json::to_string(&row.get::<_, Value>(5))?,
                published_at_ms: from_i64(row.get(6))?,
                published_by: row.get(7),
            })
        })
        .transpose()
    }

    /// Reads the latest Agent configuration report and bounded request history.
    pub fn agent_configuration(
        &mut self,
        target: &AgentTarget,
        live: Option<u64>,
        now: u64,
    ) -> Result<AgentConfiguration, StorageError> {
        let mut tx = self.client.transaction()?;
        pg_close_config_expired(&mut tx, target, live, now)?;
        let current = tx.query_opt(
            "SELECT report, received_at_ms FROM agent_config_state
             WHERE site_id=$1 AND device_id=$2 AND agent_id=$3",
            &[&target.site_id, &target.device_id, &target.agent_id],
        )?;
        let (ready, current_report, received_at_ms) = if let Some(row) = current {
            let report: ConfigReport = serde_json::from_value(row.get::<_, Value>(0))?;
            let at = from_i64(row.get(1))?;
            (
                Some(report.boot_id) == live && now >= at && now - at < CONFIG_TTL_MS,
                Some(report),
                Some(at),
            )
        } else {
            (false, None, None)
        };
        let rows = tx.query(
            "SELECT id FROM agent_config_jobs
             WHERE site_id=$1 AND device_id=$2 AND agent_id=$3
             ORDER BY id DESC LIMIT 25",
            &[&target.site_id, &target.device_id, &target.agent_id],
        )?;
        let jobs = rows
            .into_iter()
            .map(|row| pg_config_job(&mut tx, from_i64(row.get(0))?))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit()?;
        Ok(AgentConfiguration {
            target: Some(target.clone()),
            ready,
            current: current_report,
            received_at_ms,
            jobs,
        })
    }

    /// Creates or replays one idempotent Agent configuration request.
    pub fn request_agent_configuration(
        &mut self,
        target: &AgentTarget,
        actor: &str,
        change: &ConfigChange,
        live: Option<u64>,
        now: u64,
    ) -> Result<ConfigJob, StorageError> {
        if !change.valid()
            || !target.valid()
            || actor.trim().is_empty()
            || now == 0
            || now > MAX_COUNTER - CONFIG_TTL_MS
        {
            return Err(StorageError::InvalidAgentConfiguration);
        }
        let mut tx = self.client.transaction()?;
        pg_close_config_expired(&mut tx, target, live, now)?;
        if let Some(row) = tx.query_opt(
            "SELECT id, actor_id FROM agent_config_jobs WHERE site_id=$1 AND request_id=$2",
            &[&target.site_id, &change.request_id],
        )? {
            let id = from_i64(row.get(0))?;
            let owner: String = row.get(1);
            let original = pg_config_job(&mut tx, id)?;
            if owner != actor
                || original.request.target != *target
                || original.request.change != *change
            {
                return Err(StorageError::AgentConfigurationConflict);
            }
            tx.commit()?;
            return Ok(original);
        }
        let row = tx
            .query_opt(
                "SELECT report, received_at_ms FROM agent_config_state
             WHERE site_id=$1 AND device_id=$2 AND agent_id=$3",
                &[&target.site_id, &target.device_id, &target.agent_id],
            )?
            .ok_or(StorageError::AgentConfigurationConflict)?;
        let report: ConfigReport = serde_json::from_value(row.get::<_, Value>(0))?;
        let at = from_i64(row.get(1))?;
        if Some(change.boot_id) != live
            || report.boot_id != change.boot_id
            || report.effective.revision != change.expected_revision
            || now < at
            || now - at >= CONFIG_TTL_MS
        {
            return Err(StorageError::AgentConfigurationConflict);
        }
        let expected = report
            .effective
            .next(change.action)
            .ok_or(StorageError::AgentConfigurationConflict)?;
        let id: i64 = tx
            .query_one(
                "INSERT INTO agent_config_jobs(
                 site_id,device_id,agent_id,actor_id,request_id,change_json,expected,
                 created_at_ms,expires_at_ms,boot_id,next_at_ms)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$8)
             RETURNING id",
                &[
                    &target.site_id,
                    &target.device_id,
                    &target.agent_id,
                    &actor,
                    &change.request_id,
                    &serde_json::to_value(change)?,
                    &serde_json::to_value(expected)?,
                    &to_i64(now)?,
                    &to_i64(now + CONFIG_TTL_MS)?,
                    &to_i64(change.boot_id)?,
                ],
            )?
            .get(0);
        let job = pg_config_job(&mut tx, from_i64(id)?)?;
        tx.commit()?;
        Ok(job)
    }

    /// Claims one pending Agent configuration request without crossing network I/O.
    pub fn next_agent_configuration(
        &mut self,
        target: &AgentTarget,
        boot: u64,
        now: u64,
    ) -> Result<Option<ConfigRequest>, StorageError> {
        let mut tx = self.client.transaction()?;
        pg_close_config_expired(&mut tx, target, Some(boot), now)?;
        let id = tx
            .query_opt(
                "UPDATE agent_config_jobs SET attempts=attempts+1,next_at_ms=$4+1000
             WHERE site_id=$1 AND device_id=$2 AND agent_id=$3 AND status='pending'
               AND next_at_ms <= $4 AND boot_id=$5
             RETURNING id",
                &[
                    &target.site_id,
                    &target.device_id,
                    &target.agent_id,
                    &to_i64(now)?,
                    &to_i64(boot)?,
                ],
            )?
            .map(|row| from_i64(row.get(0)))
            .transpose()?;
        let request = id
            .map(|id| pg_config_job(&mut tx, id))
            .transpose()?
            .map(|job| job.request);
        tx.commit()?;
        Ok(request)
    }

    /// Persists a monotonic Agent report and settles a matching pending request.
    pub fn record_agent_configuration(
        &mut self,
        report: &ConfigReport,
        sample_received_at_ms: Option<u64>,
        now: u64,
    ) -> Result<bool, StorageError> {
        let target = &report.target;
        let mut tx = self.client.transaction()?;
        if let Some(row) = tx.query_opt(
            "SELECT report FROM agent_config_state WHERE site_id=$1 AND device_id=$2 AND agent_id=$3",
            &[&target.site_id, &target.device_id, &target.agent_id],
        )? {
            let previous: ConfigReport = serde_json::from_value(row.get::<_, Value>(0))?;
            if report.boot_id < previous.boot_id
                || (report.boot_id == previous.boot_id && report.seq <= previous.seq)
                || report.effective.revision < previous.effective.revision
                || (report.effective.revision == previous.effective.revision
                    && report.effective != previous.effective)
            {
                return Ok(false);
            }
        }
        pg_close_config_expired(&mut tx, target, Some(report.boot_id), now)?;
        let json = serde_json::to_value(report)?;
        tx.execute(
            "INSERT INTO agent_config_state(site_id,device_id,agent_id,report,received_at_ms)
             VALUES($1,$2,$3,$4,$5)
             ON CONFLICT(site_id,device_id,agent_id) DO UPDATE SET report=EXCLUDED.report,received_at_ms=EXCLUDED.received_at_ms",
            &[&target.site_id, &target.device_id, &target.agent_id, &json, &to_i64(now)?],
        )?;
        if let Some(result) = report.result {
            if let Some(row) = tx.query_opt(
                "SELECT expected,change_json,created_at_ms FROM agent_config_jobs
                 WHERE id=$1 AND site_id=$2 AND device_id=$3 AND agent_id=$4
                   AND status='pending' AND boot_id=$5 AND attempts>0",
                &[
                    &to_i64(result.job_id)?,
                    &target.site_id,
                    &target.device_id,
                    &target.agent_id,
                    &to_i64(report.boot_id)?,
                ],
            )? {
                let expected: EffectiveConfig = serde_json::from_value(row.get::<_, Value>(0))?;
                let change: ConfigChange = serde_json::from_value(row.get::<_, Value>(1))?;
                let created = from_i64(row.get(2))?;
                let sample = matches!(change.action, ConfigAction::Sample {});
                let status = if !result.accepted {
                    "rejected"
                } else if expected != report.effective || sample != result.sample_seq.is_some() {
                    "mismatch"
                } else if !sample || sample_received_at_ms.is_some_and(|at| at >= created) {
                    "verified"
                } else {
                    "pending"
                };
                if status != "pending" {
                    tx.execute(
                        "UPDATE agent_config_jobs SET status=$1,finished_at_ms=$2,readback=$3 WHERE id=$4",
                        &[&status, &to_i64(now)?, &json, &to_i64(result.job_id)?],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(true)
    }

    /// Returns whether at least one event is committed for the site.
    pub fn contains_site(&mut self, site_id: &str) -> Result<bool, StorageError> {
        Ok(self
            .client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM site_events WHERE site_id = $1)",
                &[&site_id],
            )?
            .get(0))
    }

    /// Replays the committed event log into the pure site projection.
    pub fn load(&mut self, site_id: &str) -> Result<SiteHub, StorageError> {
        SiteHub::restore(self.persisted(site_id)?).map_err(StorageError::from)
    }

    /// Reads the current reviewed device confirmations for one site.
    pub fn confirmed_devices(
        &mut self,
        site_id: &str,
    ) -> Result<BTreeMap<String, u64>, StorageError> {
        let rows = self.client.query(
            "SELECT device_id, revision FROM confirmed_devices
             WHERE site_id = $1 ORDER BY device_id ASC",
            &[&site_id],
        )?;
        rows.into_iter()
            .map(|row| Ok((row.get(0), from_i64(row.get(1))?)))
            .collect()
    }

    /// Records a device confirmation only at the observed event high-water mark.
    pub fn confirm_device(
        &mut self,
        site_id: &str,
        device_id: &str,
        revision: u64,
        actor: &str,
        now_ms: u64,
        last_event_id: u64,
    ) -> Result<(), StorageError> {
        let mut transaction = self.client.transaction()?;
        // An event append cannot
        // advance this site's high-water mark between the check and audit write.
        transaction.batch_execute("LOCK TABLE site_events IN SHARE MODE")?;
        let high_water: i64 = transaction
            .query_one(
                "SELECT COALESCE(MAX(event_id), 0) FROM site_events WHERE site_id = $1",
                &[&site_id],
            )?
            .get(0);
        if from_i64(high_water)? != last_event_id || actor.trim().is_empty() {
            return Err(StorageError::PublishedRevisionConflict);
        }
        let revision = to_i64(revision)?;
        let now_ms = to_i64(now_ms)?;
        transaction.execute(
            "INSERT INTO confirmed_devices(site_id, device_id, revision)
             VALUES ($1, $2, $3)
             ON CONFLICT(site_id, device_id) DO UPDATE SET revision = EXCLUDED.revision",
            &[&site_id, &device_id, &revision],
        )?;
        transaction.execute(
            "INSERT INTO control_audit(site_id, subject, revision, action, actor, at_ms)
             VALUES ($1, $2, $3, 'confirm', $4, $5)",
            &[&site_id, &device_id, &revision, &actor, &now_ms],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Pause or resume one currently live flow at the current event boundary.
    /// Pending commands produced by a live run are cancelled in the same
    /// transaction, so a resumed flow cannot inherit work from before the
    /// operator's control action.
    pub fn set_flow_paused(
        &mut self,
        site: &str,
        flow: &str,
        revision: u64,
        paused: bool,
        actor: &str,
        now: u64,
    ) -> Result<(), StorageError> {
        if site.trim().is_empty() || flow.trim().is_empty() || actor.trim().is_empty() {
            return Err(StorageError::PublishedRevisionConflict);
        }
        let mut tx = self.client.transaction()?;
        // Serialize this boundary with event appenders so since_event_id is
        // never computed from a stale projection.
        tx.batch_execute("LOCK TABLE site_events IN SHARE MODE")?;
        let last: i64 = tx
            .query_one(
                "SELECT COALESCE(MAX(event_id), 0) FROM site_events WHERE site_id=$1",
                &[&site],
            )?
            .get(0);
        let old = tx
            .query_opt(
                "SELECT paused FROM live_flows
                 WHERE site_id=$1 AND flow_id=$2 AND revision=$3 FOR UPDATE",
                &[&site, &flow, &to_i64(revision)?],
            )?
            .map(|row| row.get::<_, bool>(0));
        let Some(old) = old else {
            return Err(StorageError::PublishedRevisionConflict);
        };
        if old == paused {
            tx.commit()?;
            return Ok(());
        }
        tx.execute(
            "UPDATE live_flows
             SET paused=$3, since_event_id=$4, generation=generation+1
             WHERE site_id=$1 AND flow_id=$2 AND revision=$5",
            &[&site, &flow, &paused, &last, &to_i64(revision)?],
        )?;
        tx.execute(
            "UPDATE site_outbox o SET state='failed', claimed_at_ms=NULL
             FROM flow_runs r, LATERAL jsonb_array_elements_text(r.command_ids_json) ids
             WHERE r.site_id=$1 AND r.flow_id=$2 AND r.run_id LIKE 'live-%'
               AND ids.value=o.command_id AND o.site_id=$1 AND o.state='pending'",
            &[&site, &flow],
        )?;
        tx.execute(
            "INSERT INTO control_audit(site_id,subject,revision,action,actor,at_ms)
             VALUES($1,$2,$3,$4,$5,$6)",
            &[
                &site,
                &flow,
                &to_i64(revision)?,
                if paused { &"pause" } else { &"resume" },
                &actor,
                &to_i64(now)?,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Returns all live flow snapshots ordered by stable flow identity.
    pub fn live_flows(&mut self, site: &str) -> Result<Vec<LiveFlow>, StorageError> {
        let rows = self.client.query(
            "SELECT r.flow_id,r.revision,r.draft_id,r.base_revision,r.flow_digest,
                    r.approval_id,r.flow_json,r.published_at_ms,r.published_by,
                    l.paused,l.since_event_id,l.generation,l.catalog_digest
             FROM live_flows l
             JOIN flow_releases r
               ON r.site_id=l.site_id AND r.flow_id=l.flow_id AND r.revision=l.revision
             WHERE l.site_id=$1 ORDER BY l.flow_id",
            &[&site],
        )?;
        rows.into_iter()
            .map(|row| {
                Ok(LiveFlow {
                    release: super::ActiveFlowRecord {
                        site_id: site.to_owned(),
                        flow_id: row.get(0),
                        revision: from_i64(row.get(1))?,
                        draft_id: row.get(2),
                        base_revision: from_i64(row.get(3))?,
                        flow_digest: row.get(4),
                        approval_id: row.get(5),
                        flow_json: serde_json::to_string(&row.get::<_, Value>(6))?,
                        published_at_ms: from_i64(row.get(7))?,
                        published_by: row.get(8),
                    },
                    paused: row.get(9),
                    since_event_id: from_i64(row.get(10))?,
                    generation: from_i64(row.get(11))?,
                    catalog_digest: row.get(12),
                })
            })
            .collect()
    }

    /// Returns an immutable published release, including releases superseded
    /// by the currently active revision.
    pub fn released_flow(
        &mut self,
        site: &str,
        flow: &str,
        revision: u64,
    ) -> Result<Option<super::ActiveFlowRecord>, StorageError> {
        let row = self.client.query_opt(
            "SELECT flow_id,revision,draft_id,base_revision,flow_digest,approval_id,
                    flow_json,published_at_ms,published_by
             FROM flow_releases WHERE site_id=$1 AND flow_id=$2 AND revision=$3",
            &[&site, &flow, &to_i64(revision)?],
        )?;
        row.map(|row| {
            Ok(super::ActiveFlowRecord {
                site_id: site.to_owned(),
                flow_id: row.get(0),
                revision: from_i64(row.get(1))?,
                draft_id: row.get(2),
                base_revision: from_i64(row.get(3))?,
                flow_digest: row.get(4),
                approval_id: row.get(5),
                flow_json: serde_json::to_string(&row.get::<_, Value>(6))?,
                published_at_ms: from_i64(row.get(7))?,
                published_by: row.get(8),
            })
        })
        .transpose()
    }

    /// Appends a host-health alert idempotently.
    pub fn append_health_alert(&mut self, alert: &SiteHealthAlert) -> Result<(), StorageError> {
        self.append_health_alert_at(alert, None)
    }

    /// Stores the first receipt time for a host-health alert. Duplicate
    /// identities are accepted without changing the original row.
    pub fn append_health_alert_at(
        &mut self,
        alert: &SiteHealthAlert,
        received: Option<u64>,
    ) -> Result<(), StorageError> {
        if alert.site_id.trim().is_empty()
            || alert.agent_id.trim().is_empty()
            || alert.code.trim().is_empty()
        {
            return Err(StorageError::EmptyHealthAlert);
        }
        let occurred = to_i64(alert.occurred_at_ms)?;
        let receipt_time = received.map(to_i64).transpose()?.unwrap_or(occurred);
        let mut tx = self.client.transaction()?;
        let inserted = tx.execute(
            "INSERT INTO site_health_alerts(site_id, agent_id, code, occurred_at_ms, received_at)
             VALUES ($1, $2, $3, $4,
                     to_timestamp(LEAST(($5::bigint)::numeric, 9223372036854775::numeric)
                         ::double precision / 1000.0))
             ON CONFLICT(site_id, agent_id, code, occurred_at_ms) DO NOTHING",
            &[
                &alert.site_id,
                &alert.agent_id,
                &alert.code,
                &occurred,
                &receipt_time,
            ],
        )?;
        // Only the first committed receipt creates an arrival and a delivery.
        // A retry can carry a different receipt time, so the hypertable key
        // alone cannot deduplicate an alert.
        if let (1, Some(at)) = (inserted, received) {
            let body = serde_json::json!({
                "source": "agent",
                "code": alert.code,
                "occurred_at_ms": alert.occurred_at_ms,
                "severity": if alert.code == "disk_recovered" { "recovery" } else { "warning" }
            });
            tx.query_one(
                "INSERT INTO alert_arrivals(site,agent,code,occurred,received,arrived_at,payload)
                 SELECT site_id,agent_id,code,occurred_at_ms,$5,received_at,$6
                 FROM site_health_alerts
                 WHERE site_id=$1 AND agent_id=$2 AND code=$3 AND occurred_at_ms=$4
                 RETURNING 1",
                &[
                    &alert.site_id,
                    &alert.agent_id,
                    &alert.code,
                    &occurred,
                    &receipt_time,
                    &body,
                ],
            )?;
            insert_metric_journal(
                &mut tx,
                &alert.site_id,
                &alert.agent_id,
                at,
                &body,
                self.metric_destination.as_deref(),
                false,
            )?;
        }
        tx.query_one(
            "SELECT 1 FROM site_health_alerts
             WHERE site_id=$1 AND agent_id=$2 AND code=$3 AND occurred_at_ms=$4",
            &[&alert.site_id, &alert.agent_id, &alert.code, &occurred],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists host-health alerts in deterministic occurrence order.
    pub fn list_health_alerts(
        &mut self,
        site_id: &str,
    ) -> Result<Vec<SiteHealthAlert>, StorageError> {
        let rows = self.client.query(
            "SELECT agent_id, code, occurred_at_ms
             FROM site_health_alerts WHERE site_id=$1
             ORDER BY occurred_at_ms ASC, agent_id ASC, code ASC",
            &[&site_id],
        )?;
        rows.into_iter()
            .map(|row| {
                Ok(SiteHealthAlert {
                    site_id: site_id.to_owned(),
                    agent_id: row.get(0),
                    code: row.get(1),
                    occurred_at_ms: from_i64(row.get(2))?,
                })
            })
            .collect()
    }

    /// Reads a bounded newest-first page of host-health alert identities.
    pub fn query_health_alerts(
        &mut self,
        site_id: &str,
        query: &HealthAlertQuery,
    ) -> Result<HealthAlertPage, StorageError> {
        let page = self.query_alert_overview(site_id, query, None)?;
        let items = page
            .items
            .into_iter()
            .map(|item| SiteHealthAlert {
                site_id: item.site_id,
                agent_id: item.agent_id,
                code: item.code,
                occurred_at_ms: item.occurred_at_ms,
            })
            .collect();
        Ok(HealthAlertPage {
            items,
            next_cursor: page.next_cursor,
        })
    }

    /// Reads a bounded page of alert summaries and their latest handling state.
    pub fn query_alert_overview(
        &mut self,
        site_id: &str,
        query: &HealthAlertQuery,
        status: Option<AlertStatus>,
    ) -> Result<AlertOverviewPage, StorageError> {
        if !query.is_valid() {
            return Err(StorageError::InvalidHealthAlertQuery);
        }
        let cursor = query.before.as_ref();
        let before = cursor.map(|c| c.occurred_at_ms);
        let end = query
            .to_ms
            .into_iter()
            .chain(before)
            .min()
            .unwrap_or(i64::MAX as u64);
        let state_filter = match status {
            None => "",
            Some(AlertStatus::Open) => "AND a.action IS NULL",
            Some(AlertStatus::Acknowledged) => "AND a.action IN ('acknowledge', 'note')",
            Some(AlertStatus::Resolved) => "AND a.action = 'resolve'",
        };
        let sql = format!(
            "SELECT h.occurred_at_ms, h.agent_id, h.code, a.action, COALESCE(a.revision,0)
             FROM site_health_alerts h
             LEFT JOIN LATERAL (
                 SELECT action, revision FROM site_health_alert_audit x
                 WHERE x.site_id=h.site_id AND x.agent_id=h.agent_id AND x.code=h.code
                   AND x.occurred_at_ms=h.occurred_at_ms
                 ORDER BY revision DESC LIMIT 1
             ) a ON TRUE
             WHERE h.site_id=$1 AND h.occurred_at_ms BETWEEN $2 AND $3
               AND ($4::text IS NULL OR h.agent_id=$4)
               AND ($5::text IS NULL OR h.code=$5)
               AND ($6::bigint IS NULL OR (h.occurred_at_ms,h.agent_id,h.code) < ($6,$7,$8))
               {state_filter}
             ORDER BY h.occurred_at_ms DESC, h.agent_id DESC, h.code DESC
             LIMIT $9"
        );
        let agent = query.agent_id.as_deref();
        let code = query.code.as_deref();
        let before_agent = cursor.map(|c| c.agent_id.as_str());
        let before_code = cursor.map(|c| c.code.as_str());
        let from = to_i64(query.from_ms.unwrap_or(0))?;
        let end = to_i64(end)?;
        let before = before.map(to_i64).transpose()?;
        let rows = self.client.query(
            &sql,
            &[
                &site_id,
                &from,
                &end,
                &agent,
                &code,
                &before,
                &before_agent,
                &before_code,
                &(i64::from(query.limit) + 1),
            ],
        )?;
        let mut items = rows
            .into_iter()
            .map(|row| {
                let action = row.get::<_, Option<String>>(3);
                let status = action
                    .as_deref()
                    .map(decode_alert_action)
                    .transpose()?
                    .map(alert_action_status)
                    .unwrap_or(AlertStatus::Open);
                Ok(AlertOverview {
                    site_id: site_id.to_owned(),
                    agent_id: row.get(1),
                    code: row.get(2),
                    occurred_at_ms: from_i64(row.get(0))?,
                    status,
                    revision: from_i64(row.get(4))?,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        let next_cursor = if items.len() > usize::from(query.limit) {
            items.pop();
            items.last().map(|item| HealthAlertCursor {
                occurred_at_ms: item.occurred_at_ms,
                agent_id: item.agent_id.clone(),
                code: item.code.clone(),
            })
        } else {
            None
        };
        Ok(AlertOverviewPage { items, next_cursor })
    }

    /// Commits one operator action with per-alert revision and idempotency checks.
    pub fn record_alert_action(
        &mut self,
        alert: &SiteHealthAlert,
        change: &AlertChange,
        actor_id: &str,
        recorded_at_ms: u64,
    ) -> Result<AlertAuditEntry, StorageError> {
        if !change.is_valid() || actor_id.trim().is_empty() {
            return Err(StorageError::InvalidAlertAction);
        }
        let recorded = to_i64(recorded_at_ms)?;
        let mut tx = self.client.transaction()?;
        require_alert_pg(&mut tx, alert, true)?;
        let occurred = to_i64(alert.occurred_at_ms)?;
        if let Some(row) = tx.query_opt(
            "SELECT agent_id, code, occurred_at_ms, revision, action, actor_id,
                    recorded_at_ms, request_id, note
             FROM site_health_alert_audit WHERE site_id=$1 AND request_id=$2",
            &[&alert.site_id, &change.request_id],
        )? {
            let entry = decode_audit_row(&row)?;
            let same_alert = row.get::<_, String>(0) == alert.agent_id
                && row.get::<_, String>(1) == alert.code
                && row.get::<_, i64>(2) == occurred;
            if !same_alert || !change.matches_entry(&entry, actor_id) {
                return Err(StorageError::AlertConflict);
            }
            tx.commit()?;
            return Ok(entry);
        }
        let latest = tx.query_opt(
            "SELECT revision, action FROM site_health_alert_audit
             WHERE site_id=$1 AND agent_id=$2 AND code=$3 AND occurred_at_ms=$4
             ORDER BY revision DESC LIMIT 1",
            &[&alert.site_id, &alert.agent_id, &alert.code, &occurred],
        )?;
        let (revision, current_status) = match latest {
            Some(row) => (
                from_i64(row.get(0))?,
                decode_alert_action(row.get::<_, String>(1).as_str())?.status(),
            ),
            None => (0, AlertStatus::Open),
        };
        if !change.permits(revision, current_status) {
            return Err(StorageError::AlertConflict);
        }
        let next_revision = to_i64(revision + 1)?;
        tx.execute(
            "INSERT INTO site_health_alert_audit
             (site_id, agent_id, code, occurred_at_ms, revision, action, actor_id,
              recorded_at_ms, request_id, note)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[
                &alert.site_id,
                &alert.agent_id,
                &alert.code,
                &occurred,
                &next_revision,
                &alert_action_name(change.action),
                &actor_id,
                &recorded,
                &change.request_id,
                &change.note,
            ],
        )?;
        let row = tx.query_one(
            "SELECT revision, action, actor_id, recorded_at_ms, request_id, note
             FROM site_health_alert_audit WHERE site_id=$1 AND request_id=$2",
            &[&alert.site_id, &change.request_id],
        )?;
        let entry = decode_audit_entry_row(&row)?;
        tx.commit()?;
        Ok(entry)
    }

    /// Returns newest-first operator audit entries for one alert.
    pub fn alert_audit(
        &mut self,
        alert: &SiteHealthAlert,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, StorageError> {
        if !(1..=200).contains(&limit)
            || before_revision.is_some_and(|n| n == 0 || i64::try_from(n).is_err())
        {
            return Err(StorageError::InvalidHealthAlertQuery);
        }
        require_alert_pg(&mut self.client, alert, false)?;
        let upper = before_revision.map_or(i64::MAX, |n| i64::try_from(n - 1).unwrap_or(i64::MAX));
        let rows = self.client.query(
            "SELECT revision, action, actor_id, recorded_at_ms, request_id, note
             FROM site_health_alert_audit
             WHERE site_id=$1 AND agent_id=$2 AND code=$3 AND occurred_at_ms=$4
               AND revision <= $5 ORDER BY revision DESC LIMIT $6",
            &[
                &alert.site_id,
                &alert.agent_id,
                &alert.code,
                &to_i64(alert.occurred_at_ms)?,
                &upper,
                &(i64::from(limit) + 1),
            ],
        )?;
        let mut items = rows
            .into_iter()
            .map(|row| decode_audit_entry_row(&row))
            .collect::<Result<Vec<_>, _>>()?;
        let next_before_revision = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.revision)
        } else {
            None
        };
        Ok(AlertAuditPage {
            items,
            next_before_revision,
        })
    }

    /// Reads report samples and availability transitions from the validated event log.
    pub fn history(&mut self, query: HistoryQuery<'_>) -> Result<History, StorageError> {
        read_history(&mut self.client, query)
    }

    /// Reads all committed events for one site in event order.
    pub fn persisted(&mut self, site_id: &str) -> Result<PersistedSite, StorageError> {
        let rows = self.client.query(
            "SELECT event_id, received_at_ms, kind, topic, payload
             FROM site_events WHERE site_id = $1 ORDER BY event_id ASC",
            &[&site_id],
        )?;
        decode_persisted(rows)
    }

    /// Applies one validated protocol input and commits its event and outbox
    /// effects atomically. The caller's hub is restored when persistence fails.
    pub fn ingest(
        &mut self,
        site_id: &str,
        hub: &mut SiteHub,
        received_at_ms: u64,
        topic: &str,
        payload: &[u8],
    ) -> Result<SiteEvent, StorageError> {
        if parse_topic(topic)?.site_id != site_id {
            return Err(StorageError::SiteMismatch);
        }
        let before = hub.clone();
        let event = hub.ingest(received_at_ms, topic, payload)?;
        if let Err(error) = self.append_event(site_id, &event) {
            *hub = before;
            return Err(error);
        }
        Ok(event)
    }

    /// Replaces a site's event boundary after validating and replaying it.
    pub fn replace(
        &mut self,
        site_id: &str,
        persisted: &PersistedSite,
    ) -> Result<SiteHub, StorageError> {
        let hub = SiteHub::restore(persisted.clone())?;
        let mut acknowledged_ids = BTreeSet::new();
        for event in &persisted.events {
            if parse_topic(&event.topic)?.site_id != site_id {
                return Err(StorageError::SiteMismatch);
            }
            if event.kind == SiteEventKind::Ack {
                let Message::Ack(ack) = decode(&event.topic, &event.payload)? else {
                    return Err(StorageError::Protocol(
                        iota_protocol::DecodeError::InvalidTopic(
                            "ack event did not decode as acknowledgement".into(),
                        ),
                    ));
                };
                acknowledged_ids.insert(ack.command_id);
            }
        }
        let mut transaction = self.client.transaction()?;
        let existing_outbox = transaction
            .query(
                "SELECT command_id, state, attempts FROM site_outbox WHERE site_id = $1",
                &[&site_id],
            )?
            .into_iter()
            .map(|row| {
                let command_id: String = row.get(0);
                let state_name: String = row.get(1);
                let state = OutboxState::from_str(&state_name)?;
                let attempts = from_i64(row.get(2))?;
                Ok::<_, StorageError>((command_id, state, attempts))
            })
            .collect::<Result<Vec<_>, _>>()?;
        transaction.execute("DELETE FROM site_outbox WHERE site_id = $1", &[&site_id])?;
        transaction.execute("DELETE FROM site_events WHERE site_id = $1", &[&site_id])?;
        transaction.execute(
            "DELETE FROM site_event_identity WHERE site_id = $1",
            &[&site_id],
        )?;
        for event in &persisted.events {
            insert_event(&mut transaction, site_id, event)?;
            insert_outbox_if_command(&mut transaction, site_id, event)?;
            mark_outbox_sent_if_ack(&mut transaction, site_id, event)?;
        }
        for (command_id, state, attempts) in existing_outbox {
            if !acknowledged_ids.contains(&command_id) {
                transaction.execute(
                    "UPDATE site_outbox SET state = $3, attempts = $4
                     WHERE site_id = $1 AND command_id = $2",
                    &[&site_id, &command_id, &state.as_str(), &to_i64(attempts)?],
                )?;
            }
        }
        transaction.commit()?;
        Ok(hub)
    }

    /// Claims pending commands with row locks, incrementing their attempts in
    /// the same transaction as the returned handoff records.
    pub fn claim_pending(
        &mut self,
        site_id: &str,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<OutboxItem>, StorageError> {
        let now = to_i64(now_ms)?;
        let mut transaction = self.client.transaction()?;
        let rows = transaction.query(
            "SELECT command_id, event_id, topic, payload, expires_at_ms, attempts
             FROM site_outbox
             WHERE site_id = $1 AND state = 'pending' AND expires_at_ms > $2
             ORDER BY event_id ASC LIMIT $3
             FOR UPDATE SKIP LOCKED",
            &[&site_id, &now, &(i64::from(limit))],
        )?;
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let item = decode_claim_outbox_row(site_id, &row)?;
            transaction.execute(
                "UPDATE site_outbox
                 SET state = 'dispatching', attempts = attempts + 1, claimed_at_ms = $3
                 WHERE site_id = $1 AND command_id = $2",
                &[&site_id, &item.command_id, &now],
            )?;
            items.push(OutboxItem {
                attempts: item.attempts.saturating_add(1),
                state: OutboxState::Dispatching,
                ..item
            });
        }
        transaction.commit()?;
        Ok(items)
    }

    /// Expires pending commands at the caller-supplied boundary.
    pub fn expire_pending(&mut self, site_id: &str, now_ms: u64) -> Result<u64, StorageError> {
        let changed = self.client.execute(
            "UPDATE site_outbox SET state = 'expired'
             WHERE site_id = $1 AND state = 'pending' AND expires_at_ms <= $2",
            &[&site_id, &to_i64(now_ms)?],
        )?;
        Ok(changed)
    }

    /// Marks commands left in dispatching as uncertain after a restart.
    pub fn recover_dispatching(&mut self, site_id: &str) -> Result<u64, StorageError> {
        let changed = self.client.execute(
            "UPDATE site_outbox SET state = 'uncertain', claimed_at_ms = NULL
             WHERE site_id = $1 AND state = 'dispatching'",
            &[&site_id],
        )?;
        Ok(changed)
    }

    /// Records a transport handoff result.
    pub fn finish_dispatch(
        &mut self,
        site_id: &str,
        command_id: &str,
        state: OutboxState,
    ) -> Result<bool, StorageError> {
        if !matches!(
            state,
            OutboxState::Sent | OutboxState::Uncertain | OutboxState::Failed
        ) {
            return Err(StorageError::InvalidOutboxTransition);
        }
        Ok(self.client.execute(
            "UPDATE site_outbox SET state = $3, claimed_at_ms = NULL
             WHERE site_id = $1 AND command_id = $2
               AND state IN ('dispatching', 'uncertain')",
            &[&site_id, &command_id, &state.as_str()],
        )? == 1)
    }

    /// Returns a dispatching command to the pending queue.
    pub fn release_dispatch(
        &mut self,
        site_id: &str,
        command_id: &str,
    ) -> Result<bool, StorageError> {
        Ok(self.client.execute(
            "UPDATE site_outbox SET state = 'pending', claimed_at_ms = NULL
             WHERE site_id = $1 AND command_id = $2 AND state = 'dispatching'",
            &[&site_id, &command_id],
        )? == 1)
    }

    /// Reads one outbox record.
    pub fn outbox_item(
        &mut self,
        site_id: &str,
        command_id: &str,
    ) -> Result<Option<OutboxItem>, StorageError> {
        let row = self.client.query_opt(
            "SELECT command_id, event_id, topic, payload, expires_at_ms, attempts, state
             FROM site_outbox WHERE site_id = $1 AND command_id = $2",
            &[&site_id, &command_id],
        )?;
        row.map(|row| outbox_row(site_id, &row, OutboxState::Pending))
            .transpose()
    }

    /// Saves a cursor without allowing its event boundary to regress.
    pub fn save_flow_cursor(&mut self, cursor: &FlowCursor) -> Result<(), StorageError> {
        let mut transaction = self.client.transaction()?;
        upsert_cursor(&mut transaction, cursor)?;
        transaction.commit()?;
        Ok(())
    }

    /// Saves a run record without allowing its event boundary to regress.
    pub fn save_flow_run(&mut self, record: &FlowRunRecord) -> Result<(), StorageError> {
        let mut transaction = self.client.transaction()?;
        upsert_run(&mut transaction, record)?;
        transaction.commit()?;
        Ok(())
    }

    /// Atomically commits events, outbox effects, a cursor and an optional run.
    pub fn commit_flow_checkpoint(
        &mut self,
        site_id: &str,
        cursor: &FlowCursor,
        events: &[SiteEvent],
    ) -> Result<(), StorageError> {
        self.commit_flow_checkpoint_with_run(site_id, cursor, events, None)
    }

    /// Atomically commits events, outbox effects, a cursor and an optional run.
    pub fn commit_flow_checkpoint_with_run(
        &mut self,
        site_id: &str,
        cursor: &FlowCursor,
        events: &[SiteEvent],
        run: Option<&FlowRunRecord>,
    ) -> Result<(), StorageError> {
        if cursor.site_id != site_id {
            return Err(StorageError::SiteMismatch);
        }
        if let Some(run) = run {
            if run.site_id != site_id
                || run.flow_id != cursor.flow_id
                || run.revision != cursor.revision
                || run.run_id != cursor.run_id
                || run.last_event_id != cursor.last_event_id
                || run.state != cursor.state
            {
                return Err(StorageError::FlowRunCursorMismatch);
            }
        }
        let existing = self.persisted(site_id)?;
        let mut expected = match existing.events.last() {
            None => 1,
            Some(event) => event
                .event_id
                .checked_add(1)
                .ok_or(StorageError::IntegerRange)?,
        };
        let mut candidate = existing;
        for event in events {
            if event.event_id != expected {
                return Err(StorageError::EventIdMismatch {
                    expected,
                    incoming: event.event_id,
                });
            }
            if parse_topic(&event.topic)?.site_id != site_id {
                return Err(StorageError::SiteMismatch);
            }
            candidate.events.push(event.clone());
            expected = expected.checked_add(1).ok_or(StorageError::IntegerRange)?;
        }
        SiteHub::restore(candidate.clone())?;
        let last_event = candidate.events.last().map_or(0, |event| event.event_id);
        if cursor.last_event_id > last_event {
            return Err(StorageError::CursorAheadOfEvents {
                cursor: cursor.last_event_id,
                last_event,
            });
        }

        let mut transaction = self.client.transaction()?;
        for event in events {
            check_fleet_ingest(&mut transaction, site_id, event)?;
            insert_event(&mut transaction, site_id, event)?;
            insert_outbox_if_command(&mut transaction, site_id, event)?;
            mark_outbox_sent_if_ack(&mut transaction, site_id, event)?;
        }
        upsert_cursor(&mut transaction, cursor)?;
        if let Some(run) = run {
            upsert_run(&mut transaction, run)?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Loads one cursor.
    pub fn load_flow_cursor(
        &mut self,
        site_id: &str,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowCursor>, StorageError> {
        let revision_i64 = to_i64(revision)?;
        let row = self.client.query_opt(
            "SELECT last_event_id, state FROM flow_cursors
             WHERE site_id = $1 AND flow_id = $2 AND revision = $3 AND run_id = $4",
            &[&site_id, &flow_id, &revision_i64, &run_id],
        )?;
        row.map(|row| {
            Ok(FlowCursor {
                site_id: site_id.to_owned(),
                flow_id: flow_id.to_owned(),
                revision,
                run_id: run_id.to_owned(),
                last_event_id: from_i64(row.get(0))?,
                state: decode_run_state(row.get(1))?,
            })
        })
        .transpose()
    }

    /// Loads one run record.
    pub fn load_flow_run(
        &mut self,
        site_id: &str,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowRunRecord>, StorageError> {
        let revision = to_i64(revision)?;
        let row = self.client.query_opt(
            "SELECT state, last_event_id, trigger_event_id, started_at_ms,
                    path_json, command_ids_json
             FROM flow_runs WHERE site_id = $1 AND flow_id = $2
             AND revision = $3 AND run_id = $4",
            &[&site_id, &flow_id, &revision, &run_id],
        )?;
        row.map(|row| decode_run(site_id, flow_id, revision, run_id, &row))
            .transpose()
    }

    /// Lists runs for one site in stable identity order.
    pub fn list_flow_runs(&mut self, site_id: &str) -> Result<Vec<FlowRunRecord>, StorageError> {
        let rows = self.client.query(
            "SELECT flow_id, revision, run_id, state, last_event_id,
                    trigger_event_id, started_at_ms, path_json, command_ids_json
             FROM flow_runs WHERE site_id = $1
             ORDER BY flow_id ASC, revision ASC, run_id ASC",
            &[&site_id],
        )?;
        rows.iter()
            .map(|row| decode_list_run(site_id, row))
            .collect()
    }

    /// Reads outstanding notification dead letters in reverse entry order.
    pub fn notification_dead_letters(
        &mut self,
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
        let before = before_id
            .map(|id| to_i64(id).and_then(|id| id.checked_sub(1).ok_or(StorageError::IntegerRange)))
            .transpose()?
            .unwrap_or(i64::MAX);
        let limit_plus_one = i64::from(limit) + 1;
        let rows = self.client.query(
            "SELECT d.id, d.incident_id, d.first_at_ms, d.triggered_at_ms, d.dead_at_ms,
                    d.attempts, d.reason,
                    (n.destination IS NOT DISTINCT FROM $2)
                      AND (n.incident_id IS NULL OR n.destination IS NOT DISTINCT FROM
                           (SELECT destination FROM security_escalation_policy WHERE site_id = $1)),
                    d.escalation_stage
             FROM http_auth_notifications n
             JOIN notification_dead_letters d
               ON d.site_id = n.site_id AND d.id = n.dead_letter_id
             WHERE n.site_id = $1 AND n.dead_letter_id <= $3
             ORDER BY n.dead_letter_id DESC
             LIMIT $4",
            &[&site, &destination, &before, &limit_plus_one],
        )?;
        let mut items = rows
            .into_iter()
            .map(|row| {
                Ok(DeadLetter {
                    id: from_i64(row.get(0))?,
                    incident_id: from_i64(row.get(1))?,
                    first_at_ms: from_i64(row.get(2))?,
                    triggered_at_ms: from_i64(row.get(3))?,
                    dead_at_ms: from_i64(row.get(4))?,
                    attempts: from_i64(row.get(5))?,
                    reason: row.get(6),
                    retryable: row.get(7),
                    escalation_stage: row.get(8),
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        let next_before_id = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(DeadLetterPage {
            items,
            next_before_id,
        })
    }

    /// Requeues one still-held notification dead letter with an idempotent request key.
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
        let id = to_i64(id)?;
        let now = to_i64(now_ms)?;
        let mut tx = self.client.transaction()?;
        let incident_id: i64 = tx
            .query_opt(
                "SELECT incident_id FROM notification_dead_letters
                 WHERE site_id = $1 AND id = $2 FOR UPDATE",
                &[&site, &id],
            )?
            .map(|row| row.get(0))
            .ok_or(StorageError::HealthAlertNotFound)?;
        let existing = tx.query_opt(
            "SELECT dead_letter_id, actor_id, recorded_at_ms
             FROM notification_retries WHERE site_id = $1 AND request_id = $2",
            &[&site, &request_id],
        )?;
        let recorded_at_ms = if let Some(row) = existing {
            let original: i64 = row.get(0);
            let actor: String = row.get(1);
            if original != id || actor != actor_id {
                return Err(StorageError::AlertConflict);
            }
            from_i64(row.get(2))?
        } else {
            let changed = tx.execute(
                "UPDATE http_auth_notifications
                 SET round_start = attempts,
                     dead_letter_id = NULL,
                     due_at_ms = GREATEST(triggered_at_ms, $4)
                 WHERE site_id = $1 AND dead_letter_id = $2
                   AND destination IS NOT DISTINCT FROM $3
                   AND leased = FALSE AND final_lease = FALSE
                   AND (incident_id IS NULL OR destination IS NOT DISTINCT FROM
                        (SELECT destination FROM security_escalation_policy WHERE site_id = $1))",
                &[&site, &id, &destination, &now],
            )?;
            if changed != 1 {
                return Err(StorageError::AlertConflict);
            }
            if tx.execute(
                "INSERT INTO notification_retries(
                    site_id, dead_letter_id, actor_id, recorded_at_ms, request_id)
                 VALUES ($1, $2, $3, $4, $5)",
                &[&site, &id, &actor_id, &now, &request_id],
            )? != 1
            {
                return Err(StorageError::InvalidOperation);
            }
            now_ms
        };
        tx.commit()?;
        Ok(NotificationRetry {
            id: from_i64(id)?,
            incident_id: from_i64(incident_id)?,
            request_id: request_id.to_owned(),
            actor_id: actor_id.to_owned(),
            recorded_at_ms,
        })
    }

    /// Leases one due authentication or escalation notification.
    pub fn claim_auth_notification_with_limit(
        &mut self,
        site: &str,
        destination: &str,
        now_ms: u64,
        max_attempts: u64,
    ) -> Result<Option<super::AuthNotification>, StorageError> {
        if !(1..=super::MAX_NOTIFICATION_ATTEMPTS).contains(&max_attempts) {
            return Err(StorageError::InvalidAuthWindow);
        }
        self.expire_notification_leases(site, now_ms)?;
        let now = to_i64(now_ms)?;
        let mut tx = self.client.transaction()?;
        // The queue row, not the incident, owns the lease. Distinct missed
        // deadlines on one incident can have different frozen severities.
        let row = tx.query_opt(
            "SELECT n.id,n.first_at_ms,n.triggered_at_ms,n.attempts,n.round_start,
                    n.incident_id,n.escalation_stage,i.kind,e.severity,
                    h.window_secs,h.alert_threshold
             FROM http_auth_notifications n
             LEFT JOIN http_auth_history h ON h.site_id=n.site_id AND h.first_at_ms=n.auth_start
             LEFT JOIN security_incidents i ON i.site_id=n.site_id AND i.id=n.incident_id
             LEFT JOIN security_escalation_events e ON e.site_id=n.site_id
               AND e.incident_id=n.incident_id AND e.stage=n.escalation_stage
             WHERE n.site_id=$1 AND n.destination=$2 AND n.due_at_ms<=$3
               AND n.dead_letter_id IS NULL AND NOT n.final_lease
               AND (n.incident_id IS NULL OR n.destination=(
                    SELECT destination FROM security_escalation_policy WHERE site_id=$1))
             ORDER BY n.due_at_ms,n.first_at_ms,n.id LIMIT 1 FOR UPDATE OF n SKIP LOCKED",
            &[&site, &destination, &now],
        )?;
        let Some(row) = row else {
            tx.commit()?;
            return Ok(None);
        };
        let id: i64 = row.try_get(0)?;
        let attempts = from_i64(row.try_get(3)?)?
            .checked_add(1)
            .ok_or(StorageError::IntegerRange)?;
        let round_attempt = attempts
            .checked_sub(from_i64(row.try_get(4)?)?)
            .filter(|n| *n > 0)
            .ok_or(StorageError::InvalidAuthWindow)?;
        let final_lease = round_attempt >= max_attempts;
        let lease_end = now.checked_add(60_000).ok_or(StorageError::IntegerRange)?;
        let escalation = match row.try_get::<_, Option<i64>>(5)? {
            Some(id) => Some(super::EscalationNotification {
                incident_id: from_i64(id)?,
                stage: row.try_get(6)?,
                kind: row.try_get(7)?,
                severity: row.try_get(8)?,
            }),
            None => None,
        };
        let (window_secs, alert_threshold) = if escalation.is_none() {
            (from_i64(row.try_get(9)?)?, from_i64(row.try_get(10)?)?)
        } else {
            (0, 0)
        };
        let job = super::AuthNotification {
            site_id: site.to_owned(),
            first_at_ms: from_i64(row.try_get(1)?)?,
            triggered_at_ms: from_i64(row.try_get(2)?)?,
            window_secs,
            alert_threshold,
            escalation,
            queue_id: id,
            destination: destination.to_owned(),
            attempt: attempts,
            claimed_at_ms: now_ms,
            round_attempt,
            final_lease,
        };
        let changed = tx.execute(
            "UPDATE http_auth_notifications
             SET attempts=$4,due_at_ms=$5,leased=TRUE,final_lease=$6
             WHERE site_id=$1 AND id=$2 AND destination=$3
               AND (incident_id IS NULL OR destination=(
                    SELECT destination FROM security_escalation_policy WHERE site_id=$1))",
            &[
                &site,
                &id,
                &destination,
                &to_i64(attempts)?,
                &lease_end,
                &final_lease,
            ],
        )?;
        tx.commit()?;
        Ok((changed == 1).then_some(job))
    }

    /// Settles the exact leased generation; a stale worker cannot settle a new round.
    pub fn finish_auth_notification(
        &mut self,
        job: super::AuthNotification,
        delivered: bool,
    ) -> Result<(), StorageError> {
        let mut tx = self.client.transaction()?;
        let attempt = to_i64(job.attempt)?;
        let claimed = to_i64(job.claimed_at_ms)?;
        let site = &job.site_id;
        let first = to_i64(job.first_at_ms)?;
        if !delivered && job.final_lease {
            let row = tx
                .query_opt(
                    "SELECT id,incident_id,first_at_ms FROM http_auth_notifications
                 WHERE site_id=$1 AND id=$2 AND destination=$3 AND attempts=$4
                   AND leased AND final_lease AND dead_letter_id IS NULL FOR UPDATE",
                    &[site, &job.queue_id, &job.destination, &attempt],
                )?
                .ok_or(StorageError::InvalidAuthWindow)?;
            Self::hold_notification(&mut tx, site, &row, claimed, "delivery_failed")?;
            tx.commit()?;
            return Ok(());
        }
        let changed = if delivered {
            tx.execute(
                "DELETE FROM http_auth_notifications WHERE site_id=$1 AND id=$2
                 AND destination=$3 AND attempts=$4 AND leased AND dead_letter_id IS NULL",
                &[site, &job.queue_id, &job.destination, &attempt],
            )?
        } else {
            let delay = (5_000_u64 << (job.round_attempt - 1).min(10)).min(3_600_000);
            let due = to_i64(job.claimed_at_ms.saturating_add(delay))?;
            tx.execute(
                "UPDATE http_auth_notifications SET due_at_ms=$5,leased=FALSE
                 WHERE site_id=$1 AND id=$2 AND destination=$3 AND attempts=$4
                   AND leased AND NOT final_lease AND dead_letter_id IS NULL",
                &[site, &job.queue_id, &job.destination, &attempt, &due],
            )?
        };
        if changed != 1 {
            return Err(StorageError::InvalidAuthWindow);
        }
        if let Some(event) = job.escalation {
            if delivered
                && tx.execute(
                    "UPDATE security_escalation_events SET delivered_at_ms=$4
                 WHERE site_id=$1 AND incident_id=$2 AND stage=$3 AND delivered_at_ms IS NULL",
                    &[site, &to_i64(event.incident_id)?, &event.stage, &claimed],
                )? != 1
            {
                return Err(StorageError::InvalidOperation);
            }
        } else if !delivered {
            Self::notification_failure(&mut tx, site, first, claimed, false)?;
        } else if let Some(row) = tx.query_opt(
            "SELECT id FROM security_incidents WHERE site_id=$1 AND kind='notification_failure'
             AND reference=$2 AND recovered_at_ms IS NULL FOR UPDATE",
            &[site, &first],
        )? {
            if tx.execute(
                "UPDATE security_incidents SET recovered_at_ms=GREATEST(last_at_ms,$3)
                 WHERE site_id=$1 AND id=$2",
                &[site, &row.try_get::<_, i64>(0)?, &claimed],
            )? != 1
            {
                return Err(StorageError::InvalidOperation);
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Moves at most 100 expired final leases to dead letters at their lease deadlines.
    pub fn expire_notification_leases(
        &mut self,
        site: &str,
        now_ms: u64,
    ) -> Result<u64, StorageError> {
        let mut tx = self.client.transaction()?;
        let rows = tx.query(
            "SELECT id,incident_id,first_at_ms,due_at_ms FROM http_auth_notifications
             WHERE site_id=$1 AND final_lease AND leased AND dead_letter_id IS NULL AND due_at_ms<=$2
             ORDER BY due_at_ms,id LIMIT 100 FOR UPDATE SKIP LOCKED",
            &[&site, &to_i64(now_ms)?],
        )?;
        for row in &rows {
            Self::hold_notification(&mut tx, site, row, row.try_get(3)?, "lease_expired")?;
        }
        tx.commit()?;
        Ok(rows.len() as u64)
    }

    // The caller holds the queue row lock and has verified the final lease.
    // An ordinary notification keeps its auth_start; only the letter links
    // it to the delivery failure. Escalations already belong to an incident.
    fn hold_notification(
        tx: &mut Transaction<'_>,
        site: &str,
        row: &Row,
        at: i64,
        reason: &str,
    ) -> Result<(), StorageError> {
        let id: i64 = row.try_get(0)?;
        let incident_id = match row.try_get::<_, Option<i64>>(1)? {
            Some(id) => id,
            None => Self::notification_failure(tx, site, row.try_get(2)?, at, true)?,
        };
        let dead_id: i64 = tx.query_one(
            "INSERT INTO notification_dead_letters
             (site_id,incident_id,first_at_ms,triggered_at_ms,dead_at_ms,attempts,reason,escalation_stage)
             SELECT site_id,$3,first_at_ms,triggered_at_ms,$4,attempts,$5,escalation_stage
             FROM http_auth_notifications WHERE site_id=$1 AND id=$2 RETURNING id",
            &[&site, &id, &incident_id, &at, &reason],
        )?.try_get(0)?;
        if tx.execute(
            "UPDATE http_auth_notifications SET leased=FALSE,final_lease=FALSE,dead_letter_id=$3
             WHERE site_id=$1 AND id=$2 AND final_lease AND leased AND dead_letter_id IS NULL",
            &[&site, &id, &dead_id],
        )? != 1
        {
            return Err(StorageError::InvalidAuthWindow);
        }
        Ok(())
    }

    fn notification_failure(
        tx: &mut Transaction<'_>,
        site: &str,
        first: i64,
        at: i64,
        held: bool,
    ) -> Result<i64, StorageError> {
        let (warning, resolution) = match tx.query_opt(
            "SELECT warning_ack_secs,resolution_secs FROM security_escalation_policy WHERE site_id=$1",
            &[&site],
        )? {
            Some(row) => (row.try_get::<_,i64>(0)?, row.try_get::<_,i64>(1)?),
            None => {
                let defaults = EscalationPolicy::default();
                (to_i64(defaults.warning_ack_secs)?, to_i64(defaults.resolution_secs)?)
            }
        };
        let due = at.saturating_add(warning.saturating_mul(1000));
        let severity = if held { "critical" } else { "warning" };
        let row = tx.query_one(
            "INSERT INTO security_incidents
                (site_id,kind,reference,first_at_ms,opened_at_ms,last_at_ms,occurrences,
                 severity,ack_due_at_ms,next_escalation_at_ms,resolution_secs)
             VALUES($1,'notification_failure',$2,$3,$3,$3,1,$4,$5,$5,$6)
             ON CONFLICT(site_id,kind,reference) DO UPDATE SET
                last_at_ms=GREATEST(security_incidents.last_at_ms,EXCLUDED.last_at_ms),
                occurrences=security_incidents.occurrences+1,
                severity=CASE WHEN EXCLUDED.severity='critical' THEN 'critical'
                              ELSE security_incidents.severity END
             WHERE security_incidents.recovered_at_ms IS NULL RETURNING id",
            &[&site, &first, &at, &severity, &due, &resolution],
        )?;
        Ok(row.try_get(0)?)
    }

    /// Advances PostgreSQL incident deadlines at or before the supplied time.
    pub fn escalate_security_incidents(
        &mut self,
        site: &str,
        now_ms: u64,
    ) -> Result<u64, StorageError> {
        let now = to_i64(now_ms)?;
        let mut tx = self.client.transaction()?;
        let changed = pg_advance_deadlines(&mut tx, site, now, None)?;
        tx.commit()?;
        Ok(changed)
    }

    /// Reconciles open incidents with the current duty shift in one transaction.
    ///
    /// Manual assignments are preserved. Automatic and unavailable assignments
    /// are advanced only when the incident still needs a different holder, so a
    /// delayed maintenance tick cannot take work back from a newer shift.
    pub fn rotate_duty(&mut self, site: &str, now_ms: u64) -> Result<u64, StorageError> {
        let mut tx = self.client.transaction()?;
        // Serialize manual and automatic assignments with schedule publication
        // and account changes, including the first revision of a site.
        lock_accounts(&mut tx, site)?;
        let Some(row) = tx.query_opt(
            "SELECT revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id
             FROM security_duty_schedules WHERE site_id=$1 ORDER BY revision DESC LIMIT 1",
            &[&site],
        )? else {
            tx.commit()?;
            return Ok(0);
        };
        let plan = pg_duty_schedule_row(&row)?;
        let changed = pg_apply_rotation(&mut tx, site, &plan, now_ms)?;
        tx.commit()?;
        Ok(changed)
    }

    /// Atomically records one archive attempt and its site-scoped outage transition.
    pub fn record_archive_result(
        &mut self,
        site: &str,
        now_ms: u64,
        success: bool,
    ) -> Result<(), StorageError> {
        let now = to_i64(now_ms)?;
        let mut tx = self.client.transaction()?;
        // The upsert serializes concurrent attempts before we look for an active outage.
        let written = tx.execute(
            "INSERT INTO security_archive_status(site_id,last_success_at_ms,last_failure_at_ms,consecutive_failures)
             VALUES($1,$2,$3,$4)
             ON CONFLICT(site_id) DO UPDATE SET
               last_success_at_ms=COALESCE(EXCLUDED.last_success_at_ms,security_archive_status.last_success_at_ms),
               last_failure_at_ms=COALESCE(EXCLUDED.last_failure_at_ms,security_archive_status.last_failure_at_ms),
               consecutive_failures=CASE WHEN $4=0 THEN 0 ELSE security_archive_status.consecutive_failures+1 END",
            &[&site, &success.then_some(now), &(!success).then_some(now), &i64::from(!success)],
        )?;
        if written != 1 {
            return Err(StorageError::InvalidOperation);
        }
        if success {
            // No active outage is normal. A skipped update of an existing outage is not.
            if let Some(row) = tx.query_opt(
                "SELECT id FROM security_incidents
                 WHERE site_id=$1 AND kind='archive_failure' AND recovered_at_ms IS NULL FOR UPDATE",
                &[&site],
            )? {
                let written = tx.execute(
                    "UPDATE security_incidents SET recovered_at_ms=GREATEST($3,last_at_ms)
                     WHERE site_id=$1 AND id=$2",
                    &[&site, &row.get::<_, i64>(0), &now],
                )?;
                if written != 1 {
                    return Err(StorageError::InvalidOperation);
                }
            }
        } else {
            let (ack_secs, resolution_secs) = match tx.query_opt(
                "SELECT high_ack_secs,resolution_secs FROM security_escalation_policy WHERE site_id=$1",
                &[&site],
            )? {
                Some(row) => (row.get::<_, i64>(0), row.get::<_, i64>(1)),
                None => {
                    let defaults = EscalationPolicy::default();
                    (to_i64(defaults.high_ack_secs)?, to_i64(defaults.resolution_secs)?)
                }
            };
            let due = now.saturating_add(ack_secs.saturating_mul(1000));
            let written = tx.execute(
                "INSERT INTO security_incidents
                   (site_id,kind,reference,first_at_ms,opened_at_ms,last_at_ms,occurrences,
                    severity,ack_due_at_ms,next_escalation_at_ms,resolution_secs)
                 VALUES($1,'archive_failure',NULL,$2,$2,$2,1,'high',$3,$3,$4)
                 ON CONFLICT(site_id) WHERE kind='archive_failure' AND recovered_at_ms IS NULL
                 DO UPDATE SET last_at_ms=GREATEST(security_incidents.last_at_ms,EXCLUDED.last_at_ms),
                               occurrences=security_incidents.occurrences+1",
                &[&site, &now, &due, &resolution_secs],
            )?;
            if written != 1 {
                return Err(StorageError::InvalidOperation);
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Persists one sanitized policy decision and its effective escalation policy.
    pub fn record_policy_with_destination(
        &mut self,
        site: &str,
        now_ms: u64,
        revision: u64,
        decision: Result<(&PolicySummary, &PolicyFingerprints), PolicyRejection>,
        destination: Option<&str>,
    ) -> Result<u64, StorageError> {
        let now = to_i64(now_ms)?;
        let revision = to_i64(revision)?;
        let (after, fingerprints, reason, accepted) = match decision {
            Ok((summary, private)) => (
                Some(serde_json::to_value(summary)?),
                Some(serde_json::to_value(private)?),
                None,
                Some(summary),
            ),
            Err(reason) => (None, None, Some(reason.name()), None),
        };
        let source = if revision == 1 && reason.is_none() {
            "startup"
        } else {
            "sighup"
        };
        let mut tx = self.client.transaction()?;
        // Serialize the read of the previous policy and the corresponding
        // decision, including the first startup when no policy row exists.
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))",
            &[&site],
        )?;
        let previous = tx.query_opt(
            "SELECT after_json,fingerprints FROM security_policy_audit
             WHERE site_id=$1 AND reason IS NULL ORDER BY id DESC LIMIT 1",
            &[&site],
        )?;
        let before = previous
            .as_ref()
            .map(|row| row.try_get::<_, Value>(0))
            .transpose()?;
        let changed = match (&before, &previous, decision) {
            (Some(old), Some(row), Ok((summary, private))) => {
                super::security_ops::changed_policy_fields(
                    serde_json::from_value(old.clone())?,
                    serde_json::from_value(row.try_get(1)?)?,
                    summary,
                    private,
                )?
            }
            _ => Vec::new(),
        };
        let id: i64 = tx.query_one(
            "INSERT INTO security_policy_audit(site_id,recorded_at_ms,source,revision,reason,before_json,after_json,changed_json,fingerprints)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id",
            &[&site, &now, &source, &revision, &reason, &before, &after, &serde_json::to_value(changed)?, &fingerprints],
        )?.try_get(0)?;
        let written = if let Some(summary) = accepted {
            let defaults = EscalationPolicy::default();
            let policy = EscalationPolicy {
                high_ack_secs: summary.high_ack_secs.unwrap_or(defaults.high_ack_secs),
                warning_ack_secs: summary
                    .warning_ack_secs
                    .unwrap_or(defaults.warning_ack_secs),
                resolution_secs: summary.resolution_secs.unwrap_or(defaults.resolution_secs),
                notify: summary.escalation_notify.unwrap_or(false),
            };
            let destination =
                destination.filter(|_| summary.notifications_enabled && policy.notify);
            if !policy.is_valid()
                || (policy.notify
                    && destination.is_none_or(|key| {
                        key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit())
                    }))
            {
                return Err(StorageError::InvalidOperation);
            }
            // Deadlines already reached belong to the previous destination.
            pg_advance_deadlines(&mut tx, site, now, None)?;
            tx.execute(
                "INSERT INTO security_escalation_policy(site_id,high_ack_secs,warning_ack_secs,resolution_secs,destination,enabled_at_ms)
                 VALUES($1,$2,$3,$4,$5,$6)
                 ON CONFLICT(site_id) DO UPDATE SET high_ack_secs=EXCLUDED.high_ack_secs,warning_ack_secs=EXCLUDED.warning_ack_secs,
                   resolution_secs=EXCLUDED.resolution_secs,destination=EXCLUDED.destination,
                   enabled_at_ms=CASE WHEN security_escalation_policy.destination=EXCLUDED.destination
                     THEN security_escalation_policy.enabled_at_ms ELSE EXCLUDED.enabled_at_ms END",
                &[&site, &to_i64(policy.high_ack_secs)?, &to_i64(policy.warning_ack_secs)?, &to_i64(policy.resolution_secs)?, &destination, &destination.map(|_|now)],
            )?
        } else {
            let defaults = EscalationPolicy::default();
            let policy = tx.query_opt(
                "SELECT warning_ack_secs,resolution_secs FROM security_escalation_policy WHERE site_id=$1",
                &[&site],
            )?;
            let (ack, resolution) = match policy {
                Some(row) => (row.try_get::<_, i64>(0)?, row.try_get::<_, i64>(1)?),
                None => (
                    to_i64(defaults.warning_ack_secs)?,
                    to_i64(defaults.resolution_secs)?,
                ),
            };
            let due = now.saturating_add(ack.saturating_mul(1000));
            tx.execute(
                "INSERT INTO security_incidents
                   (site_id,kind,reference,first_at_ms,opened_at_ms,last_at_ms,occurrences,
                    severity,ack_due_at_ms,next_escalation_at_ms,resolution_secs)
                 VALUES($1,'policy_rejected',$2,$3,$3,$3,1,'warning',$4,$4,$5)",
                &[&site, &id, &now, &due, &resolution],
            )?
        };
        if written != 1 {
            return Err(StorageError::InvalidOperation);
        }
        tx.commit()?;
        from_i64(id)
    }

    /// Sets the destination fingerprint for future metric transitions.
    pub fn bind_metric_destination(&mut self, key: Option<String>) {
        self.metric_destination = key;
    }

    /// Creates or updates a metric rule while preserving its active state.
    pub fn save_metric_rule(
        &mut self,
        site: &str,
        mut rule: MetricRule,
        now: u64,
    ) -> Result<MetricRule, StorageError> {
        validate_metric_rule(&rule, now)?;
        let mut tx = self.client.transaction()?;
        // A new rule has no row to lock. Serialize creates for this site so
        // concurrent writers cannot bypass revision zero or the quota.
        if rule.revision == 0 {
            tx.query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 7))",
                &[&site],
            )?;
        }
        let current = tx.query_opt(
            "SELECT spec, active, last_seen FROM metric_rules WHERE site=$1 AND id=$2 FOR UPDATE",
            &[&site, &rule.id],
        )?;
        let mut active = false;
        let mut seen = now;
        if let Some(row) = current {
            let old: MetricRule = serde_json::from_value(row.get(0))?;
            let old_active: bool = row.get(1);
            let old_seen: i64 = row.get(2);
            if old.revision != rule.revision {
                return Err(StorageError::AlertConflict);
            }
            if old.device_id != rule.device_id
                || old.point != rule.point
                || old.condition != rule.condition
            {
                return Err(StorageError::InvalidTelemetry);
            }
            if old.enabled && rule.enabled {
                active = old_active;
                if rule.condition != Condition::Offline || rule.threshold == old.threshold || active
                {
                    seen = from_i64(old_seen)?;
                }
            }
            if old_active && !rule.enabled {
                insert_metric_journal(
                    &mut tx,
                    site,
                    &rule.device_id,
                    now,
                    &serde_json::json!({"source":"rule","rule":rule.id,"point":rule.point,"code":"disabled","revision":rule.revision,"occurred_at_ms":now}),
                    None,
                    false,
                )?;
            }
        } else {
            if rule.revision != 0 {
                return Err(StorageError::AlertConflict);
            }
            let count: i64 = tx
                .query_one("SELECT count(*) FROM metric_rules WHERE site=$1", &[&site])?
                .get(0);
            if count >= 128 {
                return Err(StorageError::InvalidTelemetry);
            }
        }
        rule.revision = rule
            .revision
            .checked_add(1)
            .ok_or(StorageError::IntegerRange)?;
        let spec = serde_json::to_value(&rule)?;
        tx.query_one(
            "INSERT INTO metric_rules(site,id,device,spec,active,last_seen) VALUES($1,$2,$3,$4,$5,$6)
             ON CONFLICT(site,id) DO UPDATE SET device=EXCLUDED.device,spec=EXCLUDED.spec,
                 active=EXCLUDED.active,last_seen=EXCLUDED.last_seen RETURNING 1",
            &[&site, &rule.id, &rule.device_id, &spec, &active, &to_i64(seen)?],
        )?;
        tx.commit()?;
        Ok(rule)
    }

    /// Advances offline metric rules using caller-supplied time.
    pub fn tick_metric_rules(&mut self, site: &str, now: u64) -> Result<(), StorageError> {
        let mut tx = self.client.transaction()?;
        let rows = tx.query(
            "SELECT id,spec,active,last_seen FROM metric_rules WHERE site=$1 ORDER BY id FOR UPDATE",
            &[&site],
        )?;
        for row in rows {
            let rule: MetricRule = serde_json::from_value(row.get(1))?;
            let active: bool = row.get(2);
            let last = from_i64(row.get::<_, i64>(3))?;
            if !rule.enabled || rule.condition != Condition::Offline || active {
                continue;
            }
            advance_offline_rule(
                &mut tx,
                site,
                &rule,
                last,
                now,
                self.metric_destination.as_deref(),
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns metric rule state and recent journal entries for a window.
    pub fn monitoring(
        &mut self,
        site: &str,
        from: u64,
        to: u64,
        device: Option<&str>,
    ) -> Result<Value, StorageError> {
        if from >= to || to > i64::MAX as u64 || device.is_some_and(|d| !valid_metric_id(d)) {
            return Err(StorageError::InvalidTelemetry);
        }
        let rules = self.client.query(
            "SELECT spec,active,last_seen FROM metric_rules WHERE site=$1 ORDER BY id",
            &[&site],
        )?.into_iter().map(|row| {
            let rule: MetricRule = serde_json::from_value(row.get(0))?;
            Ok::<Value, StorageError>(serde_json::json!({"rule":rule,"active":row.get::<_,bool>(1),"last_seen_ms":from_i64(row.get(2))?}))
        }).collect::<Result<Vec<_>,_>>()?;
        let rows = self.client.query(
            "SELECT id,device,at_ms,body,state,attempts,destination FROM metric_journal
             WHERE site=$1 AND at_ms >= $2 AND at_ms < $3 AND ($4::text IS NULL OR device=$4)
             ORDER BY at_ms DESC,id DESC LIMIT 201",
            &[&site, &to_i64(from)?, &to_i64(to)?, &device],
        )?;
        let mut events = Vec::new();
        for row in rows {
            let mut event: Value = row.get(3);
            event["id"] = row.get::<_, i64>(0).into();
            event["device_id"] = row.get::<_, String>(1).into();
            event["received_at_ms"] = row.get::<_, i64>(2).into();
            let state: String = row.get(4);
            let destination: Option<String> = row.get(6);
            event["delivery"] = if state == "pending" && destination != self.metric_destination {
                "paused".into()
            } else {
                state.into()
            };
            event["attempts"] = row.get::<_, i64>(5).into();
            events.push(event);
        }
        let truncated = events.len() > 200;
        events.truncate(200);
        Ok(
            serde_json::json!({"rules":rules,"events":events,"truncated":truncated,"delivery_enabled":self.metric_destination.is_some()}),
        )
    }

    /// Claims one due metric notification for the configured destination.
    pub fn claim_metric(
        &mut self,
        site: &str,
        now: u64,
    ) -> Result<Option<MetricDelivery>, StorageError> {
        let Some(destination) = self.metric_destination.clone() else {
            return Ok(None);
        };
        let mut tx = self.client.transaction()?;
        let row = tx.query_opt(
            "SELECT id,device,at_ms,body,attempts FROM metric_journal
             WHERE site=$1 AND destination=$2 AND state='pending' AND due <= $3
             ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
            &[&site, &destination, &to_i64(now)?],
        )?;
        let Some(row) = row else { return Ok(None) };
        let id: i64 = row.get(0);
        let attempts: i64 = row.get(4);
        if attempts >= 5 {
            tx.query_one(
                "UPDATE metric_journal SET state='failed' WHERE site=$1 AND id=$2 RETURNING 1",
                &[&site, &id],
            )?;
            tx.commit()?;
            return Ok(None);
        }
        tx.query_one(
            "UPDATE metric_journal SET attempts=attempts+1,due=$3 WHERE site=$1 AND id=$2 RETURNING 1",
            &[&site, &id, &to_i64(now.saturating_add(30_000))?],
        )?;
        tx.commit()?;
        let body: Value = row.get(3);
        Ok(Some(MetricDelivery {
            id,
            attempt: attempts + 1,
            body: serde_json::json!({"event":"iota.metric.v1","site_id":site,"device_id":row.get::<_,String>(1),"journal_id":id,"received_at_ms":row.get::<_,i64>(2),"detail":body}),
        }))
    }

    /// Completes a metric delivery only if its current attempt still matches.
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
        let destination = self.metric_destination.as_deref();
        let changed = self.client.execute(
            "UPDATE metric_journal SET state=$4,due=$5 WHERE site=$1 AND id=$2 AND attempts=$3 AND state='pending' AND destination IS NOT DISTINCT FROM $6",
            &[&site, &job.id, &job.attempt, &state, &to_i64(due)?, &destination],
        )?;
        if changed != 1 {
            return Err(StorageError::AlertConflict);
        }
        Ok(())
    }

    /// Returns currently eligible incident handlers for a site.
    pub fn on_call_actors(&mut self, site: &str, now_ms: u64) -> Result<Vec<String>, StorageError> {
        Ok(self
            .accounts(site)?
            .into_iter()
            .filter(|a| eligible(a, now_ms))
            .map(|a| a.actor_id)
            .collect())
    }

    /// Appends an incident assignment with optimistic revision and request idempotency.
    pub fn assign_security_incident(
        &mut self,
        site: &str,
        id: u64,
        change: &AssignmentChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<AssignmentEntry, StorageError> {
        if !valid_actor_id(actor_id)
            || !valid_request_id(&change.request_id)
            || change.expected_revision >= i64::MAX as u64
            || id == 0
            || i64::try_from(id).is_err()
            || change
                .assignee_id
                .as_deref()
                .is_some_and(|v| !valid_actor_id(v))
        {
            return Err(StorageError::InvalidAlertAction);
        }
        let incident = to_i64(id)?;
        let now = to_i64(now_ms)?;
        let mut tx = self.client.transaction()?;
        lock_accounts(&mut tx, site)?;
        if !pg_duty_account(&mut tx, site, actor_id)?
            .is_some_and(|a| a.revision == actor_revision && eligible(&a, now_ms))
        {
            return Err(StorageError::AccountConflict);
        }
        // Serialize with handling and escalation, then read the committed state.
        tx.query_opt(
            "SELECT 1 FROM security_incidents WHERE site_id=$1 AND id=$2 FOR UPDATE",
            &[&site, &incident],
        )?
        .ok_or(StorageError::HealthAlertNotFound)?;
        if let Some(row) = tx.query_opt(
            "SELECT revision,actor_id,assignee_id,recorded_at_ms,request_id,incident_id
             FROM security_incident_assignments WHERE site_id=$1 AND request_id=$2",
            &[&site, &change.request_id],
        )? {
            let receipt = pg_assignment_row(&row)?;
            if row.get::<_, i64>(5) != incident
                || receipt.actor_id != actor_id
                || receipt.revision != change.expected_revision + 1
                || receipt.assignee_id != change.assignee_id
            {
                return Err(StorageError::AlertConflict);
            }
            tx.commit()?;
            return Ok(receipt);
        }
        let current = tx.query_one(
            "SELECT EXISTS(SELECT 1 FROM security_incident_audit
                   WHERE site_id=$1 AND incident_id=$2 AND action='resolve'),
                    coalesce(a.revision,0),a.assignee_id
             FROM security_incidents i LEFT JOIN LATERAL (
                 SELECT revision,assignee_id FROM security_incident_assignments
                 WHERE site_id=i.site_id AND incident_id=i.id ORDER BY revision DESC LIMIT 1
             ) a ON TRUE WHERE i.site_id=$1 AND i.id=$2",
            &[&site, &incident],
        )?;
        let old: Option<String> = current.get(2);
        if current.get::<_, bool>(0)
            || from_i64(current.get(1))? != change.expected_revision
            || old == change.assignee_id
        {
            return Err(StorageError::AlertConflict);
        }
        if let Some(target) = change.assignee_id.as_deref() {
            if !pg_duty_account(&mut tx, site, target)?.is_some_and(|a| eligible(&a, now_ms)) {
                return Err(StorageError::AlertConflict);
            }
        }
        // Missed deadlines belong to the outgoing assignee.
        pg_advance_deadlines(&mut tx, site, now, Some(incident))?;
        let revision = to_i64(change.expected_revision + 1)?;
        let row = tx.query_one(
            "INSERT INTO security_incident_assignments
             (site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id,reason)
             VALUES($1,$2,$3,$4,$5,$6,$7,'manual')
             RETURNING revision,actor_id,assignee_id,recorded_at_ms,request_id",
            &[
                &site,
                &incident,
                &revision,
                &actor_id,
                &change.assignee_id,
                &now,
                &change.request_id,
            ],
        )?;
        let receipt = pg_assignment_row(&row)?;
        pg_record_handover(
            &mut tx,
            site,
            incident,
            revision,
            old.as_deref(),
            receipt.assignee_id.as_deref(),
            now,
        )?;
        tx.commit()?;
        Ok(receipt)
    }

    /// Reads assignment history for one incident.
    pub fn incident_assignments(
        &mut self,
        site: &str,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AssignmentPage, StorageError> {
        let upper = super::incidents::upper_bound(before_revision, limit)?;
        let incident = to_i64(id)?;
        if self
            .client
            .query_opt(
                "SELECT 1 FROM security_incidents WHERE site_id=$1 AND id=$2",
                &[&site, &incident],
            )?
            .is_none()
        {
            return Err(StorageError::HealthAlertNotFound);
        }
        let rows = self.client.query(
            "SELECT revision,actor_id,assignee_id,recorded_at_ms,request_id
             FROM security_incident_assignments WHERE site_id=$1 AND incident_id=$2
               AND revision <= $3 ORDER BY revision DESC LIMIT $4",
            &[&site, &incident, &upper, &(i64::from(limit) + 1)],
        )?;
        let mut items = rows
            .iter()
            .map(pg_assignment_row)
            .collect::<Result<Vec<_>, _>>()?;
        let next = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|x| x.revision)
        } else {
            None
        };
        Ok(AssignmentPage {
            items,
            next_before_revision: next,
        })
    }

    /// Computes incident counts and response-time aggregates for a site window.
    pub fn incident_stats(
        &mut self,
        site: &str,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<IncidentStats, StorageError> {
        if to_ms.is_some_and(|end| end <= from_ms.unwrap_or(0))
            || from_ms
                .into_iter()
                .chain(to_ms)
                .any(|v| i64::try_from(v).is_err())
        {
            return Err(StorageError::InvalidOperationQuery);
        }
        // PostgreSQL GREATEST ignores nulls, so filter unhandled incidents
        // explicitly before computing the average over completed actions.
        let row = self.client.query_one(
            "SELECT count(*),
                count(*) FILTER (WHERE a.action IS NULL),
                count(*) FILTER (WHERE a.action IN ('acknowledge','note')),
                count(*) FILTER (WHERE a.action='resolve'),
                count(*) FILTER (WHERE a.action IS DISTINCT FROM 'resolve' AND d.assignee_id IS NULL),
                count(*) FILTER (WHERE i.escalated_at_ms IS NOT NULL OR
                    (a.action IS NULL AND i.ack_due_at_ms <= $4)),
                count(*) FILTER (WHERE i.resolution_escalated_at_ms IS NOT NULL OR
                    (a.action IS DISTINCT FROM 'resolve' AND i.resolution_due_at_ms <= $4)),
                trunc(avg(GREATEST(0, ack.recorded_at_ms-i.opened_at_ms))
                    FILTER (WHERE ack.revision IS NOT NULL))::bigint,
                trunc(avg(GREATEST(0, a.recorded_at_ms-ack.recorded_at_ms))
                    FILTER (WHERE a.action='resolve'))::bigint
             FROM security_incidents i
             LEFT JOIN security_incident_audit a ON a.site_id=i.site_id AND a.incident_id=i.id
               AND a.revision=(SELECT max(revision) FROM security_incident_audit
                   WHERE site_id=i.site_id AND incident_id=i.id)
             LEFT JOIN security_incident_audit ack ON ack.site_id=i.site_id AND ack.incident_id=i.id
               AND ack.revision=1
             LEFT JOIN security_incident_assignments d ON d.site_id=i.site_id AND d.incident_id=i.id
               AND d.revision=(SELECT max(revision) FROM security_incident_assignments
                   WHERE site_id=i.site_id AND incident_id=i.id)
             WHERE i.site_id=$1 AND i.opened_at_ms >= $2 AND ($3::bigint IS NULL OR i.opened_at_ms < $3)",
            &[&site, &to_i64(from_ms.unwrap_or(0))?, &to_ms.map(to_i64).transpose()?, &to_i64(now_ms)?],
        )?;
        Ok(IncidentStats {
            total: from_i64(row.get(0))?,
            open: from_i64(row.get(1))?,
            acknowledged: from_i64(row.get(2))?,
            resolved: from_i64(row.get(3))?,
            unassigned: from_i64(row.get(4))?,
            ack_overdue: from_i64(row.get(5))?,
            resolution_overdue: from_i64(row.get(6))?,
            avg_ack_ms: row.get::<_, Option<i64>>(7).map(from_i64).transpose()?,
            avg_resolution_ms: row.get::<_, Option<i64>>(8).map(from_i64).transpose()?,
        })
    }

    /// Reads immutable assignment handovers in reverse insertion order.
    pub fn duty_handovers(
        &mut self,
        site: &str,
        before: Option<u64>,
        limit: u16,
    ) -> Result<HandoverPage, StorageError> {
        let upper = super::incidents::upper_bound(before, limit)?;
        let rows = self.client.query(
            "SELECT h.id,a.incident_id,a.revision,a.actor_id,p.assignee_id,a.assignee_id,
                    a.reason,a.schedule_revision,a.shift_start_ms,a.recorded_at_ms,a.request_id
             FROM security_handovers h
             JOIN security_incident_assignments a ON a.site_id=h.site_id
                AND a.incident_id=h.incident_id AND a.revision=h.revision
             LEFT JOIN security_incident_assignments p ON p.site_id=a.site_id
                AND p.incident_id=a.incident_id AND p.revision=a.revision-1
             WHERE h.site_id=$1 AND h.id <= $2 ORDER BY h.id DESC LIMIT $3",
            &[&site, &upper, &(i64::from(limit) + 1)],
        )?;
        let mut items = rows
            .into_iter()
            .map(|r| {
                Ok(Handover {
                    id: from_i64(r.get(0))?,
                    incident_id: from_i64(r.get(1))?,
                    revision: from_i64(r.get(2))?,
                    actor_id: r.get(3),
                    previous_assignee_id: r.get(4),
                    assignee_id: r.get(5),
                    reason: r.get(6),
                    schedule_revision: r.get::<_, Option<i64>>(7).map(from_i64).transpose()?,
                    shift_start_ms: r.get::<_, Option<i64>>(8).map(from_i64).transpose()?,
                    recorded_at_ms: from_i64(r.get(9))?,
                    request_id: r.get(10),
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        let next = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(HandoverPage {
            items,
            next_before_id: next,
        })
    }

    /// Lists private notifications for one actor, including the unread count.
    pub fn personal_notifications(
        &mut self,
        site: &str,
        actor: &str,
        unread: bool,
        before: Option<u64>,
        limit: u16,
    ) -> Result<PersonalNotificationPage, StorageError> {
        if !valid_actor_id(actor) {
            return Err(StorageError::InvalidHealthAlertQuery);
        }
        let upper = super::incidents::upper_bound(before, limit)?;
        let mut tx = self
            .client
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()?;
        let unread_count: i64 = tx
            .query_one(
                "SELECT count(*) FROM security_personal_notifications
             WHERE site_id=$1 AND actor_id=$2 AND read_at_ms IS NULL",
                &[&site, &actor],
            )?
            .get(0);
        let rows = tx.query(
            "SELECT id,incident_id,kind,recorded_at_ms,read_at_ms
             FROM security_personal_notifications
             WHERE site_id=$1 AND actor_id=$2 AND id <= $3
               AND ($4 = FALSE OR read_at_ms IS NULL)
             ORDER BY id DESC LIMIT $5",
            &[&site, &actor, &upper, &unread, &(i64::from(limit) + 1)],
        )?;
        tx.commit()?;
        let mut items = rows
            .into_iter()
            .map(|r| {
                Ok(PersonalNotification {
                    id: from_i64(r.get(0))?,
                    incident_id: from_i64(r.get(1))?,
                    kind: r.get(2),
                    recorded_at_ms: from_i64(r.get(3))?,
                    read_at_ms: r.get::<_, Option<i64>>(4).map(from_i64).transpose()?,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        let next = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(PersonalNotificationPage {
            items,
            next_before_id: next,
            unread_count: from_i64(unread_count)?,
        })
    }

    /// Marks one private notification as read, preserving the first timestamp.
    pub fn read_personal_notification(
        &mut self,
        site: &str,
        actor: &str,
        id: u64,
        now_ms: u64,
    ) -> Result<PersonalNotification, StorageError> {
        if !valid_actor_id(actor) || id == 0 || i64::try_from(id).is_err() {
            return Err(StorageError::InvalidAlertAction);
        }
        let mut tx = self.client.transaction()?;
        let row = tx
            .query_opt(
                "SELECT id,incident_id,kind,recorded_at_ms,read_at_ms
             FROM security_personal_notifications
             WHERE site_id=$1 AND actor_id=$2 AND id=$3 FOR UPDATE",
                &[&site, &actor, &to_i64(id)?],
            )?
            .ok_or(StorageError::HealthAlertNotFound)?;
        let mut item = PersonalNotification {
            id: from_i64(row.get(0))?,
            incident_id: from_i64(row.get(1))?,
            kind: row.get(2),
            recorded_at_ms: from_i64(row.get(3))?,
            read_at_ms: row.get::<_, Option<i64>>(4).map(from_i64).transpose()?,
        };
        if item.read_at_ms.is_none() {
            let read_at = now_ms.max(item.recorded_at_ms);
            if tx.execute(
                "UPDATE security_personal_notifications SET read_at_ms=$4
                 WHERE site_id=$1 AND actor_id=$2 AND id=$3 AND read_at_ms IS NULL",
                &[&site, &actor, &to_i64(id)?, &to_i64(read_at)?],
            )? != 1
            {
                return Err(StorageError::InvalidOperation);
            }
            item.read_at_ms = Some(read_at);
        }
        tx.commit()?;
        Ok(item)
    }

    /// Lists site security incidents using the current handling and assignment state.
    pub fn security_incidents(
        &mut self,
        site: &str,
        status: Option<AlertStatus>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, StorageError> {
        self.security_incidents_filtered(site, status, None, None, before_id, limit)
    }

    /// Filters incidents by status, severity and escalation state.
    pub fn security_incidents_filtered(
        &mut self,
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

    /// Queries incidents with optional assignment scope.
    pub fn query_incidents(
        &mut self,
        site: &str,
        query: IncidentQuery<'_>,
    ) -> Result<IncidentPage, StorageError> {
        if !(1..=200).contains(&query.limit)
            || query
                .before_id
                .is_some_and(|v| v == 0 || i64::try_from(v).is_err())
        {
            return Err(StorageError::InvalidHealthAlertQuery);
        }
        let status_filter = match query.status {
            None => "",
            Some(AlertStatus::Open) => "AND a.action IS NULL",
            Some(AlertStatus::Acknowledged) => "AND a.action IN ('acknowledge','note')",
            Some(AlertStatus::Resolved) => "AND a.action='resolve'",
        };
        let (unassigned, assignee) = match query.assignment {
            None => (false, None),
            Some(AssignmentFilter::Unassigned) => (true, None),
            Some(AssignmentFilter::AssignedTo(actor)) => (false, Some(actor)),
        };
        let severity = query.severity.map(|value| match value {
            IncidentSeverity::Warning => "warning",
            IncidentSeverity::High => "high",
            IncidentSeverity::Critical => "critical",
        });
        let upper = query.before_id.map(to_i64).transpose()?;
        let rows = self.client.query(
            &format!(
                "SELECT i.id,i.kind,i.reference,i.first_at_ms,i.opened_at_ms,i.last_at_ms,
                    i.occurrences,i.recovered_at_ms,i.severity,i.ack_due_at_ms,i.escalated_at_ms,
                    i.resolution_due_at_ms,i.resolution_escalated_at_ms,
                    a.action,coalesce(a.revision,0),d.assignee_id,coalesce(d.revision,0)
                 FROM security_incidents i
                 LEFT JOIN security_incident_audit a ON a.site_id=i.site_id AND a.incident_id=i.id
                    AND a.revision=(SELECT max(x.revision) FROM security_incident_audit x
                      WHERE x.site_id=i.site_id AND x.incident_id=i.id)
                 LEFT JOIN security_incident_assignments d ON d.site_id=i.site_id AND d.incident_id=i.id
                    AND d.revision=(SELECT max(x.revision) FROM security_incident_assignments x
                      WHERE x.site_id=i.site_id AND x.incident_id=i.id)
                 WHERE i.site_id=$1 AND ($2::bigint IS NULL OR i.id < $2)
                   {status_filter}
                   AND ($3::text IS NULL OR i.severity=$3)
                   AND ($4::boolean IS NULL OR (i.escalated_at_ms IS NOT NULL OR i.resolution_escalated_at_ms IS NOT NULL)=$4)
                   AND ($5::boolean=FALSE OR d.assignee_id IS NULL)
                   AND ($6::text IS NULL OR d.assignee_id=$6)
                 ORDER BY i.id DESC LIMIT $7"
            ),
            &[
                &site,
                &upper,
                &severity,
                &query.escalated,
                &unassigned,
                &assignee,
                &(i64::from(query.limit) + 1),
            ],
        )?;
        let mut items = rows
            .into_iter()
            .map(|row| {
                let action = row.get::<_, Option<String>>(13);
                let status = action
                    .as_deref()
                    .map(decode_alert_action)
                    .transpose()?
                    .map(alert_action_status)
                    .unwrap_or(AlertStatus::Open);
                let severity = match row.get::<_, String>(8).as_str() {
                    "warning" => IncidentSeverity::Warning,
                    "high" => IncidentSeverity::High,
                    "critical" => IncidentSeverity::Critical,
                    _ => return Err(StorageError::InvalidOperation),
                };
                Ok(SecurityIncident {
                    id: from_i64(row.get(0))?,
                    kind: row.get(1),
                    reference: row.get::<_, Option<i64>>(2).map(from_i64).transpose()?,
                    first_at_ms: from_i64(row.get(3))?,
                    opened_at_ms: from_i64(row.get(4))?,
                    last_at_ms: from_i64(row.get(5))?,
                    occurrences: from_i64(row.get(6))?,
                    recovered_at_ms: row.get::<_, Option<i64>>(7).map(from_i64).transpose()?,
                    severity,
                    ack_due_at_ms: from_i64(row.get(9))?,
                    escalated_at_ms: row.get::<_, Option<i64>>(10).map(from_i64).transpose()?,
                    resolution_due_at_ms: row
                        .get::<_, Option<i64>>(11)
                        .map(from_i64)
                        .transpose()?,
                    resolution_escalated_at_ms: row
                        .get::<_, Option<i64>>(12)
                        .map(from_i64)
                        .transpose()?,
                    status,
                    revision: from_i64(row.get(14))?,
                    assignee_id: row.get(15),
                    assignment_revision: from_i64(row.get(16))?,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        let next = if items.len() > usize::from(query.limit) {
            items.pop();
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(IncidentPage {
            items,
            next_before_id: next,
        })
    }

    /// Appends or replays a manual incident handling action.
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
        let mut tx = self.client.transaction()?;
        let incident = to_i64(id)?;
        // Serialize the revision check with a concurrent action or deadline sweep.
        let resolution_secs: i64 = tx.query_opt(
            "SELECT resolution_secs FROM security_incidents WHERE site_id=$1 AND id=$2 FOR UPDATE",
            &[&site, &incident],
        )?.ok_or(StorageError::HealthAlertNotFound)?.try_get(0)?;
        let latest = tx
            .query_opt(
                "SELECT revision,action FROM security_incident_audit WHERE site_id=$1 AND incident_id=$2
                 ORDER BY revision DESC LIMIT 1",
                &[&site, &incident],
            )?;
        let (revision, status) = latest
            .map(|row| {
                let action = decode_alert_action(row.get::<_, String>(1).as_str())?;
                Ok::<(u64, AlertStatus), StorageError>((from_i64(row.get(0))?, action.status()))
            })
            .transpose()?
            .unwrap_or((0, AlertStatus::Open));
        if let Some(row) = tx.query_opt(
            "SELECT incident_id,revision,action,actor_id,recorded_at_ms,request_id,note
             FROM security_incident_audit WHERE site_id=$1 AND request_id=$2",
            &[&site, &change.request_id],
        )? {
            let entry = decode_incident_audit_row(&row)?;
            if from_i64(row.get(0))? != id || !change.matches_entry(&entry, actor_id) {
                return Err(StorageError::AlertConflict);
            }
            tx.commit()?;
            return Ok(entry);
        }
        if !change.permits(revision, status) {
            return Err(StorageError::AlertConflict);
        }
        let now = to_i64(now_ms)?;
        pg_advance_deadlines(&mut tx, site, now, Some(incident))?;
        let scheduled = match change.action {
            AlertAction::Acknowledge => {
                let due = now.saturating_add(resolution_secs.saturating_mul(1000));
                tx.execute(
                    "UPDATE security_incidents SET resolution_due_at_ms=$3, next_escalation_at_ms=$3
                     WHERE site_id=$1 AND id=$2 AND resolution_due_at_ms IS NULL",
                    &[&site, &incident, &due],
                )?
            }
            AlertAction::Resolve => tx.execute(
                "UPDATE security_incidents SET next_escalation_at_ms=NULL WHERE site_id=$1 AND id=$2",
                &[&site, &incident],
            )?,
            AlertAction::Note => 1,
        };
        if scheduled != 1 {
            return Err(StorageError::InvalidOperation);
        }
        let row = tx.query_one(
            "INSERT INTO security_incident_audit(site_id,incident_id,revision,action,actor_id,recorded_at_ms,request_id,note)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8)
             RETURNING incident_id,revision,action,actor_id,recorded_at_ms,request_id,note",
            &[&site, &incident, &to_i64(revision + 1)?, &change.action.as_str(), &actor_id, &now, &change.request_id, &change.note],
        )?;
        let entry = decode_incident_audit_row(&row)?;
        tx.commit()?;
        Ok(entry)
    }

    /// Reads manual incident handling history in reverse revision order.
    pub fn security_incident_audit(
        &mut self,
        site: &str,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, StorageError> {
        let upper = super::incidents::upper_bound(before_revision, limit)?;
        if self
            .client
            .query_opt(
                "SELECT 1 FROM security_incidents WHERE site_id=$1 AND id=$2",
                &[&site, &to_i64(id)?],
            )?
            .is_none()
        {
            return Err(StorageError::HealthAlertNotFound);
        }
        let rows = self.client.query(
            "SELECT incident_id,revision,action,actor_id,recorded_at_ms,request_id,note
             FROM security_incident_audit WHERE site_id=$1 AND incident_id=$2 AND revision <= $3
             ORDER BY revision DESC LIMIT $4",
            &[&site, &to_i64(id)?, &upper, &(i64::from(limit) + 1)],
        )?;
        let mut items = rows
            .into_iter()
            .map(|row| decode_incident_audit_row(&row))
            .collect::<Result<Vec<_>, _>>()?;
        let next = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|item| item.revision)
        } else {
            None
        };
        Ok(AlertAuditPage {
            items,
            next_before_revision: next,
        })
    }

    /// Reads the current duty rotation and the two adjacent shifts.
    pub fn duty_schedule(&mut self, site: &str, now_ms: u64) -> Result<DutySchedule, StorageError> {
        to_i64(now_ms)?;
        let mut tx = self
            .client
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()?;
        let row = tx.query_opt(
            "SELECT revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id
             FROM security_duty_schedules WHERE site_id=$1 ORDER BY revision DESC LIMIT 1",
            &[&site],
        )?;
        let Some(row) = row else {
            tx.commit()?;
            return Ok(DutySchedule {
                revision: 0,
                enabled: false,
                starts_at_ms: 0,
                shift_secs: 28_800,
                members: vec![],
                current: None,
                next: None,
            });
        };
        let plan = pg_duty_schedule_row(&row)?;
        let current = if plan.enabled && now_ms >= plan.starts_at_ms {
            Some(pg_duty_shift(&mut tx, site, &plan, now_ms)?)
        } else {
            None
        };
        let next_at = current.as_ref().map_or(plan.starts_at_ms, |s| s.ends_at_ms);
        let next = if plan.enabled {
            Some(pg_duty_shift(&mut tx, site, &plan, next_at)?)
        } else {
            None
        };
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

    /// Publishes an immutable duty schedule revision with admin authorization and request idempotency.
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
            || (change.enabled && change.members.is_empty())
            || change.members.len() > 64
            || change
                .members
                .iter()
                .enumerate()
                .any(|(i, id)| !valid_actor_id(id) || change.members[..i].contains(id))
        {
            return Err(StorageError::InvalidAlertAction);
        }
        let mut tx = self.client.transaction()?;
        lock_accounts(&mut tx, site)?;
        if !pg_duty_account(&mut tx, site, actor_id)?.is_some_and(|a| {
            a.revision == actor_revision
                && a.active_at(now_ms)
                && a.roles.iter().any(|r| r == "admin")
        }) {
            return Err(StorageError::AccountConflict);
        }
        if let Some(row) = tx.query_opt(
            "SELECT revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id
             FROM security_duty_schedules WHERE site_id=$1 AND request_id=$2",
            &[&site, &change.request_id],
        )? {
            let old = pg_duty_schedule_row(&row)?;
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
        let current: i64 = tx
            .query_one(
                "SELECT coalesce(max(revision),0) FROM security_duty_schedules WHERE site_id=$1",
                &[&site],
            )?
            .get(0);
        if from_i64(current)? != change.expected_revision {
            return Err(StorageError::AlertConflict);
        }
        for id in &change.members {
            if !pg_duty_account(&mut tx, site, id)?
                .is_some_and(|a| !change.enabled || eligible(&a, now_ms))
            {
                return Err(StorageError::AlertConflict);
            }
        }
        let revision = to_i64(change.expected_revision + 1)?;
        let members = serde_json::to_value(&change.members)?;
        let row = tx.query_one(
            "INSERT INTO security_duty_schedules
                (site_id,revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
             RETURNING revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id",
            &[&site, &revision, &actor_id, &to_i64(now_ms)?, &change.enabled,
             &to_i64(change.starts_at_ms)?, &to_i64(change.shift_secs)?, &members, &change.request_id],
        )?;
        let out = pg_duty_schedule_row(&row)?;
        pg_apply_rotation(&mut tx, site, &out, now_ms)?;
        tx.commit()?;
        Ok(out)
    }

    /// Reads immutable duty schedule revisions in reverse order.
    pub fn duty_schedule_history(
        &mut self,
        site: &str,
        before: Option<u64>,
        limit: u16,
    ) -> Result<DutySchedulePage, StorageError> {
        let upper = super::incidents::upper_bound(before, limit)?;
        let rows = self.client.query(
            "SELECT revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id
             FROM security_duty_schedules WHERE site_id=$1 AND revision <= $2 ORDER BY revision DESC LIMIT $3",
            &[&site, &upper, &(i64::from(limit) + 1)],
        )?;
        let mut items = rows
            .iter()
            .map(pg_duty_schedule_row)
            .collect::<Result<Vec<_>, _>>()?;
        let next = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|v| v.revision)
        } else {
            None
        };
        Ok(DutySchedulePage {
            items,
            next_before_revision: next,
        })
    }

    /// Returns notification queue, archive health and active escalation policy in one snapshot.
    pub fn security_status(
        &mut self,
        site: &str,
        destination: Option<&str>,
        now_ms: u64,
    ) -> Result<SecurityStatus, StorageError> {
        let now = to_i64(now_ms)?;
        let row = self.client.query_one(
            "WITH jobs AS (
                 SELECT *, destination IS NOT DISTINCT FROM $2
                     AND (incident_id IS NULL OR destination IS NOT DISTINCT FROM
                         (SELECT destination FROM security_escalation_policy WHERE site_id=$1)) AS active
                 FROM http_auth_notifications WHERE site_id=$1
             )
             SELECT count(*),
                 count(*) FILTER (WHERE dead_letter_id IS NULL AND active AND due_at_ms <= $3 AND NOT final_lease),
                 count(*) FILTER (WHERE dead_letter_id IS NULL AND active AND leased AND (due_at_ms > $3 OR final_lease)),
                 count(*) FILTER (WHERE dead_letter_id IS NULL AND active AND due_at_ms > $3 AND NOT leased),
                 count(*) FILTER (WHERE dead_letter_id IS NULL AND NOT active),
                 count(*) FILTER (WHERE dead_letter_id IS NULL AND NOT (final_lease AND due_at_ms <= $3)
                     AND (attempts > 1 OR (attempts = 1 AND (NOT leased OR due_at_ms <= $3)))),
                 min(triggered_at_ms),
                 min(due_at_ms) FILTER (WHERE dead_letter_id IS NULL AND active AND NOT (final_lease AND due_at_ms <= $3)),
                 coalesce(max(attempts),0), count(dead_letter_id)
             FROM jobs",
            &[&site, &destination, &now],
        )?;
        let queue = NotificationQueue {
            total: from_i64(row.get(0))?,
            due: from_i64(row.get(1))?,
            in_flight: from_i64(row.get(2))?,
            waiting: from_i64(row.get(3))?,
            paused: from_i64(row.get(4))?,
            retried: from_i64(row.get(5))?,
            oldest_at_ms: row.get::<_, Option<i64>>(6).map(from_i64).transpose()?,
            next_due_at_ms: row.get::<_, Option<i64>>(7).map(from_i64).transpose()?,
            max_attempts: from_i64(row.get(8))?,
            dead_letters: from_i64(row.get(9))?,
        };
        let archive = self.client.query_opt("SELECT last_success_at_ms,last_failure_at_ms,consecutive_failures FROM security_archive_status WHERE site_id=$1", &[&site])?.map(|r| Ok::<_, StorageError>(ArchiveStatus { last_success_at_ms: r.get::<_, Option<i64>>(0).map(from_i64).transpose()?, last_failure_at_ms: r.get::<_, Option<i64>>(1).map(from_i64).transpose()?, consecutive_failures: from_i64(r.get(2))? })).transpose()?.unwrap_or_default();
        let escalation = self.client.query_opt("SELECT high_ack_secs,warning_ack_secs,resolution_secs,destination IS NOT NULL FROM security_escalation_policy WHERE site_id=$1", &[&site])?.map(|r| Ok::<_, StorageError>(EscalationPolicy { high_ack_secs: from_i64(r.get(0))?, warning_ack_secs: from_i64(r.get(1))?, resolution_secs: from_i64(r.get(2))?, notify: r.get(3) })).transpose()?.unwrap_or_default();
        Ok(SecurityStatus {
            queue,
            archive,
            escalation,
        })
    }

    /// Reads sanitized immutable policy decisions, excluding private fingerprints.
    pub fn policy_audit(
        &mut self,
        site: &str,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<PolicyAuditPage, StorageError> {
        if !(1..=200).contains(&limit)
            || before_id.is_some_and(|n| n == 0 || i64::try_from(n).is_err())
        {
            return Err(StorageError::InvalidOperationQuery);
        }
        let upper = before_id.map(to_i64).transpose()?;
        let rows = self.client.query(
            "SELECT id,recorded_at_ms,source,revision,reason,before_json,after_json,changed_json
             FROM security_policy_audit WHERE site_id=$1 AND ($2::bigint IS NULL OR id < $2)
             ORDER BY id DESC LIMIT $3",
            &[&site, &upper, &(i64::from(limit) + 1)],
        )?;
        let mut items = rows
            .iter()
            .map(read_policy_audit)
            .collect::<Result<Vec<_>, _>>()?;
        let next = if items.len() > usize::from(limit) {
            items.pop();
            items.last().map(|v| v.id)
        } else {
            None
        };
        Ok(PolicyAuditPage {
            items,
            next_before_id: next,
        })
    }

    fn append_event(&mut self, site_id: &str, event: &SiteEvent) -> Result<(), StorageError> {
        let mut transaction = self.client.transaction()?;
        let last: Option<i64> = transaction
            .query_opt(
                "SELECT max(event_id) FROM site_events WHERE site_id = $1",
                &[&site_id],
            )?
            .and_then(|row| row.get(0));
        let expected = match last {
            None => 1,
            Some(value) => from_i64(value)?
                .checked_add(1)
                .ok_or(StorageError::IntegerRange)?,
        };
        if event.event_id != expected {
            return Err(StorageError::EventIdMismatch {
                expected,
                incoming: event.event_id,
            });
        }
        check_fleet_ingest(&mut transaction, site_id, event)?;
        insert_event(&mut transaction, site_id, event)?;
        insert_outbox_if_command(&mut transaction, site_id, event)?;
        mark_outbox_sent_if_ack(&mut transaction, site_id, event)?;
        apply_metric_event(
            &mut transaction,
            site_id,
            event,
            self.metric_destination.as_deref(),
        )?;
        transaction.commit()?;
        Ok(())
    }
}

fn decode_persisted(rows: Vec<Row>) -> Result<PersistedSite, StorageError> {
    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        events.push(SiteEvent {
            event_id: from_i64(row.get(0))?,
            received_at_ms: from_i64(row.get(1))?,
            kind: decode_event_kind(row.get(2))?,
            topic: row.get(3),
            payload: row.get(4),
        });
    }
    Ok(PersistedSite {
        version: super::PERSISTED_SITE_VERSION,
        events,
    })
}

// Called with the rule row locked and known to be inactive. The deadline
// takes precedence over an equally timed heartbeat or a delayed timer.
fn advance_offline_rule(
    tx: &mut Transaction<'_>,
    site: &str,
    rule: &MetricRule,
    last: u64,
    now: u64,
    destination: Option<&str>,
) -> Result<bool, StorageError> {
    let elapsed = now.saturating_sub(last);
    let duration = (rule.threshold * 1000.0) as u64;
    if elapsed < duration {
        return Ok(false);
    }
    let occurred = last + duration;
    tx.query_one(
        "UPDATE metric_rules SET active=TRUE WHERE site=$1 AND id=$2 RETURNING 1",
        &[&site, &rule.id],
    )?;
    insert_metric_journal(
        tx,
        site,
        &rule.device_id,
        now,
        &serde_json::json!({
            "source": "rule", "rule": rule.id, "revision": rule.revision, "point": rule.point,
            "condition": rule.condition, "threshold": rule.threshold, "recovery": rule.recovery,
            "code": "triggered", "severity": rule.severity, "value": elapsed as f64 / 1000.0,
            "event_id": null, "occurred_at_ms": occurred
        }),
        destination,
        occurred < rule.muted_until_ms,
    )?;
    Ok(true)
}

fn apply_metric_event(
    tx: &mut Transaction<'_>,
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
    let device = parse_topic(&event.topic)?.device_id;
    let rows = tx.query(
        "SELECT id,spec,active,last_seen FROM metric_rules WHERE site=$1 AND device=$2 ORDER BY id FOR UPDATE",
        &[&site, &device],
    )?;
    if rows.is_empty() {
        return Ok(());
    }
    let data: Value = serde_json::from_slice(&event.payload)?;
    let at = event.received_at_ms;
    for row in rows {
        let rule_id: String = row.get(0);
        let rule: MetricRule = serde_json::from_value(row.get(1))?;
        if !rule.enabled {
            continue;
        }
        let mut active: bool = row.get(2);
        let last = from_i64(row.get::<_, i64>(3))?;
        if at < last {
            continue;
        }
        let (next, value) = match rule.condition {
            Condition::Offline => {
                if !active {
                    active = advance_offline_rule(tx, site, &rule, last, at, destination)?;
                }
                if data["online"] == false {
                    continue;
                }
                tx.query_one(
                    "UPDATE metric_rules SET last_seen=$3 WHERE site=$1 AND id=$2 RETURNING 1",
                    &[&site, &rule_id, &to_i64(at)?],
                )?;
                (false, 0.0)
            }
            Condition::High | Condition::Low => {
                let Some(value) = numeric(&data["values"][&rule.point]) else {
                    continue;
                };
                let next = if !active {
                    match rule.condition {
                        Condition::High => value >= rule.threshold,
                        Condition::Low => value <= rule.threshold,
                        Condition::Offline => false,
                    }
                } else {
                    match rule.condition {
                        Condition::High => value > rule.recovery,
                        Condition::Low => value < rule.recovery,
                        Condition::Offline => false,
                    }
                };
                (next, value)
            }
        };
        if next == active {
            continue;
        }
        tx.query_one(
            "UPDATE metric_rules SET active=$3 WHERE site=$1 AND id=$2 RETURNING 1",
            &[&site, &rule_id, &next],
        )?;
        insert_metric_journal(
            tx,
            site,
            &rule.device_id,
            at,
            &serde_json::json!({
                "source": "rule", "rule": rule.id, "revision": rule.revision, "point": rule.point,
                "condition": rule.condition, "threshold": rule.threshold, "recovery": rule.recovery,
                "code": if next { "triggered" } else { "recovered" }, "severity": rule.severity,
                "value": value, "event_id": event.event_id, "occurred_at_ms": at
            }),
            destination,
            at < rule.muted_until_ms,
        )?;
    }
    Ok(())
}

fn validate_metric_rule(rule: &MetricRule, now: u64) -> Result<(), StorageError> {
    let valid = match rule.condition {
        Condition::High => valid_metric_id(&rule.point) && rule.recovery < rule.threshold,
        Condition::Low => valid_metric_id(&rule.point) && rule.recovery > rule.threshold,
        Condition::Offline => {
            rule.point.is_empty()
                && rule.recovery == 0.0
                && rule.threshold.fract() == 0.0
                && (5.0..=86400.0).contains(&rule.threshold)
        }
    };
    if !valid
        || !valid_metric_id(&rule.id)
        || !valid_metric_id(&rule.device_id)
        || !rule.threshold.is_finite()
        || !rule.recovery.is_finite()
        || !matches!(rule.severity.as_str(), "warning" | "critical")
        || rule.muted_until_ms > now.saturating_add(31 * 86400000)
    {
        return Err(StorageError::InvalidTelemetry);
    }
    Ok(())
}

fn insert_metric_journal(
    tx: &mut Transaction<'_>,
    site: &str,
    device: &str,
    at_ms: u64,
    body: &Value,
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
    tx.query_one(
        "INSERT INTO metric_journal(site,device,at_ms,body,state,destination,recorded_at)
         VALUES($1,$2,$3,$4,$5,$6,
                to_timestamp(LEAST($3::bigint, 9223372036854775)::double precision / 1000.0))
         RETURNING 1",
        &[&site, &device, &to_i64(at_ms)?, body, &state, &destination],
    )?;
    Ok(())
}

fn pg_account_row(row: &Row) -> Result<AccountRecord, StorageError> {
    pg_account_row_at(row, 0)
}

// Saving the first revision and sealing a discarded identity must also
// serialize when there is no draft row to lock.
fn lock_draft(tx: &mut Transaction<'_>, site: &str, draft: &str) -> Result<(), StorageError> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1 || ':' || $2, 4))",
        &[&site, &draft],
    )?;
    Ok(())
}

fn draft_from_row(
    site_id: &str,
    draft_id: &str,
    row: &Row,
) -> Result<super::DraftRecord, StorageError> {
    let json: Value = row.get(3);
    Ok(super::DraftRecord {
        site_id: site_id.to_owned(),
        draft_id: draft_id.to_owned(),
        flow_id: row.get(0),
        base_revision: from_i64(row.get(1))?,
        draft_revision: from_i64(row.get(2))?,
        draft_json: serde_json::to_string(&json)?,
        owner_id: row.get(4),
        created_at_ms: from_i64(row.get(5))?,
        updated_at_ms: from_i64(row.get(6))?,
    })
}

fn draft_from_row_list(site_id: &str, row: &Row) -> Result<super::DraftRecord, StorageError> {
    let json: Value = row.get(4);
    Ok(super::DraftRecord {
        site_id: site_id.to_owned(),
        draft_id: row.get(0),
        flow_id: row.get(1),
        base_revision: from_i64(row.get(2))?,
        draft_revision: from_i64(row.get(3))?,
        draft_json: serde_json::to_string(&json)?,
        owner_id: row.get(5),
        created_at_ms: from_i64(row.get(6))?,
        updated_at_ms: from_i64(row.get(7))?,
    })
}

fn pg_close_config_expired<C: GenericClient>(
    client: &mut C,
    target: &AgentTarget,
    boot: Option<u64>,
    now: u64,
) -> Result<(), StorageError> {
    let now = to_i64(now)?;
    let boot = boot.map(to_i64).transpose()?;
    client.execute(
        "UPDATE agent_config_jobs
         SET status=CASE WHEN expires_at_ms <= $4 THEN 'timeout' ELSE 'session_changed' END,
             finished_at_ms=LEAST(expires_at_ms,$4)
         WHERE site_id=$1 AND device_id=$2 AND agent_id=$3 AND status='pending'
           AND (expires_at_ms <= $4 OR ($5::bigint IS NOT NULL AND boot_id IS DISTINCT FROM $5))",
        &[
            &target.site_id,
            &target.device_id,
            &target.agent_id,
            &now,
            &boot,
        ],
    )?;
    Ok(())
}

fn pg_config_job<C: GenericClient>(client: &mut C, id: u64) -> Result<ConfigJob, StorageError> {
    let row = client.query_one(
        "SELECT site_id,device_id,agent_id,change_json,expires_at_ms,status,attempts,
                created_at_ms,finished_at_ms,readback
         FROM agent_config_jobs WHERE id=$1",
        &[&to_i64(id)?],
    )?;
    let target = AgentTarget {
        site_id: row.get(0),
        device_id: row.get(1),
        agent_id: row.get(2),
    };
    let request = ConfigRequest {
        target,
        job_id: id,
        expires_at_ms: from_i64(row.get(4))?,
        change: serde_json::from_value(row.get(3))?,
    };
    Ok(ConfigJob {
        request,
        status: row.get(5),
        attempts: from_i64(row.get(6))?,
        created_at_ms: from_i64(row.get(7))?,
        finished_at_ms: row.get::<_, Option<i64>>(8).map(from_i64).transpose()?,
        readback: row
            .get::<_, Option<Value>>(9)
            .map(serde_json::from_value)
            .transpose()?,
    })
}

fn pg_decode_approval(site_id: &str, row: &Row) -> Result<super::ApprovalAuditEntry, StorageError> {
    let device_binding: Value = row.get(8);
    Ok(super::ApprovalAuditEntry {
        site_id: site_id.to_owned(),
        approval_id: row.get(0),
        action: row.get(1),
        flow_id: row.get(2),
        draft_id: row.get(3),
        base_revision: from_i64(row.get(4))?,
        draft_revision: from_i64(row.get(5))?,
        flow_revision: from_i64(row.get(6))?,
        flow_digest: row.get(7),
        device_binding: serde_json::from_value(device_binding)?,
        simulation_input_set_id: row.get(9),
        simulation_report_id: row.get(10),
        policy_version: row.get(11),
        approver_id: row.get(12),
        actor_id: row.get(13),
        occurred_at_ms: from_i64(row.get(14))?,
        expires_at_ms: from_i64(row.get(15))?,
    })
}

fn pg_insert_approval(
    transaction: &mut Transaction<'_>,
    entry: &super::ApprovalAuditEntry,
) -> Result<(), StorageError> {
    transaction.execute(
        "INSERT INTO approval_audit(
             site_id, approval_id, action, flow_id, draft_id, base_revision,
             draft_revision, flow_revision, flow_digest, device_binding_json,
             simulation_input_set_id, simulation_report_id, policy_version,
             approver_id, actor_id, occurred_at_ms, expires_at_ms
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
        &[
            &entry.site_id,
            &entry.approval_id,
            &entry.action,
            &entry.flow_id,
            &entry.draft_id,
            &to_i64(entry.base_revision)?,
            &to_i64(entry.draft_revision)?,
            &to_i64(entry.flow_revision)?,
            &entry.flow_digest,
            &serde_json::to_value(&entry.device_binding)?,
            &entry.simulation_input_set_id,
            &entry.simulation_report_id,
            &entry.policy_version,
            &entry.approver_id,
            &entry.actor_id,
            &to_i64(entry.occurred_at_ms)?,
            &to_i64(entry.expires_at_ms)?,
        ],
    )?;
    Ok(())
}

fn pg_insert_flow_release(
    transaction: &mut Transaction<'_>,
    release: &super::ActiveFlowRecord,
) -> Result<(), StorageError> {
    transaction.execute(
        "INSERT INTO flow_releases(
             site_id, flow_id, revision, draft_id, base_revision, flow_digest,
             approval_id, flow_json, published_at_ms, published_by
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        &[
            &release.site_id,
            &release.flow_id,
            &to_i64(release.revision)?,
            &release.draft_id,
            &to_i64(release.base_revision)?,
            &release.flow_digest,
            &release.approval_id,
            &serde_json::from_str::<Value>(&release.flow_json)?,
            &to_i64(release.published_at_ms)?,
            &release.published_by,
        ],
    )?;
    Ok(())
}

fn pg_account_row_at(row: &Row, offset: usize) -> Result<AccountRecord, StorageError> {
    let roles_json: Value = row.get(offset + 1);
    let roles = serde_json::from_value::<Vec<String>>(roles_json)?;
    let token_hash = row
        .get::<_, Option<Vec<u8>>>(offset + 3)
        .map(|bytes| bytes.try_into().map_err(|_| StorageError::AccountConflict))
        .transpose()?;
    let record = AccountRecord {
        actor_id: row.get(offset),
        roles,
        enabled: row.get(offset + 2),
        token_hash,
        revision: from_i64(row.get(offset + 4))?,
        token_expires_at_ms: row
            .get::<_, Option<i64>>(offset + 5)
            .map(from_i64)
            .transpose()?,
    };
    if !pg_record_valid(&record) {
        return Err(StorageError::AccountConflict);
    }
    Ok(record)
}

fn pg_session_row(row: &Row) -> Result<SessionInfo, StorageError> {
    let (actor, id, created, end) = if row.len() >= 9 {
        (row.get(0), row.get(6), row.get(7), row.get(8))
    } else {
        (row.get(0), row.get(1), row.get(2), row.get(3))
    };
    Ok(SessionInfo {
        id: from_i64(id)?,
        actor_id: actor,
        created_at_ms: from_i64(created)?,
        expires_at_ms: from_i64(end)?,
    })
}

fn pg_usable_admin(record: &AccountRecord) -> bool {
    record.enabled && record.token_hash.is_some() && record.roles.iter().any(|role| role == "admin")
}

fn pg_active_at(record: &AccountRecord, now_ms: u64) -> bool {
    pg_usable_admin(record) && record.token_expires_at_ms.is_some_and(|end| now_ms < end)
}

fn pg_follows(record: &AccountRecord, previous: Option<&AccountRecord>, action: &str) -> bool {
    let Some(old) = previous else {
        return action == "account.create"
            && record.revision == 1
            && record.enabled
            && record.token_hash.is_some();
    };
    if old.revision.checked_add(1) != Some(record.revision) {
        return false;
    }
    if action == "account.roles" {
        return record.enabled == old.enabled
            && record.token_hash == old.token_hash
            && record.token_expires_at_ms == old.token_expires_at_ms;
    }
    if record.roles != old.roles {
        return false;
    }
    match action {
        "account.disable" => old.enabled && !record.enabled,
        "account.enable" => !old.enabled && record.enabled && record.token_hash.is_some(),
        "account.revoke" => {
            old.enabled && record.enabled && old.token_hash.is_some() && record.token_hash.is_none()
        }
        "account.issue" => old.enabled && record.enabled && record.token_hash.is_some(),
        _ => false,
    }
}

// Revision checks and the last-admin invariant span multiple rows, including
// the first account of a site. Acquire the lock before reading the directory.
fn lock_accounts(tx: &mut Transaction<'_>, site: &str) -> Result<(), StorageError> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 6))",
        &[&site],
    )?;
    Ok(())
}

fn pg_accounts_tx<C: postgres::GenericClient>(
    client: &mut C,
    site_id: &str,
) -> Result<Vec<AccountRecord>, StorageError> {
    let rows = client.query(
        "SELECT first.actor_id, a.roles_json, a.enabled, a.token_hash, a.revision, a.expires_at_ms
         FROM account_revisions first JOIN current_http_accounts a
           ON a.site_id=first.site_id AND a.actor_id=first.actor_id
         WHERE first.site_id=$1 AND first.revision=1 ORDER BY first.actor_id",
        &[&site_id],
    )?;
    let accounts = rows
        .iter()
        .map(pg_account_row)
        .collect::<Result<Vec<_>, _>>()?;
    if !accounts.is_empty() && !accounts.iter().any(pg_usable_admin) {
        return Err(StorageError::AccountConflict);
    }
    Ok(accounts)
}

fn pg_append_account<C: postgres::GenericClient>(
    client: &mut C,
    site_id: &str,
    record: &AccountRecord,
    action: &str,
    operator: Option<&str>,
    now_ms: Option<u64>,
) -> Result<(), StorageError> {
    if !pg_record_valid(record) {
        return Err(StorageError::AccountConflict);
    }
    if let (Some(digest), Some(end)) = (record.token_hash, record.token_expires_at_ms) {
        if action != "account.roles" {
            let end_i = to_i64(end)?;
            let occupied: bool = client.query_one(
                "SELECT EXISTS(SELECT 1 FROM account_token_deadlines WHERE site_id=$1 AND token_hash=$2
                         UNION ALL SELECT 1 FROM http_sessions WHERE site_id=$1 AND token_hash=$2)",
                &[&site_id, &&digest[..]],
            )?.get(0);
            if end <= now_ms.unwrap_or(0) || occupied {
                return Err(StorageError::AccountConflict);
            }
            let inserted = client.execute(
                "INSERT INTO account_token_deadlines(site_id,token_hash,expires_at_ms) VALUES($1,$2,$3)",
                &[&site_id, &&digest[..], &end_i],
            )?;
            if inserted != 1 {
                return Err(StorageError::AccountConflict);
            }
        }
    }
    let roles = serde_json::to_value(&record.roles)?;
    let inserted = client.execute(
        "INSERT INTO account_revisions(site_id,actor_id,revision,roles_json,enabled,token_hash,action,operator_id,recorded_at_ms)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        &[
            &site_id,
            &record.actor_id,
            &to_i64(record.revision)?,
            &roles,
            &record.enabled,
            &record.token_hash.map(|hash| hash.to_vec()),
            &action,
            &operator,
            &now_ms.map(to_i64).transpose()?,
        ],
    )?;
    if inserted != 1 {
        return Err(StorageError::AccountConflict);
    }
    Ok(())
}

fn pg_record_valid(record: &AccountRecord) -> bool {
    valid_actor_id(&record.actor_id)
        && record.revision > 0
        && !record.roles.is_empty()
        && record.roles.iter().all(|role| {
            matches!(
                role.as_str(),
                "viewer" | "operator" | "auditor" | "editor" | "approver" | "publisher" | "admin"
            )
        })
        && record
            .roles
            .iter()
            .enumerate()
            .all(|(index, role)| !record.roles[..index].contains(role))
        && (record.enabled || record.token_hash.is_none())
        && (record.token_hash.is_some() == record.token_expires_at_ms.is_some())
}

fn event_kind_str(kind: SiteEventKind) -> &'static str {
    match kind {
        SiteEventKind::Manifest => "manifest",
        SiteEventKind::Availability => "availability",
        SiteEventKind::Report => "report",
        SiteEventKind::Command => "command",
        SiteEventKind::Ack => "ack",
    }
}

// Only live writes consult the current fleet. Replaying an old boundary
// must remain possible after retirement. Lock a registered device until
// commit so retire/reissue cannot race an accepted event.
fn check_fleet_ingest(
    tx: &mut Transaction<'_>,
    site: &str,
    event: &SiteEvent,
) -> Result<(), StorageError> {
    let device = parse_topic(&event.topic)?.device_id;
    if let Some(row) = tx.query_opt(
        "SELECT state FROM fleet_devices WHERE site=$1 AND device=$2 FOR SHARE",
        &[&site, &device],
    )? {
        if row.get::<_, &str>(0) != "active" {
            return Err(StorageError::FleetDenied);
        }
    }
    Ok(())
}

fn insert_event(
    transaction: &mut Transaction<'_>,
    site_id: &str,
    event: &SiteEvent,
) -> Result<(), StorageError> {
    let event_id = to_i64(event.event_id)?;
    let received_at_ms = to_i64(event.received_at_ms)?;
    transaction.execute(
        "INSERT INTO site_events(
             site_id, event_id, received_at_ms, received_at, kind, topic, payload
         ) VALUES ($1, $2, $3, to_timestamp(($3::bigint)::double precision / 1000.0), $4, $5, $6)",
        &[
            &site_id,
            &event_id,
            &received_at_ms,
            &event_kind_str(event.kind),
            &event.topic,
            &event.payload,
        ],
    )?;
    Ok(())
}

fn insert_outbox_if_command(
    transaction: &mut Transaction<'_>,
    site_id: &str,
    event: &SiteEvent,
) -> Result<(), StorageError> {
    if event.kind != SiteEventKind::Command {
        return Ok(());
    }
    let Message::Command(command) = decode(&event.topic, &event.payload)? else {
        return Err(StorageError::Protocol(
            iota_protocol::DecodeError::InvalidTopic(
                "command event did not decode as command".into(),
            ),
        ));
    };
    let event_id = to_i64(event.event_id)?;
    let expires = to_i64(command.expires_at_ms)?;
    transaction.execute(
        "INSERT INTO site_outbox(
             site_id, command_id, event_id, topic, payload, expires_at_ms,
             attempts, state, claimed_at_ms
         ) VALUES ($1, $2, $3, $4, $5, $6, 0, 'pending', NULL)
         ON CONFLICT(site_id, command_id) DO NOTHING",
        &[
            &site_id,
            &command.command_id,
            &event_id,
            &event.topic,
            &event.payload,
            &expires,
        ],
    )?;
    Ok(())
}

fn mark_outbox_sent_if_ack(
    transaction: &mut Transaction<'_>,
    site_id: &str,
    event: &SiteEvent,
) -> Result<(), StorageError> {
    if event.kind != SiteEventKind::Ack {
        return Ok(());
    }
    let Message::Ack(ack) = decode(&event.topic, &event.payload)? else {
        return Err(StorageError::Protocol(
            iota_protocol::DecodeError::InvalidTopic(
                "ack event did not decode as acknowledgement".into(),
            ),
        ));
    };
    transaction.execute(
        "UPDATE site_outbox SET state = 'sent', claimed_at_ms = NULL
         WHERE site_id = $1 AND command_id = $2",
        &[&site_id, &ack.command_id],
    )?;
    Ok(())
}

fn decode_claim_outbox_row(site_id: &str, row: &Row) -> Result<OutboxItem, StorageError> {
    Ok(OutboxItem {
        site_id: site_id.to_owned(),
        command_id: row.get(0),
        event_id: from_i64(row.get(1))?,
        topic: row.get(2),
        payload: row.get(3),
        expires_at_ms: from_i64(row.get(4))?,
        attempts: from_i64(row.get(5))?,
        state: OutboxState::Pending,
    })
}

fn outbox_row(
    site_id: &str,
    row: &Row,
    _fallback: OutboxState,
) -> Result<OutboxItem, StorageError> {
    let state = OutboxState::from_str(row.get::<_, String>(6).as_str())?;
    Ok(OutboxItem {
        site_id: site_id.to_owned(),
        command_id: row.get(0),
        event_id: from_i64(row.get(1))?,
        topic: row.get(2),
        payload: row.get(3),
        expires_at_ms: from_i64(row.get(4))?,
        attempts: from_i64(row.get(5))?,
        state,
    })
}

fn upsert_cursor(
    transaction: &mut Transaction<'_>,
    cursor: &FlowCursor,
) -> Result<(), StorageError> {
    if cursor.site_id.is_empty() || cursor.flow_id.is_empty() || cursor.run_id.is_empty() {
        return Err(StorageError::EmptyCursorIdentity);
    }
    let revision = to_i64(cursor.revision)?;
    let last_event_id = to_i64(cursor.last_event_id)?;
    let changed = transaction.execute(
        "INSERT INTO flow_cursors(site_id, flow_id, revision, run_id, last_event_id, state)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT(site_id, flow_id, revision, run_id) DO UPDATE SET
           last_event_id = EXCLUDED.last_event_id, state = EXCLUDED.state
         WHERE flow_cursors.last_event_id <= EXCLUDED.last_event_id",
        &[
            &cursor.site_id,
            &cursor.flow_id,
            &revision,
            &cursor.run_id,
            &last_event_id,
            &cursor.state.as_str(),
        ],
    )?;
    if changed == 0 {
        let previous = transaction
            .query_one(
                "SELECT last_event_id FROM flow_cursors
                 WHERE site_id = $1 AND flow_id = $2 AND revision = $3 AND run_id = $4",
                &[&cursor.site_id, &cursor.flow_id, &revision, &cursor.run_id],
            )?
            .get(0);
        return Err(StorageError::CursorRegression {
            previous: from_i64(previous)?,
            incoming: cursor.last_event_id,
        });
    }
    Ok(())
}

fn upsert_run(
    transaction: &mut Transaction<'_>,
    record: &FlowRunRecord,
) -> Result<(), StorageError> {
    if record.site_id.is_empty() || record.flow_id.is_empty() || record.run_id.is_empty() {
        return Err(StorageError::EmptyCursorIdentity);
    }
    let revision = to_i64(record.revision)?;
    let last_event_id = to_i64(record.last_event_id)?;
    let path = serde_json::to_value(&record.path)?;
    let commands = serde_json::to_value(&record.command_ids)?;
    let trigger = record.trigger_event_id.map(to_i64).transpose()?;
    let started = to_i64(record.started_at_ms)?;
    let changed = transaction.execute(
        "INSERT INTO flow_runs(
             site_id, flow_id, revision, run_id, state, last_event_id,
             trigger_event_id, started_at_ms, path_json, command_ids_json
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT(site_id, flow_id, revision, run_id) DO UPDATE SET
           state = EXCLUDED.state, last_event_id = EXCLUDED.last_event_id,
           trigger_event_id = COALESCE(flow_runs.trigger_event_id, EXCLUDED.trigger_event_id),
           started_at_ms = LEAST(flow_runs.started_at_ms, EXCLUDED.started_at_ms),
           path_json = EXCLUDED.path_json, command_ids_json = EXCLUDED.command_ids_json
         WHERE flow_runs.last_event_id <= EXCLUDED.last_event_id",
        &[
            &record.site_id,
            &record.flow_id,
            &revision,
            &record.run_id,
            &record.state.as_str(),
            &last_event_id,
            &trigger,
            &started,
            &path,
            &commands,
        ],
    )?;
    if changed == 0 {
        let previous = transaction
            .query_one(
                "SELECT last_event_id FROM flow_runs
                 WHERE site_id = $1 AND flow_id = $2 AND revision = $3 AND run_id = $4",
                &[&record.site_id, &record.flow_id, &revision, &record.run_id],
            )?
            .get(0);
        return Err(StorageError::FlowRunRegression {
            previous: from_i64(previous)?,
            incoming: record.last_event_id,
        });
    }
    Ok(())
}

fn decode_run(
    site_id: &str,
    flow_id: &str,
    revision: i64,
    run_id: &str,
    row: &Row,
) -> Result<FlowRunRecord, StorageError> {
    let path: Value = row.get(4);
    let commands: Value = row.get(5);
    Ok(FlowRunRecord {
        site_id: site_id.to_owned(),
        flow_id: flow_id.to_owned(),
        revision: from_i64(revision)?,
        run_id: run_id.to_owned(),
        state: decode_run_state(row.get(0))?,
        last_event_id: from_i64(row.get(1))?,
        trigger_event_id: row.get::<_, Option<i64>>(2).map(from_i64).transpose()?,
        started_at_ms: from_i64(row.get(3))?,
        path: serde_json::from_value(path)?,
        command_ids: serde_json::from_value(commands)?,
    })
}

fn decode_list_run(site_id: &str, row: &Row) -> Result<FlowRunRecord, StorageError> {
    let path: Value = row.get(7);
    let commands: Value = row.get(8);
    Ok(FlowRunRecord {
        site_id: site_id.to_owned(),
        flow_id: row.get(0),
        revision: from_i64(row.get(1))?,
        run_id: row.get(2),
        state: decode_run_state(row.get(3))?,
        last_event_id: from_i64(row.get(4))?,
        trigger_event_id: row.get::<_, Option<i64>>(5).map(from_i64).transpose()?,
        started_at_ms: from_i64(row.get(6))?,
        path: serde_json::from_value(path)?,
        command_ids: serde_json::from_value(commands)?,
    })
}

fn decode_event_kind(value: String) -> Result<SiteEventKind, StorageError> {
    serde_json::from_str(&format!("\"{value}\"")).map_err(StorageError::from)
}

fn decode_run_state(value: String) -> Result<FlowRunState, StorageError> {
    serde_json::from_str(&format!("\"{value}\"")).map_err(StorageError::from)
}

fn pg_duty_account(
    tx: &mut Transaction<'_>,
    site: &str,
    actor: &str,
) -> Result<Option<AccountRecord>, StorageError> {
    tx.query_opt(
        "SELECT actor_id,roles_json,enabled,token_hash,revision,expires_at_ms
         FROM current_http_accounts WHERE site_id=$1 AND actor_id=$2",
        &[&site, &actor],
    )?
    .as_ref()
    .map(pg_account_row)
    .transpose()
}

fn pg_assignment_row(row: &Row) -> Result<AssignmentEntry, StorageError> {
    Ok(AssignmentEntry {
        revision: from_i64(row.get(0))?,
        actor_id: row.get(1),
        assignee_id: row.get(2),
        recorded_at_ms: from_i64(row.get(3))?,
        request_id: row.get(4),
    })
}

fn pg_record_handover(
    tx: &mut Transaction<'_>,
    site: &str,
    incident: i64,
    revision: i64,
    previous: Option<&str>,
    next: Option<&str>,
    now: i64,
) -> Result<(), StorageError> {
    if tx.execute(
        "INSERT INTO security_handovers(site_id,incident_id,revision) VALUES($1,$2,$3)",
        &[&site, &incident, &revision],
    )? != 1
    {
        return Err(StorageError::InvalidOperation);
    }
    for (actor, kind) in [(previous, "handed_off"), (next, "assigned")] {
        if let Some(actor) = actor {
            if tx.execute(
                "INSERT INTO security_personal_notifications
                 (site_id,actor_id,incident_id,revision,kind,recorded_at_ms)
                 VALUES($1,$2,$3,$4,$5,$6)",
                &[&site, &actor, &incident, &revision, &kind, &now],
            )? != 1
            {
                return Err(StorageError::InvalidOperation);
            }
        }
    }
    Ok(())
}

fn pg_apply_rotation(
    tx: &mut Transaction<'_>,
    site: &str,
    plan: &DutyScheduleEntry,
    now_ms: u64,
) -> Result<u64, StorageError> {
    if !plan.enabled || now_ms < plan.starts_at_ms || now_ms < plan.recorded_at_ms {
        return Ok(0);
    }
    let now = to_i64(now_ms)?;
    let shift = pg_duty_shift(tx, site, plan, now_ms)?;
    let rows = tx.query(
        "SELECT i.id,coalesce(d.revision,0),d.assignee_id,d.schedule_revision,d.shift_start_ms
             FROM security_incidents i
             LEFT JOIN security_incident_assignments d
               ON d.site_id=i.site_id AND d.incident_id=i.id
              AND d.revision=(SELECT max(revision) FROM security_incident_assignments
                              WHERE site_id=i.site_id AND incident_id=i.id)
             WHERE i.site_id=$1 AND i.opened_at_ms <= $2
               AND (d.revision IS NULL OR (d.reason <> 'manual' AND d.recorded_at_ms <= $2))
               AND d.assignee_id IS DISTINCT FROM $3
               AND NOT EXISTS(
                   SELECT 1 FROM security_incident_audit a
                    WHERE a.site_id=i.site_id AND a.incident_id=i.id AND a.action='resolve')
             ORDER BY i.id LIMIT 200 FOR UPDATE OF i",
        &[&site, &now, &shift.assignee_id],
    )?;
    if rows.is_empty() {
        return Ok(0);
    }
    // Row locks may have waited for a concurrent resolution. Recheck the
    // audit under a fresh statement snapshot before assigning pending work.
    let schedule_revision = to_i64(plan.revision)?;
    let shift_start = to_i64(shift.starts_at_ms)?;
    let mut changed = 0_u64;
    for row in rows {
        let incident_id: i64 = row.get(0);
        if tx
            .query_opt(
                "SELECT 1 FROM security_incident_audit
                 WHERE site_id=$1 AND incident_id=$2 AND action='resolve'",
                &[&site, &incident_id],
            )?
            .is_some()
        {
            continue;
        }
        pg_advance_deadlines(tx, site, now, Some(incident_id))?;
        let revision: u64 = from_i64(row.get::<_, i64>(1))?;
        let previous: Option<String> = row.get(2);
        let old_schedule: Option<i64> = row.get(3);
        let old_start: Option<i64> = row.get(4);
        let reason = if revision == 0 {
            "automatic"
        } else if shift.assignee_id.is_none()
            || previous.is_none()
            || (old_schedule == Some(schedule_revision) && old_start == Some(shift_start))
        {
            "unavailable"
        } else {
            "rotation"
        };
        let next_revision = to_i64(revision.checked_add(1).ok_or(StorageError::IntegerRange)?)?;
        let request_id = format!("@rotation/{incident_id}/{next_revision}");
        let inserted = tx.execute(
            "INSERT INTO security_incident_assignments
             (site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id,
              reason,schedule_revision,shift_start_ms)
             VALUES($1,$2,$3,'@rotation',$4,$5,$6,$7,$8,$9)",
            &[
                &site,
                &incident_id,
                &next_revision,
                &shift.assignee_id,
                &now,
                &request_id,
                &reason,
                &schedule_revision,
                &shift_start,
            ],
        )?;
        if inserted != 1 {
            return Err(StorageError::InvalidOperation);
        }
        pg_record_handover(
            tx,
            site,
            incident_id,
            next_revision,
            previous.as_deref(),
            shift.assignee_id.as_deref(),
            now,
        )?;
        changed = changed.checked_add(1).ok_or(StorageError::IntegerRange)?;
    }
    Ok(changed)
}

fn pg_duty_schedule_row(row: &Row) -> Result<DutyScheduleEntry, StorageError> {
    let members: Vec<String> = serde_json::from_value(row.get(6))?;
    let enabled: bool = row.get(3);
    let shift_secs: u64 = from_i64(row.get(5))?;
    let starts_at_ms: u64 = from_i64(row.get(4))?;
    if !valid_actor_id(row.get::<_, String>(1).as_str())
        || !valid_request_id(row.get::<_, String>(7).as_str())
        || (enabled && members.is_empty())
        || members.len() > 64
        || !(60..=604800).contains(&shift_secs)
        || starts_at_ms > 253_402_300_799_999
        || members
            .iter()
            .enumerate()
            .any(|(i, id)| !valid_actor_id(id) || members[..i].contains(id))
    {
        return Err(StorageError::InvalidOperation);
    }
    Ok(DutyScheduleEntry {
        revision: from_i64(row.get(0))?,
        actor_id: row.get(1),
        recorded_at_ms: from_i64(row.get(2))?,
        enabled,
        starts_at_ms,
        shift_secs,
        members,
        request_id: row.get(7),
    })
}

fn pg_duty_shift(
    tx: &mut Transaction<'_>,
    site: &str,
    plan: &DutyScheduleEntry,
    at: u64,
) -> Result<DutyShift, StorageError> {
    if plan.members.is_empty() || at < plan.starts_at_ms {
        return Err(StorageError::InvalidOperation);
    }
    let duration = plan
        .shift_secs
        .checked_mul(1000)
        .ok_or(StorageError::IntegerRange)?;
    let index = (at - plan.starts_at_ms) / duration;
    let start = plan.starts_at_ms + index * duration;
    let offset = (index % plan.members.len() as u64) as usize;
    let mut assignee_id = None;
    for id in plan.members[offset..].iter().chain(&plan.members[..offset]) {
        if pg_duty_account(tx, site, id)?.is_some_and(|a| eligible(&a, at)) {
            assignee_id = Some(id.clone());
            break;
        }
    }
    Ok(DutyShift {
        starts_at_ms: start,
        ends_at_ms: start.saturating_add(duration),
        scheduled_id: plan.members[offset].clone(),
        assignee_id,
    })
}

/// Decode the public policy projection shared by API queries and audit exports.
pub fn read_policy_audit(row: &Row) -> Result<PolicyAuditEntry, StorageError> {
    let reason = row
        .try_get::<_, Option<String>>(4)?
        .map(|value| serde_json::from_value(Value::String(value)))
        .transpose()?;
    Ok(PolicyAuditEntry {
        id: from_i64(row.try_get(0)?)?,
        recorded_at_ms: from_i64(row.try_get(1)?)?,
        source: row.try_get(2)?,
        revision: from_i64(row.try_get(3)?)?,
        outcome: if reason.is_some() {
            "rejected"
        } else {
            "applied"
        }
        .to_owned(),
        reason,
        changed_fields: serde_json::from_value(row.try_get(7)?)?,
        before: row
            .try_get::<_, Option<Value>>(5)?
            .map(serde_json::from_value)
            .transpose()?,
        after: row
            .try_get::<_, Option<Value>>(6)?
            .map(serde_json::from_value)
            .transpose()?,
    })
}

fn alert_action_name(action: AlertAction) -> &'static str {
    match action {
        AlertAction::Acknowledge => "acknowledge",
        AlertAction::Note => "note",
        AlertAction::Resolve => "resolve",
    }
}

fn decode_alert_action(value: &str) -> Result<AlertAction, StorageError> {
    match value {
        "acknowledge" => Ok(AlertAction::Acknowledge),
        "note" => Ok(AlertAction::Note),
        "resolve" => Ok(AlertAction::Resolve),
        _ => Err(StorageError::InvalidAlertAction),
    }
}

fn alert_action_status(action: AlertAction) -> AlertStatus {
    match action {
        AlertAction::Acknowledge | AlertAction::Note => AlertStatus::Acknowledged,
        AlertAction::Resolve => AlertStatus::Resolved,
    }
}

// Lock due incidents in a stable order. All writes use the same frozen
// deadline, severity and duty holder even when an action follows immediately.
fn pg_advance_deadlines(
    tx: &mut Transaction<'_>,
    site: &str,
    now: i64,
    incident: Option<i64>,
) -> Result<u64, StorageError> {
    let row = tx.query_one(
        "WITH due AS MATERIALIZED (
             SELECT i.site_id,i.id,i.opened_at_ms,i.next_escalation_at_ms AS deadline,
                CASE WHEN i.resolution_due_at_ms IS NULL THEN 'ack' ELSE 'resolution' END AS stage,
                CASE WHEN i.resolution_due_at_ms IS NULL AND i.severity='warning'
                    THEN 'high' ELSE 'critical' END AS severity,
                p.destination,a.assignee_id,a.revision
             FROM security_incidents i
             LEFT JOIN security_escalation_policy p ON p.site_id=i.site_id
               AND p.enabled_at_ms<=i.next_escalation_at_ms
             LEFT JOIN LATERAL (
                 SELECT assignee_id,revision FROM security_incident_assignments
                 WHERE site_id=i.site_id AND incident_id=i.id ORDER BY revision DESC LIMIT 1
             ) a ON TRUE
             WHERE i.site_id=$1 AND i.next_escalation_at_ms<=$2 AND ($3::bigint IS NULL OR i.id=$3)
             ORDER BY i.id FOR UPDATE OF i
         ), advanced AS (
             UPDATE security_incidents i SET severity=d.severity,
                escalated_at_ms=CASE WHEN d.stage='ack' THEN d.deadline ELSE i.escalated_at_ms END,
                resolution_escalated_at_ms=i.resolution_due_at_ms,next_escalation_at_ms=NULL
             FROM due d WHERE i.site_id=d.site_id AND i.id=d.id RETURNING 1
         ), events AS (
             INSERT INTO security_escalation_events(site_id,incident_id,stage,deadline_ms,severity)
             SELECT site_id,id,stage,deadline,severity FROM due WHERE destination IS NOT NULL
             RETURNING 1
         ), queued AS (
             INSERT INTO http_auth_notifications
                (site_id,first_at_ms,destination,triggered_at_ms,due_at_ms,incident_id,escalation_stage)
             SELECT site_id,opened_at_ms,destination,deadline,deadline,id,stage
             FROM due WHERE destination IS NOT NULL RETURNING 1
         ), personal AS (
             INSERT INTO security_personal_notifications(site_id,actor_id,incident_id,revision,kind,recorded_at_ms)
             SELECT site_id,assignee_id,id,revision,stage||'_overdue',deadline
             FROM due WHERE assignee_id IS NOT NULL RETURNING 1
         )
         SELECT count(*),count(*)=(SELECT count(*) FROM advanced)
             AND count(destination)=(SELECT count(*) FROM events)
             AND count(destination)=(SELECT count(*) FROM queued)
             AND count(assignee_id)=(SELECT count(*) FROM personal)
         FROM due",
        &[&site, &now, &incident],
    )?;
    // An ignored write must never silently consume a deadline.
    if !row.try_get::<_, bool>(1)? {
        return Err(StorageError::InvalidOperation);
    }
    from_i64(row.try_get(0)?)
}

fn decode_incident_audit_row(row: &Row) -> Result<AlertAuditEntry, StorageError> {
    let action = decode_alert_action(row.get::<_, String>(2).as_str())?;
    Ok(AlertAuditEntry {
        revision: from_i64(row.get(1))?,
        action,
        actor_id: row.get(3),
        recorded_at_ms: from_i64(row.get(4))?,
        request_id: row.get(5),
        note: row.get(6),
        status: action.status(),
    })
}

fn decode_audit_entry_row(row: &Row) -> Result<AlertAuditEntry, StorageError> {
    let action = decode_alert_action(row.get::<_, String>(1).as_str())?;
    Ok(AlertAuditEntry {
        revision: from_i64(row.get(0))?,
        action,
        actor_id: row.get(2),
        recorded_at_ms: from_i64(row.get(3))?,
        request_id: row.get(4),
        note: row.get(5),
        status: alert_action_status(action),
    })
}

fn decode_audit_row(row: &Row) -> Result<AlertAuditEntry, StorageError> {
    let action = decode_alert_action(row.get::<_, String>(4).as_str())?;
    Ok(AlertAuditEntry {
        revision: from_i64(row.get(3))?,
        action,
        actor_id: row.get(5),
        recorded_at_ms: from_i64(row.get(6))?,
        request_id: row.get(7),
        note: row.get(8),
        status: alert_action_status(action),
    })
}

fn require_alert_pg<C: GenericClient>(
    client: &mut C,
    alert: &SiteHealthAlert,
    lock: bool,
) -> Result<(), StorageError> {
    if alert.site_id.trim().is_empty()
        || alert.agent_id.trim().is_empty()
        || alert.code.trim().is_empty()
        || i64::try_from(alert.occurred_at_ms).is_err()
    {
        return Err(StorageError::InvalidAlertAction);
    }
    let occurred = to_i64(alert.occurred_at_ms)?;
    let query = "SELECT 1 FROM site_health_alerts
             WHERE site_id=$1 AND agent_id=$2 AND code=$3 AND occurred_at_ms=$4";
    let locked;
    let query = if lock {
        locked = format!("{query} FOR UPDATE");
        &locked
    } else {
        query
    };
    client
        .query_opt(
            query,
            &[&alert.site_id, &alert.agent_id, &alert.code, &occurred],
        )?
        .ok_or(StorageError::HealthAlertNotFound)?;
    Ok(())
}

fn from_i64(value: i64) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| StorageError::IntegerRange)
}

fn pg_source_key(peer: Option<IpAddr>) -> String {
    peer.map_or_else(|| "unknown".to_owned(), |ip| ip.to_canonical().to_string())
}

fn pg_auth_alert_row(row: &Row) -> Result<AuthAlert, StorageError> {
    let sources: Value = row.get(5);
    Ok(AuthAlert {
        first_at_ms: from_i64(row.get(0))?,
        last_at_ms: from_i64(row.get(1))?,
        failures: from_i64(row.get(2))?,
        window_secs: from_i64(row.get(3))?,
        alert_threshold: from_i64(row.get(4))?,
        sources: serde_json::from_value(sources)?,
        other_failures: from_i64(row.get(6))?,
    })
}

fn valid_history_id(id: &str) -> bool {
    parse_topic(&format!("iota/v1/lab/{id}/report")).is_ok()
}

fn history_numeric(value: &Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_bool().map(f64::from))
}

fn history_mean(old: f64, next: f64, count: u64) -> f64 {
    if old.is_sign_positive() == next.is_sign_positive() {
        old + (next - old) / count as f64
    } else {
        old * ((count - 1) as f64 / count as f64) + next / count as f64
    }
}

fn read_history(client: &mut Client, query: HistoryQuery<'_>) -> Result<History, StorageError> {
    let HistoryQuery {
        site,
        device,
        point,
        from,
        to,
        buckets,
    } = query;
    if !valid_history_id(site)
        || !valid_history_id(device)
        || !valid_history_id(point)
        || from >= to
        || to - from > 31 * 86_400_000
        || !(1..=1440).contains(&buckets)
        || to > i64::MAX as u64
    {
        return Err(StorageError::InvalidTelemetry);
    }
    let mut result = History {
        device_id: device.to_owned(),
        point: point.to_owned(),
        from_ms: from,
        to_ms: to,
        count: 0,
        min: None,
        max: None,
        avg: None,
        first: None,
        last: None,
        series: Vec::new(),
        connections: Vec::new(),
    };
    let prefix = format!("iota/v1/{site}/{device}");
    let availability = format!("{prefix}/availability");
    let report = format!("{prefix}/report");
    let from_bound = to_i64(from)?;
    let to_bound = to_i64(to)?;
    let prior = client.query_opt(
        "SELECT received_at_ms, payload FROM site_events
         WHERE site_id = $1 AND topic = $2 AND received_at_ms < $3
         ORDER BY received_at_ms DESC, event_id DESC LIMIT 1",
        &[&site, &availability, &from_bound],
    )?;
    if let Some(row) = prior {
        let data: Value = serde_json::from_slice(&row.get::<_, Vec<u8>>(1))?;
        result.connections.push(ConnectionState {
            at_ms: from_i64(row.get(0))?,
            online: data["online"]
                .as_bool()
                .ok_or(StorageError::InvalidTelemetry)?,
            boot_id: data["boot_id"]
                .as_u64()
                .ok_or(StorageError::InvalidTelemetry)?,
        });
    }
    let rows = client.query(
        "SELECT received_at_ms, event_id, payload, kind FROM site_events
         WHERE site_id = $1 AND topic IN ($2, $3)
           AND received_at_ms >= $4 AND received_at_ms < $5
         ORDER BY received_at_ms ASC, event_id ASC LIMIT 2000001",
        &[&site, &report, &availability, &from_bound, &to_bound],
    )?;
    let step = (to - from).div_ceil(u64::from(buckets));
    let mut previous = None;
    let mut segment = 0;
    for (seen, row) in rows.into_iter().enumerate() {
        if seen >= 2_000_000 {
            return Err(StorageError::InvalidTelemetry);
        }
        let at_ms = from_i64(row.get(0))?;
        let data: Value = serde_json::from_slice(&row.get::<_, Vec<u8>>(2))?;
        let boot_id = data["boot_id"]
            .as_u64()
            .ok_or(StorageError::InvalidTelemetry)?;
        let kind: String = row.get(3);
        if kind == "availability" {
            let online = data["online"]
                .as_bool()
                .ok_or(StorageError::InvalidTelemetry)?;
            if result
                .connections
                .last()
                .is_none_or(|last| last.online != online || last.boot_id != boot_id)
            {
                if result.connections.len() >= 4096 {
                    return Err(StorageError::InvalidTelemetry);
                }
                result.connections.push(ConnectionState {
                    at_ms,
                    online,
                    boot_id,
                });
                previous = None;
            }
            continue;
        }
        let Some(value) = history_numeric(&data["values"][point]) else {
            previous = None;
            continue;
        };
        let revision = data["revision"]
            .as_u64()
            .ok_or(StorageError::InvalidTelemetry)?;
        let seq = data["seq"].as_u64().ok_or(StorageError::InvalidTelemetry)?;
        if previous != Some((boot_id, revision, seq)) {
            segment += 1;
        }
        previous = Some((boot_id, revision, seq.saturating_add(1)));
        result.count += 1;
        result.first.get_or_insert(value);
        result.last = Some(value);
        result.min = Some(result.min.unwrap_or(value).min(value));
        result.max = Some(result.max.unwrap_or(value).max(value));
        result.avg = Some(history_mean(
            result.avg.unwrap_or(value),
            value,
            result.count,
        ));
        if let Some(bin) = result.series.last_mut().filter(|bin| {
            bin.segment == segment && (bin.at_ms - from) / step == (at_ms - from) / step
        }) {
            bin.count += 1;
            bin.end_ms = at_ms;
            bin.min = bin.min.min(value);
            bin.max = bin.max.max(value);
            bin.avg = history_mean(bin.avg, value, bin.count);
        } else {
            if result.series.len() >= 4096 {
                return Err(StorageError::InvalidTelemetry);
            }
            result.series.push(Bucket {
                at_ms,
                end_ms: at_ms,
                boot_id,
                revision,
                segment,
                min: value,
                max: value,
                avg: value,
                count: 1,
            });
        }
    }
    Ok(result)
}
