//! Site-local account revisions. Authorization uses only the latest revision.
//! Previous digests are retained solely to prevent credential reuse.

use rusqlite::{Connection, Row, Transaction, TransactionBehavior, params};

use super::{SqliteSiteStore, StorageError, to_i64, to_u64};

/// One revision of a site account, including its private credential verifier.
/// Deliberately neither serializable nor printable. Use a separate public projection.
#[derive(Clone, Eq, PartialEq)]
pub struct AccountRecord {
    /// Permanent, case-sensitive identity within a site.
    pub actor_id: String,
    /// Complete role assignment at this revision.
    pub roles: Vec<String>,
    /// Whether this account may be used.
    pub enabled: bool,
    /// Digest of the only accepted bearer token, absent after revocation.
    pub token_hash: Option<[u8; 32]>,
    /// Exclusive UTC deadline for this credential. Old v10 tokens fail closed until upgraded.
    pub token_expires_at_ms: Option<u64>,
    /// Per-account revision, starting at one.
    pub revision: u64,
}

/// Validates a stable identity used for managed accounts and their audit trail.
#[must_use]
pub fn valid_actor_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
}

impl AccountRecord {
    fn is_valid(&self) -> bool {
        valid_actor_id(&self.actor_id)
            && (self.enabled || self.token_hash.is_none())
            && !self.roles.is_empty()
            && self.roles.iter().enumerate().all(|(i, role)| {
                matches!(
                    role.as_str(),
                    "viewer"
                        | "operator"
                        | "auditor"
                        | "editor"
                        | "approver"
                        | "publisher"
                        | "admin"
                ) && !self.roles[..i].contains(role)
            })
    }

    /// A missing deadline, a disabled identity, or the deadline itself denies access.
    pub fn active_at(&self, now_ms: u64) -> bool {
        self.enabled
            && self.token_hash.is_some()
            && self.token_expires_at_ms.is_some_and(|end| now_ms < end)
    }

    fn usable_admin(&self) -> bool {
        self.enabled && self.token_hash.is_some() && self.roles.iter().any(|role| role == "admin")
    }

    fn follows(&self, previous: Option<&Self>, action: &str) -> bool {
        let Some(old) = previous else {
            return action == "account.create"
                && self.revision == 1
                && self.enabled
                && self.token_hash.is_some();
        };
        if old.revision.checked_add(1) != Some(self.revision) {
            return false;
        }
        // A role edit must never reintroduce a revoked credential, or vice versa.
        if action == "account.roles" {
            return self.enabled == old.enabled
                && self.token_hash == old.token_hash
                && self.token_expires_at_ms == old.token_expires_at_ms;
        }
        if self.roles != old.roles {
            return false;
        }
        match action {
            "account.disable" => old.enabled && !self.enabled,
            "account.enable" => !old.enabled && self.enabled && self.token_hash.is_some(),
            "account.revoke" => {
                old.enabled && self.enabled && old.token_hash.is_some() && self.token_hash.is_none()
            }
            "account.issue" => old.enabled && self.enabled && self.token_hash.is_some(),
            _ => false,
        }
    }
}

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    // A missing authority table in an upgraded database is a failure. Recreating
    // it as empty would silently reactivate bootstrap credentials.
    if version < 10 {
        tx.execute_batch(
            "CREATE TABLE account_revisions (
                 site_id TEXT NOT NULL,
                 actor_id TEXT NOT NULL,
                 revision INTEGER NOT NULL CHECK(revision > 0),
                 roles_json TEXT NOT NULL,
                 enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
                 token_hash BLOB CHECK(token_hash IS NULL OR
                     (enabled = 1 AND typeof(token_hash) = 'blob' AND length(token_hash) = 32)),
                 action TEXT NOT NULL CHECK(action IN ('account.bootstrap', 'account.create',
                     'account.roles', 'account.disable', 'account.enable', 'account.revoke', 'account.issue')),
                 operator_id TEXT,
                 recorded_at_ms INTEGER CHECK(recorded_at_ms >= 0),
                 CHECK((action = 'account.bootstrap' AND revision = 1 AND operator_id IS NULL
                        AND recorded_at_ms IS NULL) OR (action != 'account.bootstrap'
                        AND operator_id IS NOT NULL AND recorded_at_ms IS NOT NULL)),
                 PRIMARY KEY(site_id, actor_id, revision)
             ) WITHOUT ROWID;",
        )?;
    }
    // Assign one deadline per digest. A role-only revision cannot refresh it.
    // Only pre-existing v10 credentials get a pending deadline. The first
    // managed startup supplies the configured lifetime, without a storage clock.
    if version < 11 {
        tx.execute_batch(
            "CREATE TABLE account_token_deadlines (
                 site_id TEXT NOT NULL, token_hash BLOB NOT NULL,
                 expires_at_ms INTEGER CHECK(expires_at_ms > 0),
                 PRIMARY KEY(site_id,token_hash)
             ) WITHOUT ROWID;
             INSERT INTO account_token_deadlines(site_id, token_hash)
             SELECT DISTINCT site_id, token_hash FROM account_revisions WHERE token_hash IS NOT NULL;
             CREATE TRIGGER deadline_immutable BEFORE UPDATE ON account_token_deadlines
             WHEN OLD.expires_at_ms IS NOT NULL OR NEW.site_id != OLD.site_id OR NEW.token_hash != OLD.token_hash
             BEGIN SELECT RAISE(ABORT,'immutable deadline'); END;
             CREATE TRIGGER deadline_no_delete BEFORE DELETE ON account_token_deadlines
             BEGIN SELECT RAISE(ABORT,'immutable deadline'); END;
             CREATE VIEW current_http_accounts AS
             SELECT a.site_id, a.actor_id, a.roles_json, a.enabled, a.token_hash, a.revision, d.expires_at_ms
             FROM account_revisions AS a LEFT JOIN account_token_deadlines AS d
             ON d.site_id=a.site_id AND d.token_hash=a.token_hash
             WHERE a.revision=(SELECT MAX(revision) FROM account_revisions
                 WHERE site_id=a.site_id AND actor_id=a.actor_id);"
        )?;
    }
    tx.prepare("SELECT expires_at_ms FROM current_http_accounts LIMIT 0")?;
    tx.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS deadline_no_replace BEFORE INSERT ON account_token_deadlines
         WHEN EXISTS(SELECT 1 FROM account_token_deadlines WHERE site_id=NEW.site_id AND token_hash=NEW.token_hash)
         BEGIN SELECT RAISE(ABORT,'immutable deadline'); END;
         CREATE INDEX IF NOT EXISTS account_identities ON account_revisions(site_id, actor_id)
             WHERE revision=1;
         CREATE INDEX IF NOT EXISTS account_credentials ON account_revisions(site_id, token_hash)
             WHERE token_hash IS NOT NULL;
         CREATE TRIGGER IF NOT EXISTS account_no_update BEFORE UPDATE ON account_revisions
         BEGIN SELECT RAISE(ABORT, 'immutable account revision'); END;
         CREATE TRIGGER IF NOT EXISTS account_no_delete BEFORE DELETE ON account_revisions
         BEGIN SELECT RAISE(ABORT, 'immutable account revision'); END;
         CREATE TRIGGER IF NOT EXISTS account_next_revision BEFORE INSERT ON account_revisions
         WHEN NEW.revision != 1 + COALESCE((SELECT MAX(revision) FROM account_revisions
             WHERE site_id=NEW.site_id AND actor_id=NEW.actor_id), 0)
         BEGIN SELECT RAISE(ABORT, 'conflicting account revision'); END;",
    )?;
    Ok(())
}

pub(super) fn read_record(row: &Row<'_>) -> Result<AccountRecord, StorageError> {
    let record = AccountRecord {
        actor_id: row.get(0)?,
        roles: serde_json::from_str(&row.get::<_, String>(1)?)?,
        enabled: row.get(2)?,
        token_hash: row.get(3)?,
        revision: to_u64(row.get(4)?)?,
        token_expires_at_ms: row.get::<_, Option<i64>>(5)?.map(to_u64).transpose()?,
    };
    if !record.is_valid() {
        return Err(StorageError::AccountConflict);
    }
    Ok(record)
}

fn has_accounts(db: &Connection, site: &str) -> Result<bool, StorageError> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM account_revisions WHERE site_id=?1)",
        [site],
        |row| row.get(0),
    )?)
}

fn current_accounts(db: &Connection, site: &str) -> Result<Vec<AccountRecord>, StorageError> {
    // Enumerate permanent identities using the first-revision index. Each latest
    // revision is a primary-key lookup, independent of the length of the history.
    let mut stmt = db.prepare(
        "SELECT a.actor_id, a.roles_json, a.enabled, a.token_hash, a.revision, a.expires_at_ms
         FROM account_revisions AS first
         JOIN current_http_accounts AS a ON a.site_id=first.site_id AND a.actor_id=first.actor_id
         WHERE first.site_id=?1 AND first.revision=1 ORDER BY first.actor_id",
    )?;
    let mut rows = stmt.query([site])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        records.push(read_record(row)?);
    }
    if !records.is_empty() && !records.iter().any(AccountRecord::usable_admin) {
        return Err(StorageError::AccountConflict);
    }
    Ok(records)
}

fn append(
    tx: &Transaction<'_>,
    site: &str,
    record: &AccountRecord,
    action: &str,
    operator: Option<&str>,
    now_ms: Option<u64>,
) -> Result<(), StorageError> {
    if !record.is_valid() || record.token_hash.is_some() != record.token_expires_at_ms.is_some() {
        return Err(StorageError::AccountConflict);
    }
    if let (Some(digest), Some(end)) = (record.token_hash, record.token_expires_at_ms) {
        if action != "account.roles" {
            if end <= now_ms.unwrap_or(0) || tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM account_token_deadlines WHERE site_id=?1 AND token_hash=?2
                       UNION ALL SELECT 1 FROM http_sessions WHERE site_id=?1 AND token_hash=?2)",
                params![site, digest], |row| row.get::<_, bool>(0),
            )? {
                return Err(StorageError::AccountConflict);
            }
            tx.prepare("INSERT INTO account_token_deadlines(site_id,token_hash,expires_at_ms) VALUES(?1,?2,?3)")?
                .insert(params![site,digest,to_i64(end)?])?;
        }
    }
    tx.prepare(
        "INSERT INTO account_revisions(site_id,actor_id,revision,roles_json,enabled,token_hash,
             action,operator_id,recorded_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    )?
    .insert(params![
        site,
        record.actor_id,
        to_i64(record.revision)?,
        serde_json::to_string(&record.roles)?,
        record.enabled,
        record.token_hash,
        action,
        operator,
        now_ms.map(to_i64).transpose()?
    ])?;
    Ok(())
}

impl SqliteSiteStore {
    /// Checks for a managed directory without loading account data.
    pub fn has_accounts(&self, site_id: &str) -> Result<bool, StorageError> {
        has_accounts(&self.connection, site_id)
    }

    /// Reads the latest committed revision of one identity, even if disabled.
    pub fn account(
        &self,
        site_id: &str,
        actor_id: &str,
    ) -> Result<Option<AccountRecord>, StorageError> {
        let mut stmt = self.connection.prepare(
            "SELECT actor_id,roles_json,enabled,token_hash,revision,expires_at_ms FROM current_http_accounts
             WHERE site_id=?1 AND actor_id=?2",
        )?;
        let mut rows = stmt.query(params![site_id, actor_id])?;
        rows.next()?.map(read_record).transpose()
    }

    /// Resolves a digest using the credential index, then checks its owner's latest
    /// revision in the same SQLite snapshot. A historic match alone is never valid.
    pub fn account_by_token(
        &self,
        site_id: &str,
        digest: &[u8; 32],
    ) -> Result<Option<AccountRecord>, StorageError> {
        let mut stmt = self.connection.prepare(
            "SELECT actor_id,roles_json,enabled,token_hash,revision,expires_at_ms FROM current_http_accounts
             WHERE site_id=?1 AND token_hash=?2 AND enabled=1",
        )?;
        let mut rows = stmt.query(params![site_id, digest])?;
        rows.next()?.map(read_record).transpose()
    }

    /// Reads one consistent snapshot, or an empty list before the site's initial import.
    pub fn accounts(&self, site_id: &str) -> Result<Vec<AccountRecord>, StorageError> {
        current_accounts(&self.connection, site_id)
    }

    /// Imports an entire directory once. Even disabled identities are permanent.
    pub fn initialize_accounts(
        &mut self,
        site_id: &str,
        records: &[AccountRecord],
    ) -> Result<(), StorageError> {
        let mut identities = std::collections::HashSet::new();
        if site_id.trim().is_empty()
            || site_id == "*"
            || !records.iter().any(AccountRecord::usable_admin)
            || records
                .iter()
                .any(|r| r.revision != 1 || !identities.insert(&r.actor_id))
        {
            return Err(StorageError::AccountConflict);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if has_accounts(&tx, site_id)? {
            return Err(StorageError::AccountConflict);
        }
        for record in records {
            append(&tx, site_id, record, "account.bootstrap", None, None)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Checks the authenticated operator and target revisions under the same
    /// write lock as the append. Each commit leaves at least one usable admin.
    pub fn change_account(
        &mut self,
        site_id: &str,
        record: &AccountRecord,
        operator: &str,
        operator_revision: u64,
        action: &str,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let accounts = current_accounts(&tx, site_id)?;
        let previous = accounts.iter().find(|r| r.actor_id == record.actor_id);
        if record.actor_id == operator
            || !accounts.iter().any(|r| {
                r.actor_id == operator
                    && r.revision == operator_revision
                    && r.usable_admin()
                    && r.active_at(now_ms)
            })
            || !record.follows(previous, action)
            || (!record.usable_admin()
                && !accounts.iter().any(|r| {
                    r.actor_id != record.actor_id && r.usable_admin() && r.active_at(now_ms)
                }))
        {
            return Err(StorageError::AccountConflict);
        }
        append(&tx, site_id, record, action, Some(operator), Some(now_ms))?;
        tx.commit()?;
        Ok(())
    }

    /// Initialize only the pending deadlines created by the v10 migration.
    pub fn ensure_token_expiry(&mut self, site: &str, end: u64) -> Result<(), StorageError> {
        self.connection.execute("UPDATE account_token_deadlines SET expires_at_ms=?2 WHERE site_id=?1 AND expires_at_ms IS NULL",
            params![site,to_i64(end)?])?;
        Ok(())
    }

    /// A local operator can only replace an existing enabled admin's credential.
    /// The audit and new verifier commit together, even after all admins expire.
    pub fn recover_admin(
        &mut self,
        site: &str,
        id: &str,
        expected: u64,
        digest: [u8; 32],
        end: u64,
        now: u64,
    ) -> Result<(), StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut admin = current_accounts(&tx, site)?
            .into_iter()
            .find(|a| {
                a.actor_id == id
                    && a.enabled
                    && a.roles.iter().any(|role| role == "admin")
                    && a.revision == expected
            })
            .ok_or(StorageError::AccountConflict)?;
        admin.revision = expected
            .checked_add(1)
            .ok_or(StorageError::AccountConflict)?;
        admin.token_hash = Some(digest);
        admin.token_expires_at_ms = Some(end);
        append(
            &tx,
            site,
            &admin,
            "account.issue",
            Some("@local-recovery"),
            Some(now),
        )?;
        let operation=tx.prepare("INSERT INTO operation_audit(site_id,actor_id,roles_json,action,resource,recorded_at_ms)
            VALUES(?1,'@local-recovery','[]','account.recover','cli/recover-admin',?2)")?.insert(params![site,to_i64(now)?])?;
        tx.prepare("INSERT INTO operation_results(id,status_code,target) VALUES(?1,200,?2)")?
            .insert(params![operation, id])?;
        tx.commit()?;
        Ok(())
    }
}
