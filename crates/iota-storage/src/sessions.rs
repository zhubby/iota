//! Site-scoped browser sessions.
use rusqlite::{Row, Transaction, TransactionBehavior, params};
use serde::Serialize;

use super::{AccountRecord, SqliteSiteStore, StorageError, accounts::read_record, to_i64, to_u64};

/// Public session information. The verifier and parent digest never leave SQLite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionInfo {
    /// Non-secret handle, unique within the database.
    pub id: u64,
    /// Permanent account identifier.
    pub actor_id: String,
    /// Creation time in Unix milliseconds.
    pub created_at_ms: u64,
    /// Exclusive deadline capped by the parent token.
    pub expires_at_ms: u64,
}

pub(super) fn schema(tx: &Transaction<'_>, version: i64) -> Result<(), StorageError> {
    if version < 11 {
        tx.execute_batch(
            "CREATE TABLE http_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id TEXT NOT NULL, actor_id TEXT NOT NULL,
                parent_hash BLOB NOT NULL CHECK(length(parent_hash)=32),
                token_hash BLOB NOT NULL CHECK(length(token_hash)=32),
                created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0),
                expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>created_at_ms),
                revoked_at_ms INTEGER CHECK(revoked_at_ms>=0),
                UNIQUE(site_id,token_hash),
                FOREIGN KEY(site_id,parent_hash) REFERENCES account_token_deadlines(site_id,token_hash)
             );
             CREATE INDEX http_sessions_owner ON http_sessions(site_id,actor_id,expires_at_ms)
                WHERE revoked_at_ms IS NULL;
             CREATE VIEW valid_http_sessions AS
             SELECT a.actor_id,a.roles_json,a.enabled,a.token_hash,a.revision,a.expires_at_ms,
                    s.id,s.created_at_ms,s.expires_at_ms AS session_end,s.site_id,s.token_hash AS verifier
             FROM http_sessions AS s JOIN current_http_accounts AS a
                ON a.site_id=s.site_id AND a.actor_id=s.actor_id AND a.token_hash=s.parent_hash
             WHERE a.enabled=1 AND s.revoked_at_ms IS NULL AND s.expires_at_ms<=a.expires_at_ms;"
        )?;
    }
    tx.prepare("SELECT verifier FROM valid_http_sessions LIMIT 0")?;
    Ok(())
}

fn session(row: &Row<'_>) -> rusqlite::Result<SessionInfo> {
    Ok(SessionInfo {
        id: to_u64(row.get("id")?)?,
        actor_id: row.get("actor_id")?,
        created_at_ms: to_u64(row.get("created_at_ms")?)?,
        expires_at_ms: to_u64(row.get("session_end")?)?,
    })
}

impl SqliteSiteStore {
    /// Exchanges only the current primary credential. Sessions cannot mint other sessions.
    pub fn create_session(
        &mut self,
        site: &str,
        actor: &str,
        parent: &[u8; 32],
        digest: &[u8; 32],
        now: u64,
        end: u64,
    ) -> Result<SessionInfo, StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let valid: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM current_http_accounts WHERE site_id=?1 AND actor_id=?2
             AND enabled=1 AND token_hash=?3 AND expires_at_ms>=?4)
             AND NOT EXISTS(SELECT 1 FROM account_token_deadlines WHERE site_id=?1 AND token_hash=?5
                     UNION ALL SELECT 1 FROM http_sessions WHERE site_id=?1 AND token_hash=?5)",
            params![site, actor, parent, to_i64(end)?, digest],
            |row| row.get(0),
        )?;
        if !valid || end <= now {
            return Err(StorageError::AccountConflict);
        }
        let id = tx.prepare(
            "INSERT INTO http_sessions(site_id,actor_id,parent_hash,token_hash,created_at_ms,expires_at_ms)
             VALUES(?1,?2,?3,?4,?5,?6)")?.insert(params![site,actor,parent,digest,to_i64(now)?,to_i64(end)?])?;
        tx.commit()?;
        Ok(SessionInfo {
            id: to_u64(id)?,
            actor_id: actor.into(),
            created_at_ms: now,
            expires_at_ms: end,
        })
    }

    /// Resolve the session and current grants in the same snapshot.
    pub fn session_by_token(
        &self,
        site: &str,
        digest: &[u8; 32],
        now: u64,
    ) -> Result<Option<(SessionInfo, AccountRecord)>, StorageError> {
        let mut stmt = self.connection.prepare(
            "SELECT actor_id,roles_json,enabled,token_hash,revision,expires_at_ms,id,created_at_ms,session_end
             FROM valid_http_sessions WHERE site_id=?1 AND verifier=?2 AND created_at_ms<=?3 AND session_end>?3")?;
        let mut rows = stmt.query(params![site, digest, to_i64(now)?])?;
        rows.next()?
            .map(|row| Ok((session(row)?, read_record(row)?)))
            .transpose()
    }

    /// Lists active sessions. Only administrators may omit the account filter.
    pub fn sessions(
        &self,
        site: &str,
        owner: Option<&str>,
        now: u64,
    ) -> Result<Vec<SessionInfo>, StorageError> {
        let mut stmt=self.connection.prepare(
            "SELECT actor_id,id,created_at_ms,session_end FROM valid_http_sessions
             WHERE site_id=?1 AND (?2 IS NULL OR actor_id=?2) AND created_at_ms<=?3 AND session_end>?3 ORDER BY id DESC")?;
        Ok(stmt
            .query_map(params![site, owner, to_i64(now)?], session)?
            .collect::<Result<_, _>>()?)
    }

    /// Revokes only a currently valid session, scoped to its owner unless privileged.
    pub fn revoke_session(
        &mut self,
        site: &str,
        id: u64,
        owner: Option<&str>,
        now: u64,
    ) -> Result<bool, StorageError> {
        Ok(self.connection.execute(
            "UPDATE http_sessions SET revoked_at_ms=?4 WHERE id=?1 AND id IN (
                SELECT id FROM valid_http_sessions WHERE id=?1 AND site_id=?2
                AND (?3 IS NULL OR actor_id=?3) AND created_at_ms<=?4 AND session_end>?4)",
            params![to_i64(id)?, site, owner, to_i64(now)?],
        )? == 1)
    }
}
