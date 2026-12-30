use super::*;

/// Approved execution state, persisted independently of the process lifetime.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LiveFlow {
    /// Immutable released graph.
    pub release: ActiveFlowRecord,
    /// No new commands while suspended.
    pub paused: bool,
    /// Ignore triggers up to and including this event.
    pub since_event_id: u64,
    /// Advances on each release, pause or resume.
    pub generation: u64,
    /// Confirmed capabilities at review time.
    pub catalog_digest: String,
}

/// Inputs checked again under the publication write lock.
pub struct ReviewGuard<'a> {
    /// Exact document used for simulation.
    pub draft_json: &'a str,
    /// Approved capability digest.
    pub catalog_digest: &'a str,
    /// Site event high-water mark.
    pub last_event_id: u64,
    /// Confirmations observed by the reviewer.
    pub confirmations: BTreeMap<String, u64>,
    /// Exclusive write reservations for this graph.
    pub writes: &'a [String],
}

pub(super) fn schema(tx: &Transaction<'_>) -> Result<(), StorageError> {
    tx.execute_batch(
        "
    CREATE TABLE IF NOT EXISTS confirmed_devices(
      site_id TEXT NOT NULL, device_id TEXT NOT NULL, revision INTEGER NOT NULL,
      PRIMARY KEY(site_id,device_id));
    CREATE TABLE IF NOT EXISTS live_flows(
      site_id TEXT NOT NULL, flow_id TEXT NOT NULL, revision INTEGER NOT NULL,
      paused INTEGER NOT NULL, since_event_id INTEGER NOT NULL, generation INTEGER NOT NULL,
      catalog_digest TEXT NOT NULL, PRIMARY KEY(site_id,flow_id),
      FOREIGN KEY(site_id,flow_id,revision) REFERENCES flow_releases(site_id,flow_id,revision));
    CREATE TABLE IF NOT EXISTS live_writers(
      site_id TEXT NOT NULL, point TEXT NOT NULL, flow_id TEXT NOT NULL,
      PRIMARY KEY(site_id,point));
    CREATE TABLE IF NOT EXISTS control_audit(
      site_id TEXT NOT NULL, subject TEXT NOT NULL, revision INTEGER NOT NULL,
      action TEXT NOT NULL, actor TEXT NOT NULL, at_ms INTEGER NOT NULL);
    ",
    )?;
    Ok(())
}

fn confirmations(db: &Connection, site: &str) -> Result<BTreeMap<String, u64>, StorageError> {
    let mut q = db.prepare("SELECT device_id,revision FROM confirmed_devices WHERE site_id=?1")?;
    Ok(q.query_map([site], |r| {
        Ok((
            r.get(0)?,
            u64::try_from(r.get::<_, i64>(1)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        ))
    })?
    .collect::<Result<_, _>>()?)
}

fn high_water(db: &Connection, site: &str) -> Result<u64, StorageError> {
    Ok(db.query_row(
        "SELECT coalesce(max(event_id),0) FROM site_events WHERE site_id=?1",
        [site],
        |r| u64::try_from(r.get::<_, i64>(0)?).map_err(|_| rusqlite::Error::InvalidQuery),
    )?)
}

fn cancel_pending(tx: &Transaction<'_>, site: &str, flow: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE site_outbox SET state='failed'
        WHERE site_id=?1 AND state='pending' AND command_id IN
        (SELECT j.value FROM flow_runs r, json_each(r.command_ids_json) j
         WHERE r.site_id=?1 AND r.flow_id=?2 AND substr(r.run_id,1,5)='live-')",
        params![site, flow],
    )?;
    Ok(())
}

pub(super) fn activate(
    tx: &Transaction<'_>,
    release: &ActiveFlowRecord,
    guard: Option<&ReviewGuard<'_>>,
) -> Result<(), StorageError> {
    let site = &release.site_id;
    let flow = &release.flow_id;
    let Some(g) = guard else {
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM live_flows WHERE site_id=?1 AND flow_id=?2)",
            params![site, flow],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(StorageError::PublishedRevisionConflict);
        }
        return Ok(());
    };
    if high_water(tx,site)?!=g.last_event_id || confirmations(tx,site)?!=g.confirmations ||
        !tx.query_row("SELECT EXISTS(SELECT 1 FROM flow_drafts WHERE site_id=?1 AND draft_id=?2 AND draft_json=?3 AND flow_id=?4)",
         params![site,release.draft_id,g.draft_json,flow],|r|r.get::<_,bool>(0))?{
        return Err(StorageError::PublishedRevisionConflict);
    }
    tx.execute(
        "DELETE FROM live_writers WHERE site_id=?1 AND flow_id=?2",
        params![site, flow],
    )?;
    for point in g.writes {
        if tx.execute(
            "INSERT OR IGNORE INTO live_writers VALUES(?1,?2,?3)",
            params![site, point, flow],
        )? != 1
        {
            return Err(StorageError::PublishedRevisionConflict);
        }
    }
    cancel_pending(tx, site, flow)?;
    tx.execute("INSERT INTO live_flows VALUES(?1,?2,?3,0,?4,1,?5)
        ON CONFLICT(site_id,flow_id) DO UPDATE SET revision=excluded.revision,paused=0,
        since_event_id=excluded.since_event_id,generation=generation+1,catalog_digest=excluded.catalog_digest",
        params![site,flow,to_i64(release.revision)?,to_i64(g.last_event_id)?,g.catalog_digest])?;
    Ok(())
}

impl SqliteSiteStore {
    /// Read confirmations for one site.
    pub fn confirmed_devices(&self, site: &str) -> Result<BTreeMap<String, u64>, StorageError> {
        confirmations(&self.connection, site)
    }

    /// Store the operator's confirmation only if the observed projection is current.
    pub fn confirm_device(
        &mut self,
        site: &str,
        device: &str,
        revision: u64,
        actor: &str,
        now: u64,
        last: u64,
    ) -> Result<(), StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if high_water(&tx, site)? != last || actor.trim().is_empty() {
            return Err(StorageError::PublishedRevisionConflict);
        }
        tx.execute("INSERT INTO confirmed_devices VALUES(?1,?2,?3) ON CONFLICT(site_id,device_id) DO UPDATE SET revision=excluded.revision",params![site,device,to_i64(revision)?])?;
        tx.execute(
            "INSERT INTO control_audit VALUES(?1,?2,?3,'confirm',?4,?5)",
            params![site, device, to_i64(revision)?, actor, to_i64(now)?],
        )?;
        Ok(tx.commit()?)
    }

    /// Pause or re-arm one revision without replaying old inputs.
    pub fn set_flow_paused(
        &mut self,
        site: &str,
        flow: &str,
        revision: u64,
        paused: bool,
        actor: &str,
        now: u64,
    ) -> Result<(), StorageError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last = high_water(&tx, site)?;
        let old: Option<bool> = tx
            .query_row(
                "SELECT paused FROM live_flows WHERE site_id=?1 AND flow_id=?2 AND revision=?3",
                params![site, flow, to_i64(revision)?],
                |r| r.get(0),
            )
            .optional()?;
        if old.is_none() || actor.trim().is_empty() {
            return Err(StorageError::PublishedRevisionConflict);
        }
        if old == Some(paused) {
            return Ok(());
        }
        tx.execute("UPDATE live_flows SET paused=?3,since_event_id=?4,generation=generation+1 WHERE site_id=?1 AND flow_id=?2",params![site,flow,paused,to_i64(last)?])?;
        cancel_pending(&tx, site, flow)?;
        tx.execute(
            "INSERT INTO control_audit VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                site,
                flow,
                to_i64(revision)?,
                if paused { "pause" } else { "resume" },
                actor,
                to_i64(now)?
            ],
        )?;
        Ok(tx.commit()?)
    }

    /// Return reviewed releases and their activation boundaries in one snapshot.
    pub fn live_flows(&self, site: &str) -> Result<Vec<LiveFlow>, StorageError> {
        let mut stmt=self.connection.prepare("SELECT r.flow_id,r.revision,r.draft_id,r.base_revision,r.flow_digest,r.approval_id,r.flow_json,r.published_at_ms,r.published_by,l.paused,l.since_event_id,l.generation,l.catalog_digest FROM live_flows l JOIN flow_releases r USING(site_id,flow_id,revision) WHERE l.site_id=?1 ORDER BY l.flow_id")?;
        Ok(stmt
            .query_map([site], |r| {
                Ok(LiveFlow {
                    release: release_row(site, r)?,
                    paused: r.get(9)?,
                    since_event_id: u64::try_from(r.get::<_, i64>(10)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    generation: u64::try_from(r.get::<_, i64>(11)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    catalog_digest: r.get(12)?,
                })
            })?
            .collect::<Result<_, _>>()?)
    }

    /// Historical definition for reconciling commands issued before a replacement.
    pub fn released_flow(
        &self,
        site: &str,
        flow: &str,
        revision: u64,
    ) -> Result<Option<ActiveFlowRecord>, StorageError> {
        Ok(self.connection.query_row("SELECT flow_id,revision,draft_id,base_revision,flow_digest,approval_id,flow_json,published_at_ms,published_by FROM flow_releases WHERE site_id=?1 AND flow_id=?2 AND revision=?3",params![site,flow,to_i64(revision)?],|r|release_row(site,r)).optional()?)
    }
}
fn release_row(site: &str, r: &rusqlite::Row<'_>) -> rusqlite::Result<ActiveFlowRecord> {
    Ok(ActiveFlowRecord {
        site_id: site.into(),
        flow_id: r.get(0)?,
        revision: u64::try_from(r.get::<_, i64>(1)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        draft_id: r.get(2)?,
        base_revision: u64::try_from(r.get::<_, i64>(3)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        flow_digest: r.get(4)?,
        approval_id: r.get(5)?,
        flow_json: r.get(6)?,
        published_at_ms: u64::try_from(r.get::<_, i64>(7)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        published_by: r.get(8)?,
    })
}
