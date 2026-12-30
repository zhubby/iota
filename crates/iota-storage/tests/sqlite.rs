//! SQLite event adapter contract tests.

#[path = "sqlite/accounts.rs"]
mod accounts;
#[path = "sqlite/alert_audit.rs"]
mod alert_audit;
#[path = "sqlite/dead_letters.rs"]
mod dead_letters;
#[path = "sqlite/escalation.rs"]
mod escalation;
#[path = "sqlite/operations.rs"]
mod operations;
#[path = "sqlite/rotation.rs"]
mod rotation;
#[path = "sqlite/security.rs"]
mod security;
#[path = "sqlite/security_ops.rs"]
mod security_ops;

use iota_site::{PersistedSite, SiteError, SiteHub};
use iota_storage::{
    ActiveFlowRecord, ApprovalAuditEntry, FlowCursor, FlowRunPathEntry, FlowRunRecord,
    FlowRunState, SiteHealthAlert, SqliteSiteStore,
};
use rusqlite::Connection;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Barrier},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

const MANIFEST: &str = r#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;

static TEMPORARY_PATH_COUNTER: AtomicU64 = AtomicU64::new(0);

fn manifest_topic() -> &'static str {
    "iota/v1/lab/fan-01/manifest"
}

fn availability_topic() -> &'static str {
    "iota/v1/lab/fan-01/availability"
}

fn report_topic() -> &'static str {
    "iota/v1/lab/fan-01/report"
}

fn command_topic() -> &'static str {
    "iota/v1/lab/fan-01/command"
}

#[test]
fn host_health_alerts_are_durable_and_idempotent() {
    let path = temporary_path();
    let alert = SiteHealthAlert {
        site_id: "lab".into(),
        agent_id: "host-01".into(),
        code: "disk_low".into(),
        occurred_at_ms: 100,
    };
    {
        let mut store = SqliteSiteStore::open(&path).expect("store");
        store.append_health_alert(&alert).expect("alert");
        store.append_health_alert(&alert).expect("duplicate alert");
        assert_eq!(
            store.list_health_alerts("lab").expect("list"),
            vec![alert.clone()]
        );
    }
    let store = SqliteSiteStore::open(&path).expect("reopen");
    assert_eq!(store.list_health_alerts("lab").expect("list"), vec![alert]);
    fs::remove_file(path).expect("cleanup");
}

fn report(seq: u64, power: bool, rpm: u64) -> String {
    format!(
        r#"{{"boot_id":8,"seq":{seq},"revision":1,"sampled_at_ms":1790000000000,"values":{{"power":{power},"rpm":{rpm}}}}}"#
    )
}

fn temporary_path() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let counter = TEMPORARY_PATH_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("iota-storage-{nanos}-{counter}.sqlite"))
}

fn schema_objects(connection: &Connection) -> Vec<(String, String, String, String)> {
    let mut statement = connection
        .prepare(
            "SELECT type, name, tbl_name, COALESCE(sql, '')
             FROM sqlite_master
             WHERE name NOT LIKE 'sqlite_%'
             ORDER BY type, name",
        )
        .expect("schema query");
    statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .expect("schema rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("schema values")
}

#[test]
fn opening_a_legacy_schema_adds_missing_columns_and_advances_version() {
    let path = temporary_path();
    {
        let connection = Connection::open(&path).expect("legacy db");
        connection
            .execute_batch(
                "CREATE TABLE iota_schema(version INTEGER NOT NULL);
                 INSERT INTO iota_schema(version) VALUES (1);
                 CREATE TABLE site_events(
                     site_id TEXT NOT NULL, event_id INTEGER NOT NULL,
                     received_at_ms INTEGER NOT NULL, kind TEXT NOT NULL,
                     topic TEXT NOT NULL, payload BLOB NOT NULL,
                     PRIMARY KEY(site_id, event_id));
                 CREATE TABLE site_outbox(
                     site_id TEXT NOT NULL, command_id TEXT NOT NULL,
                     event_id INTEGER NOT NULL, topic TEXT NOT NULL,
                     payload BLOB NOT NULL, expires_at_ms INTEGER NOT NULL,
                     PRIMARY KEY(site_id, command_id));
                 CREATE TABLE flow_cursors(
                     site_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                     revision INTEGER NOT NULL, run_id TEXT NOT NULL,
                     last_event_id INTEGER NOT NULL, state TEXT NOT NULL,
                     PRIMARY KEY(site_id, flow_id, revision, run_id));
                 CREATE TABLE flow_runs(
                     site_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                     revision INTEGER NOT NULL, run_id TEXT NOT NULL,
                     state TEXT NOT NULL, last_event_id INTEGER NOT NULL,
                     started_at_ms INTEGER NOT NULL,
                     PRIMARY KEY(site_id, flow_id, revision, run_id));
                 CREATE TABLE approval_audit(
                     site_id TEXT NOT NULL, audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                     approval_id TEXT NOT NULL, action TEXT NOT NULL,
                     flow_id TEXT NOT NULL, draft_id TEXT NOT NULL,
                     base_revision INTEGER NOT NULL, draft_revision INTEGER NOT NULL,
                     flow_revision INTEGER NOT NULL, flow_digest TEXT NOT NULL,
                     device_binding_json TEXT NOT NULL,
                     simulation_input_set_id TEXT NOT NULL,
                     simulation_report_id TEXT NOT NULL,
                     policy_version TEXT NOT NULL, approver_id TEXT NOT NULL,
                     occurred_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                     UNIQUE(site_id, approval_id, action));
                 CREATE TABLE approval_consumptions(
                     site_id TEXT NOT NULL, approval_id TEXT NOT NULL,
                     flow_id TEXT NOT NULL, revision INTEGER NOT NULL,
                     consumed_at_ms INTEGER NOT NULL, consumed_by TEXT NOT NULL,
                     PRIMARY KEY(site_id, approval_id));
                 CREATE TABLE flow_drafts(
                     site_id TEXT NOT NULL, draft_id TEXT NOT NULL,
                     flow_id TEXT NOT NULL, base_revision INTEGER NOT NULL,
                     draft_revision INTEGER NOT NULL, draft_json TEXT NOT NULL,
                     PRIMARY KEY(site_id, draft_id));
                 CREATE TABLE draft_discard_audit(
                     site_id TEXT NOT NULL, draft_id TEXT NOT NULL,
                     owner_id TEXT NOT NULL, actor_id TEXT NOT NULL,
                     occurred_at_ms INTEGER NOT NULL,
                     PRIMARY KEY(site_id, draft_id));
                 CREATE TABLE flow_releases(
                     site_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                     revision INTEGER NOT NULL, draft_id TEXT NOT NULL,
                     base_revision INTEGER NOT NULL, flow_digest TEXT NOT NULL,
                     approval_id TEXT NOT NULL, flow_json TEXT NOT NULL,
                     published_at_ms INTEGER NOT NULL, published_by TEXT NOT NULL,
                     PRIMARY KEY(site_id, flow_id, revision),
                     UNIQUE(site_id, approval_id));
                 CREATE TABLE active_flows(
                     site_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                     revision INTEGER NOT NULL, draft_id TEXT NOT NULL,
                     base_revision INTEGER NOT NULL, flow_digest TEXT NOT NULL,
                     approval_id TEXT NOT NULL, flow_json TEXT NOT NULL,
                     published_at_ms INTEGER NOT NULL, published_by TEXT NOT NULL,
                     PRIMARY KEY(site_id, flow_id));",
            )
            .expect("legacy schema");
        connection
            .execute(
                "INSERT INTO site_events(site_id, event_id, received_at_ms, kind, topic, payload)
                 VALUES ('lab', 1, 100, 'report', 'iota/v1/lab/fan-01/report', X'7B7D')",
                [],
            )
            .expect("legacy event");
        connection
            .execute(
                "INSERT INTO site_outbox(site_id, command_id, event_id, topic, payload, expires_at_ms)
                 VALUES ('lab', 'cmd-legacy', 1, 'iota/v1/lab/fan-01/command', X'7B7D', 5000)",
                [],
            )
            .expect("legacy outbox");
        connection
            .execute(
                "INSERT INTO flow_drafts(site_id, draft_id, flow_id, base_revision, draft_revision, draft_json)
                 VALUES ('lab', 'draft-legacy', 'cooling', 0, 1, '{}')",
                [],
            )
            .expect("legacy draft");
    }
    let store = SqliteSiteStore::open(&path).expect("migrate");
    drop(store);
    // A second open must be a no-op migration and retain every legacy row.
    let store = SqliteSiteStore::open(&path).expect("reopen migrated db");
    let connection = Connection::open(&path).expect("inspect");
    let version: i64 = connection
        .query_row("SELECT version FROM iota_schema", [], |row| row.get(0))
        .expect("version");
    assert_eq!(version, iota_storage::SCHEMA_VERSION);
    let event_payload: Vec<u8> = connection
        .query_row(
            "SELECT payload FROM site_events WHERE site_id = 'lab' AND event_id = 1",
            [],
            |row| row.get(0),
        )
        .expect("legacy event retained");
    assert_eq!(event_payload, b"{}".to_vec());
    let outbox: (String, i64, String) = connection
        .query_row(
            "SELECT command_id, expires_at_ms, state FROM site_outbox
             WHERE site_id = 'lab' AND command_id = 'cmd-legacy'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("legacy outbox retained");
    assert_eq!(outbox, ("cmd-legacy".into(), 5_000, "pending".into()));
    let draft: (String, i64, i64) = connection
        .query_row(
            "SELECT draft_json, created_at_ms, updated_at_ms FROM flow_drafts
             WHERE site_id = 'lab' AND draft_id = 'draft-legacy'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("legacy draft retained");
    assert_eq!(draft, ("{}".into(), 0, 0));
    for (table, column) in [
        ("site_outbox", "state"),
        ("site_outbox", "claimed_at_ms"),
        ("flow_runs", "path_json"),
        ("flow_runs", "command_ids_json"),
        ("approval_audit", "actor_id"),
        ("flow_drafts", "owner_id"),
        ("flow_drafts", "updated_at_ms"),
    ] {
        let found: bool = connection
            .query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1)"
                ),
                [column],
                |row| row.get(0),
            )
            .expect("column lookup");
        assert!(found, "missing {table}.{column}");
    }
    drop(store);
    drop(connection);
    fs::remove_file(path).expect("cleanup");
}

#[test]
fn unsupported_schema_versions_are_rejected_without_opening_a_store() {
    for version in [0_i64, iota_storage::SCHEMA_VERSION + 1] {
        let path = temporary_path();
        {
            let connection = Connection::open(&path).expect("schema db");
            connection
                .execute_batch("CREATE TABLE iota_schema(version INTEGER NOT NULL);")
                .expect("schema table");
            connection
                .execute("INSERT INTO iota_schema(version) VALUES (?1)", [version])
                .expect("schema version");
        }
        assert!(
            SqliteSiteStore::open(&path).is_err(),
            "version {version} must fail"
        );
        let connection = Connection::open(&path).expect("inspect rejected db");
        let site_events_exists: bool = connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type = 'table' AND name = 'site_events'
                )",
                [],
                |row| row.get(0),
            )
            .expect("table lookup");
        assert!(
            !site_events_exists,
            "unsupported schema {version} must not create application tables"
        );
        fs::remove_file(path).expect("cleanup");
    }
}

#[test]
fn opening_a_current_schema_repeats_migration_idempotently() {
    let path = temporary_path();
    let first = SqliteSiteStore::open(&path).expect("first open");
    drop(first);
    let second = SqliteSiteStore::open(&path).expect("second open");
    drop(second);
    let connection = Connection::open(&path).expect("inspect");
    let version: i64 = connection
        .query_row("SELECT version FROM iota_schema", [], |row| row.get(0))
        .expect("version");
    assert_eq!(version, iota_storage::SCHEMA_VERSION);
    let duplicate_columns: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('flow_drafts') WHERE name = 'owner_id'",
            [],
            |row| row.get(0),
        )
        .expect("owner column count");
    assert_eq!(duplicate_columns, 1);
    fs::remove_file(path).expect("cleanup");
}

#[test]
fn failed_legacy_migration_rolls_back_added_columns_and_schema_version() {
    let path = temporary_path();
    {
        let connection = Connection::open(&path).expect("legacy db");
        connection
            .execute_batch(
                "CREATE TABLE iota_schema(version INTEGER NOT NULL);
                 INSERT INTO iota_schema(version) VALUES (1);
                 CREATE TABLE site_events(
                     site_id TEXT NOT NULL, event_id INTEGER NOT NULL,
                     received_at_ms INTEGER NOT NULL, kind TEXT NOT NULL,
                     topic TEXT NOT NULL, payload BLOB NOT NULL,
                     PRIMARY KEY(site_id, event_id));
                 CREATE TABLE site_outbox(
                     site_id TEXT NOT NULL, command_id TEXT NOT NULL,
                     event_id INTEGER NOT NULL, topic TEXT NOT NULL,
                     payload BLOB NOT NULL, expires_at_ms INTEGER NOT NULL,
                     PRIMARY KEY(site_id, command_id));
                 CREATE TABLE flow_cursors(
                     site_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                     revision INTEGER NOT NULL, run_id TEXT NOT NULL,
                     last_event_id INTEGER NOT NULL, state TEXT NOT NULL,
                     PRIMARY KEY(site_id, flow_id, revision, run_id));
                 CREATE VIEW flow_runs AS SELECT 1 AS existing;
                 CREATE TABLE approval_audit(
                     site_id TEXT NOT NULL, audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                     approval_id TEXT NOT NULL, action TEXT NOT NULL,
                     flow_id TEXT NOT NULL, draft_id TEXT NOT NULL,
                     base_revision INTEGER NOT NULL, draft_revision INTEGER NOT NULL,
                     flow_revision INTEGER NOT NULL, flow_digest TEXT NOT NULL,
                     device_binding_json TEXT NOT NULL,
                     simulation_input_set_id TEXT NOT NULL,
                     simulation_report_id TEXT NOT NULL,
                     policy_version TEXT NOT NULL, approver_id TEXT NOT NULL,
                     occurred_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                     UNIQUE(site_id, approval_id, action));
                 CREATE TABLE approval_consumptions(
                     site_id TEXT NOT NULL, approval_id TEXT NOT NULL,
                     flow_id TEXT NOT NULL, revision INTEGER NOT NULL,
                     consumed_at_ms INTEGER NOT NULL, consumed_by TEXT NOT NULL,
                     PRIMARY KEY(site_id, approval_id));
                 CREATE TABLE flow_drafts(
                     site_id TEXT NOT NULL, draft_id TEXT NOT NULL,
                     flow_id TEXT NOT NULL, base_revision INTEGER NOT NULL,
                     draft_revision INTEGER NOT NULL, draft_json TEXT NOT NULL,
                     PRIMARY KEY(site_id, draft_id));
                 CREATE TABLE draft_discard_audit(
                     site_id TEXT NOT NULL, draft_id TEXT NOT NULL,
                     owner_id TEXT NOT NULL, actor_id TEXT NOT NULL,
                     occurred_at_ms INTEGER NOT NULL,
                     PRIMARY KEY(site_id, draft_id));
                 CREATE TABLE flow_releases(
                     site_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                     revision INTEGER NOT NULL, draft_id TEXT NOT NULL,
                     base_revision INTEGER NOT NULL, flow_digest TEXT NOT NULL,
                     approval_id TEXT NOT NULL, flow_json TEXT NOT NULL,
                     published_at_ms INTEGER NOT NULL, published_by TEXT NOT NULL,
                     PRIMARY KEY(site_id, flow_id, revision),
                     UNIQUE(site_id, approval_id));
                 CREATE TABLE active_flows(
                     site_id TEXT NOT NULL, flow_id TEXT NOT NULL,
                     revision INTEGER NOT NULL, draft_id TEXT NOT NULL,
                     base_revision INTEGER NOT NULL, flow_digest TEXT NOT NULL,
                     approval_id TEXT NOT NULL, flow_json TEXT NOT NULL,
                     published_at_ms INTEGER NOT NULL, published_by TEXT NOT NULL,
                     PRIMARY KEY(site_id, flow_id));
                 INSERT INTO site_events(
                     site_id, event_id, received_at_ms, kind, topic, payload
                 ) VALUES (
                     'lab', 7, 123, 'report', 'iota/v1/lab/fan-01/report', X'7B7D'
                 );
                 ",
            )
            .expect("legacy schema");
    }

    let before = Connection::open(&path).expect("inspect before migration");
    let schema_before = schema_objects(&before);
    let event_before: i64 = before
        .query_row(
            "SELECT event_id FROM site_events WHERE site_id = 'lab'",
            [],
            |row| row.get(0),
        )
        .expect("event before migration");
    drop(before);

    assert!(SqliteSiteStore::open(&path).is_err());
    let connection = Connection::open(&path).expect("inspect rollback");
    assert_eq!(schema_objects(&connection), schema_before);
    let version: i64 = connection
        .query_row("SELECT version FROM iota_schema", [], |row| row.get(0))
        .expect("schema version");
    assert_eq!(version, 1);
    let owner_column_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('flow_drafts') WHERE name = 'owner_id'",
            [],
            |row| row.get(0),
        )
        .expect("owner column count");
    assert_eq!(owner_column_count, 0);
    let event_after: i64 = connection
        .query_row(
            "SELECT event_id FROM site_events WHERE site_id = 'lab'",
            [],
            |row| row.get(0),
        )
        .expect("event after migration");
    assert_eq!(event_after, event_before);
    fs::remove_file(path).expect("cleanup");
}

#[test]
fn committed_events_survive_store_reopen_and_restore_projection() {
    let path = temporary_path();
    {
        let mut store = SqliteSiteStore::open(&path).expect("open");
        let mut hub = SiteHub::new();
        store
            .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
            .expect("manifest");
        store
            .ingest(
                "lab",
                &mut hub,
                110,
                availability_topic(),
                br#"{"boot_id":8,"online":true}"#,
            )
            .expect("availability");
        store
            .ingest(
                "lab",
                &mut hub,
                120,
                report_topic(),
                report(1, false, 0).as_bytes(),
            )
            .expect("report");
        assert_eq!(hub.snapshot().last_event_id, 3);
        assert!(store.contains_site("lab").expect("contains"));
    }
    let store = SqliteSiteStore::open(&path).expect("reopen");
    let restored = store.load("lab").expect("load");
    assert_eq!(restored.snapshot().last_event_id, 3);
    assert_eq!(restored.snapshot().devices[0].last_seq, Some(1));
    fs::remove_file(path).expect("cleanup");
}

#[test]
fn drafts_and_approval_audits_survive_reopen_and_idempotent_replay() {
    let path = temporary_path();
    let draft = iota_storage::DraftRecord {
        site_id: "lab".into(),
        draft_id: "draft-restart".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: "{\"draft\":true}".into(),
        owner_id: "operator-1".into(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    let approved = approval_entry("approved");
    let mut revoked = approval_entry("revoked");
    revoked.actor_id = "revoker".into();
    revoked.occurred_at_ms = 2_000;
    {
        let mut store = SqliteSiteStore::open(&path).expect("open");
        store.save_draft(&draft).expect("save draft");
        store.save_draft(&draft).expect("replay draft");
        let mut changed_draft = draft.clone();
        changed_draft.draft_json = "{\"draft\":false}".into();
        assert!(matches!(
            store.save_draft(&changed_draft),
            Err(iota_storage::StorageError::DraftRevisionConflict {
                expected: 2,
                actual: 1
            })
        ));
        store.append_approval_audit(&approved).expect("approval");
        store
            .append_approval_audit(&approved)
            .expect("replay approval");
        store.revoke_approval(&approved, &revoked).expect("revoke");
        assert_eq!(
            store
                .list_drafts("lab", "operator-1")
                .expect("drafts")
                .len(),
            1
        );
        assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 2);
    }
    {
        let mut store = SqliteSiteStore::open(&path).expect("reopen");
        assert_eq!(
            store
                .load_draft("lab", "draft-restart", "operator-1")
                .expect("load"),
            Some(draft.clone())
        );
        assert_eq!(
            store.list_approval_audit("lab").expect("audit"),
            vec![approved.clone(), revoked.clone()]
        );
        assert!(matches!(
            store.revoke_approval(&approved, &revoked),
            Err(iota_storage::StorageError::ApprovalRevoked(id)) if id == "approval-1"
        ));
        assert!(matches!(
            store.publish_approved_flow(&approved, &release(), &approval_entry("published")),
            Err(iota_storage::StorageError::ApprovalRevoked(id)) if id == "approval-1"
        ));
        let mut changed = approved.clone();
        changed.actor_id = "other-actor".into();
        assert!(matches!(
            store.append_approval_audit(&changed),
            Err(iota_storage::StorageError::ApprovalAuditConflict(id)) if id == "approval-1"
        ));
    }
    fs::remove_file(path).expect("cleanup");
}

#[test]
fn concurrent_draft_updates_have_one_winner_and_one_revision_conflict() {
    let path = temporary_path();
    let draft = iota_storage::DraftRecord {
        site_id: "lab".into(),
        draft_id: "draft-concurrent".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: "{\"version\":1}".into(),
        owner_id: "operator-1".into(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    {
        let mut seed = SqliteSiteStore::open(&path).expect("seed open");
        seed.save_draft(&draft).expect("seed draft");
    }

    let left = SqliteSiteStore::open(&path).expect("left open");
    let right = SqliteSiteStore::open(&path).expect("right open");
    let barrier = Arc::new(Barrier::new(3));
    let left_barrier = Arc::clone(&barrier);
    let right_barrier = Arc::clone(&barrier);
    let left_draft = iota_storage::DraftRecord {
        draft_revision: 2,
        draft_json: "{\"version\":2,\"winner\":\"left\"}".into(),
        updated_at_ms: 1_100,
        ..draft.clone()
    };
    let right_draft = iota_storage::DraftRecord {
        draft_revision: 2,
        draft_json: "{\"version\":2,\"winner\":\"right\"}".into(),
        updated_at_ms: 1_101,
        ..draft
    };
    let left_handle = thread::spawn(move || {
        let mut store = left;
        left_barrier.wait();
        store.save_draft(&left_draft)
    });
    let right_handle = thread::spawn(move || {
        let mut store = right;
        right_barrier.wait();
        store.save_draft(&right_draft)
    });
    barrier.wait();
    let left_result = left_handle.join().expect("left thread");
    let right_result = right_handle.join().expect("right thread");
    let successes = usize::from(left_result.is_ok()) + usize::from(right_result.is_ok());
    assert_eq!(successes, 1);
    let conflict = if left_result.is_err() {
        left_result
    } else {
        right_result
    };
    assert!(matches!(
        conflict,
        Err(iota_storage::StorageError::DraftRevisionConflict {
            expected: 3,
            actual: 2
        })
    ));

    let store = SqliteSiteStore::open(&path).expect("reopen");
    let saved = store
        .load_draft("lab", "draft-concurrent", "operator-1")
        .expect("load")
        .expect("saved");
    assert_eq!(saved.draft_revision, 2);
    assert!(saved.draft_json.contains("winner"));
    fs::remove_file(path).expect("cleanup");
}

#[test]
fn discarded_draft_is_recovered_as_a_durable_conflict_after_reopen() {
    let path = temporary_path();
    let draft = iota_storage::DraftRecord {
        site_id: "lab".into(),
        draft_id: "draft-discard-restart".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: "{\"draft\":true}".into(),
        owner_id: "operator-1".into(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    {
        let mut store = SqliteSiteStore::open(&path).expect("open");
        store.save_draft(&draft).expect("save");
        store
            .discard_draft("lab", &draft.draft_id, "operator-1", "operator-1", 1_100)
            .expect("discard");
        assert!(matches!(
            store.discard_draft("lab", &draft.draft_id, "operator-1", "operator-1", 1_200),
            Err(iota_storage::StorageError::DraftDiscarded(id)) if id == draft.draft_id
        ));
        assert_eq!(
            store
                .draft_discard_audit("lab", &draft.draft_id)
                .expect("audit")
                .expect("discard audit")
                .occurred_at_ms,
            1_100
        );
    }
    {
        let mut store = SqliteSiteStore::open(&path).expect("reopen");
        assert!(
            store
                .load_draft("lab", &draft.draft_id, "operator-1")
                .expect("load")
                .is_none()
        );
        assert!(matches!(
            store.discard_draft("lab", &draft.draft_id, "operator-1", "operator-1", 1_300),
            Err(iota_storage::StorageError::DraftDiscarded(id)) if id == draft.draft_id
        ));
        assert_eq!(
            store
                .draft_discard_audit("lab", &draft.draft_id)
                .expect("audit")
                .expect("discard audit")
                .actor_id,
            "operator-1"
        );
        assert!(matches!(
            store.save_draft(&draft),
            Err(iota_storage::StorageError::DraftDiscarded(id)) if id == draft.draft_id
        ));
    }
    fs::remove_file(path).expect("cleanup");
}

#[test]
fn rejected_domain_input_does_not_append_a_row() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    let before = store.persisted("lab").expect("before");
    let result = store.ingest(
        "lab",
        &mut hub,
        110,
        report_topic(),
        report(1, false, 0).as_bytes(),
    );
    assert!(matches!(
        result,
        Err(iota_storage::StorageError::Site(SiteError::Registry(_)))
    ));
    assert_eq!(store.persisted("lab").expect("after"), before);
    assert_eq!(hub.events().len(), 1);
}

#[test]
fn replace_validates_before_deleting_existing_rows() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    let original = store.persisted("lab").expect("original");
    let invalid = PersistedSite {
        version: original.version,
        events: vec![original.events[0].clone(), original.events[0].clone()],
    };
    assert!(store.replace("lab", &invalid).is_err());
    assert_eq!(store.persisted("lab").expect("still there"), original);
}

#[test]
fn store_fences_site_identity_and_event_sequence() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    assert!(matches!(
        store.ingest(
            "other",
            &mut hub,
            100,
            manifest_topic(),
            MANIFEST.as_bytes()
        ),
        Err(iota_storage::StorageError::SiteMismatch)
    ));
    hub.ingest(100, manifest_topic(), MANIFEST.as_bytes())
        .expect("seed projection");
    let before = hub.clone();
    assert!(matches!(
        store.ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#
        ),
        Err(iota_storage::StorageError::EventIdMismatch {
            expected: 1,
            incoming: 2
        })
    ));
    assert_eq!(hub, before);
}

#[test]
fn flow_cursors_are_durable_and_cannot_rewind() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 3,
        run_id: "run-1".into(),
        last_event_id: 10,
        state: FlowRunState::Running,
    };
    store.save_flow_cursor(&cursor).expect("save");
    let ended = FlowCursor {
        last_event_id: 12,
        state: FlowRunState::Ended,
        ..cursor.clone()
    };
    store.save_flow_cursor(&ended).expect("advance");
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 3, "run-1")
            .expect("load"),
        Some(ended)
    );
    assert!(matches!(
        store.save_flow_cursor(&cursor),
        Err(iota_storage::StorageError::CursorRegression {
            previous: 12,
            incoming: 10
        })
    ));
}

#[test]
fn flow_run_records_are_durable_and_cannot_rewind() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let record = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: Some(3),
        started_at_ms: 100,
        path: vec![FlowRunPathEntry {
            at_ms: 100,
            node_id: "hot".into(),
            port: "in".into(),
            reason: "sample received".into(),
        }],
        command_ids: vec!["cmd-1".into()],
    };
    store.save_flow_run(&record).expect("save");
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("load"),
        Some(record.clone())
    );
    let ended = FlowRunRecord {
        state: FlowRunState::Ended,
        last_event_id: 8,
        ..record.clone()
    };
    store.save_flow_run(&ended).expect("advance");
    assert_eq!(store.list_flow_runs("lab").expect("list"), vec![ended]);
    assert!(matches!(
        store.save_flow_run(&record),
        Err(iota_storage::StorageError::FlowRunRegression {
            previous: 8,
            incoming: 4
        })
    ));
}

#[test]
fn command_events_create_a_transactional_outbox_and_recover_claims() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    store
        .ingest(
            "lab",
            &mut hub,
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command");
    let persisted = store.persisted("lab").expect("persisted");
    store
        .replace("lab", &persisted)
        .expect("replace with outbox");
    let claimed = store.claim_pending("lab", 140, 10).expect("claim");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].command_id, "cmd-1");
    assert_eq!(claimed[0].attempts, 1);
    assert_eq!(claimed[0].state, iota_storage::OutboxState::Dispatching);
    assert_eq!(store.recover_dispatching("lab").expect("recover"), 1);
    let uncertain = store
        .outbox_item("lab", "cmd-1")
        .expect("read")
        .expect("item");
    assert_eq!(uncertain.state, iota_storage::OutboxState::Uncertain);
    let persisted = store.persisted("lab").expect("persisted after claim");
    store.replace("lab", &persisted).expect("recovery replace");
    assert_eq!(
        store
            .outbox_item("lab", "cmd-1")
            .expect("read")
            .expect("item")
            .state,
        iota_storage::OutboxState::Uncertain
    );
    assert!(
        store
            .finish_dispatch("lab", "cmd-1", iota_storage::OutboxState::Sent)
            .expect("finish")
    );
    assert_eq!(
        store
            .outbox_item("lab", "cmd-1")
            .expect("read")
            .expect("item")
            .state,
        iota_storage::OutboxState::Sent
    );
}

fn approval_entry(action: &str) -> ApprovalAuditEntry {
    ApprovalAuditEntry {
        site_id: "lab".into(),
        approval_id: "approval-1".into(),
        action: action.into(),
        flow_id: "cooling".into(),
        draft_id: "draft-1".into(),
        base_revision: 0,
        draft_revision: 1,
        flow_revision: 1,
        flow_digest: "sha256:flow".into(),
        device_binding: vec!["fan-01".into(), "sensor-01".into()],
        simulation_input_set_id: "cooling-v1".into(),
        simulation_report_id: "offline-run-1".into(),
        policy_version: "policy-v1".into(),
        approver_id: "operator-1".into(),
        actor_id: "operator-1".into(),
        occurred_at_ms: 1_000,
        expires_at_ms: 5_000,
    }
}

fn release() -> ActiveFlowRecord {
    ActiveFlowRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        draft_id: "draft-1".into(),
        base_revision: 0,
        flow_digest: "sha256:flow".into(),
        approval_id: "approval-1".into(),
        flow_json: "{\"flow_id\":\"cooling\"}".into(),
        published_at_ms: 2_000,
        published_by: "operator-1".into(),
    }
}

#[test]
fn approval_audit_and_publish_are_atomic_and_single_use() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let approved = approval_entry("approved");
    store
        .append_approval_audit(&approved)
        .expect("approval audit");
    assert_eq!(
        store.list_approval_audit("lab").expect("audit"),
        vec![approved.clone()]
    );

    let mut published = approval_entry("published");
    published.actor_id = "publisher-1".into();
    published.occurred_at_ms = 2_000;
    store
        .publish_approved_flow(&approved, &release(), &published)
        .expect("publish");
    assert_eq!(
        store.active_flow("lab", "cooling").expect("active"),
        Some(release())
    );
    assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 2);
    assert!(matches!(
        store.publish_approved_flow(&approved, &release(), &published),
        Err(iota_storage::StorageError::ApprovalAlreadyConsumed(id)) if id == "approval-1"
    ));
}

#[test]
fn draft_discard_is_owner_scoped_and_durable() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let draft = iota_storage::DraftRecord {
        site_id: "lab".into(),
        draft_id: "draft-1".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: "{}".into(),
        owner_id: "operator-1".into(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    store.save_draft(&draft).expect("save");
    assert!(matches!(
        store.discard_draft("lab", "draft-1", "other", "other", 1_100),
        Err(iota_storage::StorageError::DraftOwnerMismatch)
    ));
    store
        .discard_draft("lab", "draft-1", "operator-1", "operator-1", 1_100)
        .expect("discard");
    assert!(
        store
            .load_draft("lab", "draft-1", "operator-1")
            .expect("load")
            .is_none()
    );
    assert!(matches!(
        store.discard_draft("lab", "draft-1", "operator-1", "operator-1", 1_200),
        Err(iota_storage::StorageError::DraftDiscarded(id)) if id == "draft-1"
    ));
    assert!(matches!(
        store.save_draft(&draft),
        Err(iota_storage::StorageError::DraftDiscarded(id)) if id == "draft-1"
    ));
}

#[test]
fn revoked_approval_is_audit_visible_and_blocks_publish() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let approved = approval_entry("approved");
    store.append_approval_audit(&approved).expect("approval");
    let mut revoked = approval_entry("revoked");
    revoked.actor_id = "revoker".into();
    revoked.occurred_at_ms = 2_000;
    store.revoke_approval(&approved, &revoked).expect("revoke");
    assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 2);
    let published = approval_entry("published");
    assert!(matches!(
        store.publish_approved_flow(&approved, &release(), &published),
        Err(iota_storage::StorageError::ApprovalRevoked(id)) if id == "approval-1"
    ));
}

#[test]
fn publish_rejects_stale_active_revision_without_writing_audit() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut approved = approval_entry("approved");
    approved.flow_revision = 2;
    store
        .append_approval_audit(&approved)
        .expect("approval audit");
    let mut stale = release();
    stale.base_revision = 1;
    stale.revision = 2;
    let mut published = approval_entry("published");
    published.flow_revision = 2;
    published.occurred_at_ms = 2_000;
    assert!(matches!(
        store.publish_approved_flow(&approved, &stale, &published),
        Err(iota_storage::StorageError::ActiveFlowRevisionConflict {
            expected: 1,
            actual: 0
        })
    ));
    assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 1);
    assert_eq!(store.active_flow("lab", "cooling").expect("active"), None);
}

#[test]
fn publish_rejects_expired_approval_at_transaction_boundary() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let approved = approval_entry("approved");
    store
        .append_approval_audit(&approved)
        .expect("approval audit");
    let mut expired_release = release();
    expired_release.published_at_ms = 5_000;
    let mut published = approval_entry("published");
    published.occurred_at_ms = 5_000;
    assert!(matches!(
        store.publish_approved_flow(&approved, &expired_release, &published),
        Err(iota_storage::StorageError::InvalidApprovalAction)
    ));
    assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 1);
}

#[test]
fn accepted_ack_marks_a_committed_outbox_item_as_sent() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    store
        .ingest(
            "lab",
            &mut hub,
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command");
    assert_eq!(
        store
            .outbox_item("lab", "cmd-1")
            .expect("read")
            .expect("item")
            .state,
        iota_storage::OutboxState::Pending
    );
    store
        .ingest(
            "lab",
            &mut hub,
            140,
            "iota/v1/lab/fan-01/ack",
            br#"{"boot_id":8,"command_id":"cmd-1","status":"applied","report_seq":2}"#,
        )
        .expect("ack");
    assert_eq!(
        store
            .outbox_item("lab", "cmd-1")
            .expect("read")
            .expect("item")
            .state,
        iota_storage::OutboxState::Sent
    );
}

#[test]
fn flow_checkpoint_commits_command_event_outbox_and_cursor_together() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-checkpoint","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    store
        .commit_flow_checkpoint("lab", &cursor, &[command])
        .expect("atomic checkpoint");
    assert_eq!(store.persisted("lab").expect("events").events.len(), 4);
    assert_eq!(
        store
            .outbox_item("lab", "cmd-checkpoint")
            .expect("outbox")
            .expect("command")
            .state,
        iota_storage::OutboxState::Pending
    );
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-1")
            .expect("cursor")
            .expect("saved")
            .last_event_id,
        4
    );
}

#[test]
fn flow_checkpoint_commits_run_record_with_event_outbox_and_cursor() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-run-checkpoint","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    let run = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: Some(3),
        started_at_ms: 120,
        path: vec![FlowRunPathEntry {
            at_ms: 120,
            node_id: "hot".into(),
            port: "fire".into(),
            reason: "temperature exceeded threshold".into(),
        }],
        command_ids: vec!["cmd-run-checkpoint".into()],
    };
    store
        .commit_flow_checkpoint_with_run("lab", &cursor, &[command], Some(&run))
        .expect("atomic checkpoint");

    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("run"),
        Some(run.clone())
    );
    assert_eq!(store.persisted("lab").expect("events").events.len(), 4);
    assert_eq!(
        store
            .outbox_item("lab", "cmd-run-checkpoint")
            .expect("outbox")
            .expect("command")
            .state,
        iota_storage::OutboxState::Pending
    );
}

#[test]
fn flow_checkpoint_rolls_back_event_outbox_cursor_and_run_together() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let previous_cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 3,
        state: FlowRunState::Running,
    };
    store.save_flow_cursor(&previous_cursor).expect("cursor");
    store
        .save_flow_run(&FlowRunRecord {
            last_event_id: 5,
            ..FlowRunRecord {
                site_id: "lab".into(),
                flow_id: "cooling".into(),
                revision: 1,
                run_id: "run-1".into(),
                state: FlowRunState::Running,
                last_event_id: 0,
                trigger_event_id: None,
                started_at_ms: 100,
                path: Vec::new(),
                command_ids: Vec::new(),
            }
        })
        .expect("inconsistent run seed");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-run-rollback","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let next_cursor = FlowCursor {
        last_event_id: 4,
        ..previous_cursor.clone()
    };
    let run = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: None,
        started_at_ms: 100,
        path: Vec::new(),
        command_ids: Vec::new(),
    };
    assert!(matches!(
        store.commit_flow_checkpoint_with_run("lab", &next_cursor, &[command], Some(&run)),
        Err(iota_storage::StorageError::FlowRunRegression {
            previous: 5,
            incoming: 4
        })
    ));
    assert_eq!(store.persisted("lab").expect("events").events.len(), 3);
    assert!(
        store
            .outbox_item("lab", "cmd-run-rollback")
            .expect("outbox")
            .is_none()
    );
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-1")
            .expect("cursor")
            .expect("saved"),
        previous_cursor
    );
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("run")
            .expect("saved")
            .last_event_id,
        5
    );
}

#[test]
fn flow_checkpoint_commits_run_record_with_cursor_and_rolls_back_together() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-run-atomic","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    let run = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: Some(3),
        started_at_ms: 120,
        path: vec![],
        command_ids: vec!["cmd-run-atomic".into()],
    };
    store
        .commit_flow_checkpoint_with_run("lab", &cursor, std::slice::from_ref(&command), Some(&run))
        .expect("atomic checkpoint");
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("run"),
        Some(run.clone())
    );
    let regressed = FlowCursor {
        last_event_id: 3,
        ..cursor.clone()
    };
    let regressed_run = FlowRunRecord {
        last_event_id: 3,
        ..run.clone()
    };
    let rollback_command = iota_site::SiteEvent {
        event_id: 5,
        received_at_ms: 140,
        kind: iota_site::SiteEventKind::Ack,
        topic: "iota/v1/lab/fan-01/ack".into(),
        payload:
            br#"{"boot_id":8,"command_id":"cmd-run-atomic","status":"applied","report_seq":1}"#
                .to_vec(),
    };
    assert!(matches!(
        store.commit_flow_checkpoint_with_run(
            "lab",
            &regressed,
            &[rollback_command],
            Some(&regressed_run),
        ),
        Err(iota_storage::StorageError::CursorRegression { .. })
    ));
    assert_eq!(store.persisted("lab").expect("events").events.len(), 4);
    assert_eq!(
        store
            .outbox_item("lab", "cmd-run-atomic")
            .expect("outbox")
            .expect("command")
            .state,
        iota_storage::OutboxState::Pending
    );
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("run"),
        Some(run)
    );
}

#[test]
fn flow_checkpoint_rolls_back_event_and_outbox_when_cursor_regresses() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let first = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 3,
        state: FlowRunState::Running,
    };
    store.save_flow_cursor(&first).expect("seed cursor");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-rollback","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let regressed = FlowCursor {
        last_event_id: 2,
        ..first
    };
    assert!(matches!(
        store.commit_flow_checkpoint("lab", &regressed, &[command]),
        Err(iota_storage::StorageError::CursorRegression {
            previous: 3,
            incoming: 2
        })
    ));
    assert_eq!(store.persisted("lab").expect("events").events.len(), 3);
    assert!(
        store
            .outbox_item("lab", "cmd-rollback")
            .expect("outbox")
            .is_none()
    );
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-1")
            .expect("cursor")
            .expect("saved")
            .last_event_id,
        3
    );
}

#[test]
fn flow_checkpoint_rejects_cursor_ahead_of_committed_events() {
    let mut store = SqliteSiteStore::open_in_memory().expect("open");
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 2,
        state: FlowRunState::Running,
    };
    assert!(matches!(
        store.commit_flow_checkpoint("lab", &cursor, &[]),
        Err(iota_storage::StorageError::CursorAheadOfEvents {
            cursor: 2,
            last_event: 1
        })
    ));
    assert_eq!(store.persisted("lab").expect("events").events.len(), 1);
    assert!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-1")
            .expect("cursor")
            .is_none()
    );
}

#[test]
fn health_receipts_require_the_exact_row_even_if_sqlite_silently_skips_an_insert() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    let base = SiteHealthAlert {
        site_id: "lab".into(),
        agent_id: "host-01".into(),
        code: "disk_low".into(),
        occurred_at_ms: 42,
    };
    store.append_health_alert(&base).unwrap();
    Connection::open(&path).unwrap().execute_batch(
        "CREATE TRIGGER skip_alert BEFORE INSERT ON site_health_alerts BEGIN SELECT RAISE(IGNORE); END;"
    ).unwrap();
    store.append_health_alert(&base).unwrap();
    for other in [
        SiteHealthAlert {
            site_id: "other".into(),
            ..base.clone()
        },
        SiteHealthAlert {
            agent_id: "host-02".into(),
            ..base.clone()
        },
        SiteHealthAlert {
            code: "degraded".into(),
            ..base.clone()
        },
        SiteHealthAlert {
            occurred_at_ms: 43,
            ..base.clone()
        },
    ] {
        assert!(store.append_health_alert(&other).is_err());
    }
    assert_eq!(store.list_health_alerts("lab").unwrap(), [base]);
    drop(store);
    fs::remove_file(path).unwrap();
}
