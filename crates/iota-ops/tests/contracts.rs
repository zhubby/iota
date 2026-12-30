#![allow(missing_docs)]

use iota_ops::{
    CapacityError, CapacityPlan, DrillError, FaultDrill, FaultKind, FaultStep, OPS_SCHEMA_VERSION,
    RecoveryBundle, RecoveryError,
};
use iota_site::SiteHub;
use iota_storage::{FlowCursor, FlowRunState};
use rusqlite::Connection;
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

fn temporary_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!("iota-ops-{label}-{nonce}.sqlite"))
}

fn legacy_database(path: &PathBuf) {
    let connection = Connection::open(path).expect("legacy db");
    connection
        .execute_batch(
            "CREATE TABLE iota_schema(version INTEGER NOT NULL);
             INSERT INTO iota_schema(version) VALUES (1);
             CREATE TABLE site_events(site_id TEXT NOT NULL,event_id INTEGER NOT NULL,received_at_ms INTEGER NOT NULL,kind TEXT NOT NULL,topic TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(site_id,event_id));
             CREATE TABLE site_outbox(site_id TEXT NOT NULL,command_id TEXT NOT NULL,event_id INTEGER NOT NULL,topic TEXT NOT NULL,payload BLOB NOT NULL,expires_at_ms INTEGER NOT NULL,PRIMARY KEY(site_id,command_id));
             CREATE TABLE flow_cursors(site_id TEXT NOT NULL,flow_id TEXT NOT NULL,revision INTEGER NOT NULL,run_id TEXT NOT NULL,last_event_id INTEGER NOT NULL,state TEXT NOT NULL,PRIMARY KEY(site_id,flow_id,revision,run_id));
             CREATE TABLE flow_runs(site_id TEXT NOT NULL,flow_id TEXT NOT NULL,revision INTEGER NOT NULL,run_id TEXT NOT NULL,state TEXT NOT NULL,last_event_id INTEGER NOT NULL,started_at_ms INTEGER NOT NULL,PRIMARY KEY(site_id,flow_id,revision,run_id));
             CREATE TABLE approval_audit(site_id TEXT NOT NULL,audit_id INTEGER PRIMARY KEY AUTOINCREMENT,approval_id TEXT NOT NULL,action TEXT NOT NULL,flow_id TEXT NOT NULL,draft_id TEXT NOT NULL,base_revision INTEGER NOT NULL,draft_revision INTEGER NOT NULL,flow_revision INTEGER NOT NULL,flow_digest TEXT NOT NULL,device_binding_json TEXT NOT NULL,simulation_input_set_id TEXT NOT NULL,simulation_report_id TEXT NOT NULL,policy_version TEXT NOT NULL,approver_id TEXT NOT NULL,occurred_at_ms INTEGER NOT NULL,expires_at_ms INTEGER NOT NULL,UNIQUE(site_id,approval_id,action));
             CREATE TABLE flow_drafts(site_id TEXT NOT NULL,draft_id TEXT NOT NULL,flow_id TEXT NOT NULL,base_revision INTEGER NOT NULL,draft_revision INTEGER NOT NULL,draft_json TEXT NOT NULL,PRIMARY KEY(site_id,draft_id));
             INSERT INTO site_events(site_id,event_id,received_at_ms,kind,topic,payload) VALUES('lab',1,100,'report','iota/v1/lab/fan-01/report',X'7B7D');
             INSERT INTO flow_drafts(site_id,draft_id,flow_id,base_revision,draft_revision,draft_json) VALUES('lab','draft-legacy','cooling',0,1,'{}');",
        )
        .expect("legacy schema");
}

fn plan() -> CapacityPlan {
    CapacityPlan {
        schema_version: OPS_SCHEMA_VERSION,
        plan_id: "capacity-24h".into(),
        site_id: "lab".into(),
        device_count: 20,
        report_interval_ms: 5_000,
        duration_ms: 24 * 60 * 60 * 1_000,
    }
}

#[test]
fn migration_rehearsal_migrates_an_isolated_copy_and_preserves_source() {
    let source = temporary_path("source");
    let rehearsal = temporary_path("rehearsal");
    let backup = temporary_path("backup");
    legacy_database(&source);
    let source_before = fs::read(&source).expect("source bytes");
    let report = iota_ops::MigrationRehearsal {
        source_path: source.clone(),
        rehearsal_path: rehearsal.clone(),
        backup_path: backup.clone(),
        inject_failure: false,
    }
    .run()
    .expect("rehearsal");
    assert!(report.migrated);
    assert!(!report.rolled_back);
    assert!(!report.failure_injected);
    assert_eq!(report.source_schema_version, 1);
    assert_eq!(report.backup_schema_version, 1);
    assert_eq!(
        report.final_schema_version,
        iota_storage::SCHEMA_VERSION as u64
    );
    assert_eq!(report.source_object_count, report.backup_object_count);
    assert_eq!(report.source_row_count, report.backup_row_count);
    assert!(report.final_object_count > report.backup_object_count);
    assert_eq!(report.final_row_count, report.backup_row_count);
    assert_eq!(fs::read(&source).expect("source after"), source_before);
    let migrated = Connection::open(rehearsal.clone()).expect("migrated db");
    let version: i64 = migrated
        .query_row("SELECT version FROM iota_schema", [], |row| row.get(0))
        .expect("version");
    assert_eq!(version, iota_storage::SCHEMA_VERSION);
    let draft_json: String = migrated
        .query_row(
            "SELECT draft_json FROM flow_drafts WHERE draft_id='draft-legacy'",
            [],
            |row| row.get(0),
        )
        .expect("draft");
    assert_eq!(draft_json, "{}");
    drop(migrated);
    fs::remove_file(source).expect("remove source");
    fs::remove_file(rehearsal).expect("remove rehearsal");
    fs::remove_file(backup).expect("remove backup");
}

#[test]
fn migration_rehearsal_rolls_back_an_isolated_failure_without_touching_source() {
    let source = temporary_path("source-failure");
    let rehearsal = temporary_path("rehearsal-failure");
    let backup = temporary_path("backup-failure");
    legacy_database(&source);
    let source_before = fs::read(&source).expect("source bytes");
    let report = iota_ops::MigrationRehearsal {
        source_path: source.clone(),
        rehearsal_path: rehearsal.clone(),
        backup_path: backup.clone(),
        inject_failure: true,
    }
    .run()
    .expect("rollback rehearsal");
    assert!(!report.migrated);
    assert!(report.rolled_back);
    assert!(report.failure_injected);
    assert_eq!(report.backup_sha256, report.final_sha256);
    assert_eq!(fs::read(&source).expect("source after"), source_before);
    fs::remove_file(source).expect("remove source");
    fs::remove_file(rehearsal).expect("remove rehearsal");
    fs::remove_file(backup).expect("remove backup");
}

#[test]
fn migration_rehearsal_rejects_normalized_path_aliases() {
    let source = temporary_path("source-alias");
    legacy_database(&source);
    let alias = source
        .parent()
        .expect("parent")
        .join(".")
        .join(source.file_name().expect("file name"));
    let error = iota_ops::MigrationRehearsal {
        source_path: source.clone(),
        rehearsal_path: alias,
        backup_path: temporary_path("backup-alias"),
        inject_failure: false,
    }
    .run()
    .expect_err("source alias must be rejected");
    assert!(matches!(error, iota_ops::MigrationRehearsalError::SamePath));
    fs::remove_file(source).expect("remove source");
}

#[cfg(unix)]
#[test]
fn migration_rehearsal_rejects_hard_link_aliases() {
    let source = temporary_path("source-hard-link");
    let backup = temporary_path("backup-hard-link");
    legacy_database(&source);
    fs::hard_link(&source, &backup).expect("hard link");
    let error = iota_ops::MigrationRehearsal {
        source_path: source.clone(),
        rehearsal_path: temporary_path("rehearsal-hard-link"),
        backup_path: backup.clone(),
        inject_failure: false,
    }
    .run()
    .expect_err("hard link alias must be rejected");
    assert!(matches!(error, iota_ops::MigrationRehearsalError::SamePath));
    fs::remove_file(source).expect("remove source");
    fs::remove_file(backup).expect("remove hard link");
}

#[test]
fn migration_rehearsal_does_not_overwrite_existing_outputs() {
    let source = temporary_path("source-existing-output");
    let rehearsal = temporary_path("rehearsal-existing-output");
    let backup = temporary_path("backup-existing-output");
    legacy_database(&source);
    fs::write(&backup, b"keep this backup").expect("existing backup");
    let error = iota_ops::MigrationRehearsal {
        source_path: source.clone(),
        rehearsal_path: rehearsal.clone(),
        backup_path: backup.clone(),
        inject_failure: false,
    }
    .run()
    .expect_err("existing backup must be rejected");
    assert!(matches!(
        error,
        iota_ops::MigrationRehearsalError::ExistingTarget(path) if path == backup
    ));
    assert_eq!(
        fs::read(&backup).expect("backup bytes"),
        b"keep this backup"
    );
    assert!(!rehearsal.exists());
    fs::remove_file(source).expect("remove source");
    fs::remove_file(backup).expect("remove backup");
}

#[test]
fn migration_rehearsal_rejects_an_existing_rehearsal_output() {
    let source = temporary_path("source-existing-rehearsal");
    let rehearsal = temporary_path("rehearsal-existing");
    let backup = temporary_path("backup-existing-rehearsal");
    legacy_database(&source);
    fs::write(&rehearsal, b"keep this rehearsal").expect("existing rehearsal");
    let error = iota_ops::MigrationRehearsal {
        source_path: source.clone(),
        rehearsal_path: rehearsal.clone(),
        backup_path: backup.clone(),
        inject_failure: false,
    }
    .run()
    .expect_err("existing rehearsal must be rejected");
    assert!(matches!(
        error,
        iota_ops::MigrationRehearsalError::ExistingTarget(path) if path == rehearsal
    ));
    assert_eq!(
        fs::read(&rehearsal).expect("rehearsal bytes"),
        b"keep this rehearsal"
    );
    assert!(!backup.exists());
    fs::remove_file(source).expect("remove source");
    fs::remove_file(rehearsal).expect("remove rehearsal");
}

fn persisted() -> iota_site::PersistedSite {
    let mut hub = SiteHub::new();
    hub.ingest(
        100,
        "iota/v1/lab/fan-01/manifest",
        br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#,
    )
    .expect("manifest");
    hub.persisted()
}

#[test]
fn capacity_plan_matches_documented_24_hour_baseline() {
    assert_eq!(plan().expected_reports().expect("count"), 345_600);
}

#[test]
fn capacity_plan_rejects_inexact_or_zero_parameters() {
    let mut invalid = plan();
    invalid.duration_ms = 5_001;
    assert_eq!(invalid.validate(), Err(CapacityError::DurationNotDivisible));
    invalid.duration_ms = 0;
    assert_eq!(
        invalid.validate(),
        Err(CapacityError::ZeroField("duration_ms"))
    );
}

#[test]
fn fault_drill_requires_ordered_steps_and_isolated_recovery() {
    let drill = FaultDrill {
        schema_version: OPS_SCHEMA_VERSION,
        plan_id: "capacity-24h".into(),
        steps: vec![
            FaultStep {
                at_ms: 5_000,
                kind: FaultKind::DuplicateReport,
            },
            FaultStep {
                at_ms: 10_000,
                kind: FaultKind::IsolatedRecovery,
            },
        ],
    };
    drill.validate_against(&plan()).expect("drill");
    let missing = FaultDrill {
        steps: vec![FaultStep {
            at_ms: 5_000,
            kind: FaultKind::ProcessRestart,
        }],
        ..drill
    };
    assert_eq!(
        missing.validate_against(&plan()),
        Err(DrillError::MissingIsolationStep)
    );
}

fn bundle() -> RecoveryBundle {
    RecoveryBundle {
        schema_version: OPS_SCHEMA_VERSION,
        site_id: "lab".into(),
        captured_at_ms: 123,
        external_writes_blocked: true,
        site: persisted(),
        cursors: vec![FlowCursor {
            site_id: "lab".into(),
            flow_id: "cooling".into(),
            revision: 1,
            run_id: "run-1".into(),
            last_event_id: 1,
            state: FlowRunState::Running,
        }],
    }
}

#[test]
fn recovery_bundle_validates_only_isolated_consistent_state() {
    bundle()
        .validate_for_isolated_restore()
        .expect("isolated bundle");
    let mut live = bundle();
    live.external_writes_blocked = false;
    assert_eq!(
        live.validate_for_isolated_restore(),
        Err(RecoveryError::ExternalWritesMustBeBlocked)
    );
    let mut ahead = bundle();
    ahead.cursors[0].last_event_id = 2;
    assert_eq!(
        ahead.validate_for_isolated_restore(),
        Err(RecoveryError::CursorAhead {
            cursor: 2,
            last_event: 1,
        })
    );
}
