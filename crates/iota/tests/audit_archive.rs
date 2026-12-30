//! Local archive and offline verification against disposable SQLite files.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use iota_site_runtime::archive::ArchivePolicy;
use iota_storage::{
    AccountRecord, AuthPolicy, OperationStart, PolicyFingerprints, PolicySummary, SqliteSiteStore,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn site() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    fs::write(
        path.join("site.toml"),
        "[site]\nid='lab'\ndatabase_path='site.sqlite'\n[http]\nmanage_accounts=true\n",
    )
    .unwrap();
    let mut db = SqliteSiteStore::open(path.join("site.sqlite")).unwrap();
    db.initialize_accounts(
        "lab",
        &[AccountRecord {
            actor_id: "credential-only".into(),
            roles: vec!["admin".into()],
            enabled: true,
            token_hash: Some([0xab; 32]),
            token_expires_at_ms: Some(999_999),
            revision: 1,
        }],
    )
    .unwrap();
    db.create_session("lab", "credential-only", &[0xab; 32], &[0xcd; 32], 1, 999)
        .unwrap();
    let start = OperationStart {
        actor_id: "alice".into(),
        roles: vec!["admin".into()],
        action: "account.issue".into(),
        resource: "/api/v1/sites/{site_id}/accounts/{actor_id}/issue".into(),
        recorded_at_ms: 1,
    };
    let id = db.begin_operation("lab", &start).unwrap();
    db.finish_operation("lab", id, 200, Some("worker")).unwrap();
    db.begin_operation(
        "other",
        &OperationStart {
            actor_id: "other-actor".into(),
            ..start.clone()
        },
    )
    .unwrap();
    db.begin_operation("lab", &start).unwrap();
    let id = db.begin_operation("lab", &start).unwrap();
    db.finish_operation("lab", id, 403, None).unwrap();
    let peer = Some("127.0.0.1".parse().unwrap());
    for instant in 10..16 {
        db.record_peer_failure("lab", peer, instant, AuthPolicy::default())
            .unwrap();
    }
    db.record_auth_failure("lab", 17).unwrap();
    db.record_auth_failure("lab", 61010).unwrap();
    db.record_peer_failure(
        "other",
        Some("192.0.2.7".parse().unwrap()),
        10,
        AuthPolicy::default(),
    )
    .unwrap();
    dir
}

fn archive(dir: &Path, output: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_iota"))
        .current_dir(dir)
        .env("IOTA_CONFIG_SITE__ID", "other")
        .env("IOTA_CONFIG_SITE__DATABASE_PATH", "wrong.sqlite")
        .args(["archive-audit", "--config", "site.toml", "--output", output])
        .output()
        .unwrap()
}

fn verify(dir: &Path, input: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_iota"))
        .current_dir(dir)
        .args(["verify-audit", "--input", input])
        .output()
        .unwrap()
}

fn summary(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["type"], "summary");
    assert_eq!(result.as_object().unwrap().len(), 4);
    result
}

#[test]
fn private_site_snapshot_includes_pending_operations_and_all_failure_windows() {
    let dir = site();
    let path = dir.path();
    let db = path.join("site.sqlite");
    let before = fs::read(&db).unwrap();
    let printed = summary(archive(path, "audit.jsonl"));
    assert_eq!(printed["operations"], 3);
    assert_eq!(printed["auth_windows"], 2);
    assert!(before == fs::read(&db).unwrap());
    assert!(!path.join("wrong.sqlite").exists());
    let file = path.join("audit.jsonl");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = fs::read_to_string(file).unwrap();
    for forbidden in [
        "other-actor",
        "192.0.2.7",
        "credential-only",
        "token_hash",
        "parent_hash",
        "roles_json",
        &"ab".repeat(32),
        &"cd".repeat(32),
    ] {
        assert!(!text.contains(forbidden));
    }
    let rows: Vec<Value> = text
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[0]["format"], "iota.audit");
    assert_eq!(rows[0]["version"], 1);
    assert_eq!(rows[0]["schema_version"], iota_storage::SCHEMA_VERSION);
    assert_eq!(rows[0]["site_id"], "lab");
    assert_eq!(rows[1]["roles"], json!(["admin"]));
    assert_eq!(rows[1]["status_code"], 200);
    assert_eq!(rows[1]["target"], "worker");
    assert_eq!(rows[2].get("status_code"), Some(&Value::Null));
    assert_eq!(rows[3]["status_code"], 403);
    assert_eq!(rows[4]["first_at_ms"], 10);
    assert_eq!(rows[4]["failures"], 7);
    assert_eq!(rows[4]["sources"][0]["source"], "127.0.0.1");
    assert_eq!(rows[4]["other_failures"], 1);
    assert_eq!(rows[5]["failures"], 1);
    assert_eq!(rows[6], printed);
    let through_records = text
        .rsplit_once('\n')
        .unwrap()
        .0
        .rsplit_once('\n')
        .unwrap()
        .0;
    assert_eq!(
        printed["sha256"],
        format!("{:x}", Sha256::digest(format!("{through_records}\n")))
    );
    // Verification must not require the source database or any configuration.
    fs::rename(db, path.join("offline.sqlite")).unwrap();
    assert_eq!(summary(verify(path, "audit.jsonl")), printed);
}

#[test]
fn verify_rejects_corruption_truncation_extra_lines_and_inconsistent_counts() {
    let dir = site();
    let path = dir.path();
    summary(archive(path, "audit.jsonl"));
    let text = fs::read_to_string(path.join("audit.jsonl")).unwrap();
    let mut lines: Vec<_> = text.lines().collect();
    lines.swap(1, 2);
    for bad in [
        text.replace("alice", "alice2"),
        text.replace("\"operations\":3", "\"operations\":4"),
        text.trim_end().to_owned(),
        text.lines().next().unwrap().to_owned() + "\n",
        text.clone() + "{}\n",
        lines.join("\n") + "\n",
        "x".repeat(1024 * 1024) + "\n",
        "{\"type\":\"sensitive-data\"}\n".into(),
    ] {
        fs::write(path.join("bad.jsonl"), bad).unwrap();
        let output = verify(path, "bad.jsonl");
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("sensitive-data"));
    }
}

#[test]
fn archive_rejects_existing_files_aliases_sidecars_and_wrong_targets() {
    let dir = site();
    let path = dir.path();
    let db = path.join("site.sqlite");
    let before = fs::read(&db).unwrap();
    fs::write(path.join("audit.jsonl"), "existing").unwrap();
    fs::hard_link(&db, path.join("hardlink")).unwrap();
    symlink(&db, path.join("symlink")).unwrap();
    symlink("missing", path.join("dangling")).unwrap();
    for name in [
        "audit.jsonl",
        "site.sqlite",
        "hardlink",
        "symlink",
        "dangling",
        "site.sqlite-wal",
        "site.sqlite-shm",
        "site.sqlite-journal",
    ] {
        assert!(!archive(path, name).status.success());
    }
    assert_eq!(
        fs::read_to_string(path.join("audit.jsonl")).unwrap(),
        "existing"
    );
    assert!(!path.join("missing").exists());
    for config in [
        "id='absent'\ndatabase_path='site.sqlite'",
        "id='lab'\ndatabase_path='missing.sqlite'",
        "id='lab'\ndatabase_path='symlink'",
        "database_path='site.sqlite'",
        "id='lab'",
    ] {
        fs::write(path.join("site.toml"), format!("[site]\n{config}\n")).unwrap();
        assert!(!archive(path, "new.jsonl").status.success());
        assert!(!path.join("new.jsonl").exists());
    }
    assert!(!path.join("missing.sqlite").exists());
    assert!(before == fs::read(&db).unwrap());
}

#[test]
fn invalid_history_leaves_no_partial_archive_and_old_schema_is_never_migrated() {
    let dir = site();
    let path = dir.path();
    let db = path.join("site.sqlite");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        r#"INSERT INTO operation_audit
        (site_id,actor_id,roles_json,action,resource,recorded_at_ms)
        VALUES('lab','actor','["private-value",123]','test','test',1);"#,
    )
    .unwrap();
    drop(conn);
    let count = fs::read_dir(path).unwrap().count();
    let failed = archive(path, "new.jsonl");
    assert!(!failed.status.success() && failed.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("private-value"));
    assert_eq!(fs::read_dir(path).unwrap().count(), count);
    Connection::open(&db)
        .unwrap()
        .execute_batch("UPDATE iota_schema SET version=10")
        .unwrap();
    let before = fs::read(&db).unwrap();
    assert!(!archive(path, "new.jsonl").status.success());
    assert!(!path.join("new.jsonl").exists());
    assert!(before == fs::read(&db).unwrap());
}

#[test]
fn read_only_wal_snapshot_sees_committed_history_beyond_the_web_page_limit() {
    let dir = site();
    let path = dir.path();
    let writer = Connection::open(path.join("site.sqlite")).unwrap();
    writer.execute_batch(
        "PRAGMA journal_mode=WAL;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<101)
         INSERT INTO http_auth_history(site_id,first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures)
         SELECT 'lab',61010+(i*60000),61010+(i*60000),1,60,5,'[]',1 FROM n;
         BEGIN IMMEDIATE;
         INSERT INTO operation_results(id,status_code,target) VALUES(3,200,'uncommitted');
         INSERT INTO http_auth_history(site_id,first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures)
         VALUES('lab',9999999,9999999,1,60,5,'[]',1);"
    ).unwrap();
    let before = summary(archive(path, "before.jsonl"));
    assert_eq!(before["auth_windows"], 103);
    assert!(
        !fs::read_to_string(path.join("before.jsonl"))
            .unwrap()
            .contains("uncommitted")
    );
    writer.execute_batch("COMMIT").unwrap();
    let after = summary(archive(path, "after.jsonl"));
    assert_eq!(after["auth_windows"], 104);
    assert!(
        fs::read_to_string(path.join("after.jsonl"))
            .unwrap()
            .contains("uncommitted")
    );
    assert_eq!(summary(verify(path, "before.jsonl")), before);
    assert_eq!(summary(verify(path, "after.jsonl")), after);
}

fn policy(root: &Path) -> ArchivePolicy {
    ArchivePolicy {
        directory: root.join("scheduled"),
        interval_secs: 1,
        keep_last: 2,
        max_age_days: 1,
    }
}

fn scheduled(policy: &ArchivePolicy, site: &str, time: u64) -> PathBuf {
    policy.directory.join(format!(
        "iota-auto-{:x}-{time:020}.audit.jsonl",
        Sha256::digest(site.as_bytes())
    ))
}

#[test]
fn rotation_observes_restart_interval_count_age_and_clock_rollback() {
    const DAY: u64 = 86_400_000;
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let before = fs::read(&database).unwrap();
    let policy = policy(path);
    let file = |time| scheduled(&policy, "lab", time);
    assert!(policy.run_due(&database, "lab", 0).unwrap());
    let first = file(0);
    assert_eq!(
        fs::metadata(&policy.directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&first).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = fs::read_to_string(&first).unwrap();
    let header: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(header["version"], 2);
    assert_eq!(header["automatic"], true);
    assert_eq!(header["site_id"], "lab");
    assert_eq!(header["created_at_ms"], 0);
    let verified = summary(verify(path, first.to_str().unwrap()));
    assert_eq!(verified["auth_windows"], 2);
    assert_eq!(verified["operations"], 3);
    // Recreate the policy, with no in-memory last-run marker.
    let restarted: ArchivePolicy = serde_json::from_value(json!(policy)).unwrap();
    assert!(!restarted.run_due(&database, "lab", 999).unwrap());
    assert!(restarted.run_due(&database, "lab", 1000).unwrap());
    assert!(first.exists() && file(1000).exists());
    assert!(restarted.run_due(&database, "lab", 2000).unwrap());
    assert!(!first.exists() && file(1000).exists() && file(2000).exists());

    let longer = ArchivePolicy {
        keep_last: 10,
        ..policy.clone()
    };
    assert!(longer.run_due(&database, "lab", DAY + 1000).unwrap());
    assert!(!file(1000).exists() && file(2000).exists());
    assert!(longer.run_due(&database, "lab", DAY + 2000).unwrap());
    assert!(!file(2000).exists());
    let rollback = ArchivePolicy {
        keep_last: 1,
        ..policy.clone()
    };
    assert!(rollback.run_due(&database, "lab", 3000).unwrap());
    assert!(file(3000).exists() && file(DAY + 1000).exists() && file(DAY + 2000).exists());
    assert!(before == fs::read(&database).unwrap());
}

#[test]
fn retention_ignores_manual_snapshots_mismatched_headers_links_and_corruption() {
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let policy = ArchivePolicy {
        keep_last: 1,
        ..policy(path)
    };
    let file = |time| scheduled(&policy, "lab", time);
    assert!(policy.run_due(&database, "lab", 1000).unwrap());
    let original = fs::read(file(1000)).unwrap();
    fs::hard_link(file(1000), path.join("private-copy")).unwrap();
    symlink(&database, file(1001)).unwrap();
    fs::hard_link(&database, file(1002)).unwrap();
    fs::write(file(1003), "broken").unwrap();
    fs::write(file(1004), &original).unwrap();
    summary(archive(path, "manual.jsonl"));
    let manual = fs::read(path.join("manual.jsonl")).unwrap();
    let header: Value =
        serde_json::from_slice(manual.split(|&c| c == b'\n').next().unwrap()).unwrap();
    fs::write(file(header["created_at_ms"].as_u64().unwrap()), &manual).unwrap();
    assert!(policy.run_due(&database, "other", 1005).unwrap());
    let foreign = scheduled(&policy, "other", 1005);
    fs::copy(&foreign, file(1005)).unwrap();
    let now = header["created_at_ms"].as_u64().unwrap() + 1000;
    assert!(policy.run_due(&database, "lab", now).unwrap());
    assert!(file(now).exists() && foreign.exists());
    assert!(file(1001).is_symlink());
    assert!(fs::read(file(1002)).unwrap() == fs::read(&database).unwrap());
    assert_eq!(fs::read_to_string(file(1003)).unwrap(), "broken");
    assert_eq!(fs::read(file(1000)).unwrap(), original);
    assert_eq!(fs::read(file(1004)).unwrap(), original);
    assert_eq!(fs::read(file(1005)).unwrap(), fs::read(foreign).unwrap());
    assert_eq!(fs::read(file(now - 1000)).unwrap(), manual);
    assert_eq!(fs::read(path.join("manual.jsonl")).unwrap(), manual);
}

#[test]
fn failed_scheduled_export_cannot_prune_the_prior_snapshot_or_clobber_a_collision() {
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let policy = ArchivePolicy {
        keep_last: 1,
        ..policy(path)
    };
    let file = |time| scheduled(&policy, "lab", time);
    assert!(policy.run_due(&database, "lab", 0).unwrap());
    let verified = summary(verify(path, file(0).to_str().unwrap()));
    fs::write(file(1000), "unrelated").unwrap();
    assert!(policy.run_due(&database, "lab", 1000).is_err());
    assert_eq!(fs::read_to_string(file(1000)).unwrap(), "unrelated");
    Connection::open(&database)
        .unwrap()
        .execute_batch("UPDATE iota_schema SET version=10")
        .unwrap();
    assert!(policy.run_due(&database, "lab", 2000).is_err());
    assert!(!file(2000).exists());
    assert_eq!(summary(verify(path, file(0).to_str().unwrap())), verified);
    assert_eq!(fs::read_dir(&policy.directory).unwrap().count(), 2);
}

#[test]
fn schedule_defaults_limits_and_restricted_directory() {
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let base = policy(path);
    let parsed: ArchivePolicy =
        serde_json::from_value(json!({"directory": base.directory})).unwrap();
    assert_eq!(
        (parsed.interval_secs, parsed.keep_last, parsed.max_age_days),
        (86400, 7, 30)
    );
    assert!(parsed.validate().is_ok());
    assert!(!base.directory.exists());
    for invalid in [
        json!({"directory":"  "}),
        json!({"directory":"out","keep_last":0}),
        json!({"directory":"out","keep_last":1001}),
        json!({"directory":"out","interval_secs":0}),
        json!({"directory":"out","interval_secs":31536001}),
        json!({"directory":"out","max_age_days":0}),
        json!({"directory":"out","max_age_days":3651}),
    ] {
        assert!(
            serde_json::from_value::<ArchivePolicy>(invalid)
                .unwrap()
                .validate()
                .is_err()
        );
    }
    assert!(serde_json::from_value::<ArchivePolicy>(json!({"directory":"out","keep":1})).is_err());
    symlink(path, &base.directory).unwrap();
    assert!(base.run_due(&database, "lab", 0).is_err());
    fs::remove_file(&base.directory).unwrap();
    fs::create_dir(&base.directory).unwrap();
    fs::set_permissions(&base.directory, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(base.run_due(&database, "lab", 0).is_err());
    assert_eq!(fs::read_dir(&base.directory).unwrap().count(), 0);
}

#[test]
fn busy_directory_defers_rotation_without_touching_the_existing_archive() {
    let root = site();
    let database = root.path().join("site.sqlite");
    let mut policy = policy(root.path());
    policy.keep_last = 1;
    assert!(policy.run_due(&database, "lab", 0).unwrap());
    let first = scheduled(&policy, "lab", 0);
    let before = fs::read(&first).unwrap();
    let lock = fs::File::open(&policy.directory).unwrap();
    fs2::FileExt::try_lock_exclusive(&lock).unwrap();
    assert!(policy.run_due(&database, "lab", 1000).is_err());
    assert_eq!(fs::read(&first).unwrap(), before);
    assert!(!scheduled(&policy, "lab", 1000).exists());
    drop(lock);
    assert!(policy.run_due(&database, "lab", 1000).unwrap());
    assert!(!first.exists());
}

fn policy_evidence() -> (PolicySummary, PolicyFingerprints) {
    let settings = PolicySummary {
        window_secs: 90,
        alert_threshold: 3,
        source_limit: 10,
        token_ttl_secs: 7200,
        session_ttl_secs: 3600,
        trusted_proxy_count: 1,
        notifications_enabled: true,
        notification_timeout_secs: Some(5),
        notification_max_attempts: Some(4),
        notification_authenticated: true,
        high_ack_secs: Some(300),
        warning_ack_secs: Some(900),
        resolution_secs: Some(3600),
        escalation_notify: Some(false),
        archive_interval_secs: Some(60),
        archive_keep_last: Some(5),
        archive_max_age_days: Some(7),
    };
    let private = PolicyFingerprints {
        trusted_proxies: [111; 32],
        notification_url: [112; 32],
        notification_token_env: [113; 32],
        archive_directory: [114; 32],
    };
    (settings, private)
}

#[test]
fn security_snapshot_preserves_site_local_evidence_and_verifies_the_action_sequence() {
    use iota_storage::{AlertAction, AlertChange, PolicyRejection};

    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let mut db = SqliteSiteStore::open(&database).unwrap();
    let (settings, private) = policy_evidence();
    db.record_policy_decision("lab", 1, 1, Ok((&settings, &private)))
        .unwrap();
    db.record_policy_decision("other", 2, 1, Err(PolicyRejection::RestartRequired))
        .unwrap();
    let rejection = db
        .record_policy_decision("lab", 3, 1, Err(PolicyRejection::InvalidConfig))
        .unwrap();
    for name in ["lab", "other"] {
        db.record_archive_result(name, 10, false).unwrap();
        db.record_archive_result(name, 11, false).unwrap();
        db.record_archive_result(name, 12, true).unwrap();
        let id = db.security_incidents(name, None, None, 1).unwrap().items[0].id;
        for (revision, action) in [
            (0, AlertAction::Acknowledge),
            (1, AlertAction::Note),
            (2, AlertAction::Resolve),
        ] {
            db.handle_security_incident(
                name,
                id,
                &AlertChange {
                    action,
                    expected_revision: revision,
                    request_id: format!("req-{revision}"),
                    note: format!("{name}-note-{revision}"),
                },
                "auditor",
                15 - revision,
            )
            .unwrap();
        }
    }
    drop(db);
    let before = fs::read(&database).unwrap();
    let result = archive(path, "private.jsonl");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(before == fs::read(&database).unwrap());
    let printed: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(printed["policy_audits"], 2);
    assert_eq!(printed["incidents"], 3);
    assert_eq!(printed["incident_actions"], 3);
    assert_eq!(printed["dead_letters"], 0);
    assert_eq!(printed["notification_retries"], 0);
    assert_eq!(printed["escalation_events"], 0);
    assert_eq!(printed["incident_assignments"], 0);
    let text = fs::read_to_string(path.join("private.jsonl")).unwrap();
    for forbidden in [
        "other-note",
        "restart_required",
        "fingerprints",
        "111,111",
        "112,112",
        "113,113",
        "114,114",
    ] {
        assert!(!text.contains(forbidden));
    }
    let rows: Vec<Value> = text
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows[0]["version"], 5);
    assert!(rows[0].get("automatic").is_none());
    assert_eq!(rows[6]["type"], "policy_audit");
    assert_eq!(rows[6]["entry"]["after"], json!(settings));
    assert_eq!(rows[7]["entry"]["reason"], "invalid_config");
    assert_eq!(rows[7]["entry"]["id"], rejection);
    assert_eq!(rows[8]["kind"], "auth_failure");
    assert_eq!(rows[9]["kind"], "policy_rejected");
    assert_eq!(rows[9]["reference"], rejection);
    assert_eq!(rows[10]["kind"], "archive_failure");
    assert_eq!(rows[10]["occurrences"], 2);
    assert_eq!(rows[10]["recovered_at_ms"], 12);
    assert_eq!(rows[10]["escalation"]["severity"], "high");
    assert_eq!(rows[10]["escalation"]["opened_at_ms"], 10);
    assert_eq!(rows[10]["escalation"]["resolution_secs"], 3600);
    assert_eq!(rows[10]["escalation"]["ack_due_at_ms"], 300_010);
    assert_eq!(rows[10]["escalation"]["resolution_due_at_ms"], 3_600_015);
    for (offset, action) in ["acknowledge", "note", "resolve"].iter().enumerate() {
        let row = &rows[11 + offset];
        assert_eq!(row["type"], "incident_action");
        assert_eq!(row["incident_id"], rows[10]["id"]);
        assert_eq!(row["revision"], offset + 1);
        assert_eq!(row["action"], *action);
        assert_eq!(row["note"], format!("lab-note-{offset}"));
        assert_eq!(row["actor_id"], "auditor");
        assert_eq!(row["request_id"], format!("req-{offset}"));
    }
    assert_eq!(rows[14], printed);
    fs::rename(database, path.join("offline.sqlite")).unwrap();
    let verified = verify(path, "private.jsonl");
    assert!(verified.status.success());
    assert_eq!(verified.stdout, result.stdout);

    // Recompute the checksum to exercise chronology checks independently.
    let (body, _) = text.trim_end().rsplit_once('\n').unwrap();
    for bad in [
        body.replace("\"version\":5", "\"version\":3"),
        body.replace("\"escalated_at_ms\":null", "\"escalated_at_ms\":1"),
        body.replace("\"revision\":3", "\"revision\":4"),
        body.replace("\"action\":\"note\"", "\"action\":\"resolve\""),
        body.replace("\"outcome\":\"rejected\"", "\"outcome\":\"applied\""),
        body.replace("\"recovered_at_ms\":12", "\"recovered_at_ms\":9"),
    ] {
        assert_ne!(bad, body);
        let mut tail = printed.clone();
        tail["sha256"] = json!(format!("{:x}", Sha256::digest(format!("{bad}\n"))));
        let original = text.lines().last().unwrap();
        let line = original.replace(
            printed["sha256"].as_str().unwrap(),
            tail["sha256"].as_str().unwrap(),
        );
        fs::write(path.join("bad.jsonl"), format!("{bad}\n{line}\n")).unwrap();
        assert!(!verify(path, "bad.jsonl").status.success());
    }
}

#[test]
fn rotation_accepts_old_and_new_automatic_snapshots_and_preserves_manual_v5() {
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let schedule = ArchivePolicy {
        keep_last: 1,
        ..policy(path)
    };
    let file = |time| scheduled(&schedule, "lab", time);
    assert!(schedule.run_due(&database, "lab", 0).unwrap());
    SqliteSiteStore::open(&database)
        .unwrap()
        .record_archive_result("lab", 1, false)
        .unwrap();
    assert!(!schedule.run_due(&database, "lab", 999).unwrap());
    let read_header = |file| {
        let text = fs::read_to_string(file).unwrap();
        serde_json::from_str::<Value>(text.lines().next().unwrap()).unwrap()
    };
    assert!(schedule.run_due(&database, "lab", 1000).unwrap());
    assert!(!file(0).exists());
    let auto = read_header(file(1000));
    assert_eq!(auto["version"], 5);
    assert_eq!(auto["automatic"], true);
    assert!(!schedule.run_due(&database, "lab", 1999).unwrap());
    assert!(archive(path, "manual.jsonl").status.success());
    let original = path.join("manual.jsonl");
    let manual = read_header(original.clone());
    assert_eq!(manual["version"], 5);
    let stamp = manual["created_at_ms"].as_u64().unwrap();
    fs::rename(original, file(stamp)).unwrap();
    assert!(schedule.run_due(&database, "lab", stamp + 1).unwrap());
    assert!(file(stamp).exists() && file(stamp + 1).exists());
    assert!(!file(1000).exists());
    assert!(
        verify(path, file(stamp + 1).to_str().unwrap())
            .status
            .success()
    );
}

#[test]
fn previous_security_format_still_verifies_and_rotates() {
    // A v3 file with the original summary fields, before severity and retry evidence.
    let dir = site();
    let path = dir.path();
    let policy = ArchivePolicy {
        keep_last: 1,
        ..policy(path)
    };
    fs::create_dir(&policy.directory).unwrap();
    let body = concat!(
        "{\"type\":\"header\",\"format\":\"iota.audit\",\"version\":3,\"schema_version\":14,\"site_id\":\"lab\",\"created_at_ms\":0,\"automatic\":true}\n",
        "{\"type\":\"incident\",\"id\":1,\"kind\":\"archive_failure\",\"reference\":null,\"first_at_ms\":0,\"last_at_ms\":0,\"occurrences\":1,\"recovered_at_ms\":null}\n",
    );
    let digest = format!("{:x}", Sha256::digest(body));
    let old = scheduled(&policy, "lab", 0);
    fs::write(&old,format!("{body}{{\"type\":\"summary\",\"operations\":0,\"auth_windows\":0,\"policy_audits\":0,\"incidents\":1,\"incident_actions\":0,\"sha256\":\"{digest}\"}}\n")).unwrap();
    assert!(verify(path, old.to_str().unwrap()).status.success());
    let database = path.join("site.sqlite");
    let mut db = SqliteSiteStore::open(&database).unwrap();
    // An escalation is evidence even if there is no policy or operator history.
    assert_eq!(db.escalate_security_incidents("lab", 400_000).unwrap(), 1);
    assert!(!policy.run_due(&database, "lab", 999).unwrap());
    assert!(policy.run_due(&database, "lab", 1000).unwrap());
    assert!(!old.exists());
    let fresh = fs::read_to_string(scheduled(&policy, "lab", 1000)).unwrap();
    assert!(fresh.contains("\"version\":5"));
    assert!(fresh.contains("\"severity\":\"critical\""));
}

#[test]
fn dead_letters_include_all_rounds_and_only_their_own_retry_and_escalation_evidence() {
    use iota_storage::{AlertAction, AlertChange};
    let root = site();
    let path = root.path();
    let mut db = SqliteSiteStore::open(path.join("site.sqlite")).unwrap();
    let destination = "f".repeat(64);
    for site in ["other", "lab"] {
        db.record_peer_failure_with_notification(
            site,
            None,
            130_000,
            AuthPolicy {
                alert_threshold: 1,
                ..Default::default()
            },
            Some(&destination),
        )
        .unwrap();
        let job = db
            .claim_auth_notification_with_limit(site, &destination, 130_000, 1)
            .unwrap()
            .unwrap();
        db.finish_auth_notification(job, false).unwrap();
        let letter = db
            .notification_dead_letters(site, Some(&destination), None, 1)
            .unwrap()
            .items
            .remove(0);
        db.retry_notification(
            site,
            letter.id,
            Some(&destination),
            &format!("{site}-retry"),
            "operator",
            130_010,
        )
        .unwrap();
        db.claim_auth_notification_with_limit(site, &destination, 130_020, 1)
            .unwrap()
            .unwrap();
        assert_eq!(db.expire_notification_leases(site, 190_020).unwrap(), 1);
        for (revision, action) in [(0, AlertAction::Acknowledge), (1, AlertAction::Note)] {
            db.handle_security_incident(
                site,
                letter.incident_id,
                &AlertChange {
                    action,
                    expected_revision: revision,
                    request_id: format!("req-{revision}"),
                    note: "received".into(),
                },
                "operator",
                1_030_000 + revision,
            )
            .unwrap();
        }
        db.escalate_security_incidents(site, 4_630_000).unwrap();
    }
    drop(db);
    let result = archive(path, "rounds.jsonl");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let printed: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(printed["dead_letters"], 2);
    assert_eq!(printed["notification_retries"], 1);
    assert_eq!(printed["incident_actions"], 2);
    assert_eq!(verify(path, "rounds.jsonl").stdout, result.stdout);
    let text = fs::read_to_string(path.join("rounds.jsonl")).unwrap();
    assert!(!text.contains(&destination) && !text.contains("other-retry"));
    let records: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let offset = records
        .iter()
        .position(|r| r["kind"] == "notification_failure")
        .unwrap();
    let incident = &records[offset];
    assert_eq!(
        incident["escalation"],
        json!({
            "opened_at_ms":130_000,"resolution_secs":3600,
            "severity":"critical","ack_due_at_ms":1_030_000,"escalated_at_ms":1_030_000,
            "resolution_due_at_ms":4_630_000,"resolution_escalated_at_ms":4_630_000
        })
    );
    let first = &records[offset + 1];
    let second = &records[offset + 2];
    for letter in [first, second] {
        assert_eq!(letter["type"], "dead_letter");
        assert_eq!(letter["incident_id"], incident["id"]);
        assert_eq!(letter["first_at_ms"], incident["reference"]);
    }
    assert_eq!(first["reason"], "delivery_failed");
    assert_eq!(first["attempts"], 1);
    assert_eq!(
        first["retry"],
        json!({"request_id":"lab-retry","actor_id":"operator","recorded_at_ms":130_010})
    );
    assert_eq!(second["reason"], "lease_expired");
    assert_eq!(second["attempts"], 2);
    assert_eq!(second["dead_at_ms"], 190_020);
    assert_eq!(second.get("retry"), Some(&Value::Null));
    assert_eq!(records[offset + 3]["type"], "incident_action");
    assert_eq!(records[offset + 4]["type"], "incident_action");

    let (body, tail) = text.trim_end().rsplit_once('\n').unwrap();
    for invalid in [
        body.replace("\"reason\":\"lease_expired\"", "\"reason\":\"other\""),
        body.replace("\"attempts\":2", "\"attempts\":1"),
        body.replace("\"dead_at_ms\":190020", "\"dead_at_ms\":129999"),
        body.replace(
            "\"resolution_escalated_at_ms\":4630000",
            "\"resolution_escalated_at_ms\":1",
        ),
        body.replace("\"request_id\":\"lab-retry\"", "\"request_id\":\"\""),
        body.replace("\"first_at_ms\":130000", "\"first_at_ms\":129999"),
    ] {
        assert_ne!(body, invalid);
        let hash = format!("{:x}", Sha256::digest(format!("{invalid}\n")));
        let tail = tail.replace(printed["sha256"].as_str().unwrap(), &hash);
        fs::write(
            path.join("bad-rounds.jsonl"),
            format!("{invalid}\n{tail}\n"),
        )
        .unwrap();
        assert!(!verify(path, "bad-rounds.jsonl").status.success());
    }
}

#[test]
fn v4_dead_letter_archive_still_verifies_and_rotates() {
    let dir = site();
    let path = dir.path();
    let policy = ArchivePolicy {
        keep_last: 1,
        ..policy(path)
    };
    fs::create_dir(&policy.directory).unwrap();
    let body = concat!(
        r#"{"type":"header","format":"iota.audit","version":4,"schema_version":15,"site_id":"lab","created_at_ms":0,"automatic":true}"#,
        "\n",
        r#"{"type":"incident","id":1,"kind":"notification_failure","reference":1,"first_at_ms":3,"last_at_ms":3,"occurrences":1,"recovered_at_ms":null,"escalation":{"severity":"critical","ack_due_at_ms":900003,"escalated_at_ms":null,"resolution_due_at_ms":null,"resolution_escalated_at_ms":null}}"#,
        "\n",
        r#"{"type":"dead_letter","id":1,"incident_id":1,"first_at_ms":1,"triggered_at_ms":2,"dead_at_ms":3,"attempts":1,"reason":"delivery_failed","retry":null}"#,
        "\n",
    );
    let digest = format!("{:x}", Sha256::digest(body));
    let old = scheduled(&policy, "lab", 0);
    let tail = format!(
        r#"{{"type":"summary","operations":0,"auth_windows":0,"policy_audits":0,"incidents":1,"incident_actions":0,"dead_letters":1,"notification_retries":0,"sha256":"{digest}"}}"#
    );
    fs::write(&old, format!("{body}{tail}\n")).unwrap();
    assert!(verify(path, old.to_str().unwrap()).status.success());
    let database = path.join("site.sqlite");
    let mut db = SqliteSiteStore::open(&database).unwrap();
    db.record_archive_result("lab", 1, false).unwrap();
    assert!(!policy.run_due(&database, "lab", 999).unwrap());
    assert!(policy.run_due(&database, "lab", 1000).unwrap());
    assert!(!old.exists());
    let fresh = fs::read_to_string(scheduled(&policy, "lab", 1000)).unwrap();
    assert!(fresh.contains("\"version\":5"));
}

#[test]
fn assignments_alone_select_v5_and_releases_survive_offline_verification() {
    use iota_storage::AssignmentChange;
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let mut db = SqliteSiteStore::open(&database).unwrap();
    let incident = db
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(incident.opened_at_ms, 14);
    for (expected_revision, assignee_id) in [(0, Some("credential-only".into())), (1, None)] {
        db.assign_security_incident(
            "lab",
            incident.id,
            &AssignmentChange {
                assignee_id,
                expected_revision,
                request_id: format!("handoff-{expected_revision}"),
            },
            "credential-only",
            1,
            100 + expected_revision,
        )
        .unwrap();
    }
    drop(db);
    let output = archive(path, "assignments.jsonl");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let counts: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(counts["incident_assignments"], 2);
    assert_eq!(counts["incident_actions"], 0);
    assert_eq!(counts["escalation_events"], 0);
    assert_eq!(verify(path, "assignments.jsonl").stdout, output.stdout);
    let raw = fs::read_to_string(path.join("assignments.jsonl")).unwrap();
    let lines: Vec<Value> = raw
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines[0]["version"], 5);
    let rows: Vec<_> = lines
        .iter()
        .filter(|v| v["type"] == "incident_assignment")
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0],
        &json!({
            "type":"incident_assignment","incident_id":incident.id,"revision":1,
            "actor_id":"credential-only","assignee_id":"credential-only",
            "recorded_at_ms":100,"request_id":"handoff-0",
        })
    );
    assert_eq!(rows[1]["revision"], 2);
    assert_eq!(rows[1].get("assignee_id"), Some(&Value::Null));
    assert!(!raw.contains(&"ab".repeat(32)));
    let (body, tail) = raw.trim_end().rsplit_once('\n').unwrap();
    for invalid in [
        body.replace("\"revision\":2", "\"revision\":3"),
        body.replace(
            "\"assignee_id\":null",
            "\"assignee_id\":\"credential-only\"",
        ),
        body.replace("\"incident_id\":1", "\"incident_id\":0"),
        body.replace("\"resolution_secs\":3600", "\"resolution_secs\":0"),
    ] {
        assert_ne!(body, invalid);
        let hash = format!("{:x}", Sha256::digest(format!("{invalid}\n")));
        let tail = tail.replace(counts["sha256"].as_str().unwrap(), &hash);
        fs::write(path.join("bad.jsonl"), format!("{invalid}\n{tail}\n")).unwrap();
        assert!(!verify(path, "bad.jsonl").status.success());
    }
}

#[test]
fn escalation_delivery_history_is_bound_to_its_stage_and_assignment() {
    use iota_storage::{AlertAction, AlertChange, AssignmentChange, PolicyRejection};
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let destination = "e".repeat(64);
    let mut store = SqliteSiteStore::open(&database).unwrap();
    // The existing authentication window keeps its initial, longer deadline.
    // A policy rejection below uses both shorter configured deadlines.
    let (defaults, private) = policy_evidence();
    let snapshot = PolicySummary {
        high_ack_secs: Some(1),
        warning_ack_secs: Some(2),
        resolution_secs: Some(3),
        escalation_notify: Some(true),
        ..defaults
    };
    store
        .record_policy_with_destination("lab", 1, 1, Ok((&snapshot, &private)), Some(&destination))
        .unwrap();
    store
        .record_policy_decision("lab", 20, 1, Err(PolicyRejection::InvalidConfig))
        .unwrap();
    let incident = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(incident.ack_due_at_ms, 2020);
    store
        .assign_security_incident(
            "lab",
            incident.id,
            &AssignmentChange {
                assignee_id: Some("credential-only".into()),
                expected_revision: 0,
                request_id: "take".into(),
            },
            "credential-only",
            1,
            2020,
        )
        .unwrap();
    store
        .handle_security_incident(
            "lab",
            incident.id,
            &AlertChange {
                action: AlertAction::Acknowledge,
                expected_revision: 0,
                request_id: "acknowledge".into(),
                note: "".into(),
            },
            "credential-only",
            2020,
        )
        .unwrap();
    let deliver = |store: &SqliteSiteStore, now, success| {
        let job = store
            .claim_auth_notification_with_limit("lab", &destination, now, 1)
            .unwrap()
            .unwrap();
        store.finish_auth_notification(job, success).unwrap();
    };
    deliver(&store, 2020, false);
    let letter = store
        .notification_dead_letters("lab", Some(&destination), None, 1)
        .unwrap()
        .items
        .remove(0);
    store
        .retry_notification(
            "lab",
            letter.id,
            Some(&destination),
            "resend",
            "credential-only",
            2021,
        )
        .unwrap();
    deliver(&store, 2021, true);
    assert_eq!(store.escalate_security_incidents("lab", 5020).unwrap(), 1);
    deliver(&store, 5020, false);
    drop(store);

    let output = archive(path, "stages.jsonl");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let counts: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(counts["escalation_events"], 2);
    assert_eq!(counts["incident_assignments"], 1);
    assert_eq!(counts["incident_actions"], 1);
    assert_eq!(counts["dead_letters"], 2);
    assert_eq!(counts["notification_retries"], 1);
    assert_eq!(verify(path, "stages.jsonl").stdout, output.stdout);
    let text = fs::read_to_string(path.join("stages.jsonl")).unwrap();
    assert!(!text.contains(&destination));
    let rows: Vec<Value> = text
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let offset = rows
        .iter()
        .position(|r| r["kind"] == "policy_rejected")
        .unwrap();
    let rows = &rows[offset..];
    assert_eq!(rows[0]["escalation"]["resolution_secs"], 3);
    assert_eq!(rows[0]["escalation"]["opened_at_ms"], 20);
    assert_eq!(
        rows[1],
        json!({"type":"escalation_event","incident_id":incident.id,
        "stage":"ack","deadline_ms":2020,"severity":"high","delivered_at_ms":2021})
    );
    assert_eq!(
        rows[2],
        json!({"type":"escalation_event","incident_id":incident.id,
        "stage":"resolution","deadline_ms":5020,"severity":"critical","delivered_at_ms":null})
    );
    assert_eq!(rows[3]["escalation_stage"], "ack");
    assert_eq!(rows[3]["attempts"], 1);
    assert_eq!(rows[3]["retry"]["request_id"], "resend");
    assert_eq!(rows[4]["escalation_stage"], "resolution");
    assert_eq!(rows[4]["attempts"], 1);
    assert!(rows[4]["retry"].is_null());
    assert_eq!(rows[5]["type"], "incident_assignment");
    assert_eq!(rows[6]["type"], "incident_action");

    let (body, tail) = text.trim_end().rsplit_once('\n').unwrap();
    for invalid in [
        body.replace("\"stage\":\"resolution\"", "\"stage\":\"ack\""),
        body.replace(
            "\"escalation_stage\":\"resolution\"",
            "\"escalation_stage\":\"ack\"",
        ),
        body.replace("\"deadline_ms\":2020", "\"deadline_ms\":5020"),
        body.replace("\"delivered_at_ms\":2021", "\"delivered_at_ms\":2019"),
        body.replace("\"resolution_secs\":3}", "\"resolution_secs\":4}"),
        body.replace("\"triggered_at_ms\":5020", "\"triggered_at_ms\":5019"),
    ] {
        assert_ne!(body, invalid);
        let hash = format!("{:x}", Sha256::digest(format!("{invalid}\n")));
        let tail = tail.replace(counts["sha256"].as_str().unwrap(), &hash);
        fs::write(path.join("bad-stage.jsonl"), format!("{invalid}\n{tail}\n")).unwrap();
        assert!(!verify(path, "bad-stage.jsonl").status.success());
    }
}

#[test]
fn v6_exports_rotation_and_manual_handover_against_the_original_roster() {
    use iota_storage::{AssignmentChange, DutyScheduleChange};
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let mut store = SqliteSiteStore::open(&database).unwrap();
    let admin = "credential-only";
    let member = AccountRecord {
        actor_id: "night".into(),
        roles: vec!["operator".into(), "auditor".into()],
        enabled: true,
        token_hash: Some([0xef; 32]),
        token_expires_at_ms: Some(999_999),
        revision: 1,
    };
    store
        .change_account("lab", &member, admin, 1, "account.create", 50)
        .unwrap();
    let schedule = DutyScheduleChange {
        enabled: true,
        starts_at_ms: 100,
        shift_secs: 60,
        members: vec![admin.into(), member.actor_id.clone()],
        expected_revision: 0,
        request_id: "schedule-1".into(),
    };
    store
        .set_duty_schedule("lab", &schedule, admin, 1, 99)
        .unwrap();
    for now in [100, 60_099, 60_100, 60_100] {
        store.rotate_duty("lab", now).unwrap();
    }
    let incident = store
        .security_incidents("lab", None, None, 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(incident.assignment_revision, 2);
    assert_eq!(incident.assignee_id.as_deref(), Some("night"));
    store
        .assign_security_incident(
            "lab",
            incident.id,
            &AssignmentChange {
                assignee_id: None,
                expected_revision: 2,
                request_id: "manual-release".into(),
            },
            admin,
            1,
            60101,
        )
        .unwrap();
    let disabled = DutyScheduleChange {
        enabled: false,
        expected_revision: 1,
        request_id: "pause".into(),
        members: vec![],
        ..schedule
    };
    store
        .set_duty_schedule("lab", &disabled, admin, 1, 60_102)
        .unwrap();
    drop(store);

    let output = archive(path, "rotation.jsonl");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let counts: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(counts["duty_schedules"], 2);
    assert_eq!(counts["incident_assignments"], 3);
    assert_eq!(verify(path, "rotation.jsonl").stdout, output.stdout);
    let raw = fs::read_to_string(path.join("rotation.jsonl")).unwrap();
    assert!(!raw.contains(&"ef".repeat(32)));
    assert!(!raw.contains("read_at_ms"));
    let lines: Vec<Value> = raw
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines[0]["version"], 6);
    let roster = lines
        .iter()
        .position(|v| v["type"] == "duty_schedule")
        .unwrap();
    assert_eq!(lines[roster]["members"], json!([admin, "night"]));
    assert_eq!(lines[roster]["revision"], 1);
    assert_eq!(lines[roster + 1]["enabled"], false);
    assert_eq!(lines[roster + 1]["revision"], 2);
    assert_eq!(lines[roster + 2]["type"], "incident");
    let assignments = &lines[roster + 3..roster + 6];
    assert_eq!(assignments[0]["reason"], "automatic");
    assert!(assignments[0].get("previous_assignee_id").is_none());
    assert_eq!(assignments[0]["shift_start_ms"], 100);
    assert_eq!(assignments[1]["previous_assignee_id"], admin);
    assert_eq!(assignments[1]["actor_id"], "@rotation");
    assert_eq!(assignments[1]["assignee_id"], "night");
    assert_eq!(assignments[1]["reason"], "rotation");
    assert_eq!(assignments[1]["schedule_revision"], 1);
    assert_eq!(assignments[1]["shift_start_ms"], 60100);
    assert_eq!(assignments[2]["reason"], "manual");
    assert_eq!(assignments[2]["previous_assignee_id"], "night");
    assert_eq!(assignments[2]["assignee_id"], Value::Null);
    assert!(assignments[2].get("schedule_revision").is_none());

    // Recompute the checksum so these failures test cross-record checks.
    let (body, tail) = raw.trim_end().rsplit_once('\n').unwrap();
    for invalid in [
        body.replace("\"version\":6", "\"version\":5"),
        body.replace("\"shift_secs\":60", "\"shift_secs\":0"),
        body.replace(
            "[\"credential-only\",\"night\"]",
            "[\"credential-only\",\"credential-only\"]",
        ),
        body.replace(
            "[\"credential-only\",\"night\"]",
            "[\"credential-only\",\"outsider\"]",
        ),
        body.replace("\"schedule_revision\":1", "\"schedule_revision\":2"),
        body.replace("\"schedule_revision\":1", "\"schedule_revision\":0"),
        body.replace("\"shift_start_ms\":60100", "\"shift_start_ms\":100"),
        body.replace("\"shift_start_ms\":60100", "\"shift_start_ms\":60099"),
        body.replace(
            "\"previous_assignee_id\":\"night\"",
            "\"previous_assignee_id\":\"other\"",
        ),
        body.replace("\"actor_id\":\"@rotation\"", "\"actor_id\":\"night\""),
        body.replace("\"reason\":\"rotation\"", "\"reason\":\"manual\""),
        body.replace("\"reason\":\"rotation\"", "\"reason\":\"unavailable\""),
        body.replace("\"reason\":\"automatic\"", "\"reason\":\"rotation\""),
        body.replace("\"request_id\":\"@rotation/", "\"request_id\":\"@other/"),
    ] {
        assert_ne!(body, invalid);
        let hash = format!("{:x}", Sha256::digest(format!("{invalid}\n")));
        let tail = tail.replace(counts["sha256"].as_str().unwrap(), &hash);
        fs::write(
            path.join("bad-rotation.jsonl"),
            format!("{invalid}\n{tail}\n"),
        )
        .unwrap();
        assert!(!verify(path, "bad-rotation.jsonl").status.success());
    }
}

#[test]
fn site_scoped_schedule_selects_v6_before_first_shift_and_rotates_v5() {
    use iota_storage::DutyScheduleChange;
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let mut store = SqliteSiteStore::open(&database).unwrap();
    store.record_archive_result("lab", 1, false).unwrap();
    let mut policy = policy(path);
    policy.keep_last = 1;
    let file = |time| scheduled(&policy, "lab", time);
    assert!(policy.run_due(&database, "lab", 10).unwrap());
    assert!(
        fs::read_to_string(file(10))
            .unwrap()
            .contains("\"version\":5")
    );
    let schedule = DutyScheduleChange {
        enabled: true,
        starts_at_ms: 10000,
        shift_secs: 60,
        members: vec!["credential-only".into()],
        expected_revision: 0,
        request_id: "future".into(),
    };
    store
        .set_duty_schedule("lab", &schedule, "credential-only", 1, 20)
        .unwrap();
    store
        .initialize_accounts(
            "other",
            &[AccountRecord {
                actor_id: "other-admin".into(),
                roles: vec!["admin".into()],
                enabled: true,
                token_hash: Some([0x90; 32]),
                token_expires_at_ms: Some(999_999),
                revision: 1,
            }],
        )
        .unwrap();
    store
        .set_duty_schedule(
            "other",
            &DutyScheduleChange {
                members: vec!["other-admin".into()],
                ..schedule
            },
            "other-admin",
            1,
            30,
        )
        .unwrap();
    assert!(!policy.run_due(&database, "lab", 1009).unwrap());
    assert!(policy.run_due(&database, "lab", 1010).unwrap());
    assert!(!file(10).exists());
    let raw = fs::read_to_string(file(1010)).unwrap();
    assert!(raw.contains("\"version\":6"));
    assert!(raw.contains("\"duty_schedules\":1"));
    assert!(raw.contains("\"incident_assignments\":0"));
    assert!(!raw.contains("other-admin"));
    assert!(!policy.run_due(&database, "lab", 2009).unwrap());
    assert!(policy.run_due(&database, "lab", 2010).unwrap());
    assert!(!file(1010).exists());
}

#[test]
fn v6_preserves_same_shift_fallback_and_loss_of_all_eligible_members() {
    use iota_storage::DutyScheduleChange;
    let root = site();
    let path = root.path();
    let database = path.join("site.sqlite");
    let mut store = SqliteSiteStore::open(&database).unwrap();
    let admin = "credential-only";
    for (actor, expires_at, byte) in [("first", 100, 1), ("backup", 110, 2)] {
        store
            .change_account(
                "lab",
                &AccountRecord {
                    actor_id: actor.into(),
                    roles: vec!["operator".into(), "auditor".into()],
                    enabled: true,
                    token_hash: Some([byte; 32]),
                    token_expires_at_ms: Some(expires_at),
                    revision: 1,
                },
                admin,
                1,
                "account.create",
                50,
            )
            .unwrap();
    }
    store
        .set_duty_schedule(
            "lab",
            &DutyScheduleChange {
                expected_revision: 0,
                enabled: true,
                starts_at_ms: 60,
                shift_secs: 60,
                members: vec!["first".into(), "backup".into()],
                request_id: "fallback".into(),
            },
            admin,
            1,
            60,
        )
        .unwrap();
    store.rotate_duty("lab", 60).unwrap();
    store.rotate_duty("lab", 100).unwrap();
    store.rotate_duty("lab", 110).unwrap();
    let output = archive(path, "fallback.jsonl");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(verify(path, "fallback.jsonl").stdout, output.stdout);
    let assignments: Vec<Value> = fs::read_to_string(path.join("fallback.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|v| v["type"] == "incident_assignment")
        .collect();
    assert_eq!(assignments.len(), 3);
    assert_eq!(assignments[0]["assignee_id"], "first");
    assert_eq!(assignments[1]["reason"], "unavailable");
    assert_eq!(assignments[1]["assignee_id"], "backup");
    assert_eq!(assignments[2]["reason"], "unavailable");
    assert_eq!(assignments[2]["previous_assignee_id"], "backup");
    assert_eq!(assignments[2]["assignee_id"], Value::Null);
}
