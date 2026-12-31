//! Audit export uses a fresh schema on IOTA_TIMESCALE_TEST_URL. JSONL verification
//! and configuration checks also run without a database.
#![cfg(unix)]

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use common::TestDb;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use iota_site_runtime::archive::ArchivePolicy;
use iota_storage::{
    AccountRecord, AuthPolicy, OperationStart, PolicyFingerprints, PolicySummary,
    PostgresSiteStore, TimescaleDbConfig,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn site() -> Option<(TempDir, TestDb)> {
    let database = TestDb::new()?;
    database.init();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    fs::write(
        path.join("site.toml"),
        "[site]\nid='lab'\ndatabase_url_env='IOTA_ARCHIVE_TEST_URL'\n[http]\nmanage_accounts=true\n",
    )
    .unwrap();
    let mut db = PostgresSiteStore::from_client(database.client());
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
    Some((dir, database))
}

fn archive(dir: &Path, database: &TestDb, output: &str) -> Output {
    // A session that defaults to read-only also catches accidental schema bootstrap.
    let read_only = format!("{}%20-cdefault_transaction_read_only%3Don", database.url);
    archive_with_url(dir, &read_only, output)
}

fn archive_with_url(dir: &Path, url: &str, output: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_iota"))
        .current_dir(dir)
        .env("IOTA_ARCHIVE_TEST_URL", url)
        .env("IOTA_CONFIG_SITE__ID", "other")
        .env(
            "IOTA_CONFIG_SITE__DATABASE_URL_ENV",
            "UNSET_ARCHIVE_TEST_URL",
        )
        .env_remove("UNSET_ARCHIVE_TEST_URL")
        .args(["archive-audit", "--config", "site.toml", "--output", output])
        .output()
        .unwrap()
}

fn verify(dir: &Path, input: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_iota"))
        .current_dir(dir)
        .env_remove("IOTA_ARCHIVE_TEST_URL")
        .env_remove("IOTA_TIMESCALE_TEST_URL")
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
    let Some((dir, db)) = site() else { return };
    let path = dir.path();
    let printed = summary(archive(path, &db, "audit.jsonl"));
    assert_eq!(printed["operations"], 3);
    assert_eq!(printed["auth_windows"], 2);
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
    assert_eq!(
        rows[0]["schema_version"],
        iota_storage::TIMESCALE_SCHEMA_VERSION
    );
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
    drop(db);
    fs::remove_file(path.join("site.toml")).unwrap();
    assert_eq!(summary(verify(path, "audit.jsonl")), printed);
}

#[test]
fn verify_rejects_corruption_truncation_extra_lines_and_inconsistent_counts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let body = concat!(
        r#"{"type":"header","format":"iota.audit","version":1,"schema_version":12,"site_id":"lab","created_at_ms":0}"#,
        "\n",
        r#"{"type":"operation","id":1,"actor_id":"alice","roles":["admin"],"action":"test","resource":"test","recorded_at_ms":1,"status_code":null,"target":null}"#,
        "\n",
        r#"{"type":"operation","id":2,"actor_id":"alice","roles":["admin"],"action":"test","resource":"test","recorded_at_ms":2,"status_code":200,"target":null}"#,
        "\n",
    );
    let digest = format!("{:x}", Sha256::digest(body));
    let text = format!(
        "{body}{{\"type\":\"summary\",\"operations\":2,\"auth_windows\":0,\"sha256\":\"{digest}\"}}\n"
    );
    fs::write(path.join("audit.jsonl"), &text).unwrap();
    assert_eq!(summary(verify(path, "audit.jsonl"))["operations"], 2);
    let mut lines: Vec<_> = text.lines().collect();
    lines.swap(1, 2);
    for bad in [
        text.replace("alice", "alice2"),
        text.replace("\"operations\":2", "\"operations\":4"),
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
fn archive_rejects_existing_files_aliases_and_wrong_targets() {
    let Some((dir, db)) = site() else { return };
    let path = dir.path();
    let config_file = path.join("site.toml");
    fs::write(path.join("audit.jsonl"), "existing").unwrap();
    fs::hard_link(&config_file, path.join("hardlink")).unwrap();
    symlink(&config_file, path.join("symlink")).unwrap();
    symlink("missing", path.join("dangling")).unwrap();
    for name in [
        "audit.jsonl",
        "site.toml",
        "hardlink",
        "symlink",
        "dangling",
    ] {
        assert!(!archive(path, &db, name).status.success());
    }
    assert_eq!(
        fs::read_to_string(path.join("audit.jsonl")).unwrap(),
        "existing"
    );
    assert!(!path.join("missing").exists());
    for config in [
        "id='absent'\ndatabase_url_env='IOTA_ARCHIVE_TEST_URL'",
        "database_url_env='IOTA_ARCHIVE_TEST_URL'",
        "id='lab'\ndatabase_url_env='IOTA_ARCHIVE_TEST_URL'\ndatabase_path='missing.sqlite'",
        "id='lab'\ndatabase_url_env='IOTA_ARCHIVE_TEST_URL'\ndatabase_url_file='site.toml'",
        "id='lab'",
    ] {
        fs::write(path.join("site.toml"), format!("[site]\n{config}\n")).unwrap();
        assert!(!archive(path, &db, "new.jsonl").status.success());
        assert!(!path.join("new.jsonl").exists());
    }
    assert!(!path.join("missing.sqlite").exists());
}

#[test]
fn archive_rejects_legacy_config_and_never_discloses_connection_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let invalid = "postgresql://secret-user:secret-password@";
    for setting in [
        "database_path='legacy.sqlite'",
        "database_url_env='IOTA_ARCHIVE_TEST_URL'",
    ] {
        fs::write(
            path.join("site.toml"),
            format!("[site]\nid='lab'\n{setting}\n"),
        )
        .unwrap();
        let failed = archive_with_url(path, invalid, "new.jsonl");
        assert!(!failed.status.success() && failed.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&failed.stderr).contains("secret-"));
        assert!(!path.join("legacy.sqlite").exists());
        assert!(!path.join("new.jsonl").exists());
    }
}

#[test]
fn archive_does_not_initialize_an_empty_schema() {
    let Some(db) = TestDb::new() else { return };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    fs::write(
        path.join("site.toml"),
        "[site]\nid='lab'\ndatabase_url_env='IOTA_ARCHIVE_TEST_URL'\n",
    )
    .unwrap();
    let failed = archive_with_url(path, &db.url, "new.jsonl");
    assert!(!failed.status.success() && failed.stdout.is_empty());
    assert!(!path.join("new.jsonl").exists());
    let tables: i64 = db
        .client()
        .query_one(
            "SELECT COUNT(*) FROM pg_tables WHERE schemaname=current_schema()",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(tables, 0);
}

#[test]
fn invalid_history_leaves_no_partial_archive() {
    let Some((dir, db)) = site() else { return };
    let path = dir.path();
    let mut conn = db.client();
    conn.batch_execute(
        r#"INSERT INTO operation_audit
        (site_id,actor_id,roles_json,action,resource,recorded_at_ms)
        VALUES('lab','actor','["private-value",123]','test','test',1);"#,
    )
    .unwrap();
    let count = fs::read_dir(path).unwrap().count();
    let failed = archive(path, &db, "new.jsonl");
    assert!(!failed.status.success() && failed.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("private-value"));
    assert_eq!(fs::read_dir(path).unwrap().count(), count);
}

#[test]
fn unknown_schema_is_never_migrated() {
    let Some((dir, db)) = site() else { return };
    let path = dir.path();
    let mut conn = db.client();
    conn.batch_execute("UPDATE iota_schema SET version=10")
        .unwrap();
    assert!(!archive(path, &db, "new.jsonl").status.success());
    assert!(!path.join("new.jsonl").exists());
    assert_eq!(
        conn.query_one("SELECT version FROM iota_schema", &[])
            .unwrap()
            .get::<_, i64>(0),
        10
    );
}

#[test]
fn read_only_snapshot_sees_committed_history_beyond_the_web_page_limit() {
    let Some((dir, db)) = site() else { return };
    let path = dir.path();
    let mut writer = db.client();
    writer.batch_execute(
        "INSERT INTO http_auth_history(site_id,first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures)
         SELECT 'lab',61010+(i*60000),61010+(i*60000),1,60,5,'[]',1 FROM generate_series(1,254) AS n(i);"
    ).unwrap();
    // Commit exactly two portal batches before staging the next window.
    let mut pending = writer.transaction().unwrap();
    pending.batch_execute(
        "INSERT INTO operation_results(id,status_code,target) VALUES(3,200,'uncommitted');
         INSERT INTO http_auth_history(site_id,first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures)
         VALUES('lab',19999999,19999999,1,60,5,'[]',1);"
    ).unwrap();
    let before = summary(archive(path, &db, "before.jsonl"));
    assert_eq!(before["auth_windows"], 256);
    assert!(
        !fs::read_to_string(path.join("before.jsonl"))
            .unwrap()
            .contains("uncommitted")
    );
    pending.commit().unwrap();
    let after = summary(archive(path, &db, "after.jsonl"));
    assert_eq!(after["auth_windows"], 257);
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
    let Some((root, db)) = site() else { return };
    let path = root.path();
    let database = db.config();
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
}

#[test]
fn retention_ignores_manual_snapshots_mismatched_headers_links_and_corruption() {
    let Some((root, db)) = site() else { return };
    let path = root.path();
    let database = db.config();
    let policy = ArchivePolicy {
        keep_last: 1,
        ..policy(path)
    };
    let file = |time| scheduled(&policy, "lab", time);
    assert!(policy.run_due(&database, "lab", 1000).unwrap());
    let original = fs::read(file(1000)).unwrap();
    fs::hard_link(file(1000), path.join("private-copy")).unwrap();
    symlink(path.join("site.toml"), file(1001)).unwrap();
    fs::hard_link(path.join("site.toml"), file(1002)).unwrap();
    fs::write(file(1003), "broken").unwrap();
    fs::write(file(1004), &original).unwrap();
    summary(archive(path, &db, "manual.jsonl"));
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
    assert!(fs::read(file(1002)).unwrap() == fs::read(path.join("site.toml")).unwrap());
    assert_eq!(fs::read_to_string(file(1003)).unwrap(), "broken");
    assert_eq!(fs::read(file(1000)).unwrap(), original);
    assert_eq!(fs::read(file(1004)).unwrap(), original);
    assert_eq!(fs::read(file(1005)).unwrap(), fs::read(foreign).unwrap());
    assert_eq!(fs::read(file(now - 1000)).unwrap(), manual);
    assert_eq!(fs::read(path.join("manual.jsonl")).unwrap(), manual);
}

#[test]
fn failed_scheduled_export_cannot_prune_the_prior_snapshot_or_clobber_a_collision() {
    let Some((root, db)) = site() else { return };
    let path = root.path();
    let database = db.config();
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
    db.client()
        .batch_execute("UPDATE iota_schema SET version=10")
        .unwrap();
    assert!(policy.run_due(&database, "lab", 2000).is_err());
    assert!(!file(2000).exists());
    assert_eq!(summary(verify(path, file(0).to_str().unwrap())), verified);
    assert_eq!(fs::read_dir(&policy.directory).unwrap().count(), 2);
}

#[test]
fn schedule_defaults_limits_and_restricted_directory() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let database = TimescaleDbConfig::new("postgresql://localhost:1/unused").unwrap();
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
    let Some((root, db)) = site() else { return };
    let database = db.config();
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
    use iota_storage::PolicyRejection;

    let Some((root, db)) = site() else { return };
    let path = root.path();
    let mut store = PostgresSiteStore::from_client(db.client());
    let (settings, private) = policy_evidence();
    store
        .record_policy_with_destination("lab", 1, 1, Ok((&settings, &private)), None)
        .unwrap();
    store
        .record_policy_with_destination("other", 2, 1, Err(PolicyRejection::RestartRequired), None)
        .unwrap();
    let rejection = store
        .record_policy_with_destination("lab", 3, 1, Err(PolicyRejection::InvalidConfig), None)
        .unwrap();
    // Both sites have identical incident numbers. Every child query must be site-scoped.
    let mut conn = db.client();
    conn.batch_execute(
        "INSERT INTO security_incidents
            (site_id,id,kind,first_at_ms,opened_at_ms,last_at_ms,occurrences,recovered_at_ms,severity,ack_due_at_ms,resolution_due_at_ms)
         SELECT site,100,'archive_failure',10,10,11,2,12,'high',300010,3600015 FROM (VALUES ('lab'),('other')) AS names(site);
         INSERT INTO security_incident_audit
            (site_id,incident_id,revision,action,actor_id,recorded_at_ms,request_id,note)
         SELECT site,100,rev,action,'auditor',16-rev,'req-'||(rev-1),site||'-note-'||(rev-1)
         FROM (VALUES ('lab'),('other')) AS names(site)
         CROSS JOIN (VALUES (1,'acknowledge'),(2,'note'),(3,'resolve')) AS actions(rev,action);"
    ).unwrap();
    drop(conn);
    drop(store);
    let result = archive(path, &db, "private.jsonl");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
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
    drop(db);
    fs::remove_file(path.join("site.toml")).unwrap();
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

fn insert_archive_failure(db: &TestDb) {
    db.client()
        .batch_execute(
            "INSERT INTO security_incidents
            (site_id,kind,first_at_ms,opened_at_ms,last_at_ms,occurrences,severity,ack_due_at_ms)
         VALUES ('lab','archive_failure',1,1,1,1,'high',300001)",
        )
        .unwrap();
}

#[test]
fn rotation_accepts_old_and_new_automatic_snapshots_and_preserves_manual_v5() {
    let Some((root, db)) = site() else { return };
    let path = root.path();
    let database = db.config();
    let schedule = ArchivePolicy {
        keep_last: 1,
        ..policy(path)
    };
    let file = |time| scheduled(&schedule, "lab", time);
    assert!(schedule.run_due(&database, "lab", 0).unwrap());
    insert_archive_failure(&db);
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
    assert!(archive(path, &db, "manual.jsonl").status.success());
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
    let dir = tempfile::tempdir().unwrap();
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
    let Some((_fixture, db)) = site() else { return };
    let database = db.config();
    // An escalation is evidence even if there is no policy or operator history.
    db.client().batch_execute("UPDATE security_incidents SET severity='critical',escalated_at_ms=ack_due_at_ms WHERE site_id='lab'").unwrap();
    assert!(!policy.run_due(&database, "lab", 999).unwrap());
    assert!(policy.run_due(&database, "lab", 1000).unwrap());
    assert!(!old.exists());
    let fresh = fs::read_to_string(scheduled(&policy, "lab", 1000)).unwrap();
    assert!(fresh.contains("\"version\":5"));
    assert!(fresh.contains("\"severity\":\"critical\""));
}

#[test]
fn dead_letters_include_all_rounds_and_only_their_own_retry_and_escalation_evidence() {
    let Some((root, db)) = site() else { return };
    let path = root.path();
    let destination = "f".repeat(64);
    db.client().batch_execute(
        "INSERT INTO security_incidents
            (site_id,id,kind,reference,first_at_ms,opened_at_ms,last_at_ms,occurrences,severity,
             ack_due_at_ms,escalated_at_ms,resolution_due_at_ms,resolution_escalated_at_ms)
         SELECT site,2,'notification_failure',130000,130000,130000,190020,2,'critical',
                1030000,1030000,4630000,4630000
         FROM (VALUES ('lab'),('other')) AS names(site);
         INSERT INTO http_auth_notifications (site_id,first_at_ms,destination,triggered_at_ms,due_at_ms)
         VALUES ('lab',130000,repeat('f',64),130000,130000);
         INSERT INTO notification_dead_letters
            (id,site_id,incident_id,first_at_ms,triggered_at_ms,dead_at_ms,attempts,reason)
         VALUES (1,'other',2,130000,130000,130000,1,'delivery_failed'),
                (2,'lab',2,130000,130000,130000,1,'delivery_failed'),
                (3,'lab',2,130000,130000,190020,2,'lease_expired');
         INSERT INTO notification_retries (site_id,dead_letter_id,actor_id,recorded_at_ms,request_id)
         VALUES ('other',1,'operator',130010,'other-retry'),('lab',2,'operator',130010,'lab-retry');
         INSERT INTO security_incident_audit
            (site_id,incident_id,revision,action,actor_id,recorded_at_ms,request_id,note)
         VALUES ('lab',2,1,'acknowledge','operator',1030000,'req-0','received'),
                ('lab',2,2,'note','operator',1030001,'req-1','received');"
    ).unwrap();
    let result = archive(path, &db, "rounds.jsonl");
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
    let dir = tempfile::tempdir().unwrap();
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
    let Some((_fixture, db)) = site() else { return };
    let database = db.config();
    insert_archive_failure(&db);
    assert!(!policy.run_due(&database, "lab", 999).unwrap());
    assert!(policy.run_due(&database, "lab", 1000).unwrap());
    assert!(!old.exists());
    let fresh = fs::read_to_string(scheduled(&policy, "lab", 1000)).unwrap();
    assert!(fresh.contains("\"version\":5"));
}

#[test]
fn assignments_alone_select_v5_and_releases_survive_offline_verification() {
    let Some((root, db)) = site() else { return };
    let path = root.path();
    db.client()
        .batch_execute(
            "INSERT INTO security_incident_assignments
            (site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id)
         VALUES ('lab',1,1,'credential-only','credential-only',100,'handoff-0'),
                ('lab',1,2,'credential-only',NULL,101,'handoff-1');",
        )
        .unwrap();
    let output = archive(path, &db, "assignments.jsonl");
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
            "type":"incident_assignment","incident_id":1,"revision":1,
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
    let Some((root, db)) = site() else { return };
    let path = root.path();
    let destination = "e".repeat(64);
    db.client().batch_execute(
        "INSERT INTO security_escalation_policy
            (site_id,high_ack_secs,warning_ack_secs,resolution_secs,destination,enabled_at_ms)
         VALUES ('lab',1,2,3,repeat('e',64),1);
         INSERT INTO security_incidents
            (site_id,id,kind,reference,first_at_ms,opened_at_ms,last_at_ms,occurrences,severity,
             ack_due_at_ms,escalated_at_ms,resolution_secs,resolution_due_at_ms,resolution_escalated_at_ms)
         VALUES ('lab',2,'policy_rejected',1,20,20,20,1,'critical',2020,2020,3,5020,5020);
         INSERT INTO security_escalation_events
            (site_id,incident_id,stage,deadline_ms,severity,delivered_at_ms)
         VALUES ('lab',2,'resolution',5020,'critical',NULL),('lab',2,'ack',2020,'high',2021);
         INSERT INTO notification_dead_letters
            (id,site_id,incident_id,first_at_ms,triggered_at_ms,dead_at_ms,attempts,reason,escalation_stage)
         VALUES (1,'lab',2,20,2020,2020,1,'delivery_failed','ack'),
                (2,'lab',2,20,5020,5020,1,'delivery_failed','resolution');
         INSERT INTO notification_retries (site_id,dead_letter_id,actor_id,recorded_at_ms,request_id)
         VALUES ('lab',1,'credential-only',2021,'resend');
         INSERT INTO security_incident_assignments
            (site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id)
         VALUES ('lab',2,1,'credential-only','credential-only',2020,'take');
         INSERT INTO security_incident_audit
            (site_id,incident_id,revision,action,actor_id,recorded_at_ms,request_id,note)
         VALUES ('lab',2,1,'acknowledge','credential-only',2020,'acknowledge','');"
    ).unwrap();
    let output = archive(path, &db, "stages.jsonl");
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
        json!({"type":"escalation_event","incident_id":2,
        "stage":"ack","deadline_ms":2020,"severity":"high","delivered_at_ms":2021})
    );
    assert_eq!(
        rows[2],
        json!({"type":"escalation_event","incident_id":2,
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
    let Some((root, db)) = site() else { return };
    let path = root.path();
    let admin = "credential-only";
    db.client().batch_execute(
        r#"INSERT INTO security_duty_schedules
            (site_id,revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id)
         VALUES ('lab',1,'credential-only',99,true,100,60,'["credential-only","night"]','schedule-1'),
                ('lab',2,'credential-only',60102,false,100,60,'[]','pause');
         INSERT INTO security_incident_assignments
            (site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id,reason,schedule_revision,shift_start_ms)
         VALUES ('lab',1,1,'@rotation','credential-only',100,'@rotation/1/1','automatic',1,100),
                ('lab',1,2,'@rotation','night',60100,'@rotation/1/2','rotation',1,60100),
                ('lab',1,3,'credential-only',NULL,60101,'manual-release','manual',NULL,NULL);
         INSERT INTO security_personal_notifications
            (site_id,actor_id,incident_id,revision,kind,recorded_at_ms,read_at_ms)
         VALUES ('lab','night',1,2,'assigned',60100,60101);"#
    ).unwrap();
    let output = archive(path, &db, "rotation.jsonl");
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
    assert!(!raw.contains(&"ab".repeat(32)));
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
    let Some((root, db)) = site() else { return };
    let path = root.path();
    let database = db.config();
    insert_archive_failure(&db);
    let mut policy = policy(path);
    policy.keep_last = 1;
    let file = |time| scheduled(&policy, "lab", time);
    assert!(policy.run_due(&database, "lab", 10).unwrap());
    assert!(
        fs::read_to_string(file(10))
            .unwrap()
            .contains("\"version\":5")
    );
    db.client().batch_execute(
        r#"INSERT INTO security_duty_schedules
            (site_id,revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id)
         VALUES ('lab',1,'credential-only',20,true,10000,60,'["credential-only"]','future'),
                ('other',1,'other-admin',30,true,10000,60,'["other-admin"]','future');"#
    ).unwrap();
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
    let Some((root, db)) = site() else { return };
    let path = root.path();
    db.client().batch_execute(
        r#"INSERT INTO security_duty_schedules
            (site_id,revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id)
         VALUES ('lab',1,'credential-only',60,true,60,60,'["first","backup"]','fallback');
         INSERT INTO security_incident_assignments
            (site_id,incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id,reason,schedule_revision,shift_start_ms)
         VALUES ('lab',1,1,'@rotation','first',60,'@rotation/1/1','automatic',1,60),
                ('lab',1,2,'@rotation','backup',100,'@rotation/1/2','unavailable',1,60),
                ('lab',1,3,'@rotation',NULL,110,'@rotation/1/3','unavailable',1,60);"#
    ).unwrap();
    let output = archive(path, &db, "fallback.jsonl");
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
