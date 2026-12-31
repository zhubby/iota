//! Real managed HTTP process, Unix reloads and a loopback-only notification sink.
#![cfg(unix)]

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use std::{
    fs,
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::time::sleep;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while !ready() {
        assert!(Instant::now() < deadline, "site condition timed out");
        sleep(Duration::from_millis(25)).await;
    }
}

impl Process {
    async fn start(dir: &Path, address: &str, admin: &str, webhook: &str) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_iota"))
            .args(["serve", "--config", "site.toml"])
            .current_dir(dir)
            .env_clear()
            .env("BOOT_ADMIN", admin)
            .env("WEBHOOK_AUTH", webhook)
            .env("IOTA_CONFIG_HTTP__SECURITY__WINDOW_SECS", "90")
            .stderr(Stdio::from(
                fs::File::create(dir.join("runtime.log")).unwrap(),
            ))
            .spawn()
            .unwrap();
        let mut process = Self(child);
        until(|| {
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "site stopped before HTTP was ready"
            );
            std::net::TcpStream::connect(address).is_ok()
        })
        .await;
        process
    }

    fn signal(&self, name: &str) {
        assert!(
            Command::new("kill")
                .arg(name)
                .arg(self.0.id().to_string())
                .status()
                .unwrap()
                .success()
        );
    }

    async fn reload(&self, dir: &Path, config: &str, expected: &str) {
        let log = dir.join("runtime.log");
        let start = fs::metadata(&log).unwrap().len() as usize;
        fs::write(dir.join("next.toml"), config).unwrap();
        fs::rename(dir.join("next.toml"), dir.join("site.toml")).unwrap();
        self.signal("-HUP");
        until(|| fs::read_to_string(&log).unwrap()[start..].contains(expected)).await;
    }

    async fn stop(mut self) {
        self.signal("-TERM");
        until(|| self.0.try_wait().unwrap().is_some()).await;
        assert!(self.0.wait().unwrap().success());
    }
}

async fn read(client: &Client, api: &str, token: &str, path: &str) -> Value {
    client
        .get(format!("{api}/{path}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

// Own both synchronous PostgreSQL clients outside Tokio, including during
// unwinding. Every child and restart gets the same isolated schema.
fn run_site_test(test: impl AsyncFnOnce(&Path, &mut postgres::Client)) {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("database.url"))
        .unwrap()
        .write_all(db.url.as_bytes())
        .unwrap();
    let mut sql = db.client();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(test(dir, &mut sql));
}

fn pending(db: &mut postgres::Client) -> i64 {
    tokio::task::block_in_place(|| {
        db.query_one(
            "SELECT count(*) FROM http_auth_notifications WHERE site_id='lab'",
            &[],
        )
        .unwrap()
        .get(0)
    })
}

#[test]
fn reload_is_atomic_and_activates_maintenance_without_restarting_http() {
    run_site_test(run_reload);
}

async fn run_reload(dir: &Path, db: &mut postgres::Client) {
    let admin = iota_http::generate_token().unwrap();
    let secret = iota_http::generate_token().unwrap();
    let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/private-hook", sink.local_addr().unwrap());
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = events.clone();
    let receiver = Router::new().route(
        "/private-hook",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let seen = seen.clone();
            async move {
                let mut events = seen.lock().unwrap();
                events.push((headers, body));
                if events.len() == 1 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::NO_CONTENT
                }
            }
        }),
    );
    let handler = tokio::spawn(async move { axum::serve(sink, receiver).await.unwrap() });
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let base = format!(
        r#"
[site]
id="lab"
database_url_file="database.url"
[http]
bind="{address}"
manage_accounts=true
[[http.users]]
actor_id="operator"
roles=["admin"]
token_env="BOOT_ADMIN"
"#
    );
    let updated = format!(
        r#"{}
[http.security]
window_secs=45
source_limit=2
alert_threshold=2
[http.audit_archive]
directory="private-snapshots"
interval_secs=1
keep_last=1
max_age_days=3
[http.auth_notification]
url="{url}"
token_env="WEBHOOK_AUTH"
"#,
        base.replace(
            "manage_accounts=true",
            r#"manage_accounts=true
trusted_proxies=["127.0.0.1","192.0.2.0/24"]
token_ttl_secs=180
session_ttl_secs=60"#
        )
    );
    fs::write(dir.join("site.toml"), &base).unwrap();
    let site = Process::start(dir, &address, &admin, &secret).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let api = format!("http://{address}/api/v1/sites/lab");
    let new_session = || {
        client
            .post(format!("{api}/sessions"))
            .bearer_auth(&admin)
            .json(&json!({}))
    };
    let original: Value = new_session().send().await.unwrap().json().await.unwrap();
    let session = original["token"].as_str().unwrap();
    let view = || {
        client
            .get(format!("{api}/auth/alerts"))
            .bearer_auth(session)
    };
    let first: Value = view().send().await.unwrap().json().await.unwrap();
    assert_eq!(
        first["runtime"],
        json!({"revision":1,"archive":null,"notifications_enabled":false,"trusted_proxy_count":0})
    );
    for invalid in [
        updated.replace("source_limit=2", "source_limit=0"),
        updated.replace("database.url", "wrong.url"),
        updated.replace("WEBHOOK_AUTH", "MISSING_SECRET"),
        updated.replace("127.0.0.1\",", "0.0.0.0/0\","),
        updated.replace("keep_last=1", "keep_last=0"),
        format!("{updated}\ntoken='never-log-this'"),
    ] {
        site.reload(dir, &invalid, "rejected, keeping revision 1")
            .await;
        assert_eq!(
            view().send().await.unwrap().json::<Value>().await.unwrap(),
            first
        );
        assert!(!dir.join("private-snapshots").exists());
        assert!(!dir.join("wrong.url").exists());
    }
    site.reload(dir, &updated, "reloaded, revision 2").await;
    let decisions = read(&client, &api, session, "security/policy-audit").await;
    let rows = decisions["items"].as_array().unwrap();
    assert_eq!(rows.len(), 8);
    assert_eq!(rows[7]["source"], "startup");
    assert_eq!(rows[7]["before"], Value::Null);
    assert_eq!(rows[0]["source"], "sighup");
    assert_eq!(rows[0]["revision"], 2);
    assert_eq!(rows[0]["after"]["window_secs"], 90);
    assert_eq!(rows[0]["before"], rows[7]["after"]);
    assert!(
        rows[0]["changed_fields"]
            .as_array()
            .unwrap()
            .contains(&json!("notification_url"))
    );
    for rejected in &rows[1..7] {
        assert_eq!(rejected["revision"], 1);
        assert_eq!(rejected["outcome"], "rejected");
        assert_eq!(rejected["after"], Value::Null);
        assert_eq!(rejected["before"], rows[7]["after"]);
    }
    for reason in ["invalid_config", "restart_required", "preparation_failed"] {
        assert!(rows.iter().any(|r| r["reason"] == reason));
    }
    for private in [
        &secret,
        &admin,
        session,
        "WEBHOOK_AUTH",
        "MISSING_SECRET",
        "private-",
        "192.0.2.",
        "never-log-this",
        "fingerprints",
    ] {
        assert!(!decisions.to_string().contains(private));
    }
    let incidents = read(&client, &api, session, "security/incidents").await;
    let events_rejected = incidents["items"].as_array().unwrap();
    assert_eq!(events_rejected.len(), 6);
    assert!(
        events_rejected
            .iter()
            .zip(&rows[1..7])
            .all(|(event, row)| event["kind"] == "policy_rejected"
                && event["reference"] == row["id"])
    );
    let current: Value = view().send().await.unwrap().json().await.unwrap();
    assert_eq!(
        current["policy"],
        json!({"window_secs":90,"source_limit":2,"alert_threshold":2,"token_ttl_secs":180,"session_ttl_secs":60})
    );
    assert_eq!(
        current["runtime"],
        json!({"revision":2,"trusted_proxy_count":2,"notifications_enabled":true,
        "archive":{"interval_secs":1,"keep_last":1,"max_age_days":3}})
    );
    assert!(!current.to_string().contains("private-"));
    let issued: Value = new_session().send().await.unwrap().json().await.unwrap();
    let issued = &issued["session"];
    assert_eq!(
        issued["expires_at_ms"].as_u64().unwrap() - issued["created_at_ms"].as_u64().unwrap(),
        60_000
    );
    let old: Value = client
        .get(format!("{api}/me"))
        .bearer_auth(session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        old["session_expires_at_ms"],
        original["session"]["expires_at_ms"]
    );
    let forwarded = |source: &str, token: &str| {
        client
            .get(format!("{api}/me"))
            .header(
                "X-Forwarded-For",
                format!("203.0.113.55, {source}, 192.0.2.9"),
            )
            .bearer_auth(token)
    };
    for (source, token, code) in [
        ("198.51.100.5", "invalid", 401),
        ("::ffff:198.51.100.5", "invalid", 401),
        ("198.51.100.5", session, 429),
        ("198.51.100.6", session, 200),
    ] {
        assert_eq!(
            forwarded(source, token).send().await.unwrap().status(),
            code
        );
    }
    let report: Value = view().send().await.unwrap().json().await.unwrap();
    assert_eq!(
        report["items"][0]["sources"],
        json!([{"source":"198.51.100.5","failures":2}])
    );
    until(|| {
        fs::read_to_string(dir.join("runtime.log"))
            .unwrap()
            .contains("retry scheduled")
    })
    .await;
    assert_eq!(pending(db), 1);
    let monitor = read(&client, &api, session, "security/status").await;
    assert_eq!(monitor["queue"]["waiting"], 1);
    assert_eq!(monitor["queue"]["retried"], 1);
    let failure = read(&client, &api, session, "security/incidents").await;
    assert_eq!(failure["items"][0]["kind"], "notification_failure");
    assert_eq!(failure["items"][1]["kind"], "auth_failure");
    assert_eq!(
        failure["items"][0]["reference"],
        report["items"][0]["first_at_ms"]
    );
    let snapshots = dir.join("private-snapshots");
    until(|| {
        let paths: Vec<_> = fs::read_dir(&snapshots)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        paths.len() == 1
            && fs::read_to_string(&paths[0]).is_ok_and(|s| s.contains("198.51.100.5"))
            && iota_site_runtime::archive::verify(&paths[0]).is_ok()
    })
    .await;
    site.reload(dir, &base, "reloaded, revision 3").await;
    let inactive: Value = view().send().await.unwrap().json().await.unwrap();
    assert_eq!(inactive["runtime"]["notifications_enabled"], false);
    assert_eq!(inactive["runtime"]["trusted_proxy_count"], 0);
    assert!(inactive["runtime"]["archive"].is_null());
    assert_eq!(
        forwarded("198.51.100.5", session)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    site.stop().await;
    let log = fs::read_to_string(dir.join("runtime.log")).unwrap();
    for sensitive in [&secret, &admin, session, "never-log-this", "private-hook"] {
        assert!(!log.contains(sensitive));
    }
    // A pending delivery stays bound to its original endpoint across a restart.
    let restarted = Process::start(dir, &address, &admin, &secret).await;
    assert_eq!(pending(db), 1);
    let paused = read(&client, &api, session, "security/status").await;
    assert_eq!(paused["queue"]["paused"], 1);
    let history = read(&client, &api, session, "security/policy-audit?limit=2").await;
    assert_eq!(history["items"][0]["source"], "startup");
    assert_eq!(history["items"][0]["before"], history["items"][1]["after"]);
    assert_eq!(history["items"][0]["changed_fields"], json!([]));
    restarted
        .reload(dir, &updated, "reloaded, revision 2")
        .await;
    assert_eq!(
        forwarded("198.51.100.5", session)
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    until(|| pending(db) == 0).await;
    let monitor = read(&client, &api, session, "security/status").await;
    assert_eq!(monitor["queue"]["total"], 0);
    let recovered = read(&client, &api, session, "security/incidents").await;
    assert_eq!(recovered["items"][0]["id"], failure["items"][0]["id"]);
    assert!(recovered["items"][0]["recovered_at_ms"].is_u64());
    assert_eq!(recovered["items"][0]["status"], "open");
    restarted.stop().await;
    handler.abort();
    let messages = events.lock().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].1, messages[1].1);
    for (headers, event) in messages.iter() {
        assert!(headers["authorization"] == format!("Bearer {secret}"));
        assert_eq!(
            headers["idempotency-key"],
            event["event_id"].as_str().unwrap()
        );
        assert_eq!(event["alert_threshold"], 2);
        assert!(!event.to_string().contains("198.51.100."));
    }
}

#[test]
fn archive_outage_recovers_independently_of_handling_and_reload_requires_durable_audit() {
    run_site_test(run_archive_outage);
}

async fn run_archive_outage(dir: &Path, db: &mut postgres::Client) {
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let api = format!("http://{address}/api/v1/sites/lab");
    let config = format!(
        r#"
[site]
id="lab"
database_url_file="database.url"
[mqtt]
enabled=false
[broker]
enabled=false
[linux_agent]
enabled=false
[http]
bind="{address}"
manage_accounts=true
[[http.users]]
actor_id="ops"
roles=["admin"]
token_env="BOOT_ADMIN"
[http.audit_archive]
directory="private-archive-test"
interval_secs=86400
"#
    );
    fs::write(dir.join("site.toml"), &config).unwrap();
    let snapshots = dir.join("private-archive-test");
    fs::create_dir(&snapshots).unwrap();
    let lock = fs::File::open(&snapshots).unwrap();
    fs2::FileExt::try_lock_exclusive(&lock).unwrap();
    let admin = iota_http::generate_token().unwrap();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let site = Process::start(dir, &address, &admin, "").await;
    let logs = || fs::read_to_string(dir.join("runtime.log")).unwrap();
    until(|| logs().contains("maintenance failed")).await;
    let first = read(&client, &api, &admin, "security/incidents").await;
    let event = &first["items"][0];
    assert_eq!(event["kind"], "archive_failure");
    assert_eq!(event["status"], "open");
    assert!(event["recovered_at_ms"].is_null());
    let path = format!("security/incidents/{}", event["id"]);
    let change = |revision: u64, action: &str| {
        client.post(format!("{api}/{path}/actions")).bearer_auth(&admin).json(
        &json!({"action":action,"request_id":action,"expected_revision":revision,"note":"复核归档"}))
    };
    let ack: Value = change(0, "acknowledge")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ack["actor_id"], "ops");
    site.reload(dir, &config, "reloaded, revision 2").await;
    until(|| logs().matches("maintenance failed").count() == 2).await;
    let failed = read(&client, &api, &admin, "security/status").await;
    assert_eq!(failed["archive"]["consecutive_failures"], 2);
    assert!(failed["archive"]["last_success_at_ms"].is_null());
    assert!(!logs().contains("private-archive-test"));
    drop(lock);
    // A reload may change scheduling, but cannot redirect the export to a
    // different database by replacing the file that supplied the initial URL.
    let url_path = dir.join("database.url");
    let original = dir.join("original.url");
    fs::rename(&url_path, &original).unwrap();
    fs::write(&url_path, "invalid replacement").unwrap();
    site.reload(dir, &config, "reloaded, revision 3").await;
    until(|| logs().contains("automatic audit snapshot verified")).await;
    fs::rename(&original, &url_path).unwrap();
    let status = read(&client, &api, &admin, "security/status").await;
    assert_eq!(status["archive"]["consecutive_failures"], 0);
    assert_eq!(
        status["archive"]["last_failure_at_ms"],
        failed["archive"]["last_failure_at_ms"]
    );
    let recovered = read(&client, &api, &admin, "security/incidents").await;
    let events = recovered["items"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], event["id"]);
    assert_eq!(events[0]["occurrences"], 2);
    assert_eq!(events[0]["status"], "acknowledged");
    assert!(events[0]["recovered_at_ms"].is_u64());
    assert_eq!(
        events[0]["recovered_at_ms"],
        status["archive"]["last_success_at_ms"]
    );
    change(1, "resolve")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let paths: Vec<_> = fs::read_dir(&snapshots)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(paths.len(), 1);
    iota_site_runtime::archive::verify(&paths[0]).unwrap();
    tokio::task::block_in_place(|| db.batch_execute(
        "CREATE FUNCTION skip_policy() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$;
         CREATE TRIGGER block_policy BEFORE INSERT ON security_policy_audit FOR EACH ROW EXECUTE FUNCTION skip_policy()"
    )).unwrap();
    let candidate = config.replace("interval_secs=86400", "interval_secs=7200");
    site.reload(
        dir,
        &candidate,
        "policy audit unavailable, security reload rejected, keeping revision 3",
    )
    .await;
    let runtime = read(&client, &api, &admin, "auth/alerts").await;
    assert_eq!(runtime["runtime"]["archive"]["interval_secs"], 86400);
    assert_eq!(runtime["runtime"]["revision"], 3);
    assert_eq!(
        read(&client, &api, &admin, "security/policy-audit").await["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    site.stop().await;
    let blocked = Command::new(env!("CARGO_BIN_EXE_iota"))
        .args(["serve", "--config", "site.toml"])
        .current_dir(dir)
        .env_clear()
        .env("BOOT_ADMIN", &admin)
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("security policy audit unavailable"));
    tokio::task::block_in_place(|| {
        db.batch_execute("DROP TRIGGER block_policy ON security_policy_audit")
    })
    .unwrap();
    let restarted = Process::start(dir, &address, &admin, "").await;
    let history = read(&client, &api, &admin, &format!("{path}/audit")).await;
    assert_eq!(history["items"][0]["status"], "resolved");
    assert_eq!(history["items"][1], ack);
    assert_eq!(read(&client, &api, &admin, "security/status").await, status);
    let history = read(&client, &api, &admin, "security/policy-audit").await;
    assert_eq!(
        history["items"][0]["changed_fields"],
        json!(["archive_interval_secs"])
    );
    // A fresh failure after publication must survive a restart when the
    // existing snapshot is still within the interval.
    let lock = fs::File::open(&snapshots).unwrap();
    fs2::FileExt::lock_exclusive(&lock).unwrap();
    restarted
        .reload(dir, &candidate, "reloaded, revision 2")
        .await;
    until(|| logs().contains("maintenance failed")).await;
    let outage = read(&client, &api, &admin, "security/status").await;
    assert_eq!(outage["archive"]["consecutive_failures"], 1);
    restarted.stop().await;
    drop(lock);
    let waiting = Process::start(dir, &address, &admin, "").await;
    waiting.stop().await;
    assert!(!logs().contains("automatic audit snapshot verified"));
    tokio::task::block_in_place(|| {
        let row = db
            .query_one(
                "SELECT consecutive_failures, last_success_at_ms,
             (SELECT count(*) FROM security_incidents WHERE site_id='lab'
              AND kind='archive_failure' AND recovered_at_ms IS NULL)
             FROM security_archive_status WHERE site_id='lab'",
                &[],
            )
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 1);
        assert_eq!(
            row.get::<_, i64>(1),
            status["archive"]["last_success_at_ms"].as_i64().unwrap()
        );
        assert_eq!(row.get::<_, i64>(2), 1);
    });
    let rotating = Process::start(dir, &address, &admin, "").await;
    let frequent = candidate.replace("interval_secs=7200", "interval_secs=1\nkeep_last=1");
    rotating
        .reload(dir, &frequent, "reloaded, revision 2")
        .await;
    until(|| logs().contains("automatic audit snapshot verified")).await;
    assert!(!paths[0].exists());
    let status = read(&client, &api, &admin, "security/status").await;
    assert_eq!(status["archive"]["consecutive_failures"], 0);
    rotating.stop().await;
    let retained = fs::read_dir(&snapshots)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(retained.len(), 1);
    iota_site_runtime::archive::verify(&retained[0]).unwrap();
}

#[test]
fn held_notification_survives_restart_and_reaches_the_original_sink_only_on_manual_release() {
    run_site_test(run_held_notification);
}

async fn run_held_notification(dir: &Path, db: &mut postgres::Client) {
    let admin = iota_http::generate_token().unwrap();
    let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let config = format!(
        r#"
[site]
id="lab"
database_url_file="database.url"
[http]
bind="{address}"
manage_accounts=true
[[http.users]]
actor_id="ops"
roles=["admin"]
token_env="BOOT_ADMIN"
[http.security]
alert_threshold=1
[http.auth_notification]
url="http://{}/receiver"
max_attempts=1
"#,
        sink.local_addr().unwrap()
    );
    let deliveries = Arc::new(Mutex::new(Vec::new()));
    let seen = deliveries.clone();
    let receiver = Router::new().route(
        "/receiver",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let seen = seen.clone();
            async move {
                let mut calls = seen.lock().unwrap();
                calls.push((headers["idempotency-key"].clone(), body));
                if calls.len() == 1 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::NO_CONTENT
                }
            }
        }),
    );
    let handler = tokio::spawn(async move { axum::serve(sink, receiver).await.unwrap() });
    fs::write(dir.join("site.toml"), &config).unwrap();
    let api = format!("http://{address}/api/v1/sites/lab");
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let process = Process::start(dir, &address, &admin, "").await;
    let invalid = client
        .get(format!("{api}/me"))
        .bearer_auth("invalid")
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), 401);
    until(|| {
        fs::read_to_string(dir.join("runtime.log"))
            .unwrap()
            .contains("moved to dead letters")
    })
    .await;
    let held = read(&client, &api, &admin, "security/dead-letters").await;
    assert_eq!(held["items"][0]["attempts"], 1);
    assert_eq!(held["items"][0]["id"], 1);
    process.stop().await;
    // A second, old incident becomes overdue while the service is stopped.
    tokio::task::block_in_place(|| {
        let url = fs::read_to_string(dir.join("database.url")).unwrap();
        let client = postgres::Client::connect(&url, postgres::NoTls).unwrap();
        iota_storage::PostgresSiteStore::from_client(client)
            .record_archive_result("lab", 10, false)
            .unwrap();
    });
    let process = Process::start(dir, &address, &admin, "").await;
    let overdue = read(
        &client,
        &api,
        &admin,
        "security/incidents?severity=critical&escalated=true",
    )
    .await;
    assert_eq!(overdue["items"][0]["escalated_at_ms"], 300010);
    assert_eq!(overdue["items"][0]["status"], "open");
    process
        .reload(
            dir,
            &config.replace("max_attempts=1", "max_attempts=3"),
            "reloaded, revision 2",
        )
        .await;
    let history = read(&client, &api, &admin, "security/policy-audit").await;
    assert_eq!(
        history["items"][0]["changed_fields"],
        json!(["notification_max_attempts"])
    );
    assert_eq!(
        read(&client, &api, &admin, "security/dead-letters").await,
        held
    );
    let release = || {
        client
            .post(format!("{api}/security/dead-letters/1/retry"))
            .bearer_auth(&admin)
            .json(&json!({"request_id":"recover-ops"}))
    };
    process
        .reload(
            dir,
            &config.replace("/receiver", "/other"),
            "reloaded, revision 3",
        )
        .await;
    assert_eq!(release().send().await.unwrap().status(), 409);
    assert_eq!(deliveries.lock().unwrap().len(), 1);
    process.reload(dir, &config, "reloaded, revision 4").await;
    let receipt: Value = release()
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    until(|| pending(db) == 0).await;
    let replay: Value = release()
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replay, receipt);
    let status = read(&client, &api, &admin, "security/status").await;
    assert_eq!(status["queue"]["dead_letters"], 0);
    let current = read(
        &client,
        &api,
        &admin,
        "security/incidents?severity=critical&escalated=false",
    )
    .await;
    assert_eq!(current["items"][0]["id"], receipt["incident_id"]);
    assert!(current["items"][0]["recovered_at_ms"].is_u64());
    assert_eq!(current["items"][0]["revision"], 0);
    process.stop().await;
    handler.abort();
    let seen = deliveries.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], seen[1]);
}

#[test]
fn escalation_webhook_freezes_deadlines_and_replays_only_the_requested_stage() {
    run_site_test(run_escalation);
}

async fn run_escalation(dir: &Path, db: &mut postgres::Client) {
    let admin = iota_http::generate_token().unwrap();
    let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let config = format!(
        r#"
[site]
id="lab"
database_url_file="database.url"
[http]
bind="{address}"
manage_accounts=true
[[http.users]]
actor_id="ops"
roles=["admin"]
token_env="BOOT_ADMIN"
[http.auth_notification]
url="http://{}/receiver"
max_attempts=1
[http.escalation]
high_ack_secs=1
warning_ack_secs=1
resolution_secs=1
notify=true
"#,
        sink.local_addr().unwrap()
    );
    let deliveries = Arc::new(Mutex::new(Vec::new()));
    let seen = deliveries.clone();
    let receiver = Router::new().route(
        "/receiver",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let seen = seen.clone();
            async move {
                let mut calls = seen.lock().unwrap();
                calls.push((headers["idempotency-key"].clone(), body));
                if calls.len() == 1 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::NO_CONTENT
                }
            }
        }),
    );
    let handler = tokio::spawn(async move { axum::serve(sink, receiver).await.unwrap() });
    fs::write(dir.join("site.toml"), &config).unwrap();
    let api = format!("http://{address}/api/v1/sites/lab");
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let process = Process::start(dir, &address, &admin, "").await;
    process
        .reload(
            dir,
            &config.replace("warning_ack_secs=1", "warning_ack_secs=0"),
            "rejected, keeping revision 1",
        )
        .await;
    let updated = config.replace("_secs=1", "_secs=30");
    process.reload(dir, &updated, "reloaded, revision 2").await;
    let status = read(&client, &api, &admin, "security/status").await;
    assert_eq!(
        status["escalation"],
        json!({"high_ack_secs":30,"warning_ack_secs":30,"resolution_secs":30,"notify":true})
    );
    let changes = read(&client, &api, &admin, "security/policy-audit").await;
    for field in ["high_ack_secs", "warning_ack_secs", "resolution_secs"] {
        assert!(
            changes["items"][0]["changed_fields"]
                .as_array()
                .unwrap()
                .contains(&json!(field))
        );
    }
    until(|| {
        fs::read_to_string(dir.join("runtime.log"))
            .unwrap()
            .contains("escalation notification moved to dead letters")
    })
    .await;
    let events = read(&client, &api, &admin, "security/incidents").await;
    let incident = &events["items"][0];
    assert_eq!(incident["kind"], "policy_rejected");
    assert_eq!(
        incident["ack_due_at_ms"],
        incident["opened_at_ms"].as_u64().unwrap() + 1000
    );
    let held = read(&client, &api, &admin, "security/dead-letters").await;
    let letter = &held["items"][0];
    assert_eq!(letter["escalation_stage"], "ack");
    assert_eq!(letter["incident_id"], incident["id"]);
    assert_eq!(letter["retryable"], true);
    let retry = || {
        client
            .post(format!(
                "{api}/security/dead-letters/{}/retry",
                letter["id"]
            ))
            .bearer_auth(&admin)
            .json(&json!({"request_id":"retry-ack"}))
    };
    process
        .reload(
            dir,
            &updated.replace("notify=true", "notify=false"),
            "reloaded, revision 3",
        )
        .await;
    let disabled = read(&client, &api, &admin, "security/dead-letters").await;
    assert_eq!(disabled["items"][0]["retryable"], false);
    assert_eq!(retry().send().await.unwrap().status(), 409);
    process.reload(dir, &updated, "reloaded, revision 4").await;
    retry().send().await.unwrap().error_for_status().unwrap();
    until(|| pending(db) == 0).await;
    let receipt:Value=client.post(format!("{api}/security/incidents/{}/actions",incident["id"]))
        .bearer_auth(&admin).json(&json!({"action":"acknowledge","expected_revision":0,"request_id":"ack","note":"private"}))
        .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    until(|| deliveries.lock().unwrap().len() >= 3 && pending(db) == 0).await;
    process.stop().await;
    let process = Process::start(dir, &address, &admin, "").await;
    let stats = read(&client, &api, &admin, "security/incident-stats").await;
    assert_eq!(stats["total"], 1);
    assert_eq!(stats["acknowledged"], 1);
    assert_eq!(stats["ack_overdue"], 1);
    assert_eq!(stats["resolution_overdue"], 1);
    assert_eq!(pending(db), 0);
    process.stop().await;
    handler.abort();
    let seen = deliveries.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0], seen[1]);
    assert_ne!(seen[0].0, seen[2].0);
    for (idx, stage, severity, deadline) in [
        (
            0,
            "ack",
            "high",
            incident["ack_due_at_ms"].as_u64().unwrap(),
        ),
        (
            2,
            "resolution",
            "critical",
            receipt["recorded_at_ms"].as_u64().unwrap() + 1000,
        ),
    ] {
        let (key, body) = &seen[idx];
        let key = key.to_str().unwrap();
        assert_eq!(key.len(), 64);
        assert_eq!(
            *body,
            json!({"event":"iota.security_escalation.v1","site_id":"lab","incident_id":incident["id"],"kind":"policy_rejected","stage":stage,"severity":severity,"deadline_ms":deadline,"event_id":key})
        );
    }
}
