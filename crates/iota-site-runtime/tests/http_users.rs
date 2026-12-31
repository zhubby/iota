//! Per-person site authentication must not fall back to a shared credential.

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use std::{env, fs, process::Command};

use common::TestDb;
use iota_http::{Role, shared_service};
use iota_site_runtime::{
    ConfigError, RuntimeError, SiteConfig, SiteProcess, load_config_with_environment,
};
use iota_site_service::SiteService;

fn load(extension: &str, contents: &str) -> Result<SiteConfig, ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("site.{extension}"));
    fs::write(&path, contents).unwrap();
    let mut environment = config::Map::new();
    environment.insert("IOTA_CONFIG_SITE__DATABASE_URL_ENV".into(), SITE_URL.into());
    load_config_with_environment(path, Some(environment))
}

const USERS: &str = r#"
[[http.users]]
actor_id = "alice"
token_env = "IOTA_TEST_HTTP_ALICE"
roles = ["operator", "auditor"]

[[http.users]]
actor_id = "bob"
token_env = "IOTA_TEST_HTTP_BOB"
roles = ["viewer"]
enabled = false
"#;

#[test]
fn users_are_explicit_and_independent_of_legacy_defaults() {
    let config = load("toml", USERS).unwrap();
    let users = config.http.users.unwrap();
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].actor_id, "alice");
    assert_eq!(users[0].token_env, "IOTA_TEST_HTTP_ALICE");
    assert_eq!(users[0].roles, [Role::Operator, Role::Auditor]);
    assert!(users[0].enabled);
    assert!(!users[1].enabled);

    let legacy = load("toml", "[http]\nactor_id = 'legacy'").unwrap();
    assert!(legacy.http.users.is_none());
    assert_eq!(legacy.http.actor_id, "legacy");
    assert!(
        serde_json::to_value(legacy.http)
            .unwrap()
            .get("users")
            .is_none()
    );
}

#[test]
fn invalid_directories_do_not_enable_legacy_authentication() {
    for (extension, contents) in [
        ("toml", "[http]\nusers = []"),
        ("json", r#"{"http":{"users":null}}"#),
        (
            "json",
            r#"{"http":{"users":[{"actor_id":"bob","token_env":"BOB","roles":[{"admin":null}]}]}}"#,
        ),
        ("yaml", "http:\n  users: null\n"),
        ("toml", "[http]\nusers = 'alice'"),
    ] {
        assert!(
            load(extension, contents).is_err(),
            "invalid {extension} list"
        );
    }

    for (from, to) in [
        ("enabled = false", "enabled = false\nadmin = true"),
        ("enabled = false", "enabled = 2"),
        (
            "roles = [\"operator\", \"auditor\"]",
            "enabled = false\nroles = ['admin']",
        ),
        ("bob", "alice"),
        ("bob", " "),
        ("bob", "bob/sub"),
        ("IOTA_TEST_HTTP_BOB", "IOTA_TEST_HTTP_ALICE"),
        ("IOTA_TEST_HTTP_BOB", "TOKEN=value"),
        ("IOTA_TEST_HTTP_BOB", "1_TOKEN"),
        ("[\"viewer\"]", "[]"),
        ("[\"viewer\"]", "['viewer', 'viewer']"),
        ("[\"viewer\"]", "[{admin = false}]"),
        ("viewer", "root"),
        ("roles = [\"viewer\"]", ""),
    ] {
        let contents = USERS.replace(from, to);
        assert!(load("toml", &contents).is_err(), "accepted {contents}");
    }
}

const SITE_URL: &str = "IOTA_TEST_SITE_URL";

// The parent owns the disposable schema and keeps all unrelated credentials
// out of the child. The child never inherits the test database's base URL.
async fn isolated_process(name: &'static str, variables: &[(&str, &str)]) -> bool {
    if env::var_os("IOTA_TEST_HTTP_CHILD").is_some() {
        return true;
    }
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .args(["--exact", name, "--nocapture"])
        .env_clear()
        .env("IOTA_TEST_HTTP_CHILD", "yes")
        .envs(variables.iter().copied());
    tokio::task::spawn_blocking(move || {
        let Some(db) = TestDb::new() else {
            return;
        };
        let output = command.env(SITE_URL, &db.url).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // A renamed or filtered-out child test must not count as a pass.
        iota_storage::TimescaleDbStore::validate_existing(&mut db.client()).unwrap();
    })
    .await
    .unwrap();
    false
}

#[tokio::test]
async fn runtime_resolves_only_enabled_users_before_any_side_effects() {
    let token = "a".repeat(64);
    if !isolated_process(
        "runtime_resolves_only_enabled_users_before_any_side_effects",
        &[
            ("IOTA_TEST_HTTP_ALICE", &token),
            ("IOTA_TEST_HTTP_SAME", &token),
            ("IOTA_TEST_HTTP_BLANK", "   "),
        ],
    )
    .await
    {
        return;
    }
    let mut config = load("toml", USERS).unwrap();
    config.site.database_url_env = Some(SITE_URL.into());
    config.http.bind.set_port(0);
    let mut invalid_configs = Vec::new();
    for (variable, failure) in [
        ("IOTA_TEST_HTTP_BOB", "missing"),
        ("IOTA_TEST_HTTP_SAME", "duplicate"),
        ("IOTA_TEST_HTTP_BLANK", "empty"),
    ] {
        let mut invalid = config.clone();
        let bob = &mut invalid.http.users.as_mut().unwrap()[1];
        bob.enabled = true;
        bob.token_env = variable.into();
        let process = SiteProcess::new(invalid.clone()).unwrap();
        let health = process.health();
        let err = process.run_until(async {}).await.unwrap_err();
        assert!(!health.snapshot().database_ready);
        assert!(!health.snapshot().http_ready);
        assert!(!format!("{err:?} {err}").contains(&"a".repeat(64)));
        match failure {
            "missing" => assert!(matches!(err, RuntimeError::MissingToken { .. })),
            "duplicate" => assert!(matches!(err, RuntimeError::Http(_))),
            "empty" => assert!(matches!(err, RuntimeError::EmptyToken { .. })),
            _ => unreachable!(),
        }

        invalid_configs.push(invalid);
    }
    let db = config.site.timescaledb_config().unwrap();
    let target = db.clone();
    tokio::task::spawn_blocking(move || {
        let mut client = postgres::Client::connect(target.url(), postgres::NoTls).unwrap();
        let count = client
            .query_one(
                "SELECT COUNT(*) FROM pg_tables WHERE schemaname=current_schema()",
                &[],
            )
            .unwrap()
            .get::<_, i64>(0);
        assert_eq!(count, 0);
    })
    .await
    .unwrap();

    let service = shared_service(SiteService::open_timescaledb(db.url(), &config.site.id).unwrap());
    for invalid in invalid_configs {
        let process = SiteProcess::new(invalid).unwrap();
        assert!(
            process
                .run_until_with_shared_service(service.clone(), "b".repeat(64), async {})
                .await
                .is_err()
        );
    }

    drop(service);
    // Neither the disabled user's token nor the default shared one exists.
    let process = SiteProcess::new(config).unwrap();
    assert!(process.run_until(async {}).await.unwrap().http_bound);
}

#[test]
fn example_separates_operator_auditor_and_disabled_workflow_accounts() {
    let config = load("toml", include_str!("../../../examples/site-users.toml")).unwrap();
    let users = config.http.users.unwrap();
    assert_eq!(users.iter().filter(|u| u.enabled).count(), 3);
    assert_eq!(users[0].roles, [Role::Operator]);
    assert_eq!(users[1].roles, [Role::Operator, Role::Auditor]);
    assert_eq!(users[2].roles, [Role::Auditor]);
    assert!(
        !config.http.run_published
            && !config.broker.enabled
            && !config.mqtt.enabled
            && !config.linux_agent.enabled
    );
}

#[cfg(unix)]
#[tokio::test]
async fn managed_broker_and_config_check_do_not_inherit_personal_tokens() {
    use std::{net::TcpListener, os::unix::fs::PermissionsExt, time::Duration};

    if !isolated_process(
        "managed_broker_and_config_check_do_not_inherit_personal_tokens",
        &[
            ("PATH", "."),
            ("IOTA_TEST_HTTP_ALICE", "active"),
            ("IOTA_TEST_HTTP_BOB", "disabled"),
            ("IOTA_SITE_TOKEN", "shared"),
            ("CUSTOM_LEGACY", "legacy"),
            ("IOTA_CONFIG_SITE__DATABASE_URL", "overridden"),
            ("Iota_config_Site__database_url", "mixed-case"),
            ("IOTA_TIMESCALE_URL", "default"),
        ],
    )
    .await
    {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    env::set_current_dir(dir).unwrap();
    let probe = dir.join("probe");
    let log = dir.join("probe.log");
    fs::write(
        &probe,
        r#"#!/bin/sh
set -eu
test -n "$IOTA_TEST_HTTP_CHILD"
test -z "${IOTA_TEST_SITE_URL+x}${IOTA_CONFIG_SITE__DATABASE_URL+x}${IOTA_TIMESCALE_URL+x}"
test -z "${Iota_config_Site__database_url+x}"
test -z "${IOTA_TEST_HTTP_ALICE+x}${IOTA_TEST_HTTP_BOB+x}${IOTA_SITE_TOKEN+x}${CUSTOM_LEGACY+x}"
echo "$1" >> "$0.log"
if [ "$1" = "-c" ]; then exec /bin/sleep 5; fi
if [ "$1" = "-TERM" ]; then kill "$1" "$2"; fi
"#,
    )
    .unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o700)).unwrap();

    fs::copy(&probe, dir.join("kill")).unwrap();

    // Stub the managed broker's readiness socket on loopback.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = load("toml", USERS).unwrap();
    config.site.database_url_env = Some(SITE_URL.into());
    config.http.bind.set_port(0);
    config.http.token_env = "CUSTOM_LEGACY".into();
    let broker = &mut config.broker;
    broker.external_process_enabled = true;
    broker.external_executable = probe;
    broker.external_listener = listener.local_addr().unwrap().to_string();
    broker.external_acl_path = Some(dir.join("acl"));
    broker.external_config_path = Some(dir.join("broker.conf"));
    broker.external_tls_cert_path = Some("fixture.pem".into());
    broker.external_tls_key_path = Some("fixture.key".into());
    broker.acl_site_username = Some("site-service".into());
    broker
        .acl_device_usernames
        .insert("fan-01".into(), "test-fan".into());
    let process = SiteProcess::new(config).unwrap();
    let report = process
        .run_until(async move {
            for _ in 0..100 {
                if fs::read_to_string(&log).unwrap_or_default() == "--test-config\n-c\n" {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("expected both broker probes to run without HTTP credentials");
        })
        .await
        .unwrap();
    assert!(report.external_broker_ready);
    assert_eq!(fs::read_to_string(dir.join("kill.log")).unwrap(), "-TERM\n");
}

#[test]
fn online_management_is_an_explicit_boolean_and_requires_a_bootstrap_admin() {
    let example = load("toml", include_str!("../../../examples/site-managed.toml")).unwrap();
    assert!(example.http.manage_accounts);
    assert_eq!(
        example
            .http
            .users
            .unwrap()
            .iter()
            .filter(|u| u.enabled && u.roles.contains(&Role::Admin))
            .count(),
        2
    );
    assert!(
        !example.http.run_published
            && !example.mqtt.enabled
            && !example.broker.enabled
            && !example.linux_agent.enabled
    );
    assert!(!load("toml", USERS).unwrap().http.manage_accounts);
    for value in ["0", "1", "'true'", "'false'", "[]", "{}"] {
        assert!(
            load("toml", &format!("[http]\nmanage_accounts = {value}")).is_err(),
            "{value}"
        );
    }
    assert!(load("json", r#"{"http":{"manage_accounts":null}}"#).is_err());
    let viewer_only = format!("[http]\nmanage_accounts = true\n{USERS}");
    assert!(load("toml", &viewer_only).is_err());
    assert!(load("toml", &viewer_only.replace("viewer", "admin")).is_err());
}

#[tokio::test]
async fn managed_bootstrap_is_imported_once_then_restarts_without_environment_or_fallback() {
    use iota_http::HttpConfigError;
    if !isolated_process(
        "managed_bootstrap_is_imported_once_then_restarts_without_environment_or_fallback",
        &[("IOTA_TEST_HTTP_ALICE", &"a".repeat(64))],
    )
    .await
    {
        return;
    }
    let mut config = load(
        "toml",
        &format!(
            "[http]\nmanage_accounts = true\n{}",
            USERS.replace("operator", "admin")
        ),
    )
    .unwrap();
    config.site.database_url_env = Some(SITE_URL.into());
    let db = config.site.timescaledb_config().unwrap();
    config.http.bind.set_port(0);
    let open = || shared_service(SiteService::open_timescaledb(db.url(), &config.site.id).unwrap());

    // An explicit online mode with no seeds can only reopen a managed database.
    let mut restore = config.clone();
    restore.http.users = None;
    let process = SiteProcess::new(restore.clone()).unwrap();
    let health = process.health();
    assert!(
        process
            .run_until_with_shared_service(open(), "ignored", async {})
            .await
            .is_err()
    );
    assert!(!health.snapshot().http_ready);

    let mut missing = config.clone();
    missing.http.users.as_mut().unwrap()[0].token_env = "IOTA_MISSING_TOKEN".into();
    assert!(matches!(
        SiteProcess::new(missing.clone())
            .unwrap()
            .run_until(async {})
            .await,
        Err(RuntimeError::MissingToken { .. })
    ));
    assert!(!open().lock().unwrap().has_accounts().unwrap());
    assert!(
        SiteProcess::new(config.clone())
            .unwrap()
            .run_until(async {})
            .await
            .unwrap()
            .http_bound
    );
    let original = open().lock().unwrap().accounts().unwrap();
    assert_eq!(original.len(), 2);
    assert!(original[0].enabled && original[0].token_hash.is_some());
    assert_eq!(original[1].actor_id, "bob");
    assert!(!original[1].enabled && original[1].token_hash.is_none());
    for restart in [missing, restore.clone()] {
        assert!(
            SiteProcess::new(restart)
                .unwrap()
                .run_until(async {})
                .await
                .unwrap()
                .http_bound
        );
        assert!(open().lock().unwrap().accounts().unwrap() == original);
    }
    assert!(
        SiteProcess::new(restore.clone())
            .unwrap()
            .run_until_with_shared_service(open(), "", async {})
            .await
            .unwrap()
            .http_bound
    );
    for mut fallback in [config.clone(), restore] {
        fallback.http.manage_accounts = false;
        let process = SiteProcess::new(fallback).unwrap();
        let health = process.health();
        let error = process
            .run_until_with_shared_service(open(), "legacy", async {})
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::Http(HttpConfigError::ManagedRequired)
        ));
        assert!(!health.snapshot().http_ready);
    }
}

#[test]
fn managed_site_process_rejects_temporary_databases_before_bootstrap() {
    use iota_site_service::ServiceError;
    use iota_storage::{StorageError, TIMESCALE_SCHEMA_VERSION, TimescaleDbError};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut config = load("toml", include_str!("../../../examples/site-managed.toml")).unwrap();
    config.http.bind.set_port(0);
    // Reject missing and file-backed database settings before reading credentials.
    config.site.database_url_env = None;
    for url in [
        None,
        Some(""),
        Some(":memory:"),
        Some("file:volatile?mode=memory&cache=shared"),
    ] {
        config.site.database_url = url.map(String::from);
        assert!(matches!(
            SiteProcess::new(config.clone()),
            Err(ConfigError::Invalid(_))
        ));
    }

    // An incompatible live database must fail before any bootstrap account is imported.
    let Some(db) = TestDb::new() else { return };
    db.init();
    let mut client = db.client();
    let future_version = TIMESCALE_SCHEMA_VERSION + 1;
    client
        .execute("UPDATE iota_schema SET version=$1", &[&future_version])
        .unwrap();
    config.site.database_url = Some(db.url.clone());
    let process = SiteProcess::new(config).unwrap();
    let health = process.health();
    let error = runtime.block_on(process.run_until(async {})).unwrap_err();
    assert!(matches!(
        error,
        RuntimeError::Service(ServiceError::Storage(StorageError::Timescale(
            TimescaleDbError::UnsupportedSchema(version)
        ))) if version == future_version
    ));
    assert!(!health.snapshot().database_ready);
    assert!(!health.snapshot().http_ready);
    let row = client
        .query_one(
            "SELECT version, (SELECT COUNT(*) FROM account_revisions) FROM iota_schema",
            &[],
        )
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), future_version);
    assert_eq!(row.get::<_, i64>(1), 0);
}

#[test]
fn managed_lifetimes_require_bounded_integer_seconds() {
    let managed = "[http]\nmanage_accounts = true\n";
    let defaults = load("toml", managed).unwrap().http;
    assert_eq!(defaults.token_ttl_secs, 2_592_000);
    assert_eq!(defaults.session_ttl_secs, 28_800);
    for (key, max) in [
        ("token_ttl_secs", 31_536_000),
        ("session_ttl_secs", 2_592_000),
    ] {
        for value in [
            "0",
            "-1",
            "1.0",
            "true",
            "'1'",
            "[]",
            "{}",
            &(max + 1).to_string(),
        ] {
            assert!(
                load("toml", &format!("{managed}{key} = {value}")).is_err(),
                "{key} = {value}"
            );
        }
        assert!(load("toml", &format!("[http]\n{key} = 1")).is_err());
        for value in [1, max] {
            let http = load("toml", &format!("{managed}{key} = {value}"))
                .unwrap()
                .http;
            assert_eq!(
                if key == "token_ttl_secs" {
                    http.token_ttl_secs
                } else {
                    http.session_ttl_secs
                },
                value
            );
        }
    }
}

#[test]
fn managed_security_uses_strict_integer_fields_and_explicit_activation() {
    use iota_http::AuthPolicy;
    let example = load("toml", include_str!("../../../examples/site-managed.toml")).unwrap();
    assert_eq!(example.http.security, Some(AuthPolicy::default()));
    let static_config = load("toml", USERS).unwrap();
    assert!(static_config.http.security.is_none());
    assert!(load("toml", "[http.security]\nwindow_secs = 10").is_err());
    let prefix = "[http]\nmanage_accounts=true\n[http.security]\n";
    for (field, max) in [
        ("window_secs", 3600),
        ("alert_threshold", 10_000),
        ("source_limit", 10_000),
    ] {
        for invalid in [
            "0",
            "-1",
            "true",
            "1.0",
            "'5'",
            "{}",
            "[]",
            &(max + 1).to_string(),
        ] {
            let body = format!("{prefix}{field}={invalid}");
            assert!(load("toml", &body).is_err(), "{field}={invalid}");
        }
        for valid in [1, max] {
            let config = load("toml", &format!("{prefix}{field}={valid}")).unwrap();
            assert_eq!(
                serde_json::to_value(config.http.security.unwrap()).unwrap()[field],
                valid
            );
        }
    }
    for invalid in [
        "null",
        "[]",
        "false",
        r#"{"source_limit":null}"#,
        r#"{"trust_forwarded":true}"#,
    ] {
        let body = format!(r#"{{"http":{{"manage_accounts":true,"security":{invalid}}}}}"#);
        assert!(load("json", &body).is_err(), "{invalid}");
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("site.toml");
    fs::write(&path, format!("{prefix}source_limit=7")).unwrap();
    let mut env = config::Map::new();
    env.insert("IOTA_CONFIG_SITE__DATABASE_URL_ENV".into(), SITE_URL.into());
    env.insert(
        "IOTA_CONFIG_HTTP__SECURITY__SOURCE_LIMIT".into(),
        "8".into(),
    );
    let http = load_config_with_environment(&path, Some(env)).unwrap().http;
    assert_eq!(
        http.security,
        Some(AuthPolicy {
            source_limit: 8,
            ..AuthPolicy::default()
        })
    );
}

#[test]
fn security_services_require_explicit_managed_settings_and_strict_types() {
    let baseline = load("toml", "[http]\nmanage_accounts=true").unwrap().http;
    assert!(baseline.trusted_proxies.is_none());
    assert!(baseline.auth_notification.is_none());
    assert!(baseline.audit_archive.is_none());
    for setting in [
        "trusted_proxies=[]",
        "[http.audit_archive]\ndirectory='out'",
        "[http.auth_notification]\nurl='https://example.org/'",
    ] {
        assert!(load("toml", &format!("[http]\n{setting}")).is_err());
    }
    for (field, invalid) in [
        ("trusted_proxies", r#"["::/0"]"#),
        ("trusted_proxies", r#"["192.0.2.1/24"]"#),
        ("trusted_proxies", r#""127.0.0.1""#),
        ("trusted_proxies", r#"[123]"#),
        ("trusted_proxies", "null"),
        ("audit_archive", "null"),
        ("audit_archive", r#"["out",30,1,1]"#),
        (
            "audit_archive",
            r#"{"directory":"out","interval_secs":"4"}"#,
        ),
        (
            "audit_archive",
            r#"{"directory":"out","max_age_days":true}"#,
        ),
        ("auth_notification", "null"),
        ("auth_notification", r#"["https://example.org"]"#),
        (
            "auth_notification",
            r#"{"url":"https://example.org","token_env":null}"#,
        ),
        (
            "auth_notification",
            r#"{"url":"https://example.org","timeout_secs":"1"}"#,
        ),
        (
            "auth_notification",
            r#"{"url":"https://example.org","token_env":"IOTA_SITE_TOKEN"}"#,
        ),
        (
            "auth_notification",
            r#"{"url":"https://example.org","token":"private-value"}"#,
        ),
    ] {
        let contents = format!(r#"{{"http":{{"manage_accounts":true,"{field}":{invalid}}}}}"#);
        let error = load("json", &contents).unwrap_err();
        assert!(!error.to_string().contains("private-value"));
    }
    let source = r#"
[http]
manage_accounts=true
trusted_proxies=["192.0.2.10","2001:db8:1::/48"]
[http.auth_notification]
url="https://example.org/private-endpoint"
token_env="NOTIFY_TOKEN"
"#;
    let config = load("toml", source).unwrap();
    assert_eq!(
        config.http.auth_notification.as_ref().unwrap().max_attempts,
        5
    );
    for invalid in ["0", "101", "-1", "true", "1.5", "'2'"] {
        assert!(load("toml", &format!("{source}max_attempts = {invalid}")).is_err());
    }
    for valid in [1, 100] {
        assert_eq!(
            load("toml", &format!("{source}max_attempts = {valid}"))
                .unwrap()
                .http
                .auth_notification
                .unwrap()
                .max_attempts,
            valid
        );
    }
    assert!(!format!("{config:?}").contains("private-endpoint"));
    assert_eq!(config.http.trusted_proxies.as_ref().unwrap().len(), 2);
    assert_eq!(
        config.http.auth_notification.as_ref().unwrap().timeout_secs,
        5
    );
    assert!(load("toml",&format!("{source}\n[[http.users]]\nactor_id='alice'\nroles=['admin']\ntoken_env='NOTIFY_TOKEN'")).is_err());
    assert!(
        load(
            "toml",
            &format!("{source}\n[mqtt]\nusername_env='SITE_USER'\npassword_env='NOTIFY_TOKEN'")
        )
        .is_err()
    );
}

#[test]
fn escalation_timers_are_strict_managed_settings_and_webhook_is_opt_in() {
    let managed = "[http]\nmanage_accounts=true\n";
    let prefix = format!("{managed}[http.escalation]\n");
    assert!(load("toml", managed).unwrap().http.escalation.is_none());
    let default = load("toml", &prefix).unwrap().http.escalation.unwrap();
    assert_eq!(
        (
            default.high_ack_secs,
            default.warning_ack_secs,
            default.resolution_secs,
            default.notify
        ),
        (300, 900, 3600, false)
    );
    assert!(load("toml", "[http.escalation]\nnotify=false").is_err());
    for invalid in [
        "high_ack_secs=0",
        "warning_ack_secs=86401",
        "high_ack_secs=3\nwarning_ack_secs=2",
        "resolution_secs=0",
        "resolution_secs=2592001",
        "high_ack_secs=-1",
        "high_ack_secs=true",
        "warning_ack_secs=900.5",
        "resolution_secs='20'",
        "notify=1",
        "notify='false'",
        "notify=true",
        "unknown=true",
    ] {
        assert!(
            load("toml", &format!("{prefix}{invalid}")).is_err(),
            "{invalid}"
        );
    }
    for invalid in [
        "null",
        "[]",
        r#"{"notify":null}"#,
        r#"{"resolution_secs":null}"#,
    ] {
        let data = format!(r#"{{"http":{{"manage_accounts":true,"escalation":{invalid}}}}}"#);
        assert!(load("json", &data).is_err(), "{invalid}");
    }
    for (ack, resolution) in [(1, 1), (86400, 2592000)] {
        let data = format!(
            "{prefix}high_ack_secs={ack}\nwarning_ack_secs={ack}\nresolution_secs={resolution}\nnotify=true\n[http.auth_notification]\nurl='https://example.org/alerts'"
        );
        let policy = load("toml", &data).unwrap().http.escalation.unwrap();
        assert!(policy.notify);
        assert_eq!(
            (
                policy.high_ack_secs,
                policy.warning_ack_secs,
                policy.resolution_secs
            ),
            (ack, ack, resolution)
        );
    }
}
