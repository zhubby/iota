//! Site runtime configuration and lifecycle contract tests.

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use std::{
    collections::BTreeSet,
    fs,
    net::SocketAddr,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use iota_device::LinuxAgentBinding;
use iota_site_runtime::{
    BrokerSection, SiteConfig, SiteProcess, load_config, load_config_with_environment,
    load_timescaledb_config, load_timescaledb_config_with_environment,
};
use iota_site_service::SiteService;

// Cargo sets this to a valid test bearer value. Host paths may contain spaces.
const TEST_TOKEN_ENV: &str = "CARGO_PKG_NAME";

fn temp_config_path(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!("iota-{name}-{}-{nonce}.toml", std::process::id()))
}

#[test]
fn toml_config_loads_defaults_and_explicit_values() {
    let path = temp_config_path("config");
    fs::write(
        &path,
        r#"
[site]
id = "greenhouse"
database_url_file = "var/greenhouse.url"

[http]
bind = "127.0.0.1:18080"
token_env = "PRIVATE_IOTA_TOKEN"

[broker]
enabled = false
"#,
    )
    .expect("write config");

    let config = load_config(&path).expect("load config");
    assert_eq!(config.site.id, "greenhouse");
    assert_eq!(
        config.site.database_url_file,
        Some(PathBuf::from("var/greenhouse.url"))
    );
    assert_eq!(
        config.http.bind,
        "127.0.0.1:18080".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(config.http.token_env, "PRIVATE_IOTA_TOKEN");
    assert!(!config.http.alert_handle);
    assert_eq!(
        config.broker.listen,
        "127.0.0.1:1883".parse::<SocketAddr>().unwrap()
    );
    assert!(!config.broker.enabled);

    fs::remove_file(path).expect("remove config");
}

#[test]
fn config_environment_overrides_use_the_scoped_double_underscore_prefix() {
    let path = temp_config_path("env");
    fs::write(&path, "[site]\nid = \"lab\"\n").expect("write config");
    let mut environment = config::Map::new();
    environment.insert(
        "IOTA_CONFIG_SITE__DATABASE_URL_ENV".into(),
        "IOTA_DATABASE_URL".into(),
    );
    environment.insert(
        "IOTA_CONFIG_HTTP__BIND".to_owned(),
        "127.0.0.1:18081".to_owned(),
    );
    let config = load_config_with_environment(&path, Some(environment)).expect("load config");
    fs::remove_file(path).expect("remove config");
    assert_eq!(config.http.bind, "127.0.0.1:18081".parse().unwrap());
}

#[test]
fn timescaledb_backend_requires_one_private_url_source() {
    let path = temp_config_path("timescaledb");
    fs::write(
        &path,
        r#"
[site]
id = "lab"
database_url_env = "IOTA_DATABASE_URL"
"#,
    )
    .expect("write config");
    let config = load_timescaledb_config(&path).expect("load TimescaleDB config");
    assert_eq!(
        config.site.database_url_env.as_deref(),
        Some("IOTA_DATABASE_URL")
    );

    fs::write(&path, "[site]\nid = \"lab\"\n").expect("rewrite config");
    let error = load_timescaledb_config(&path).expect_err("missing URL source must fail closed");
    assert!(error.to_string().contains("exactly one"));
    fs::remove_file(path).expect("remove config");
}

#[test]
fn all_config_loaders_reject_legacy_database_path() {
    let path = temp_config_path("timescaledb-legacy-path");
    fs::write(
        &path,
        r#"
[site]
id = "lab"
database_path = "site.sqlite"
database_url_env = "IOTA_DATABASE_URL"
"#,
    )
    .expect("write config");
    for result in [
        load_config(&path),
        load_timescaledb_config(&path),
        iota_site_runtime::load_recovery_config(&path),
    ] {
        let error = result.expect_err("legacy database paths must be rejected");
        assert!(error.to_string().contains("database_path"));
    }
    fs::write(
        &path,
        "[site]\nid='lab'\ndatabase_url_env='IOTA_DATABASE_URL'\n",
    )
    .unwrap();
    let environment =
        config::Map::from_iter([("IOTA_CONFIG_SITE__DATABASE_PATH".into(), ":memory:".into())]);
    let error = load_config_with_environment(&path, Some(environment)).unwrap_err();
    assert!(error.to_string().contains("database_path"));
    fs::remove_file(path).expect("remove config");
}

#[test]
fn inline_database_url_is_redacted_in_site_config_diagnostics() {
    let mut config = SiteConfig::default();
    config.site.database_url = Some("postgres://user:example-pass@127.0.0.1/test".into());
    config.validate().unwrap();
    assert!(!format!("{config:?}").contains("example-pass"));
}

#[test]
fn timescaledb_loader_defaults_backend_and_keeps_url_out_of_file() {
    let path = temp_config_path("timescaledb-loader");
    fs::write(&path, "[site]\nid = \"lab\"\n").expect("write config");
    let mut environment = config::Map::new();
    environment.insert(
        "IOTA_CONFIG_SITE__DATABASE_URL_ENV".to_owned(),
        "IOTA_DATABASE_URL".to_owned(),
    );
    let loaded = load_timescaledb_config_with_environment(&path, Some(environment))
        .expect("load TimescaleDB-only config");
    fs::remove_file(path).expect("remove config");
    assert_eq!(loaded.site.database_url_file, None);
    assert_eq!(loaded.site.database_url, None);
    assert_eq!(
        loaded.site.database_url_env.as_deref(),
        Some("IOTA_DATABASE_URL")
    );
}

#[test]
fn http_actor_permissions_load_from_file_and_environment() {
    let path = temp_config_path("http-permissions");
    fs::write(
        &path,
        r#"
[site]
id = "lab"
database_url_env = "IOTA_DATABASE_URL"

[http]
actor_id = "reviewer"
audit_read = true
alert_handle = true
draft_read = true
draft_edit = false
approve = false
publish = false
"#,
    )
    .expect("write config");
    let mut environment = config::Map::new();
    environment.insert("IOTA_CONFIG_HTTP__DRAFT_EDIT".into(), "true".into());
    let loaded = load_config_with_environment(&path, Some(environment)).expect("load config");
    fs::remove_file(path).expect("remove config");
    assert_eq!(loaded.http.actor_id, "reviewer");
    assert!(loaded.http.audit_read);
    assert!(loaded.http.alert_handle);
    assert!(loaded.http.draft_read);
    assert!(loaded.http.draft_edit);
    assert!(!loaded.http.approve);
    assert!(!loaded.http.publish);
}

#[test]
fn mqtt_worker_settings_load_from_file_and_environment_overrides() {
    let path = temp_config_path("mqtt");
    fs::write(
        &path,
        r#"
[site]
id = "lab"
database_url_env = "IOTA_DATABASE_URL"

[mqtt]
enabled = true
broker_url = "mqtt://127.0.0.1:1884"
client_id = "site-file"
allowed_devices = ["fan-01"]
receive_timeout_ms = 25
"#,
    )
    .expect("write config");
    let mut environment = config::Map::new();
    environment.insert(
        "IOTA_CONFIG_MQTT__CLIENT_ID".to_owned(),
        "site-env".to_owned(),
    );
    let config = load_config_with_environment(&path, Some(environment)).expect("load config");
    fs::remove_file(path).expect("remove config");
    assert!(config.mqtt.enabled);
    assert_eq!(config.mqtt.broker_url, "mqtt://127.0.0.1:1884");
    assert_eq!(config.mqtt.client_id, "site-env");
    assert_eq!(config.mqtt.allowed_devices, vec!["fan-01"]);
    assert_eq!(config.mqtt.receive_timeout_ms, 25);
    assert_eq!(config.mqtt.credential_refresh_interval_ms, 30_000);
}

#[test]
fn linux_agent_settings_load_and_environment_override() {
    let path = temp_config_path("linux-agent");
    fs::write(
        &path,
        r#"
[site]
id = "lab"
database_url_env = "IOTA_DATABASE_URL"

[linux_agent]
enabled = true
agent_id = "host-file"
socket_path = "/tmp/iota-agent.sock"
timeout_ms = 250
socket_mode = 432

[[linux_agent.bindings]]
agent_id = "host-file"
site_id = "lab"
device_id = "host-temp"
points = ["temperature"]
"#,
    )
    .expect("write config");
    let mut environment = config::Map::new();
    environment.insert(
        "IOTA_CONFIG_LINUX_AGENT__TIMEOUT_MS".to_owned(),
        "250".to_owned(),
    );
    let config = load_config_with_environment(&path, Some(environment)).expect("load config");
    fs::remove_file(path).expect("remove config");
    assert!(config.linux_agent.enabled);
    assert_eq!(config.linux_agent.agent_id, "host-file");
    assert_eq!(
        config.linux_agent.socket_path,
        PathBuf::from("/tmp/iota-agent.sock")
    );
    assert_eq!(config.linux_agent.timeout_ms, 250);
    assert_eq!(config.linux_agent.socket_mode, 0o660);
    assert_eq!(config.linux_agent.bindings.len(), 1);
}

fn test_config() -> SiteConfig {
    let mut config = SiteConfig::default();
    config.site.database_url_env = Some("IOTA_DATABASE_URL".into());
    config
}

#[test]
fn enabled_linux_agent_requires_a_non_empty_binding_allowlist() {
    let mut config = test_config();
    config.linux_agent.enabled = true;
    let error = match SiteProcess::new(config) {
        Ok(_) => panic!("enabled Linux Agent must have bindings"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("bindings must not be empty"));
}

#[test]
fn linux_agent_socket_mode_rejects_world_write_and_non_permission_bits() {
    let mut config = test_config();
    config.linux_agent.enabled = true;
    config.linux_agent.bindings = vec![LinuxAgentBinding {
        agent_id: "host-01".into(),
        site_id: "lab".into(),
        device_id: "host-temp".into(),
        points: BTreeSet::from(["temperature".into()]),
    }];
    for (mode, reason) in [
        (0o666, "world-writable"),
        (0o1660, "Unix permission bits"),
        (660, "Unix permission bits"),
    ] {
        config.linux_agent.socket_mode = mode;
        let error = config.validate().expect_err("unsafe mode must be rejected");
        assert!(error.to_string().contains(reason), "{mode:#o}: {error}");
    }
}

#[test]
fn disabled_linux_agent_is_ready_without_starting_a_socket_worker() {
    let config = test_config();
    let process = SiteProcess::new(config).expect("process");
    assert!(process.health().snapshot().linux_agent_ready);
}

#[test]
fn enabled_linux_agent_is_unready_until_the_worker_connects() {
    let mut config = test_config();
    config.linux_agent.enabled = true;
    config.linux_agent.bindings = vec![LinuxAgentBinding {
        agent_id: "host-01".into(),
        site_id: "lab".into(),
        device_id: "host-temp".into(),
        points: BTreeSet::from(["temperature".into()]),
    }];
    let process = SiteProcess::new(config).expect("process");
    assert!(!process.health().snapshot().linux_agent_ready);
}

#[test]
fn linux_agent_binding_fixture_is_serializable() {
    let binding = LinuxAgentBinding {
        agent_id: "host-01".into(),
        site_id: "lab".into(),
        device_id: "host-temp".into(),
        points: BTreeSet::from(["temperature".into()]),
    };
    assert_eq!(binding.points.len(), 1);
}

#[test]
fn mqtt_tls_files_cannot_be_configured_with_plain_mqtt() {
    let mut config = test_config();
    config.mqtt.enabled = true;
    config.mqtt.tls_ca_path = Some("ca.pem".into());
    let error = match SiteProcess::new(config) {
        Ok(_) => panic!("plain MQTT must not silently ignore TLS files"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("require an mqtts:// broker URL"));
}

#[test]
fn invalid_broker_credentials_are_rejected_before_runtime_assembly() {
    let mut config = test_config();
    config.broker = BrokerSection {
        username_env: Some("IOTA_BROKER_USER".into()),
        ..config.broker
    };
    let error = match SiteProcess::new(config) {
        Ok(_) => panic!("credentials must be paired"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("configured together"));
}

#[test]
fn embedded_broker_rejects_external_acl_artifact_configuration() {
    let mut config = test_config();
    config.broker.enabled = true;
    config.broker.external_acl_path = Some(PathBuf::from("/tmp/iota-acl.conf"));
    config.broker.acl_site_username = Some("site-service".into());
    config
        .broker
        .acl_device_usernames
        .insert("fan-01".into(), "fan-01-user".into());
    let error = match SiteProcess::new(config) {
        Ok(_) => panic!("embedded rumqttd cannot enforce external ACL"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("cannot be used with embedded rumqttd")
    );
}

#[test]
fn external_crl_requires_rendered_mtls_configuration() {
    let mut config = test_config();
    config.broker.external_tls_crl_path = Some("/run/iota/client-crl.pem".into());
    let error = match SiteProcess::new(config) {
        Ok(_) => panic!("a CRL path must not be silently ignored"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("external_tls_crl_path"));

    let mut config = test_config();
    config.broker.external_acl_path = Some(PathBuf::from("/tmp/iota-acl.conf"));
    config.broker.external_config_path = Some(PathBuf::from("/tmp/iota-mosquitto.conf"));
    config.broker.external_tls_crl_path = Some("/run/iota/client-crl.pem".into());
    config.broker.external_tls_cert_path = Some("/run/iota/server.pem".into());
    config.broker.external_tls_key_path = Some("/run/iota/server.key".into());
    config.broker.external_client_ca_path = Some("/run/iota/client-ca.pem".into());
    config.broker.external_require_client_certificate = true;
    config.broker.acl_site_username = Some("site-service".into());
    config
        .broker
        .acl_device_usernames
        .insert("fan-01".into(), "fan-01-user".into());
    SiteProcess::new(config).expect("CRL should be accepted with rendered mTLS config");
}

#[test]
fn disabled_broker_counts_as_ready_without_starting_a_listener() {
    let config = test_config();
    let process = SiteProcess::new(config).expect("process");
    let health = process.health().snapshot();
    assert!(health.site_ready);
    assert!(health.mqtt_ready);
    assert!(!health.database_ready);
    assert!(!health.http_ready);
    assert!(!health.is_ready());
}

#[tokio::test]
async fn run_until_marks_http_ready_then_drains_on_shutdown() {
    let Some(db) = common::TestDb::new_async().await else {
        return;
    };
    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    config.http.bind = "127.0.0.1:0".parse().expect("bind");
    config.http.token_env = TEST_TOKEN_ENV.into();
    let process = SiteProcess::new(config).expect("process");
    let health = process.health();
    let shared = iota_http::shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task =
        tokio::spawn(
            process.run_until_with_shared_service(shared, "test-token", async move {
                let _ = shutdown_rx.await;
            }),
        );

    for _ in 0..50 {
        if health.snapshot().http_ready {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(health.snapshot().http_ready);
    assert!(health.snapshot().database_ready);
    shutdown_tx.send(()).expect("shutdown receiver");
    let report = task.await.expect("runtime task").expect("run report");
    assert!(report.http_bound);
    assert!(!report.broker_enabled);
    assert!(!health.snapshot().http_ready);
    assert!(health.snapshot().shutting_down);
}

#[tokio::test]
async fn external_acl_artifact_is_written_before_runtime_serves() {
    let acl_path = temp_config_path("mosquitto.acl");
    let Some(db) = common::TestDb::new_async().await else {
        return;
    };
    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    config.http.bind = "127.0.0.1:0".parse().expect("bind");
    config.http.token_env = TEST_TOKEN_ENV.into();
    config.broker.external_acl_path = Some(acl_path.clone());
    config.broker.acl_site_username = Some("site-service".into());
    config
        .broker
        .acl_device_usernames
        .insert("fan-01".into(), "fan-01-user".into());
    let process = SiteProcess::new(config).expect("process");
    let health = process.health();
    let shared = iota_http::shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task =
        tokio::spawn(
            process.run_until_with_shared_service(shared, "test-token", async move {
                let _ = shutdown_rx.await;
            }),
        );

    for _ in 0..50 {
        if health.snapshot().http_ready {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let acl = fs::read_to_string(&acl_path).expect("ACL artifact");
    assert!(acl.contains("user site-service"));
    assert!(acl.contains("topic write iota/v1/lab/+/command"));
    shutdown_tx.send(()).expect("shutdown receiver");
    task.await.expect("runtime task").expect("run report");
    let _ = fs::remove_file(acl_path);
}

#[tokio::test]
async fn external_mosquitto_config_is_written_with_mtls_directives() {
    let acl_path = temp_config_path("external-mtls.acl");
    let config_path = temp_config_path("external-mtls.conf");
    let Some(db) = common::TestDb::new_async().await else {
        return;
    };
    let mut config = SiteConfig::default();
    config.site.database_url = Some(db.url.clone());
    config.http.bind = "127.0.0.1:0".parse().expect("bind");
    config.http.token_env = TEST_TOKEN_ENV.into();
    config.broker.external_acl_path = Some(acl_path.clone());
    config.broker.external_config_path = Some(config_path.clone());
    config.broker.external_tls_cert_path = Some("/run/iota/server.pem".into());
    config.broker.external_tls_key_path = Some("/run/iota/server.key".into());
    config.broker.external_client_ca_path = Some("/run/iota/client-ca.pem".into());
    config.broker.external_tls_crl_path = Some("/run/iota/client-crl.pem".into());
    config.broker.external_require_client_certificate = true;
    config.broker.external_password_file = Some("/run/iota/mosquitto.passwd".into());
    config.broker.acl_site_username = Some("site-service".into());
    config
        .broker
        .acl_device_usernames
        .insert("fan-01".into(), "fan-01-user".into());
    let process = SiteProcess::new(config).expect("process");
    let health = process.health();
    let shared = iota_http::shared_service(SiteService::open_timescaledb(&db.url, "lab").unwrap());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task =
        tokio::spawn(
            process.run_until_with_shared_service(shared, "test-token", async move {
                let _ = shutdown_rx.await;
            }),
        );
    for _ in 0..50 {
        if health.snapshot().http_ready {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let rendered = fs::read_to_string(&config_path).expect("Mosquitto config");
    assert!(rendered.contains("allow_anonymous false"));
    assert!(rendered.contains("require_certificate true"));
    assert!(rendered.contains("cafile /run/iota/client-ca.pem"));
    assert!(rendered.contains("crlfile /run/iota/client-crl.pem"));
    assert!(rendered.contains("password_file /run/iota/mosquitto.passwd"));
    shutdown_tx.send(()).expect("shutdown receiver");
    task.await.expect("runtime task").expect("run report");
    for path in [acl_path, config_path] {
        let _ = fs::remove_file(path);
    }
}

#[test]
fn external_mtls_without_identity_mapping_requires_a_password_file() {
    let mut config = test_config();
    config.broker.external_acl_path = Some(PathBuf::from("/tmp/iota-acl.conf"));
    config.broker.external_config_path = Some(PathBuf::from("/tmp/iota-mosquitto.conf"));
    config.broker.external_tls_cert_path = Some("/run/iota/server.pem".into());
    config.broker.external_tls_key_path = Some("/run/iota/server.key".into());
    config.broker.external_client_ca_path = Some("/run/iota/client-ca.pem".into());
    config.broker.external_require_client_certificate = true;
    config.broker.external_use_identity_as_username = false;
    config.broker.acl_site_username = Some("site-service".into());
    config
        .broker
        .acl_device_usernames
        .insert("fan-01".into(), "fan-01-user".into());
    let error = match SiteProcess::new(config) {
        Ok(_) => panic!("password file is required"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("external_password_file"));
}
