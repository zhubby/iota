//! Static deployment contract tests for the Linux Agent and site units.

use std::{collections::BTreeMap, path::Path};

use iota_site_runtime::load_timescaledb_config_with_environment;

const AGENT_UNIT: &str = include_str!("../../../examples/systemd/iota-linux-agent.service");
const SITE_UNIT: &str = include_str!("../../../examples/systemd/iota-site.service");

// The examples use one assignment per key. Reject overrides instead of matching
// comments, values in an unrelated section, or a superseded setting.
fn section<'a>(unit: &'a str, header: &str) -> BTreeMap<&'a str, &'a str> {
    let mut settings = BTreeMap::new();
    let mut active = false;
    for line in unit.lines().map(str::trim) {
        if line.starts_with('[') {
            active = line == header;
        } else if active && !line.is_empty() && !line.starts_with(['#', ';']) {
            let (key, value) = line.split_once('=').expect("unit assignment");
            assert!(
                settings.insert(key.trim(), value.trim()).is_none(),
                "duplicate {header} directive {key}"
            );
        }
    }
    settings
}

#[test]
fn site_orders_agent_first_but_can_start_and_report_an_agent_failure() {
    let site = section(SITE_UNIT, "[Unit]");
    assert_eq!(
        site["Wants"],
        "network-online.target iota-linux-agent.service"
    );
    assert_eq!(
        site["After"],
        "network-online.target iota-linux-agent.service"
    );
    for key in ["Requires", "Requisite", "BindsTo", "PartOf"] {
        assert!(!site.contains_key(key), "unexpected site dependency {key}");
    }

    let agent = section(AGENT_UNIT, "[Unit]");
    assert_eq!(agent["After"], "local-fs.target");
    assert_eq!(agent["Before"], "iota-site.service");
    assert_eq!(agent["PartOf"], "iota-site.service");
}

#[test]
fn services_restart_on_failure_and_limit_writable_paths_to_managed_directories() {
    for unit in [AGENT_UNIT, SITE_UNIT] {
        let service = section(unit, "[Service]");
        assert_eq!(service["Type"], "exec");
        assert_eq!(service["KillSignal"], "SIGTERM");
        assert_eq!(service["Group"], "iota");
        assert_eq!(service["UMask"], "0007");
        assert_eq!(service["Restart"], "on-failure");
        assert_eq!(service["RestartSec"], "2s");
        assert_eq!(service["NoNewPrivileges"], "true");
        assert_eq!(service["ProtectSystem"], "strict");
        assert_eq!(service["ProtectHome"], "true");
        assert!(!service.contains_key("ReadWritePaths"));
        assert_eq!(section(unit, "[Install]")["WantedBy"], "multi-user.target");
    }
}

#[test]
fn agent_owns_the_socket_directory_and_site_keeps_private_persistent_state() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/site.toml");
    let config = load_timescaledb_config_with_environment(path, Some(config::Map::new()))
        .expect("site example");
    let agent = section(AGENT_UNIT, "[Service]");
    assert_eq!(agent["User"], "iota-agent");
    assert_eq!(agent["RuntimeDirectory"], "iota");
    assert_eq!(agent["RuntimeDirectoryMode"], "0750");
    assert_eq!(agent["StateDirectory"], "iota-linux-agent");
    assert_eq!(agent["StateDirectoryMode"], "0700");
    assert!(!config.linux_agent.enabled);
    let mut enabled = config.clone();
    enabled.linux_agent.enabled = true;
    #[cfg(unix)]
    enabled
        .validate()
        .expect("the sample binding must be usable");
    let [binding] = config.linux_agent.bindings.as_slice() else {
        panic!("expected a single disk binding");
    };
    assert_eq!(binding.agent_id, config.linux_agent.agent_id);
    assert_eq!(binding.site_id, config.site.id);
    assert_eq!(binding.points, ["disk_available_bytes".to_owned()].into());
    assert_eq!(
        config.linux_agent.socket_path,
        Path::new("/run/iota/linux-agent.sock")
    );
    assert_eq!(config.linux_agent.socket_mode, 0o660);
    assert_eq!(
        agent["ExecStart"],
        format!(
            "/usr/libexec/iota-linux-agent --socket-path {} --socket-mode {:04o} --state-dir /var/lib/{} --site-id {} --device-id {} --disk-path / --interval-ms 5000 --ack-timeout-ms 5000 --low-bytes 1073741824 --recover-bytes 2147483648",
            config.linux_agent.socket_path.display(),
            config.linux_agent.socket_mode,
            agent["StateDirectory"],
            binding.site_id,
            binding.device_id,
        )
    );

    let site = section(SITE_UNIT, "[Service]");
    assert_eq!(site["User"], "iota");
    assert_eq!(site["EnvironmentFile"], "-/etc/iota/site.env");
    assert!(!site.contains_key("RuntimeDirectory"));
    assert_eq!(site["StateDirectory"], "iota");
    assert_eq!(site["StateDirectoryMode"], "0700");
    assert_eq!(site["WorkingDirectory"], "/var/lib/iota");
    // The unit loads the TimescaleDB URL exclusively from the environment.
    assert!(config.site.database_url.is_none());
    assert!(config.site.database_url_file.is_none());
    assert_eq!(
        config.site.database_url_env.as_deref(),
        Some("IOTA_TIMESCALE_URL")
    );
    assert_eq!(
        site["ExecStart"],
        "/usr/bin/iota serve --config /etc/iota/site.toml"
    );
}
