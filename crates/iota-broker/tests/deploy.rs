#![allow(missing_docs)]

use std::{
    fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use iota_broker::{MosquittoDeployer, MosquittoSettings, render_mosquitto_acl};

fn temporary_path(extension: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "iota-deploy-{}-{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos(),
        extension
    ))
}

fn executable() -> Option<PathBuf> {
    let output = Command::new("sh")
        .args(["-c", "command -v mosquitto"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8(output.stdout).ok()?;
    let path = path.trim();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

#[test]
fn deployer_checks_starts_reports_reloads_and_stops_mosquitto() {
    let Some(executable) = executable() else {
        eprintln!("skipping Mosquitto deployer test: mosquitto is not installed");
        return;
    };
    let acl_path = temporary_path("acl");
    let config_path = temporary_path("conf");
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("reserve port");
    let listen = listener.local_addr().expect("read port");
    drop(listener);
    let settings = MosquittoSettings {
        listen,
        acl_file: acl_path.clone(),
        password_file: None,
        tls: None,
    };
    let acl = render_mosquitto_acl(&Default::default()).expect("render ACL");
    let mut deployer = MosquittoDeployer::new(executable, &config_path, settings, acl)
        .expect("construct deployer");
    deployer
        .check_config()
        .expect_err("files are not installed yet");
    let status = deployer.start().expect("start Mosquitto");
    assert!(status.running);
    assert!(status.pid.is_some());
    assert_eq!(status.config_fingerprint.len(), 64);
    let reloaded = deployer.reload().expect("reload Mosquitto");
    assert_eq!(reloaded.pid, status.pid);
    deployer.stop().expect("stop Mosquitto");
    assert!(!deployer.status().expect("status").running);
    let _ = fs::remove_file(acl_path);
    let _ = fs::remove_file(config_path);
}

#[cfg(unix)]
#[test]
fn failed_config_check_restores_previous_artifacts() {
    use std::os::unix::fs::PermissionsExt;

    let executable = temporary_path("sh");
    let acl_path = temporary_path("rollback.acl");
    let config_path = temporary_path("rollback.conf");
    fs::write(&executable, b"#!/bin/sh\nexit 7\n").expect("write failing checker");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
        .expect("make checker executable");
    fs::write(&acl_path, b"old acl\n").expect("write old ACL");
    fs::write(&config_path, b"old config\n").expect("write old config");
    let settings = MosquittoSettings {
        listen: "127.0.0.1:18884".parse().expect("listener"),
        acl_file: acl_path.clone(),
        password_file: None,
        tls: None,
    };
    let mut deployer = MosquittoDeployer::new(&executable, &config_path, settings, "new acl\n")
        .expect("construct deployer");
    assert!(deployer.start().is_err());
    assert_eq!(fs::read(&acl_path).expect("read ACL"), b"old acl\n");
    assert_eq!(
        fs::read(&config_path).expect("read config"),
        b"old config\n"
    );
    for path in [executable, acl_path, config_path] {
        let _ = fs::remove_file(path);
    }
}
