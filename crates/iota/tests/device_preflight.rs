//! Argument and safety boundaries for the read-only device preflight command.

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_iota"))
        .args(args)
        .output()
        .expect("run iota binary")
}

#[test]
fn device_preflight_requires_the_broker_site_device_and_ca() {
    let output = run(["device-preflight", "--site", "lab", "--device", "fan-01"].as_slice());
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--broker-url"));
}

#[test]
fn device_preflight_requires_client_certificate_and_key_as_a_pair() {
    let output = run(&[
        "device-preflight",
        "--broker-url",
        "mqtts://localhost:8883",
        "--site",
        "lab",
        "--device",
        "fan-01",
        "--ca",
        "ca.pem",
        "--client-cert",
        "client.pem",
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--client-cert and --client-key"));
}

#[test]
fn device_preflight_requires_username_and_password_environment_variables_as_a_pair() {
    let output = run(&[
        "device-preflight",
        "--broker-url",
        "mqtts://localhost:8883",
        "--site",
        "lab",
        "--device",
        "fan-01",
        "--ca",
        "ca.pem",
        "--username-env",
        "IOTA_TEST_MISSING_USERNAME",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("missing MQTT username environment variable"));
}
