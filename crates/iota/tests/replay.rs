//! Run the actual CLI against the fixtures distributed with the workspace.
use std::process::{Command, Output};

fn replay(name: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_iota"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["replay", &format!("../../examples/{name}.json")])
        .output()
        .expect("start the built IoTA CLI")
}

#[test]
fn normal_operation_emits_exactly_one_command_and_proof() {
    let result = replay("cooling");
    assert!(result.status.success(), "{result:?}");
    let log = String::from_utf8(result.stdout).expect("UTF-8 log");
    assert_eq!(log.matches("command #").count(), 1);
    assert!(log.contains("30000 ms   command #1"));
    assert!(log.contains("30500 ms   verified #1"));
}

#[test]
fn end_of_file_advances_the_deadline_and_fails_a_stalled_fan() {
    let result = replay("stalled");
    assert_eq!(result.status.code(), Some(1));
    let log = String::from_utf8(result.stdout).expect("UTF-8 log");
    assert!(log.contains("powered #1"));
    assert!(log.contains("35000 ms   unverified #1"));
    assert!(!log.contains("   verified #"));
}
