#![allow(missing_docs)]

use iota_broker::{
    CREDENTIAL_AUDIT_SCHEMA_VERSION, CredentialAuditAction, CredentialAuditError,
    CredentialAuditLog, CredentialAuditLogError, CredentialAuditRecord, CredentialAuditResult,
};
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

fn record() -> CredentialAuditRecord {
    CredentialAuditRecord::new(
        "lab",
        "fan-01",
        "device-cert-2026-12",
        CredentialAuditAction::Revoked,
        CredentialAuditResult::Succeeded,
        "certificate revoked in Broker trust store",
        "corr-rotate-01",
        1_735_000_000_000,
    )
    .with_credential_fingerprint("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    .with_broker_config_fingerprint(
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    )
}

#[test]
fn credential_audit_is_valid_and_secret_free_json_round_trips() {
    let value = record();
    value.validate().expect("valid audit record");
    let encoded = serde_json::to_string(&value).expect("serialize audit record");
    assert!(!encoded.contains("password"));
    assert!(!encoded.contains("private"));
    assert_eq!(
        serde_json::from_str::<CredentialAuditRecord>(&encoded).unwrap(),
        value
    );
}

#[test]
fn credential_audit_rejects_schema_control_text_and_noncanonical_fingerprints() {
    let mut value = record();
    value.schema_version = CREDENTIAL_AUDIT_SCHEMA_VERSION + 1;
    assert_eq!(value.validate(), Err(CredentialAuditError::SchemaVersion));

    let mut value = record();
    value.reason = "line\nleak".into();
    assert_eq!(
        value.validate(),
        Err(CredentialAuditError::InvalidField { field: "reason" })
    );

    let mut value = record();
    value.credential_fingerprint = Some("ABC".into());
    assert_eq!(
        value.validate(),
        Err(CredentialAuditError::InvalidFingerprint {
            field: "credential_fingerprint"
        })
    );
}

#[test]
fn credential_audit_log_appends_and_reads_without_truncating() {
    let path = std::env::temp_dir().join(format!(
        "iota-audit-{}-{}.jsonl",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let log = CredentialAuditLog::open(&path).expect("open audit log");
    assert!(log.is_empty().expect("empty log"));
    let first = record();
    log.append(&first).expect("append first record");
    let second = CredentialAuditRecord::new(
        "lab",
        "fan-01",
        "device-cert-2027-01",
        CredentialAuditAction::Rotated,
        CredentialAuditResult::Succeeded,
        "new certificate activated",
        "corr-rotate-02",
        1_735_000_001_000,
    );
    log.append(&second).expect("append second record");
    assert_eq!(log.read_all().expect("read audit log"), vec![first, second]);
    assert!(log.len().expect("log length") > 0);
    fs::remove_file(path).expect("remove audit log");
}

#[test]
fn credential_audit_log_rejects_malformed_existing_lines() {
    let path = std::env::temp_dir().join(format!(
        "iota-audit-invalid-{}-{}.jsonl",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::write(&path, b"{malformed}\n").expect("write malformed log");
    let log = CredentialAuditLog::open(&path).expect("open audit log");
    assert!(matches!(
        log.read_all(),
        Err(CredentialAuditLogError::InvalidLine { line: 1, .. })
    ));
    fs::remove_file(path).expect("remove audit log");
}
