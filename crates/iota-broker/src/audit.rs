//! Secret-free audit records for external Broker credential lifecycle events.
//!
//! Deployment and runtime layers can persist or forward these records without
//! ever putting passwords, private keys, certificates, or raw Broker payloads
//! into an audit stream.  The record deliberately carries only stable identity
//! and fingerprints supplied by the caller.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The schema version for [`CredentialAuditRecord`].
pub const CREDENTIAL_AUDIT_SCHEMA_VERSION: u32 = 1;

/// The operation recorded for a credential lifecycle transition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialAuditAction {
    /// A credential was accepted as the current identity.
    Activated,
    /// A credential was deliberately removed from the Broker trust set.
    Revoked,
    /// A new credential replaced an older identity.
    Rotated,
    /// A Broker or client rejected a credential during verification.
    Rejected,
}

/// The result of an audited credential operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialAuditResult {
    /// The operation was observed to succeed.
    Succeeded,
    /// The operation was observed to fail.
    Failed,
}

/// A secret-free credential lifecycle audit record.
///
/// `credential_fingerprint` and `broker_config_fingerprint` are opaque
/// fingerprints, usually SHA-256 hex strings.  They are never interpreted by
/// this crate and are intended to let an operator correlate an audit entry
/// with a deployment or Broker log without exposing secret material.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialAuditRecord {
    /// Record schema version.
    pub schema_version: u32,
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable principal or device identity.
    pub principal: String,
    /// Credential identity, such as a certificate subject or username.
    pub credential_id: String,
    /// Fingerprint of the credential or certificate, when available.
    pub credential_fingerprint: Option<String>,
    /// Fingerprint of the deployed Broker configuration, when available.
    pub broker_config_fingerprint: Option<String>,
    /// Lifecycle action.
    pub action: CredentialAuditAction,
    /// Whether the operation succeeded.
    pub result: CredentialAuditResult,
    /// Caller-supplied reason that contains no secret material.
    pub reason: String,
    /// Correlation ID shared with deployment or field records.
    pub correlation_id: String,
    /// Unix timestamp in milliseconds supplied by the caller.
    pub at_ms: u64,
}

/// Validation failures for a credential audit record.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum CredentialAuditError {
    /// The record schema is unsupported.
    #[error("unsupported credential audit schema version")]
    SchemaVersion,
    /// A required identity field is empty or unsafe.
    #[error("credential audit {field} is empty or contains control characters")]
    InvalidField {
        /// Name of the invalid field.
        field: &'static str,
    },
    /// A fingerprint is not a canonical lowercase hexadecimal digest.
    #[error("credential audit {field} must be a lowercase hexadecimal fingerprint")]
    InvalidFingerprint {
        /// Name of the invalid fingerprint field.
        field: &'static str,
    },
}

/// Errors returned by the append-only credential audit sink.
#[derive(Debug, Error)]
pub enum CredentialAuditLogError {
    /// The audit record failed validation before it could be written.
    #[error("credential audit record is invalid: {0}")]
    Record(#[from] CredentialAuditError),
    /// The audit path could not be opened or synchronized.
    #[error("credential audit log I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// A record could not be encoded or decoded as JSON.
    #[error("credential audit JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    /// A persisted line was malformed and cannot be silently skipped.
    #[error("credential audit log line {line} is invalid: {detail}")]
    InvalidLine {
        /// One-based line number in the audit file.
        line: usize,
        /// Decoding or record validation failure.
        detail: String,
    },
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl CredentialAuditRecord {
    /// Constructs an audit record with the current schema version.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "audit record fields are explicit for stable JSON schema"
    )]
    pub fn new(
        site_id: impl Into<String>,
        principal: impl Into<String>,
        credential_id: impl Into<String>,
        action: CredentialAuditAction,
        result: CredentialAuditResult,
        reason: impl Into<String>,
        correlation_id: impl Into<String>,
        at_ms: u64,
    ) -> Self {
        Self {
            schema_version: CREDENTIAL_AUDIT_SCHEMA_VERSION,
            site_id: site_id.into(),
            principal: principal.into(),
            credential_id: credential_id.into(),
            credential_fingerprint: None,
            broker_config_fingerprint: None,
            action,
            result,
            reason: reason.into(),
            correlation_id: correlation_id.into(),
            at_ms,
        }
    }

    /// Adds an opaque credential fingerprint to this record.
    #[must_use]
    pub fn with_credential_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.credential_fingerprint = Some(fingerprint.into());
        self
    }

    /// Adds an opaque Broker configuration fingerprint to this record.
    #[must_use]
    pub fn with_broker_config_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.broker_config_fingerprint = Some(fingerprint.into());
        self
    }

    /// Validates identities and fingerprints before persistence or forwarding.
    pub fn validate(&self) -> Result<(), CredentialAuditError> {
        if self.schema_version != CREDENTIAL_AUDIT_SCHEMA_VERSION {
            return Err(CredentialAuditError::SchemaVersion);
        }
        for (field, value) in [
            ("site_id", &self.site_id),
            ("principal", &self.principal),
            ("credential_id", &self.credential_id),
            ("reason", &self.reason),
            ("correlation_id", &self.correlation_id),
        ] {
            if !valid_text(value) {
                return Err(CredentialAuditError::InvalidField { field });
            }
        }
        for (field, value) in [
            (
                "credential_fingerprint",
                self.credential_fingerprint.as_deref(),
            ),
            (
                "broker_config_fingerprint",
                self.broker_config_fingerprint.as_deref(),
            ),
        ] {
            if let Some(value) = value {
                if !valid_fingerprint(value) {
                    return Err(CredentialAuditError::InvalidFingerprint { field });
                }
            }
        }
        Ok(())
    }
}

/// An append-only, newline-delimited JSON credential audit sink.
///
/// The sink never truncates an existing file. Each append validates the record,
/// writes one complete JSON line and calls `sync_data` before returning. The
/// caller remains responsible for rotating and retaining the file. A malformed
/// existing line is reported by [`Self::read_all`] rather than being ignored.
pub struct CredentialAuditLog {
    path: PathBuf,
    writer: Mutex<()>,
}

impl std::fmt::Debug for CredentialAuditLog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialAuditLog")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl CredentialAuditLog {
    /// Opens or creates an append-only audit file.
    ///
    /// A newly created file is private to the current user on Unix systems.
    /// Existing file permissions are preserved so deployment policy can manage
    /// the log owner and rotation explicitly.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CredentialAuditLogError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = non_empty_parent(&path) {
            fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let _file = options.open(&path)?;
        Ok(Self {
            path,
            writer: Mutex::new(()),
        })
    }

    /// Returns the path of the audit file without exposing its contents.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one validated record and synchronizes it to the file.
    pub fn append(&self, record: &CredentialAuditRecord) -> Result<(), CredentialAuditLogError> {
        record.validate()?;
        let encoded = serde_json::to_vec(record)?;
        let _guard = self
            .writer
            .lock()
            .expect("credential audit log mutex must not be poisoned");
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        file.write_all(&encoded)?;
        file.write_all(b"\n")?;
        file.sync_data()?;
        Ok(())
    }

    /// Reads and validates every record currently present in the audit file.
    pub fn read_all(&self) -> Result<Vec<CredentialAuditRecord>, CredentialAuditLogError> {
        let file = File::open(&self.path)?;
        let mut records = Vec::new();
        for (index, line) in BufReader::new(file).lines().enumerate() {
            let line_number = index + 1;
            let line = line?;
            if line.trim().is_empty() {
                return Err(CredentialAuditLogError::InvalidLine {
                    line: line_number,
                    detail: "empty audit line".into(),
                });
            }
            let record: CredentialAuditRecord = serde_json::from_str(&line).map_err(|error| {
                CredentialAuditLogError::InvalidLine {
                    line: line_number,
                    detail: error.to_string(),
                }
            })?;
            record
                .validate()
                .map_err(|error| CredentialAuditLogError::InvalidLine {
                    line: line_number,
                    detail: error.to_string(),
                })?;
            records.push(record);
        }
        Ok(records)
    }

    /// Returns the current byte length of the audit file.
    pub fn len(&self) -> Result<u64, CredentialAuditLogError> {
        Ok(fs::metadata(&self.path)?.len())
    }

    /// Returns whether the audit file has no bytes.
    pub fn is_empty(&self) -> Result<bool, CredentialAuditLogError> {
        Ok(self.len()? == 0)
    }
}

fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
}
