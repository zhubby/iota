//! A local, site-scoped JSONL snapshot. The checksum detects corruption, not forgery.
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use iota_storage::{
    AlertAction, AuthSource, IncidentSeverity, PolicyAuditEntry, TIMESCALE_SCHEMA_VERSION,
    TimescaleDbConfig,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Write one manual snapshot to a new path and return its JSON summary.
#[cfg(unix)]
pub fn export(database: &TimescaleDbConfig, site: &str, output: &Path) -> Result<impl Serialize> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    write_snapshot(database, site, output, now, false)
}

/// Private snapshot creation requires Unix file permissions.
#[cfg(not(unix))]
pub fn export(_: &TimescaleDbConfig, _: &str, _: &Path) -> Result<impl Serialize> {
    Err::<Record, _>("archive-audit requires Unix private file permissions".into())
}

/// Verify a manual or automatic archive offline and return its JSON summary.
pub fn verify(input: &Path) -> Result<impl Serialize> {
    require_regular(input)?;
    verify_stream(File::open(input)?, None)
}

fn require_regular(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err("expected an existing nonempty regular file".into());
    }
    Ok(())
}

// Limit the memory needed to inspect an untrusted or damaged archive.
const LINE_LIMIT: u64 = 1024 * 1024;
const INVALID: &str = "invalid audit archive or checksum mismatch";

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Escalation {
    severity: IncidentSeverity,
    ack_due_at_ms: u64,
    escalated_at_ms: Option<u64>,
    resolution_due_at_ms: Option<u64>,
    resolution_escalated_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    opened_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolution_secs: Option<u64>,
}

impl Escalation {
    fn valid(&self, version: u32) -> bool {
        let timing = match version {
            4 => self.opened_at_ms.is_none() && self.resolution_secs.is_none(),
            5 | 6 => {
                self.opened_at_ms.is_some_and(|at| at <= self.ack_due_at_ms)
                    && self
                        .resolution_secs
                        .is_some_and(|secs| (1..=2_592_000).contains(&secs))
            }
            _ => false,
        };
        timing
            && self.escalated_at_ms.is_none_or(|at| {
                at == self.ack_due_at_ms && self.severity != IncidentSeverity::Warning
            })
            && self.resolution_escalated_at_ms.is_none_or(|at| {
                Some(at) == self.resolution_due_at_ms && self.severity == IncidentSeverity::Critical
            })
    }
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Ack,
    Resolution,
}

impl Stage {
    #[cfg(unix)]
    fn parse(value: &str) -> Result<Self> {
        match value {
            "ack" => Ok(Self::Ack),
            "resolution" => Ok(Self::Resolution),
            _ => Err(INVALID.into()),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retry {
    actor_id: String,
    recorded_at_ms: u64,
    request_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Record {
    Header {
        format: String,
        version: u32,
        schema_version: i64,
        site_id: String,
        created_at_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        automatic: Option<bool>,
    },
    Operation {
        id: u64,
        actor_id: String,
        roles: Vec<String>,
        action: String,
        resource: String,
        recorded_at_ms: u64,
        status_code: Option<u16>,
        target: Option<String>,
    },
    AuthWindow {
        first_at_ms: u64,
        last_at_ms: u64,
        failures: u64,
        window_secs: u64,
        alert_threshold: u64,
        sources: Vec<AuthSource>,
        other_failures: u64,
    },
    PolicyAudit {
        entry: Box<PolicyAuditEntry>,
    },
    DutySchedule {
        revision: u64,
        actor_id: String,
        recorded_at_ms: u64,
        enabled: bool,
        starts_at_ms: u64,
        shift_secs: u64,
        members: Vec<String>,
        request_id: String,
    },
    Incident {
        id: u64,
        kind: String,
        reference: Option<u64>,
        first_at_ms: u64,
        last_at_ms: u64,
        occurrences: u64,
        recovered_at_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        escalation: Option<Escalation>,
    },
    EscalationEvent {
        incident_id: u64,
        stage: Stage,
        deadline_ms: u64,
        severity: IncidentSeverity,
        delivered_at_ms: Option<u64>,
    },
    DeadLetter {
        id: u64,
        incident_id: u64,
        first_at_ms: u64,
        triggered_at_ms: u64,
        dead_at_ms: u64,
        attempts: u64,
        reason: String,
        retry: Option<Retry>,
        #[serde(skip_serializing_if = "Option::is_none")]
        escalation_stage: Option<Stage>,
    },
    IncidentAssignment {
        incident_id: u64,
        revision: u64,
        actor_id: String,
        assignee_id: Option<String>,
        recorded_at_ms: u64,
        request_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        previous_assignee_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        schedule_revision: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        shift_start_ms: Option<u64>,
    },
    IncidentAction {
        incident_id: u64,
        revision: u64,
        action: AlertAction,
        actor_id: String,
        recorded_at_ms: u64,
        request_id: String,
        note: String,
    },
    Summary {
        operations: u64,
        auth_windows: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_audits: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        incidents: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        incident_actions: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dead_letters: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        notification_retries: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        escalation_events: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        incident_assignments: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        duty_schedules: Option<u64>,
        sha256: String,
    },
}

// Each incident can have three independent delivery histories. A held
// notification blocks further rounds only for its own message.
#[derive(Default)]
struct Delivery {
    first_at_ms: Option<u64>,
    deadline_ms: Option<u64>,
    delivered: bool,
    last_attempts: u64,
}

// Revisions are consecutive, so a handover can refer back to an earlier
// roster even if the current schedule has since changed or been disabled.
struct Roster {
    published_ms: u64,
    starts_at_ms: u64,
    shift_ms: u64,
    members: Vec<String>,
}

impl Roster {
    fn covers(&self, time: u64, start: u64, assignee: Option<&String>) -> bool {
        time >= self.published_ms
            && start >= self.starts_at_ms
            && (start - self.starts_at_ms) % self.shift_ms == 0
            && time
                .checked_sub(start)
                .is_some_and(|age| age < self.shift_ms)
            && assignee.is_none_or(|id| self.members.contains(id))
    }
}

#[derive(Default)]
struct Check {
    hash: Sha256,
    version: u32,
    last_operation: u64,
    last_window: Option<u64>,
    operations: u64,
    auth_windows: u64,
    last_policy: u64,
    schedules: Vec<Option<Roster>>,
    last_incident: u64,
    last_revision: u64,
    resolved: bool,
    policy_audits: u64,
    incidents: u64,
    incident_actions: u64,
    escalation: Option<Escalation>,
    last_stage: Option<Stage>,
    auth: Delivery,
    ack: Delivery,
    resolution: Delivery,
    last_dead_letter: u64,
    last_assignment: u64,
    assignee: Option<String>,
    last_shift: Option<(u64, u64, u64)>,
    dead_letters: u64,
    notification_retries: u64,
    escalation_events: u64,
    incident_assignments: u64,
}

impl Check {
    fn check_incident_end(&self) -> Result<()> {
        if self.version >= 5
            && self
                .escalation
                .is_some_and(|e| e.resolution_due_at_ms.is_some() != (self.last_revision > 0))
        {
            return Err(INVALID.into());
        }
        Ok(())
    }

    fn accept(&mut self, record: &Record, line: &[u8]) -> Result<()> {
        if line.len() as u64 > LINE_LIMIT {
            return Err("audit record exceeds 1 MiB".into());
        }
        match record {
            Record::Header {
                format,
                version,
                automatic,
                schema_version,
                site_id,
                ..
            } if self.version == 0
                && format == "iota.audit"
                && !site_id.trim().is_empty()
                && matches!(
                    (*version, *automatic, *schema_version),
                    (1, None, TIMESCALE_SCHEMA_VERSION | 12..)
                        | (2, Some(true), TIMESCALE_SCHEMA_VERSION | 12..)
                        | (3, None | Some(true), 14..)
                        | (4, None | Some(true), 15..)
                        | (5, None | Some(true), TIMESCALE_SCHEMA_VERSION | 16..)
                        | (6, None | Some(true), TIMESCALE_SCHEMA_VERSION | 17..)
                ) =>
            {
                self.version = *version;
            }
            Record::Operation {
                id,
                status_code,
                target,
                ..
            } if self.version != 0
                && self.last_policy == 0
                && self.schedules.is_empty()
                && self.last_incident == 0
                && self.last_window.is_none()
                && *id > self.last_operation
                && status_code.is_none_or(|code| (100..600).contains(&code))
                && (target.is_none()
                    || status_code.is_some_and(|code| (200..300).contains(&code))) =>
            {
                self.last_operation = *id;
                self.operations += 1;
            }
            Record::AuthWindow {
                first_at_ms,
                last_at_ms,
                failures,
                window_secs,
                alert_threshold,
                sources,
                other_failures,
            } if self.version != 0
                && self.last_policy == 0
                && self.schedules.is_empty()
                && self.last_incident == 0
                && self.last_window.is_none_or(|prev| *first_at_ms > prev)
                && first_at_ms <= last_at_ms
                && *failures > 0
                && *window_secs > 0
                && *alert_threshold > 0 =>
            {
                let total = sources.iter().try_fold(*other_failures, |count, source| {
                    if source.failures == 0 {
                        return None;
                    }
                    count.checked_add(source.failures)
                });
                if total != Some(*failures) {
                    return Err(INVALID.into());
                }
                self.last_window = Some(*first_at_ms);
                self.auth_windows += 1;
            }
            Record::PolicyAudit { entry }
                if self.version >= 3
                    && self.schedules.is_empty()
                    && self.last_incident == 0
                    && entry.id > self.last_policy
                    && entry.revision != 0
                    && matches!(
                        (entry.outcome.as_str(), entry.reason, &entry.after),
                        ("applied", None, Some(_)) | ("rejected", Some(_), None)
                    )
                    && entry.source
                        == if entry.revision == 1 && entry.reason.is_none() {
                            "startup"
                        } else {
                            "sighup"
                        }
                    && (entry.reason.is_none() || entry.changed_fields.is_empty()) =>
            {
                self.last_policy = entry.id;
                self.policy_audits += 1;
            }
            Record::DutySchedule {
                revision,
                actor_id,
                enabled,
                starts_at_ms,
                shift_secs,
                members,
                request_id,
                recorded_at_ms,
            } if self.version == 6
                && self.last_incident == 0
                && *revision == self.schedules.len() as u64 + 1
                && iota_storage::valid_actor_id(actor_id)
                && !request_id.is_empty()
                && *starts_at_ms <= 253_402_300_799_999
                && (60..=604_800).contains(shift_secs)
                && members.len() <= 64
                && (!enabled || !members.is_empty())
                && members.iter().enumerate().all(|(i, member)| {
                    iota_storage::valid_actor_id(member) && !members[..i].contains(member)
                }) =>
            {
                self.schedules.push(enabled.then(|| Roster {
                    published_ms: *recorded_at_ms,
                    starts_at_ms: *starts_at_ms,
                    shift_ms: shift_secs * 1000,
                    members: members.clone(),
                }));
            }
            Record::Incident {
                id,
                kind,
                reference,
                first_at_ms,
                last_at_ms,
                occurrences,
                recovered_at_ms,
                escalation,
            } if (self.version == 3 && escalation.is_none()
                || escalation.as_ref().is_some_and(|e| e.valid(self.version)))
                && *id > self.last_incident
                && first_at_ms <= last_at_ms
                && *occurrences != 0
                && recovered_at_ms.is_none_or(|at| at >= *last_at_ms)
                && matches!(
                    (kind.as_str(), reference, recovered_at_ms),
                    ("auth_failure", Some(_), None)
                        | ("policy_rejected", Some(_), None)
                        | ("archive_failure", None, _)
                        | ("notification_failure", Some(_), _)
                ) =>
            {
                self.check_incident_end()?;
                self.last_incident = *id;
                self.last_revision = 0;
                self.resolved = false;
                self.escalation = *escalation;
                self.last_stage = None;
                self.ack = Delivery::default();
                self.resolution = Delivery::default();
                self.auth = Delivery::default();
                if kind == "notification_failure"
                    && escalation
                        .as_ref()
                        .is_some_and(|e| e.severity == IncidentSeverity::Critical)
                {
                    self.auth.first_at_ms = *reference;
                    self.auth.delivered = recovered_at_ms.is_some();
                }
                self.last_dead_letter = 0;
                self.last_assignment = 0;
                self.assignee = None;
                self.last_shift = None;
                self.incidents += 1;
            }
            Record::EscalationEvent {
                incident_id,
                stage,
                deadline_ms,
                severity,
                delivered_at_ms,
            } if self.version >= 5
                && self.last_incident != 0
                && *incident_id == self.last_incident
                && self.last_stage.is_none_or(|s| s < *stage)
                && self.last_dead_letter == 0
                && self.last_assignment == 0
                && self.last_revision == 0 =>
            {
                let evidence = self.escalation.ok_or(INVALID)?;
                let (expected, delivery) = match stage {
                    Stage::Ack => (evidence.escalated_at_ms, &mut self.ack),
                    Stage::Resolution => {
                        (evidence.resolution_escalated_at_ms, &mut self.resolution)
                    }
                };
                if expected != Some(*deadline_ms)
                    || delivered_at_ms.is_some_and(|at| at < *deadline_ms)
                    || *severity == IncidentSeverity::Warning
                    || (*stage == Stage::Resolution && *severity != IncidentSeverity::Critical)
                    || (*severity == IncidentSeverity::Critical && evidence.severity != *severity)
                {
                    return Err(INVALID.into());
                }
                delivery.first_at_ms = evidence.opened_at_ms;
                delivery.deadline_ms = expected;
                delivery.delivered = delivered_at_ms.is_some();
                self.last_stage = Some(*stage);
                self.escalation_events += 1;
            }
            Record::DeadLetter {
                id,
                incident_id,
                first_at_ms,
                triggered_at_ms,
                dead_at_ms,
                attempts,
                reason,
                retry,
                escalation_stage,
            } if self.last_incident != 0
                && *incident_id == self.last_incident
                && self.last_assignment == 0
                && self.last_revision == 0
                && *id > self.last_dead_letter
                && (escalation_stage.is_some() || triggered_at_ms >= first_at_ms)
                && dead_at_ms >= triggered_at_ms
                && matches!(reason.as_str(), "delivery_failed" | "lease_expired")
                && retry
                    .as_ref()
                    .is_none_or(|r| !r.actor_id.is_empty() && !r.request_id.is_empty()) =>
            {
                let delivery = match escalation_stage {
                    None => &mut self.auth,
                    Some(Stage::Ack) => &mut self.ack,
                    Some(Stage::Resolution) => &mut self.resolution,
                };
                if delivery.first_at_ms != Some(*first_at_ms)
                    || delivery
                        .deadline_ms
                        .is_some_and(|at| at != *triggered_at_ms)
                    || *attempts <= delivery.last_attempts
                    || (delivery.delivered && retry.is_none())
                {
                    return Err(INVALID.into());
                }
                self.last_dead_letter = *id;
                delivery.last_attempts = *attempts;
                self.dead_letters += 1;
                if retry.is_some() {
                    self.notification_retries += 1;
                } else {
                    // No later dead letter is possible until this one is retried.
                    delivery.first_at_ms = None;
                }
            }
            Record::IncidentAssignment {
                incident_id,
                revision,
                actor_id,
                assignee_id,
                request_id,
                recorded_at_ms,
                previous_assignee_id,
                reason,
                schedule_revision,
                shift_start_ms,
            } if self.version >= 5
                && self.last_incident != 0
                && *incident_id == self.last_incident
                && self.last_revision == 0
                && *revision == self.last_assignment + 1
                && self.assignee != *assignee_id
                && assignee_id
                    .as_deref()
                    .is_none_or(iota_storage::valid_actor_id)
                && !request_id.is_empty() =>
            {
                if self.version == 6 && previous_assignee_id != &self.assignee {
                    return Err(INVALID.into());
                }
                match (
                    self.version,
                    reason.as_deref(),
                    schedule_revision,
                    shift_start_ms,
                ) {
                    (5, None, None, None)
                        if previous_assignee_id.is_none()
                            && iota_storage::valid_actor_id(actor_id) => {}
                    (6, Some("manual"), None, None) if iota_storage::valid_actor_id(actor_id) => {
                        self.last_shift = None;
                    }
                    (6, Some(reason), Some(rev), Some(start))
                        if actor_id == "@rotation"
                            && request_id == &format!("@rotation/{incident_id}/{revision}") =>
                    {
                        let index = usize::try_from(rev.checked_sub(1).ok_or(INVALID)?)?;
                        let roster = self
                            .schedules
                            .get(index)
                            .and_then(Option::as_ref)
                            .ok_or(INVALID)?;
                        // Once a person takes control, no subsequent automatic
                        // handover may override that decision, including a release.
                        let expected = match self.last_shift {
                            None if self.last_assignment == 0 => "automatic",
                            Some((old_rev, old_start, old_time))
                                if old_rev <= *rev && old_time <= *recorded_at_ms =>
                            {
                                if self.assignee.is_none()
                                    || assignee_id.is_none()
                                    || (old_rev, old_start) == (*rev, *start)
                                {
                                    "unavailable"
                                } else {
                                    "rotation"
                                }
                            }
                            _ => return Err(INVALID.into()),
                        };
                        if reason != expected
                            || !roster.covers(*recorded_at_ms, *start, assignee_id.as_ref())
                            || self
                                .escalation
                                .and_then(|e| e.opened_at_ms)
                                .is_none_or(|at| at > *recorded_at_ms)
                        {
                            return Err(INVALID.into());
                        }
                        self.last_shift = Some((*rev, *start, *recorded_at_ms));
                    }
                    _ => return Err(INVALID.into()),
                }
                self.last_assignment = *revision;
                self.assignee.clone_from(assignee_id);
                self.incident_assignments += 1;
            }
            Record::IncidentAction {
                incident_id,
                revision,
                action,
                actor_id,
                request_id,
                note,
                recorded_at_ms,
            } if self.last_incident != 0
                && *incident_id == self.last_incident
                && !self.resolved
                && *revision == self.last_revision + 1
                && (*revision == 1) == (*action == AlertAction::Acknowledge)
                && (*revision == 1 || !note.trim().is_empty())
                && !actor_id.is_empty()
                && !request_id.is_empty() =>
            {
                if self.version >= 5 && *action == AlertAction::Acknowledge {
                    let evidence = self.escalation.ok_or(INVALID)?;
                    let duration_ms = evidence
                        .resolution_secs
                        .ok_or(INVALID)?
                        .saturating_mul(1000);
                    let due = recorded_at_ms
                        .saturating_add(duration_ms)
                        .min(i64::MAX as u64);
                    if evidence.resolution_due_at_ms != Some(due) {
                        return Err(INVALID.into());
                    }
                }
                self.last_revision = *revision;
                self.resolved = *action == AlertAction::Resolve;
                self.incident_actions += 1;
            }
            _ => return Err(INVALID.into()),
        }
        self.hash.update(line);
        Ok(())
    }

    fn summary(self) -> Result<Record> {
        self.check_incident_end()?;
        if self.version == 0 || self.version == 6 && self.schedules.is_empty() {
            return Err(INVALID.into());
        }
        Ok(Record::Summary {
            operations: self.operations,
            auth_windows: self.auth_windows,
            policy_audits: (self.version >= 3).then_some(self.policy_audits),
            incidents: (self.version >= 3).then_some(self.incidents),
            incident_actions: (self.version >= 3).then_some(self.incident_actions),
            dead_letters: (self.version >= 4).then_some(self.dead_letters),
            notification_retries: (self.version >= 4).then_some(self.notification_retries),
            escalation_events: (self.version >= 5).then_some(self.escalation_events),
            incident_assignments: (self.version >= 5).then_some(self.incident_assignments),
            duty_schedules: (self.version == 6).then_some(self.schedules.len() as u64),
            sha256: format!("{:x}", self.hash.finalize()),
        })
    }
}

fn encoded(record: &Record) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(record)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn verify_stream(input: File, managed: Option<(&str, u64)>) -> Result<Record> {
    let mut reader = BufReader::new(input);
    let mut check = Check::default();
    let mut line = Vec::new();
    loop {
        line.clear();
        reader
            .by_ref()
            .take(LINE_LIMIT)
            .read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\n") {
            return Err(INVALID.into());
        }
        // Serde diagnostics can include arbitrary strings from the input.
        let record = serde_json::from_slice(&line).map_err(|_| INVALID)?;
        if matches!(record, Record::Summary { .. }) {
            let expected = check.summary()?;
            if encoded(&expected)? != line || !reader.fill_buf()?.is_empty() {
                return Err(INVALID.into());
            }
            return Ok(expected);
        }
        // Only a matching automatic snapshot may participate in rotation, even
        // if someone gave a manual archive a reserved filename.
        if let (
            Some((site, instant)),
            Record::Header {
                site_id,
                created_at_ms,
                automatic,
                ..
            },
        ) = (managed, &record)
        {
            if site_id != site || *created_at_ms != instant || *automatic != Some(true) {
                return Err(INVALID.into());
            }
        }
        // The writer always emits the explicit nulls for pending outcomes.
        if encoded(&record)? != line {
            return Err(INVALID.into());
        }
        check.accept(&record, &line)?;
    }
}

#[cfg(unix)]
fn write_snapshot(
    db: &TimescaleDbConfig,
    site: &str,
    output: &Path,
    created_at_ms: u64,
    automatic: bool,
) -> Result<Record> {
    use postgres::{Client, IsolationLevel, NoTls};
    use std::io::{BufWriter, Write};
    use tempfile::NamedTempFile;

    if output.file_name().is_none() || fs::symlink_metadata(output).is_ok() {
        return Err("archive requires a new output file".into());
    }
    let dir = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut conn = Client::connect(db.url(), NoTls)?;
    let mut tx = conn
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()?;
    iota_storage::TimescaleDbStore::validate_existing(&mut tx)?;
    // Legacy snapshots already contain the evidence for unhandled authentication
    // windows. Include the security section for all additional evidence,
    // including an escalation before the first manual acknowledgement.
    let scheduled: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM security_duty_schedules WHERE site_id=$1)",
            &[&site],
        )?
        .try_get(0)?;
    let security: bool = scheduled
        || tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM security_policy_audit WHERE site_id=$1
            UNION ALL SELECT 1 FROM security_incident_audit WHERE site_id=$1
            UNION ALL SELECT 1 FROM security_incident_assignments WHERE site_id=$1
            UNION ALL SELECT 1 FROM security_escalation_events WHERE site_id=$1
            UNION ALL SELECT 1 FROM security_incidents WHERE site_id=$1
                AND (kind!='auth_failure' OR escalated_at_ms IS NOT NULL))",
                &[&site],
            )?
            .try_get(0)?;
    let known: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM account_revisions WHERE site_id=$1
            UNION ALL SELECT 1 FROM operation_audit WHERE site_id=$1
            UNION ALL SELECT 1 FROM http_auth_history WHERE site_id=$1)",
            &[&site],
        )?
        .try_get(0)?;
    if !known && !security {
        return Err("site has no accounts or audit records".into());
    }

    // Publish only a complete snapshot. A failed transaction or write drops the
    // private temporary file. persist_noclobber also covers competing exporters.
    let mut temp = NamedTempFile::new_in(dir)?;
    let mut writer = BufWriter::new(&mut temp);
    let mut check = Check::default();
    let mut emit = |record: Record| -> Result<()> {
        let line = encoded(&record)?;
        check.accept(&record, &line)?;
        writer.write_all(&line)?;
        Ok(())
    };
    emit(Record::Header {
        format: "iota.audit".into(),
        version: match (security, automatic) {
            (true, _) if scheduled => 6,
            (true, _) => 5,
            (false, true) => 2,
            (false, false) => 1,
        },
        schema_version: TIMESCALE_SCHEMA_VERSION,
        site_id: site.to_owned(),
        created_at_ms,
        automatic: automatic.then_some(true),
    })?;
    {
        let mut rows = HistoryRows::new(&mut tx, site,
            "SELECT a.id,a.actor_id,a.roles_json,a.action,a.resource,a.recorded_at_ms,r.status_code,r.target
             FROM operation_audit a LEFT JOIN operation_results r ON r.id=a.id
             WHERE a.site_id=$1 ORDER BY a.id")?;
        while let Some(row) = rows.next(&mut tx)? {
            emit(Record::Operation {
                id: row.try_get::<_, i64>(0)?.try_into()?,
                actor_id: row.try_get(1)?,
                roles: serde_json::from_value(row.try_get(2)?)
                    .map_err(|_| "invalid audit roles")?,
                action: row.try_get(3)?,
                resource: row.try_get(4)?,
                recorded_at_ms: row.try_get::<_, i64>(5)?.try_into()?,
                status_code: row
                    .try_get::<_, Option<i32>>(6)?
                    .map(u16::try_from)
                    .transpose()?,
                target: row.try_get(7)?,
            })?;
        }
    }
    {
        let mut rows = HistoryRows::new(&mut tx, site,
            "SELECT first_at_ms,last_at_ms,failures,window_secs,alert_threshold,sources_json,other_failures
             FROM http_auth_history WHERE site_id=$1 ORDER BY first_at_ms")?;
        while let Some(row) = rows.next(&mut tx)? {
            emit(Record::AuthWindow {
                first_at_ms: row.try_get::<_, i64>(0)?.try_into()?,
                last_at_ms: row.try_get::<_, i64>(1)?.try_into()?,
                failures: row.try_get::<_, i64>(2)?.try_into()?,
                window_secs: row.try_get::<_, i64>(3)?.try_into()?,
                alert_threshold: row.try_get::<_, i64>(4)?.try_into()?,
                sources: serde_json::from_value(row.try_get(5)?)
                    .map_err(|_| "invalid audit sources")?,
                other_failures: row.try_get::<_, i64>(6)?.try_into()?,
            })?;
        }
    }
    if security {
        write_security(&mut tx, site, scheduled, emit)?;
    }
    tx.commit()?;
    let summary = check.summary()?;
    writer.write_all(&encoded(&summary)?)?;
    writer.flush()?;
    drop(writer);
    temp.as_file().sync_all()?;
    temp.persist_noclobber(output)?;
    File::open(dir)?.sync_all()?;
    Ok(summary)
}

// Several ordered result sets must advance independently within one snapshot.
// Keep one bounded batch per portal even when a site's history is very large.
#[cfg(unix)]
struct HistoryRows {
    portal: postgres::Portal,
    batch: std::vec::IntoIter<postgres::Row>,
}

#[cfg(unix)]
impl HistoryRows {
    fn new(tx: &mut postgres::Transaction<'_>, site: &str, query: &str) -> Result<Self> {
        Ok(Self {
            portal: tx.bind(query, &[&site])?,
            batch: Vec::new().into_iter(),
        })
    }

    fn next(&mut self, tx: &mut postgres::Transaction<'_>) -> Result<Option<postgres::Row>> {
        if self.batch.len() == 0 {
            self.batch = tx.query_portal(&self.portal, 128)?.into_iter();
        }
        Ok(self.batch.next())
    }
}

#[cfg(unix)]
fn write_security(
    tx: &mut postgres::Transaction<'_>,
    site: &str,
    scheduled: bool,
    mut emit: impl FnMut(Record) -> Result<()>,
) -> Result<()> {
    let optional = |row: &postgres::Row, column: usize| -> Result<Option<u64>> {
        Ok(row
            .try_get::<_, Option<i64>>(column)?
            .map(u64::try_from)
            .transpose()?)
    };
    let mut rows = HistoryRows::new(
        tx,
        site,
        "SELECT id,recorded_at_ms,source,revision,reason,before_json,after_json,changed_json
         FROM security_policy_audit WHERE site_id=$1 ORDER BY id",
    )?;
    while let Some(row) = rows.next(tx)? {
        let entry = iota_storage::read_policy_audit(&row).map_err(|_| INVALID)?;
        emit(Record::PolicyAudit {
            entry: Box::new(entry),
        })?;
    }

    if scheduled {
        let mut rows = HistoryRows::new(tx, site,
            "SELECT revision,actor_id,recorded_at_ms,enabled,starts_at_ms,shift_secs,members_json,request_id
             FROM security_duty_schedules WHERE site_id=$1 ORDER BY revision",
        )?;
        while let Some(row) = rows.next(tx)? {
            emit(Record::DutySchedule {
                revision: row.try_get::<_, i64>(0)?.try_into()?,
                actor_id: row.try_get(1)?,
                recorded_at_ms: row.try_get::<_, i64>(2)?.try_into()?,
                enabled: row.try_get(3)?,
                starts_at_ms: row.try_get::<_, i64>(4)?.try_into()?,
                shift_secs: row.try_get::<_, i64>(5)?.try_into()?,
                members: serde_json::from_value(row.try_get(6)?).map_err(|_| INVALID)?,
                request_id: row.try_get(7)?,
            })?;
        }
    }

    // Merge one ordered cursor per history. Joining every child to every
    // action would produce duplicate rows and unbounded intermediate results.
    let mut events = HistoryRows::new(
        tx,
        site,
        "SELECT incident_id,stage,deadline_ms,severity,delivered_at_ms
         FROM security_escalation_events WHERE site_id=$1 ORDER BY incident_id,stage",
    )?;
    let mut event = events.next(tx)?;
    let mut assignments = HistoryRows::new(
        tx,
        site,
        "SELECT incident_id,revision,actor_id,assignee_id,recorded_at_ms,request_id,
                reason,schedule_revision,shift_start_ms
         FROM security_incident_assignments WHERE site_id=$1 ORDER BY incident_id,revision",
    )?;
    let mut assignment = assignments.next(tx)?;
    let mut letters = HistoryRows::new(
        tx,
        site,
        "SELECT d.id,d.incident_id,d.first_at_ms,d.triggered_at_ms,d.dead_at_ms,d.attempts,
                d.reason,r.actor_id,r.recorded_at_ms,r.request_id,d.escalation_stage
         FROM notification_dead_letters d LEFT JOIN notification_retries r
           ON r.site_id=d.site_id AND r.dead_letter_id=d.id
         WHERE d.site_id=$1 ORDER BY d.incident_id,d.id",
    )?;
    let mut letter = letters.next(tx)?;
    let mut rows = HistoryRows::new(
        tx,
        site,
        "SELECT i.id,i.kind,i.reference,i.first_at_ms,i.last_at_ms,i.occurrences,i.recovered_at_ms,
                a.revision,a.action,a.actor_id,a.recorded_at_ms,a.request_id,a.note,
                i.severity,i.ack_due_at_ms,i.escalated_at_ms,i.resolution_due_at_ms,
                i.resolution_escalated_at_ms,i.opened_at_ms,i.resolution_secs
         FROM security_incidents i LEFT JOIN security_incident_audit a
           ON a.site_id=i.site_id AND a.incident_id=i.id
         WHERE i.site_id=$1 ORDER BY i.id,a.revision",
    )?;
    let mut current = None;
    while let Some(row) = rows.next(tx)? {
        let id: u64 = row.try_get::<_, i64>(0)?.try_into()?;
        if current != Some(id) {
            emit(Record::Incident {
                id,
                kind: row.try_get(1)?,
                reference: optional(&row, 2)?,
                first_at_ms: row.try_get::<_, i64>(3)?.try_into()?,
                last_at_ms: row.try_get::<_, i64>(4)?.try_into()?,
                occurrences: row.try_get::<_, i64>(5)?.try_into()?,
                recovered_at_ms: optional(&row, 6)?,
                escalation: Some(Escalation {
                    severity: serde_json::from_value(serde_json::Value::String(row.try_get(13)?))
                        .map_err(|_| INVALID)?,
                    ack_due_at_ms: row.try_get::<_, i64>(14)?.try_into()?,
                    escalated_at_ms: optional(&row, 15)?,
                    resolution_due_at_ms: optional(&row, 16)?,
                    resolution_escalated_at_ms: optional(&row, 17)?,
                    opened_at_ms: Some(row.try_get::<_, i64>(18)?.try_into()?),
                    resolution_secs: Some(row.try_get::<_, i64>(19)?.try_into()?),
                }),
            })?;
            while let Some(e) = &event {
                if u64::try_from(e.try_get::<_, i64>(0)?)? != id {
                    break;
                }
                emit(Record::EscalationEvent {
                    incident_id: id,
                    stage: Stage::parse(&e.try_get::<_, String>(1)?)?,
                    deadline_ms: e.try_get::<_, i64>(2)?.try_into()?,
                    severity: serde_json::from_value(serde_json::Value::String(e.try_get(3)?))
                        .map_err(|_| INVALID)?,
                    delivered_at_ms: optional(e, 4)?,
                })?;
                event = events.next(tx)?;
            }
            while let Some(d) = &letter {
                if u64::try_from(d.try_get::<_, i64>(1)?)? != id {
                    break;
                }
                let retry = match d.try_get::<_, Option<String>>(7)? {
                    Some(actor_id) => Some(Retry {
                        actor_id,
                        recorded_at_ms: d.try_get::<_, i64>(8)?.try_into()?,
                        request_id: d.try_get(9)?,
                    }),
                    None => None,
                };
                emit(Record::DeadLetter {
                    id: d.try_get::<_, i64>(0)?.try_into()?,
                    incident_id: id,
                    first_at_ms: d.try_get::<_, i64>(2)?.try_into()?,
                    triggered_at_ms: d.try_get::<_, i64>(3)?.try_into()?,
                    dead_at_ms: d.try_get::<_, i64>(4)?.try_into()?,
                    attempts: d.try_get::<_, i64>(5)?.try_into()?,
                    reason: d.try_get(6)?,
                    retry,
                    escalation_stage: d
                        .try_get::<_, Option<String>>(10)?
                        .as_deref()
                        .map(Stage::parse)
                        .transpose()?,
                })?;
                letter = letters.next(tx)?;
            }
            let mut previous = None;
            while let Some(a) = &assignment {
                if u64::try_from(a.try_get::<_, i64>(0)?)? != id {
                    break;
                }
                let reason = a.try_get::<_, String>(6)?;
                if !scheduled && reason != "manual" {
                    return Err(INVALID.into());
                }
                let assignee_id: Option<String> = a.try_get(3)?;
                emit(Record::IncidentAssignment {
                    incident_id: id,
                    revision: a.try_get::<_, i64>(1)?.try_into()?,
                    actor_id: a.try_get(2)?,
                    assignee_id: assignee_id.clone(),
                    recorded_at_ms: a.try_get::<_, i64>(4)?.try_into()?,
                    request_id: a.try_get(5)?,
                    previous_assignee_id: previous,
                    reason: scheduled.then_some(reason),
                    schedule_revision: optional(a, 7)?,
                    shift_start_ms: optional(a, 8)?,
                })?;
                previous = if scheduled { assignee_id } else { None };
                assignment = assignments.next(tx)?;
            }
            current = Some(id);
        }
        if let Some(revision) = row.try_get::<_, Option<i64>>(7)? {
            let action = serde_json::from_value(serde_json::Value::String(row.try_get(8)?))
                .map_err(|_| INVALID)?;
            emit(Record::IncidentAction {
                incident_id: id,
                revision: revision.try_into()?,
                action,
                actor_id: row.try_get(9)?,
                recorded_at_ms: row.try_get::<_, i64>(10)?.try_into()?,
                request_id: row.try_get(11)?,
                note: row.try_get(12)?,
            })?;
        }
    }
    if letter.is_some() || event.is_some() || assignment.is_some() {
        return Err(INVALID.into());
    }
    Ok(())
}

/// Opt-in scheduling and retention for this site's automatic full snapshots.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArchivePolicy {
    /// Trusted directory. A missing directory is created with mode 0700.
    pub directory: PathBuf,
    /// Minimum elapsed seconds since the last verified automatic snapshot.
    #[serde(default = "daily")]
    pub interval_secs: u64,
    /// Maximum number of complete automatic snapshots including the new one.
    #[serde(default = "weekly_count")]
    pub keep_last: usize,
    /// Discard older automatic snapshots at this age in 24-hour days.
    #[serde(default = "monthly_age")]
    pub max_age_days: u64,
}

const fn daily() -> u64 {
    86_400
}

const fn weekly_count() -> usize {
    7
}

const fn monthly_age() -> u64 {
    30
}

impl ArchivePolicy {
    /// Validate without creating directories or opening the database.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !cfg!(unix) {
            return Err("automatic audit archives require Unix".into());
        }
        if self
            .directory
            .to_str()
            .is_none_or(|s| s.trim().is_empty() || s.contains('\0'))
        {
            return Err("expected a nonempty archive directory".into());
        }
        if !(1..=31_536_000).contains(&self.interval_secs)
            || !(1..=1000).contains(&self.keep_last)
            || !(1..=3650).contains(&self.max_age_days)
        {
            return Err("archive requires interval_secs in 1..31536000, keep_last in 1..1000 and max_age_days in 1..3650".into());
        }
        #[cfg(unix)]
        match fs::symlink_metadata(&self.directory) {
            Ok(meta) if trusted_dir(&meta) => (),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("archive requires a trusted, non-symlink directory without group or other write access".into()),
        }
        Ok(())
    }

    /// Run synchronous maintenance outside the service lock. Returns true if a
    /// new archive was published and retention completed. Leaves the source database intact.
    pub fn run_due(
        &self,
        database: &TimescaleDbConfig,
        site: &str,
        now_ms: u64,
    ) -> std::result::Result<bool, String> {
        self.maintain(database, site, now_ms)
            .map(|(created, _)| created)
    }

    // A restart between runs should wait only for the remainder of the
    // interval, without repeatedly reading and hashing a large snapshot.
    pub(super) fn maintain(
        &self,
        database: &TimescaleDbConfig,
        site: &str,
        now_ms: u64,
    ) -> std::result::Result<(bool, Duration), String> {
        self.validate()?;
        #[cfg(unix)]
        return self
            .rotate(database, site, now_ms)
            .map_err(|err| err.to_string());
        #[cfg(not(unix))]
        {
            let _ = (database, site, now_ms);
            Err("automatic audit archives require Unix".into())
        }
    }
}

#[cfg(unix)]
fn trusted_dir(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.is_dir() && meta.mode() & 0o022 == 0
}

#[cfg(unix)]
fn identity(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

// Retention is intentionally conservative. Ignore inconsistent archives,
// links, files moved between sites and anything not created by our scheduler.
#[cfg(unix)]
fn verified_snapshot(path: &Path, site: &str, instant: u64) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let entry = fs::symlink_metadata(path).ok()?;
    if !entry.is_file() || entry.nlink() != 1 {
        return None;
    }
    let input = File::open(path).ok()?;
    if identity(&input.metadata().ok()?) != identity(&entry) {
        return None;
    }
    verify_stream(input, Some((site, instant))).ok()?;
    Some(identity(&entry))
}

#[cfg(unix)]
impl ArchivePolicy {
    fn rotate(
        &self,
        database: &TimescaleDbConfig,
        site: &str,
        now_ms: u64,
    ) -> Result<(bool, Duration)> {
        use std::os::unix::fs::DirBuilderExt;

        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.directory)?;
        let entry = fs::symlink_metadata(&self.directory)?;
        let lock = File::open(&self.directory)?;
        if !trusted_dir(&entry) || identity(&lock.metadata()?) != identity(&entry) {
            return Err("unsafe automatic archive directory".into());
        }
        // Serialize cooperating processes through publication and cleanup.
        // A short-lived fork can still hold a copy of a just-closed
        // descriptor. Bound the wait even if another exporter stalls.
        let start = std::time::Instant::now();
        loop {
            match fs2::FileExt::try_lock_exclusive(&lock) {
                Ok(()) => break,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_millis(250) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e.into()),
            }
        }
        // A concurrent fork can briefly inherit the open file description.
        // Release the lock explicitly even on an early return from rotation.
        let result = self.rotate_locked(database, site, now_ms, &lock);
        fs2::FileExt::unlock(&lock)?;
        result
    }

    fn rotate_locked(
        &self,
        database: &TimescaleDbConfig,
        site: &str,
        now_ms: u64,
        lock: &File,
    ) -> Result<(bool, Duration)> {
        use std::os::unix::fs::MetadataExt;
        const SUFFIX: &str = ".audit.jsonl";
        let directory = self.directory.canonicalize()?;
        if identity(&fs::metadata(&directory)?) != identity(&lock.metadata()?) {
            return Err("archive directory changed while locking".into());
        }
        let prefix = format!("iota-auto-{:x}-", Sha256::digest(site.as_bytes()));
        let output = |time: u64| directory.join(format!("{prefix}{time:020}{SUFFIX}"));
        let mut times = Vec::new();
        for entry in fs::read_dir(&directory)? {
            let name = entry?.file_name();
            let Some(stamp) = name
                .to_str()
                .and_then(|s| s.strip_prefix(&prefix))
                .and_then(|s| s.strip_suffix(SUFFIX))
                .filter(|s| s.len() == 20 && s.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&s| s <= now_ms)
            else {
                continue;
            };
            times.push(stamp);
        }
        times.sort_unstable_by(|a, b| b.cmp(a));
        // A restart must not create another snapshot in the same interval.
        // Avoid reading the entire retained history when no run is due.
        for &time in &times {
            if now_ms - time >= self.interval_secs * 1000 {
                break;
            }
            if verified_snapshot(&output(time), site, time).is_some() {
                return Ok((
                    false,
                    Duration::from_millis(self.interval_secs * 1000 - (now_ms - time)),
                ));
            }
        }

        let newest = output(now_ms);
        write_snapshot(database, site, &newest, now_ms, true)?;
        verified_snapshot(&newest, site, now_ms).ok_or(INVALID)?;
        let mut retained = 1;
        for time in times {
            let old = output(time);
            let Some(id) = verified_snapshot(&old, site, time) else {
                continue;
            };
            if retained < self.keep_last && now_ms - time < self.max_age_days * 86_400_000 {
                retained += 1;
                continue;
            }
            let current = fs::symlink_metadata(&old)?;
            if current.is_file() && current.nlink() == 1 && identity(&current) == id {
                fs::remove_file(old)?;
            }
        }
        lock.sync_all()?;
        Ok((true, Duration::from_secs(self.interval_secs)))
    }
}
