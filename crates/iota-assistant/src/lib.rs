//! Pure validation of structured assistant answers against an offline scenario.
//!
//! The validator does not call a model, read files, access a broker, or write a
//! device. It replays the supplied scenario with the same runtime used by the
//! CLI and checks that every claim in the structured answer is derived from an
//! input event before the command deadline.

use iota_core::Cursor;
use iota_flow_graph::{CompiledFlow, FlowDefinition, PointCatalog, compile};
use iota_runtime::{Cooling, Event, Fan, Input, ReplayError};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

const COMMAND_DEADLINE_MS: u64 = 5_000;

/// The schema version for an assistant-created, unpublished flow draft.
pub const DRAFT_SCHEMA_VERSION: u32 = 1;

/// The schema version for an immutable, human-approved flow record.
pub const APPROVAL_SCHEMA_VERSION: u32 = 1;

/// A reference to the offline evidence used to review a draft.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct SimulationReference {
    /// Stable identifier for the fixed input set.
    pub input_set_id: String,
    /// Caller-supplied digest or immutable report identifier.
    pub report_id: String,
}

/// A versioned flow draft returned by an assistant or editor.
#[derive(Clone, Debug, Deserialize, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct FlowDraft {
    /// Draft envelope schema version.
    pub schema_version: u32,
    /// Stable draft identity.
    pub draft_id: String,
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Active flow revision from which this draft was based.
    pub base_revision: u64,
    /// Local draft revision used for optimistic concurrency.
    pub draft_revision: u64,
    /// The candidate flow definition.
    pub flow: FlowDefinition,
    /// Fixed offline evidence reference for review.
    pub simulation: SimulationReference,
}

/// An immutable approval issued by a trusted human-facing service.
///
/// This record contains no mutable status. A publisher must consume it once
/// and re-run [`validate_approval`] against the current draft, catalog and
/// policy before changing the active flow. The assistant cannot construct an
/// approval through the draft contract because the approval has a separate
/// schema and an explicit approver identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    /// Approval envelope schema version.
    pub schema_version: u32,
    /// Stable approval identity for audit and single-use tracking.
    pub approval_id: String,
    /// Site authorization boundary.
    pub site_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Active flow revision used as the optimistic concurrency base.
    pub base_revision: u64,
    /// Draft identity that was reviewed.
    pub draft_id: String,
    /// Draft revision that was reviewed.
    pub draft_revision: u64,
    /// Candidate flow revision that was reviewed.
    pub flow_revision: u64,
    /// SHA-256 digest of the canonical serialized candidate flow.
    pub flow_digest: String,
    /// Device identities covered by the reviewed graph.
    pub device_binding: Vec<String>,
    /// Fixed offline report used during review.
    pub simulation: SimulationReference,
    /// Version of the authorization policy used for the review.
    pub policy_version: String,
    /// Stable identity of the human approver.
    pub approver_id: String,
    /// Virtual or persisted service time at which approval was issued.
    pub approved_at_ms: u64,
    /// Exclusive expiry boundary for this approval.
    pub expires_at_ms: u64,
}

/// A successfully validated approval that is still suitable for a publish
/// service to consume. It has no device handle and cannot issue a command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedApproval {
    /// Stable approval identity.
    pub approval_id: String,
    /// Draft identity that was reviewed.
    pub draft_id: String,
    /// Stable site identity.
    pub site_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Candidate flow digest bound by the approval.
    pub flow_digest: String,
    /// Candidate compiled plan.
    pub compiled: CompiledFlow,
    /// Expiry boundary copied from the immutable record.
    pub expires_at_ms: u64,
}

/// A successfully validated unpublished flow draft.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedDraft {
    /// The original draft identity.
    pub draft_id: String,
    /// The compiled candidate flow.
    pub compiled: CompiledFlow,
}

/// The terminal state that the runtime can establish for a command.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub enum AnswerResult {
    /// The acknowledgement, switch readback and speed evidence all matched.
    Verified,
    /// An acknowledgement was received, but the requested operating state was
    /// not established before the deadline.
    Unverified,
    /// The deadline elapsed before a matching acknowledgement.
    Unknown,
}

/// A cited input event in an assistant answer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Zero-based index in the scenario's `events` array.
    pub event_index: usize,
    /// Arrival time copied from the cited input event.
    pub at_ms: u64,
    /// Evidence role, currently `trigger`, `readback`, or `ack`.
    pub role: String,
    /// Report sequence cited by an acknowledgement.
    #[serde(default)]
    pub report_seq: Option<u64>,
    /// Switch state copied from a fan readback.
    #[serde(default)]
    pub power: Option<bool>,
    /// Speed copied from a fan readback.
    #[serde(default)]
    pub rpm: Option<u32>,
}

/// The JSON answer contract described in `docs/ai-assistant.md`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The scenario path or stable source label.
    pub source: String,
    /// The command whose result is being explained.
    pub command_id: u64,
    /// Runtime-derived terminal state.
    pub result: AnswerResult,
    /// Command deadline in virtual milliseconds.
    pub deadline_ms: u64,
    /// Input-event citations supporting the answer.
    pub evidence: Vec<Evidence>,
    /// Required evidence that was absent before the deadline.
    #[serde(default)]
    pub missing: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    version: u32,
    rule: Rule,
    events: Vec<Observation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    above: f64,
    reset_below: f64,
    hold_ms: u64,
    max_gap_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    at_ms: u64,
    input: Reading,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Reading {
    Temperature {
        boot_id: u64,
        seq: u64,
        celsius: f64,
    },
    Fan {
        boot_id: u64,
        seq: u64,
        power: bool,
        rpm: u32,
    },
    Applied {
        boot_id: u64,
        command_id: u64,
        report_seq: u64,
    },
    Tick {},
}

impl Reading {
    fn normalize(&self) -> Result<Input, ValidationError> {
        Ok(match self {
            Self::Temperature {
                boot_id,
                seq,
                celsius,
            } => Input::Temperature(
                Cursor::new(*boot_id, *seq).map_err(ValidationError::Cursor)?,
                *celsius,
            ),
            Self::Fan {
                boot_id,
                seq,
                power,
                rpm,
            } => Input::Fan(
                Cursor::new(*boot_id, *seq).map_err(ValidationError::Cursor)?,
                Fan {
                    power: *power,
                    rpm: *rpm,
                },
            ),
            Self::Applied {
                boot_id,
                command_id,
                report_seq,
            } => Input::Applied {
                command_id: *command_id,
                report: Cursor::new(*boot_id, *report_seq).map_err(ValidationError::Cursor)?,
            },
            Self::Tick {} => Input::Tick,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CommandTrace {
    id: u64,
    event_index: usize,
    at_ms: u64,
    deadline_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TerminalTrace {
    command: CommandTrace,
    result: AnswerResult,
}

/// A structured answer failed the evidence contract.
#[derive(Debug, Error, PartialEq)]
pub enum ValidationError {
    /// The scenario or answer JSON was malformed.
    #[error("invalid JSON: {0}")]
    Json(String),
    /// The scenario uses an unsupported schema version.
    #[error("scenario version must be 1")]
    ScenarioVersion,
    /// The scenario has no replayable events.
    #[error("scenario must contain at least one event")]
    EmptyScenario,
    /// A cursor in the scenario was invalid.
    #[error("invalid cursor: {0}")]
    Cursor(iota_core::ReportError),
    /// Runtime rejected an event while deriving the expected result.
    #[error("scenario replay failed at event {event_index}: {error}")]
    Replay {
        /// The zero-based scenario event that failed.
        event_index: usize,
        /// The runtime error returned for that event.
        error: ReplayError,
    },
    /// The answer source label differs from the source supplied by the caller.
    #[error("answer source does not match the supplied source")]
    SourceMismatch,
    /// The answer does not identify the one command generated by the trace.
    #[error("answer command_id does not match the replayed command")]
    CommandMismatch,
    /// The answer's terminal state is not the state derived by the runtime.
    #[error("answer result does not match the replayed terminal state")]
    ResultMismatch,
    /// The supplied deadline is not the runtime deadline.
    #[error("answer deadline does not match the command deadline")]
    DeadlineMismatch,
    /// A citation points outside the scenario.
    #[error("evidence event_index is outside the scenario")]
    EvidenceIndex,
    /// A citation role or its fields do not match the cited input.
    #[error("evidence citation is not supported by its input event")]
    EvidenceMismatch,
    /// A citation is after the command deadline.
    #[error("evidence occurs after the command deadline")]
    EvidenceAfterDeadline,
    /// The answer omitted a required citation.
    #[error("required evidence role is missing")]
    MissingEvidence,
    /// The missing-evidence list does not describe the derived result.
    #[error("missing evidence list is inconsistent with the replayed result")]
    MissingListMismatch,
    /// More than one command was produced, which is outside this answer
    /// contract's single-command scope.
    #[error("answer contract expects exactly one command in the replay")]
    MultipleCommands,
    /// The trace did not produce a command.
    #[error("scenario did not produce a command")]
    NoCommand,
}

/// A draft failed the unpublished flow boundary.
#[derive(Debug, Error, PartialEq)]
pub enum DraftValidationError {
    /// The draft JSON was malformed or contained an unknown field.
    #[error("invalid draft JSON: {0}")]
    Json(String),
    /// The draft envelope schema is unsupported.
    #[error("draft schema version must be {DRAFT_SCHEMA_VERSION}")]
    SchemaVersion,
    /// A required identity or evidence reference is empty.
    #[error("draft field must not be empty: {0}")]
    EmptyField(&'static str),
    /// The flow identity does not match the draft envelope.
    #[error("draft flow identity does not match its envelope")]
    IdentityMismatch,
    /// A candidate revision must be newer than the active base revision.
    #[error("draft flow revision must be newer than base revision")]
    RevisionConflict,
    /// The candidate graph failed publication-time validation.
    #[error("draft flow is invalid: {0}")]
    FlowInvalid(String),
}

/// An approval failed the immutable publish-boundary checks.
#[derive(Debug, Error, PartialEq)]
pub enum ApprovalValidationError {
    /// The approval JSON was malformed or contained an unknown field.
    #[error("invalid approval JSON: {0}")]
    Json(String),
    /// The approval envelope schema is unsupported.
    #[error("approval schema version must be {APPROVAL_SCHEMA_VERSION}")]
    SchemaVersion,
    /// A required approval field is empty.
    #[error("approval field must not be empty: {0}")]
    EmptyField(&'static str),
    /// The underlying candidate draft failed validation.
    #[error("draft is not approvable: {0}")]
    Draft(#[from] DraftValidationError),
    /// Approval identities do not match the candidate draft.
    #[error("approval identity does not match the draft")]
    IdentityMismatch,
    /// The approval points at a different revision than the candidate draft.
    #[error("approval revision does not match the draft")]
    RevisionMismatch,
    /// The approval references a different offline report than the draft.
    #[error("approval simulation reference does not match the draft")]
    SimulationMismatch,
    /// The approval content digest differs from the candidate flow.
    #[error("approval flow digest does not match the draft")]
    FlowDigestMismatch,
    /// The candidate flow could not be serialized for digesting.
    #[error("approval flow digest could not be calculated: {0}")]
    FlowDigest(#[from] FlowDigestError),
    /// The approval does not cover exactly the devices used by the graph.
    #[error("approval device binding does not match the flow")]
    DeviceBindingMismatch,
    /// The approval was created under a different authorization policy.
    #[error("approval policy version does not match the current policy")]
    PolicyMismatch,
    /// The approval timestamp is after the validation timestamp.
    #[error("approval is not valid yet")]
    NotYetValid,
    /// The approval has reached its exclusive expiry boundary.
    #[error("approval has expired")]
    Expired,
    /// The approval expiry does not follow the issue time.
    #[error("approval expiry must be after approval time")]
    InvalidExpiry,
}

/// Validates an assistant-produced flow draft without publishing or executing it.
///
/// The candidate is compiled against a caller-provided point catalog. The
/// function only returns a compiled plan and never changes an active flow,
/// persists a draft, calls a model or sends a device command.
pub fn validate_flow_draft(
    draft_json: &str,
    catalog: &PointCatalog,
) -> Result<ValidatedDraft, DraftValidationError> {
    let draft: FlowDraft = serde_json::from_str(draft_json)
        .map_err(|error| DraftValidationError::Json(error.to_string()))?;
    validate_parsed_draft(draft, catalog)
}

fn validate_parsed_draft(
    draft: FlowDraft,
    catalog: &PointCatalog,
) -> Result<ValidatedDraft, DraftValidationError> {
    if draft.schema_version != DRAFT_SCHEMA_VERSION {
        return Err(DraftValidationError::SchemaVersion);
    }
    for (name, value) in [
        ("draft_id", draft.draft_id.as_str()),
        ("site_id", draft.site_id.as_str()),
        ("flow_id", draft.flow_id.as_str()),
        (
            "simulation.input_set_id",
            draft.simulation.input_set_id.as_str(),
        ),
        ("simulation.report_id", draft.simulation.report_id.as_str()),
    ] {
        if value.is_empty() {
            return Err(DraftValidationError::EmptyField(name));
        }
    }
    if draft.draft_revision == 0
        || draft.base_revision == u64::MAX
        || draft.flow.site_id != draft.site_id
        || draft.flow.flow_id != draft.flow_id
    {
        return Err(DraftValidationError::IdentityMismatch);
    }
    if draft.flow.revision <= draft.base_revision {
        return Err(DraftValidationError::RevisionConflict);
    }
    let compiled = compile(&draft.flow, catalog)
        .map_err(|error| DraftValidationError::FlowInvalid(error.to_string()))?;
    Ok(ValidatedDraft {
        draft_id: draft.draft_id,
        compiled,
    })
}

/// Errors while calculating a flow content digest.
#[derive(Debug, Error, PartialEq)]
pub enum FlowDigestError {
    /// The flow contains a value that cannot be represented by JSON.
    #[error("flow cannot be serialized: {0}")]
    Json(String),
}

/// Returns the stable SHA-256 content digest used by an approval record.
///
/// The digest covers the complete flow definition in its documented serde
/// representation. Callers should calculate it only after compiling the flow
/// against the current point catalog. No device or external service is read.
#[must_use = "the digest is required when constructing an approval record"]
pub fn flow_digest(flow: &FlowDefinition) -> Result<String, FlowDigestError> {
    let bytes =
        serde_json::to_vec(flow).map_err(|error| FlowDigestError::Json(error.to_string()))?;
    let digest = Sha256::digest(bytes);
    Ok(format!("sha256:{digest:x}"))
}

/// Validates an immutable approval against the exact draft, current point
/// catalog and current authorization policy.
///
/// This is a second, publish-boundary check. It does not publish the flow,
/// consume the approval, persist an audit event or create a device command.
/// A publisher must call it again immediately before its own transaction and
/// enforce single-use tracking outside this pure crate.
pub fn validate_approval(
    draft_json: &str,
    approval_json: &str,
    catalog: &PointCatalog,
    now_ms: u64,
    current_policy_version: &str,
) -> Result<ValidatedApproval, ApprovalValidationError> {
    let draft: FlowDraft = serde_json::from_str(draft_json)
        .map_err(|error| DraftValidationError::Json(error.to_string()))
        .map_err(ApprovalValidationError::Draft)?;
    let approval: ApprovalRecord = serde_json::from_str(approval_json)
        .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;

    let validated_draft = validate_parsed_draft(draft.clone(), catalog)?;
    if approval.schema_version != APPROVAL_SCHEMA_VERSION {
        return Err(ApprovalValidationError::SchemaVersion);
    }
    for (name, value) in [
        ("approval_id", approval.approval_id.as_str()),
        ("site_id", approval.site_id.as_str()),
        ("flow_id", approval.flow_id.as_str()),
        ("draft_id", approval.draft_id.as_str()),
        ("flow_digest", approval.flow_digest.as_str()),
        ("policy_version", approval.policy_version.as_str()),
        ("approver_id", approval.approver_id.as_str()),
        ("current_policy_version", current_policy_version),
    ] {
        if value.is_empty() {
            return Err(ApprovalValidationError::EmptyField(name));
        }
    }
    if approval.approved_at_ms > now_ms {
        return Err(ApprovalValidationError::NotYetValid);
    }
    if approval.expires_at_ms <= approval.approved_at_ms {
        return Err(ApprovalValidationError::InvalidExpiry);
    }
    if now_ms >= approval.expires_at_ms {
        return Err(ApprovalValidationError::Expired);
    }
    if approval.site_id != draft.site_id
        || approval.flow_id != draft.flow_id
        || approval.draft_id != draft.draft_id
    {
        return Err(ApprovalValidationError::IdentityMismatch);
    }
    if approval.base_revision != draft.base_revision
        || approval.draft_revision != draft.draft_revision
        || approval.flow_revision != draft.flow.revision
    {
        return Err(ApprovalValidationError::RevisionMismatch);
    }
    if approval.simulation != draft.simulation {
        return Err(ApprovalValidationError::SimulationMismatch);
    }
    if approval.policy_version != current_policy_version {
        return Err(ApprovalValidationError::PolicyMismatch);
    }
    if approval.flow_digest != flow_digest(&draft.flow)? {
        return Err(ApprovalValidationError::FlowDigestMismatch);
    }
    if approval.device_binding != device_binding(&validated_draft.compiled) {
        return Err(ApprovalValidationError::DeviceBindingMismatch);
    }
    Ok(ValidatedApproval {
        approval_id: approval.approval_id,
        draft_id: validated_draft.draft_id,
        site_id: draft.site_id,
        flow_id: draft.flow_id,
        flow_digest: approval.flow_digest,
        compiled: validated_draft.compiled,
        expires_at_ms: approval.expires_at_ms,
    })
}

fn device_binding(compiled: &CompiledFlow) -> Vec<String> {
    let mut devices = std::collections::BTreeSet::new();
    for point in compiled.read_points.iter().chain(&compiled.write_points) {
        if let Some((device, _)) = point.split_once('/') {
            devices.insert(device.to_owned());
        }
    }
    devices.into_iter().collect()
}

/// Validates an answer JSON against a scenario JSON and an expected source
/// label. This is suitable for fixed offline evaluation and does not perform
/// any I/O.
pub fn validate_answer(
    source: &str,
    scenario_json: &str,
    answer_json: &str,
) -> Result<(), ValidationError> {
    let scenario: Scenario = serde_json::from_str(scenario_json)
        .map_err(|error| ValidationError::Json(error.to_string()))?;
    let answer: Answer = serde_json::from_str(answer_json)
        .map_err(|error| ValidationError::Json(error.to_string()))?;
    validate_answer_value(source, &scenario, &answer)
}

/// Replays a scenario and returns the command and terminal state that an
/// answer is required to report. The trace is intentionally limited to one
/// command because the first assistant answer contract explains one action.
pub fn expected_result(scenario_json: &str) -> Result<(u64, u64, AnswerResult), ValidationError> {
    let scenario: Scenario = serde_json::from_str(scenario_json)
        .map_err(|error| ValidationError::Json(error.to_string()))?;
    let trace = replay(&scenario)?;
    Ok((trace.command.id, trace.command.deadline_ms, trace.result))
}

fn validate_answer_value(
    source: &str,
    scenario: &Scenario,
    answer: &Answer,
) -> Result<(), ValidationError> {
    let trace = replay(scenario)?;
    if answer.source != source {
        return Err(ValidationError::SourceMismatch);
    }
    if answer.command_id != trace.command.id {
        return Err(ValidationError::CommandMismatch);
    }
    if answer.result != trace.result {
        return Err(ValidationError::ResultMismatch);
    }
    if answer.deadline_ms != trace.command.deadline_ms {
        return Err(ValidationError::DeadlineMismatch);
    }
    if answer.evidence.iter().any(|e| {
        scenario
            .events
            .get(e.event_index)
            .is_some_and(|row| row.at_ms > trace.command.deadline_ms)
    }) {
        return Err(ValidationError::EvidenceAfterDeadline);
    }

    let mut trigger = false;
    let mut ack = false;
    let mut readback = false;
    for evidence in &answer.evidence {
        let row = scenario
            .events
            .get(evidence.event_index)
            .ok_or(ValidationError::EvidenceIndex)?;
        if row.at_ms != evidence.at_ms {
            return Err(ValidationError::EvidenceMismatch);
        }
        match (&row.input, evidence.role.as_str()) {
            (Reading::Temperature { .. }, "trigger") => {
                if evidence.event_index != trace.command.event_index {
                    return Err(ValidationError::EvidenceMismatch);
                }
                trigger = true;
            }
            (
                Reading::Fan {
                    boot_id: _,
                    seq: _,
                    power,
                    rpm,
                },
                "readback",
            ) => {
                if evidence.power != Some(*power) || evidence.rpm != Some(*rpm) {
                    return Err(ValidationError::EvidenceMismatch);
                }
                readback = true;
            }
            (
                Reading::Applied {
                    boot_id: _,
                    command_id,
                    report_seq,
                },
                "ack",
            ) => {
                if *command_id != trace.command.id || evidence.report_seq != Some(*report_seq) {
                    return Err(ValidationError::EvidenceMismatch);
                }
                ack = true;
            }
            _ => return Err(ValidationError::EvidenceMismatch),
        }
    }
    if !trigger || (trace.result != AnswerResult::Unknown && !ack) {
        return Err(ValidationError::MissingEvidence);
    }
    if trace.result == AnswerResult::Verified && !readback {
        return Err(ValidationError::MissingEvidence);
    }
    let expected_missing = match trace.result {
        AnswerResult::Verified => Vec::new(),
        AnswerResult::Unverified => vec!["rpm_at_least_600_before_deadline"],
        AnswerResult::Unknown => vec!["matching_ack_before_deadline"],
    };
    if answer.missing != expected_missing {
        return Err(ValidationError::MissingListMismatch);
    }
    Ok(())
}

fn replay(scenario: &Scenario) -> Result<TerminalTrace, ValidationError> {
    if scenario.version != 1 {
        return Err(ValidationError::ScenarioVersion);
    }
    if scenario.events.is_empty() {
        return Err(ValidationError::EmptyScenario);
    }
    let rule = &scenario.rule;
    let mut runtime = Cooling::new(rule.above, rule.reset_below, rule.hold_ms, rule.max_gap_ms)
        .map_err(|error| ValidationError::Json(error.to_string()))?;
    let mut commands = Vec::new();
    let mut terminals = Vec::new();

    for (event_index, row) in scenario.events.iter().enumerate() {
        if let Some(deadline) = runtime.deadline().filter(|deadline| *deadline <= row.at_ms) {
            let events = runtime
                .accept(deadline, Input::Tick)
                .map_err(|error| ValidationError::Replay { event_index, error })?;
            collect_events(
                event_index,
                deadline,
                &events,
                &mut commands,
                &mut terminals,
            );
        }
        let input = row.input.normalize()?;
        let events = runtime
            .accept(row.at_ms, input)
            .map_err(|error| ValidationError::Replay { event_index, error })?;
        collect_events(
            event_index,
            row.at_ms,
            &events,
            &mut commands,
            &mut terminals,
        );
    }
    if let Some(deadline) = runtime.deadline() {
        let events =
            runtime
                .accept(deadline, Input::Tick)
                .map_err(|error| ValidationError::Replay {
                    event_index: scenario.events.len(),
                    error,
                })?;
        collect_events(
            scenario.events.len(),
            deadline,
            &events,
            &mut commands,
            &mut terminals,
        );
    }

    if commands.is_empty() {
        return Err(ValidationError::NoCommand);
    }
    if commands.len() != 1 {
        return Err(ValidationError::MultipleCommands);
    }
    let command = commands[0];
    let result = terminals
        .iter()
        .find(|terminal| terminal.command.id == command.id)
        .map(|terminal| terminal.result)
        .unwrap_or(AnswerResult::Unknown);
    Ok(TerminalTrace { command, result })
}

fn collect_events(
    event_index: usize,
    at_ms: u64,
    events: &[Event],
    commands: &mut Vec<CommandTrace>,
    terminals: &mut Vec<TerminalTrace>,
) {
    for event in events {
        match *event {
            Event::Command(id) => commands.push(CommandTrace {
                id,
                event_index,
                at_ms,
                deadline_ms: at_ms.saturating_add(COMMAND_DEADLINE_MS),
            }),
            Event::Unknown(id) => {
                if let Some(command) = commands.iter().copied().find(|command| command.id == id) {
                    terminals.push(TerminalTrace {
                        command,
                        result: AnswerResult::Unknown,
                    });
                }
            }
            Event::Unverified(id) => {
                if let Some(command) = commands.iter().copied().find(|command| command.id == id) {
                    terminals.push(TerminalTrace {
                        command,
                        result: AnswerResult::Unverified,
                    });
                }
            }
            Event::Verified(id) => {
                if let Some(command) = commands.iter().copied().find(|command| command.id == id) {
                    terminals.push(TerminalTrace {
                        command,
                        result: AnswerResult::Verified,
                    });
                }
            }
            _ => {}
        }
    }
}
