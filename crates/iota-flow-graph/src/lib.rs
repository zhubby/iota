//! Pure validation and compilation of versioned IoTA flow graphs.
//!
//! This crate only checks a flow definition against a caller-provided point
//! catalog. It does not read files, access devices, execute actions, or keep
//! runtime state.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::Digest;
use thiserror::Error;

/// The only graph schema currently accepted by the M2a compiler.
pub const SCHEMA_VERSION: u32 = 1;

/// A point's value kind in the flow binding catalog.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueKind {
    /// A finite numeric value.
    Number,
    /// A boolean value.
    Boolean,
}

/// The static capabilities needed to bind a flow node to a point.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NumericRange {
    /// Inclusive lower limit.
    pub min: f64,
    /// Inclusive upper limit.
    pub max: f64,
}

impl NumericRange {
    fn contains(self, value: f64) -> bool {
        value.is_finite() && self.min <= value && value <= self.max
    }
}

/// The static capabilities needed to bind a flow node to a point.
#[derive(Clone, Debug, PartialEq)]
pub struct PointBinding {
    /// The point's primitive value kind.
    pub kind: ValueKind,
    /// The point's semantic unit, if one exists.
    pub unit: Option<String>,
    /// Whether an absolute set operation is allowed.
    pub writable: bool,
    /// Inclusive range for numeric points, when declared.
    pub range: Option<NumericRange>,
}

/// A catalog of stable point IDs available to a flow.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PointCatalog {
    points: BTreeMap<String, PointBinding>,
}

impl PointCatalog {
    /// Creates an empty point catalog.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            points: BTreeMap::new(),
        }
    }

    /// Adds or replaces one stable point binding.
    pub fn insert(&mut self, point: impl Into<String>, binding: PointBinding) {
        self.points.insert(point.into(), binding);
    }

    /// Adds all bindings from another catalog.
    ///
    /// Existing point IDs are replaced by the supplied catalog entry. This is
    /// intended for a site process that assembles one read-only validation
    /// catalog from its registered flow bindings.
    pub fn extend(&mut self, other: &Self) {
        self.points.extend(
            other
                .points
                .iter()
                .map(|(point, binding)| (point.clone(), binding.clone())),
        );
    }

    /// Looks up a qualified point for template and range validation.
    pub fn get(&self, point: &str) -> Option<&PointBinding> {
        self.points.get(point)
    }

    /// Returns whether the catalog contains a stable point binding.
    #[must_use]
    pub fn contains(&self, point: &str) -> bool {
        self.points.contains_key(point)
    }

    /// Returns a stable digest of point identities and validation bindings.
    /// The digest is suitable for binding an approval to the catalog used by
    /// compilation. `BTreeMap` ordering keeps the representation deterministic.
    pub fn digest(&self) -> String {
        let bytes = self
            .points
            .iter()
            .map(|(point, binding)| {
                (
                    point,
                    binding.kind,
                    binding.unit.as_deref(),
                    binding.writable,
                    binding.range.map(|range| (range.min, range.max)),
                )
            })
            .collect::<Vec<_>>();
        let bytes = serde_json::to_vec(&bytes).expect("point catalog bindings are serializable");
        format!("sha256:{:x}", sha2::Sha256::digest(bytes))
    }
}

/// A versioned flow definition decoded from the documented JSON format.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FlowDefinition {
    /// Flow schema version.
    pub schema_version: u32,
    /// Site scope of this flow.
    pub site_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Immutable revision number.
    pub revision: u64,
    /// Execution mode. M2a accepts `single` only.
    pub mode: FlowMode,
    /// Graph nodes.
    pub nodes: Vec<Node>,
    /// Directed port-to-port edges.
    pub edges: Vec<Edge>,
}

/// An execution mode supported by the flow definition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowMode {
    /// Reject a new trigger while one run is active.
    Single,
}

/// One typed graph node.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", deny_unknown_fields, rename_all = "lowercase")]
pub enum Node {
    /// Reads a point and emits `sample`.
    Sample {
        /// Stable node identity.
        id: String,
        /// Stable point identity.
        point: String,
        /// Required semantic unit.
        unit: String,
    },
    /// Holds a numeric threshold and emits `fire`.
    Threshold {
        /// Stable node identity.
        id: String,
        /// Upper trigger limit.
        above: f64,
        /// Lower re-arm limit.
        reset_below: f64,
        /// Required sustained duration.
        hold_ms: u64,
        /// Maximum permitted sample gap.
        max_gap_ms: u64,
    },
    /// Writes an absolute value and emits result branches.
    Set {
        /// Stable node identity.
        id: String,
        /// Stable writable point identity.
        point: String,
        /// Absolute target value.
        value: Value,
        /// Total result timeout.
        timeout_ms: u64,
    },
    /// Checks a numeric effect and emits success or timeout.
    Verify {
        /// Stable node identity.
        id: String,
        /// Stable numeric point identity.
        point: String,
        /// Required semantic unit.
        unit: String,
        /// Comparison operation.
        op: CompareOp,
        /// Comparison target.
        value: f64,
    },
    /// A terminal successful or unsuccessful result.
    End {
        /// Stable node identity.
        id: String,
        /// Result label.
        result: String,
    },
    /// A terminal alert.
    Alert {
        /// Stable node identity.
        id: String,
        /// Stable alert code.
        code: String,
    },
}

impl Node {
    fn id(&self) -> &str {
        match self {
            Self::Sample { id, .. }
            | Self::Threshold { id, .. }
            | Self::Set { id, .. }
            | Self::Verify { id, .. }
            | Self::End { id, .. }
            | Self::Alert { id, .. } => id,
        }
    }

    fn kind_name(&self) -> &'static str {
        match self {
            Self::Sample { .. } => "sample",
            Self::Threshold { .. } => "threshold",
            Self::Set { .. } => "set",
            Self::Verify { .. } => "verify",
            Self::End { .. } => "end",
            Self::Alert { .. } => "alert",
        }
    }

    fn input_ports(&self) -> &'static [&'static str] {
        match self {
            Self::Sample { .. } => &[],
            Self::Threshold { .. } | Self::Set { .. } | Self::Verify { .. } => &["in"],
            Self::End { .. } | Self::Alert { .. } => &["in"],
        }
    }

    fn output_ports(&self) -> &'static [&'static str] {
        match self {
            Self::Sample { .. } => &["sample"],
            Self::Threshold { .. } => &["fire"],
            Self::Set { .. } => &["confirmed", "failed", "timeout"],
            Self::Verify { .. } => &["ok", "timeout"],
            Self::End { .. } | Self::Alert { .. } => &[],
        }
    }
}

/// Numeric comparison used by a verify node.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CompareOp {
    /// Greater than or equal.
    Ge,
    /// Less than or equal.
    Le,
    /// Exact equality.
    Eq,
}

/// One directed connection represented as `["source.port", "target.port"]`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Edge(pub String, pub String);

/// A validated flow node in the compiled plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledNode {
    /// Stable node identity.
    pub id: String,
    /// Node kind name.
    pub kind: &'static str,
}

/// Deterministic output of graph validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledFlow {
    /// Flow scope.
    pub site_id: String,
    /// Stable flow identity.
    pub flow_id: String,
    /// Definition revision.
    pub revision: u64,
    /// Execution mode.
    pub mode: FlowMode,
    /// Nodes in source definition order.
    pub nodes: Vec<CompiledNode>,
    /// Edges in source definition order.
    pub edges: Vec<Edge>,
    /// Stable points read by sample and verify nodes.
    pub read_points: Vec<String>,
    /// Stable points targeted by set nodes.
    pub write_points: Vec<String>,
}

/// One input supplied to the side-effect-free flow simulator.
///
/// `PointReport` represents a report received from a device in a recorded
/// trace. `CommandApplied` is a recorded command acknowledgement. `Tick`
/// advances virtual time and is useful for exercising a deadline without
/// inventing a device report. No variant performs I/O.
#[derive(Clone, Debug, PartialEq)]
pub enum SimulationEvent {
    /// A point report with a per-point monotonic sequence number.
    PointReport {
        /// Connection generation for this report.
        boot_id: u64,
        /// Virtual receive time in milliseconds.
        at_ms: u64,
        /// Stable point identity.
        point: String,
        /// Report value.
        value: Value,
        /// Device report sequence number.
        seq: u64,
    },
    /// A command acknowledgement for a set node.
    CommandApplied {
        /// Connection generation that acknowledged the command.
        boot_id: u64,
        /// Virtual receive time in milliseconds.
        at_ms: u64,
        /// Set node that issued the command.
        node_id: String,
        /// Whether the device accepted the command.
        applied: bool,
        /// Minimum report sequence associated with the acknowledgement.
        report_seq: u64,
        /// Human-readable reason for a rejection, if available.
        reason: Option<String>,
    },
    /// A device reported that it cannot determine whether a command happened.
    /// This keeps the flow on its timeout or unknown-evidence branch.
    CommandUnknown {
        /// Connection generation that handled the command.
        boot_id: u64,
        /// Virtual receive time in milliseconds.
        at_ms: u64,
        /// Set node that issued the command.
        node_id: String,
        /// Human-readable uncertainty reason, if available.
        reason: Option<String>,
    },
    /// Advance virtual time without adding a report.
    Tick {
        /// Virtual time in milliseconds.
        at_ms: u64,
    },
}

/// The result of an offline simulation.
#[derive(Clone, Debug, PartialEq)]
pub struct SimulationReport {
    /// Terminal state reached by the trace, or `Running` if no terminal node
    /// was reached before the input ended.
    pub status: SimulationStatus,
    /// Node and port decisions in deterministic processing order.
    pub path: Vec<PathEntry>,
    /// Set actions that would have been sent to an adapter.
    pub actions: Vec<ActionIntent>,
    /// Reports ignored because they were duplicates or arrived out of order.
    pub ignored_reports: Vec<IgnoredReport>,
}

/// A simulation terminal state.
#[derive(Clone, Debug, PartialEq)]
pub enum SimulationStatus {
    /// The trace ended while a run was still in progress.
    Running,
    /// An end node was reached.
    Ended {
        /// End node result label.
        result: String,
        /// Virtual time at which it was reached.
        at_ms: u64,
    },
    /// An alert node was reached.
    Alerted {
        /// Alert code.
        code: String,
        /// Virtual time at which it was reached.
        at_ms: u64,
    },
}

/// One recorded node-port decision.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PathEntry {
    /// Virtual time of the decision.
    pub at_ms: u64,
    /// Node identity.
    pub node_id: String,
    /// Port selected or consumed.
    pub port: String,
    /// Explanation suitable for a run trace.
    pub reason: String,
}

/// A side-effect-free command that the simulator believes the flow would send.
#[derive(Clone, Debug, PartialEq)]
pub struct ActionIntent {
    /// Zero-based index of the input event that caused this action intent.
    pub source_event_index: usize,
    /// Virtual time at which the action was requested.
    pub at_ms: u64,
    /// Set node identity.
    pub node_id: String,
    /// Target point.
    pub point: String,
    /// Target value.
    pub value: Value,
    /// Virtual deadline for acknowledgement and read-back.
    pub deadline_ms: u64,
    /// Last report sequence seen before this action.
    pub baseline_seq: Option<u64>,
}

/// A report rejected by the simulator's per-point sequence gate.
#[derive(Clone, Debug, PartialEq)]
pub struct IgnoredReport {
    /// Virtual time at which the report arrived.
    pub at_ms: u64,
    /// Point identity.
    pub point: String,
    /// Rejected sequence number.
    pub seq: u64,
    /// Last accepted sequence number.
    pub accepted_seq: u64,
    /// Rejection reason.
    pub reason: &'static str,
}

/// An offline simulation could not consume the supplied trace.
#[derive(Clone, Debug, Error, PartialEq)]
pub enum SimulationError {
    /// The flow failed publication validation.
    #[error("flow is not executable: {0}")]
    Compile(CompileError),
    /// A trace event moved the virtual clock backwards.
    #[error("simulation time moved backwards from {previous} to {current}")]
    Clock {
        /// Previous accepted virtual time.
        previous: u64,
        /// Rejected event virtual time.
        current: u64,
    },
    /// A report violates the point catalog or counter contract.
    #[error("invalid report for {point:?}: {reason}")]
    InvalidReport {
        /// Stable point identity.
        point: String,
        /// Rejection reason.
        reason: String,
    },
}

/// Runs a validated flow against a virtual, side-effect-free event trace.
///
/// Input events are processed in caller order. Reports
/// with a sequence number no newer than the last accepted report for the same
/// point are retained in `SimulationReport::ignored_reports`. Set nodes only
/// append an [`ActionIntent`]. They never call an adapter or write a device.
/// A backwards virtual timestamp is rejected so a caller cannot silently
/// reorder evidence.
pub fn simulate(
    flow: &FlowDefinition,
    catalog: &PointCatalog,
    events: &[SimulationEvent],
) -> Result<SimulationReport, SimulationError> {
    compile(flow, catalog).map_err(SimulationError::Compile)?;
    let mut simulator = Simulator::new(flow, catalog);
    let mut previous = 0;
    for (event_index, event) in events.iter().enumerate() {
        let at_ms = event_time(event);
        if at_ms < previous {
            return Err(SimulationError::Clock {
                previous,
                current: at_ms,
            });
        }
        previous = at_ms;
        simulator.current_event_index = event_index;
        simulator.expire(at_ms);
        simulator.process(event, at_ms)?;
    }
    Ok(simulator.finish())
}

fn event_time(event: &SimulationEvent) -> u64 {
    match event {
        SimulationEvent::PointReport { at_ms, .. }
        | SimulationEvent::CommandApplied { at_ms, .. }
        | SimulationEvent::CommandUnknown { at_ms, .. }
        | SimulationEvent::Tick { at_ms } => *at_ms,
    }
}

#[derive(Clone, Debug)]
struct ThresholdState {
    armed: bool,
    high_since: Option<u64>,
    last_at: Option<u64>,
}

impl Default for ThresholdState {
    fn default() -> Self {
        Self {
            armed: true,
            high_since: None,
            last_at: None,
        }
    }
}

#[derive(Clone, Debug)]
struct PendingSet {
    point: String,
    value: Value,
    baseline_boot_id: Option<u64>,
    baseline_seq: Option<u64>,
    deadline_ms: u64,
    acknowledged: bool,
    applied_boot_id: Option<u64>,
    report_seq: Option<u64>,
}

#[derive(Clone, Debug)]
struct PendingVerify {
    point: String,
    op: CompareOp,
    value: f64,
    deadline_ms: u64,
    boot_id: Option<u64>,
    min_seq: Option<u64>,
}

#[derive(Clone, Debug)]
struct Token {
    deadline_ms: Option<u64>,
    boot_id: Option<u64>,
    min_seq: Option<u64>,
}

impl Token {
    fn without_evidence(deadline_ms: Option<u64>) -> Self {
        Self {
            deadline_ms,
            boot_id: None,
            min_seq: None,
        }
    }
}

struct Simulator<'a> {
    flow: &'a FlowDefinition,
    catalog: &'a PointCatalog,
    edges: BTreeMap<String, (String, String)>,
    thresholds: BTreeMap<String, ThresholdState>,
    sample_boots: BTreeMap<String, u64>,
    sessions: BTreeMap<String, u64>,
    latest: BTreeMap<String, (u64, u64, Value)>,
    pending_sets: BTreeMap<String, PendingSet>,
    pending_verifies: BTreeMap<String, PendingVerify>,
    path: Vec<PathEntry>,
    actions: Vec<ActionIntent>,
    ignored_reports: Vec<IgnoredReport>,
    status: SimulationStatus,
    current_event_index: usize,
}

impl<'a> Simulator<'a> {
    fn new(flow: &'a FlowDefinition, catalog: &'a PointCatalog) -> Self {
        let mut edges = BTreeMap::new();
        for Edge(source, target) in &flow.edges {
            if let Some((target_node, target_port)) = target.split_once('.') {
                edges.insert(
                    source.clone(),
                    (target_node.to_owned(), target_port.to_owned()),
                );
            }
        }
        Self {
            flow,
            catalog,
            edges,
            thresholds: BTreeMap::new(),
            sample_boots: BTreeMap::new(),
            sessions: BTreeMap::new(),
            latest: BTreeMap::new(),
            pending_sets: BTreeMap::new(),
            pending_verifies: BTreeMap::new(),
            path: Vec::new(),
            actions: Vec::new(),
            ignored_reports: Vec::new(),
            status: SimulationStatus::Running,
            current_event_index: 0,
        }
    }

    fn finish(self) -> SimulationReport {
        SimulationReport {
            status: self.status,
            path: self.path,
            actions: self.actions,
            ignored_reports: self.ignored_reports,
        }
    }

    fn process(&mut self, event: &SimulationEvent, at_ms: u64) -> Result<(), SimulationError> {
        if !matches!(self.status, SimulationStatus::Running) {
            return Ok(());
        }
        match event {
            SimulationEvent::PointReport {
                boot_id,
                point,
                value,
                seq,
                ..
            } => self.report(at_ms, *boot_id, point, value, *seq),
            SimulationEvent::CommandApplied {
                boot_id,
                node_id,
                applied,
                report_seq,
                reason,
                ..
            } => {
                self.applied(
                    at_ms,
                    *boot_id,
                    node_id,
                    *applied,
                    *report_seq,
                    reason.as_deref(),
                );
                Ok(())
            }
            SimulationEvent::CommandUnknown {
                boot_id,
                node_id,
                reason,
                ..
            } => {
                self.unknown(at_ms, *boot_id, node_id, reason.as_deref());
                Ok(())
            }
            SimulationEvent::Tick { .. } => Ok(()),
        }
    }

    fn report(
        &mut self,
        at_ms: u64,
        boot_id: u64,
        point: &str,
        value: &Value,
        seq: u64,
    ) -> Result<(), SimulationError> {
        if boot_id == 0 || seq == 0 {
            return Err(SimulationError::InvalidReport {
                point: point.into(),
                reason: "boot_id and seq must be positive".into(),
            });
        }
        let Some(binding) = self.catalog.get(point) else {
            return Err(SimulationError::InvalidReport {
                point: point.into(),
                reason: "unknown point".into(),
            });
        };
        if !value_matches(value, binding.kind)
            || matches!((value, binding.range), (Value::Number(number), Some(range)) if !range.contains(number.as_f64().unwrap_or(f64::NAN)))
        {
            return Err(SimulationError::InvalidReport {
                point: point.into(),
                reason: "value does not satisfy point binding".into(),
            });
        }
        if let Some((accepted_boot, accepted_seq, _)) = self.latest.get(point) {
            if *accepted_boot == boot_id && seq <= *accepted_seq {
                self.ignored_reports.push(IgnoredReport {
                    at_ms,
                    point: point.to_owned(),
                    seq,
                    accepted_seq: *accepted_seq,
                    reason: if seq == *accepted_seq {
                        "duplicate"
                    } else {
                        "out_of_order"
                    },
                });
                return Ok(());
            }
            if *accepted_boot != boot_id {
                let affected: Vec<String> = self
                    .pending_sets
                    .iter()
                    .filter_map(|(id, pending)| {
                        (pending.point == point && pending.baseline_boot_id == Some(*accepted_boot))
                            .then_some(id.clone())
                    })
                    .collect();
                for id in affected {
                    self.pending_sets.remove(&id);
                    self.emit(at_ms, &id, "timeout", Token::without_evidence(None), None);
                }
            }
        }
        let device = point.split_once('/').map(|(device, _)| device);
        if let Some(device) = device {
            let previous = self.sessions.insert(device.to_owned(), boot_id);
            if previous.is_some_and(|previous| previous != boot_id) {
                let affected: Vec<String> = self
                    .pending_sets
                    .iter()
                    .filter_map(|(id, pending)| {
                        (pending.point.split_once('/').map(|(owner, _)| owner) == Some(device))
                            .then_some(id.clone())
                    })
                    .collect();
                for id in affected {
                    self.pending_sets.remove(&id);
                    self.emit(at_ms, &id, "timeout", Token::without_evidence(None), None);
                }
            }
        }
        self.latest
            .insert(point.to_owned(), (boot_id, seq, value.clone()));
        self.path.push(PathEntry {
            at_ms,
            node_id: "<input>".into(),
            port: point.into(),
            reason: format!("accepted report seq {seq}"),
        });
        self.confirm_sets(at_ms, point, seq, value);
        self.verify_reports(at_ms, point, value);
        let samples: Vec<(String, String)> = self
            .flow
            .nodes
            .iter()
            .filter_map(|node| match node {
                Node::Sample {
                    id,
                    point: sample_point,
                    ..
                } if sample_point == point => Some((id.clone(), sample_point.clone())),
                _ => None,
            })
            .collect();
        for (node_id, _) in samples {
            let threshold_id = self
                .edges
                .get(&format!("{node_id}.sample"))
                .map(|(target, _)| target.clone());
            if let Some(threshold_id) = threshold_id {
                if self
                    .sample_boots
                    .insert(threshold_id.clone(), boot_id)
                    .is_some_and(|previous| previous != boot_id)
                {
                    if let Some(state) = self.thresholds.get_mut(&threshold_id) {
                        state.high_since = None;
                        state.last_at = None;
                    }
                }
            }
            self.emit(
                at_ms,
                &node_id,
                "sample",
                Token::without_evidence(None),
                Some(value.clone()),
            );
        }
        Ok(())
    }

    fn confirm_sets(&mut self, at_ms: u64, point: &str, seq: u64, value: &Value) {
        let matches: Vec<String> = self
            .pending_sets
            .iter()
            .filter_map(|(id, pending)| {
                (pending.acknowledged
                    && pending.point == point
                    && pending.value == *value
                    && pending.report_seq.is_some_and(|required| seq >= required)
                    && pending.applied_boot_id == self.latest.get(point).map(|(boot, _, _)| *boot))
                .then_some(id.clone())
            })
            .collect();
        for node_id in matches {
            let Some(pending) = self.pending_sets.remove(&node_id) else {
                continue;
            };
            self.emit(
                at_ms,
                &node_id,
                "confirmed",
                Token {
                    deadline_ms: Some(pending.deadline_ms),
                    boot_id: pending.applied_boot_id,
                    min_seq: pending.report_seq,
                },
                None,
            );
        }
    }

    fn verify_reports(&mut self, at_ms: u64, point: &str, value: &Value) {
        let numeric = value.as_f64();
        let Some((report_boot_id, report_seq, _)) = self.latest.get(point) else {
            return;
        };
        let matches: Vec<String> = self
            .pending_verifies
            .iter()
            .filter_map(|(id, pending)| {
                (pending.point == point
                    && pending
                        .boot_id
                        .is_none_or(|boot_id| boot_id == *report_boot_id)
                    && pending.min_seq.is_none_or(|min_seq| *report_seq >= min_seq)
                    && numeric.is_some_and(|number| compare(pending.op, number, pending.value)))
                .then_some(id.clone())
            })
            .collect();
        for node_id in matches {
            let Some(pending) = self.pending_verifies.remove(&node_id) else {
                continue;
            };
            self.emit(
                at_ms,
                &node_id,
                "ok",
                Token {
                    deadline_ms: Some(pending.deadline_ms),
                    boot_id: pending.boot_id,
                    min_seq: pending.min_seq,
                },
                None,
            );
        }
    }

    fn applied(
        &mut self,
        at_ms: u64,
        boot_id: u64,
        node_id: &str,
        applied: bool,
        report_seq: u64,
        reason: Option<&str>,
    ) {
        let Some(pending) = self.pending_sets.get_mut(node_id) else {
            self.path.push(PathEntry {
                at_ms,
                node_id: node_id.to_owned(),
                port: "applied".into(),
                reason: "acknowledgement without a pending action".into(),
            });
            return;
        };
        if pending
            .baseline_boot_id
            .is_some_and(|baseline_boot_id| baseline_boot_id != boot_id)
        {
            self.path.push(PathEntry {
                at_ms,
                node_id: node_id.to_owned(),
                port: "ignored_ack".into(),
                reason: "acknowledgement belongs to another session".into(),
            });
            return;
        }
        if !applied {
            let why = reason.unwrap_or("device rejected command");
            self.pending_sets.remove(node_id);
            self.path.push(PathEntry {
                at_ms,
                node_id: node_id.to_owned(),
                port: "failed".into(),
                reason: why.into(),
            });
            self.emit(
                at_ms,
                node_id,
                "failed",
                Token::without_evidence(None),
                None,
            );
            return;
        }
        if pending
            .baseline_seq
            .is_some_and(|baseline_seq| report_seq <= baseline_seq)
        {
            self.path.push(PathEntry {
                at_ms,
                node_id: node_id.to_owned(),
                port: "ignored_ack".into(),
                reason: format!(
                    "acknowledgement report seq {report_seq} is not newer than baseline"
                ),
            });
            return;
        }
        pending.acknowledged = true;
        pending.applied_boot_id = Some(boot_id);
        pending.report_seq = Some(report_seq);
        let deadline_ms = pending.deadline_ms;
        self.path.push(PathEntry {
            at_ms,
            node_id: node_id.to_owned(),
            port: "applied".into(),
            reason: format!("device acknowledged at report seq {report_seq}"),
        });
        let matched = self
            .latest
            .get(&pending.point)
            .is_some_and(|(latest_boot, seq, value)| {
                *latest_boot == boot_id && *seq >= report_seq && *value == pending.value
            });
        if matched {
            self.pending_sets.remove(node_id);
            self.emit(
                at_ms,
                node_id,
                "confirmed",
                Token {
                    deadline_ms: Some(deadline_ms),
                    boot_id: Some(boot_id),
                    min_seq: Some(report_seq),
                },
                None,
            );
        }
    }

    fn unknown(&mut self, at_ms: u64, boot_id: u64, node_id: &str, reason: Option<&str>) {
        let Some(pending) = self.pending_sets.get(node_id) else {
            self.path.push(PathEntry {
                at_ms,
                node_id: node_id.to_owned(),
                port: "ignored_unknown".into(),
                reason: "uncertain acknowledgement without a pending action".into(),
            });
            return;
        };
        if pending
            .baseline_boot_id
            .is_some_and(|baseline_boot_id| baseline_boot_id != boot_id)
        {
            self.path.push(PathEntry {
                at_ms,
                node_id: node_id.to_owned(),
                port: "ignored_unknown".into(),
                reason: "uncertain acknowledgement belongs to another session".into(),
            });
            return;
        }
        let reason = reason.unwrap_or("device cannot determine whether command was applied");
        self.pending_sets.remove(node_id);
        self.path.push(PathEntry {
            at_ms,
            node_id: node_id.to_owned(),
            port: "unknown".into(),
            reason: reason.into(),
        });
        self.emit(
            at_ms,
            node_id,
            "timeout",
            Token::without_evidence(None),
            None,
        );
    }

    fn expire(&mut self, at_ms: u64) {
        if !matches!(self.status, SimulationStatus::Running) {
            return;
        }
        let set_expired: Vec<String> = self
            .pending_sets
            .iter()
            .filter_map(|(id, pending)| (at_ms >= pending.deadline_ms).then_some(id.clone()))
            .collect();
        for node_id in set_expired {
            self.pending_sets.remove(&node_id);
            self.emit(
                at_ms,
                &node_id,
                "timeout",
                Token::without_evidence(None),
                None,
            );
        }
        let verify_expired: Vec<String> = self
            .pending_verifies
            .iter()
            .filter_map(|(id, pending)| (at_ms >= pending.deadline_ms).then_some(id.clone()))
            .collect();
        for node_id in verify_expired {
            self.pending_verifies.remove(&node_id);
            self.emit(
                at_ms,
                &node_id,
                "timeout",
                Token::without_evidence(None),
                None,
            );
        }
    }

    fn emit(&mut self, at_ms: u64, source: &str, port: &str, token: Token, value: Option<Value>) {
        self.path.push(PathEntry {
            at_ms,
            node_id: source.to_owned(),
            port: port.to_owned(),
            reason: "selected graph branch".into(),
        });
        let Some((target, target_port)) = self.edges.get(&format!("{source}.{port}")).cloned()
        else {
            return;
        };
        self.process_target(at_ms, &target, &target_port, token, value);
    }

    fn process_target(
        &mut self,
        at_ms: u64,
        target: &str,
        target_port: &str,
        token: Token,
        value: Option<Value>,
    ) {
        let Some(node) = self
            .flow
            .nodes
            .iter()
            .find(|node| node.id() == target)
            .cloned()
        else {
            return;
        };
        self.path.push(PathEntry {
            at_ms,
            node_id: target.to_owned(),
            port: target_port.to_owned(),
            reason: "received graph input".into(),
        });
        match node {
            Node::Sample { .. } => {}
            Node::Threshold {
                above,
                reset_below,
                hold_ms,
                max_gap_ms,
                ..
            } => {
                let Some(number) = value.and_then(|value| value.as_f64()) else {
                    return;
                };
                let state = self.thresholds.entry(target.to_owned()).or_default();
                if number <= reset_below {
                    state.armed = true;
                    state.high_since = None;
                    state.last_at = Some(at_ms);
                    return;
                }
                if number <= above || !state.armed {
                    if number <= above {
                        state.high_since = None;
                    }
                    state.last_at = Some(at_ms);
                    return;
                }
                if state
                    .last_at
                    .is_some_and(|last| at_ms.saturating_sub(last) > max_gap_ms)
                {
                    state.high_since = None;
                }
                state.last_at = Some(at_ms);
                let start = *state.high_since.get_or_insert(at_ms);
                if at_ms.saturating_sub(start) >= hold_ms {
                    state.armed = false;
                    state.high_since = None;
                    self.emit(at_ms, target, "fire", token, None);
                }
            }
            Node::Set {
                point,
                value: target_value,
                timeout_ms,
                ..
            } => {
                if target_port != "in" || self.pending_sets.contains_key(target) {
                    return;
                }
                let deadline_ms = token
                    .deadline_ms
                    .unwrap_or_else(|| at_ms.saturating_add(timeout_ms));
                let baseline = self.latest.get(&point).map(|(boot, seq, _)| (*boot, *seq));
                let baseline_seq = baseline.map(|(_, seq)| seq);
                self.actions.push(ActionIntent {
                    source_event_index: self.current_event_index,
                    at_ms,
                    node_id: target.to_owned(),
                    point: point.clone(),
                    value: target_value.clone(),
                    deadline_ms,
                    baseline_seq,
                });
                self.pending_sets.insert(
                    target.to_owned(),
                    PendingSet {
                        point,
                        value: target_value,
                        baseline_boot_id: baseline.map(|(boot, _)| boot),
                        baseline_seq,
                        deadline_ms,
                        acknowledged: false,
                        applied_boot_id: None,
                        report_seq: None,
                    },
                );
                self.path.push(PathEntry {
                    at_ms,
                    node_id: target.to_owned(),
                    port: "intent".into(),
                    reason: "recorded action intent without device write".into(),
                });
            }
            Node::Verify {
                point,
                op,
                value: target_value,
                ..
            } => {
                if target_port != "in" {
                    return;
                }
                let deadline_ms = token.deadline_ms.unwrap_or(at_ms);
                if self
                    .latest
                    .get(&point)
                    .is_some_and(|(boot_id, seq, current)| {
                        token.boot_id.is_none_or(|required| required == *boot_id)
                            && token.min_seq.is_none_or(|required| *seq >= required)
                            && current
                                .as_f64()
                                .is_some_and(|number| compare(op, number, target_value))
                    })
                {
                    self.emit(at_ms, target, "ok", Token::without_evidence(None), None);
                } else {
                    self.pending_verifies.insert(
                        target.to_owned(),
                        PendingVerify {
                            point,
                            op,
                            value: target_value,
                            deadline_ms,
                            boot_id: token.boot_id,
                            min_seq: token.min_seq,
                        },
                    );
                }
            }
            Node::End { result, .. } => {
                self.status = SimulationStatus::Ended { result, at_ms };
            }
            Node::Alert { code, .. } => {
                self.status = SimulationStatus::Alerted { code, at_ms };
            }
        }
    }
}

fn compare(op: CompareOp, actual: f64, expected: f64) -> bool {
    match op {
        CompareOp::Ge => actual >= expected,
        CompareOp::Le => actual <= expected,
        CompareOp::Eq => actual == expected,
    }
}

/// A flow definition failed publication validation.
#[derive(Clone, Debug, Error, PartialEq)]
pub enum CompileError {
    /// The schema version is unsupported.
    #[error("unsupported schema_version {0}")]
    SchemaVersion(u32),
    /// A stable identifier is invalid.
    #[error("invalid {field} identifier {value:?}")]
    InvalidIdentifier {
        /// Field name.
        field: &'static str,
        /// Rejected value.
        value: String,
    },
    /// A revision must start at one.
    #[error("revision must be positive")]
    InvalidRevision,
    /// A node ID was repeated.
    #[error("duplicate node {0:?}")]
    DuplicateNode(String),
    /// A node-specific setting is invalid.
    #[error("invalid {node} node {field}: {reason}")]
    InvalidNode {
        /// Node ID.
        node: String,
        /// Field name.
        field: &'static str,
        /// Rejection reason.
        reason: String,
    },
    /// A point does not exist in the catalog.
    #[error("node {node:?} references unknown point {point:?}")]
    UnknownPoint {
        /// Node ID.
        node: String,
        /// Referenced point identity.
        point: String,
    },
    /// A point's static type or unit does not match the node.
    #[error("node {node:?} has incompatible point {point:?}: expected {expected}, actual {actual}")]
    PointMismatch {
        /// Node ID.
        node: String,
        /// Point identity.
        point: String,
        /// Expected binding description.
        expected: String,
        /// Actual binding description.
        actual: String,
    },
    /// An edge references a missing node or invalid port.
    #[error("invalid edge {0:?} -> {1:?}: {2}")]
    InvalidEdge(String, String, String),
    /// An output port has more than one successor.
    #[error("output {0:?} has multiple edges")]
    MultipleOutput(String),
    /// An input port has more than one predecessor.
    #[error("input {0:?} has multiple edges")]
    MultipleInput(String),
    /// A node cannot be reached from a sample source.
    #[error("node {0:?} is unreachable from a sample node")]
    Unreachable(String),
    /// The graph contains a directed cycle.
    #[error("flow graph contains a directed cycle")]
    Cycle,
    /// A required failure branch is absent.
    #[error("node {node:?} is missing required {port:?} branch")]
    MissingBranch {
        /// Node ID.
        node: String,
        /// Required output port.
        port: &'static str,
    },
}

/// Parses and validates a JSON flow definition.
pub fn compile_json(input: &[u8], catalog: &PointCatalog) -> Result<CompiledFlow, CompileError> {
    reject_duplicate_keys(input).map_err(|error| CompileError::InvalidNode {
        node: "<flow>".into(),
        field: "json",
        reason: error,
    })?;
    let flow: FlowDefinition =
        serde_json::from_slice(input).map_err(|error| CompileError::InvalidNode {
            node: "<flow>".into(),
            field: "json",
            reason: error.to_string(),
        })?;
    compile(&flow, catalog)
}

/// Validates and compiles a flow definition against a point catalog.
pub fn compile(
    flow: &FlowDefinition,
    catalog: &PointCatalog,
) -> Result<CompiledFlow, CompileError> {
    if flow.schema_version != SCHEMA_VERSION {
        return Err(CompileError::SchemaVersion(flow.schema_version));
    }
    validate_identifier("site_id", &flow.site_id)?;
    validate_identifier("flow_id", &flow.flow_id)?;
    if flow.revision == 0 {
        return Err(CompileError::InvalidRevision);
    }
    if flow.nodes.is_empty() {
        return Err(CompileError::InvalidNode {
            node: "<flow>".into(),
            field: "nodes",
            reason: "must contain at least one node".into(),
        });
    }

    let mut nodes = BTreeMap::new();
    for node in &flow.nodes {
        validate_node(node, catalog)?;
        if node.id().contains('.') || !valid_identifier(node.id()) {
            return Err(CompileError::InvalidIdentifier {
                field: "node",
                value: node.id().to_owned(),
            });
        }
        if nodes.insert(node.id().to_owned(), node).is_some() {
            return Err(CompileError::DuplicateNode(node.id().to_owned()));
        }
    }
    let sample_count = flow
        .nodes
        .iter()
        .filter(|node| matches!(node, Node::Sample { .. }))
        .count();
    if sample_count == 0 {
        return Err(CompileError::InvalidNode {
            node: "<flow>".into(),
            field: "nodes",
            reason: "must contain a sample source".into(),
        });
    }

    let mut adjacency: BTreeMap<String, Vec<String>> =
        nodes.keys().map(|id| (id.clone(), Vec::new())).collect();
    let mut indegree: BTreeMap<String, usize> = nodes.keys().map(|id| (id.clone(), 0)).collect();
    let mut outputs = BTreeSet::new();
    let mut inputs = BTreeSet::new();
    for edge in &flow.edges {
        let (source_node, source_port) = split_port(&edge.0)?;
        let (target_node, target_port) = split_port(&edge.1)?;
        let source = nodes.get(source_node).ok_or_else(|| {
            CompileError::InvalidEdge(edge.0.clone(), edge.1.clone(), "unknown source node".into())
        })?;
        let target = nodes.get(target_node).ok_or_else(|| {
            CompileError::InvalidEdge(edge.0.clone(), edge.1.clone(), "unknown target node".into())
        })?;
        if !source.output_ports().contains(&source_port) {
            return Err(CompileError::InvalidEdge(
                edge.0.clone(),
                edge.1.clone(),
                format!("{} has no output port {source_port:?}", source.kind_name()),
            ));
        }
        if !target.input_ports().contains(&target_port) {
            return Err(CompileError::InvalidEdge(
                edge.0.clone(),
                edge.1.clone(),
                format!("{} has no input port {target_port:?}", target.kind_name()),
            ));
        }
        if !compatible_ports(source, source_port, target) {
            return Err(CompileError::InvalidEdge(
                edge.0.clone(),
                edge.1.clone(),
                "source and target port semantics are incompatible".into(),
            ));
        }
        if !outputs.insert(edge.0.clone()) {
            return Err(CompileError::MultipleOutput(edge.0.clone()));
        }
        // A terminal may intentionally merge several result branches. Other
        // nodes have one deterministic predecessor in the M2a graph.
        if !matches!(target, Node::End { .. } | Node::Alert { .. })
            && !inputs.insert(edge.1.clone())
        {
            return Err(CompileError::MultipleInput(edge.1.clone()));
        }
        adjacency
            .get_mut(source_node)
            .expect("source node was indexed")
            .push(target_node.to_owned());
        *indegree
            .get_mut(target_node)
            .expect("target node was indexed") += 1;
    }

    for node in &flow.nodes {
        if let Node::Set { id, .. } = node {
            require_branch(id, "confirmed", &outputs)?;
            require_branch(id, "failed", &outputs)?;
            require_branch(id, "timeout", &outputs)?;
        }
        if let Node::Verify { id, .. } = node {
            require_branch(id, "ok", &outputs)?;
            require_branch(id, "timeout", &outputs)?;
        }
    }

    if !flow
        .nodes
        .iter()
        .any(|node| matches!(node, Node::End { .. } | Node::Alert { .. }))
    {
        return Err(CompileError::InvalidNode {
            node: "<flow>".into(),
            field: "nodes",
            reason: "must contain an end or alert terminal".into(),
        });
    }

    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();
    for node in &flow.nodes {
        if matches!(node, Node::Sample { .. }) {
            reachable.insert(node.id().to_owned());
            queue.push_back(node.id().to_owned());
        }
    }
    while let Some(node) = queue.pop_front() {
        for next in &adjacency[&node] {
            if reachable.insert(next.clone()) {
                queue.push_back(next.clone());
            }
        }
    }
    for node in &flow.nodes {
        if !reachable.contains(node.id()) {
            return Err(CompileError::Unreachable(node.id().to_owned()));
        }
    }

    let mut topo = VecDeque::new();
    for (id, degree) in &indegree {
        if *degree == 0 {
            topo.push_back(id.clone());
        }
    }
    let mut visited = 0;
    while let Some(id) = topo.pop_front() {
        visited += 1;
        for next in &adjacency[&id] {
            let degree = indegree.get_mut(next).expect("target node was indexed");
            *degree -= 1;
            if *degree == 0 {
                topo.push_back(next.clone());
            }
        }
    }
    if visited != nodes.len() {
        return Err(CompileError::Cycle);
    }

    let mut read_points = BTreeSet::new();
    let mut write_points = BTreeSet::new();
    for node in &flow.nodes {
        match node {
            Node::Sample { point, .. } | Node::Verify { point, .. } => {
                read_points.insert(point.clone());
            }
            Node::Set { point, .. } => {
                write_points.insert(point.clone());
            }
            Node::Threshold { .. } | Node::End { .. } | Node::Alert { .. } => {}
        }
    }

    Ok(CompiledFlow {
        site_id: flow.site_id.clone(),
        flow_id: flow.flow_id.clone(),
        revision: flow.revision,
        mode: flow.mode,
        nodes: flow
            .nodes
            .iter()
            .map(|node| CompiledNode {
                id: node.id().to_owned(),
                kind: node.kind_name(),
            })
            .collect(),
        edges: flow.edges.clone(),
        read_points: read_points.into_iter().collect(),
        write_points: write_points.into_iter().collect(),
    })
}

fn validate_node(node: &Node, catalog: &PointCatalog) -> Result<(), CompileError> {
    let id = node.id().to_owned();
    match node {
        Node::Sample { point, unit, .. } => {
            validate_point(node, catalog, point, ValueKind::Number, unit, false).map(|_| ())
        }
        Node::Threshold {
            above,
            reset_below,
            max_gap_ms,
            ..
        } => {
            if !above.is_finite() || !reset_below.is_finite() || reset_below >= above {
                return Err(CompileError::InvalidNode {
                    node: id,
                    field: "above/reset_below",
                    reason: "limits must be finite and reset_below must be lower".into(),
                });
            }
            if *max_gap_ms == 0 {
                return Err(CompileError::InvalidNode {
                    node: id,
                    field: "max_gap_ms",
                    reason: "must be positive".into(),
                });
            }
            Ok(())
        }
        Node::Set {
            point,
            value,
            timeout_ms,
            ..
        } => {
            if *timeout_ms == 0 {
                return Err(CompileError::InvalidNode {
                    node: id,
                    field: "timeout_ms",
                    reason: "must be positive".into(),
                });
            }
            if !valid_point_identifier(point) {
                return Err(CompileError::InvalidIdentifier {
                    field: "point",
                    value: point.clone(),
                });
            }
            let binding = catalog
                .get(point)
                .ok_or_else(|| CompileError::UnknownPoint {
                    node: id.clone(),
                    point: point.clone(),
                })?;
            if !binding.writable {
                return Err(CompileError::PointMismatch {
                    node: id,
                    point: point.clone(),
                    expected: "writable point".into(),
                    actual: "read-only point".into(),
                });
            }
            validate_binding_range(&id, binding)?;
            if !value_matches(value, binding.kind) {
                return Err(CompileError::PointMismatch {
                    node: id,
                    point: point.clone(),
                    expected: format!("{} value", kind_name(binding.kind)),
                    actual: "different value type".into(),
                });
            }
            if let (Value::Number(number), Some(range)) = (value, binding.range) {
                let number = number.as_f64().unwrap_or(f64::NAN);
                if !range.contains(number) {
                    return Err(CompileError::PointMismatch {
                        node: id,
                        point: point.clone(),
                        expected: format!("number in [{}, {}]", range.min, range.max),
                        actual: number.to_string(),
                    });
                }
            }
            Ok(())
        }
        Node::Verify {
            point, unit, value, ..
        } => {
            if !value.is_finite() {
                return Err(CompileError::InvalidNode {
                    node: id,
                    field: "value",
                    reason: "must be finite".into(),
                });
            }
            let binding = validate_point(node, catalog, point, ValueKind::Number, unit, true)?;
            if let Some(range) = binding.range {
                if !range.contains(*value) {
                    return Err(CompileError::PointMismatch {
                        node: id,
                        point: point.clone(),
                        expected: format!("number in [{}, {}]", range.min, range.max),
                        actual: value.to_string(),
                    });
                }
            }
            Ok(())
        }
        Node::End { result, .. } => {
            if result.is_empty() || result.len() > 64 || !result.chars().all(|c| !c.is_control()) {
                return Err(CompileError::InvalidNode {
                    node: id,
                    field: "result",
                    reason: "must contain 1 to 64 non-control characters".into(),
                });
            }
            Ok(())
        }
        Node::Alert { code, .. } => {
            if !valid_identifier(code) {
                return Err(CompileError::InvalidIdentifier {
                    field: "alert code",
                    value: code.clone(),
                });
            }
            Ok(())
        }
    }
}

fn validate_point<'a>(
    node: &Node,
    catalog: &'a PointCatalog,
    point: &str,
    expected_kind: ValueKind,
    unit: &str,
    _readable: bool,
) -> Result<&'a PointBinding, CompileError> {
    if !valid_point_identifier(point) {
        return Err(CompileError::InvalidIdentifier {
            field: "point",
            value: point.to_owned(),
        });
    }
    let binding = catalog
        .get(point)
        .ok_or_else(|| CompileError::UnknownPoint {
            node: node.id().to_owned(),
            point: point.to_owned(),
        })?;
    if binding.kind != expected_kind || binding.unit.as_deref() != Some(unit) {
        return Err(CompileError::PointMismatch {
            node: node.id().to_owned(),
            point: point.to_owned(),
            expected: format!("{} with unit {unit:?}", kind_name(expected_kind)),
            actual: format!("{} with unit {:?}", kind_name(binding.kind), binding.unit),
        });
    }
    validate_binding_range(node.id(), binding)?;
    Ok(binding)
}

fn validate_binding_range(node: &str, binding: &PointBinding) -> Result<(), CompileError> {
    if let Some(range) = binding.range {
        if binding.kind != ValueKind::Number
            || !range.min.is_finite()
            || !range.max.is_finite()
            || range.min > range.max
        {
            return Err(CompileError::InvalidNode {
                node: node.to_owned(),
                field: "point range",
                reason: "numeric range must be finite, ordered, and attached to a number point"
                    .into(),
            });
        }
    }
    Ok(())
}

fn compatible_ports(source: &Node, source_port: &str, target: &Node) -> bool {
    matches!(
        (source, source_port, target),
        (Node::Sample { .. }, "sample", Node::Threshold { .. })
            | (
                Node::Threshold { .. },
                "fire",
                Node::Set { .. } | Node::Alert { .. }
            )
            | (Node::Set { .. }, "confirmed", Node::Verify { .. })
            | (
                Node::Set { .. },
                "failed" | "timeout",
                Node::End { .. } | Node::Alert { .. }
            )
            | (
                Node::Verify { .. },
                "ok" | "timeout",
                Node::End { .. } | Node::Alert { .. }
            )
    )
}

fn valid_point_identifier(value: &str) -> bool {
    let Some((device, point)) = value.split_once('/') else {
        return false;
    };
    !point.contains('/') && valid_identifier(device) && valid_identifier(point)
}

struct DuplicateKeyChecker;

impl<'de> DeserializeSeed<'de> for DuplicateKeyChecker {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DuplicateKeyChecker {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key {key:?}"
                )));
            }
            map.next_value_seed(DuplicateKeyChecker)?;
        }
        Ok(())
    }

    fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
    where
        S: SeqAccess<'de>,
    {
        while seq.next_element_seed(DuplicateKeyChecker)?.is_some() {}
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(())
    }
    fn visit_borrowed_str<E>(self, _: &'de str) -> Result<Self::Value, E> {
        Ok(())
    }
    fn visit_string<E>(self, _: String) -> Result<Self::Value, E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }
}

fn reject_duplicate_keys(input: &[u8]) -> Result<(), String> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    deserializer
        .deserialize_any(DuplicateKeyChecker)
        .map_err(|error| error.to_string())?;
    deserializer.end().map_err(|error| error.to_string())
}

fn value_matches(value: &Value, kind: ValueKind) -> bool {
    match kind {
        ValueKind::Boolean => value.is_boolean(),
        ValueKind::Number => value.as_f64().is_some_and(f64::is_finite),
    }
}

fn kind_name(kind: ValueKind) -> &'static str {
    match kind {
        ValueKind::Number => "number",
        ValueKind::Boolean => "boolean",
    }
}

fn require_branch(
    node: &str,
    port: &'static str,
    outputs: &BTreeSet<String>,
) -> Result<(), CompileError> {
    if outputs.contains(&format!("{node}.{port}")) {
        Ok(())
    } else {
        Err(CompileError::MissingBranch {
            node: node.to_owned(),
            port,
        })
    }
}

fn split_port(value: &str) -> Result<(&str, &str), CompileError> {
    let Some((node, port)) = value.split_once('.') else {
        return Err(CompileError::InvalidEdge(
            value.to_owned(),
            String::new(),
            "port reference must be node.port".into(),
        ));
    };
    if node.is_empty() || port.is_empty() || port.contains('.') {
        return Err(CompileError::InvalidEdge(
            value.to_owned(),
            String::new(),
            "port reference must be node.port".into(),
        ));
    }
    Ok((node, port))
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), CompileError> {
    if valid_identifier(value) {
        Ok(())
    } else {
        Err(CompileError::InvalidIdentifier {
            field,
            value: value.to_owned(),
        })
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}
