//! Deterministic replay-based flow scheduling preflight.
//!
//! The scheduler consumes a complete, committed event log and a persisted
//! cursor. It replays the pure graph simulator, returns only action intents
//! caused by events newer than the cursor, and advances the cursor without
//! touching a device. A production worker can persist that cursor in
//! `iota-storage` before handing an intent to its command outbox.

use std::collections::BTreeMap;

use iota_flow_adapter::{AdapterError, ack_event, report_events};
use iota_flow_graph::{
    ActionIntent, FlowDefinition, Node, PointCatalog, SimulationError, SimulationEvent,
    SimulationReport, SimulationStatus,
};
use iota_protocol::{
    Command, Manifest, Message, TopicKind, decode, parse_topic, validate_command_shape,
};
use iota_site::{SiteEvent, SiteEventKind};
use iota_site_service::{ServiceError, SiteService};
use iota_storage::{FlowCursor, FlowRunRecord, FlowRunState};
use thiserror::Error;

/// One event with the site-local committed event ID used for cursoring.
#[derive(Clone, Debug, PartialEq)]
pub struct ScheduledEvent {
    /// Monotonic site event identifier.
    pub event_id: u64,
    /// Pure flow input associated with the committed event.
    pub event: SimulationEvent,
}

/// Converts committed site events into pure flow inputs for an online worker.
///
/// The bridge owns the small amount of protocol state that is needed while a
/// report is expanded into point events. It keeps the latest manifest and
/// report cursor per device, and remembers command evidence so an ACK can be
/// associated with the graph node that created it. It performs no I/O and does
/// not mutate the site's event log.
#[derive(Clone, Debug, Default)]
pub struct RuntimeEventBridge {
    manifests: BTreeMap<String, (Manifest, iota_protocol::Topic)>,
    report_cursors: BTreeMap<String, iota_core::Cursor>,
    commands: BTreeMap<String, CommandBinding>,
}

#[derive(Clone, Debug)]
struct CommandBinding {
    command: Command,
    node_id: Option<String>,
}

/// Errors raised while adapting a committed site event to a flow event.
#[derive(Debug, Error)]
pub enum BridgeError {
    /// The protocol payload or topic failed validation.
    #[error("site event decode failed: {0}")]
    Decode(#[from] iota_protocol::DecodeError),
    /// The event kind and decoded message did not agree.
    #[error("site event message kind does not match its event kind")]
    MessageKind,
    /// A report arrived before its device manifest was accepted.
    #[error("report received before manifest for device {device}")]
    MissingManifest {
        /// Stable device identity that has no accepted manifest.
        device: String,
    },
    /// A report or ACK could not be converted to a flow input.
    #[error("flow adapter rejected site event: {0}")]
    Adapter(#[from] AdapterError),
    /// A command event could not be associated with a graph node.
    #[error("command {command_id} has no graph node mapping")]
    MissingCommandNode {
        /// Stable command identity without a graph node.
        command_id: String,
    },
}

impl RuntimeEventBridge {
    /// Creates an empty event bridge.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the graph node that issued a committed command event.
    ///
    /// The command payload is decoded and retained so a later ACK can be
    /// fenced to the exact command session. Calling this method again for the
    /// same command is idempotent when the mapping is unchanged.
    pub fn remember_command_event(
        &mut self,
        event: &SiteEvent,
        node_id: impl Into<String>,
    ) -> Result<(), BridgeError> {
        if event.kind != SiteEventKind::Command {
            return Err(BridgeError::MessageKind);
        }
        let topic = parse_topic(&event.topic)?;
        if topic.kind != TopicKind::Command {
            return Err(BridgeError::MessageKind);
        }
        let command = match decode(&event.topic, &event.payload)? {
            Message::Command(command) => command,
            _ => return Err(BridgeError::MessageKind),
        };
        self.commands.insert(
            command.command_id.clone(),
            CommandBinding {
                command,
                node_id: Some(node_id.into()),
            },
        );
        Ok(())
    }

    /// Registers a command event and derives its graph node from a flow.
    ///
    /// Command IDs are stable across restart and include the flow, revision,
    /// run, source event and node identity. The node is matched against the
    /// immutable set nodes in the definition, so a rebuilt worker can recover
    /// ACK routing without a second mutable command table.
    pub fn remember_command_event_for_flow(
        &mut self,
        event: &SiteEvent,
        flow: &FlowDefinition,
        run_id: &str,
    ) -> Result<(), BridgeError> {
        if event.kind != SiteEventKind::Command {
            return Err(BridgeError::MessageKind);
        }
        let topic = parse_topic(&event.topic)?;
        let command = match decode(&event.topic, &event.payload)? {
            Message::Command(command) => command,
            _ => return Err(BridgeError::MessageKind),
        };
        let prefix = format!("iota-{}-{}-{}-", flow.flow_id, flow.revision, run_id);
        let node_id = if command.command_id.starts_with(&prefix) {
            flow.nodes.iter().find_map(|node| {
                let Node::Set { id, .. } = node else {
                    return None;
                };
                command
                    .command_id
                    .ends_with(&format!("-{id}"))
                    .then(|| id.clone())
            })
        } else {
            None
        };
        let Some(node_id) = node_id else {
            return Err(BridgeError::MissingCommandNode {
                command_id: command.command_id,
            });
        };
        if topic.kind != TopicKind::Command || topic.site_id != flow.site_id {
            return Err(BridgeError::MessageKind);
        }
        self.commands.insert(
            command.command_id.clone(),
            CommandBinding {
                command,
                node_id: Some(node_id),
            },
        );
        Ok(())
    }

    /// Converts one accepted site event into zero or more scheduler inputs.
    ///
    /// Manifest and command events update bridge state but produce no flow
    /// input. Availability is intentionally ignored because a report is the
    /// scheduler's session-bearing evidence. Reports expand to one
    /// [`ScheduledEvent`] per point, sharing the committed event ID. ACKs are
    /// emitted only for commands that were registered with a graph node.
    pub fn ingest(&mut self, event: &SiteEvent) -> Result<Vec<ScheduledEvent>, BridgeError> {
        let topic = parse_topic(&event.topic)?;
        let message = decode(&event.topic, &event.payload)?;
        match (event.kind, topic.kind, message) {
            (SiteEventKind::Manifest, TopicKind::Manifest, Message::Manifest(manifest)) => {
                self.manifests
                    .insert(topic.device_id.clone(), (manifest, topic));
                Ok(Vec::new())
            }
            (SiteEventKind::Availability, TopicKind::Availability, Message::Availability(_)) => {
                Ok(Vec::new())
            }
            (SiteEventKind::Command, TopicKind::Command, Message::Command(command)) => {
                let command_id = command.command_id.clone();
                self.commands
                    .entry(command_id)
                    .and_modify(|binding| binding.command = command.clone())
                    .or_insert(CommandBinding {
                        command,
                        node_id: None,
                    });
                Ok(Vec::new())
            }
            (SiteEventKind::Report, TopicKind::Report, Message::Report(report)) => {
                let (manifest, manifest_topic) =
                    self.manifests.get(&topic.device_id).ok_or_else(|| {
                        BridgeError::MissingManifest {
                            device: topic.device_id.clone(),
                        }
                    })?;
                let previous = self.report_cursors.get(&topic.device_id).copied();
                let inputs = report_events(
                    &topic,
                    &report,
                    manifest,
                    manifest_topic,
                    event.received_at_ms,
                    previous,
                )?;
                self.report_cursors.insert(
                    topic.device_id,
                    iota_core::Cursor::new(report.boot_id, report.seq).map_err(|error| {
                        BridgeError::Adapter(AdapterError::Report(
                            iota_protocol::NormalizeError::Cursor(error),
                        ))
                    })?,
                );
                Ok(inputs
                    .into_iter()
                    .map(|simulation_event| ScheduledEvent {
                        event_id: event.event_id,
                        event: simulation_event,
                    })
                    .collect())
            }
            (SiteEventKind::Ack, TopicKind::Ack, Message::Ack(ack)) => {
                let Some(binding) = self.commands.get(&ack.command_id) else {
                    return Ok(Vec::new());
                };
                let Some(node_id) = binding.node_id.as_deref() else {
                    return Err(BridgeError::MissingCommandNode {
                        command_id: ack.command_id,
                    });
                };
                let simulation_event = ack_event(
                    &topic,
                    &ack,
                    &binding.command,
                    node_id,
                    event.received_at_ms,
                )?;
                Ok(vec![ScheduledEvent {
                    event_id: event.event_id,
                    event: simulation_event,
                }])
            }
            _ => Err(BridgeError::MessageKind),
        }
    }

    /// Converts a site event and keeps only points used by one flow catalog.
    ///
    /// The bridge still advances the protocol report cursor for the complete
    /// report. This prevents a point omitted from the graph from changing the
    /// accepted-session boundary when the same report is replayed after a
    /// restart.
    pub fn ingest_for_catalog(
        &mut self,
        event: &SiteEvent,
        catalog: &PointCatalog,
    ) -> Result<Vec<ScheduledEvent>, BridgeError> {
        let inputs = self.ingest(event)?;
        Ok(inputs
            .into_iter()
            .filter(|scheduled| match &scheduled.event {
                SimulationEvent::PointReport { point, .. } => catalog.contains(point),
                SimulationEvent::CommandApplied { .. }
                | SimulationEvent::CommandUnknown { .. }
                | SimulationEvent::Tick { .. } => true,
            })
            .collect())
    }
}

/// Result of replaying a flow from its durable event boundary.
#[derive(Clone, Debug, PartialEq)]
pub struct ScheduleResult {
    /// Full deterministic report for the retained event log.
    pub report: SimulationReport,
    /// Action intents caused by events after the supplied cursor.
    pub new_actions: Vec<ActionIntent>,
    /// Cursor that can be saved after the replay is committed.
    pub next_cursor: FlowCursor,
}

/// The result of one side-effect-free online scheduling pass.
#[derive(Clone, Debug, PartialEq)]
pub struct OnlineScheduleResult {
    /// The deterministic replay report used for this pass.
    pub schedule: ScheduleResult,
    /// Command events to be committed in the same checkpoint as the next
    /// cursor and optional run record.
    pub command_events: Vec<SiteEvent>,
}

/// A transport-neutral scheduler that atomically hands actions to a site
/// service.
///
/// The scheduler receives already committed, protocol-adapted simulation
/// events. It replays the pure graph, resolves the target's latest session,
/// creates stable command IDs and asks [`SiteService`] to commit command
/// events, outbox rows and the flow cursor together. It never claims an
/// outbox item, opens a transport or writes to a device.
#[derive(Clone, Debug)]
pub struct OnlineScheduler {
    flow: FlowDefinition,
    catalog: PointCatalog,
    cursor: FlowCursor,
}

impl OnlineScheduler {
    /// Creates a scheduler for one immutable flow revision and run.
    #[must_use]
    pub fn new(flow: FlowDefinition, catalog: PointCatalog, cursor: FlowCursor) -> Self {
        Self {
            flow,
            catalog,
            cursor,
        }
    }

    /// Returns the last cursor committed by this scheduler.
    #[must_use]
    pub const fn cursor(&self) -> &FlowCursor {
        &self.cursor
    }

    /// Replays committed input and returns a side-effect-free scheduling plan.
    ///
    /// The caller can inspect the deterministic report and construct any
    /// additional durable evidence before committing the plan.
    pub fn plan_once(
        &mut self,
        service: &mut SiteService,
        events: &[ScheduledEvent],
    ) -> Result<OnlineScheduleResult, OnlineSchedulerError> {
        self.plan_once_with_device_revisions(service, events, &BTreeMap::new())
    }

    /// Replays committed input while using the accepted manifest revision for
    /// each command target. Flow revisions identify graph definitions and may
    /// differ from device manifest revisions.
    pub fn plan_once_with_device_revisions(
        &mut self,
        service: &mut SiteService,
        events: &[ScheduledEvent],
        device_revisions: &BTreeMap<String, u64>,
    ) -> Result<OnlineScheduleResult, OnlineSchedulerError> {
        if service.site_id() != self.flow.site_id {
            return Err(OnlineSchedulerError::SiteMismatch);
        }
        let persisted = service.persisted()?;
        let last_event_id = persisted.events.last().map_or(0, |event| event.event_id);
        let committed_ids: std::collections::BTreeSet<u64> = persisted
            .events
            .iter()
            .map(|event| event.event_id)
            .collect();
        for event in events {
            if event.event_id > last_event_id {
                return Err(OnlineSchedulerError::InputEventMissing {
                    event_id: event.event_id,
                    last_event_id,
                });
            }
            if !committed_ids.contains(&event.event_id) {
                return Err(OnlineSchedulerError::InputEventNotCommitted {
                    event_id: event.event_id,
                });
            }
        }

        let schedule = replay_from_cursor(&self.flow, &self.catalog, events, &self.cursor)?;
        let mut next_event_id = last_event_id
            .checked_add(1)
            .ok_or(OnlineSchedulerError::EventIdOverflow)?;
        let mut command_events = Vec::with_capacity(schedule.new_actions.len());
        for action in &schedule.new_actions {
            let source = events
                .get(action.source_event_index)
                .ok_or(SchedulerError::ActionSourceMissing)?;
            let boot_id = target_session_before(events, action.source_event_index, &action.point)
                .ok_or_else(|| OnlineSchedulerError::MissingTargetSession {
                point: action.point.clone(),
            })?;
            let command_id = stable_command_id(
                &self.flow.flow_id,
                self.flow.revision,
                &self.cursor.run_id,
                source.event_id,
                &action.node_id,
            )?;
            let device_id = action
                .point
                .split_once('/')
                .map(|(device, _)| device)
                .ok_or(SchedulerError::InvalidActionTarget)?;
            let device_revision = device_revisions
                .get(device_id)
                .copied()
                .unwrap_or(self.flow.revision);
            let event = action_to_command_event_for_device_revision(
                &self.flow.site_id,
                self.flow.revision,
                device_revision,
                next_event_id,
                boot_id,
                &command_id,
                action,
            )?;
            command_events.push(event);
            next_event_id = next_event_id
                .checked_add(1)
                .ok_or(OnlineSchedulerError::EventIdOverflow)?;
        }

        Ok(OnlineScheduleResult {
            schedule,
            command_events,
        })
    }

    /// Commits a previously prepared plan and optional run evidence in one
    /// PostgreSQL transaction, then advances this scheduler's in-memory cursor.
    pub fn commit_plan(
        &mut self,
        service: &mut SiteService,
        plan: &OnlineScheduleResult,
        run: Option<&FlowRunRecord>,
    ) -> Result<(), OnlineSchedulerError> {
        service.commit_flow_checkpoint_with_run(
            &plan.schedule.next_cursor,
            &plan.command_events,
            run,
        )?;
        self.cursor = plan.schedule.next_cursor.clone();
        Ok(())
    }

    /// Replays committed input and atomically commits any newly derived
    /// command events together with the flow cursor.
    pub fn schedule_once(
        &mut self,
        service: &mut SiteService,
        events: &[ScheduledEvent],
    ) -> Result<OnlineScheduleResult, OnlineSchedulerError> {
        let plan = self.plan_once(service, events)?;
        self.commit_plan(service, &plan, None)?;
        Ok(plan)
    }
}

fn target_session_before(
    events: &[ScheduledEvent],
    source_event_index: usize,
    point: &str,
) -> Option<u64> {
    let device = point.split_once('/')?.0;
    events
        .iter()
        .take(source_event_index + 1)
        .filter_map(|scheduled| match &scheduled.event {
            SimulationEvent::PointReport { boot_id, point, .. }
                if point.split_once('/').map(|(owner, _)| owner) == Some(device) =>
            {
                Some(*boot_id)
            }
            _ => None,
        })
        .next_back()
}

fn stable_command_id(
    flow_id: &str,
    revision: u64,
    run_id: &str,
    source_event_id: u64,
    node_id: &str,
) -> Result<String, OnlineSchedulerError> {
    let command_id = format!("iota-{flow_id}-{revision}-{run_id}-{source_event_id}-{node_id}");
    if command_id.len() > 128 || command_id.chars().any(char::is_control) {
        return Err(OnlineSchedulerError::Scheduler(
            SchedulerError::CommandEncoding("stable command ID exceeds protocol limits".into()),
        ));
    }
    Ok(command_id)
}

/// A replay could not safely advance a flow cursor.
#[derive(Debug, Error, PartialEq)]
pub enum SchedulerError {
    /// The graph simulator rejected the flow or event trace.
    #[error("flow simulation failed: {0}")]
    Simulation(#[from] SimulationError),
    /// The cursor belongs to a different flow run.
    #[error("flow cursor identity does not match the scheduled flow")]
    CursorMismatch,
    /// Event IDs must be positive and strictly increasing in the retained log.
    #[error("event id {incoming} is not after {previous}")]
    EventSequence {
        /// Previous event ID in the supplied log.
        previous: u64,
        /// Rejected event ID.
        incoming: u64,
    },
    /// An action referred to an event outside the retained log.
    #[error("action source event index is outside the retained log")]
    ActionSourceMissing,
    /// An action target must use the stable `device/point` form.
    #[error("action target point must use device/point form")]
    InvalidActionTarget,
    /// An action deadline must be after its request time.
    #[error("action deadline must be after its request time")]
    InvalidActionDeadline,
    /// A command could not be encoded at the site event boundary.
    #[error("command event encoding failed: {0}")]
    CommandEncoding(String),
    /// The generated command failed protocol shape validation.
    #[error("generated command is invalid: {0}")]
    InvalidCommand(iota_protocol::DecodeError),
}

/// Errors raised while committing one online scheduling pass.
#[derive(Debug, Error)]
pub enum OnlineSchedulerError {
    /// The service belongs to another site than the flow.
    #[error("site service does not match the flow site")]
    SiteMismatch,
    /// The caller supplied an event that is not yet committed by the site.
    #[error("input event {event_id} is beyond committed event {last_event_id}")]
    InputEventMissing {
        /// Event ID supplied by the caller.
        event_id: u64,
        /// Highest event ID committed by the site.
        last_event_id: u64,
    },
    /// The caller supplied an event ID that is absent from the committed log.
    #[error("input event {event_id} is not present in the committed site log")]
    InputEventNotCommitted {
        /// Event ID supplied by the caller.
        event_id: u64,
    },
    /// The committed event boundary cannot allocate another event ID.
    #[error("site event ID overflowed")]
    EventIdOverflow,
    /// No current device session was available for a command target.
    #[error("no current target session is available for {point}")]
    MissingTargetSession {
        /// Stable target point that had no accepted session report.
        point: String,
    },
    /// The pure scheduler rejected the replay or command event.
    #[error("scheduler rejected pass: {0}")]
    Scheduler(#[from] SchedulerError),
    /// The site service could not commit the checkpoint.
    #[error("site service rejected checkpoint: {0}")]
    Service(#[from] ServiceError),
}

/// Builds a validated command site event from a simulated action intent.
///
/// This is the last offline boundary before the caller's atomic site-service
/// checkpoint. It validates command shape and topic structure, then creates a
/// command event. It never claims, publishes or confirms the command. The
/// caller supplies the target session, stable command ID and event ID so those
/// values remain explicit in the audit trail.
pub fn action_to_command_event(
    site_id: &str,
    flow_revision: u64,
    event_id: u64,
    boot_id: u64,
    command_id: &str,
    action: &ActionIntent,
) -> Result<SiteEvent, SchedulerError> {
    action_to_command_event_for_device_revision(
        site_id,
        flow_revision,
        flow_revision,
        event_id,
        boot_id,
        command_id,
        action,
    )
}

/// Builds a command event using a target device's manifest revision.
pub fn action_to_command_event_for_device_revision(
    site_id: &str,
    _flow_revision: u64,
    device_revision: u64,
    event_id: u64,
    boot_id: u64,
    command_id: &str,
    action: &ActionIntent,
) -> Result<SiteEvent, SchedulerError> {
    let (device_id, point) = action
        .point
        .split_once('/')
        .filter(|(device, point)| !device.is_empty() && !point.is_empty())
        .ok_or(SchedulerError::InvalidActionTarget)?;
    if action.deadline_ms <= action.at_ms {
        return Err(SchedulerError::InvalidActionDeadline);
    }
    let command = Command {
        boot_id,
        revision: device_revision,
        command_id: command_id.to_owned(),
        point: point.to_owned(),
        value: action.value.clone(),
        expires_at_ms: action.deadline_ms,
    };
    validate_command_shape(&command).map_err(SchedulerError::InvalidCommand)?;
    let topic = format!("iota/v1/{site_id}/{device_id}/command");
    let parsed = parse_topic(&topic).map_err(SchedulerError::InvalidCommand)?;
    if parsed.kind != TopicKind::Command {
        return Err(SchedulerError::CommandEncoding("command topic kind".into()));
    }
    let payload = serde_json::to_vec(&command)
        .map_err(|error| SchedulerError::CommandEncoding(error.to_string()))?;
    if !matches!(
        decode(&topic, &payload),
        Ok(iota_protocol::Message::Command(_))
    ) {
        return Err(SchedulerError::CommandEncoding(
            "round-trip decode failed".into(),
        ));
    }
    Ok(SiteEvent {
        event_id,
        received_at_ms: action.at_ms,
        kind: SiteEventKind::Command,
        topic,
        payload,
    })
}

/// Replays a flow and selects action intents newer than a persisted cursor.
///
/// The caller must supply all retained events needed to reconstruct threshold
/// and pending-command state. The function does not send, claim or persist an
/// action. Saving `next_cursor` and handing `new_actions` to an outbox are two
/// separate outer-layer operations that must be ordered by that layer's
/// transaction policy.
pub fn replay_from_cursor(
    flow: &FlowDefinition,
    catalog: &PointCatalog,
    events: &[ScheduledEvent],
    cursor: &FlowCursor,
) -> Result<ScheduleResult, SchedulerError> {
    if cursor.site_id != flow.site_id
        || cursor.flow_id != flow.flow_id
        || cursor.revision != flow.revision
        || cursor.run_id.is_empty()
    {
        return Err(SchedulerError::CursorMismatch);
    }
    let mut previous = 0;
    let mut simulation_events = Vec::with_capacity(events.len());
    let mut previous_item: Option<&ScheduledEvent> = None;
    for item in events {
        let same_report = previous_item.is_some_and(|previous_item| {
            previous_item.event_id == item.event_id
                && matches!(
                    (&previous_item.event, &item.event),
                    (
                        SimulationEvent::PointReport {
                            boot_id: previous_boot,
                            at_ms: previous_at,
                            seq: previous_seq,
                            point: previous_point,
                            ..
                        },
                        SimulationEvent::PointReport {
                            boot_id: current_boot,
                            at_ms: current_at,
                            seq: current_seq,
                            point: current_point,
                            ..
                        }
                    ) if previous_boot == current_boot
                        && previous_at == current_at
                        && previous_seq == current_seq
                        && previous_point != current_point
                )
        });
        let same_tick = previous_item.is_some_and(|previous_item| {
            previous_item.event_id == item.event_id
                && matches!(item.event, SimulationEvent::Tick { .. })
        });
        if item.event_id == 0 || (item.event_id <= previous && !same_report && !same_tick) {
            return Err(SchedulerError::EventSequence {
                previous,
                incoming: item.event_id,
            });
        }
        previous = item.event_id;
        previous_item = Some(item);
        simulation_events.push(item.event.clone());
    }
    let report = iota_flow_graph::simulate(flow, catalog, &simulation_events)?;
    let mut new_actions = Vec::new();
    for action in &report.actions {
        let source = events
            .get(action.source_event_index)
            .ok_or(SchedulerError::ActionSourceMissing)?;
        if source.event_id > cursor.last_event_id {
            new_actions.push(action.clone());
        }
    }
    let mut next_cursor = cursor.clone();
    if let Some(last) = events.last() {
        next_cursor.last_event_id = next_cursor.last_event_id.max(last.event_id);
    }
    next_cursor.state = match report.status {
        SimulationStatus::Running => FlowRunState::Running,
        SimulationStatus::Ended { .. } => FlowRunState::Ended,
        SimulationStatus::Alerted { .. } => FlowRunState::Alerted,
    };
    Ok(ScheduleResult {
        report,
        new_actions,
        next_cursor,
    })
}
