//! In-memory device registration and session gates.

use std::collections::BTreeMap;

use iota_core::Continuity;
use thiserror::Error;

use crate::{
    Ack, AckStatus, Availability, Command, DecodeError, Manifest, Report, Topic, TopicKind,
    validate_ack, validate_command, validate_command_shape, validate_manifest, validate_report,
    validate_report_shape,
};

/// The result of registering a manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestDisposition {
    /// The device was registered for the first time.
    Registered,
    /// The same immutable revision was received again.
    Unchanged,
    /// A newer revision replaced the previous manifest.
    Updated,
}

/// The result of accepting an availability message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AvailabilityDisposition {
    /// A new connection generation became online.
    Started,
    /// The current connection generation sent another heartbeat.
    Heartbeat,
    /// The current connection generation went offline.
    Stopped,
}

/// A validated report accepted by the registry.
#[derive(Clone, Debug, PartialEq)]
pub struct AcceptedReport {
    /// The accepted report.
    pub report: Report,
    /// Whether the report immediately followed the previous report.
    pub continuity: Continuity,
}

/// A diagnostic copy of one device's registry state.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceSnapshot {
    /// The registered manifest.
    pub manifest: Manifest,
    /// The current connection generation.
    pub boot_id: Option<u64>,
    /// Whether the current generation is online.
    pub online: bool,
    /// The last accepted report sequence.
    pub last_seq: Option<u64>,
    /// The last accepted report, if any.
    pub last_report: Option<Report>,
    /// Commands currently awaiting acknowledgement or read-back.
    pub pending_commands: Vec<CommandEvidence>,
}

/// Evidence accumulated for one command ID.
#[derive(Clone, Debug, PartialEq)]
pub struct CommandEvidence {
    /// Original validated command.
    pub command: Command,
    /// Matching acknowledgement, if received.
    pub ack: Option<Ack>,
    /// Latest report sequence that was accepted after the command.
    pub readback_seq: Option<u64>,
    /// The time at which the registry marked an unacknowledged command expired.
    pub expired_at_ms: Option<u64>,
}

/// The evidence state of a recorded command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandState {
    /// No acknowledgement has been received.
    AwaitingAck,
    /// The device rejected the command.
    Rejected,
    /// The device cannot determine whether it was applied.
    Unknown,
    /// The device applied it, but the target read-back is not confirmed yet.
    AwaitingReadback,
    /// The target point read-back matches the command.
    Confirmed,
    /// The deadline passed without an acknowledgement.
    Expired,
}

impl CommandEvidence {
    /// Returns the strongest state supported by the accumulated evidence.
    #[must_use]
    pub fn state(&self) -> CommandState {
        let Some(ack) = self.ack.as_ref() else {
            if self.expired_at_ms.is_some() {
                return CommandState::Expired;
            }
            return CommandState::AwaitingAck;
        };
        match ack.status {
            AckStatus::Rejected => CommandState::Rejected,
            AckStatus::Unknown => CommandState::Unknown,
            AckStatus::Applied if self.readback_seq.is_some() => CommandState::Confirmed,
            AckStatus::Applied => CommandState::AwaitingReadback,
        }
    }

    /// Returns the state as of a caller-supplied Unix millisecond timestamp.
    #[must_use]
    pub fn state_at(&self, now_ms: u64) -> CommandState {
        if self.ack.is_none() && now_ms >= self.command.expires_at_ms {
            return CommandState::Expired;
        }
        self.state()
    }

    fn blocks_new_command(&self, now_ms: u64) -> bool {
        matches!(
            self.state_at(now_ms),
            CommandState::AwaitingAck | CommandState::AwaitingReadback | CommandState::Unknown
        )
    }
}

/// The result of recording a command with an idempotent caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandDisposition {
    /// A new command was added to the evidence projection.
    Recorded,
    /// The exact same command was already recorded.
    AlreadyRecorded,
}

/// The result of accepting an idempotent acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckDisposition {
    /// A new acknowledgement was added to the evidence projection.
    Recorded,
    /// The exact same acknowledgement was already recorded.
    AlreadyRecorded,
}

#[derive(Clone, Debug, PartialEq)]
struct DeviceState {
    manifest: Manifest,
    boot_id: Option<u64>,
    online: bool,
    last_seq: Option<u64>,
    last_report: Option<Report>,
    pending_commands: BTreeMap<String, CommandEvidence>,
}

/// A pure in-memory gate for device identity, manifest, session and report order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeviceRegistry {
    devices: BTreeMap<(String, String), DeviceState>,
}

/// A decoded message was rejected by the device registry.
#[derive(Clone, Debug, Error, PartialEq)]
pub enum RegistryError {
    /// The topic kind does not match the registry operation.
    #[error("unexpected topic kind for registry operation")]
    UnexpectedTopicKind,
    /// No manifest has registered this topic owner.
    #[error("device is not registered")]
    UnknownDevice,
    /// A same-revision manifest changed its content.
    #[error("manifest revision {revision} conflicts with the registered definition")]
    ManifestConflict {
        /// The conflicting revision.
        revision: u64,
    },
    /// A manifest revision moved backwards.
    #[error("manifest revision {incoming} is older than registered revision {current}")]
    ManifestRollback {
        /// The current revision.
        current: u64,
        /// The incoming revision.
        incoming: u64,
    },
    /// The message failed protocol or manifest validation.
    #[error("invalid registry input: {0}")]
    InvalidInput(DecodeError),
    /// The device has no active session or fresh report.
    #[error("device session is not ready")]
    NotReady,
    /// The message belongs to an older session.
    #[error("message belongs to old session {incoming}, current session is {current}")]
    OldSession {
        /// The incoming session.
        incoming: u64,
        /// The current session.
        current: u64,
    },
    /// The message belongs to a newer unannounced session.
    #[error("message belongs to unannounced session {incoming}, current session is {current}")]
    FutureSession {
        /// The incoming session.
        incoming: u64,
        /// The current session.
        current: u64,
    },
    /// An offline message referenced a different session.
    #[error("availability references session {incoming}, current session is {current}")]
    AvailabilitySessionMismatch {
        /// The incoming session.
        incoming: u64,
        /// The current session.
        current: u64,
    },
    /// The report sequence was already accepted or arrived out of order.
    #[error("report sequence {seq} is not newer than {last_seq}")]
    Replay {
        /// The incoming sequence.
        seq: u64,
        /// The last accepted sequence.
        last_seq: u64,
    },
    /// A command ID is already pending for this device.
    #[error("command {0:?} is already pending")]
    DuplicateCommand(String),
    /// No pending command matches an acknowledgement.
    #[error("unknown command {0:?}")]
    UnknownCommand(String),
    /// An acknowledgement for a command was already recorded.
    #[error("duplicate acknowledgement for command {0:?}")]
    DuplicateAck(String),
    /// The same command ID was reused with different content.
    #[error("command {0:?} conflicts with the recorded request")]
    CommandConflict(String),
    /// Another unresolved command currently owns the target point.
    #[error("point {point:?} is busy with command {command_id:?}")]
    PointBusy {
        /// Target point held by the existing command.
        point: String,
        /// Existing command identity.
        command_id: String,
    },
    /// An acknowledgement arrived after the command deadline.
    #[error(
        "acknowledgement for command {command_id:?} arrived after {expires_at_ms} at {received_at_ms}"
    )]
    AckExpired {
        /// Command identity.
        command_id: String,
        /// Command deadline.
        expires_at_ms: u64,
        /// Caller-supplied receive time.
        received_at_ms: u64,
    },
    /// A command was submitted at or after its deadline.
    #[error("command {command_id:?} expired at {expires_at_ms}, received at {received_at_ms}")]
    CommandExpired {
        /// Command identity.
        command_id: String,
        /// Command deadline.
        expires_at_ms: u64,
        /// Caller-supplied receive time.
        received_at_ms: u64,
    },
}

impl DeviceRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
        }
    }

    /// Registers or updates a manifest for a topic owner.
    pub fn register_manifest(
        &mut self,
        topic: &Topic,
        manifest: Manifest,
    ) -> Result<ManifestDisposition, RegistryError> {
        ensure_kind(topic, TopicKind::Manifest)?;
        validate_manifest(&manifest).map_err(RegistryError::InvalidInput)?;
        let key = (topic.site_id.clone(), topic.device_id.clone());
        let Some(state) = self.devices.get_mut(&key) else {
            self.devices.insert(
                key,
                DeviceState {
                    manifest,
                    boot_id: None,
                    online: false,
                    last_seq: None,
                    last_report: None,
                    pending_commands: BTreeMap::new(),
                },
            );
            return Ok(ManifestDisposition::Registered);
        };
        if manifest.revision < state.manifest.revision {
            return Err(RegistryError::ManifestRollback {
                current: state.manifest.revision,
                incoming: manifest.revision,
            });
        }
        if manifest.revision == state.manifest.revision {
            return if manifest == state.manifest {
                Ok(ManifestDisposition::Unchanged)
            } else {
                Err(RegistryError::ManifestConflict {
                    revision: manifest.revision,
                })
            };
        }
        state.manifest = manifest;
        state.online = false;
        state.last_seq = None;
        state.last_report = None;
        state.pending_commands.clear();
        Ok(ManifestDisposition::Updated)
    }

    /// Accepts an availability message for a registered topic owner.
    pub fn accept_availability(
        &mut self,
        topic: &Topic,
        availability: Availability,
    ) -> Result<AvailabilityDisposition, RegistryError> {
        ensure_kind(topic, TopicKind::Availability)?;
        crate::validate_availability(&availability).map_err(RegistryError::InvalidInput)?;
        let key = (topic.site_id.clone(), topic.device_id.clone());
        let state = self
            .devices
            .get_mut(&key)
            .ok_or(RegistryError::UnknownDevice)?;
        match (availability.online, state.boot_id) {
            (true, None) => {
                state.boot_id = Some(availability.boot_id);
                state.online = true;
                state.last_seq = None;
                state.last_report = None;
                state.pending_commands.clear();
                Ok(AvailabilityDisposition::Started)
            }
            (true, Some(current)) if availability.boot_id < current => {
                Err(RegistryError::OldSession {
                    incoming: availability.boot_id,
                    current,
                })
            }
            (true, Some(current)) if availability.boot_id == current => {
                state.online = true;
                Ok(AvailabilityDisposition::Heartbeat)
            }
            (true, Some(_)) => {
                state.boot_id = Some(availability.boot_id);
                state.online = true;
                state.last_seq = None;
                state.last_report = None;
                state.pending_commands.clear();
                Ok(AvailabilityDisposition::Started)
            }
            (false, Some(current)) if availability.boot_id == current => {
                state.online = false;
                Ok(AvailabilityDisposition::Stopped)
            }
            (false, Some(current)) => Err(RegistryError::AvailabilitySessionMismatch {
                incoming: availability.boot_id,
                current,
            }),
            (false, None) => Err(RegistryError::NotReady),
        }
    }

    /// Accepts a complete report after session and manifest validation.
    pub fn accept_report(
        &mut self,
        topic: &Topic,
        report: Report,
    ) -> Result<AcceptedReport, RegistryError> {
        ensure_kind(topic, TopicKind::Report)?;
        validate_report_shape(&report).map_err(RegistryError::InvalidInput)?;
        let key = (topic.site_id.clone(), topic.device_id.clone());
        let state = self
            .devices
            .get_mut(&key)
            .ok_or(RegistryError::UnknownDevice)?;
        let current = state.boot_id.ok_or(RegistryError::NotReady)?;
        if !state.online {
            return Err(RegistryError::NotReady);
        }
        if report.boot_id < current {
            return Err(RegistryError::OldSession {
                incoming: report.boot_id,
                current,
            });
        }
        if report.boot_id > current {
            return Err(RegistryError::FutureSession {
                incoming: report.boot_id,
                current,
            });
        }
        validate_report(&report, &state.manifest).map_err(RegistryError::InvalidInput)?;
        let continuity = match state.last_seq {
            None => Continuity::Interrupted,
            Some(last_seq) if report.seq <= last_seq => {
                return Err(RegistryError::Replay {
                    seq: report.seq,
                    last_seq,
                });
            }
            Some(last_seq) if report.seq == last_seq.saturating_add(1) => Continuity::Continuous,
            Some(_) => Continuity::Interrupted,
        };
        state.last_seq = Some(report.seq);
        state.last_report = Some(report.clone());
        for evidence in state.pending_commands.values_mut() {
            let Some(ack) = evidence.ack.as_ref() else {
                continue;
            };
            let Some(required) = ack.report_seq else {
                continue;
            };
            let Some(actual) = report.values.get(&evidence.command.point) else {
                continue;
            };
            if ack.status == AckStatus::Applied
                && evidence.command.boot_id == report.boot_id
                && report.seq >= required
                && actual == &evidence.command.value
            {
                evidence.readback_seq = Some(report.seq);
            }
        }
        Ok(AcceptedReport { report, continuity })
    }

    /// Validates a command against the current manifest and fresh session.
    pub fn validate_command(&self, topic: &Topic, command: &Command) -> Result<(), RegistryError> {
        ensure_kind(topic, TopicKind::Command)?;
        validate_command_shape(command).map_err(RegistryError::InvalidInput)?;
        let key = (topic.site_id.clone(), topic.device_id.clone());
        let state = self.devices.get(&key).ok_or(RegistryError::UnknownDevice)?;
        let current = state.boot_id.ok_or(RegistryError::NotReady)?;
        if !state.online || state.last_report.is_none() {
            return Err(RegistryError::NotReady);
        }
        if command.boot_id < current {
            return Err(RegistryError::OldSession {
                incoming: command.boot_id,
                current,
            });
        }
        if command.boot_id > current {
            return Err(RegistryError::FutureSession {
                incoming: command.boot_id,
                current,
            });
        }
        validate_command(command, &state.manifest).map_err(RegistryError::InvalidInput)
    }

    /// Records a validated command before an adapter sends it.
    ///
    /// This compatibility wrapper uses the command's own deadline as the
    /// caller's upper bound and discards the idempotency disposition. New
    /// adapters should call [`Self::record_command_at`].
    pub fn record_command(&mut self, topic: &Topic, command: Command) -> Result<(), RegistryError> {
        let received_at_ms = command.expires_at_ms.saturating_sub(1);
        self.record_command_at(topic, command, received_at_ms)
            .map(|_| ())
    }

    /// Records a command with an explicit receive time and idempotency result.
    pub fn record_command_at(
        &mut self,
        topic: &Topic,
        command: Command,
        received_at_ms: u64,
    ) -> Result<CommandDisposition, RegistryError> {
        self.validate_command(topic, &command)?;
        let key = (topic.site_id.clone(), topic.device_id.clone());
        let state = self
            .devices
            .get_mut(&key)
            .ok_or(RegistryError::UnknownDevice)?;
        if let Some(existing) = state.pending_commands.get(&command.command_id) {
            if existing.command == command {
                return Ok(CommandDisposition::AlreadyRecorded);
            }
            return Err(RegistryError::CommandConflict(command.command_id));
        }
        if received_at_ms >= command.expires_at_ms {
            return Err(RegistryError::CommandExpired {
                command_id: command.command_id,
                expires_at_ms: command.expires_at_ms,
                received_at_ms,
            });
        }
        if let Some(existing) = state.pending_commands.values().find(|evidence| {
            evidence.command.point == command.point && evidence.blocks_new_command(received_at_ms)
        }) {
            return Err(RegistryError::PointBusy {
                point: command.point,
                command_id: existing.command.command_id.clone(),
            });
        }
        state.pending_commands.insert(
            command.command_id.clone(),
            CommandEvidence {
                command,
                ack: None,
                readback_seq: None,
                expired_at_ms: None,
            },
        );
        Ok(CommandDisposition::Recorded)
    }

    /// Marks commands whose deadlines have passed and returns the count.
    pub fn expire_commands(&mut self, topic: &Topic, now_ms: u64) -> Result<usize, RegistryError> {
        ensure_kind(topic, TopicKind::Command)?;
        let key = (topic.site_id.clone(), topic.device_id.clone());
        let state = self
            .devices
            .get_mut(&key)
            .ok_or(RegistryError::UnknownDevice)?;
        let mut expired = 0;
        for evidence in state.pending_commands.values_mut() {
            if evidence.ack.is_none()
                && evidence.expired_at_ms.is_none()
                && now_ms >= evidence.command.expires_at_ms
            {
                evidence.expired_at_ms = Some(now_ms);
                expired += 1;
            }
        }
        Ok(expired)
    }

    /// Accepts a matching acknowledgement and keeps the original command evidence.
    pub fn accept_ack(&mut self, topic: &Topic, ack: Ack) -> Result<(), RegistryError> {
        self.accept_ack_idempotent(topic, ack).map(|_| ())
    }

    /// Accepts an acknowledgement and reports an exact duplicate as a success.
    pub fn accept_ack_idempotent(
        &mut self,
        topic: &Topic,
        ack: Ack,
    ) -> Result<AckDisposition, RegistryError> {
        self.accept_ack_inner(topic, ack, None)
    }

    /// Accepts an acknowledgement with a caller-supplied receive time.
    ///
    /// The explicit timestamp fences late acknowledgements at the command's
    /// deadline. The compatibility method [`Self::accept_ack_idempotent`]
    /// remains available for callers that already performed that check.
    pub fn accept_ack_at(
        &mut self,
        topic: &Topic,
        ack: Ack,
        received_at_ms: u64,
    ) -> Result<AckDisposition, RegistryError> {
        self.accept_ack_inner(topic, ack, Some(received_at_ms))
    }

    fn accept_ack_inner(
        &mut self,
        topic: &Topic,
        ack: Ack,
        received_at_ms: Option<u64>,
    ) -> Result<AckDisposition, RegistryError> {
        ensure_kind(topic, TopicKind::Ack)?;
        validate_ack(&ack).map_err(RegistryError::InvalidInput)?;
        let key = (topic.site_id.clone(), topic.device_id.clone());
        let state = self
            .devices
            .get_mut(&key)
            .ok_or(RegistryError::UnknownDevice)?;
        let current = state.boot_id.ok_or(RegistryError::NotReady)?;
        if ack.boot_id != current {
            return if ack.boot_id < current {
                Err(RegistryError::OldSession {
                    incoming: ack.boot_id,
                    current,
                })
            } else {
                Err(RegistryError::FutureSession {
                    incoming: ack.boot_id,
                    current,
                })
            };
        }
        let evidence = state
            .pending_commands
            .get_mut(&ack.command_id)
            .ok_or_else(|| RegistryError::UnknownCommand(ack.command_id.clone()))?;
        if let Some(expired_at_ms) = evidence.expired_at_ms {
            return Err(RegistryError::AckExpired {
                command_id: ack.command_id,
                expires_at_ms: evidence.command.expires_at_ms,
                received_at_ms: received_at_ms.unwrap_or(expired_at_ms),
            });
        }
        if let Some(received_at_ms) = received_at_ms {
            if received_at_ms >= evidence.command.expires_at_ms {
                evidence.expired_at_ms = Some(received_at_ms);
                return Err(RegistryError::AckExpired {
                    command_id: ack.command_id,
                    expires_at_ms: evidence.command.expires_at_ms,
                    received_at_ms,
                });
            }
        }
        if let Some(existing) = evidence.ack.as_ref() {
            if existing == &ack {
                return Ok(AckDisposition::AlreadyRecorded);
            }
            return Err(RegistryError::DuplicateAck(ack.command_id));
        }
        if matches!(ack.status, AckStatus::Applied)
            && ack.report_seq.is_some_and(|seq| {
                evidence.command.boot_id != ack.boot_id
                    || evidence.command.expires_at_ms == 0
                    || seq == 0
            })
        {
            return Err(RegistryError::InvalidInput(DecodeError::InvalidAck(
                "invalid applied acknowledgement evidence".into(),
            )));
        }
        evidence.ack = Some(ack);
        Ok(AckDisposition::Recorded)
    }

    /// Returns a diagnostic copy of a device state.
    #[must_use]
    pub fn snapshot(&self, topic: &Topic) -> Option<DeviceSnapshot> {
        self.devices
            .get(&(topic.site_id.clone(), topic.device_id.clone()))
            .map(|state| DeviceSnapshot {
                manifest: state.manifest.clone(),
                boot_id: state.boot_id,
                online: state.online,
                last_seq: state.last_seq,
                last_report: state.last_report.clone(),
                pending_commands: state.pending_commands.values().cloned().collect(),
            })
    }
}

fn ensure_kind(topic: &Topic, expected: TopicKind) -> Result<(), RegistryError> {
    if topic.kind == expected {
        Ok(())
    } else {
        Err(RegistryError::UnexpectedTopicKind)
    }
}
