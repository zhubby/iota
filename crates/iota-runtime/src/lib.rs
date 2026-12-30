//! Deterministic two-board cooling simulation. No hardware or wall clock access.
use iota_core::Continuity;
pub use iota_core::Cursor;
pub use iota_flow::ConfigError;
use iota_flow::Threshold;
use thiserror::Error;

/// Simulated milliseconds allowed for delivery and physical readback together.
const DEADLINE_MS: u64 = 5_000;

/// A validated, normalized input to the two-board simulation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Input {
    /// Temperature report from sensor-01, in degrees Celsius.
    Temperature(Cursor, f64),
    /// Full state report from fan-01.
    Fan(Cursor, Fan),
    /// Device accepted the write and identifies its first post-write report.
    Applied {
        /// Local sequence number of the simulated command.
        command_id: u64,
        /// Position referenced by the acknowledgement.
        report: Cursor,
    },
    /// Advance virtual time without a new reading.
    Tick,
}

/// A single atomic observation of the fan.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Fan {
    /// Switch readback.
    pub power: bool,
    /// Tachometer reading.
    pub rpm: u32,
}

/// Facts emitted by the simulator. Only a command represents a write intent.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Event {
    /// New absolute set request for fan-01/power.
    Command(u64),
    /// Controller reported application of the command.
    Applied(u64),
    /// A matching switch report followed the command.
    Powered(u64),
    /// A matching report also established the required speed.
    Verified(u64),
    /// Deadline or session change before an acknowledgement.
    Unknown(u64),
    /// Applied, but the requested operating state was not confirmed.
    Unverified(u64),
    /// A sample was stale, duplicated or out of order.
    IgnoredReport,
    /// No active command matched the acknowledgement.
    IgnoredAck,
    /// No recent fan snapshot was available for a safe write.
    Unavailable,
    /// A prior request still owns the point.
    Busy,
}

/// Malformed or non-monotonic replay input.
#[derive(Debug, Error, Clone, Copy, Eq, PartialEq)]
pub enum ReplayError {
    /// Time is the arrival order, not a device clock.
    #[error("replay time moved backwards")]
    Clock,
    /// Rules cannot safely interpret this value.
    #[error("temperature must be finite")]
    InvalidTemperature,
    /// The next deadline cannot be represented.
    #[error("replay clock too close to the limit")]
    Overflow,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    id: u64,
    baseline: Cursor,
    deadline: u64,
    applied: Option<Cursor>,
    powered: bool,
}

/// One rule, two independent streams, and at most one outstanding command.
#[derive(Debug)]
pub struct Cooling {
    rule: Threshold,
    max_gap_ms: u64,
    now: u64,
    sensor: Option<Cursor>,
    fan: Option<(Cursor, Fan, u64)>,
    pending: Option<Pending>,
    sent: u64,
}

impl Cooling {
    /// Arms a cooling rule. The maximum gap also bounds fan snapshot age.
    ///
    /// # Errors
    /// Invalid threshold parameters are rejected by the rule kernel.
    pub fn new(
        above: f64,
        reset_below: f64,
        hold_ms: u64,
        max_gap_ms: u64,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            rule: Threshold::new(above, reset_below, hold_ms, max_gap_ms)?,
            max_gap_ms,
            now: 0,
            sensor: None,
            fan: None,
            pending: None,
            sent: 0,
        })
    }

    /// Deadline of an in-flight command, if any. Expiry wins over an event at the same time.
    pub fn deadline(&self) -> Option<u64> {
        self.pending.map(|p| p.deadline)
    }

    /// Consumes a single observation and returns ordered effects without dispatching I/O.
    ///
    /// # Errors
    /// Invalid temperatures and clocks leave the simulator unchanged.
    pub fn accept(&mut self, at_ms: u64, input: Input) -> Result<Vec<Event>, ReplayError> {
        if at_ms < self.now {
            return Err(ReplayError::Clock);
        }
        if matches!(input, Input::Temperature(_, t) if !t.is_finite()) {
            return Err(ReplayError::InvalidTemperature);
        }
        if matches!(input, Input::Temperature(..)) && at_ms.checked_add(DEADLINE_MS).is_none() {
            return Err(ReplayError::Overflow);
        }
        self.now = at_ms;
        let mut out = Vec::new();
        if self.deadline().is_some_and(|d| at_ms >= d) {
            self.expire(&mut out);
        }
        match input {
            Input::Temperature(c, t) => {
                match c.after(self.sensor) {
                    Err(_) => {
                        out.push(Event::IgnoredReport);
                        return Ok(out);
                    }
                    Ok(Continuity::Interrupted) => self.rule.interrupt(),
                    Ok(Continuity::Continuous) => {}
                }
                self.sensor = Some(c);
                if self.rule.observe(at_ms, t) {
                    self.request(&mut out);
                }
            }
            Input::Fan(c, state) => {
                if c.after(self.fan.map(|f| f.0)).is_err() {
                    out.push(Event::IgnoredReport);
                    return Ok(out);
                }
                if self
                    .pending
                    .is_some_and(|p| p.baseline.boot_id() != c.boot_id())
                {
                    self.expire(&mut out);
                }
                self.fan = Some((c, state, at_ms));
                self.verify(&mut out);
            }
            Input::Applied { command_id, report } => {
                if let Some(p) = self.pending.as_mut().filter(|p| {
                    p.id == command_id
                        && p.applied.is_none()
                        && p.baseline.boot_id() == report.boot_id()
                        && p.baseline.seq() < report.seq()
                }) {
                    p.applied = Some(report);
                    out.push(Event::Applied(command_id));
                    self.verify(&mut out);
                } else {
                    out.push(Event::IgnoredAck);
                }
            }
            Input::Tick => {}
        }
        Ok(out)
    }

    fn request(&mut self, out: &mut Vec<Event>) {
        if self.pending.is_some() {
            out.push(Event::Busy);
            return;
        }
        let Some((baseline, _, _)) = self.fan.filter(|f| self.now - f.2 <= self.max_gap_ms) else {
            out.push(Event::Unavailable);
            return;
        };
        self.sent += 1;
        self.pending = Some(Pending {
            id: self.sent,
            baseline,
            deadline: self.now + DEADLINE_MS,
            applied: None,
            powered: false,
        });
        out.push(Event::Command(self.sent));
    }

    fn expire(&mut self, out: &mut Vec<Event>) {
        if let Some(p) = self.pending.take() {
            out.push(if p.applied.is_some() {
                Event::Unverified(p.id)
            } else {
                Event::Unknown(p.id)
            });
        }
    }

    fn verify(&mut self, out: &mut Vec<Event>) {
        let (Some(p), Some((c, state, observed))) = (&mut self.pending, self.fan) else {
            return;
        };
        let Some(required) = p.applied else { return };
        if c.boot_id() != required.boot_id()
            || c.seq() < required.seq()
            || self.now - observed > self.max_gap_ms
            || !state.power
        {
            return;
        }
        if !p.powered {
            p.powered = true;
            out.push(Event::Powered(p.id));
        }
        if state.rpm >= 600 {
            out.push(Event::Verified(p.id));
            self.pending = None;
        }
    }
}
