//! Deterministic rules driven by timestamped samples from a single monotonic clock.
#![no_std]

use core::{error::Error, fmt};

/// A threshold configuration that cannot be evaluated safely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConfigError {
    /// One or both limits are not finite.
    NonFinite,
    /// The reset limit must be strictly below the trigger limit.
    InvalidBand,
    /// The permitted interval between samples must be positive.
    ZeroGap,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NonFinite => "threshold limits must be finite",
            Self::InvalidBand => "reset_below must be less than above",
            Self::ZeroGap => "max_gap_ms must be positive",
        })
    }
}

impl Error for ConfigError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Armed,
    Holding { since_ms: u64 },
    Latched,
}

/// Fires once per sustained excursion, with a lower limit to rearm.
#[derive(Clone, Debug, PartialEq)]
pub struct Threshold {
    above: f64,
    reset_below: f64,
    hold_ms: u64,
    max_gap_ms: u64,
    last_ms: Option<u64>,
    phase: Phase,
}

impl Threshold {
    /// Creates an armed rule. A zero hold time fires on the first high reading.
    ///
    /// # Errors
    /// Returns a [`ConfigError`] for non-finite or unordered limits or a zero sample gap.
    pub fn new(
        above: f64,
        reset_below: f64,
        hold_ms: u64,
        max_gap_ms: u64,
    ) -> Result<Self, ConfigError> {
        if !above.is_finite() || !reset_below.is_finite() {
            return Err(ConfigError::NonFinite);
        }
        if reset_below >= above {
            return Err(ConfigError::InvalidBand);
        }
        if max_gap_ms == 0 {
            return Err(ConfigError::ZeroGap);
        }
        Ok(Self {
            above,
            reset_below,
            hold_ms,
            max_gap_ms,
            last_ms: None,
            phase: Phase::Armed,
        })
    }

    /// Returns true on the first qualifying sample at or after the hold duration.
    ///
    /// Non-finite and out-of-order samples are ignored. Gaps longer than the
    /// configured maximum restart the hold. After firing, only a reading at
    /// or below the reset limit can rearm this rule.
    #[must_use]
    pub fn observe(&mut self, at_ms: u64, value: f64) -> bool {
        if !value.is_finite() || self.last_ms.is_some_and(|last| at_ms < last) {
            return false;
        }
        if self
            .last_ms
            .is_some_and(|last| at_ms - last > self.max_gap_ms)
        {
            self.interrupt();
        }
        self.last_ms = Some(at_ms);

        if value <= self.reset_below {
            self.phase = Phase::Armed;
            return false;
        }
        if value <= self.above {
            self.interrupt();
            return false;
        }
        let since_ms = match self.phase {
            Phase::Armed => at_ms,
            Phase::Holding { since_ms } => since_ms,
            Phase::Latched => return false,
        };
        if at_ms - since_ms < self.hold_ms {
            self.phase = Phase::Holding { since_ms };
            return false;
        }
        self.phase = Phase::Latched;
        true
    }

    /// Cancels an unfinished hold on disconnect, preserving the latch and time ordering.
    pub fn interrupt(&mut self) {
        if matches!(self.phase, Phase::Holding { .. }) {
            self.phase = Phase::Armed;
        }
    }
}
