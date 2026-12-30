//! Per-device observation ordering, independent of transport and wall clocks.
mod model;

pub use model::*;
use std::num::NonZeroU64;
use thiserror::Error;

/// Position of one report within a device connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursor {
    boot: NonZeroU64,
    seq: NonZeroU64,
}

/// Relationship of an accepted sample to the last accepted sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Continuity {
    /// First report, new session or missing samples. Restart any pending hold.
    Interrupted,
    /// Next report in the same session.
    Continuous,
}

/// An invalid report cannot advance a device cursor.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ReportError {
    /// The simulator reserves zero for an absent cursor.
    #[error("boot_id and seq must be positive")]
    InvalidPosition,
    /// Duplicates and late packets have no effect on freshness or rules.
    #[error("duplicate or out-of-order report")]
    Replay,
}

impl Cursor {
    /// Builds a position in an already authenticated session.
    ///
    /// # Errors
    /// A zero generation or sequence is invalid.
    pub fn new(boot_id: u64, seq: u64) -> Result<Self, ReportError> {
        Ok(Self {
            boot: NonZeroU64::new(boot_id).ok_or(ReportError::InvalidPosition)?,
            seq: NonZeroU64::new(seq).ok_or(ReportError::InvalidPosition)?,
        })
    }

    /// Returns the connection generation, used to fence commands.
    pub fn boot_id(self) -> u64 {
        self.boot.get()
    }

    /// Returns the monotonic report number within the generation.
    pub fn seq(self) -> u64 {
        self.seq.get()
    }

    /// Checks a candidate without changing the previous accepted cursor.
    ///
    /// # Errors
    /// Older generations and non-increasing sequences in one generation are replays.
    pub fn after(self, previous: Option<Self>) -> Result<Continuity, ReportError> {
        let Some(old) = previous else {
            return Ok(Continuity::Interrupted);
        };
        if self.boot < old.boot || (self.boot == old.boot && self.seq <= old.seq) {
            return Err(ReportError::Replay);
        }
        if self.boot == old.boot && self.seq() - old.seq() == 1 {
            Ok(Continuity::Continuous)
        } else {
            Ok(Continuity::Interrupted)
        }
    }
}
