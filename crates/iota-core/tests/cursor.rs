//! Report ordering across packet loss, reconnects, replay and counter exhaustion.

use iota_core::{Continuity, Cursor, ReportError};

#[test]
fn zero_cannot_identify_a_session_or_a_report() {
    for (boot, seq) in [(0, 0), (0, 1), (1, 0)] {
        assert_eq!(
            Cursor::new(boot, seq),
            Err(ReportError::InvalidPosition),
            "boot={boot}, seq={seq}"
        );
    }
}

#[test]
fn missing_samples_break_a_hold_but_the_next_pair_is_continuous() -> Result<(), ReportError> {
    let first = Cursor::new(7, 41)?;
    let second = Cursor::new(7, 42)?;
    let after_gap = Cursor::new(7, 44)?;
    assert_eq!(first.after(None)?, Continuity::Interrupted);
    assert_eq!(second.after(Some(first))?, Continuity::Continuous);
    assert_eq!(after_gap.after(Some(second))?, Continuity::Interrupted);
    assert_eq!(
        Cursor::new(7, 45)?.after(Some(after_gap))?,
        Continuity::Continuous
    );
    Ok(())
}

#[test]
fn duplicates_and_late_reports_never_rearm_a_rule() -> Result<(), ReportError> {
    let last = Cursor::new(9, 24)?;
    for seq in [24, 23, 1] {
        let incoming = Cursor::new(9, seq)?;
        assert_eq!(
            incoming.after(Some(last)),
            Err(ReportError::Replay),
            "seq={seq}"
        );
    }
    assert_eq!(
        Cursor::new(9, 25)?.after(Some(last))?,
        Continuity::Continuous
    );
    Ok(())
}

#[test]
fn reconnect_fences_old_reports_even_if_their_sequence_is_higher() -> Result<(), ReportError> {
    let old = Cursor::new(2, 40)?;
    let fresh = Cursor::new(3, 1)?;
    assert_eq!(fresh.after(Some(old))?, Continuity::Interrupted);
    assert_eq!(
        Cursor::new(3, 41)?.after(Some(old))?,
        Continuity::Interrupted
    );
    assert_eq!(old.after(Some(fresh)), Err(ReportError::Replay));
    Ok(())
}

#[test]
fn counters_at_the_limit_do_not_wrap_to_one() -> Result<(), ReportError> {
    let before = Cursor::new(u64::MAX, u64::MAX - 1)?;
    let last = Cursor::new(u64::MAX, u64::MAX)?;
    assert_eq!(last.after(Some(before))?, Continuity::Continuous);
    assert_eq!(last.after(Some(last)), Err(ReportError::Replay));
    assert_eq!(
        Cursor::new(u64::MAX, 1)?.after(Some(last)),
        Err(ReportError::Replay)
    );
    assert_eq!(
        Cursor::new(1, 1)?.after(Some(last)),
        Err(ReportError::Replay)
    );
    Ok(())
}
