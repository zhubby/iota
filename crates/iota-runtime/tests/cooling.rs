//! Evidence and ordering boundaries of the offline cooling loop.
use iota_runtime::{Cooling, Cursor, Event, Fan, Input, ReplayError};

fn c(boot: u64, seq: u64) -> Cursor {
    Cursor::new(boot, seq).expect("positive test cursor")
}

fn temp(seq: u64) -> Input {
    Input::Temperature(c(12, seq), 36.0)
}

fn running(seq: u64, rpm: u32) -> Input {
    Input::Fan(c(8, seq), Fan { power: true, rpm })
}

fn applied() -> Input {
    Input::Applied {
        command_id: 1,
        report: c(8, 8),
    }
}

fn armed(hold_ms: u64) -> Cooling {
    let mut hub = Cooling::new(35.0, 30.0, hold_ms, 15000).expect("valid rule");
    hub.accept(
        0,
        Input::Fan(
            c(8, 7),
            Fan {
                power: false,
                rpm: 0,
            },
        ),
    )
    .expect("fan online");
    hub
}

fn pending() -> Cooling {
    let mut hub = armed(0);
    assert_eq!(hub.accept(0, temp(1)), Ok(vec![Event::Command(1)]));
    hub
}

#[test]
fn report_before_ack_still_needs_the_correct_command_and_session() -> Result<(), ReplayError> {
    let mut hub = pending();
    assert!(hub.accept(10, running(8, 600))?.is_empty());
    for (command_id, report) in [(2, c(8, 8)), (1, c(7, 8)), (1, c(8, 7))] {
        assert_eq!(
            hub.accept(20, Input::Applied { command_id, report })?,
            [Event::IgnoredAck]
        );
    }
    assert_eq!(
        hub.accept(25, applied())?,
        [Event::Applied(1), Event::Powered(1), Event::Verified(1)]
    );
    assert_eq!(hub.accept(26, applied())?, [Event::IgnoredAck]);
    assert!(hub.deadline().is_none());
    Ok(())
}

#[test]
fn applied_and_switch_readback_do_not_prove_rotation() -> Result<(), ReplayError> {
    let mut hub = pending();
    assert_eq!(hub.accept(10, applied())?, [Event::Applied(1)]);
    assert_eq!(hub.accept(20, running(8, 599))?, [Event::Powered(1)]);
    assert_eq!(hub.accept(25, running(8, 900))?, [Event::IgnoredReport]);
    assert_eq!(hub.accept(5000, running(9, 900))?, [Event::Unverified(1)]);
    assert!(hub.accept(6000, temp(2))?.is_empty());
    Ok(())
}

#[test]
fn reconnect_invalidates_pending_commands() -> Result<(), ReplayError> {
    let mut hub = pending();
    let reboot = Input::Fan(
        c(9, 1),
        Fan {
            power: true,
            rpm: 900,
        },
    );
    assert_eq!(hub.accept(10, reboot)?, [Event::Unknown(1)]);
    assert_eq!(hub.accept(11, applied())?, [Event::IgnoredAck]);
    assert_eq!(hub.accept(12, running(9, 1200))?, [Event::IgnoredReport]);
    Ok(())
}

#[test]
fn report_gaps_restart_the_hold_and_replays_cannot_extend_freshness() -> Result<(), ReplayError> {
    let mut hub = armed(10000);
    assert!(hub.accept(0, temp(1))?.is_empty());
    assert!(hub.accept(10000, temp(3))?.is_empty());
    assert_eq!(hub.accept(15000, running(7, 1000))?, [Event::IgnoredReport]);
    assert_eq!(hub.accept(20000, temp(4))?, [Event::Unavailable]);
    Ok(())
}

#[test]
fn clock_errors_do_not_advance_and_a_late_ack_cannot_confirm() -> Result<(), ReplayError> {
    let mut hub = pending();
    assert!(hub.accept(15, Input::Tick)?.is_empty());
    assert_eq!(hub.accept(10, applied()), Err(ReplayError::Clock));
    assert_eq!(
        hub.accept(80, Input::Temperature(c(12, 2), f64::NAN)),
        Err(ReplayError::InvalidTemperature)
    );
    assert!(hub.accept(16, temp(2))?.is_empty());
    assert_eq!(
        hub.accept(5000, applied())?,
        [Event::Unknown(1), Event::IgnoredAck]
    );
    Ok(())
}

#[test]
fn one_inflight_command_owns_the_point() -> Result<(), ReplayError> {
    let mut hub = pending();
    assert!(
        hub.accept(10, Input::Temperature(c(12, 2), 29.0))?
            .is_empty()
    );
    assert_eq!(hub.accept(11, temp(3))?, [Event::Busy]);
    assert_eq!(hub.deadline(), Some(5000));
    Ok(())
}
