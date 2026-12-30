//! Boundary behavior for sustained thresholds and rearming after a confirmed low.

use iota_flow::{ConfigError, Threshold};

#[test]
fn rejects_invalid_limits_and_zero_gap() {
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(
            Threshold::new(value, 30.0, 0, 1),
            Err(ConfigError::NonFinite)
        );
        assert_eq!(
            Threshold::new(35.0, value, 0, 1),
            Err(ConfigError::NonFinite)
        );
    }
    for reset in [35.0, 36.0] {
        assert_eq!(
            Threshold::new(35.0, reset, 0, 1),
            Err(ConfigError::InvalidBand)
        );
    }
    assert_eq!(Threshold::new(35.0, 30.0, 0, 0), Err(ConfigError::ZeroGap));
}

#[test]
fn first_sample_can_start_a_hold_and_exact_gap_is_allowed() -> Result<(), ConfigError> {
    let mut rule = Threshold::new(35.0, 30.0, 30_000, 10_000)?;
    assert!(!rule.observe(0, 36.0));
    assert!(!rule.observe(10_000, 36.0));
    assert!(!rule.observe(20_000, 36.0));
    assert!(!rule.observe(29_999, 36.0));
    assert!(rule.observe(30_000, 36.0));
    assert!(!rule.observe(30_000, 36.0));
    Ok(())
}

#[test]
fn sustained_high_is_required_before_firing() -> Result<(), ConfigError> {
    let mut rule = Threshold::new(35.0, 30.0, 10, 10)?;
    assert!(!rule.observe(0, 36.0));
    assert!(!rule.observe(9, 35.0));
    assert!(!rule.observe(10, 36.0));
    assert!(rule.observe(20, 36.0));
    Ok(())
}

#[test]
fn gap_or_disconnect_restarts_a_hold() -> Result<(), ConfigError> {
    let mut rule = Threshold::new(35.0, 30.0, 10, 10)?;
    assert!(!rule.observe(0, 36.0));
    assert!(!rule.observe(11, 36.0));
    rule.interrupt();
    assert!(!rule.observe(21, 36.0));
    assert!(rule.observe(31, 36.0));
    Ok(())
}

#[test]
fn only_a_confirmed_low_rearms_after_firing() -> Result<(), ConfigError> {
    let mut rule = Threshold::new(35.0, 30.0, 0, 10)?;
    assert!(!rule.observe(1, 35.0));
    assert!(rule.observe(2, 36.0));
    rule.interrupt();
    assert!(!rule.observe(20, 36.0));
    assert!(!rule.observe(21, 30.1));
    assert!(!rule.observe(22, 36.0));
    assert!(!rule.observe(23, 30.0));
    assert!(rule.observe(24, 36.0));
    Ok(())
}

#[test]
fn invalid_values_and_late_samples_cannot_fire_or_rearm() -> Result<(), ConfigError> {
    let mut rule = Threshold::new(35.0, 30.0, 0, 10)?;
    assert!(!rule.observe(10, 20.0));
    assert!(!rule.observe(9, 40.0));
    assert!(!rule.observe(11, f64::INFINITY));
    assert!(rule.observe(12, 40.0));
    assert!(!rule.observe(13, f64::NEG_INFINITY));
    assert!(!rule.observe(11, 20.0));
    assert!(!rule.observe(14, 40.0));
    Ok(())
}

#[test]
fn elapsed_time_does_not_wrap_at_the_clock_limit() -> Result<(), ConfigError> {
    let mut rule = Threshold::new(35.0, 30.0, 10, 10)?;
    assert!(!rule.observe(u64::MAX - 4, 36.0));
    assert!(!rule.observe(u64::MAX, 36.0));
    assert!(!rule.observe(0, 36.0));
    Ok(())
}
