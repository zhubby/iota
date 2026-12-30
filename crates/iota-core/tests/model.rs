//! Domain invariants for protocol adapters.

use iota_core::{
    BoundsError, DeviceId, DeviceRef, IdentifierError, Manifest, ManifestError, NumericBounds,
    PointAccess, PointError, PointKey, PointSpec, PointType, PointValue, Quality, SiteId,
};

#[test]
fn identifiers_follow_protocol_shape() {
    assert_eq!(SiteId::new("lab").unwrap().as_str(), "lab");
    assert_eq!(DeviceId::new("Fan-01"), Err(IdentifierError::InvalidStart));
    assert_eq!(
        PointKey::new("temperature.c").unwrap_err(),
        IdentifierError::InvalidCharacter
    );
    assert_eq!(
        DeviceId::new("a".repeat(49)).unwrap_err(),
        IdentifierError::TooLong
    );
}

#[test]
fn bounds_are_finite_and_ordered() {
    assert_eq!(NumericBounds::new(5.0, 4.0), Err(BoundsError::Reversed));
    assert_eq!(
        NumericBounds::new(f64::NAN, 1.0),
        Err(BoundsError::NonFinite)
    );
    let bounds = NumericBounds::new(0.0, 10.0).unwrap();
    assert!(bounds.contains(0.0));
    assert!(bounds.contains(10.0));
    assert!(!bounds.contains(11.0));
}

fn power() -> PointSpec {
    PointSpec::new(
        PointKey::new("power").unwrap(),
        PointType::Boolean,
        None,
        PointAccess::ReadWrite,
        None,
    )
    .unwrap()
}

#[test]
fn point_values_must_match_type_and_range() {
    assert!(power().validate_value(PointValue::Boolean(true)).is_ok());
    assert_eq!(
        power().validate_value(PointValue::Number(1.0)),
        Err(PointError::InvalidValue)
    );
    assert_eq!(
        PointSpec::new(
            PointKey::new("rpm").unwrap(),
            PointType::Boolean,
            None,
            PointAccess::ReadOnly,
            Some(NumericBounds::new(0.0, 1.0).unwrap()),
        ),
        Err(PointError::BoundsOnBoolean)
    );
}

#[test]
fn manifests_reject_zero_revision_and_duplicate_points() {
    let device = DeviceRef::new(
        SiteId::new("lab").unwrap(),
        DeviceId::new("fan-01").unwrap(),
    );
    assert_eq!(
        Manifest::new(device.clone(), 0, vec![]),
        Err(ManifestError::InvalidRevision)
    );
    assert_eq!(
        Manifest::new(device, 1, vec![power(), power()]),
        Err(ManifestError::DuplicatePoint)
    );
}

#[test]
fn quality_allows_only_good_values_for_control() {
    assert!(Quality::Good.usable_for_control());
    assert!(!Quality::Stale.usable_for_control());
    assert!(!Quality::Uncertain.usable_for_control());
    assert!(!Quality::Invalid.usable_for_control());
}
