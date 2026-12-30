//! Stable domain values shared by protocol adapters and the runtime.
//!
//! This module deliberately contains no serialization, network, clock, or
//! storage code. Adapters decode their input into these values and use the
//! constructors to enforce the invariants before passing data to the runtime.

use std::{collections::HashSet, fmt, num::NonZeroU64};

use thiserror::Error;

/// An identifier failed the protocol's lowercase ASCII naming rules.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum IdentifierError {
    /// The identifier has no characters.
    #[error("identifier must not be empty")]
    Empty,
    /// The identifier is longer than the 48-character protocol limit.
    #[error("identifier must contain at most 48 characters")]
    TooLong,
    /// The first character is not a lowercase ASCII letter.
    #[error("identifier must start with a lowercase ASCII letter")]
    InvalidStart,
    /// A character other than a lowercase letter, digit, underscore, or hyphen
    /// was used.
    #[error("identifier contains an invalid character")]
    InvalidCharacter,
}

fn validate_identifier(value: &str) -> Result<(), IdentifierError> {
    if value.is_empty() {
        return Err(IdentifierError::Empty);
    }
    if value.len() > 48 {
        return Err(IdentifierError::TooLong);
    }
    if !value.as_bytes()[0].is_ascii_lowercase() {
        return Err(IdentifierError::InvalidStart);
    }
    if !value.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
    }) {
        return Err(IdentifierError::InvalidCharacter);
    }
    Ok(())
}

macro_rules! identifier_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(String);

        impl $name {
            /// Validates and creates an identifier.
            pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
                let value = value.into();
                validate_identifier(&value)?;
                Ok(Self(value))
            }

            /// Returns the protocol representation.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

identifier_type!(SiteId, "A stable site identifier.");
identifier_type!(DeviceId, "A stable device identifier within a site.");
identifier_type!(PointKey, "A point identifier within a device.");

/// A stable device reference, independent of display names or transport
/// addresses.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DeviceRef {
    site_id: SiteId,
    device_id: DeviceId,
}

impl DeviceRef {
    /// Creates a device reference in a site.
    pub fn new(site_id: SiteId, device_id: DeviceId) -> Self {
        Self { site_id, device_id }
    }

    /// Returns the owning site.
    pub fn site_id(&self) -> &SiteId {
        &self.site_id
    }

    /// Returns the stable device identifier.
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
}

/// A point's value representation in the normalized domain model.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PointType {
    /// A finite IEEE-754 number.
    Number,
    /// A boolean value.
    Boolean,
}

/// Whether a point can be used as a command target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PointAccess {
    /// The point can only be observed.
    ReadOnly,
    /// The point can be observed and written with an absolute value.
    ReadWrite,
}

impl PointAccess {
    /// Returns whether this access direction allows commands.
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// Inclusive numeric limits declared by a point.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NumericBounds {
    min: f64,
    max: f64,
}

impl NumericBounds {
    /// Creates validated inclusive limits.
    pub fn new(min: f64, max: f64) -> Result<Self, BoundsError> {
        if !min.is_finite() || !max.is_finite() {
            return Err(BoundsError::NonFinite);
        }
        if min > max {
            return Err(BoundsError::Reversed);
        }
        Ok(Self { min, max })
    }

    /// Returns the lower inclusive limit.
    pub const fn min(self) -> f64 {
        self.min
    }

    /// Returns the upper inclusive limit.
    pub const fn max(self) -> f64 {
        self.max
    }

    /// Checks whether a finite value is in the declared range.
    pub fn contains(self, value: f64) -> bool {
        value.is_finite() && self.min <= value && value <= self.max
    }
}

/// A numeric range was invalid.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum BoundsError {
    /// A bound was NaN or infinite.
    #[error("numeric bounds must be finite")]
    NonFinite,
    /// The lower bound exceeds the upper bound.
    #[error("numeric minimum must not exceed maximum")]
    Reversed,
}

/// A value supplied to or read from a point.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PointValue {
    /// A numeric point value.
    Number(f64),
    /// A boolean point value.
    Boolean(bool),
}

/// A point declaration in an immutable device manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct PointSpec {
    key: PointKey,
    point_type: PointType,
    unit: Option<String>,
    access: PointAccess,
    bounds: Option<NumericBounds>,
}

/// A point declaration violated a type or range invariant.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PointError {
    /// Numeric bounds were attached to a boolean point.
    #[error("boolean points cannot declare numeric bounds")]
    BoundsOnBoolean,
    /// The supplied value does not have the declared type or is outside its
    /// numeric range.
    #[error("point value does not satisfy the point declaration")]
    InvalidValue,
}

impl PointSpec {
    /// Creates a point declaration. Numeric bounds are only valid for number
    /// points. Units are optional because boolean and dimensionless points do
    /// not need one.
    pub fn new(
        key: PointKey,
        point_type: PointType,
        unit: Option<String>,
        access: PointAccess,
        bounds: Option<NumericBounds>,
    ) -> Result<Self, PointError> {
        if point_type == PointType::Boolean && bounds.is_some() {
            return Err(PointError::BoundsOnBoolean);
        }
        Ok(Self {
            key,
            point_type,
            unit,
            access,
            bounds,
        })
    }

    /// Returns the point key.
    pub fn key(&self) -> &PointKey {
        &self.key
    }

    /// Returns the declared value type.
    pub const fn point_type(&self) -> PointType {
        self.point_type
    }

    /// Returns the optional display and semantic unit.
    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    /// Returns the access direction.
    pub const fn access(&self) -> PointAccess {
        self.access
    }

    /// Returns numeric bounds, if declared.
    pub const fn bounds(&self) -> Option<NumericBounds> {
        self.bounds
    }

    /// Validates a normalized value against this declaration.
    pub fn validate_value(&self, value: PointValue) -> Result<(), PointError> {
        match (self.point_type, value) {
            (PointType::Boolean, PointValue::Boolean(_)) => Ok(()),
            (PointType::Number, PointValue::Number(value))
                if value.is_finite() && self.bounds.is_none_or(|bounds| bounds.contains(value)) =>
            {
                Ok(())
            }
            _ => Err(PointError::InvalidValue),
        }
    }
}

/// A device capability manifest was invalid.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ManifestError {
    /// Manifest revisions start at one.
    #[error("manifest revision must be positive")]
    InvalidRevision,
    /// A manifest cannot contain two declarations for one point key.
    #[error("manifest contains a duplicate point key")]
    DuplicatePoint,
}

/// An immutable, versioned declaration of one device's capabilities.
#[derive(Clone, Debug, PartialEq)]
pub struct Manifest {
    device: DeviceRef,
    revision: NonZeroU64,
    points: Vec<PointSpec>,
}

impl Manifest {
    /// Creates a manifest and rejects duplicate point keys or revision zero.
    pub fn new(
        device: DeviceRef,
        revision: u64,
        points: Vec<PointSpec>,
    ) -> Result<Self, ManifestError> {
        let revision = NonZeroU64::new(revision).ok_or(ManifestError::InvalidRevision)?;
        let mut keys = HashSet::with_capacity(points.len());
        if points.iter().any(|point| !keys.insert(point.key.clone())) {
            return Err(ManifestError::DuplicatePoint);
        }
        Ok(Self {
            device,
            revision,
            points,
        })
    }

    /// Returns the device this manifest describes.
    pub fn device(&self) -> &DeviceRef {
        &self.device
    }

    /// Returns the immutable manifest revision.
    pub const fn revision(&self) -> u64 {
        self.revision.get()
    }

    /// Returns all point declarations in their input order.
    pub fn points(&self) -> &[PointSpec] {
        &self.points
    }

    /// Finds one point declaration by stable key.
    pub fn point(&self, key: &PointKey) -> Option<&PointSpec> {
        self.points.iter().find(|point| point.key() == key)
    }
}

/// Quality of a normalized report or point sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Quality {
    /// A value passed all protocol and manifest checks.
    Good,
    /// A previously valid value exceeded its freshness window.
    Stale,
    /// The source is present, but the value is not sufficient for control.
    Uncertain,
    /// The value failed validation and must not enter control logic.
    Invalid,
}

impl Quality {
    /// Returns whether this quality is safe as a control input.
    pub const fn usable_for_control(self) -> bool {
        matches!(self, Self::Good)
    }
}
