use crate::{ServiceError, SiteService};
use iota_flow_graph::{NumericRange, PointBinding, PointCatalog, ValueKind};
use iota_protocol::PointType;
use serde::Serialize;

/// Latest accepted device registration and its human confirmation state.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceRegistration {
    /// Stable protocol identity.
    pub device_id: String,
    /// Current manifest revision.
    pub manifest_revision: u64,
    /// Whether this exact revision has been confirmed.
    pub confirmed: bool,
    /// Whether the current connection is online.
    pub online: bool,
    /// Point capabilities.
    pub points: Vec<Capability>,
}

/// A qualified capability from a validated manifest.
#[derive(Clone, Debug, Serialize)]
pub struct Capability {
    /// Fully qualified device/point identity.
    pub id: String,
    /// Primitive kind.
    pub kind: &'static str,
    /// Engineering unit.
    pub unit: Option<String>,
    /// Whether the point is writable.
    pub writable: bool,
    /// Numeric lower bound.
    pub min: Option<f64>,
    /// Numeric upper bound.
    pub max: Option<f64>,
}

impl SiteService {
    /// Lists all devices known by the accepted event projection.
    pub fn registrations(&self) -> Result<Vec<DeviceRegistration>, ServiceError> {
        let confirmations = self.confirmed_devices()?;
        let mut result = Vec::new();
        for device in self.snapshot(None).devices {
            let Some(manifest) = self.hub.manifest(self.site_id(), &device.device_id) else {
                continue;
            };
            let points = manifest
                .points
                .into_iter()
                .map(|(name, point)| Capability {
                    id: format!("{}/{}", device.device_id, name),
                    kind: match point.r#type {
                        PointType::Number => "number",
                        PointType::Boolean => "boolean",
                    },
                    unit: point.unit,
                    writable: point.access.writable(),
                    min: point.min,
                    max: point.max,
                })
                .collect();
            result.push(DeviceRegistration {
                confirmed: confirmations.get(&device.device_id) == Some(&manifest.revision),
                device_id: device.device_id,
                manifest_revision: manifest.revision,
                online: device.online,
                points,
            });
        }
        result.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        Ok(result)
    }

    pub(crate) fn live_catalog_impl(&self) -> Result<PointCatalog, ServiceError> {
        let mut catalog = PointCatalog::new();
        for device in self
            .registrations()?
            .into_iter()
            .filter(|device| device.confirmed)
        {
            for point in device.points {
                let kind = if point.kind == "number" {
                    ValueKind::Number
                } else {
                    ValueKind::Boolean
                };
                let range = match (point.min, point.max) {
                    (Some(min), Some(max)) => Some(NumericRange { min, max }),
                    (Some(min), None) => Some(NumericRange { min, max: f64::MAX }),
                    (None, Some(max)) => Some(NumericRange { min: f64::MIN, max }),
                    (None, None) => None,
                };
                catalog.insert(
                    point.id,
                    PointBinding {
                        kind,
                        unit: point.unit,
                        writable: point.writable,
                        range,
                    },
                );
            }
        }
        Ok(catalog)
    }

    pub(crate) fn live_catalog_digest_impl(&self) -> Result<String, ServiceError> {
        Ok(self.live_catalog_impl()?.digest())
    }
}
