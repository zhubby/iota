//! Backend-neutral site-scoped fleet operations.

use super::SiteService;
use iota_storage::PostgresSiteStoreHandle;
use iota_storage::fleet::{Certificate, DeviceAction, Management, Package};
use iota_storage::{SiteStore, StorageError};
use serde_json::Value;

/// Site-scoped Linux enrollment and signed release operations.
///
/// The wrapper exposes domain values and caller-supplied time. Database
/// connections and SQL transaction types remain inside the storage adapter.
pub struct Fleet<'a> {
    store: &'a mut PostgresSiteStoreHandle,
    site: &'a str,
}

impl<'a> Fleet<'a> {
    pub(crate) fn new(store: &'a mut PostgresSiteStoreHandle, site: &'a str) -> Self {
        Self { store, site }
    }

    /// Reads the current inventory and rollout projection.
    pub fn view(&mut self) -> Result<Value, StorageError> {
        self.store.fleet_view(self.site)
    }

    /// Applies an administrator fleet operation atomically.
    pub fn manage(
        &mut self,
        operation: &Management,
        token_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<Value, StorageError> {
        self.store
            .fleet_manage(self.site, operation, token_hash, now_ms)
    }

    /// Persists a release after signature verification by the caller.
    pub fn store_verified(&mut self, package: &Package, now_ms: u64) -> Result<(), StorageError> {
        self.store.fleet_store_verified(self.site, package, now_ms)
    }

    /// Checks an activation code without consuming it.
    pub fn can_activate(
        &mut self,
        device_id: &str,
        token_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), StorageError> {
        self.store
            .fleet_can_activate(self.site, device_id, token_hash, now_ms)
    }

    /// Consumes an activation code and stores the issued certificate.
    pub fn activate(
        &mut self,
        device_id: &str,
        token_hash: &[u8; 32],
        certificate: &Certificate,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        self.store
            .fleet_activate(self.site, device_id, token_hash, certificate, now_ms)
    }

    /// Returns a pinned public key for a fresh device sequence number.
    pub fn verification_key(
        &mut self,
        device_id: &str,
        serial: &str,
        sequence: u64,
        now_ms: u64,
    ) -> Result<String, StorageError> {
        self.store
            .fleet_verification_key(self.site, device_id, serial, sequence, now_ms)
    }

    /// Applies a signed device-side action atomically.
    pub fn device_action(
        &mut self,
        device_id: &str,
        serial: &str,
        sequence: u64,
        action: &DeviceAction,
        certificate: Option<&Certificate>,
        now_ms: u64,
    ) -> Result<Value, StorageError> {
        self.store.fleet_device_action(
            self.site,
            device_id,
            serial,
            sequence,
            action,
            certificate,
            now_ms,
        )
    }
}

impl SiteService {
    /// Binds registry and release operations to this site's namespace.
    pub fn fleet(&mut self) -> Fleet<'_> {
        Fleet::new(&mut self.store, &self.site_id)
    }
}
