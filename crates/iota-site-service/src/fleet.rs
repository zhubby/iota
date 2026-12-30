//! Bind registry and release operations to this site's namespace.
use super::SiteService;
use iota_storage::fleet::Fleet;

impl SiteService {
    /// Scoped access to persistent device identities and signed releases.
    pub fn fleet(&mut self) -> Fleet<'_> {
        self.store.fleet(&self.site_id)
    }
}
