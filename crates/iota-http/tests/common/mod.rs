//! Keep the isolated schema alive while HTTP routers and workers reconnect to it.
#[path = "../../../iota-storage/tests/common/mod.rs"]
mod database;

pub use database::TestDb;
use iota_site_service::SiteService;

impl TestDb {
    pub fn service(&self) -> SiteService {
        SiteService::open_timescaledb(&self.url, "lab").expect("open test site")
    }
}
