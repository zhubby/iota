//! Historical reads never enter the live scheduler.
use super::{ServiceError, SiteService};
use iota_storage::SiteStore;
use iota_storage::telemetry::{History, HistoryQuery};
impl SiteService {
    /// Query accepted samples in a half-open receipt-time interval.
    pub fn history(
        &self,
        device_id: &str,
        point: &str,
        from_ms: u64,
        to_ms: u64,
        buckets: u32,
    ) -> Result<History, ServiceError> {
        Ok(self.store.history(HistoryQuery {
            site: &self.site_id,
            device: device_id,
            point,
            from: from_ms,
            to: to_ms,
            buckets,
        })?)
    }
}

use iota_storage::StorageError;
use iota_storage::monitoring::{Condition, MetricDelivery, MetricRule};

impl SiteService {
    /// Reject unknown live targets before recording policy changes.
    pub fn save_metric_rule(
        &mut self,
        rule: MetricRule,
        now: u64,
    ) -> Result<MetricRule, ServiceError> {
        if rule.enabled
            && !self.snapshot(None).devices.iter().any(|d| {
                d.device_id == rule.device_id
                    && (rule.condition == Condition::Offline || d.points.contains(&rule.point))
            })
        {
            return Err(StorageError::InvalidTelemetry.into());
        }
        Ok(self.store.save_metric_rule(&self.site_id, rule, now)?)
    }
    /// Read current policies and the latest events in an interval.
    pub fn monitoring(
        &self,
        from: u64,
        to: u64,
        device: Option<&str>,
    ) -> Result<serde_json::Value, ServiceError> {
        Ok(self.store.monitoring(&self.site_id, from, to, device)?)
    }
    /// Configure the opaque notification destination before starting transports.
    pub fn bind_metric_destination(&mut self, key: Option<String>) {
        self.store.bind_metric_destination(key)
    }
    /// Advance timers and claim a due delivery without performing network I/O.
    pub fn poll_metrics(&mut self, now: u64) -> Result<Option<MetricDelivery>, ServiceError> {
        self.store.tick_metric_rules(&self.site_id, now)?;
        Ok(self.store.claim_metric(&self.site_id, now)?)
    }
    /// Commit a delivery result after the adapter has released the site mutex.
    pub fn finish_metric(
        &mut self,
        job: &MetricDelivery,
        ok: bool,
        now: u64,
    ) -> Result<(), ServiceError> {
        Ok(self.store.finish_metric(&self.site_id, job, ok, now)?)
    }
}
