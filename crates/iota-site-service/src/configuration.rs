//! One explicitly enabled Linux sampler per site. Live readiness is never
//! reconstructed from a historical PostgreSQL row after a restart.

use super::{ServiceError, SiteService, StorageError};
pub use iota_protocol::configuration::{AgentTarget, ConfigChange};
use iota_protocol::{
    Message,
    configuration::{ConfigReport, ConfigRequest},
};
use iota_storage::SiteStore;
use iota_storage::configuration::{AgentConfiguration, ConfigJob};

#[derive(Default)]
pub(super) struct AgentChannel {
    target: Option<AgentTarget>,
    live_boot: Option<u64>,
}

impl SiteService {
    /// Bind only when explicitly enabled in the trusted runtime configuration.
    pub fn bind_agent_configuration(
        &mut self,
        target: Option<AgentTarget>,
    ) -> Result<(), ServiceError> {
        if target
            .as_ref()
            .is_some_and(|t| t.site_id != self.site_id || !t.valid())
        {
            return Err(StorageError::InvalidAgentConfiguration.into());
        }
        self.agent_channel = AgentChannel {
            target,
            live_boot: None,
        };
        Ok(())
    }

    /// Reset availability immediately on transport loss or generation change.
    pub fn disconnect_agent_configuration(&mut self) {
        self.agent_channel.live_boot = None;
    }

    /// Return stale observations separately from current remote readiness.
    pub fn agent_configuration(&mut self, now: u64) -> Result<AgentConfiguration, ServiceError> {
        let Some(target) = &self.agent_channel.target else {
            return Ok(AgentConfiguration::default());
        };
        Ok(self
            .store
            .agent_configuration(target, self.agent_channel.live_boot, now)?)
    }

    /// Persist the caller's constrained action. No transport I/O under the service lock.
    pub fn request_agent_configuration(
        &mut self,
        actor: &str,
        change: &ConfigChange,
        now: u64,
    ) -> Result<ConfigJob, ServiceError> {
        let target = self
            .agent_channel
            .target
            .as_ref()
            .ok_or(StorageError::AgentConfigurationConflict)?;
        Ok(self.store.request_agent_configuration(
            target,
            actor,
            change,
            self.agent_channel.live_boot,
            now,
        )?)
    }

    /// Claim a due action only after a fresh report in the current MQTT generation.
    pub fn next_agent_configuration(
        &mut self,
        boot: u64,
        now: u64,
    ) -> Result<Option<ConfigRequest>, ServiceError> {
        let Some(target) = self
            .agent_channel
            .target
            .as_ref()
            .filter(|_| self.agent_channel.live_boot == Some(boot))
        else {
            return Ok(None);
        };
        Ok(self.store.next_agent_configuration(target, boot, now)?)
    }

    /// Validate MQTT payload, then require actual telemetry evidence before confirming an immediate sample.
    pub fn record_agent_configuration(
        &mut self,
        boot: u64,
        payload: &[u8],
        now: u64,
    ) -> Result<bool, ServiceError> {
        let Some(target) = &self.agent_channel.target else {
            return Ok(false);
        };
        let Some(report) = ConfigReport::decode(payload, target, boot) else {
            return Ok(false);
        };
        let sample_at = report.result.and_then(|r| r.sample_seq).and_then(|seq| {
            let topic = format!("iota/v1/{}/{}/report", target.site_id, target.device_id);
            self.hub.events().iter().rev().take(256).find_map(|event| {
                if event.topic != topic {
                    return None;
                }
                let Ok(Message::Report(sample)) = iota_protocol::decode(&topic, &event.payload)
                else {
                    return None;
                };
                (sample.boot_id == boot && sample.seq == seq).then_some(event.received_at_ms)
            })
        });
        let accepted = self
            .store
            .record_agent_configuration(&report, sample_at, now)?;
        if accepted {
            self.agent_channel.live_boot = Some(boot);
        }
        Ok(accepted)
    }
}
