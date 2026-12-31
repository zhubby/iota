//! Local application assembly for one IoTA site.
//!
//! `SiteService` wires the pure site projection to a durable storage adapter. It is a
//! synchronous, transport-neutral boundary for a future HTTP or MQTT process.
//! No method here opens a socket or sends a device command.

use std::collections::BTreeMap;

use iota_assistant::{
    ApprovalRecord, ApprovalValidationError, FlowDraft, flow_digest, validate_approval,
    validate_flow_draft,
};
use iota_flow_graph::PointCatalog;

mod catalog;
pub mod configuration;
mod fleet;
mod review;
mod telemetry;
pub use catalog::*;
use iota_site::{PersistedSite, SiteError, SiteEvent, SiteHub, SiteSnapshot};
use iota_storage::{
    AccountRecord, ActiveFlowRecord, AlertAuditEntry, AlertAuditPage, AlertChange,
    AlertOverviewPage, AlertStatus, ApprovalAuditEntry, AssignmentChange, AssignmentEntry,
    AssignmentPage, AuthAlert, AuthPolicy, DeadLetterPage, DraftDiscardAuditEntry, DraftRecord,
    DutySchedule, DutyScheduleChange, DutyScheduleEntry, DutySchedulePage, FlowCursor,
    FlowRunRecord, HandoverPage, HealthAlertCursor, HealthAlertPage, HealthAlertQuery,
    IncidentPage, IncidentQuery, IncidentSeverity, IncidentStats, LiveFlow, NotificationRetry,
    OperationPage, OperationStart, OutboxItem, OutboxState, PersonalNotification,
    PersonalNotificationPage, PolicyAuditPage, PostgresSiteStore, PostgresSiteStoreHandle,
    ReviewGuard, SecurityStatus, SessionInfo, SiteHealthAlert, SiteStore, StorageError,
    TimescaleDbConfig, TimescaleDbStore,
};
pub use review::*;
use thiserror::Error;

/// Errors returned by the local site application service.
#[derive(Debug, Error)]
pub enum ServiceError {
    /// The storage adapter failed.
    #[error("storage failed: {0}")]
    Storage(#[from] StorageError),
    /// A site identifier is required to keep the storage boundary explicit.
    #[error("site id must not be empty")]
    EmptySite,
    /// A claimed command changed state before this worker could record its outcome.
    #[error("dispatch outcome could not be recorded for command {0}")]
    DispatchOutcomeNotRecorded(String),
    /// The draft or approval failed the pure publish-boundary validation.
    #[error("approval validation failed: {0}")]
    ApprovalValidation(#[from] ApprovalValidationError),
}

/// The result of a successful software-only flow publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishResult {
    /// Stable flow identity.
    pub flow_id: String,
    /// Newly active revision.
    pub revision: u64,
    /// Approval consumed by the transaction.
    pub approval_id: String,
}

/// The outcome of handing one claimed command to an outer transport adapter.
///
/// `Sent` means that the transport accepted the handoff. It does not mean that
/// the device applied the command. Device application is established later by
/// the protocol acknowledgement and read-back evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchOutcome {
    /// The transport accepted the payload.
    Sent,
    /// The worker cannot determine whether the transport accepted the payload.
    Uncertain,
    /// The transport rejected the handoff before device application.
    Failed,
}

impl DispatchOutcome {
    fn outbox_state(self) -> OutboxState {
        match self {
            Self::Sent => OutboxState::Sent,
            Self::Uncertain => OutboxState::Uncertain,
            Self::Failed => OutboxState::Failed,
        }
    }
}

/// One command's durable transport handoff result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DispatchRecord {
    /// Stable command identity.
    pub command_id: String,
    /// Outcome recorded in the outbox.
    pub outcome: DispatchOutcome,
}

/// Summary returned after one bounded dispatch pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DispatchReport {
    /// Commands expired before the claim phase.
    pub expired: u64,
    /// Number of commands claimed for this pass.
    pub claimed: u64,
    /// Outcomes recorded for every claimed command.
    pub records: Vec<DispatchRecord>,
}

/// One local credential replacement, bound to an existing administrator revision.
/// Recovery never initializes a database or replays the site's device events.
pub struct AdminRecovery {
    store: PostgresSiteStore,
    site: String,
    actor: String,
    revision: u64,
}

impl AdminRecovery {
    /// Check the target before the caller creates a private credential file.
    pub fn prepare(
        config: &TimescaleDbConfig,
        site: &str,
        actor: &str,
    ) -> Result<Self, StorageError> {
        let connection = TimescaleDbStore::connect_existing(config)?;
        let mut store = PostgresSiteStore::from_client(connection.into_client());
        let admin = store
            .account(site, actor)?
            .filter(|account| account.enabled && account.roles.iter().any(|role| role == "admin"))
            .ok_or(StorageError::AccountConflict)?;
        Ok(Self {
            store,
            site: site.to_owned(),
            actor: admin.actor_id,
            revision: admin.revision,
        })
    }

    /// Recheck the administrator and commit the new verifier and audit together.
    pub fn commit(mut self, digest: [u8; 32], end: u64, now: u64) -> Result<(), StorageError> {
        self.store
            .recover_admin(&self.site, &self.actor, self.revision, digest, end, now)
    }
}

/// One site's projection, durable event store and transport-neutral outbox.
pub struct SiteService {
    site_id: String,
    store: PostgresSiteStoreHandle,
    hub: SiteHub,
    agent_channel: configuration::AgentChannel,
}

impl std::fmt::Debug for SiteService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SiteService")
            .field("site_id", &self.site_id)
            .field("store", &self.store)
            .field("hub", &self.hub)
            .finish()
    }
}

impl SiteService {
    /// Opens a PostgreSQL/TimescaleDB site database and restores its event projection.
    pub fn open_timescaledb(
        url: impl Into<String>,
        site_id: impl Into<String>,
    ) -> Result<Self, ServiceError> {
        let config = TimescaleDbConfig::new(url.into()).map_err(StorageError::from)?;
        let store = PostgresSiteStoreHandle::connect(&config)?;
        let site_id = site_id.into();
        if site_id.is_empty() {
            return Err(ServiceError::EmptySite);
        }
        let hub = store.load(&site_id)?;
        Ok(Self {
            site_id,
            store,
            hub,
            agent_channel: configuration::AgentChannel::default(),
        })
    }

    /// Returns the site identity bound to this service instance.
    #[must_use]
    pub fn site_id(&self) -> &str {
        &self.site_id
    }

    /// Checks the active database session without reconnecting or initializing a schema.
    pub fn check_database_ready(&self) -> Result<(), ServiceError> {
        Ok(self.store.check_ready()?)
    }

    /// Checks whether this site has initialized online account management.
    pub fn has_accounts(&self) -> Result<bool, ServiceError> {
        Ok(self.store.has_accounts(&self.site_id)?)
    }

    /// Reads one account's current revision, including a disabled identity.
    pub fn account(&self, actor_id: &str) -> Result<Option<AccountRecord>, ServiceError> {
        Ok(self.store.account(&self.site_id, actor_id)?)
    }

    /// Resolves only an enabled account's current credential digest.
    pub fn account_by_token(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<AccountRecord>, ServiceError> {
        Ok(self.store.account_by_token(&self.site_id, digest)?)
    }

    /// Reads the latest committed account revisions for this site, including disabled accounts.
    pub fn accounts(&self) -> Result<Vec<AccountRecord>, ServiceError> {
        Ok(self.store.accounts(&self.site_id)?)
    }

    /// Imports initial account revisions exactly once per site.
    pub fn initialize_accounts(&mut self, records: &[AccountRecord]) -> Result<(), ServiceError> {
        Ok(self.store.initialize_accounts(&self.site_id, records)?)
    }

    /// Appends a new account revision only while the operator's admin grant is current.
    pub fn change_account(
        &mut self,
        record: &AccountRecord,
        operator: &str,
        operator_revision: u64,
        action: &str,
        now_ms: u64,
    ) -> Result<(), ServiceError> {
        Ok(self.store.change_account(
            &self.site_id,
            record,
            operator,
            operator_revision,
            action,
            now_ms,
        )?)
    }

    /// Sets deadlines on tokens imported from schema 10, once per site.
    pub fn ensure_token_expiry(&mut self, end: u64) -> Result<(), ServiceError> {
        Ok(self.store.ensure_token_expiry(&self.site_id, end)?)
    }

    /// Exchange an active personal token for a shorter session.
    pub fn create_session(
        &mut self,
        actor: &str,
        parent: &[u8; 32],
        digest: &[u8; 32],
        now: u64,
        end: u64,
    ) -> Result<SessionInfo, ServiceError> {
        Ok(self
            .store
            .create_session(&self.site_id, actor, parent, digest, now, end)?)
    }

    /// Look up a live session with current grants.
    pub fn session_by_token(
        &self,
        digest: &[u8; 32],
        now: u64,
    ) -> Result<Option<(SessionInfo, AccountRecord)>, ServiceError> {
        Ok(self.store.session_by_token(&self.site_id, digest, now)?)
    }

    /// Query sessions on this site, optionally scoped to one user.
    pub fn sessions(
        &self,
        owner: Option<&str>,
        now: u64,
    ) -> Result<Vec<SessionInfo>, ServiceError> {
        Ok(self.store.sessions(&self.site_id, owner, now)?)
    }

    /// Revoke one active session within the supplied scope.
    pub fn revoke_session(
        &mut self,
        id: u64,
        owner: Option<&str>,
        now: u64,
    ) -> Result<bool, ServiceError> {
        Ok(self.store.revoke_session(&self.site_id, id, owner, now)?)
    }

    /// Seconds before another authentication attempt is allowed for this peer.
    pub fn auth_retry_after(
        &self,
        peer: Option<std::net::IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<Option<u64>, ServiceError> {
        Ok(self
            .store
            .auth_retry_after(&self.site_id, peer, now, policy)?)
    }

    /// Count a failed authentication by resolved source and update the site history.
    pub fn record_peer_failure(
        &mut self,
        peer: Option<std::net::IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<(), ServiceError> {
        Ok(self
            .store
            .record_peer_failure(&self.site_id, peer, now, policy)?)
    }

    /// Count a failed authentication without retaining request data.
    pub fn record_auth_failure(&mut self, now: u64) -> Result<(), ServiceError> {
        Ok(self.store.record_auth_failure(&self.site_id, now)?)
    }

    /// Count a failure and optionally enqueue a notification at threshold.
    pub fn record_peer_failure_with_notification(
        &mut self,
        peer: Option<std::net::IpAddr>,
        now: u64,
        policy: AuthPolicy,
        destination: Option<&str>,
    ) -> Result<(), ServiceError> {
        Ok(self.store.record_peer_failure_with_notification(
            &self.site_id,
            peer,
            now,
            policy,
            destination,
        )?)
    }

    /// Read the most recent bursts of authentication failures.
    pub fn auth_alerts(&self) -> Result<Vec<AuthAlert>, ServiceError> {
        Ok(self.store.auth_alerts(&self.site_id)?)
    }

    /// Summarize delivery and archival state for the current site's destination.
    pub fn security_status(
        &self,
        destination: Option<&str>,
        now_ms: u64,
    ) -> Result<SecurityStatus, ServiceError> {
        Ok(self
            .store
            .security_status(&self.site_id, destination, now_ms)?)
    }

    /// List held notifications, matching against the trusted policy destination.
    pub fn notification_dead_letters(
        &self,
        destination: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<DeadLetterPage, ServiceError> {
        Ok(self
            .store
            .notification_dead_letters(&self.site_id, destination, before_id, limit)?)
    }

    /// Release a single exhausted round to its original endpoint.
    pub fn retry_notification(
        &mut self,
        id: u64,
        destination: Option<&str>,
        request_id: &str,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<NotificationRetry, ServiceError> {
        Ok(self.store.retry_notification(
            &self.site_id,
            id,
            destination,
            request_id,
            actor_id,
            now_ms,
        )?)
    }

    /// Claims one authentication or escalation notification for delivery.
    pub fn claim_auth_notification(
        &mut self,
        destination: &str,
        now_ms: u64,
        max_attempts: u64,
    ) -> Result<Option<iota_storage::AuthNotification>, ServiceError> {
        Ok(self.store.claim_auth_notification_with_limit(
            &self.site_id,
            destination,
            now_ms,
            max_attempts,
        )?)
    }

    /// Settles a previously claimed notification.
    pub fn finish_auth_notification(
        &mut self,
        job: iota_storage::AuthNotification,
        delivered: bool,
    ) -> Result<(), ServiceError> {
        Ok(self.store.finish_auth_notification(job, delivered)?)
    }

    /// Runs the independent security deadline maintenance pass.
    pub fn maintain_security_deadlines(&mut self, now_ms: u64) -> Result<(), ServiceError> {
        self.store
            .expire_notification_leases(&self.site_id, now_ms)?;
        self.store
            .escalate_security_incidents(&self.site_id, now_ms)?;
        self.store.rotate_duty(&self.site_id, now_ms)?;
        Ok(())
    }

    /// Records an archive attempt without opening a database-specific handle.
    pub fn record_archive_result(
        &mut self,
        now_ms: u64,
        success: bool,
    ) -> Result<(), ServiceError> {
        Ok(self
            .store
            .record_archive_result(&self.site_id, now_ms, success)?)
    }

    /// Commits one policy audit decision through the active storage backend.
    pub fn record_policy_with_destination(
        &mut self,
        now_ms: u64,
        revision: u64,
        decision: Result<
            (
                &iota_storage::PolicySummary,
                &iota_storage::PolicyFingerprints,
            ),
            iota_storage::PolicyRejection,
        >,
        destination: Option<&str>,
    ) -> Result<u64, ServiceError> {
        Ok(self.store.record_policy_with_destination(
            &self.site_id,
            now_ms,
            revision,
            decision,
            destination,
        )?)
    }

    /// Page through this site's redacted security policy decisions.
    pub fn policy_audit(
        &self,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<PolicyAuditPage, ServiceError> {
        Ok(self.store.policy_audit(&self.site_id, before_id, limit)?)
    }

    /// Query site-local security incidents, optionally by handling state.
    pub fn security_incidents(
        &self,
        status: Option<AlertStatus>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, ServiceError> {
        Ok(self
            .store
            .security_incidents(&self.site_id, status, before_id, limit)?)
    }

    /// Filter security events by urgency and missed deadlines before pagination.
    pub fn security_incidents_filtered(
        &self,
        status: Option<AlertStatus>,
        severity: Option<IncidentSeverity>,
        escalated: Option<bool>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, ServiceError> {
        Ok(self.store.security_incidents_filtered(
            &self.site_id,
            status,
            severity,
            escalated,
            before_id,
            limit,
        )?)
    }

    /// Apply assignment, handling and severity filters in a single site snapshot.
    pub fn query_incidents(&self, query: IncidentQuery<'_>) -> Result<IncidentPage, ServiceError> {
        Ok(self.store.query_incidents(&self.site_id, query)?)
    }

    /// List identifiers of current site members eligible for incident duty.
    pub fn on_call_actors(&self, now_ms: u64) -> Result<Vec<String>, ServiceError> {
        Ok(self.store.on_call_actors(&self.site_id, now_ms)?)
    }

    /// Return the latest site schedule and the shifts effective at caller time.
    pub fn duty_schedule(&self, now_ms: u64) -> Result<DutySchedule, ServiceError> {
        Ok(self.store.duty_schedule(&self.site_id, now_ms)?)
    }

    /// Publish one revision under the authenticated administrator's identity.
    pub fn set_duty_schedule(
        &mut self,
        change: &DutyScheduleChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<DutyScheduleEntry, ServiceError> {
        Ok(self
            .store
            .set_duty_schedule(&self.site_id, change, actor_id, actor_revision, now_ms)?)
    }

    /// List site schedule revisions from newest to oldest.
    pub fn duty_schedule_history(
        &self,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<DutySchedulePage, ServiceError> {
        Ok(self
            .store
            .duty_schedule_history(&self.site_id, before_revision, limit)?)
    }

    /// List human and automated handovers across this site's incidents.
    pub fn duty_handovers(
        &self,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<HandoverPage, ServiceError> {
        Ok(self.store.duty_handovers(&self.site_id, before_id, limit)?)
    }

    /// Read the authenticated handler's site-local inbox and unread count.
    pub fn personal_notifications(
        &self,
        actor_id: &str,
        unread: bool,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<PersonalNotificationPage, ServiceError> {
        Ok(self
            .store
            .personal_notifications(&self.site_id, actor_id, unread, before_id, limit)?)
    }

    /// Record the first read time of the current handler's own message.
    pub fn read_personal_notification(
        &mut self,
        actor_id: &str,
        id: u64,
        now_ms: u64,
    ) -> Result<PersonalNotification, ServiceError> {
        Ok(self
            .store
            .read_personal_notification(&self.site_id, actor_id, id, now_ms)?)
    }

    /// Record an assignment under the authenticated operator's account revision.
    pub fn assign_security_incident(
        &mut self,
        id: u64,
        change: &AssignmentChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<AssignmentEntry, ServiceError> {
        Ok(self.store.assign_security_incident(
            &self.site_id,
            id,
            change,
            actor_id,
            actor_revision,
            now_ms,
        )?)
    }

    /// Read assignment history in descending revision order.
    pub fn incident_assignments(
        &self,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AssignmentPage, ServiceError> {
        Ok(self
            .store
            .incident_assignments(&self.site_id, id, before_revision, limit)?)
    }

    /// Summarize incidents opened in the requested half-open time interval.
    pub fn incident_stats(
        &self,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<IncidentStats, ServiceError> {
        Ok(self
            .store
            .incident_stats(&self.site_id, from_ms, to_ms, now_ms)?)
    }

    /// Record one authenticated action on a security incident at this site.
    pub fn handle_security_incident(
        &mut self,
        id: u64,
        change: &AlertChange,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<AlertAuditEntry, ServiceError> {
        Ok(self
            .store
            .handle_security_incident(&self.site_id, id, change, actor_id, now_ms)?)
    }

    /// Read handling history without modifying the underlying security event.
    pub fn security_incident_audit(
        &self,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, ServiceError> {
        Ok(self
            .store
            .security_incident_audit(&self.site_id, id, before_revision, limit)?)
    }

    /// Records the authenticated actor before a site operation is attempted.
    pub fn begin_operation(&mut self, start: &OperationStart) -> Result<u64, ServiceError> {
        Ok(self.store.begin_operation(&self.site_id, start)?)
    }

    /// Appends a single outcome for an operation begun at this site.
    pub fn finish_operation(
        &mut self,
        id: u64,
        status_code: u16,
        target: Option<&str>,
    ) -> Result<(), ServiceError> {
        Ok(self
            .store
            .finish_operation(&self.site_id, id, status_code, target)?)
    }

    /// Lists this site's operation history, including attempts with no recorded result.
    pub fn operations(
        &self,
        actor_id: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<OperationPage, ServiceError> {
        Ok(self
            .store
            .operations(&self.site_id, actor_id, before_id, limit)?)
    }

    /// Ingests one already received protocol message and commits it durably.
    pub fn ingest(
        &mut self,
        received_at_ms: u64,
        topic: &str,
        payload: &[u8],
    ) -> Result<SiteEvent, ServiceError> {
        Ok(self
            .store
            .ingest(&self.site_id, &mut self.hub, received_at_ms, topic, payload)?)
    }

    /// Ingests a frame after a transport adapter has validated it.
    ///
    /// The frame remains transport-neutral and is committed through the same
    /// durable transaction as direct protocol input. The adapter's in-memory
    /// contract must run before this method, so a rejected frame never reaches
    /// the site store.
    pub fn ingest_adapter_frame(
        &mut self,
        frame: iota_device::AdapterFrame,
    ) -> Result<SiteEvent, ServiceError> {
        self.ingest(frame.received_at_ms, &frame.topic, &frame.payload)
    }

    /// Serializes validated input from concurrent live transport workers.
    ///
    /// Each adapter has already checked its own clock. Another worker can
    /// commit while this one waits for the site lock. In that case the site
    /// receives both events at the same logical time. Keep the original
    /// payload (including sampled_at_ms) and strict replay APIs unchanged.
    pub fn ingest_live_frame(
        &mut self,
        mut frame: iota_device::AdapterFrame,
    ) -> Result<SiteEvent, ServiceError> {
        if let Some(previous) = self.hub.events().last() {
            frame.received_at_ms = frame.received_at_ms.max(previous.received_at_ms);
        }
        self.ingest_adapter_frame(frame)
    }

    /// Persists a Linux Agent host-health event as a site-local alert.
    ///
    /// Host health is deliberately kept outside the device event log. It is
    /// useful for readiness and operator attention, while it cannot create a
    /// device command or change a flow's device permissions.
    pub fn record_linux_agent_health(
        &mut self,
        event: iota_device::LinuxAgentHealthEvent,
    ) -> Result<(), ServiceError> {
        self.record_linux_agent_health_at(event, None)
    }

    /// Include the live arrival time independently of the Agent occurrence time.
    pub fn record_linux_agent_health_at(
        &mut self,
        event: iota_device::LinuxAgentHealthEvent,
        received: Option<u64>,
    ) -> Result<(), ServiceError> {
        let code = match event.health {
            iota_device::LinuxAgentHealth::DiskLow => "disk_low",
            iota_device::LinuxAgentHealth::DiskRecovered => "disk_recovered",
            iota_device::LinuxAgentHealth::Degraded => "degraded",
        };
        self.store.append_health_alert_at(
            &SiteHealthAlert {
                site_id: self.site_id.clone(),
                agent_id: event.agent_id,
                code: code.to_owned(),
                occurred_at_ms: event.received_at_ms,
            },
            received,
        )?;
        Ok(())
    }

    /// Persists a transport lifecycle alert for the Linux Agent.
    ///
    /// These alerts cover startup, socket checks and IPC session changes.
    /// They remain outside the device event log
    /// and cannot authorize a device command.
    pub fn record_linux_agent_status(
        &mut self,
        agent_id: impl Into<String>,
        code: impl Into<String>,
        occurred_at_ms: u64,
    ) -> Result<(), ServiceError> {
        self.store.append_health_alert(&SiteHealthAlert {
            site_id: self.site_id.clone(),
            agent_id: agent_id.into(),
            code: code.into(),
            occurred_at_ms,
        })?;
        Ok(())
    }

    /// Returns durable Linux Agent host-health alerts in occurrence order.
    pub fn linux_agent_health(&self) -> Result<Vec<SiteHealthAlert>, ServiceError> {
        Ok(self.store.list_health_alerts(&self.site_id)?)
    }

    /// Queries recent health and connection alerts within this service's site.
    pub fn query_linux_agent_alerts(
        &self,
        query: &HealthAlertQuery,
    ) -> Result<HealthAlertPage, ServiceError> {
        Ok(self.store.query_health_alerts(&self.site_id, query)?)
    }

    /// Lists alerts and their latest human handling state in the same database snapshot.
    pub fn linux_agent_alert_overview(
        &self,
        query: &HealthAlertQuery,
        status: Option<AlertStatus>,
    ) -> Result<AlertOverviewPage, ServiceError> {
        Ok(self
            .store
            .query_alert_overview(&self.site_id, query, status)?)
    }

    fn alert_identity(&self, key: HealthAlertCursor) -> SiteHealthAlert {
        SiteHealthAlert {
            site_id: self.site_id.clone(),
            agent_id: key.agent_id,
            code: key.code,
            occurred_at_ms: key.occurred_at_ms,
        }
    }

    /// Appends a human action for an existing alert. This never acknowledges an IPC frame.
    pub fn handle_linux_agent_alert(
        &mut self,
        key: HealthAlertCursor,
        change: &AlertChange,
        actor_id: &str,
        recorded_at_ms: u64,
    ) -> Result<AlertAuditEntry, ServiceError> {
        let alert = self.alert_identity(key);
        Ok(self
            .store
            .record_alert_action(&alert, change, actor_id, recorded_at_ms)?)
    }

    /// Reads a bounded, newest-revision-first page for a single alert at this site.
    pub fn linux_agent_alert_audit(
        &self,
        key: HealthAlertCursor,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, ServiceError> {
        let alert = self.alert_identity(key);
        Ok(self.store.alert_audit(&alert, before_revision, limit)?)
    }

    /// Returns a read-only projection snapshot.
    #[must_use]
    pub fn snapshot(&self, now_ms: Option<u64>) -> SiteSnapshot {
        self.hub.snapshot_at(now_ms)
    }

    /// Returns the current confirmed point catalog assembled from accepted manifests.
    pub fn live_catalog(&self) -> Result<PointCatalog, ServiceError> {
        self.live_catalog_from_confirmed()
    }

    /// Returns the digest of the currently confirmed capability set.
    pub fn catalog_digest(&self) -> Result<String, ServiceError> {
        self.live_catalog_digest()
    }

    /// Revalidates a persisted draft, approval, catalog and input boundary in one
    /// transaction before making the release eligible for online execution.
    pub fn publish_reviewed(
        &mut self,
        approval_json: &str,
        catalog: &PointCatalog,
        now_ms: u64,
        policy: &str,
        actor_id: &str,
        catalog_digest: &str,
    ) -> Result<PublishResult, ServiceError> {
        let approval: ApprovalRecord = serde_json::from_str(approval_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        let draft = self.load_draft_for_service(&approval.draft_id)?;
        let registrations = self.registrations()?;
        let live_catalog = if registrations.is_empty() {
            None
        } else {
            Some(self.live_catalog()?)
        };
        let validation_catalog = live_catalog.as_ref().unwrap_or(catalog);
        let validated = validate_approval(
            &draft.draft_json,
            approval_json,
            validation_catalog,
            now_ms,
            policy,
        )?;
        let expected_catalog_digest = if registrations.is_empty() {
            catalog.digest()
        } else {
            self.catalog_digest()?
        };
        if catalog_digest != expected_catalog_digest {
            return Err(ServiceError::Storage(
                StorageError::PublishedRevisionConflict,
            ));
        }
        let flow_json = serde_json::to_string(
            &serde_json::from_str::<FlowDraft>(&draft.draft_json)
                .map_err(|error| ApprovalValidationError::Json(error.to_string()))?
                .flow,
        )
        .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        let approved_audit = self.matching_approval(&approval)?;
        let release = ActiveFlowRecord {
            site_id: self.site_id.clone(),
            flow_id: validated.flow_id.clone(),
            revision: validated.compiled.revision,
            draft_id: validated.draft_id.clone(),
            base_revision: approval.base_revision,
            flow_digest: validated.flow_digest.clone(),
            approval_id: validated.approval_id.clone(),
            flow_json,
            published_at_ms: now_ms,
            published_by: actor_id.to_owned(),
        };
        let published_audit = ApprovalAuditEntry {
            action: "published".into(),
            actor_id: actor_id.to_owned(),
            occurred_at_ms: now_ms,
            ..approved_audit.clone()
        };
        let confirmations = self.confirmed_devices()?;
        let guard = ReviewGuard {
            draft_json: &draft.draft_json,
            catalog_digest: &expected_catalog_digest,
            last_event_id: self.snapshot(None).last_event_id,
            confirmations,
            writes: &validated.compiled.write_points,
        };
        self.store
            .publish_guarded(&approved_audit, &release, &published_audit, Some(&guard))?;
        Ok(PublishResult {
            flow_id: release.flow_id,
            revision: release.revision,
            approval_id: release.approval_id,
        })
    }

    /// Returns the versioned event boundary currently committed for the site.
    pub fn persisted(&self) -> Result<PersistedSite, ServiceError> {
        Ok(self.store.persisted(&self.site_id)?)
    }

    /// Appends an immutable approval audit record for this site.
    pub fn append_approval_audit(
        &mut self,
        entry: &ApprovalAuditEntry,
    ) -> Result<(), ServiceError> {
        if entry.site_id != self.site_id {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        }
        Ok(self.store.append_approval_audit(entry)?)
    }

    /// Lists approval audit records for this site.
    pub fn list_approval_audit(&self) -> Result<Vec<ApprovalAuditEntry>, ServiceError> {
        Ok(self.store.list_approval_audit(&self.site_id)?)
    }

    /// Validates and persists an unpublished draft owned by one actor.
    pub fn save_draft(
        &mut self,
        draft_json: &str,
        catalog: &iota_flow_graph::PointCatalog,
        owner_id: &str,
        now_ms: u64,
    ) -> Result<DraftRecord, ServiceError> {
        let draft: FlowDraft = serde_json::from_str(draft_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        if draft.site_id != self.site_id || owner_id.is_empty() {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        }
        let candidate = DraftRecord {
            site_id: self.site_id.clone(),
            draft_id: draft.draft_id.clone(),
            flow_id: draft.flow_id.clone(),
            base_revision: draft.base_revision,
            draft_revision: draft.draft_revision,
            draft_json: draft_json.to_owned(),
            owner_id: owner_id.to_owned(),
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        if let Some(existing) = self
            .store
            .load_draft_for_site(&self.site_id, &candidate.draft_id)?
        {
            if existing.site_id == candidate.site_id
                && existing.draft_id == candidate.draft_id
                && existing.flow_id == candidate.flow_id
                && existing.base_revision == candidate.base_revision
                && existing.draft_revision == candidate.draft_revision
                && serde_json::from_str::<serde_json::Value>(&existing.draft_json).ok()
                    == serde_json::from_str::<serde_json::Value>(&candidate.draft_json).ok()
                && existing.owner_id == candidate.owner_id
            {
                return Ok(existing);
            }
        }
        validate_flow_draft(draft_json, catalog).map_err(ApprovalValidationError::Draft)?;
        self.store.save_draft(&candidate)?;
        Ok(candidate)
    }

    /// Loads one draft and requires its owner identity.
    pub fn load_draft(
        &self,
        draft_id: &str,
        owner_id: &str,
    ) -> Result<Option<DraftRecord>, ServiceError> {
        Ok(self.store.load_draft(&self.site_id, draft_id, owner_id)?)
    }

    /// Lists drafts owned by one actor.
    pub fn list_drafts(&self, owner_id: &str) -> Result<Vec<DraftRecord>, ServiceError> {
        Ok(self.store.list_drafts(&self.site_id, owner_id)?)
    }

    /// Discards an owned draft and records the software-only lifecycle event.
    pub fn discard_draft(
        &mut self,
        draft_id: &str,
        owner_id: &str,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<(), ServiceError> {
        self.store
            .discard_draft(&self.site_id, draft_id, owner_id, actor_id, now_ms)?;
        Ok(())
    }

    /// Reads the durable discard audit for a draft after a process restart.
    pub fn draft_discard_audit(
        &self,
        draft_id: &str,
    ) -> Result<Option<DraftDiscardAuditEntry>, ServiceError> {
        Ok(self.store.draft_discard_audit(&self.site_id, draft_id)?)
    }

    fn load_draft_for_service(&self, draft_id: &str) -> Result<DraftRecord, ServiceError> {
        self.store
            .load_draft_for_site(&self.site_id, draft_id)?
            .ok_or_else(|| ServiceError::Storage(StorageError::DraftNotFound(draft_id.to_owned())))
    }

    /// Loads a site-scoped draft for a server-side review operation.
    ///
    /// HTTP callers must perform their own actor authorization before using
    /// this method. It deliberately does not expose a cross-site lookup.
    pub fn load_draft_record(&self, draft_id: &str) -> Result<DraftRecord, ServiceError> {
        self.load_draft_for_service(draft_id)
    }

    /// Reconstructs the immutable approval envelope from its approved audit
    /// row. The publisher still performs a fresh validation and single-use
    /// transaction before activation.
    pub fn load_approval_record(&self, approval_id: &str) -> Result<ApprovalRecord, ServiceError> {
        let entry = self
            .store
            .list_approval_audit(&self.site_id)?
            .into_iter()
            .find(|entry| entry.approval_id == approval_id && entry.action == "approved")
            .ok_or_else(|| StorageError::ApprovalNotFound(approval_id.to_owned()))?;
        Ok(ApprovalRecord {
            schema_version: iota_assistant::APPROVAL_SCHEMA_VERSION,
            approval_id: entry.approval_id,
            site_id: entry.site_id,
            flow_id: entry.flow_id,
            base_revision: entry.base_revision,
            draft_id: entry.draft_id,
            draft_revision: entry.draft_revision,
            flow_revision: entry.flow_revision,
            flow_digest: entry.flow_digest,
            device_binding: entry.device_binding,
            simulation: iota_assistant::SimulationReference {
                input_set_id: entry.simulation_input_set_id,
                report_id: entry.simulation_report_id,
            },
            policy_version: entry.policy_version,
            approver_id: entry.approver_id,
            approved_at_ms: entry.occurred_at_ms,
            expires_at_ms: entry.expires_at_ms,
        })
    }

    /// Validates and records a human approval without publishing it.
    ///
    /// The resulting audit row is append-only. A later publish call must still
    /// revalidate the same draft, catalog, policy and time before consuming it.
    pub fn record_approval(
        &mut self,
        draft_json: &str,
        approval_json: &str,
        catalog: &PointCatalog,
        now_ms: u64,
        current_policy_version: &str,
        actor_id: &str,
    ) -> Result<String, ServiceError> {
        if actor_id.is_empty() {
            return Err(ServiceError::Storage(StorageError::EmptyApprovalIdentity));
        }
        let approval: ApprovalRecord = serde_json::from_str(approval_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        if approval.site_id != self.site_id {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        }
        let replay_draft: FlowDraft = serde_json::from_str(draft_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        let audit = approval_audit_from_record(&approval, actor_id);
        let approval_id = audit.approval_id.clone();
        if let Some(existing) = self
            .store
            .list_approval_audit(&self.site_id)?
            .into_iter()
            .find(|entry| entry.approval_id == audit.approval_id && entry.action == audit.action)
        {
            let same_draft = approval.site_id == replay_draft.site_id
                && approval.flow_id == replay_draft.flow_id
                && approval.draft_id == replay_draft.draft_id
                && approval.base_revision == replay_draft.base_revision
                && approval.draft_revision == replay_draft.draft_revision
                && approval.flow_revision == replay_draft.flow.revision
                && approval.simulation == replay_draft.simulation
                && approval.flow_digest
                    == flow_digest(&replay_draft.flow)
                        .map_err(ApprovalValidationError::FlowDigest)?;
            if existing == audit && same_draft {
                return Ok(approval_id);
            }
            return Err(ServiceError::Storage(StorageError::ApprovalAuditConflict(
                approval_id,
            )));
        }
        validate_approval(
            draft_json,
            approval_json,
            catalog,
            now_ms,
            current_policy_version,
        )?;
        self.store.append_approval_audit(&audit)?;
        Ok(approval_id)
    }

    /// Validates and records an approval against a persisted draft.
    pub fn record_saved_approval(
        &mut self,
        draft_id: &str,
        approval_json: &str,
        catalog: &iota_flow_graph::PointCatalog,
        now_ms: u64,
        current_policy_version: &str,
        actor_id: &str,
    ) -> Result<String, ServiceError> {
        let draft = self.load_draft_for_service(draft_id)?;
        let approval: ApprovalRecord = serde_json::from_str(approval_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        if approval.draft_id != draft_id || approval.approver_id != actor_id {
            return Err(ServiceError::Storage(StorageError::DraftOwnerMismatch));
        }
        self.record_approval(
            &draft.draft_json,
            approval_json,
            catalog,
            now_ms,
            current_policy_version,
            actor_id,
        )
    }

    // The approval ID alone does not bind a supplied envelope to the recorded
    // reviewer, policy, draft revision, report and expiry.
    fn matching_approval(
        &self,
        approval: &ApprovalRecord,
    ) -> Result<ApprovalAuditEntry, ServiceError> {
        let approved = self
            .store
            .list_approval_audit(&self.site_id)?
            .into_iter()
            .find(|entry| entry.approval_id == approval.approval_id && entry.action == "approved")
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::ApprovalNotFound(approval.approval_id.clone()))
            })?;
        if approval.schema_version != iota_assistant::APPROVAL_SCHEMA_VERSION
            || approval_audit_from_record(approval, &approved.actor_id) != approved
        {
            return Err(ServiceError::Storage(StorageError::InvalidApprovalAction));
        }
        Ok(approved)
    }

    /// Revokes an unused approval and appends a tamper-evident audit event.
    pub fn revoke_approval(
        &mut self,
        approval_json: &str,
        now_ms: u64,
        actor_id: &str,
    ) -> Result<(), ServiceError> {
        if actor_id.is_empty() {
            return Err(ServiceError::Storage(StorageError::EmptyApprovalIdentity));
        }
        let approval: ApprovalRecord = serde_json::from_str(approval_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        if approval.site_id != self.site_id {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        }
        let approved = self.matching_approval(&approval)?;
        let revoked = ApprovalAuditEntry {
            action: "revoked".into(),
            actor_id: actor_id.to_owned(),
            occurred_at_ms: now_ms,
            ..approved.clone()
        };
        self.store.revoke_approval(&approved, &revoked)?;
        Ok(())
    }

    /// Validates and atomically publishes a caller-supplied draft.
    ///
    /// The draft and approval are revalidated against the current point
    /// catalog, policy and time before entering storage. The storage layer
    /// then verifies the approval audit row, single-use consumption and active
    /// revision inside one transaction. This method does not claim an outbox
    /// item and cannot write to a device.
    pub fn publish_approved_flow(
        &mut self,
        draft_json: &str,
        approval_json: &str,
        catalog: &PointCatalog,
        now_ms: u64,
        current_policy_version: &str,
        actor_id: &str,
    ) -> Result<PublishResult, ServiceError> {
        let validated = validate_approval(
            draft_json,
            approval_json,
            catalog,
            now_ms,
            current_policy_version,
        )?;
        if actor_id.is_empty() {
            return Err(ServiceError::Storage(StorageError::EmptyApprovalIdentity));
        }
        let approval: ApprovalRecord = serde_json::from_str(approval_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        if approval.site_id != self.site_id {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        }
        let draft: FlowDraft = serde_json::from_str(draft_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        let flow_json = serde_json::to_string(&draft.flow)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        let approved_audit = self.matching_approval(&approval)?;
        let release = ActiveFlowRecord {
            site_id: self.site_id.clone(),
            flow_id: validated.flow_id.clone(),
            revision: validated.compiled.revision,
            draft_id: validated.draft_id.clone(),
            base_revision: approval.base_revision,
            flow_digest: validated.flow_digest.clone(),
            approval_id: validated.approval_id.clone(),
            flow_json,
            published_at_ms: now_ms,
            published_by: actor_id.to_owned(),
        };
        let published_audit = ApprovalAuditEntry {
            action: "published".into(),
            actor_id: actor_id.to_owned(),
            occurred_at_ms: now_ms,
            ..approved_audit.clone()
        };
        self.store
            .publish_approved_flow(&approved_audit, &release, &published_audit)?;
        Ok(PublishResult {
            flow_id: release.flow_id,
            revision: release.revision,
            approval_id: release.approval_id,
        })
    }

    /// Revalidates and publishes the persisted draft referenced by an approval.
    pub fn publish_saved_flow(
        &mut self,
        approval_json: &str,
        catalog: &PointCatalog,
        now_ms: u64,
        current_policy_version: &str,
        actor_id: &str,
    ) -> Result<PublishResult, ServiceError> {
        let approval: ApprovalRecord = serde_json::from_str(approval_json)
            .map_err(|error| ApprovalValidationError::Json(error.to_string()))?;
        let draft = self.load_draft_for_service(&approval.draft_id)?;
        self.publish_approved_flow(
            &draft.draft_json,
            approval_json,
            catalog,
            now_ms,
            current_policy_version,
            actor_id,
        )
    }

    /// Returns the current active flow release, if one has been published.
    pub fn active_flow(&self, flow_id: &str) -> Result<Option<ActiveFlowRecord>, ServiceError> {
        Ok(self.store.active_flow(&self.site_id, flow_id)?)
    }

    /// Lists independently activated, reviewed flows for this site.
    pub fn live_flows(&self) -> Result<Vec<LiveFlow>, ServiceError> {
        Ok(self.store.live_flows(&self.site_id)?)
    }

    /// Returns a historical release so an old run can continue reconciliation.
    pub fn released_flow(
        &self,
        flow_id: &str,
        revision: u64,
    ) -> Result<Option<ActiveFlowRecord>, ServiceError> {
        Ok(self.store.released_flow(&self.site_id, flow_id, revision)?)
    }

    /// Returns the device manifest revisions confirmed by the operator.
    pub fn confirmed_devices(&self) -> Result<BTreeMap<String, u64>, ServiceError> {
        Ok(self.store.confirmed_devices(&self.site_id)?)
    }

    /// Confirms the exact current manifest revision.
    pub fn confirm_device(
        &mut self,
        device_id: &str,
        revision: u64,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<(), ServiceError> {
        let Some(manifest) = self.hub.manifest(&self.site_id, device_id) else {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        };
        if manifest.revision != revision {
            return Err(ServiceError::Storage(
                StorageError::PublishedRevisionConflict,
            ));
        }
        let last_event_id = self.snapshot(None).last_event_id;
        self.store.confirm_device(
            &self.site_id,
            device_id,
            revision,
            actor_id,
            now_ms,
            last_event_id,
        )?;
        Ok(())
    }

    /// Pauses or resumes a reviewed flow at the current event boundary.
    pub fn set_flow_paused(
        &mut self,
        flow_id: &str,
        revision: u64,
        paused: bool,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<(), ServiceError> {
        self.store
            .set_flow_paused(&self.site_id, flow_id, revision, paused, actor_id, now_ms)?;
        Ok(())
    }

    /// Claims unexpired commands for an outer transport worker.
    pub fn claim_commands(
        &mut self,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<OutboxItem>, ServiceError> {
        Ok(self.store.claim_pending(&self.site_id, now_ms, limit)?)
    }

    /// Marks pending commands whose deadline has passed.
    pub fn expire_commands(&mut self, now_ms: u64) -> Result<u64, ServiceError> {
        Ok(self.store.expire_pending(&self.site_id, now_ms)?)
    }

    /// Converts transport claims left by a crashed process to uncertainty.
    pub fn recover_transport_claims(&mut self) -> Result<u64, ServiceError> {
        Ok(self.store.recover_dispatching(&self.site_id)?)
    }

    /// Records a transport handoff result. It never marks device application.
    pub fn finish_command(
        &mut self,
        command_id: &str,
        state: OutboxState,
    ) -> Result<bool, ServiceError> {
        Ok(self
            .store
            .finish_dispatch(&self.site_id, command_id, state)?)
    }

    /// Returns a claimed command to the pending queue after a temporary
    /// device-readiness failure.
    pub fn release_command(&mut self, command_id: &str) -> Result<bool, ServiceError> {
        Ok(self.store.release_dispatch(&self.site_id, command_id)?)
    }

    /// Expires and dispatches a bounded batch through an outer transport.
    ///
    /// The callback is the only transport-specific part of this method. It is
    /// called after a command has been durably claimed. This method performs no
    /// network or device I/O itself. Every callback outcome is persisted before
    /// the method returns. A crash between claiming and recording is recovered
    /// as `Uncertain` by [`Self::recover_transport_claims`].
    pub fn dispatch_pending<F>(
        &mut self,
        now_ms: u64,
        limit: u32,
        mut handoff: F,
    ) -> Result<DispatchReport, ServiceError>
    where
        F: FnMut(&OutboxItem) -> DispatchOutcome,
    {
        let expired = self.expire_commands(now_ms)?;
        let claimed = self.claim_commands(now_ms, limit)?;
        let mut records = Vec::with_capacity(claimed.len());
        for item in &claimed {
            let outcome = handoff(item);
            if !self.finish_command(&item.command_id, outcome.outbox_state())? {
                return Err(ServiceError::DispatchOutcomeNotRecorded(
                    item.command_id.clone(),
                ));
            }
            records.push(DispatchRecord {
                command_id: item.command_id.clone(),
                outcome,
            });
        }
        Ok(DispatchReport {
            expired,
            claimed: u64::try_from(claimed.len()).unwrap_or(u64::MAX),
            records,
        })
    }

    /// Returns the transport-neutral status of one committed command.
    ///
    /// The lookup is read-only and intentionally exposes the outbox handoff
    /// state. Device application still requires a protocol acknowledgement and
    /// read-back in the event projection.
    pub fn command(&self, command_id: &str) -> Result<Option<OutboxItem>, ServiceError> {
        Ok(self.store.outbox_item(&self.site_id, command_id)?)
    }

    /// Atomically commits scheduler-produced events, command outbox entries
    /// and a flow cursor, then refreshes the in-memory projection.
    ///
    /// The event list must already contain validated site events with the next
    /// site-local identifiers. The storage adapter validates the complete
    /// resulting projection before opening its storage transaction. No
    /// transport claim or device write occurs here.
    pub fn commit_flow_checkpoint(
        &mut self,
        cursor: &FlowCursor,
        events: &[SiteEvent],
    ) -> Result<(), ServiceError> {
        self.commit_flow_checkpoint_with_run(cursor, events, None)
    }

    /// Atomically commits scheduler events, outbox rows, cursor and an
    /// optional durable flow run projection.
    pub fn commit_flow_checkpoint_with_run(
        &mut self,
        cursor: &FlowCursor,
        events: &[SiteEvent],
        run: Option<&FlowRunRecord>,
    ) -> Result<(), ServiceError> {
        if cursor.site_id != self.site_id {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        }
        if let Some(run) = run {
            if run.site_id != self.site_id {
                return Err(ServiceError::Storage(StorageError::SiteMismatch));
            }
        }
        self.store
            .commit_flow_checkpoint_with_run(&self.site_id, cursor, events, run)?;
        self.hub = self.store.load(&self.site_id)?;
        Ok(())
    }

    /// Saves a monotonic flow run checkpoint.
    pub fn save_flow_cursor(&mut self, cursor: &FlowCursor) -> Result<(), ServiceError> {
        if cursor.site_id != self.site_id {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        }
        Ok(self.store.save_flow_cursor(cursor)?)
    }

    /// Loads a persisted flow run checkpoint.
    pub fn load_flow_cursor(
        &self,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowCursor>, ServiceError> {
        Ok(self
            .store
            .load_flow_cursor(&self.site_id, flow_id, revision, run_id)?)
    }

    /// Persists a deterministic online flow run projection.
    pub fn save_flow_run(&mut self, record: &FlowRunRecord) -> Result<(), ServiceError> {
        if record.site_id != self.site_id {
            return Err(ServiceError::Storage(StorageError::SiteMismatch));
        }
        Ok(self.store.save_flow_run(record)?)
    }

    /// Loads one persisted online flow run projection.
    pub fn load_flow_run(
        &self,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowRunRecord>, ServiceError> {
        Ok(self
            .store
            .load_flow_run(&self.site_id, flow_id, revision, run_id)?)
    }

    /// Lists persisted online flow runs for this site.
    pub fn list_flow_runs(&self) -> Result<Vec<FlowRunRecord>, ServiceError> {
        Ok(self.store.list_flow_runs(&self.site_id)?)
    }

    fn live_catalog_from_confirmed(&self) -> Result<PointCatalog, ServiceError> {
        self.live_catalog_impl()
    }

    fn live_catalog_digest(&self) -> Result<String, ServiceError> {
        self.live_catalog_digest_impl()
    }
}

fn approval_audit_from_record(record: &ApprovalRecord, actor_id: &str) -> ApprovalAuditEntry {
    ApprovalAuditEntry {
        site_id: record.site_id.clone(),
        approval_id: record.approval_id.clone(),
        action: "approved".into(),
        flow_id: record.flow_id.clone(),
        draft_id: record.draft_id.clone(),
        base_revision: record.base_revision,
        draft_revision: record.draft_revision,
        flow_revision: record.flow_revision,
        flow_digest: record.flow_digest.clone(),
        device_binding: record.device_binding.clone(),
        simulation_input_set_id: record.simulation.input_set_id.clone(),
        simulation_report_id: record.simulation.report_id.clone(),
        policy_version: record.policy_version.clone(),
        approver_id: record.approver_id.clone(),
        actor_id: actor_id.to_owned(),
        occurred_at_ms: record.approved_at_ms,
        expires_at_ms: record.expires_at_ms,
    }
}

impl From<SiteError> for ServiceError {
    fn from(error: SiteError) -> Self {
        Self::Storage(StorageError::Site(error))
    }
}
