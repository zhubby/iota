//! Backend-neutral durable storage contract used by the site service.

use super::configuration::{AgentConfiguration, ConfigJob};
use super::monitoring::{MetricDelivery, MetricRule};
use super::telemetry::{History, HistoryQuery};
use super::*;
use crate::fleet::{Certificate, DeviceAction, Management, Package};
use iota_protocol::configuration::{AgentTarget, ConfigChange, ConfigReport, ConfigRequest};
use serde_json::Value;
use std::net::IpAddr;
/// Durable storage contract used by the site application service.
///
/// Implementations own connection and transaction boundaries. Methods receive
/// validated domain values and caller-supplied time only. They do not perform
/// network, device, filesystem, or wall-clock I/O. Mutations commit their
/// complete logical change atomically before returning success.
#[expect(missing_docs)]
pub trait SiteStore: Send + std::fmt::Debug {
    fn load(&self, site_id: &str) -> Result<SiteHub, StorageError>;
    fn persisted(&self, site_id: &str) -> Result<PersistedSite, StorageError>;
    fn append_health_alert(&mut self, alert: &SiteHealthAlert) -> Result<(), StorageError>;
    fn append_health_alert_at(
        &mut self,
        alert: &SiteHealthAlert,
        received: Option<u64>,
    ) -> Result<(), StorageError>;
    fn list_health_alerts(&self, site_id: &str) -> Result<Vec<SiteHealthAlert>, StorageError>;
    fn save_draft(&mut self, draft: &DraftRecord) -> Result<(), StorageError>;
    fn load_draft(
        &self,
        site_id: &str,
        draft_id: &str,
        owner_id: &str,
    ) -> Result<Option<DraftRecord>, StorageError>;
    fn load_draft_for_site(
        &self,
        site_id: &str,
        draft_id: &str,
    ) -> Result<Option<DraftRecord>, StorageError>;
    fn list_drafts(&self, site_id: &str, owner_id: &str) -> Result<Vec<DraftRecord>, StorageError>;
    fn discard_draft(
        &mut self,
        site_id: &str,
        draft_id: &str,
        owner_id: &str,
        actor_id: &str,
        occurred_at_ms: u64,
    ) -> Result<(), StorageError>;
    fn draft_discard_audit(
        &self,
        site_id: &str,
        draft_id: &str,
    ) -> Result<Option<DraftDiscardAuditEntry>, StorageError>;
    fn append_approval_audit(&mut self, entry: &ApprovalAuditEntry) -> Result<(), StorageError>;
    fn list_approval_audit(&self, site_id: &str) -> Result<Vec<ApprovalAuditEntry>, StorageError>;
    fn publish_approved_flow(
        &mut self,
        approval: &ApprovalAuditEntry,
        release: &ActiveFlowRecord,
        published_audit: &ApprovalAuditEntry,
    ) -> Result<(), StorageError>;
    fn publish_guarded(
        &mut self,
        approval: &ApprovalAuditEntry,
        release: &ActiveFlowRecord,
        published_audit: &ApprovalAuditEntry,
        guard: Option<&ReviewGuard<'_>>,
    ) -> Result<(), StorageError>;
    fn revoke_approval(
        &mut self,
        approval: &ApprovalAuditEntry,
        revoked_audit: &ApprovalAuditEntry,
    ) -> Result<(), StorageError>;
    fn active_flow(
        &self,
        site_id: &str,
        flow_id: &str,
    ) -> Result<Option<ActiveFlowRecord>, StorageError>;
    fn ingest(
        &mut self,
        site_id: &str,
        hub: &mut SiteHub,
        received_at_ms: u64,
        topic: &str,
        payload: &[u8],
    ) -> Result<SiteEvent, StorageError>;
    fn replace(
        &mut self,
        site_id: &str,
        persisted: &PersistedSite,
    ) -> Result<SiteHub, StorageError>;
    fn claim_pending(
        &mut self,
        site_id: &str,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<OutboxItem>, StorageError>;
    fn expire_pending(&mut self, site_id: &str, now_ms: u64) -> Result<u64, StorageError>;
    fn recover_dispatching(&mut self, site_id: &str) -> Result<u64, StorageError>;
    fn finish_dispatch(
        &mut self,
        site_id: &str,
        command_id: &str,
        state: OutboxState,
    ) -> Result<bool, StorageError>;
    fn release_dispatch(&mut self, site_id: &str, command_id: &str) -> Result<bool, StorageError>;
    fn outbox_item(
        &self,
        site_id: &str,
        command_id: &str,
    ) -> Result<Option<OutboxItem>, StorageError>;
    fn save_flow_cursor(&mut self, cursor: &FlowCursor) -> Result<(), StorageError>;
    fn commit_flow_checkpoint_with_run(
        &mut self,
        site_id: &str,
        cursor: &FlowCursor,
        events: &[SiteEvent],
        run: Option<&FlowRunRecord>,
    ) -> Result<(), StorageError>;
    fn load_flow_cursor(
        &self,
        site_id: &str,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowCursor>, StorageError>;
    fn save_flow_run(&mut self, record: &FlowRunRecord) -> Result<(), StorageError>;
    fn load_flow_run(
        &self,
        site_id: &str,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowRunRecord>, StorageError>;
    fn list_flow_runs(&self, site_id: &str) -> Result<Vec<FlowRunRecord>, StorageError>;
    fn has_accounts(&self, site_id: &str) -> Result<bool, StorageError>;
    fn account(&self, site_id: &str, actor_id: &str)
    -> Result<Option<AccountRecord>, StorageError>;
    fn account_by_token(
        &self,
        site_id: &str,
        digest: &[u8; 32],
    ) -> Result<Option<AccountRecord>, StorageError>;
    fn accounts(&self, site_id: &str) -> Result<Vec<AccountRecord>, StorageError>;
    fn initialize_accounts(
        &mut self,
        site_id: &str,
        records: &[AccountRecord],
    ) -> Result<(), StorageError>;
    fn change_account(
        &mut self,
        site_id: &str,
        record: &AccountRecord,
        operator: &str,
        operator_revision: u64,
        action: &str,
        now_ms: u64,
    ) -> Result<(), StorageError>;
    fn ensure_token_expiry(&mut self, site: &str, end: u64) -> Result<(), StorageError>;
    fn record_alert_action(
        &mut self,
        alert: &SiteHealthAlert,
        change: &AlertChange,
        actor_id: &str,
        recorded_at_ms: u64,
    ) -> Result<AlertAuditEntry, StorageError>;
    fn alert_audit(
        &self,
        alert: &SiteHealthAlert,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, StorageError>;
    fn query_health_alerts(
        &self,
        site_id: &str,
        query: &HealthAlertQuery,
    ) -> Result<HealthAlertPage, StorageError>;
    fn query_alert_overview(
        &self,
        site_id: &str,
        query: &HealthAlertQuery,
        status: Option<AlertStatus>,
    ) -> Result<AlertOverviewPage, StorageError>;
    fn agent_configuration(
        &mut self,
        t: &AgentTarget,
        live: Option<u64>,
        now: u64,
    ) -> Result<AgentConfiguration, StorageError>;
    fn request_agent_configuration(
        &mut self,
        t: &AgentTarget,
        actor: &str,
        change: &ConfigChange,
        live: Option<u64>,
        now: u64,
    ) -> Result<ConfigJob, StorageError>;
    fn next_agent_configuration(
        &mut self,
        t: &AgentTarget,
        boot: u64,
        now: u64,
    ) -> Result<Option<ConfigRequest>, StorageError>;
    fn record_agent_configuration(
        &mut self,
        r: &ConfigReport,
        sample_received_at_ms: Option<u64>,
        now: u64,
    ) -> Result<bool, StorageError>;
    fn notification_dead_letters(
        &self,
        site: &str,
        destination: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<DeadLetterPage, StorageError>;
    fn retry_notification(
        &mut self,
        site: &str,
        id: u64,
        destination: Option<&str>,
        request_id: &str,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<NotificationRetry, StorageError>;
    fn claim_auth_notification_with_limit(
        &mut self,
        site: &str,
        destination: &str,
        now_ms: u64,
        max_attempts: u64,
    ) -> Result<Option<AuthNotification>, StorageError>;
    fn finish_auth_notification(
        &mut self,
        job: AuthNotification,
        delivered: bool,
    ) -> Result<(), StorageError>;
    fn expire_notification_leases(&mut self, site: &str, now_ms: u64) -> Result<u64, StorageError>;
    fn escalate_security_incidents(&mut self, site: &str, now_ms: u64)
    -> Result<u64, StorageError>;
    fn rotate_duty(&mut self, site: &str, now_ms: u64) -> Result<u64, StorageError>;
    fn record_archive_result(
        &mut self,
        site: &str,
        now_ms: u64,
        success: bool,
    ) -> Result<(), StorageError>;
    fn record_policy_with_destination(
        &mut self,
        site: &str,
        now_ms: u64,
        revision: u64,
        decision: Result<(&PolicySummary, &PolicyFingerprints), PolicyRejection>,
        destination: Option<&str>,
    ) -> Result<u64, StorageError>;
    fn on_call_actors(&self, site: &str, now_ms: u64) -> Result<Vec<String>, StorageError>;
    fn assign_security_incident(
        &mut self,
        site: &str,
        id: u64,
        change: &AssignmentChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<AssignmentEntry, StorageError>;
    fn incident_assignments(
        &self,
        site: &str,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AssignmentPage, StorageError>;
    fn incident_stats(
        &self,
        site: &str,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<IncidentStats, StorageError>;
    fn duty_handovers(
        &self,
        site: &str,
        before: Option<u64>,
        limit: u16,
    ) -> Result<HandoverPage, StorageError>;
    fn personal_notifications(
        &self,
        site: &str,
        actor: &str,
        unread: bool,
        before: Option<u64>,
        limit: u16,
    ) -> Result<PersonalNotificationPage, StorageError>;
    fn read_personal_notification(
        &mut self,
        site: &str,
        actor: &str,
        id: u64,
        now_ms: u64,
    ) -> Result<PersonalNotification, StorageError>;
    fn security_incidents(
        &self,
        site: &str,
        status: Option<AlertStatus>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, StorageError>;
    fn security_incidents_filtered(
        &self,
        site: &str,
        status: Option<AlertStatus>,
        severity: Option<IncidentSeverity>,
        escalated: Option<bool>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, StorageError>;
    fn query_incidents(
        &self,
        site: &str,
        query: IncidentQuery<'_>,
    ) -> Result<IncidentPage, StorageError>;
    fn handle_security_incident(
        &mut self,
        site: &str,
        id: u64,
        change: &AlertChange,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<AlertAuditEntry, StorageError>;
    fn security_incident_audit(
        &self,
        site: &str,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, StorageError>;
    fn confirmed_devices(&self, site: &str) -> Result<BTreeMap<String, u64>, StorageError>;
    fn confirm_device(
        &mut self,
        site: &str,
        device: &str,
        revision: u64,
        actor: &str,
        now: u64,
        last: u64,
    ) -> Result<(), StorageError>;
    fn set_flow_paused(
        &mut self,
        site: &str,
        flow: &str,
        revision: u64,
        paused: bool,
        actor: &str,
        now: u64,
    ) -> Result<(), StorageError>;
    fn live_flows(&self, site: &str) -> Result<Vec<LiveFlow>, StorageError>;
    fn released_flow(
        &self,
        site: &str,
        flow: &str,
        revision: u64,
    ) -> Result<Option<ActiveFlowRecord>, StorageError>;
    fn bind_metric_destination(&mut self, key: Option<String>);
    fn save_metric_rule(
        &mut self,
        site: &str,
        rule: MetricRule,
        now: u64,
    ) -> Result<MetricRule, StorageError>;
    fn tick_metric_rules(&mut self, site: &str, now: u64) -> Result<(), StorageError>;
    fn monitoring(
        &self,
        site: &str,
        from: u64,
        to: u64,
        device: Option<&str>,
    ) -> Result<Value, StorageError>;
    fn claim_metric(
        &mut self,
        site: &str,
        now: u64,
    ) -> Result<Option<MetricDelivery>, StorageError>;
    fn finish_metric(
        &mut self,
        site: &str,
        job: &MetricDelivery,
        ok: bool,
        now: u64,
    ) -> Result<(), StorageError>;
    fn begin_operation(
        &mut self,
        site_id: &str,
        start: &OperationStart,
    ) -> Result<u64, StorageError>;
    fn finish_operation(
        &mut self,
        site_id: &str,
        id: u64,
        status_code: u16,
        target: Option<&str>,
    ) -> Result<(), StorageError>;
    fn operations(
        &self,
        site_id: &str,
        actor_id: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<OperationPage, StorageError>;
    fn duty_schedule(&self, site: &str, now_ms: u64) -> Result<DutySchedule, StorageError>;
    fn set_duty_schedule(
        &mut self,
        site: &str,
        change: &DutyScheduleChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<DutyScheduleEntry, StorageError>;
    fn duty_schedule_history(
        &self,
        site: &str,
        before: Option<u64>,
        limit: u16,
    ) -> Result<DutySchedulePage, StorageError>;
    fn auth_retry_after(
        &self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<Option<u64>, StorageError>;
    fn record_auth_failure(&mut self, site: &str, now: u64) -> Result<(), StorageError>;
    fn record_peer_failure(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<(), StorageError>;
    fn record_peer_failure_with_notification(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
        destination: Option<&str>,
    ) -> Result<(), StorageError>;
    fn auth_alerts(&self, site: &str) -> Result<Vec<AuthAlert>, StorageError>;
    fn security_status(
        &self,
        site: &str,
        destination: Option<&str>,
        now_ms: u64,
    ) -> Result<SecurityStatus, StorageError>;
    fn policy_audit(
        &self,
        site: &str,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<PolicyAuditPage, StorageError>;
    fn create_session(
        &mut self,
        site: &str,
        actor: &str,
        parent: &[u8; 32],
        digest: &[u8; 32],
        now: u64,
        end: u64,
    ) -> Result<SessionInfo, StorageError>;
    fn session_by_token(
        &self,
        site: &str,
        digest: &[u8; 32],
        now: u64,
    ) -> Result<Option<(SessionInfo, AccountRecord)>, StorageError>;
    fn sessions(
        &self,
        site: &str,
        owner: Option<&str>,
        now: u64,
    ) -> Result<Vec<SessionInfo>, StorageError>;
    fn revoke_session(
        &mut self,
        site: &str,
        id: u64,
        owner: Option<&str>,
        now: u64,
    ) -> Result<bool, StorageError>;
    fn history(&self, query: HistoryQuery<'_>) -> Result<History, StorageError>;

    /// Reads the site-scoped fleet projection without exposing a database handle.
    fn fleet_view(&mut self, site: &str) -> Result<Value, StorageError>;
    /// Applies an authorized fleet management operation in one adapter transaction.
    fn fleet_manage(
        &mut self,
        site: &str,
        operation: &Management,
        token_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<Value, StorageError>;
    /// Stores a release after the caller has verified its signature.
    fn fleet_store_verified(
        &mut self,
        site: &str,
        package: &Package,
        now_ms: u64,
    ) -> Result<(), StorageError>;
    /// Performs the non-mutating activation preflight.
    fn fleet_can_activate(
        &mut self,
        site: &str,
        device_id: &str,
        token_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), StorageError>;
    /// Consumes an activation token and stores the issued certificate.
    fn fleet_activate(
        &mut self,
        site: &str,
        device_id: &str,
        token_hash: &[u8; 32],
        certificate: &Certificate,
        now_ms: u64,
    ) -> Result<(), StorageError>;
    /// Returns the pinned public key for a fresh device sequence number.
    fn fleet_verification_key(
        &mut self,
        site: &str,
        device_id: &str,
        serial: &str,
        sequence: u64,
        now_ms: u64,
    ) -> Result<String, StorageError>;
    /// Applies a signed device-side fleet action in one adapter transaction.
    #[expect(
        clippy::too_many_arguments,
        reason = "keep the signed fleet action contract intact"
    )]
    fn fleet_device_action(
        &mut self,
        site: &str,
        device_id: &str,
        serial: &str,
        sequence: u64,
        action: &DeviceAction,
        certificate: Option<&Certificate>,
        now_ms: u64,
    ) -> Result<Value, StorageError>;
}

impl SiteStore for PostgresSiteStoreHandle {
    fn load(&self, site_id: &str) -> Result<SiteHub, StorageError> {
        self.with_mut(|store| store.load(site_id))
    }
    fn persisted(&self, site_id: &str) -> Result<PersistedSite, StorageError> {
        self.with_mut(|store| store.persisted(site_id))
    }
    fn append_health_alert(&mut self, alert: &SiteHealthAlert) -> Result<(), StorageError> {
        self.with_mut(|store| store.append_health_alert(alert))
    }
    fn append_health_alert_at(
        &mut self,
        alert: &SiteHealthAlert,
        received: Option<u64>,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.append_health_alert_at(alert, received))
    }
    fn list_health_alerts(&self, site_id: &str) -> Result<Vec<SiteHealthAlert>, StorageError> {
        self.with_mut(|store| store.list_health_alerts(site_id))
    }
    fn save_draft(&mut self, draft: &DraftRecord) -> Result<(), StorageError> {
        self.with_mut(|store| store.save_draft(draft))
    }
    fn load_draft(
        &self,
        site_id: &str,
        draft_id: &str,
        owner_id: &str,
    ) -> Result<Option<DraftRecord>, StorageError> {
        self.with_mut(|store| store.load_draft(site_id, draft_id, owner_id))
    }
    fn load_draft_for_site(
        &self,
        site_id: &str,
        draft_id: &str,
    ) -> Result<Option<DraftRecord>, StorageError> {
        self.with_mut(|store| store.load_draft_for_site(site_id, draft_id))
    }
    fn list_drafts(&self, site_id: &str, owner_id: &str) -> Result<Vec<DraftRecord>, StorageError> {
        self.with_mut(|store| store.list_drafts(site_id, owner_id))
    }
    fn discard_draft(
        &mut self,
        site_id: &str,
        draft_id: &str,
        owner_id: &str,
        actor_id: &str,
        occurred_at_ms: u64,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| {
            store.discard_draft(site_id, draft_id, owner_id, actor_id, occurred_at_ms)
        })
    }
    fn draft_discard_audit(
        &self,
        site_id: &str,
        draft_id: &str,
    ) -> Result<Option<DraftDiscardAuditEntry>, StorageError> {
        self.with_mut(|store| store.draft_discard_audit(site_id, draft_id))
    }
    fn append_approval_audit(&mut self, entry: &ApprovalAuditEntry) -> Result<(), StorageError> {
        self.with_mut(|store| store.append_approval_audit(entry))
    }
    fn list_approval_audit(&self, site_id: &str) -> Result<Vec<ApprovalAuditEntry>, StorageError> {
        self.with_mut(|store| store.list_approval_audit(site_id))
    }
    fn publish_approved_flow(
        &mut self,
        approval: &ApprovalAuditEntry,
        release: &ActiveFlowRecord,
        published_audit: &ApprovalAuditEntry,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.publish_approved_flow(approval, release, published_audit))
    }
    fn publish_guarded(
        &mut self,
        approval: &ApprovalAuditEntry,
        release: &ActiveFlowRecord,
        published_audit: &ApprovalAuditEntry,
        guard: Option<&ReviewGuard<'_>>,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.publish_guarded(approval, release, published_audit, guard))
    }
    fn revoke_approval(
        &mut self,
        approval: &ApprovalAuditEntry,
        revoked_audit: &ApprovalAuditEntry,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.revoke_approval(approval, revoked_audit))
    }
    fn active_flow(
        &self,
        site_id: &str,
        flow_id: &str,
    ) -> Result<Option<ActiveFlowRecord>, StorageError> {
        self.with_mut(|store| store.active_flow(site_id, flow_id))
    }
    fn ingest(
        &mut self,
        site_id: &str,
        hub: &mut SiteHub,
        received_at_ms: u64,
        topic: &str,
        payload: &[u8],
    ) -> Result<SiteEvent, StorageError> {
        self.with_mut(|store| store.ingest(site_id, hub, received_at_ms, topic, payload))
    }
    fn replace(
        &mut self,
        site_id: &str,
        persisted: &PersistedSite,
    ) -> Result<SiteHub, StorageError> {
        self.with_mut(|store| store.replace(site_id, persisted))
    }
    fn claim_pending(
        &mut self,
        site_id: &str,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<OutboxItem>, StorageError> {
        self.with_mut(|store| store.claim_pending(site_id, now_ms, limit))
    }
    fn expire_pending(&mut self, site_id: &str, now_ms: u64) -> Result<u64, StorageError> {
        self.with_mut(|store| store.expire_pending(site_id, now_ms))
    }
    fn recover_dispatching(&mut self, site_id: &str) -> Result<u64, StorageError> {
        self.with_mut(|store| store.recover_dispatching(site_id))
    }
    fn finish_dispatch(
        &mut self,
        site_id: &str,
        command_id: &str,
        state: OutboxState,
    ) -> Result<bool, StorageError> {
        self.with_mut(|store| store.finish_dispatch(site_id, command_id, state))
    }
    fn release_dispatch(&mut self, site_id: &str, command_id: &str) -> Result<bool, StorageError> {
        self.with_mut(|store| store.release_dispatch(site_id, command_id))
    }
    fn outbox_item(
        &self,
        site_id: &str,
        command_id: &str,
    ) -> Result<Option<OutboxItem>, StorageError> {
        self.with_mut(|store| store.outbox_item(site_id, command_id))
    }
    fn save_flow_cursor(&mut self, cursor: &FlowCursor) -> Result<(), StorageError> {
        self.with_mut(|store| store.save_flow_cursor(cursor))
    }
    fn commit_flow_checkpoint_with_run(
        &mut self,
        site_id: &str,
        cursor: &FlowCursor,
        events: &[SiteEvent],
        run: Option<&FlowRunRecord>,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.commit_flow_checkpoint_with_run(site_id, cursor, events, run))
    }
    fn load_flow_cursor(
        &self,
        site_id: &str,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowCursor>, StorageError> {
        self.with_mut(|store| store.load_flow_cursor(site_id, flow_id, revision, run_id))
    }
    fn save_flow_run(&mut self, record: &FlowRunRecord) -> Result<(), StorageError> {
        self.with_mut(|store| store.save_flow_run(record))
    }
    fn load_flow_run(
        &self,
        site_id: &str,
        flow_id: &str,
        revision: u64,
        run_id: &str,
    ) -> Result<Option<FlowRunRecord>, StorageError> {
        self.with_mut(|store| store.load_flow_run(site_id, flow_id, revision, run_id))
    }
    fn list_flow_runs(&self, site_id: &str) -> Result<Vec<FlowRunRecord>, StorageError> {
        self.with_mut(|store| store.list_flow_runs(site_id))
    }
    fn has_accounts(&self, site_id: &str) -> Result<bool, StorageError> {
        self.with_mut(|store| store.has_accounts(site_id))
    }
    fn account(
        &self,
        site_id: &str,
        actor_id: &str,
    ) -> Result<Option<AccountRecord>, StorageError> {
        self.with_mut(|store| store.account(site_id, actor_id))
    }
    fn account_by_token(
        &self,
        site_id: &str,
        digest: &[u8; 32],
    ) -> Result<Option<AccountRecord>, StorageError> {
        self.with_mut(|store| store.account_by_token(site_id, digest))
    }
    fn accounts(&self, site_id: &str) -> Result<Vec<AccountRecord>, StorageError> {
        self.with_mut(|store| store.accounts(site_id))
    }
    fn initialize_accounts(
        &mut self,
        site_id: &str,
        records: &[AccountRecord],
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.initialize_accounts(site_id, records))
    }
    fn change_account(
        &mut self,
        site_id: &str,
        record: &AccountRecord,
        operator: &str,
        operator_revision: u64,
        action: &str,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| {
            store.change_account(site_id, record, operator, operator_revision, action, now_ms)
        })
    }
    fn ensure_token_expiry(&mut self, site: &str, end: u64) -> Result<(), StorageError> {
        self.with_mut(|store| store.ensure_token_expiry(site, end))
    }
    fn record_alert_action(
        &mut self,
        alert: &SiteHealthAlert,
        change: &AlertChange,
        actor_id: &str,
        recorded_at_ms: u64,
    ) -> Result<AlertAuditEntry, StorageError> {
        self.with_mut(|store| store.record_alert_action(alert, change, actor_id, recorded_at_ms))
    }
    fn alert_audit(
        &self,
        alert: &SiteHealthAlert,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, StorageError> {
        self.with_mut(|store| store.alert_audit(alert, before_revision, limit))
    }
    fn query_health_alerts(
        &self,
        site_id: &str,
        query: &HealthAlertQuery,
    ) -> Result<HealthAlertPage, StorageError> {
        self.with_mut(|store| store.query_health_alerts(site_id, query))
    }
    fn query_alert_overview(
        &self,
        site_id: &str,
        query: &HealthAlertQuery,
        status: Option<AlertStatus>,
    ) -> Result<AlertOverviewPage, StorageError> {
        self.with_mut(|store| store.query_alert_overview(site_id, query, status))
    }
    fn agent_configuration(
        &mut self,
        t: &AgentTarget,
        live: Option<u64>,
        now: u64,
    ) -> Result<AgentConfiguration, StorageError> {
        self.with_mut(|store| store.agent_configuration(t, live, now))
    }
    fn request_agent_configuration(
        &mut self,
        t: &AgentTarget,
        actor: &str,
        change: &ConfigChange,
        live: Option<u64>,
        now: u64,
    ) -> Result<ConfigJob, StorageError> {
        self.with_mut(|store| store.request_agent_configuration(t, actor, change, live, now))
    }
    fn next_agent_configuration(
        &mut self,
        t: &AgentTarget,
        boot: u64,
        now: u64,
    ) -> Result<Option<ConfigRequest>, StorageError> {
        self.with_mut(|store| store.next_agent_configuration(t, boot, now))
    }
    fn record_agent_configuration(
        &mut self,
        r: &ConfigReport,
        sample_received_at_ms: Option<u64>,
        now: u64,
    ) -> Result<bool, StorageError> {
        self.with_mut(|store| store.record_agent_configuration(r, sample_received_at_ms, now))
    }
    fn notification_dead_letters(
        &self,
        site: &str,
        destination: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<DeadLetterPage, StorageError> {
        self.with_mut(|store| store.notification_dead_letters(site, destination, before_id, limit))
    }
    fn retry_notification(
        &mut self,
        site: &str,
        id: u64,
        destination: Option<&str>,
        request_id: &str,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<NotificationRetry, StorageError> {
        self.with_mut(|store| {
            store.retry_notification(site, id, destination, request_id, actor_id, now_ms)
        })
    }
    fn claim_auth_notification_with_limit(
        &mut self,
        site: &str,
        destination: &str,
        now_ms: u64,
        max_attempts: u64,
    ) -> Result<Option<AuthNotification>, StorageError> {
        self.with_mut(|store| {
            store.claim_auth_notification_with_limit(site, destination, now_ms, max_attempts)
        })
    }
    fn finish_auth_notification(
        &mut self,
        job: AuthNotification,
        delivered: bool,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.finish_auth_notification(job, delivered))
    }
    fn expire_notification_leases(&mut self, site: &str, now_ms: u64) -> Result<u64, StorageError> {
        self.with_mut(|store| store.expire_notification_leases(site, now_ms))
    }
    fn escalate_security_incidents(
        &mut self,
        site: &str,
        now_ms: u64,
    ) -> Result<u64, StorageError> {
        self.with_mut(|store| store.escalate_security_incidents(site, now_ms))
    }
    fn rotate_duty(&mut self, site: &str, now_ms: u64) -> Result<u64, StorageError> {
        self.with_mut(|store| store.rotate_duty(site, now_ms))
    }
    fn record_archive_result(
        &mut self,
        site: &str,
        now_ms: u64,
        success: bool,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.record_archive_result(site, now_ms, success))
    }
    fn record_policy_with_destination(
        &mut self,
        site: &str,
        now_ms: u64,
        revision: u64,
        decision: Result<(&PolicySummary, &PolicyFingerprints), PolicyRejection>,
        destination: Option<&str>,
    ) -> Result<u64, StorageError> {
        self.with_mut(|store| {
            store.record_policy_with_destination(site, now_ms, revision, decision, destination)
        })
    }
    fn on_call_actors(&self, site: &str, now_ms: u64) -> Result<Vec<String>, StorageError> {
        self.with_mut(|store| store.on_call_actors(site, now_ms))
    }
    fn assign_security_incident(
        &mut self,
        site: &str,
        id: u64,
        change: &AssignmentChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<AssignmentEntry, StorageError> {
        self.with_mut(|store| {
            store.assign_security_incident(site, id, change, actor_id, actor_revision, now_ms)
        })
    }
    fn incident_assignments(
        &self,
        site: &str,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AssignmentPage, StorageError> {
        self.with_mut(|store| store.incident_assignments(site, id, before_revision, limit))
    }
    fn incident_stats(
        &self,
        site: &str,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<IncidentStats, StorageError> {
        self.with_mut(|store| store.incident_stats(site, from_ms, to_ms, now_ms))
    }
    fn duty_handovers(
        &self,
        site: &str,
        before: Option<u64>,
        limit: u16,
    ) -> Result<HandoverPage, StorageError> {
        self.with_mut(|store| store.duty_handovers(site, before, limit))
    }
    fn personal_notifications(
        &self,
        site: &str,
        actor: &str,
        unread: bool,
        before: Option<u64>,
        limit: u16,
    ) -> Result<PersonalNotificationPage, StorageError> {
        self.with_mut(|store| store.personal_notifications(site, actor, unread, before, limit))
    }
    fn read_personal_notification(
        &mut self,
        site: &str,
        actor: &str,
        id: u64,
        now_ms: u64,
    ) -> Result<PersonalNotification, StorageError> {
        self.with_mut(|store| store.read_personal_notification(site, actor, id, now_ms))
    }
    fn security_incidents(
        &self,
        site: &str,
        status: Option<AlertStatus>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, StorageError> {
        self.with_mut(|store| store.security_incidents(site, status, before_id, limit))
    }
    fn security_incidents_filtered(
        &self,
        site: &str,
        status: Option<AlertStatus>,
        severity: Option<IncidentSeverity>,
        escalated: Option<bool>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<IncidentPage, StorageError> {
        self.with_mut(|store| {
            store.security_incidents_filtered(site, status, severity, escalated, before_id, limit)
        })
    }
    fn query_incidents(
        &self,
        site: &str,
        query: IncidentQuery<'_>,
    ) -> Result<IncidentPage, StorageError> {
        self.with_mut(|store| store.query_incidents(site, query))
    }
    fn handle_security_incident(
        &mut self,
        site: &str,
        id: u64,
        change: &AlertChange,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<AlertAuditEntry, StorageError> {
        self.with_mut(|store| store.handle_security_incident(site, id, change, actor_id, now_ms))
    }
    fn security_incident_audit(
        &self,
        site: &str,
        id: u64,
        before_revision: Option<u64>,
        limit: u16,
    ) -> Result<AlertAuditPage, StorageError> {
        self.with_mut(|store| store.security_incident_audit(site, id, before_revision, limit))
    }
    fn confirmed_devices(&self, site: &str) -> Result<BTreeMap<String, u64>, StorageError> {
        self.with_mut(|store| store.confirmed_devices(site))
    }
    fn confirm_device(
        &mut self,
        site: &str,
        device: &str,
        revision: u64,
        actor: &str,
        now: u64,
        last: u64,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.confirm_device(site, device, revision, actor, now, last))
    }
    fn set_flow_paused(
        &mut self,
        site: &str,
        flow: &str,
        revision: u64,
        paused: bool,
        actor: &str,
        now: u64,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.set_flow_paused(site, flow, revision, paused, actor, now))
    }
    fn live_flows(&self, site: &str) -> Result<Vec<LiveFlow>, StorageError> {
        self.with_mut(|store| store.live_flows(site))
    }
    fn released_flow(
        &self,
        site: &str,
        flow: &str,
        revision: u64,
    ) -> Result<Option<ActiveFlowRecord>, StorageError> {
        self.with_mut(|store| store.released_flow(site, flow, revision))
    }
    fn bind_metric_destination(&mut self, key: Option<String>) {
        let _ = self.with_mut(|store| {
            store.bind_metric_destination(key);
            Ok(())
        });
    }
    fn save_metric_rule(
        &mut self,
        site: &str,
        rule: MetricRule,
        now: u64,
    ) -> Result<MetricRule, StorageError> {
        self.with_mut(|store| store.save_metric_rule(site, rule, now))
    }
    fn tick_metric_rules(&mut self, site: &str, now: u64) -> Result<(), StorageError> {
        self.with_mut(|store| store.tick_metric_rules(site, now))
    }
    fn monitoring(
        &self,
        site: &str,
        from: u64,
        to: u64,
        device: Option<&str>,
    ) -> Result<Value, StorageError> {
        self.with_mut(|store| store.monitoring(site, from, to, device))
    }
    fn claim_metric(
        &mut self,
        site: &str,
        now: u64,
    ) -> Result<Option<MetricDelivery>, StorageError> {
        self.with_mut(|store| store.claim_metric(site, now))
    }
    fn finish_metric(
        &mut self,
        site: &str,
        job: &MetricDelivery,
        ok: bool,
        now: u64,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.finish_metric(site, job, ok, now))
    }
    fn begin_operation(
        &mut self,
        site_id: &str,
        start: &OperationStart,
    ) -> Result<u64, StorageError> {
        self.with_mut(|store| store.begin_operation(site_id, start))
    }
    fn finish_operation(
        &mut self,
        site_id: &str,
        id: u64,
        status_code: u16,
        target: Option<&str>,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.finish_operation(site_id, id, status_code, target))
    }
    fn operations(
        &self,
        site_id: &str,
        actor_id: Option<&str>,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<OperationPage, StorageError> {
        self.with_mut(|store| store.operations(site_id, actor_id, before_id, limit))
    }
    fn duty_schedule(&self, site: &str, now_ms: u64) -> Result<DutySchedule, StorageError> {
        self.with_mut(|store| store.duty_schedule(site, now_ms))
    }
    fn set_duty_schedule(
        &mut self,
        site: &str,
        change: &DutyScheduleChange,
        actor_id: &str,
        actor_revision: u64,
        now_ms: u64,
    ) -> Result<DutyScheduleEntry, StorageError> {
        self.with_mut(|store| {
            store.set_duty_schedule(site, change, actor_id, actor_revision, now_ms)
        })
    }
    fn duty_schedule_history(
        &self,
        site: &str,
        before: Option<u64>,
        limit: u16,
    ) -> Result<DutySchedulePage, StorageError> {
        self.with_mut(|store| store.duty_schedule_history(site, before, limit))
    }
    fn auth_retry_after(
        &self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<Option<u64>, StorageError> {
        self.with_mut(|store| store.auth_retry_after(site, peer, now, policy))
    }
    fn record_auth_failure(&mut self, site: &str, now: u64) -> Result<(), StorageError> {
        self.with_mut(|store| store.record_auth_failure(site, now))
    }
    fn record_peer_failure(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.record_peer_failure(site, peer, now, policy))
    }
    fn record_peer_failure_with_notification(
        &mut self,
        site: &str,
        peer: Option<IpAddr>,
        now: u64,
        policy: AuthPolicy,
        destination: Option<&str>,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| {
            store.record_peer_failure_with_notification(site, peer, now, policy, destination)
        })
    }
    fn auth_alerts(&self, site: &str) -> Result<Vec<AuthAlert>, StorageError> {
        self.with_mut(|store| store.auth_alerts(site))
    }
    fn security_status(
        &self,
        site: &str,
        destination: Option<&str>,
        now_ms: u64,
    ) -> Result<SecurityStatus, StorageError> {
        self.with_mut(|store| store.security_status(site, destination, now_ms))
    }
    fn policy_audit(
        &self,
        site: &str,
        before_id: Option<u64>,
        limit: u16,
    ) -> Result<PolicyAuditPage, StorageError> {
        self.with_mut(|store| store.policy_audit(site, before_id, limit))
    }
    fn create_session(
        &mut self,
        site: &str,
        actor: &str,
        parent: &[u8; 32],
        digest: &[u8; 32],
        now: u64,
        end: u64,
    ) -> Result<SessionInfo, StorageError> {
        self.with_mut(|store| store.create_session(site, actor, parent, digest, now, end))
    }
    fn session_by_token(
        &self,
        site: &str,
        digest: &[u8; 32],
        now: u64,
    ) -> Result<Option<(SessionInfo, AccountRecord)>, StorageError> {
        self.with_mut(|store| store.session_by_token(site, digest, now))
    }
    fn sessions(
        &self,
        site: &str,
        owner: Option<&str>,
        now: u64,
    ) -> Result<Vec<SessionInfo>, StorageError> {
        self.with_mut(|store| store.sessions(site, owner, now))
    }
    fn revoke_session(
        &mut self,
        site: &str,
        id: u64,
        owner: Option<&str>,
        now: u64,
    ) -> Result<bool, StorageError> {
        self.with_mut(|store| store.revoke_session(site, id, owner, now))
    }
    fn history(&self, query: HistoryQuery<'_>) -> Result<History, StorageError> {
        self.with_mut(|store| store.history(query))
    }
    fn fleet_view(&mut self, site: &str) -> Result<Value, StorageError> {
        self.with_mut(|store| store.fleet_view(site))
    }
    fn fleet_manage(
        &mut self,
        site: &str,
        operation: &Management,
        token_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<Value, StorageError> {
        self.with_mut(|store| store.fleet_manage(site, operation, token_hash, now_ms))
    }
    fn fleet_store_verified(
        &mut self,
        site: &str,
        package: &Package,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.fleet_store_verified(site, package, now_ms))
    }
    fn fleet_can_activate(
        &mut self,
        site: &str,
        device_id: &str,
        token_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| store.fleet_can_activate(site, device_id, token_hash, now_ms))
    }
    fn fleet_activate(
        &mut self,
        site: &str,
        device_id: &str,
        token_hash: &[u8; 32],
        certificate: &Certificate,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        self.with_mut(|store| {
            store.fleet_activate(site, device_id, token_hash, certificate, now_ms)
        })
    }
    fn fleet_verification_key(
        &mut self,
        site: &str,
        device_id: &str,
        serial: &str,
        sequence: u64,
        now_ms: u64,
    ) -> Result<String, StorageError> {
        self.with_mut(|store| {
            store.fleet_verification_key(site, device_id, serial, sequence, now_ms)
        })
    }
    fn fleet_device_action(
        &mut self,
        site: &str,
        device_id: &str,
        serial: &str,
        sequence: u64,
        action: &DeviceAction,
        certificate: Option<&Certificate>,
        now_ms: u64,
    ) -> Result<Value, StorageError> {
        self.with_mut(|store| {
            store.fleet_device_action(
                site,
                device_id,
                serial,
                sequence,
                action,
                certificate,
                now_ms,
            )
        })
    }
}
