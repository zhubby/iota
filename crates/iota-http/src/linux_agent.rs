//! Site-scoped human alert handling, history and the last Agent-reported queue snapshot.
//! Queue telemetry stays out of the public probes and the device event log.

use std::{
    sync::{MutexGuard, atomic::Ordering},
    time::Instant,
};

use axum::{
    Extension, Json,
    extract::{FromRequest, Path, Query, Request},
    http::{Uri, header},
    response::{IntoResponse, Response},
};
use iota_device::{LINUX_AGENT_QUEUE_HEARTBEAT, LinuxAgentQueueStatus};
use iota_site_service::SiteService;
use iota_storage::{
    AlertAction, AlertChange, AlertOverviewPage, AlertStatus, HealthAlertCursor, HealthAlertQuery,
};
use serde::{Deserialize, Serialize};

use super::{ApiError, ApiState, HealthState, authorize_actor, now_ms, recorded};

#[derive(Debug, Default)]
pub(super) struct AgentMonitor {
    binding: Option<(String, String)>,
    last: Option<Observation>,
    current_session: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct Observation {
    #[serde(flatten)]
    status: LinuxAgentQueueStatus,
    reported_at_ms: u64,
    received_at_ms: u64,
    sampling_paused: bool,
    #[serde(skip)]
    received: Instant,
}

#[derive(Serialize)]
struct QueueResponse {
    site_id: String,
    agent_id: Option<String>,
    enabled: bool,
    connected: bool,
    stale: bool,
    queue: Option<Observation>,
}

impl AgentMonitor {
    pub(super) fn disconnect(&mut self) {
        self.current_session = false;
    }

    fn snapshot(
        &self,
        site_id: String,
        ready: bool,
        now: Instant,
    ) -> Result<QueueResponse, ApiError> {
        let agent_id = match &self.binding {
            Some((site, id)) if *site == site_id => Some(id.clone()),
            Some(_) => return Err(ApiError::NotFound),
            None => None,
        };
        let enabled = agent_id.is_some();
        let connected = enabled && ready;
        let stale = self.last.is_some_and(|last| {
            !connected
                || !self.current_session
                || now.saturating_duration_since(last.received) >= LINUX_AGENT_QUEUE_HEARTBEAT * 3
        });
        Ok(QueueResponse {
            site_id,
            agent_id,
            enabled,
            connected,
            stale,
            queue: self.last,
        })
    }
}

impl HealthState {
    pub(super) fn agent_monitor(&self) -> MutexGuard<'_, AgentMonitor> {
        self.inner
            .agent_monitor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Binds the private queue view to the configured site and Agent before starting IPC.
    pub fn configure_linux_agent(&self, site_id: &str, agent_id: &str) {
        let mut monitor = self.agent_monitor();
        *monitor = AgentMonitor {
            binding: Some((site_id.to_owned(), agent_id.to_owned())),
            ..AgentMonitor::default()
        };
        self.inner.linux_agent_ready.store(false, Ordering::Release);
    }

    /// Records a snapshot validated by the current IPC transport. Only the
    /// Agent can confirm that a receipt has advanced its durable queue.
    pub fn observe_linux_agent_queue(
        &self,
        status: LinuxAgentQueueStatus,
        reported_at_ms: u64,
        received_at_ms: u64,
    ) {
        let mut monitor = self.agent_monitor();
        if monitor.binding.is_some() && self.inner.linux_agent_ready.load(Ordering::Acquire) {
            monitor.current_session = true;
            monitor.last = Some(Observation {
                status,
                reported_at_ms,
                received_at_ms,
                sampling_paused: status.pending_count == status.capacity,
                received: Instant::now(),
            });
        }
    }
}

fn site<'a>(state: &'a ApiState, site_id: &str) -> Result<MutexGuard<'a, SiteService>, ApiError> {
    authorize_actor(&state.actor, site_id, |_| true)?;
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    Ok(service)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filters {
    agent_id: Option<String>,
    code: Option<String>,
    from_ms: Option<u64>,
    to_ms: Option<u64>,
    before_ms: Option<u64>,
    before_agent_id: Option<String>,
    before_code: Option<String>,
    limit: Option<u16>,
    #[serde(default)]
    include_handling: bool,
    status: Option<AlertStatus>,
}

#[derive(Serialize)]
struct HandlingOverview<'a> {
    #[serde(flatten)]
    page: AlertOverviewPage,
    actor_id: &'a str,
    permissions: HandlingPermissions,
}

#[derive(Serialize)]
struct HandlingPermissions {
    audit_read: bool,
    alert_handle: bool,
}

pub(super) async fn method_not_allowed() -> ApiError {
    ApiError::MethodNotAllowed
}

pub(super) async fn alerts(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let service = site(&state, &site_id)?;
    let Query(filters) = Query::<Filters>::try_from_uri(&uri).map_err(|_| ApiError::BadRequest)?;
    let before = match (
        filters.before_ms,
        filters.before_agent_id,
        filters.before_code,
    ) {
        (None, None, None) => None,
        (Some(occurred_at_ms), Some(agent_id), Some(code)) => Some(HealthAlertCursor {
            occurred_at_ms,
            agent_id,
            code,
        }),
        _ => return Err(ApiError::BadRequest),
    };
    let query = HealthAlertQuery {
        agent_id: filters.agent_id,
        code: filters.code,
        from_ms: filters.from_ms,
        to_ms: filters.to_ms,
        before,
        limit: filters
            .limit
            .unwrap_or_else(|| HealthAlertQuery::default().limit),
    };
    let headers = [(header::CACHE_CONTROL, "no-store")];
    if filters.include_handling {
        let page = service
            .linux_agent_alert_overview(&query, filters.status)
            .map_err(ApiError::from_service)?;
        let response = HandlingOverview {
            page,
            actor_id: &state.actor.actor_id,
            permissions: HandlingPermissions {
                audit_read: state.actor.audit_read,
                alert_handle: state.actor.alert_handle,
            },
        };
        return Ok((headers, Json(response)).into_response());
    }
    if filters.status.is_some() {
        return Err(ApiError::BadRequest);
    }
    let page = service
        .query_linux_agent_alerts(&query)
        .map_err(ApiError::from_service)?;
    Ok((headers, Json(page)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionRequest {
    agent_id: String,
    code: String,
    occurred_at_ms: u64,
    expected_revision: u64,
    action: AlertAction,
    request_id: String,
    #[serde(default)]
    note: String,
}

pub(super) async fn record_action(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
    request: Request,
) -> Result<impl IntoResponse, ApiError> {
    // Authenticate before decoding user text. Never hold the service mutex while
    // receiving a body or log a rejection containing submitted notes.
    if request.uri().query().is_some_and(|q| !q.is_empty()) {
        return Err(ApiError::BadRequest);
    }
    let Json(input) = Json::<ActionRequest>::from_request(request, &state)
        .await
        .map_err(|_| ApiError::BadRequest)?;
    let key = HealthAlertCursor {
        agent_id: input.agent_id,
        code: input.code,
        occurred_at_ms: input.occurred_at_ms,
    };
    let change = AlertChange {
        action: input.action,
        expected_revision: input.expected_revision,
        request_id: input.request_id,
        note: input.note,
    };
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    let recorded_at_ms = now_ms()?;
    let entry = service
        .handle_linux_agent_alert(key, &change, &state.actor.actor_id, recorded_at_ms)
        .map_err(ApiError::from_service)?;
    Ok(recorded(&entry.request_id, Json(&entry)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    agent_id: String,
    code: String,
    occurred_at_ms: u64,
    before_revision: Option<u64>,
    limit: Option<u16>,
}

pub(super) async fn audit(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
    uri: Uri,
) -> Result<impl IntoResponse, ApiError> {
    let service = site(&state, &site_id)?;
    authorize_actor(&state.actor, &site_id, |actor| actor.audit_read)?;
    let Query(input) = Query::<AuditQuery>::try_from_uri(&uri).map_err(|_| ApiError::BadRequest)?;
    let key = HealthAlertCursor {
        agent_id: input.agent_id,
        code: input.code,
        occurred_at_ms: input.occurred_at_ms,
    };
    let page = service
        .linux_agent_alert_audit(key, input.before_revision, input.limit.unwrap_or(50))
        .map_err(ApiError::from_service)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(page)))
}

pub(super) async fn queue(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
    uri: Uri,
) -> Result<impl IntoResponse, ApiError> {
    drop(site(&state, &site_id)?);
    if uri.query().is_some_and(|q| !q.is_empty()) {
        return Err(ApiError::BadRequest);
    }
    let monitor = state.health.agent_monitor();
    let ready = state.health.inner.linux_agent_ready.load(Ordering::Acquire);
    let view = monitor.snapshot(site_id, ready, Instant::now())?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(view)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn freshness_expires_at_three_heartbeats_and_only_new_telemetry_restores_it() {
        let health = HealthState::new();
        health.configure_linux_agent("lab", "host-01");
        let status = LinuxAgentQueueStatus {
            boot_id: 1,
            seq: 1,
            pending_count: 0,
            capacity: iota_device::LINUX_AGENT_ALERT_CAPACITY,
            oldest_pending_at_ms: None,
            last_alert_at_ms: None,
            ack_timeout_ms: 5000,
        };
        health.set_linux_agent_ready(true);
        health.observe_linux_agent_queue(status, 500, 400);
        let received = health.agent_monitor().last.unwrap().received;
        let expiry = received + LINUX_AGENT_QUEUE_HEARTBEAT * 3;
        let stale = |at| {
            health
                .agent_monitor()
                .snapshot("lab".into(), true, at)
                .unwrap()
                .stale
        };
        assert!(!stale(expiry - Duration::from_millis(1)));
        assert!(stale(expiry));
        assert!(health.snapshot().linux_agent_ready);
        health.set_linux_agent_ready(false);
        health.set_linux_agent_ready(true);
        assert!(stale(Instant::now()));
        health.observe_linux_agent_queue(
            LinuxAgentQueueStatus {
                boot_id: 2,
                ..status
            },
            100,
            90,
        );
        assert!(!stale(Instant::now()));
    }
}
