//! Managed-site monitoring, policy history, and audited incident handling.

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, rejection::PathRejection},
    http::Uri,
    response::Response,
    routing::{get, post},
};
use iota_storage::{
    AlertAuditPage, AlertChange, AlertStatus, AssignmentChange, AssignmentFilter, AssignmentPage,
    DeadLetterPage, DutySchedule, DutyScheduleChange, DutySchedulePage, HandoverPage, IncidentPage,
    IncidentQuery, IncidentSeverity, IncidentStats, PersonalNotificationPage, PolicyAuditPage,
    SecurityStatus,
};
use serde::{Deserialize, de::DeserializeOwned};

use super::{
    ApiError, ApiJson, ApiState, accounts::Object, auth::ManagedCredential, now_ms, recorded, write,
};

pub(super) fn routes() -> Router {
    let unsupported = || async { ApiError::MethodNotAllowed };
    Router::new()
        .route(
            "/api/v1/sites/{site_id}/security/status",
            get(status).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/dead-letters",
            get(dead_letters).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/dead-letters/{id}/retry",
            write("notification.retry", can_handle, post(retry_notification)).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/policy-audit",
            get(policy_audit).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/incidents",
            get(incidents).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/incident-stats",
            get(incident_stats).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/on-call",
            get(on_call).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/duty-schedule",
            get(duty_schedule)
                .merge(write(
                    "security.schedule",
                    ApiState::can_manage_accounts,
                    post(set_duty_schedule),
                ))
                .fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/duty-schedule/history",
            get(duty_schedule_history).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/handovers",
            get(handovers).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/notifications",
            get(notifications).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/notifications/{id}/read",
            write("security.read", can_handle, post(read_notification)).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/incidents/{id}/assignments",
            get(assignments)
                .merge(write("security.assign", can_handle, post(assign)))
                .fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/incidents/{id}/audit",
            get(incident_audit).fallback(unsupported),
        )
        .route(
            "/api/v1/sites/{site_id}/security/incidents/{id}/actions",
            write("security.incident", can_handle, post(handle_incident)).fallback(unsupported),
        )
}

fn auditor(state: &ApiState) -> Result<&ManagedCredential, ApiError> {
    state
        .credential
        .as_ref()
        .filter(|_| state.actor.audit_read)
        .ok_or(ApiError::Forbidden)
}

fn can_handle(state: &ApiState) -> bool {
    auditor(state).is_ok() && state.actor.alert_handle
}

fn no_query(uri: &Uri) -> Result<(), ApiError> {
    if uri.query().is_some_and(|query| !query.is_empty()) {
        return Err(ApiError::BadRequest);
    }
    Ok(())
}

async fn status(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<SecurityStatus>, ApiError> {
    let security = &auditor(&state)?.security;
    no_query(&uri)?;
    state
        .checked_service()?
        .security_status(security.destination.as_deref(), now_ms()?)
        .map(Json)
        .map_err(ApiError::from_service)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageFilters {
    before_id: Option<u64>,
    limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncidentFilters {
    status: Option<AlertStatus>,
    severity: Option<IncidentSeverity>,
    escalated: Option<bool>,
    assignment: Option<AssignmentScope>,
    before_id: Option<u64>,
    limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AssignmentScope {
    Mine,
    Unassigned,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatsFilters {
    from_ms: Option<u64>,
    to_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryFilters {
    before_revision: Option<u64>,
    limit: Option<u16>,
}

fn filters<T: DeserializeOwned>(state: &ApiState, uri: &Uri) -> Result<T, ApiError> {
    auditor(state)?;
    let Query(input) = Query::<T>::try_from_uri(uri).map_err(|_| ApiError::BadRequest)?;
    Ok(input)
}

const DEFAULT_LIMIT: u16 = 25;

async fn policy_audit(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<PolicyAuditPage>, ApiError> {
    let query: PageFilters = filters(&state, &uri)?;
    state
        .checked_service()?
        .policy_audit(query.before_id, query.limit.unwrap_or(DEFAULT_LIMIT))
        .map(Json)
        .map_err(ApiError::from_service)
}

async fn incidents(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<IncidentPage>, ApiError> {
    let query: IncidentFilters = filters(&state, &uri)?;
    state
        .checked_service()?
        .query_incidents(IncidentQuery {
            status: query.status,
            severity: query.severity,
            escalated: query.escalated,
            assignment: query.assignment.map(|scope| match scope {
                AssignmentScope::Mine => AssignmentFilter::AssignedTo(&state.actor.actor_id),
                AssignmentScope::Unassigned => AssignmentFilter::Unassigned,
            }),
            before_id: query.before_id,
            limit: query.limit.unwrap_or(DEFAULT_LIMIT),
        })
        .map(Json)
        .map_err(ApiError::from_service)
}

async fn incident_stats(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<IncidentStats>, ApiError> {
    let query: StatsFilters = filters(&state, &uri)?;
    state
        .checked_service()?
        .incident_stats(query.from_ms, query.to_ms, now_ms()?)
        .map(Json)
        .map_err(ApiError::from_service)
}

#[derive(serde::Serialize)]
struct OnCall {
    items: Vec<String>,
}

async fn on_call(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<OnCall>, ApiError> {
    if !can_handle(&state) {
        return Err(ApiError::Forbidden);
    }
    no_query(&uri)?;
    let items = state
        .checked_service()?
        .on_call_actors(now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(Json(OnCall { items }))
}

type ResourcePath = Result<Path<(String, String)>, PathRejection>;

fn resource_id(path: ResourcePath) -> Result<u64, ApiError> {
    let Path((_, id)) = path.map_err(|_| ApiError::BadRequest)?;
    id.parse::<u64>()
        .ok()
        .filter(|n| (1..=i64::MAX as u64).contains(n))
        .ok_or(ApiError::BadRequest)
}

async fn duty_schedule(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<DutySchedule>, ApiError> {
    auditor(&state)?;
    no_query(&uri)?;
    state
        .checked_service()?
        .duty_schedule(now_ms()?)
        .map(Json)
        .map_err(ApiError::from_service)
}

async fn set_duty_schedule(
    Extension(state): Extension<ApiState>,
    uri: Uri,
    ApiJson(Object(change)): ApiJson<Object<DutyScheduleChange>>,
) -> Result<Response, ApiError> {
    no_query(&uri)?;
    let actor = auditor(&state)?;
    let entry = state
        .checked_service()?
        .set_duty_schedule(&change, &state.actor.actor_id, actor.revision, now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(recorded(&entry.revision.to_string(), Json(entry)))
}

async fn duty_schedule_history(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<DutySchedulePage>, ApiError> {
    let query: HistoryFilters = filters(&state, &uri)?;
    state
        .checked_service()?
        .duty_schedule_history(query.before_revision, query.limit.unwrap_or(DEFAULT_LIMIT))
        .map(Json)
        .map_err(ApiError::from_service)
}

async fn handovers(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<HandoverPage>, ApiError> {
    let query: PageFilters = filters(&state, &uri)?;
    state
        .checked_service()?
        .duty_handovers(query.before_id, query.limit.unwrap_or(DEFAULT_LIMIT))
        .map(Json)
        .map_err(ApiError::from_service)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxFilters {
    before_id: Option<u64>,
    limit: Option<u16>,
    #[serde(default)]
    unread: bool,
}

async fn notifications(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<PersonalNotificationPage>, ApiError> {
    if !can_handle(&state) {
        return Err(ApiError::Forbidden);
    }
    let query: InboxFilters = filters(&state, &uri)?;
    state
        .checked_service()?
        .personal_notifications(
            &state.actor.actor_id,
            query.unread,
            query.before_id,
            query.limit.unwrap_or(DEFAULT_LIMIT),
        )
        .map(Json)
        .map_err(ApiError::from_service)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkRead {}

async fn read_notification(
    Extension(state): Extension<ApiState>,
    path: ResourcePath,
    uri: Uri,
    ApiJson(Object(_)): ApiJson<Object<MarkRead>>,
) -> Result<Response, ApiError> {
    no_query(&uri)?;
    let id = resource_id(path)?;
    let entry = state
        .checked_service()?
        .read_personal_notification(&state.actor.actor_id, id, now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(recorded(&id.to_string(), Json(entry)))
}

async fn incident_audit(
    Extension(state): Extension<ApiState>,
    path: ResourcePath,
    uri: Uri,
) -> Result<Json<AlertAuditPage>, ApiError> {
    let query: HistoryFilters = filters(&state, &uri)?;
    let id = resource_id(path)?;
    state
        .checked_service()?
        .security_incident_audit(
            id,
            query.before_revision,
            query.limit.unwrap_or(DEFAULT_LIMIT),
        )
        .map(Json)
        .map_err(ApiError::from_service)
}

async fn assignments(
    Extension(state): Extension<ApiState>,
    path: ResourcePath,
    uri: Uri,
) -> Result<Json<AssignmentPage>, ApiError> {
    let query: HistoryFilters = filters(&state, &uri)?;
    let id = resource_id(path)?;
    state
        .checked_service()?
        .incident_assignments(
            id,
            query.before_revision,
            query.limit.unwrap_or(DEFAULT_LIMIT),
        )
        .map(Json)
        .map_err(ApiError::from_service)
}

async fn assign(
    Extension(state): Extension<ApiState>,
    path: ResourcePath,
    uri: Uri,
    ApiJson(Object(change)): ApiJson<Object<AssignmentChange>>,
) -> Result<Response, ApiError> {
    no_query(&uri)?;
    let id = resource_id(path)?;
    let actor = auditor(&state)?;
    let entry = state
        .checked_service()?
        .assign_security_incident(
            id,
            &change,
            &state.actor.actor_id,
            actor.revision,
            now_ms()?,
        )
        .map_err(ApiError::from_service)?;
    Ok(recorded(&id.to_string(), Json(entry)))
}

async fn handle_incident(
    Extension(state): Extension<ApiState>,
    path: ResourcePath,
    uri: Uri,
    ApiJson(Object(change)): ApiJson<Object<AlertChange>>,
) -> Result<Response, ApiError> {
    no_query(&uri)?;
    let id = resource_id(path)?;
    // Revalidate the actor and account revision after reading the request body.
    let entry = state
        .checked_service()?
        .handle_security_incident(id, &change, &state.actor.actor_id, now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(recorded(&id.to_string(), Json(entry)))
}

async fn dead_letters(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<DeadLetterPage>, ApiError> {
    let query: PageFilters = filters(&state, &uri)?;
    let destination = auditor(&state)?.security.destination.as_deref();
    state
        .checked_service()?
        .notification_dead_letters(
            destination,
            query.before_id,
            query.limit.unwrap_or(DEFAULT_LIMIT),
        )
        .map(Json)
        .map_err(ApiError::from_service)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryRequest {
    request_id: String,
}

async fn retry_notification(
    Extension(state): Extension<ApiState>,
    path: ResourcePath,
    uri: Uri,
    ApiJson(Object(request)): ApiJson<Object<RetryRequest>>,
) -> Result<Response, ApiError> {
    no_query(&uri)?;
    let id = resource_id(path)?;
    let destination = auditor(&state)?.security.destination.as_deref();
    let receipt = state
        .checked_service()?
        .retry_notification(
            id,
            destination,
            &request.request_id,
            &state.actor.actor_id,
            now_ms()?,
        )
        .map_err(ApiError::from_service)?;
    Ok(recorded(&id.to_string(), Json(receipt)))
}
