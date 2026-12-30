//! Operation attempts span authorization, input validation and the business transaction.
//! The separate, committed domain histories remain authoritative for actual changes.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Extension, Json,
    extract::{MatchedPath, Query, Request, State},
    http::{HeaderValue, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::MethodRouter,
};
use iota_storage::{OperationPage, OperationStart};
use serde::Deserialize;

use super::{ApiError, ApiState, Role};

#[derive(Clone, Copy)]
struct WritePolicy {
    action: &'static str,
    allowed: fn(&ApiState) -> bool,
}

/// Attach the permission check and audit to the exact method at registration.
pub(super) fn write(
    action: &'static str,
    allowed: fn(&ApiState) -> bool,
    route: MethodRouter,
) -> MethodRouter {
    route.route_layer(middleware::from_fn_with_state(
        WritePolicy { action, allowed },
        audit,
    ))
}

pub(super) fn now_ms() -> Result<u64, ApiError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ApiError::Internal)?;
    now.as_millis().try_into().map_err(|_| ApiError::Internal)
}

#[derive(Clone)]
struct Target(String);

/// Only a successful handler can supply a validated business identifier.
/// Keep arbitrary user text and unbounded strings out of the operation log.
pub(super) fn recorded(target: &str, result: impl IntoResponse) -> Response {
    let mut response = result.into_response();
    if response.status().is_success()
        && (1..=256).contains(&target.len())
        && !target.chars().any(char::is_control)
    {
        response.extensions_mut().insert(Target(target.to_owned()));
    }
    response
}

async fn audit(
    State(policy): State<WritePolicy>,
    Extension(state): Extension<ApiState>,
    resource: MatchedPath,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let attempt = OperationStart {
        actor_id: state.actor.actor_id.to_string(),
        roles: state
            .roles
            .iter()
            .map(Role::name)
            .map(str::to_owned)
            .collect(),
        action: policy.action.to_owned(),
        resource: resource.as_str().to_owned(),
        recorded_at_ms: now_ms()?,
    };
    // Never wait for a request body while holding the site lock.
    let id = state
        .service
        .lock()
        .map_err(|_| ApiError::Internal)?
        .begin_operation(&attempt)
        .map_err(|_| ApiError::AuditUnavailable)?;
    let mut response = if (policy.allowed)(&state) {
        next.run(request).await
    } else {
        ApiError::Forbidden.into_response()
    };
    let target = response.extensions_mut().remove::<Target>();
    let status = response.status().as_u16();
    let result = state
        .service
        .lock()
        .map_err(|_| ApiError::Internal)?
        .finish_operation(id, status, target.as_ref().map(|value| value.0.as_str()));
    if result.is_err() {
        // A business transaction may have committed. Do not suggest a blind retry.
        eprintln!("iota-http: operation {id} outcome could not be recorded");
        response = ApiError::OutcomeUnknown.into_response();
    }
    response
        .headers_mut()
        .insert("x-iota-operation-id", HeaderValue::from(id));
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filters {
    actor_id: Option<String>,
    before_id: Option<u64>,
    limit: Option<u16>,
}

pub(super) async fn list(
    Extension(state): Extension<ApiState>,
    uri: Uri,
) -> Result<Json<OperationPage>, ApiError> {
    if !state.actor.audit_read {
        return Err(ApiError::Forbidden);
    }
    let Query(query) = Query::<Filters>::try_from_uri(&uri).map_err(|_| ApiError::BadRequest)?;
    state
        .checked_service()?
        .operations(
            query.actor_id.as_deref(),
            query.before_id,
            query.limit.unwrap_or(50),
        )
        .map(Json)
        .map_err(ApiError::from_service)
}
