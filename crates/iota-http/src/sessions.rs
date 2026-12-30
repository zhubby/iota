//! Managed interactive sessions and aggregate authentication alerts.
use axum::{
    Extension, Json, Router,
    extract::Path,
    response::Response,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    ApiError, ApiJson, ApiState, accounts::Object, generate_token, now_ms, recorded, token_hash,
    write,
};

pub(super) fn routes() -> Router {
    Router::new()
        .route(
            "/api/v1/sites/{site_id}/sessions",
            get(list).merge(write(
                "session.create",
                |s| s.credential.as_ref().is_some_and(|c| c.session.is_none()),
                post(create),
            )),
        )
        .route(
            "/api/v1/sites/{site_id}/sessions/{id}/revoke",
            write("session.revoke", |s| s.credential.is_some(), post(revoke)),
        )
        .route("/api/v1/sites/{site_id}/auth/alerts", get(alerts))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

fn owner(state: &ApiState) -> Result<Option<&str>, ApiError> {
    if state.credential.is_none() {
        return Err(ApiError::Forbidden);
    }
    Ok((!state.can_manage_accounts()).then_some(state.actor.actor_id.as_ref()))
}

async fn list(Extension(state): Extension<ApiState>) -> Result<Json<Value>, ApiError> {
    let scope = owner(&state)?;
    let items = state
        .checked_service()?
        .sessions(scope, now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(Json(json!({"items":items})))
}

async fn create(
    Extension(state): Extension<ApiState>,
    _: ApiJson<Object<Empty>>,
) -> Result<Response, ApiError> {
    let auth = state.credential.as_ref().ok_or(ApiError::Forbidden)?;
    let token = generate_token().map_err(|_| ApiError::Internal)?;
    let hash = token_hash(&token).map_err(|_| ApiError::Internal)?;
    let mut service = state.checked_service()?;
    let now = now_ms()?;
    let end = now
        .saturating_add(auth.security.lifetimes.session_ms)
        .min(auth.token_end);
    if end <= now {
        return Err(ApiError::Unauthorized);
    }
    let session = service
        .create_session(&state.actor.actor_id, &auth.digest, &hash, now, end)
        .map_err(ApiError::from_service)?;
    Ok(recorded(
        &session.id.to_string(),
        Json(json!({"session":session,"token":token})),
    ))
}

async fn revoke(
    Extension(state): Extension<ApiState>,
    Path((_, id)): Path<(String, String)>,
    _: ApiJson<Object<Empty>>,
) -> Result<Response, ApiError> {
    let scope = owner(&state)?;
    let id = id
        .parse::<u64>()
        .ok()
        .filter(|id| (1..=i64::MAX as u64).contains(id))
        .ok_or(ApiError::BadRequest)?;
    if !state
        .checked_service()?
        .revoke_session(id, scope, now_ms()?)
        .map_err(ApiError::from_service)?
    {
        return Err(ApiError::NotFound);
    }
    Ok(recorded(&id.to_string(), Json(json!({"revoked":true}))))
}

async fn alerts(Extension(state): Extension<ApiState>) -> Result<Json<Value>, ApiError> {
    let auth = state.credential.as_ref().ok_or(ApiError::Forbidden)?;
    if !state.actor.audit_read {
        return Err(ApiError::Forbidden);
    }
    let items = state
        .checked_service()?
        .auth_alerts()
        .map_err(ApiError::from_service)?;
    let security = &auth.security;
    Ok(Json(json!({"items":items, "runtime": {
        "revision": security.revision,
        "trusted_proxy_count": security.proxies.len(),
        "notifications_enabled": security.destination.is_some(),
        "archive": security.archive,
    }, "policy": {
        "window_secs": security.policy.window_secs,
        "alert_threshold": security.policy.alert_threshold,
        "source_limit": security.policy.source_limit,
        "token_ttl_secs": security.lifetimes.token_ms / 1000,
        "session_ttl_secs": security.lifetimes.session_ms / 1000
    }})))
}
