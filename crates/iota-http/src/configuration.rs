//! Authenticated readback plus audited, administrator-only sampling changes.
use super::{ApiError, ApiJson, ApiState, Role, accounts::Object, now_ms, recorded, write};
use axum::{
    Extension, Json, Router,
    extract::Path,
    response::Response,
    routing::{get, post},
};
use iota_site_service::configuration::ConfigChange;
use iota_storage::configuration::AgentConfiguration;

pub(super) fn routes() -> Router {
    Router::new().route(
        "/api/v1/sites/{site_id}/linux-agent/configuration",
        get(read).merge(write(
            "agent.configure",
            |s| s.roles.contains(&Role::Admin),
            post(change),
        )),
    )
}

async fn read(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
) -> Result<Json<AgentConfiguration>, ApiError> {
    let mut service = state.checked_service()?;
    if service.site_id() != site {
        return Err(ApiError::NotFound);
    }
    Ok(Json(
        service
            .agent_configuration(now_ms()?)
            .map_err(ApiError::from_service)?,
    ))
}

async fn change(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
    ApiJson(Object(input)): ApiJson<Object<ConfigChange>>,
) -> Result<Response, ApiError> {
    let mut service = state.checked_service()?;
    if service.site_id() != site {
        return Err(ApiError::NotFound);
    }
    let result = service
        .request_agent_configuration(&state.actor.actor_id, &input, now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(recorded(
        &format!(
            "{}#{}",
            result.request.target.device_id, result.request.job_id
        ),
        Json(result),
    ))
}
