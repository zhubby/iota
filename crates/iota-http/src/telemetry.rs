//! Authenticated historical queries.
use super::{ApiError, ApiState, authorize_actor};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query},
    http::Uri,
    routing::get,
};
use iota_storage::telemetry::{History, HistoryQuery};
use serde::Deserialize;

pub(super) fn routes() -> Router {
    Router::new()
        .route("/api/v1/sites/{site_id}/history", get(history))
        .route(
            "/api/v1/sites/{site_id}/monitoring",
            get(monitoring).merge(write(
                "metric.rule",
                |s| s.roles.contains(&Role::Admin),
                post(save),
            )),
        )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filters {
    device_id: String,
    point: String,
    from_ms: u64,
    to_ms: u64,
    buckets: Option<u32>,
}
static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

async fn history(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
    uri: Uri,
) -> Result<Json<History>, ApiError> {
    authorize_actor(&state.actor, &site, |_| true)?;
    let Query(f) = Query::<Filters>::try_from_uri(&uri).map_err(|_| ApiError::BadRequest)?;
    let buckets = f.buckets.unwrap_or(240);
    let path = {
        let service = state.checked_service()?;
        if service.site_id() != site {
            return Err(ApiError::NotFound);
        }
        let Some(path) = service.database_path().map(std::path::Path::to_owned) else {
            return service
                .history(&f.device_id, &f.point, f.from_ms, f.to_ms, buckets)
                .map(Json)
                .map_err(ApiError::from_service);
        };
        path
    };
    let permit = READERS
        .try_acquire()
        .map_err(|_| ApiError::RateLimited(1))?;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        HistoryQuery {
            site: &site,
            device: &f.device_id,
            point: &f.point,
            from: f.from_ms,
            to: f.to_ms,
            buckets,
        }
        .read_file(&path)
        .map(Json)
        .map_err(|e| ApiError::from_service(e.into()))
    })
    .await
    .map_err(|_| ApiError::Internal)??;
    drop(state.checked_service()?);
    Ok(result)
}

use super::{ApiJson, Role, accounts::Object, now_ms, recorded, write};
use axum::{response::Response, routing::post};
use iota_storage::monitoring::MetricRule;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Window {
    from_ms: Option<u64>,
    to_ms: Option<u64>,
    device_id: Option<String>,
}
async fn monitoring(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
    uri: Uri,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_actor(&state.actor, &site, |_| true)?;
    let Query(f) = Query::<Window>::try_from_uri(&uri).map_err(|_| ApiError::BadRequest)?;
    let service = state.checked_service()?;
    if service.site_id() != site {
        return Err(ApiError::NotFound);
    }
    service
        .monitoring(
            f.from_ms.unwrap_or(0),
            f.to_ms.unwrap_or(i64::MAX as u64),
            f.device_id.as_deref(),
        )
        .map(Json)
        .map_err(ApiError::from_service)
}
async fn save(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
    ApiJson(Object(rule)): ApiJson<Object<MetricRule>>,
) -> Result<Response, ApiError> {
    let mut service = state.checked_service()?;
    if service.site_id() != site {
        return Err(ApiError::NotFound);
    }
    let saved = service
        .save_metric_rule(rule, now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(recorded(
        &format!("{}#{}", saved.id, saved.revision),
        Json(saved),
    ))
}
