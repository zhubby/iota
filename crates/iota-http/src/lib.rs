//! Authenticated HTTP queries and permission-gated actions for a local IoTA site.
//!
//! The router does not accept arbitrary commands, publish MQTT messages, or
//! replace the site service's authorization and audit layer. A caller supplies
//! a server-side user directory or a legacy bearer token and must bind the
//! returned router to an explicit local listener.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    Extension, Json, Router,
    extract::{FromRequest, Path, State},
    http::{Request, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use iota_assistant::{ApprovalRecord, FlowDraft, flow_digest};
use iota_flow_graph::PointCatalog;
use iota_site::{PersistedSite, SiteSnapshot};
use iota_site_service::{CoolingSettings, FlowReview, ServiceError, SiteService, cooling_flow};
use iota_storage::{
    ActiveFlowRecord, ApprovalAuditEntry, DraftDiscardAuditEntry, DraftRecord, FlowRunRecord,
    OutboxItem, OutboxState,
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use thiserror::Error;

mod accounts;
mod auth;
mod configuration;
mod fleet;
mod linux_agent;
mod operations;
mod proxy;
mod security;
mod security_ops;
mod sessions;
mod studio;
mod telemetry;

pub use proxy::TrustedProxies;
pub use security::{ArchiveSchedule, SecurityPolicy};

pub use auth::{
    AuthPolicy, DEFAULT_SESSION_TTL_SECS, DEFAULT_TOKEN_TTL_SECS, Role, UserDirectory,
    generate_token, token_hash, valid_actor_id, valid_lifetimes,
};
use operations::{now_ms, recorded, write};

/// Shared process health state used by the liveness and readiness endpoints.
///
/// Each flag is an atomic value so lifecycle tasks can update health without
/// taking the site service mutex or blocking request handlers. The state does
/// not contain credentials, connection handles or raw device payloads.
#[derive(Clone, Debug)]
pub struct HealthState {
    inner: Arc<HealthInner>,
}

#[derive(Debug)]
struct HealthInner {
    site_ready: AtomicBool,
    database_ready: AtomicBool,
    mqtt_ready: AtomicBool,
    broker_required: AtomicBool,
    linux_agent_ready: AtomicBool,
    agent_monitor: Mutex<linux_agent::AgentMonitor>,
    broker_listener_ready: AtomicBool,
    http_ready: AtomicBool,
    shutting_down: AtomicBool,
}

impl Default for HealthState {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthState {
    /// Creates a state where optional transports are treated as disabled.
    ///
    /// The site runtime changes `linux_agent_ready` to false before starting
    /// an enabled Agent worker. Keeping the optional component ready here
    /// preserves the standalone HTTP router contract for callers that do not
    /// configure a Linux Agent.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(HealthInner {
                site_ready: AtomicBool::new(false),
                database_ready: AtomicBool::new(false),
                mqtt_ready: AtomicBool::new(false),
                broker_required: AtomicBool::new(false),
                linux_agent_ready: AtomicBool::new(true),
                agent_monitor: Mutex::default(),
                broker_listener_ready: AtomicBool::new(false),
                http_ready: AtomicBool::new(false),
                shutting_down: AtomicBool::new(false),
            }),
        }
    }

    /// Marks whether the site identity and application service are usable.
    pub fn set_site_ready(&self, ready: bool) {
        self.inner.site_ready.store(ready, Ordering::Release);
    }

    /// Marks whether the site's durable database is usable.
    pub fn set_database_ready(&self, ready: bool) {
        self.inner.database_ready.store(ready, Ordering::Release);
    }

    /// Marks whether the MQTT transport is connected and subscribed.
    pub fn set_mqtt_ready(&self, ready: bool) {
        self.inner.mqtt_ready.store(ready, Ordering::Release);
    }

    /// Marks whether the process configuration requires a Broker listener.
    ///
    /// A listener probe is useful only when an embedded or supervised external
    /// Broker is part of this process. Standalone HTTP and transport-neutral
    /// callers leave this disabled, so their readiness contract is unchanged.
    pub fn set_broker_required(&self, required: bool) {
        self.inner
            .broker_required
            .store(required, Ordering::Release);
    }

    /// Marks whether the configured Linux Agent IPC transport is connected.
    pub fn set_linux_agent_ready(&self, ready: bool) {
        let mut monitor = self.agent_monitor();
        if !ready {
            monitor.disconnect();
        }
        self.inner.linux_agent_ready.store(ready, Ordering::Release);
    }

    /// Marks whether the configured embedded broker listener accepts TCP.
    /// This does not imply that an IoTA MQTT adapter has authenticated or
    /// subscribed to device topics.
    pub fn set_broker_listener_ready(&self, ready: bool) {
        self.inner
            .broker_listener_ready
            .store(ready, Ordering::Release);
    }

    /// Marks whether the HTTP listener is bound and accepting requests.
    pub fn set_http_ready(&self, ready: bool) {
        self.inner.http_ready.store(ready, Ordering::Release);
    }

    /// Marks the process as draining. Readiness becomes false immediately.
    pub fn begin_shutdown(&self) {
        self.inner.shutting_down.store(true, Ordering::Release);
    }

    /// Returns the current component flags for logging or tests.
    #[must_use]
    pub fn snapshot(&self) -> HealthSnapshot {
        HealthSnapshot {
            site_ready: self.inner.site_ready.load(Ordering::Acquire),
            database_ready: self.inner.database_ready.load(Ordering::Acquire),
            mqtt_ready: self.inner.mqtt_ready.load(Ordering::Acquire),
            broker_required: self.inner.broker_required.load(Ordering::Acquire),
            linux_agent_ready: self.inner.linux_agent_ready.load(Ordering::Acquire),
            broker_listener_ready: self.inner.broker_listener_ready.load(Ordering::Acquire),
            http_ready: self.inner.http_ready.load(Ordering::Acquire),
            shutting_down: self.inner.shutting_down.load(Ordering::Acquire),
        }
    }
}

/// A serializable point-in-time view of process readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct HealthSnapshot {
    /// Whether site identity and the application service are usable.
    pub site_ready: bool,
    /// Whether the durable site database is usable.
    pub database_ready: bool,
    /// Whether MQTT is connected and subscribed.
    pub mqtt_ready: bool,
    /// Whether the process configuration requires a Broker listener.
    pub broker_required: bool,
    /// Whether the configured Linux Agent IPC transport is connected. Disabled
    /// agents are represented as ready by the runtime assembly.
    pub linux_agent_ready: bool,
    /// Whether the embedded Broker listener accepts TCP.
    pub broker_listener_ready: bool,
    /// Whether the HTTP listener is bound and accepting requests.
    pub http_ready: bool,
    /// Whether the process has started graceful shutdown.
    pub shutting_down: bool,
}

impl HealthSnapshot {
    /// Returns true when the process may receive traffic.
    #[must_use]
    pub const fn is_ready(self) -> bool {
        self.site_ready
            && self.database_ready
            && self.mqtt_ready
            && (!self.broker_required || self.broker_listener_ready)
            && self.linux_agent_ready
            && self.http_ready
            && !self.shutting_down
    }
}

/// Errors while creating the HTTP application boundary.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HttpConfigError {
    /// A blank token would disable the only guard on these routes.
    #[error("bearer token must not be empty")]
    EmptyToken,
    /// A token identity must be non-empty.
    #[error("actor identity must not be empty")]
    EmptyActor,
    /// The credential cannot be used unambiguously in an HTTP header.
    #[error("invalid bearer token format")]
    InvalidToken,
    /// Each credential must belong to precisely one actor.
    #[error("duplicate bearer token")]
    DuplicateToken,
    /// A per-site directory needs unique identities and explicit role grants.
    #[error("invalid site, actor identity or role assignment")]
    InvalidDirectory,
    /// The stored authority must never fall back to legacy credentials.
    #[error("site already uses online accounts, http.manage_accounts must remain enabled")]
    ManagedRequired,
    /// Bootstrap requires a usable administrator and consistent site credentials.
    #[error("cannot initialize or restore the managed site directory")]
    AccountInitialization,
    /// A secure random credential could not be generated.
    #[error("system randomness unavailable")]
    RandomUnavailable,
    /// Absolute credential lifetimes must be positive and bounded.
    #[error("invalid token or session lifetime")]
    InvalidLifetime,
    /// HTTP source protection requires online accounts and a valid policy.
    #[error("invalid managed authentication policy")]
    InvalidAuthPolicy,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Trusted authorization context for one authenticated HTTP actor.
pub struct ActorContext {
    /// Trusted identity associated with the bearer token.
    pub actor_id: Arc<str>,
    /// Site boundary for this actor.
    pub site_id: Arc<str>,
    /// Permission to read approval and alert handling audit records.
    pub audit_read: bool,
    /// Permission to record human actions on existing host alerts, independent of workflow roles.
    pub alert_handle: bool,
    /// Permission to read drafts.
    pub draft_read: bool,
    /// Permission to create and modify drafts.
    pub draft_edit: bool,
    /// Permission to issue approvals.
    pub approve: bool,
    /// Permission to publish approved flows.
    pub publish: bool,
}

impl ActorContext {
    /// Creates an actor with all workflow permissions for one site.
    pub fn administrator(
        actor_id: impl Into<String>,
        site_id: impl Into<String>,
    ) -> Result<Self, HttpConfigError> {
        let actor_id = actor_id.into();
        let site_id = site_id.into();
        if actor_id.is_empty() || site_id.is_empty() {
            return Err(HttpConfigError::EmptyActor);
        }
        Ok(Self {
            actor_id: Arc::from(actor_id),
            site_id: Arc::from(site_id),
            alert_handle: false,
            audit_read: true,
            draft_read: true,
            draft_edit: true,
            approve: true,
            publish: true,
        })
    }

    /// Creates an actor with explicit workflow permissions.
    pub fn with_permissions(
        actor_id: impl Into<String>,
        site_id: impl Into<String>,
        audit_read: bool,
        draft_edit: bool,
        approve: bool,
        publish: bool,
    ) -> Result<Self, HttpConfigError> {
        let actor_id = actor_id.into();
        let site_id = site_id.into();
        if actor_id.is_empty() || site_id.is_empty() {
            return Err(HttpConfigError::EmptyActor);
        }
        Ok(Self {
            actor_id: Arc::from(actor_id),
            site_id: Arc::from(site_id),
            alert_handle: false,
            audit_read,
            draft_read: draft_edit,
            draft_edit,
            approve,
            publish,
        })
    }

    /// Creates an actor with independent draft read and edit permissions.
    pub fn with_draft_permissions(
        actor_id: impl Into<String>,
        site_id: impl Into<String>,
        audit_read: bool,
        draft_read: bool,
        draft_edit: bool,
        approve: bool,
        publish: bool,
    ) -> Result<Self, HttpConfigError> {
        let actor_id = actor_id.into();
        let site_id = site_id.into();
        if actor_id.is_empty() || site_id.is_empty() {
            return Err(HttpConfigError::EmptyActor);
        }
        Ok(Self {
            actor_id: Arc::from(actor_id),
            site_id: Arc::from(site_id),
            alert_handle: false,
            audit_read,
            draft_read,
            draft_edit,
            approve,
            publish,
        })
    }
}

#[derive(Clone)]
struct ApiState {
    credential: Option<auth::ManagedCredential>,
    service: SharedSiteService,
    roles: Arc<[Role]>,
    actor: ActorContext,
    health: HealthState,
    catalog: Arc<PointCatalog>,
    run_published: bool,
}

impl ApiState {
    // Only the legacy offline API may use an inline copy. Personal accounts
    // must re-read the persisted draft, including any edits or discards.
    fn check_draft_source(&self, inline: Option<&str>) -> Result<(), ApiError> {
        if !self.roles.is_empty() && inline.is_some() {
            return Err(ApiError::BadRequest);
        }
        Ok(())
    }

    // Legacy offline callers supply virtual time. Personal credentials always
    // use the station clock, including when checking an approval's lifetime.
    fn workflow_time(&self, legacy_ms: u64) -> Result<u64, ApiError> {
        if self.roles.is_empty() {
            Ok(legacy_ms)
        } else {
            now_ms()
        }
    }
}

/// The site service handle shared by HTTP queries and transport workers.
pub type SharedSiteService = Arc<Mutex<SiteService>>;

/// JSON request extractor that keeps malformed payloads inside the HTTP error
/// contract. Axum's stock `Json` rejection is otherwise rendered as a plain
/// text response before it reaches the application's stable error envelope.
struct ApiJson<T>(T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(
        request: Request<axum::body::Body>,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(request, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|_| ApiError::BadRequest)
    }
}

/// Wraps one site service in the process-local shared handle.
#[must_use]
pub fn shared_service(service: SiteService) -> SharedSiteService {
    Arc::new(Mutex::new(service))
}

/// Builds an authenticated read-only router for one site service.
///
/// The router does not bind a socket. The caller chooses a listener, and should
/// keep it on localhost or behind an explicitly configured TLS/auth boundary.
pub fn router(
    service: SiteService,
    bearer_token: impl Into<String>,
) -> Result<Router, HttpConfigError> {
    router_with_catalog(service, bearer_token, PointCatalog::new())
}

/// Builds an authenticated router with the point catalog used by draft and
/// approval validation.
pub fn router_with_catalog(
    service: SiteService,
    bearer_token: impl Into<String>,
    catalog: PointCatalog,
) -> Result<Router, HttpConfigError> {
    router_with_shared_service_and_catalog(
        shared_service(service),
        bearer_token,
        HealthState::new(),
        catalog,
    )
}

/// Builds the HTTP router with a caller-owned lifecycle health state.
///
/// The caller should mark site and database readiness after opening the service,
/// and MQTT readiness after the adapter has connected and subscribed. Health
/// endpoints are intentionally unauthenticated so a local supervisor can probe
/// them before application credentials are available.
pub fn router_with_health(
    service: SiteService,
    bearer_token: impl Into<String>,
    health: HealthState,
) -> Result<Router, HttpConfigError> {
    router_with_shared_service_and_catalog(
        shared_service(service),
        bearer_token,
        health,
        PointCatalog::new(),
    )
}

/// Builds the HTTP router over a caller-owned shared site service.
///
/// The shared handle allows a site runtime to run MQTT ingestion and command
/// dispatch beside the read-only HTTP routes while retaining one durable-store
/// connection and one in-memory projection.
pub fn router_with_shared_service(
    service: SharedSiteService,
    bearer_token: impl Into<String>,
    health: HealthState,
) -> Result<Router, HttpConfigError> {
    router_with_shared_service_and_catalog(service, bearer_token, health, PointCatalog::new())
}

/// Builds the router over shared service state and a caller-owned point
/// catalog. The catalog is cloned into process-local read-only state.
pub fn router_with_shared_service_and_catalog(
    service: SharedSiteService,
    bearer_token: impl Into<String>,
    health: HealthState,
    catalog: PointCatalog,
) -> Result<Router, HttpConfigError> {
    // Compatibility constructors intentionally expose read-only access. Write
    // capabilities must be supplied through `router_with_actor`, where the
    // caller binds a trusted actor and explicit permissions.
    let actor =
        ActorContext::with_draft_permissions("operator-1", "*", true, true, false, false, false)
            .expect("static actor context");
    router_with_actor(service, bearer_token, health, catalog, actor)
}

/// Builds the authenticated router with a trusted actor and explicit permissions.
/// The actor context is derived from server-side configuration and the request
/// body cannot override its identity or privileges.
pub fn router_with_actor(
    service: SharedSiteService,
    bearer_token: impl Into<String>,
    health: HealthState,
    catalog: PointCatalog,
    actor: ActorContext,
) -> Result<Router, HttpConfigError> {
    router_with_actor_and_run_published(service, bearer_token, health, catalog, actor, false)
}

/// Builds the authenticated router and explicitly binds the runtime's
/// `run_published` policy to the workbench response.
pub fn router_with_actor_and_run_published(
    service: SharedSiteService,
    bearer_token: impl Into<String>,
    health: HealthState,
    catalog: PointCatalog,
    actor: ActorContext,
    run_published: bool,
) -> Result<Router, HttpConfigError> {
    router_with_users(
        service,
        UserDirectory::single(bearer_token.into(), actor)?,
        health,
        catalog,
        run_published,
    )
}

/// Builds one site router with a request-scoped identity and explicit runtime policy.
pub fn router_with_users(
    service: SharedSiteService,
    users: UserDirectory,
    health: HealthState,
    catalog: PointCatalog,
    run_published: bool,
) -> Result<Router, HttpConfigError> {
    let users = users.bind(&service)?;
    let readiness = Readiness {
        service: Arc::clone(&service),
        health: health.clone(),
        probe: Arc::default(),
    };
    let access = auth::Access {
        users,
        service,
        health,
        catalog: Arc::new(catalog),
        run_published,
    };
    let device_routes = fleet::device_routes(access.service.clone());
    let private = accounts::routes()
        .merge(fleet::routes())
        .merge(studio::routes())
        .merge(configuration::routes())
        .merge(telemetry::routes())
        .merge(sessions::routes())
        .merge(security_ops::routes())
        .route("/api/v1/sites/{site_id}/me", get(auth::me))
        .route(
            "/api/v1/sites/{site_id}/audit/operations",
            get(operations::list),
        )
        .route("/api/v1/sites/{site_id}/devices", get(devices))
        .route("/api/v1/sites/{site_id}/events", get(events))
        .route(
            "/api/v1/sites/{site_id}/linux-agent/alerts",
            get(linux_agent::alerts).fallback(linux_agent::method_not_allowed),
        )
        .route(
            "/api/v1/sites/{site_id}/linux-agent/alerts/actions",
            write(
                "alert.handle",
                |a| a.actor.alert_handle,
                post(linux_agent::record_action),
            )
            .fallback(linux_agent::method_not_allowed),
        )
        .route(
            "/api/v1/sites/{site_id}/linux-agent/alerts/audit",
            get(linux_agent::audit).fallback(linux_agent::method_not_allowed),
        )
        .route(
            "/api/v1/sites/{site_id}/linux-agent/queue",
            get(linux_agent::queue).fallback(linux_agent::method_not_allowed),
        )
        .route("/api/v1/sites/{site_id}/runs", get(runs))
        .route("/api/v1/sites/{site_id}/runs/{run_id}", get(run))
        .route(
            "/api/v1/sites/{site_id}/approvals",
            get(approval_audit).merge(write(
                "approval.grant",
                |a| a.actor.approve,
                post(record_approval),
            )),
        )
        .route(
            "/api/v1/sites/{site_id}/drafts",
            get(list_drafts).merge(write(
                "draft.save",
                |a| a.actor.draft_edit,
                post(save_draft),
            )),
        )
        .route(
            "/api/v1/sites/{site_id}/drafts/{draft_id}",
            get(load_draft)
                .merge(write(
                    "draft.update",
                    |a| a.actor.draft_edit,
                    put(update_draft),
                ))
                .merge(write(
                    "draft.discard",
                    |a| a.actor.draft_edit,
                    delete(discard_draft),
                )),
        )
        .route(
            "/api/v1/sites/{site_id}/drafts/{draft_id}/simulate",
            post(simulate_draft),
        )
        .route(
            "/api/v1/sites/{site_id}/drafts/{draft_id}/approve",
            write("approval.grant", |a| a.actor.approve, post(approve_draft)),
        )
        .route(
            "/api/v1/sites/{site_id}/drafts/{draft_id}/discard-audit",
            get(discard_audit),
        )
        .route(
            "/api/v1/sites/{site_id}/approvals/{approval_id}/revoke",
            write(
                "approval.revoke",
                |a| a.actor.approve,
                post(revoke_approval),
            ),
        )
        .route(
            "/api/v1/sites/{site_id}/flows/{flow_id}/active",
            get(active_flow),
        )
        .route("/api/v1/sites/{site_id}/workbench", get(workbench))
        .route(
            "/api/v1/sites/{site_id}/compose",
            write("draft.compose", |a| a.actor.draft_edit, post(compose_flow)),
        )
        .route(
            "/api/v1/sites/{site_id}/devices/{device_id}/confirm",
            write("device.confirm", |a| a.actor.publish, post(confirm_device)),
        )
        .route(
            "/api/v1/sites/{site_id}/flows/{flow_id}/pause",
            write("flow.pause", |a| a.actor.publish, post(pause_flow)),
        )
        .route(
            "/api/v1/sites/{site_id}/flows/{flow_id}/resume",
            write("flow.resume", |a| a.actor.publish, post(resume_flow)),
        )
        .route(
            "/api/v1/sites/{site_id}/flows/{flow_id}/publish",
            write("flow.publish", |a| a.actor.publish, post(publish_flow)),
        )
        .route(
            "/api/v1/sites/{site_id}/commands/{command_id}",
            get(command),
        )
        .route_layer(middleware::from_fn_with_state(access, auth::authenticate));
    Ok(Router::new()
        .route("/", get(console_index))
        .route("/app.js", get(console_app))
        .route("/style.css", get(console_style))
        .route("/fan.svg", get(console_fan))
        .route("/rack.svg", get(console_rack))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(readiness)
        .merge(private)
        .merge(device_routes))
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ok"}))
}

// Fixed asset names let Cargo embed the versioned Vite output without a Node toolchain.
// Revalidate on every load so a site upgrade cannot leave the old client cached.
fn console_asset(mime: &'static str, content: &'static str) -> impl IntoResponse {
    (
        [("content-type", mime), ("cache-control", "no-cache")],
        content,
    )
}

async fn console_index() -> impl IntoResponse {
    console_asset(
        "text/html; charset=utf-8",
        include_str!("console-dist/index.html"),
    )
}

async fn console_app() -> impl IntoResponse {
    console_asset(
        "text/javascript; charset=utf-8",
        include_str!("console-dist/app.js"),
    )
}

async fn console_style() -> impl IntoResponse {
    console_asset(
        "text/css; charset=utf-8",
        include_str!("console-dist/style.css"),
    )
}

async fn console_fan() -> impl IntoResponse {
    console_asset("image/svg+xml", include_str!("console-dist/fan.svg"))
}

async fn console_rack() -> impl IntoResponse {
    console_asset("image/svg+xml", include_str!("console-dist/rack.svg"))
}

#[derive(Clone)]
struct Readiness {
    service: SharedSiteService,
    health: HealthState,
    probe: Arc<tokio::sync::Mutex<()>>,
}

impl Readiness {
    async fn database_available(&self) -> bool {
        if !self.health.inner.database_ready.load(Ordering::Acquire) {
            return false;
        }
        let service = Arc::clone(&self.service);
        let check = async {
            // A blocking query can outlive the HTTP deadline. Keep the permit
            // until it returns so repeated probes cannot exhaust the worker pool.
            let permit = Arc::clone(&self.probe).lock_owned().await;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                service
                    .lock()
                    .is_ok_and(|site| site.check_database_ready().is_ok())
            })
            .await
        };
        matches!(
            tokio::time::timeout(std::time::Duration::from_secs(2), check).await,
            Ok(Ok(true))
        )
    }
}

async fn readyz(State(readiness): State<Readiness>) -> impl IntoResponse {
    let connected = readiness.database_available().await;
    // Re-read lifecycle flags after the query. Never clear an independent
    // worker failure or overlook shutdown while a probe was in flight.
    let mut snapshot = readiness.health.snapshot();
    snapshot.database_ready &= connected;
    let status = if snapshot.is_ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(snapshot))
}

async fn devices(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
) -> Result<Json<SiteSnapshot>, ApiError> {
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    Ok(Json(service.snapshot(None)))
}

async fn events(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
) -> Result<Json<PersistedSite>, ApiError> {
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service.persisted().map(Json).map_err(ApiError::Service)
}

async fn runs(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<FlowRunRecord>>, ApiError> {
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .list_flow_runs()
        .map(Json)
        .map_err(ApiError::Service)
}

async fn run(
    Extension(state): Extension<ApiState>,
    Path((site_id, run_id)): Path<(String, String)>,
) -> Result<Json<FlowRunRecord>, ApiError> {
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .list_flow_runs()
        .map_err(ApiError::Service)?
        .into_iter()
        .find(|record| record.run_id == run_id)
        .map(Json)
        .ok_or(ApiError::NotFound)
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRequest {
    /// Persistent draft identity. New clients should use this field.
    #[serde(default)]
    draft_id: Option<String>,
    /// Legacy inline draft payload retained during migration.
    #[serde(default)]
    draft: Option<String>,
    approval: String,
    now_ms: u64,
    policy_version: String,
    /// Deprecated client field. The authenticated actor context is authoritative.
    #[serde(default, rename = "actor_id")]
    _actor_id: Option<String>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishRequest {
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    approval: Option<String>,
    #[serde(default)]
    draft_id: Option<String>,
    #[serde(default)]
    draft: Option<String>,
    now_ms: u64,
    #[serde(default)]
    policy_version: Option<String>,
    #[serde(default, rename = "actor_id")]
    _actor_id: Option<String>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftRequest {
    draft: String,
    now_ms: u64,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeRequest {
    flow_id: String,
    #[serde(default)]
    draft_id: Option<String>,
    #[serde(default)]
    draft_revision: Option<u64>,
    #[serde(default)]
    base_revision: Option<u64>,
    #[serde(default)]
    revision: Option<u64>,
    #[serde(flatten)]
    settings: CoolingSettings,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulateRequest {
    #[serde(default)]
    revision: Option<u64>,
    #[serde(default)]
    report_id: Option<String>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveDraftRequest {
    #[serde(default)]
    draft_revision: Option<u64>,
    #[serde(default)]
    report_id: Option<String>,
    #[serde(default)]
    now_ms: Option<u64>,
    #[serde(default)]
    policy_version: Option<String>,
    #[serde(default)]
    expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct ComposeResponse {
    draft: FlowDraft,
    review: FlowReview,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscardDraftRequest {
    now_ms: u64,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeApprovalRequest {
    approval: String,
    now_ms: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
struct ApprovalRecorded {
    approval_id: String,
}

#[derive(Clone, Debug, serde::Serialize)]
struct PublishResponse {
    flow_id: String,
    revision: u64,
    approval_id: String,
}

fn flow_devices(draft: &FlowDraft) -> Vec<String> {
    let mut devices = std::collections::BTreeSet::new();
    for node in &draft.flow.nodes {
        let point = match node {
            iota_flow_graph::Node::Sample { point, .. }
            | iota_flow_graph::Node::Set { point, .. }
            | iota_flow_graph::Node::Verify { point, .. } => Some(point),
            _ => None,
        };
        if let Some((device, _)) = point.and_then(|point| point.split_once('/')) {
            devices.insert(device.to_owned());
        }
    }
    devices.into_iter().collect()
}

/// Selects the catalog that is authoritative for a workflow operation.
///
/// A runtime with accepted device manifests must validate against the
/// confirmed live catalog. The injected catalog remains a deterministic
/// fallback for offline workbench tests and an empty site with no device
/// events. Keeping the choice in one helper prevents compose, simulation,
/// approval, and publish from using different capability snapshots.
fn validation_catalog(state: &ApiState, service: &SiteService) -> Result<PointCatalog, ApiError> {
    if service
        .registrations()
        .map_err(ApiError::from_service)?
        .is_empty()
    {
        Ok((*state.catalog).clone())
    } else {
        service.live_catalog().map_err(ApiError::from_service)
    }
}

fn approval_for_draft(
    draft: &FlowDraft,
    review: &FlowReview,
    actor_id: &str,
    now_ms: u64,
    expires_at_ms: u64,
    policy_version: &str,
) -> Result<ApprovalRecord, ApiError> {
    let digest = flow_digest(&draft.flow).map_err(|_| ApiError::BadRequest)?;
    let identity = serde_json::to_vec(&(
        draft.draft_id.as_str(),
        draft.draft_revision,
        digest.as_str(),
        review.report_id.as_str(),
        actor_id,
        policy_version,
        expires_at_ms,
    ))
    .map_err(|_| ApiError::BadRequest)?;
    let approval_id = format!("approval-{:x}", Sha256::digest(identity));
    Ok(ApprovalRecord {
        schema_version: iota_assistant::APPROVAL_SCHEMA_VERSION,
        approval_id,
        site_id: draft.site_id.clone(),
        flow_id: draft.flow_id.clone(),
        base_revision: draft.base_revision,
        draft_id: draft.draft_id.clone(),
        draft_revision: draft.draft_revision,
        flow_revision: draft.flow.revision,
        flow_digest: digest,
        device_binding: flow_devices(draft),
        simulation: draft.simulation.clone(),
        policy_version: policy_version.to_owned(),
        approver_id: actor_id.to_owned(),
        approved_at_ms: now_ms,
        expires_at_ms,
    })
}

async fn list_drafts(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<DraftRecord>>, ApiError> {
    authorize_actor(&state.actor, &site_id, |actor| actor.draft_read)?;
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .list_drafts(&state.actor.actor_id)
        .map(Json)
        .map_err(ApiError::from_service)
}

async fn compose_flow(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
    ApiJson(request): ApiJson<ComposeRequest>,
) -> Result<Response, ApiError> {
    if request.flow_id.trim().is_empty() {
        return Err(ApiError::BadRequest);
    }
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    let catalog = validation_catalog(&state, &service)?;
    let active_revision = service
        .active_flow(&request.flow_id)
        .map_err(ApiError::from_service)?
        .map(|flow| flow.revision)
        .unwrap_or(0);
    let draft_id = request
        .draft_id
        .unwrap_or_else(|| format!("{}-{}-draft", request.flow_id, state.actor.actor_id));
    let previous_revision = service
        .load_draft(&draft_id, &state.actor.actor_id)
        .map_err(ApiError::from_service)?
        .map(|draft| draft.draft_revision);
    let draft_revision = request
        .draft_revision
        .or_else(|| previous_revision.map(|revision| revision.saturating_add(1)))
        .unwrap_or(1);
    let base_revision = request.base_revision.unwrap_or(active_revision);
    let flow_revision = request
        .revision
        .unwrap_or_else(|| base_revision.saturating_add(1));
    if flow_revision <= base_revision || draft_revision == 0 {
        return Err(ApiError::BadRequest);
    }
    let flow = cooling_flow(&site_id, &request.flow_id, flow_revision, &request.settings);
    let review_draft = FlowDraft {
        schema_version: iota_assistant::DRAFT_SCHEMA_VERSION,
        draft_id: draft_id.clone(),
        site_id: site_id.clone(),
        flow_id: request.flow_id.clone(),
        base_revision,
        draft_revision,
        flow,
        simulation: iota_assistant::SimulationReference {
            input_set_id: "cooling-m2b-v1".into(),
            report_id: String::new(),
        },
    };
    let mut review = service
        .review_draft_with_catalog(&review_draft, &catalog)
        .map_err(ApiError::from_service)?;
    let mut draft = review_draft;
    draft.simulation.report_id = review.report_id.clone();
    review
        .changes
        .push(format!("草稿 {draft_id} revision {draft_revision}"));
    let draft_json = serde_json::to_string(&draft).map_err(|_| ApiError::Internal)?;
    service
        .save_draft(&draft_json, &catalog, &state.actor.actor_id, now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(recorded(&draft_id, Json(ComposeResponse { draft, review })))
}

// Approvers may review a specific candidate supplied by its author, but
// cannot enumerate, edit or fetch other people's drafts by ID alone.
fn review_candidate(
    state: &ApiState,
    service: &SiteService,
    catalog: &PointCatalog,
    draft_id: &str,
    revision: Option<u64>,
    report_id: Option<&str>,
) -> Result<ComposeResponse, ApiError> {
    let record = service
        .load_draft_record(draft_id)
        .map_err(ApiError::from_service)?;
    let other_owner = record.owner_id != state.actor.actor_id.as_ref();
    if other_owner
        && (state.roles.is_empty()
            || !state.actor.approve
            || revision.is_none()
            || report_id.is_none())
    {
        return Err(ApiError::Forbidden);
    }
    let draft: FlowDraft =
        serde_json::from_str(&record.draft_json).map_err(|_| ApiError::BadRequest)?;
    if revision.is_some_and(|v| v != draft.draft_revision)
        || (other_owner && report_id != Some(draft.simulation.report_id.as_str()))
    {
        return Err(ApiError::Conflict);
    }
    let review = service
        .review_draft_with_catalog(&draft, catalog)
        .map_err(ApiError::from_service)?;
    if report_id.is_some_and(|id| id != review.report_id) {
        return Err(ApiError::Conflict);
    }
    Ok(ComposeResponse { draft, review })
}

async fn simulate_draft(
    Extension(state): Extension<ApiState>,
    Path((site_id, draft_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<SimulateRequest>,
) -> Result<Json<ComposeResponse>, ApiError> {
    authorize_actor(&state.actor, &site_id, |actor| actor.draft_read)?;
    let service = state.checked_service()?;
    let catalog = validation_catalog(&state, &service)?;
    review_candidate(
        &state,
        &service,
        &catalog,
        &draft_id,
        request.revision,
        request.report_id.as_deref(),
    )
    .map(Json)
}

async fn approve_draft(
    Extension(state): Extension<ApiState>,
    Path((_site_id, draft_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<ApproveDraftRequest>,
) -> Result<Response, ApiError> {
    let mut service = state.checked_service()?;
    let catalog = validation_catalog(&state, &service)?;
    let ComposeResponse { draft, review } = review_candidate(
        &state,
        &service,
        &catalog,
        &draft_id,
        request.draft_revision,
        request.report_id.as_deref(),
    )?;
    if !state.roles.is_empty() && draft.simulation.report_id != review.report_id {
        return Err(ApiError::Conflict);
    }
    if !review.eligible {
        return Err(ApiError::BadRequest);
    }
    let now_ms = state.workflow_time(request.now_ms.unwrap_or(0))?;
    let expires_at_ms = request
        .expires_at_ms
        .unwrap_or_else(|| now_ms.saturating_add(3_600_000));
    let policy_version = request.policy_version.unwrap_or_else(|| "policy-v1".into());
    let approval = approval_for_draft(
        &draft,
        &review,
        &state.actor.actor_id,
        now_ms,
        expires_at_ms,
        &policy_version,
    )?;
    let approval_json = serde_json::to_string(&approval).map_err(|_| ApiError::Internal)?;
    service
        .record_saved_approval(
            &draft_id,
            &approval_json,
            &catalog,
            now_ms,
            &policy_version,
            &state.actor.actor_id,
        )
        .map_err(ApiError::from_service)?;
    Ok(recorded(&approval.approval_id, Json(&approval)))
}

async fn save_draft(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
    ApiJson(request): ApiJson<DraftRequest>,
) -> Result<Response, ApiError> {
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    let catalog = validation_catalog(&state, &service)?;
    service
        .save_draft(
            &request.draft,
            &catalog,
            &state.actor.actor_id,
            state.workflow_time(request.now_ms)?,
        )
        .map(|record| recorded(&record.draft_id, Json(&record)))
        .map_err(ApiError::from_service)
}

async fn load_draft(
    Extension(state): Extension<ApiState>,
    Path((site_id, draft_id)): Path<(String, String)>,
) -> Result<Json<DraftRecord>, ApiError> {
    authorize_actor(&state.actor, &site_id, |actor| actor.draft_read)?;
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .load_draft(&draft_id, &state.actor.actor_id)
        .map_err(ApiError::from_service)?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

async fn update_draft(
    Extension(state): Extension<ApiState>,
    Path((site_id, draft_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<DraftRequest>,
) -> Result<Response, ApiError> {
    let parsed: FlowDraft =
        serde_json::from_str(&request.draft).map_err(|_| ApiError::BadRequest)?;
    if parsed.draft_id != draft_id {
        return Err(ApiError::BadRequest);
    }
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    let catalog = validation_catalog(&state, &service)?;
    service
        .save_draft(
            &request.draft,
            &catalog,
            &state.actor.actor_id,
            state.workflow_time(request.now_ms)?,
        )
        .map(|record| recorded(&record.draft_id, Json(&record)))
        .map_err(ApiError::from_service)
}

async fn discard_draft(
    Extension(state): Extension<ApiState>,
    Path((site_id, draft_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<DiscardDraftRequest>,
) -> Result<Response, ApiError> {
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .discard_draft(
            &draft_id,
            &state.actor.actor_id,
            &state.actor.actor_id,
            state.workflow_time(request.now_ms)?,
        )
        .map_err(ApiError::from_service)?;
    Ok(recorded(&draft_id, StatusCode::NO_CONTENT))
}

async fn discard_audit(
    Extension(state): Extension<ApiState>,
    Path((site_id, draft_id)): Path<(String, String)>,
) -> Result<Json<DraftDiscardAuditEntry>, ApiError> {
    authorize_actor(&state.actor, &site_id, |actor| actor.audit_read)?;
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .draft_discard_audit(&draft_id)
        .map_err(ApiError::from_service)?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

async fn approval_audit(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<ApprovalAuditEntry>>, ApiError> {
    authorize_actor(&state.actor, &site_id, |actor| actor.audit_read)?;
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .list_approval_audit()
        .map(Json)
        .map_err(ApiError::Service)
}

async fn record_approval(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
    ApiJson(request): ApiJson<ApprovalRequest>,
) -> Result<Response, ApiError> {
    state.check_draft_source(request.draft.as_deref())?;
    let approval: ApprovalRecord =
        serde_json::from_str(&request.approval).map_err(|_| ApiError::BadRequest)?;
    if approval.approver_id != state.actor.actor_id.as_ref() {
        return Err(ApiError::Forbidden);
    }
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    let catalog = validation_catalog(&state, &service)?;
    let approval_id = if let Some(draft_id) = request.draft_id.as_deref() {
        if approval.draft_id != draft_id {
            return Err(ApiError::BadRequest);
        }
        service.record_saved_approval(
            draft_id,
            &request.approval,
            &catalog,
            state.workflow_time(request.now_ms)?,
            &request.policy_version,
            &state.actor.actor_id,
        )
    } else if let Some(draft) = request.draft.as_deref() {
        service.record_approval(
            draft,
            &request.approval,
            &catalog,
            state.workflow_time(request.now_ms)?,
            &request.policy_version,
            &state.actor.actor_id,
        )
    } else {
        return Err(ApiError::BadRequest);
    }
    .map_err(ApiError::from_service)?;
    Ok(recorded(
        &approval_id,
        Json(ApprovalRecorded {
            approval_id: approval_id.clone(),
        }),
    ))
}

async fn revoke_approval(
    Extension(state): Extension<ApiState>,
    Path((site_id, approval_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<RevokeApprovalRequest>,
) -> Result<Response, ApiError> {
    let approval: ApprovalRecord =
        serde_json::from_str(&request.approval).map_err(|_| ApiError::BadRequest)?;
    if approval.site_id != site_id || approval.approval_id != approval_id {
        return Err(ApiError::NotFound);
    }
    if approval.approver_id != state.actor.actor_id.as_ref() {
        return Err(ApiError::Forbidden);
    }
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .revoke_approval(
            &request.approval,
            state.workflow_time(request.now_ms)?,
            &state.actor.actor_id,
        )
        .map_err(ApiError::from_service)?;
    Ok(recorded(
        &approval_id,
        Json(ApprovalRecorded {
            approval_id: approval_id.clone(),
        }),
    ))
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RevisionRequest {
    revision: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
struct WorkbenchResponse {
    actor_id: String,
    permissions: WorkbenchPermissions,
    model: Option<String>,
    run_published: bool,
    devices: Vec<iota_site_service::DeviceRegistration>,
    flows: Vec<iota_storage::LiveFlow>,
    demo: bool,
}

#[derive(Clone, Debug, serde::Serialize)]
struct WorkbenchPermissions {
    audit_read: bool,
    draft_read: bool,
    draft_edit: bool,
    approve: bool,
    publish: bool,
}

async fn workbench(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
) -> Result<Json<WorkbenchResponse>, ApiError> {
    authorize_actor(&state.actor, &site_id, |actor| actor.draft_read)?;
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    Ok(Json(WorkbenchResponse {
        actor_id: state.actor.actor_id.to_string(),
        permissions: WorkbenchPermissions {
            audit_read: state.actor.audit_read,
            draft_read: state.actor.draft_read,
            draft_edit: state.actor.draft_edit,
            approve: state.actor.approve,
            publish: state.actor.publish,
        },
        model: None,
        run_published: state.run_published,
        devices: service.registrations().map_err(ApiError::from_service)?,
        flows: service.live_flows().map_err(ApiError::from_service)?,
        demo: false,
    }))
}

async fn confirm_device(
    Extension(state): Extension<ApiState>,
    Path((site_id, device_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<RevisionRequest>,
) -> Result<Response, ApiError> {
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .confirm_device(
            &device_id,
            request.revision,
            &state.actor.actor_id,
            now_ms()?,
        )
        .map_err(ApiError::from_service)?;
    Ok(recorded(&device_id, StatusCode::NO_CONTENT))
}

async fn pause_flow(
    Extension(state): Extension<ApiState>,
    Path((site_id, flow_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<RevisionRequest>,
) -> Result<Response, ApiError> {
    set_pause(state, site_id, flow_id, request.revision, true).await
}

async fn resume_flow(
    Extension(state): Extension<ApiState>,
    Path((site_id, flow_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<RevisionRequest>,
) -> Result<Response, ApiError> {
    set_pause(state, site_id, flow_id, request.revision, false).await
}

async fn set_pause(
    state: ApiState,
    site_id: String,
    flow_id: String,
    revision: u64,
    paused: bool,
) -> Result<Response, ApiError> {
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .set_flow_paused(&flow_id, revision, paused, &state.actor.actor_id, now_ms()?)
        .map_err(ApiError::from_service)?;
    Ok(recorded(&flow_id, StatusCode::NO_CONTENT))
}

async fn active_flow(
    Extension(state): Extension<ApiState>,
    Path((site_id, flow_id)): Path<(String, String)>,
) -> Result<Json<ActiveFlowRecord>, ApiError> {
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .active_flow(&flow_id)
        .map_err(ApiError::Service)?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

async fn publish_flow(
    Extension(state): Extension<ApiState>,
    Path((site_id, flow_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<PublishRequest>,
) -> Result<Response, ApiError> {
    state.check_draft_source(request.draft.as_deref())?;
    let mut service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    let catalog = validation_catalog(&state, &service)?;
    let (approval_json, draft_id) = if let Some(approval_id) = request.approval_id.as_deref() {
        let approval = service
            .load_approval_record(approval_id)
            .map_err(ApiError::from_service)?;
        if approval.site_id != site_id || approval.flow_id != flow_id {
            return Err(ApiError::NotFound);
        }
        (
            serde_json::to_string(&approval).map_err(|_| ApiError::Internal)?,
            Some(approval.draft_id),
        )
    } else if let Some(approval) = request.approval.as_deref() {
        let parsed: ApprovalRecord =
            serde_json::from_str(approval).map_err(|_| ApiError::BadRequest)?;
        if parsed.site_id != site_id || parsed.flow_id != flow_id {
            return Err(ApiError::NotFound);
        }
        (approval.to_owned(), request.draft_id.clone())
    } else {
        return Err(ApiError::BadRequest);
    };
    let approval: ApprovalRecord =
        serde_json::from_str(&approval_json).map_err(|_| ApiError::BadRequest)?;
    if approval.site_id != site_id || approval.flow_id != flow_id {
        return Err(ApiError::NotFound);
    }
    let policy_version = request
        .policy_version
        .as_deref()
        .unwrap_or(&approval.policy_version);
    let result = if let Some(draft_id) = draft_id.as_deref() {
        if approval.draft_id != draft_id {
            return Err(ApiError::BadRequest);
        }
        service.publish_reviewed(
            &approval_json,
            &catalog,
            state.workflow_time(request.now_ms)?,
            policy_version,
            &state.actor.actor_id,
            &catalog.digest(),
        )
    } else if let Some(draft) = request.draft.as_deref() {
        let draft_value: FlowDraft =
            serde_json::from_str(draft).map_err(|_| ApiError::BadRequest)?;
        if draft_value.site_id != site_id || draft_value.flow_id != flow_id {
            return Err(ApiError::NotFound);
        }
        service.publish_approved_flow(
            draft,
            &approval_json,
            &catalog,
            state.workflow_time(request.now_ms)?,
            policy_version,
            &state.actor.actor_id,
        )
    } else {
        return Err(ApiError::BadRequest);
    }
    .map_err(ApiError::from_service)?;
    Ok(recorded(
        &flow_id,
        Json(PublishResponse {
            flow_id: result.flow_id,
            revision: result.revision,
            approval_id: result.approval_id,
        }),
    ))
}

#[derive(serde::Serialize)]
struct CommandStatus {
    command_id: String,
    event_id: u64,
    topic: String,
    expires_at_ms: u64,
    attempts: u64,
    state: OutboxStateJson,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum OutboxStateJson {
    Pending,
    Dispatching,
    Sent,
    Uncertain,
    Failed,
    Expired,
}

impl From<OutboxState> for OutboxStateJson {
    fn from(value: OutboxState) -> Self {
        match value {
            OutboxState::Pending => Self::Pending,
            OutboxState::Dispatching => Self::Dispatching,
            OutboxState::Sent => Self::Sent,
            OutboxState::Uncertain => Self::Uncertain,
            OutboxState::Failed => Self::Failed,
            OutboxState::Expired => Self::Expired,
        }
    }
}

impl From<OutboxItem> for CommandStatus {
    fn from(value: OutboxItem) -> Self {
        Self {
            command_id: value.command_id,
            event_id: value.event_id,
            topic: value.topic,
            expires_at_ms: value.expires_at_ms,
            attempts: value.attempts,
            state: value.state.into(),
        }
    }
}

async fn command(
    Extension(state): Extension<ApiState>,
    Path((site_id, command_id)): Path<(String, String)>,
) -> Result<Json<CommandStatus>, ApiError> {
    let service = state.checked_service()?;
    if service.site_id() != site_id {
        return Err(ApiError::NotFound);
    }
    service
        .command(&command_id)
        .map_err(ApiError::Service)?
        .map(CommandStatus::from)
        .map(Json)
        .ok_or(ApiError::NotFound)
}

fn authorize_actor(
    actor: &ActorContext,
    site_id: &str,
    allowed: impl FnOnce(&ActorContext) -> bool,
) -> Result<(), ApiError> {
    // Site mismatch is intentionally hidden as 404 to avoid leaking another
    // tenant's existence. Permission failure on the actor's site is 403.
    if actor.site_id.as_ref() != "*" && actor.site_id.as_ref() != site_id {
        return Err(ApiError::NotFound);
    }
    if allowed(actor) {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

#[derive(Debug)]
enum ApiError {
    AuthUnavailable,
    RateLimited(u64),
    AuditUnavailable,
    OutcomeUnknown,
    Unauthorized,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    BadRequest,
    Conflict,
    Internal,
    Service(ServiceError),
}

impl ApiError {
    fn from_service(error: ServiceError) -> Self {
        match error {
            ServiceError::ApprovalValidation(_) => Self::BadRequest,
            ServiceError::Storage(iota_storage::StorageError::InvalidFleet) => Self::BadRequest,
            ServiceError::Storage(iota_storage::StorageError::FleetConflict) => Self::Conflict,
            ServiceError::Storage(iota_storage::StorageError::FleetDenied) => Self::Forbidden,
            ServiceError::Storage(iota_storage::StorageError::ApprovalNotFound(_)) => {
                Self::NotFound
            }
            ServiceError::Storage(
                iota_storage::StorageError::AgentConfigurationConflict
                | iota_storage::StorageError::AlertConflict
                | iota_storage::StorageError::AccountConflict
                | iota_storage::StorageError::ApprovalAlreadyConsumed(_)
                | iota_storage::StorageError::ApprovalRevoked(_)
                | iota_storage::StorageError::ApprovalAuditConflict(_)
                | iota_storage::StorageError::ActiveFlowRevisionConflict { .. }
                | iota_storage::StorageError::PublishedRevisionConflict
                | iota_storage::StorageError::DraftRevisionConflict { .. }
                | iota_storage::StorageError::DraftDiscarded(_),
            ) => Self::Conflict,
            ServiceError::Storage(
                iota_storage::StorageError::HealthAlertNotFound
                | iota_storage::StorageError::DraftNotFound(_),
            ) => Self::NotFound,
            ServiceError::Storage(iota_storage::StorageError::DraftOwnerMismatch) => {
                Self::Forbidden
            }
            ServiceError::Storage(
                iota_storage::StorageError::InvalidTelemetry
                | iota_storage::StorageError::InvalidAgentConfiguration
                | iota_storage::StorageError::InvalidOperationQuery
                | iota_storage::StorageError::InvalidAlertAction
                | iota_storage::StorageError::InvalidHealthAlertQuery
                | iota_storage::StorageError::EmptyDraftIdentity
                | iota_storage::StorageError::EmptyApprovalIdentity
                | iota_storage::StorageError::InvalidApprovalAction,
            ) => Self::BadRequest,
            ServiceError::Storage(iota_storage::StorageError::SiteMismatch) => Self::NotFound,
            other => Self::Service(other),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // Keep a machine-readable code and a deliberately bounded message at
        // every HTTP failure boundary. Service and database details are logged
        // locally and are never returned to an unauthenticated caller.
        let retry_after = match &self {
            Self::RateLimited(seconds) => Some(*seconds),
            _ => None,
        };
        let (status, code, message) = match self {
            Self::AuthUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "auth_unavailable",
                "authentication protection unavailable",
            ),
            Self::RateLimited(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many authentication failures",
            ),
            Self::AuditUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "audit_unavailable",
                "operation could not be started",
            ),
            Self::OutcomeUnknown => (
                StatusCode::SERVICE_UNAVAILABLE,
                "outcome_unknown",
                "verify operation outcome before retrying",
            ),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "bearer authentication required",
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "actor is not authorized",
            ),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found", "resource not found"),
            Self::MethodNotAllowed => (
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "method not allowed",
            ),
            Self::BadRequest => (StatusCode::BAD_REQUEST, "bad_request", "request is invalid"),
            Self::Conflict => (
                StatusCode::CONFLICT,
                "conflict",
                "request conflicts with current state",
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal server error",
            ),
            Self::Service(error) => {
                eprintln!("iota-http service error: {error}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "service_error",
                    "service failure",
                )
            }
        };
        let mut response = (
            status,
            Json(serde_json::json!({
                "error": {
                    "code": code,
                    "message": message,
                }
            })),
        )
            .into_response();
        let headers = response.headers_mut();
        headers.insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        if let Some(seconds) = retry_after {
            headers.insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(seconds),
            );
        }
        response
    }
}

/// Serves a router until a caller-owned shutdown future resolves.
///
/// Axum stops accepting new connections once the future resolves and lets
/// in-flight requests finish according to its graceful shutdown behavior.
pub async fn serve_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: F,
) -> Result<(), std::io::Error>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
