//! Static credentials and request-scoped identities from the managed site directory.

use std::{collections::HashSet, net::SocketAddr, sync::Arc};

use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, Request, State, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use iota_flow_graph::PointCatalog;
use iota_site_service::SiteService;
use iota_storage::{AccountRecord, SessionInfo};
pub use iota_storage::{AuthPolicy, valid_actor_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{
    ActorContext, ApiError, ApiState, HealthState, HttpConfigError, SecurityPolicy,
    SharedSiteService, security::PolicySource,
};

/// Additive grants for one site. All authenticated users may inspect site telemetry.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read site telemetry and Linux Agent status.
    Viewer,
    /// Acknowledge, annotate and resolve Linux Agent alerts.
    Operator,
    /// Read operation, approval, discard and alert audits.
    Auditor,
    /// Compose and modify owned drafts.
    Editor,
    /// Issue and revoke approvals.
    Approver,
    /// Publish flows, control live flow state and confirm devices.
    Publisher,
    /// All of the above, subject to resource and workflow checks.
    Admin,
}

impl Role {
    pub(super) fn parse(name: &str) -> Option<Self> {
        Self::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name))
            .ok()
    }

    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Auditor => "auditor",
            Self::Editor => "editor",
            Self::Approver => "approver",
            Self::Publisher => "publisher",
            Self::Admin => "admin",
        }
    }
}

#[derive(Clone)]
struct Identity {
    actor: ActorContext,
    roles: Arc<[Role]>,
}

impl Identity {
    fn from_roles(site_id: &str, id: String, roles: Vec<Role>) -> Self {
        let grants = |role| roles.contains(&Role::Admin) || roles.contains(&role);
        let actor = ActorContext {
            actor_id: Arc::from(id),
            site_id: Arc::from(site_id),
            audit_read: grants(Role::Auditor),
            alert_handle: grants(Role::Operator),
            draft_read: grants(Role::Editor) || grants(Role::Approver) || grants(Role::Publisher),
            draft_edit: grants(Role::Editor),
            approve: grants(Role::Approver),
            publish: grants(Role::Publisher),
        };
        Self {
            actor,
            roles: roles.into(),
        }
    }
}

#[derive(Clone)]
pub(super) struct ManagedCredential {
    pub revision: u64,
    pub digest: [u8; 32],
    pub token_end: u64,
    pub session: Option<SessionInfo>,
    pub security: Arc<SecurityPolicy>,
}

/// Managed personal credentials default to thirty days.
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;
/// Interactive sessions default to eight hours, capped by their parent.
pub const DEFAULT_SESSION_TTL_SECS: u64 = 8 * 3600;

/// Deployment and embedded routers accept the same bounded, positive durations.
pub fn valid_lifetimes(token_secs: u64, session_secs: u64) -> bool {
    (1..=365 * 86400).contains(&token_secs) && (1..=30 * 86400).contains(&session_secs)
}

#[derive(Clone, Copy)]
pub(super) struct Lifetimes {
    pub token_ms: u64,
    pub session_ms: u64,
}

impl Default for Lifetimes {
    fn default() -> Self {
        Self {
            token_ms: DEFAULT_TOKEN_TTL_SECS * 1000,
            session_ms: DEFAULT_SESSION_TTL_SECS * 1000,
        }
    }
}

struct User {
    token_hash: [u8; 32],
    identity: Identity,
}

/// Site authentication configuration. A managed directory is only a bootstrap
/// source. After binding, all authorization decisions use the current database.
#[derive(Clone)]
pub struct UserDirectory {
    site_id: Arc<str>,
    users: Arc<[User]>,
    managed: bool,
    security: Arc<SecurityPolicy>,
    source: Option<PolicySource>,
    disabled: Vec<(String, Vec<Role>)>,
}

/// Generate a new, independent bearer token for one-time delivery.
pub fn generate_token() -> Result<String, HttpConfigError> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|_| HttpConfigError::RandomUnavailable)?;
    Ok(secret.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Validate the HTTP bearer format and derive its storage verifier.
pub fn token_hash(token: &str) -> Result<[u8; 32], HttpConfigError> {
    if token.trim().is_empty() {
        return Err(HttpConfigError::EmptyToken);
    }
    if !token.bytes().all(|b| b.is_ascii_graphic() && b != b',') {
        return Err(HttpConfigError::InvalidToken);
    }
    Ok(Sha256::digest(token.as_bytes()).into())
}

impl UserDirectory {
    /// Resolves enabled (actor ID, bearer token, roles) tuples into site grants.
    pub fn new(
        site_id: &str,
        users: Vec<(String, String, Vec<Role>)>,
    ) -> Result<Self, HttpConfigError> {
        if users.is_empty() || site_id.trim().is_empty() || site_id == "*" {
            return Err(HttpConfigError::InvalidDirectory);
        }
        let mut actors = HashSet::new();
        let mut tokens = HashSet::new();
        let mut entries = Vec::with_capacity(users.len());
        for (id, token, roles) in users {
            if !valid_actor_id(&id) || !actors.insert(id.clone()) {
                return Err(HttpConfigError::InvalidDirectory);
            }
            if roles.is_empty() || roles.iter().collect::<HashSet<_>>().len() != roles.len() {
                return Err(HttpConfigError::InvalidDirectory);
            }
            let token_hash = token_hash(&token)?;
            if !tokens.insert(token_hash) {
                return Err(HttpConfigError::DuplicateToken);
            }
            entries.push(User {
                token_hash,
                identity: Identity::from_roles(site_id, id, roles),
            });
        }
        Ok(Self {
            site_id: Arc::from(site_id),
            users: entries.into(),
            managed: false,
            security: Arc::default(),
            source: None,
            disabled: vec![],
        })
    }

    /// Preserves explicit single-user grants without assigning implicit roles.
    pub fn single(token: String, actor: ActorContext) -> Result<Self, HttpConfigError> {
        if actor.actor_id.trim().is_empty() || actor.site_id.trim().is_empty() {
            return Err(HttpConfigError::EmptyActor);
        }
        Ok(Self {
            site_id: actor.site_id.clone(),
            managed: false,
            security: Arc::default(),
            source: None,
            disabled: vec![],
            users: Arc::new([User {
                token_hash: token_hash(&token)?,
                identity: Identity {
                    actor,
                    roles: Arc::from([]),
                },
            }]),
        })
    }

    /// Opts in to online management, importing the configured users only once.
    #[must_use]
    pub fn managed(mut self) -> Self {
        self.managed = true;
        self
    }

    /// Also reserve disabled identities during first import, without credentials.
    #[must_use]
    pub fn with_disabled_accounts(mut self, accounts: Vec<(String, Vec<Role>)>) -> Self {
        self.disabled = accounts;
        self
    }

    /// Requires a previously initialized directory. Never imports credentials.
    #[must_use]
    pub fn restore_managed(site_id: &str) -> Self {
        Self {
            site_id: Arc::from(site_id),
            users: Arc::from([]),
            managed: true,
            security: Arc::default(),
            source: None,
            disabled: vec![],
        }
    }

    /// Configure source limits for this site's managed identity directory.
    pub fn with_auth_policy(mut self, policy: AuthPolicy) -> Result<Self, HttpConfigError> {
        if !self.managed || self.source.is_some() || !policy.is_valid() {
            return Err(HttpConfigError::InvalidAuthPolicy);
        }
        Arc::make_mut(&mut self.security).policy = policy;
        Ok(self)
    }

    /// Set the lifetimes of newly issued managed credentials in seconds.
    pub fn with_lifetimes(
        mut self,
        token_secs: u64,
        session_secs: u64,
    ) -> Result<Self, HttpConfigError> {
        if self.source.is_some() || !valid_lifetimes(token_secs, session_secs) {
            return Err(HttpConfigError::InvalidLifetime);
        }
        Arc::make_mut(&mut self.security).lifetimes = Lifetimes {
            token_ms: token_secs * 1000,
            session_ms: session_secs * 1000,
        };
        Ok(self)
    }

    /// Use the site's shared policy snapshot for bootstrap and each new request.
    pub fn with_security_source(
        mut self,
        source: impl Fn() -> Arc<SecurityPolicy> + Send + Sync + 'static,
    ) -> Result<Self, HttpConfigError> {
        if !self.managed {
            return Err(HttpConfigError::InvalidAuthPolicy);
        }
        self.source = Some(Arc::new(source));
        Ok(self)
    }

    fn snapshot(&self) -> Arc<SecurityPolicy> {
        self.source
            .as_ref()
            .map_or_else(|| self.security.clone(), |read| read())
    }

    pub(super) fn bind(self, shared: &SharedSiteService) -> Result<Self, HttpConfigError> {
        let failure = || HttpConfigError::AccountInitialization;
        let mut service = shared.lock().map_err(|_| failure())?;
        let existing = service.accounts().map_err(|_| failure())?;
        if !self.managed {
            return if existing.is_empty() {
                Ok(self)
            } else {
                Err(HttpConfigError::ManagedRequired)
            };
        }
        if self.site_id.as_ref() != service.site_id()
            || self.users.iter().any(|u| u.identity.roles.is_empty())
        {
            return Err(HttpConfigError::InvalidDirectory);
        }
        let end = super::now_ms()
            .map_err(|_| failure())?
            .checked_add(self.snapshot().lifetimes.token_ms)
            .ok_or_else(failure)?;
        if existing.is_empty() {
            let seed = |id: &str, roles: &[Role], token_hash: Option<[u8; 32]>| AccountRecord {
                actor_id: id.to_owned(),
                roles: roles.iter().map(|r| r.name().to_owned()).collect(),
                enabled: token_hash.is_some(),
                token_expires_at_ms: token_hash.map(|_| end),
                token_hash,
                revision: 1,
            };
            let mut records: Vec<_> = self
                .users
                .iter()
                .map(|u| {
                    seed(
                        &u.identity.actor.actor_id,
                        &u.identity.roles,
                        Some(u.token_hash),
                    )
                })
                .collect();
            records.extend(
                self.disabled
                    .iter()
                    .map(|(id, roles)| seed(id, roles, None)),
            );
            service
                .initialize_accounts(&records)
                .map_err(|_| failure())?;
        } else {
            service.ensure_token_expiry(end).map_err(|_| failure())?;
        }
        Ok(Self {
            security: self.security,
            source: self.source,
            ..Self::restore_managed(service.site_id())
        })
    }

    fn authenticate(
        &self,
        headers: &HeaderMap,
        service: &SiteService,
        security: &Arc<SecurityPolicy>,
    ) -> Result<(Identity, Option<ManagedCredential>), ApiError> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let token = values
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|_| values.next().is_none())
            .ok_or(ApiError::Unauthorized)?;
        let digest = token_hash(token).map_err(|_| ApiError::Unauthorized)?;
        if self.managed {
            let now = super::now_ms()?;
            let (session, account) = if let Some(account) = service
                .account_by_token(&digest)
                .map_err(ApiError::from_service)?
            {
                if !valid_credential(&account, &digest, now) {
                    return Err(ApiError::Unauthorized);
                }
                (None, account)
            } else {
                let (session, account) = service
                    .session_by_token(&digest, now)
                    .map_err(ApiError::from_service)?
                    .ok_or(ApiError::Unauthorized)?;
                (Some(session), account)
            };
            let roles = account
                .roles
                .iter()
                .map(|r| Role::parse(r))
                .collect::<Option<Vec<_>>>()
                .ok_or(ApiError::Internal)?;
            let identity = Identity::from_roles(service.site_id(), account.actor_id, roles);
            return Ok((
                identity,
                Some(ManagedCredential {
                    revision: account.revision,
                    token_end: account.token_expires_at_ms.ok_or(ApiError::Unauthorized)?,
                    session,
                    security: security.clone(),
                    digest,
                }),
            ));
        }
        let mut found = None;
        for user in self.users.iter() {
            if bool::from(user.token_hash.ct_eq(&digest)) {
                found = Some(user.identity.clone());
            }
        }
        let identity = found.ok_or(ApiError::Unauthorized)?;
        if service.has_accounts().map_err(ApiError::from_service)? {
            return Err(ApiError::Unauthorized);
        }
        Ok((identity, None))
    }
}

fn valid_credential(account: &AccountRecord, digest: &[u8; 32], now: u64) -> bool {
    account.active_at(now)
        && account
            .token_hash
            .is_some_and(|hash| bool::from(hash.ct_eq(digest)))
}

impl ApiState {
    pub(super) fn can_manage_accounts(&self) -> bool {
        self.credential.is_some() && self.roles.contains(&Role::Admin)
    }

    // Body extraction may have yielded after authentication. Check again under
    // the very same lock held through the subsequent site operation.
    pub(super) fn checked_service(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, SiteService>, ApiError> {
        let service = self.service.lock().map_err(|_| ApiError::Internal)?;
        if let Some(auth) = &self.credential {
            let now = super::now_ms()?;
            let account = if let Some(session) = &auth.session {
                service
                    .session_by_token(&auth.digest, now)
                    .map_err(ApiError::from_service)?
                    .filter(|(live, _)| {
                        live.id == session.id && live.actor_id == self.actor.actor_id.as_ref()
                    })
                    .map(|(_, account)| account)
            } else {
                service
                    .account(&self.actor.actor_id)
                    .map_err(ApiError::from_service)?
                    .filter(|a| valid_credential(a, &auth.digest, now))
            }
            .ok_or(ApiError::Unauthorized)?;
            if account.revision != auth.revision {
                return Err(ApiError::Forbidden);
            }
        } else if service.has_accounts().map_err(ApiError::from_service)? {
            return Err(ApiError::Unauthorized);
        }
        Ok(service)
    }
}

#[derive(Clone)]
pub(super) struct Access {
    pub users: UserDirectory,
    pub service: SharedSiteService,
    pub health: HealthState,
    pub catalog: Arc<PointCatalog>,
    pub run_published: bool,
}

#[derive(Deserialize)]
pub(super) struct SitePath {
    site_id: String,
}

pub(super) async fn authenticate(
    State(access): State<Access>,
    path: Result<Path<SitePath>, PathRejection>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let (Identity { actor, roles }, credential) = {
        let mut service = access.service.lock().map_err(|_| ApiError::Internal)?;
        // All decisions for a request use the same revision, even across a reload.
        let security = access.users.snapshot();
        // Never let a different site path act as an unmetered credential check.
        let (identity, credential) = if access.users.managed {
            let Path(target) = path.as_ref().map_err(|_| ApiError::BadRequest)?;
            if target.site_id != service.site_id() {
                return Err(ApiError::NotFound);
            }
            let direct = request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0.ip());
            let peer = security.proxies.resolve(direct, request.headers());
            let policy = security.policy;
            let now = super::now_ms()?;
            if let Some(delay) = service
                .auth_retry_after(peer, now, policy)
                .map_err(|_| ApiError::AuthUnavailable)?
            {
                return Err(ApiError::RateLimited(delay));
            }
            let result = access
                .users
                .authenticate(request.headers(), &service, &security);
            if matches!(result, Err(ApiError::Unauthorized)) {
                service
                    .record_peer_failure_with_notification(
                        peer,
                        now,
                        policy,
                        security.destination.as_deref(),
                    )
                    .map_err(|_| {
                        eprintln!("iota-http: could not persist authentication counters");
                        ApiError::AuthUnavailable
                    })?;
            }
            result?
        } else {
            access
                .users
                .authenticate(request.headers(), &service, &security)?
        };
        let Path(SitePath { site_id }) = path.map_err(|_| ApiError::BadRequest)?;
        let bound = identity.actor.site_id.as_ref();
        if (bound != "*" && bound != site_id) || service.site_id() != site_id {
            return Err(ApiError::NotFound);
        }
        (identity, credential)
    };
    request.headers_mut().remove(header::AUTHORIZATION);
    request.extensions_mut().insert(ApiState {
        credential,
        actor,
        roles,
        service: access.service,
        health: access.health,
        catalog: access.catalog,
        run_published: access.run_published,
    });
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) async fn me(
    Extension(state): Extension<ApiState>,
    Path(site_id): Path<String>,
) -> impl IntoResponse {
    let actor = &state.actor;
    let mut me = serde_json::json!({
        "site_id": site_id, "actor_id": actor.actor_id.as_ref(), "roles": state.roles.as_ref(),
        "permissions": {
            "audit_read": actor.audit_read, "alert_handle": actor.alert_handle,
            "draft_read": actor.draft_read, "draft_edit": actor.draft_edit,
            "approve": actor.approve, "publish": actor.publish,
        }
    });
    if let Some(auth) = &state.credential {
        me["account_revision"] = auth.revision.into();
        me["token_expires_at_ms"] = auth.token_end.into();
        me["session_id"] = auth.session.as_ref().map(|s| s.id).into();
        me["session_expires_at_ms"] = auth.session.as_ref().map(|s| s.expires_at_ms).into();
        me["permissions"]["account_manage"] = state.can_manage_accounts().into();
    }
    Json(me)
}
