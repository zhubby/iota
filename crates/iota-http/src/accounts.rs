//! Managed account actions. Only the issuance response contains a bearer secret.

use super::{
    ApiError, ApiJson, ApiState, Role, auth::token_hash, now_ms, recorded, valid_actor_id, write,
};
use axum::{
    Extension, Json, Router,
    extract::Path,
    response::Response,
    routing::{get, post},
};
use iota_storage::AccountRecord;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};

// Derived structs also accept positional arrays. Restrict writes to named fields
// and let the derived deserializer reject duplicate, missing and unknown keys.
pub(super) struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Fields<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Fields<T> {
            type Value = Object<T>;

            fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                fmt.write_str("an account request object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(Fields(std::marker::PhantomData))
    }
}

#[derive(Clone, Copy)]
enum Action {
    Create,
    Roles,
    Disable,
    Enable,
    Issue,
    Revoke,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Create => "account.create",
            Self::Roles => "account.roles",
            Self::Disable => "account.disable",
            Self::Enable => "account.enable",
            Self::Issue => "account.issue",
            Self::Revoke => "account.revoke",
        }
    }
}

pub(super) fn routes() -> Router {
    let mut routes = Router::new()
        .route(
            "/api/v1/sites/{site_id}/accounts",
            get(list).merge(write(
                Action::Create.name(),
                ApiState::can_manage_accounts,
                post(create),
            )),
        )
        .route(
            "/api/v1/sites/{site_id}/accounts/{actor_id}/roles",
            write(
                Action::Roles.name(),
                ApiState::can_manage_accounts,
                post(roles),
            ),
        );
    for (suffix, action) in [
        ("disable", Action::Disable),
        ("enable", Action::Enable),
        ("issue", Action::Issue),
        ("revoke", Action::Revoke),
    ] {
        routes = routes.route(
            &format!("/api/v1/sites/{{site_id}}/accounts/{{actor_id}}/{suffix}"),
            write(
                action.name(),
                ApiState::can_manage_accounts,
                post(change).layer(Extension(action)),
            ),
        );
    }
    routes
}

// Deliberately project only public fields. The storage record cannot be serialized.
#[derive(Serialize)]
struct Account {
    actor_id: String,
    roles: Vec<String>,
    enabled: bool,
    has_token: bool,
    token_expires_at_ms: Option<u64>,
    revision: u64,
}

impl From<AccountRecord> for Account {
    fn from(record: AccountRecord) -> Self {
        Self {
            actor_id: record.actor_id,
            roles: record.roles,
            enabled: record.enabled,
            has_token: record.token_hash.is_some(),
            token_expires_at_ms: record.token_expires_at_ms,
            revision: record.revision,
        }
    }
}

#[derive(Serialize)]
struct Directory {
    items: Vec<Account>,
}

async fn list(Extension(state): Extension<ApiState>) -> Result<Json<Directory>, ApiError> {
    if !state.can_manage_accounts() {
        return Err(ApiError::Forbidden);
    }
    let accounts = state
        .checked_service()?
        .accounts()
        .map_err(ApiError::from_service)?;
    Ok(Json(Directory {
        items: accounts.into_iter().map(Account::from).collect(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    actor_id: String,
    roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roles {
    expected_revision: u64,
    roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    expected_revision: u64,
}

#[derive(Serialize)]
struct Updated {
    account: Account,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
}

fn validated_roles(roles: Vec<String>) -> Result<Vec<String>, ApiError> {
    if roles.is_empty()
        || roles
            .iter()
            .enumerate()
            .any(|(i, role)| roles[..i].contains(role) || Role::parse(role).is_none())
    {
        return Err(ApiError::BadRequest);
    }
    Ok(roles)
}

async fn create(
    Extension(state): Extension<ApiState>,
    ApiJson(Object(input)): ApiJson<Object<Create>>,
) -> Result<Response, ApiError> {
    update(
        &state,
        input.actor_id,
        Action::Create,
        0,
        Some(validated_roles(input.roles)?),
    )
}

async fn roles(
    Extension(state): Extension<ApiState>,
    Path((_, id)): Path<(String, String)>,
    ApiJson(Object(input)): ApiJson<Object<Roles>>,
) -> Result<Response, ApiError> {
    update(
        &state,
        id,
        Action::Roles,
        input.expected_revision,
        Some(validated_roles(input.roles)?),
    )
}

async fn change(
    Extension(state): Extension<ApiState>,
    Extension(action): Extension<Action>,
    Path((_, id)): Path<(String, String)>,
    ApiJson(Object(input)): ApiJson<Object<Revision>>,
) -> Result<Response, ApiError> {
    update(&state, id, action, input.expected_revision, None)
}

fn update(
    state: &ApiState,
    actor_id: String,
    action: Action,
    expected: u64,
    roles: Option<Vec<String>>,
) -> Result<Response, ApiError> {
    if !valid_actor_id(&actor_id) {
        return Err(ApiError::BadRequest);
    }
    if actor_id == state.actor.actor_id.as_ref() {
        return Err(ApiError::Conflict);
    }
    let operator = state.credential.as_ref().ok_or(ApiError::Forbidden)?;
    let mut service = state.checked_service()?;
    let current = service.account(&actor_id).map_err(ApiError::from_service)?;
    let mut next = match (action, current) {
        (Action::Create, None) => AccountRecord {
            actor_id: actor_id.clone(),
            roles: vec![],
            enabled: true,
            token_hash: None,
            token_expires_at_ms: None,
            revision: 1,
        },
        (Action::Create, Some(_)) => return Err(ApiError::Conflict),
        (_, None) => return Err(ApiError::NotFound),
        (_, Some(mut account)) => {
            if account.revision != expected {
                return Err(ApiError::Conflict);
            }
            account.revision = expected.checked_add(1).ok_or(ApiError::Conflict)?;
            account
        }
    };
    if let Some(roles) = roles {
        next.roles = roles;
    }
    let now = now_ms()?;
    let token = match action {
        Action::Create | Action::Issue | Action::Enable => {
            let token = super::generate_token().map_err(|_| ApiError::Internal)?;
            next.token_expires_at_ms = Some(
                now.checked_add(operator.security.lifetimes.token_ms)
                    .ok_or(ApiError::Internal)?,
            );
            next.enabled = true;
            next.token_hash = Some(token_hash(&token).map_err(|_| ApiError::Internal)?);
            Some(token)
        }
        Action::Disable | Action::Revoke => {
            next.enabled = matches!(action, Action::Revoke);
            next.token_hash = None;
            next.token_expires_at_ms = None;
            None
        }
        Action::Roles => None,
    };
    // Storage validates the transition and both revisions again in one transaction.
    service
        .change_account(
            &next,
            &state.actor.actor_id,
            operator.revision,
            action.name(),
            now,
        )
        .map_err(ApiError::from_service)?;
    Ok(recorded(
        &actor_id,
        Json(Updated {
            account: next.into(),
            token,
        }),
    ))
}
