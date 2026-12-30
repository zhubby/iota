//! Resolve the site's HTTP identities before starting any transport.

use std::{collections::HashSet, env};

use iota_http::{ActorContext, Role, UserDirectory, valid_actor_id};
use serde::{Deserialize, Deserializer, Serialize};

use super::{ConfigError, HttpSection, RuntimeError};

/// One server-controlled operator identity. Credentials stay outside configuration.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HttpUser {
    /// Stable per-person identifier recorded in site audit entries.
    pub actor_id: String,
    /// Name of the process environment variable containing this user's token.
    pub token_env: String,
    /// Explicit role grants, independent of the single-user permission settings.
    pub roles: Vec<Role>,
    /// Disabled users retain their identifiers but cannot authenticate.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
}

const fn enabled_by_default() -> bool {
    true
}

// Only an omitted list selects single-user mode. In particular, an explicit
// JSON/YAML null must not silently reactivate a shared credential.
pub(super) fn deserialize_users<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<HttpUser>>, D::Error> {
    // The layered config reader coerces numeric booleans and accepts maps
    // as unit enum variants (including {admin = false}). Preserve the actual
    // input types so that only a list of role names grants permissions.
    let mut users = Vec::new();
    for user in Vec::<serde_json::Value>::deserialize(deserializer)? {
        if !user
            .get("roles")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|roles| roles.iter().all(serde_json::Value::is_string))
        {
            return Err(serde::de::Error::custom(
                "expected a list of HTTP role names",
            ));
        }
        users.push(
            serde_json::from_value(user)
                .map_err(|_| serde::de::Error::custom("invalid http.users entry or role name"))?,
        );
    }
    Ok(Some(users))
}

pub(super) fn deserialize_manage_accounts<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    serde_json::Value::deserialize(deserializer)?
        .as_bool()
        .ok_or_else(|| serde::de::Error::custom("http.manage_accounts must be a boolean"))
}

// The config source accepts implicit conversions. Preserve the original types
// and reject explicit null, arrays and unknown security options.
pub(super) fn strict_table<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    if !value.is_object() {
        return Err(serde::de::Error::custom("expected an HTTP security table"));
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("invalid HTTP security table"))
}

// Do not let the layered reader coerce booleans, strings or floats into
// limits, or turn explicit null into a request to disable a safety feature.
pub(super) fn strict_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let raw = serde_json::Value::deserialize(deserializer)?;
    serde_json::from_value(raw)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("invalid HTTP security setting"))
}

pub(super) fn deserialize_seconds<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<u64, D::Error> {
    serde_json::Value::deserialize(deserializer)?
        .as_u64()
        .ok_or_else(|| serde::de::Error::custom("expected integer seconds"))
}

pub(super) fn valid_variable(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn token(variable: &str) -> Result<String, RuntimeError> {
    let token = env::var(variable).map_err(|_| RuntimeError::MissingToken {
        variable: variable.to_owned(),
    })?;
    if token.trim().is_empty() {
        return Err(RuntimeError::EmptyToken {
            variable: variable.to_owned(),
        });
    }
    Ok(token)
}

impl HttpSection {
    pub(super) fn validate_users(&self) -> Result<(), ConfigError> {
        if !self.manage_accounts
            && (self.trusted_proxies.is_some()
                || self.audit_archive.is_some()
                || self.auth_notification.is_some())
        {
            return Err(ConfigError::Invalid("trusted proxies, audit archives and authentication notifications require http.manage_accounts=true".into()));
        }
        if let Some(entries) = &self.trusted_proxies {
            iota_http::TrustedProxies::parse(entries).map_err(ConfigError::Invalid)?;
        }
        if let Some(policy) = &self.audit_archive {
            policy.validate().map_err(ConfigError::Invalid)?;
        }
        if let Some(policy) = &self.auth_notification {
            policy.validate().map_err(ConfigError::Invalid)?;
            if policy.token_env.as_ref().is_some_and(|key| {
                key == &self.token_env
                    || self
                        .users
                        .iter()
                        .flatten()
                        .any(|user| user.token_env == *key)
            }) {
                return Err(ConfigError::Invalid(
                    "authentication notification requires a dedicated token variable".into(),
                ));
            }
        }
        if let Some(policy) = self.escalation {
            if !self.manage_accounts || !policy.is_valid() {
                return Err(ConfigError::Invalid(
                    "http.escalation requires managed accounts, 1 <= high_ack_secs <= warning_ack_secs <= 86400 and resolution_secs in 1..=2592000".into(),
                ));
            }
            if policy.notify && self.auth_notification.is_none() {
                return Err(ConfigError::Invalid(
                    "http.escalation.notify requires http.auth_notification".into(),
                ));
            }
        }
        if let Some(policy) = self.security {
            if !self.manage_accounts {
                return Err(ConfigError::Invalid(
                    "http.security requires http.manage_accounts=true".into(),
                ));
            }
            if !policy.is_valid() {
                return Err(ConfigError::Invalid(
                    "http.security requires window_secs in 1..3600 and alert_threshold and source_limit in 1..10000".into(),
                ));
            }
        }
        if !iota_http::valid_lifetimes(self.token_ttl_secs, self.session_ttl_secs) {
            return Err(ConfigError::Invalid(
                "http.token_ttl_secs must be 1..31536000 and http.session_ttl_secs 1..2592000"
                    .into(),
            ));
        }
        let Some(users) = &self.users else {
            // Restore-only mode, checked against the site before opening any transport.
            if self.manage_accounts {
                return Ok(());
            }
            if self.token_env.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "http.token_env must not be empty".into(),
                ));
            }
            if self.actor_id.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "http.actor_id must not be empty".into(),
                ));
            }
            return Ok(());
        };

        if !users.iter().any(|user| user.enabled) {
            return Err(ConfigError::Invalid(
                "http.users requires at least one enabled user".into(),
            ));
        }
        if self.manage_accounts
            && !users
                .iter()
                .any(|u| u.enabled && u.roles.contains(&Role::Admin))
        {
            return Err(ConfigError::Invalid(
                "http.manage_accounts requires an enabled bootstrap admin".into(),
            ));
        }
        let mut actors = HashSet::new();
        let mut variables = HashSet::new();
        for user in users {
            if !valid_actor_id(&user.actor_id) || !actors.insert(&user.actor_id) {
                return Err(ConfigError::Invalid(
                    "invalid or duplicate http.users actor_id".into(),
                ));
            }
            if !valid_variable(&user.token_env) || !variables.insert(&user.token_env) {
                return Err(ConfigError::Invalid(
                    "invalid or duplicate http.users token_env".into(),
                ));
            }
            let mut roles = HashSet::new();
            if user.roles.is_empty() || !user.roles.iter().all(|role| roles.insert(role)) {
                return Err(ConfigError::Invalid(
                    "http.users requires nonempty, distinct roles".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn directory(
        &self,
        site_id: &str,
        legacy_token: Option<String>,
    ) -> Result<UserDirectory, RuntimeError> {
        if let Some(users) = &self.users {
            let mut active = Vec::new();
            for user in users.iter().filter(|user| user.enabled) {
                active.push((
                    user.actor_id.clone(),
                    token(&user.token_env)?,
                    user.roles.clone(),
                ));
            }
            let directory = UserDirectory::new(site_id, active)?;
            if self.manage_accounts {
                let disabled = users
                    .iter()
                    .filter(|u| !u.enabled)
                    .map(|u| (u.actor_id.clone(), u.roles.clone()))
                    .collect();
                return Ok(directory.managed().with_disabled_accounts(disabled));
            }
            return Ok(directory);
        }
        if self.manage_accounts {
            return Err(ConfigError::Invalid(
                "first managed startup requires http.users with an enabled admin".into(),
            )
            .into());
        }

        let token = match legacy_token {
            Some(value) => value,
            None => token(&self.token_env)?,
        };
        let mut actor = ActorContext::with_draft_permissions(
            self.actor_id.clone(),
            site_id,
            self.audit_read,
            self.draft_read,
            self.draft_edit,
            self.approve,
            self.publish,
        )?;
        actor.alert_handle = self.alert_handle;
        Ok(UserDirectory::single(token, actor)?)
    }
}
