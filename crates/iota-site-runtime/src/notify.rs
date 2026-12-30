//! Opt-in authentication and escalation alerts. HTTP runs outside the service lock and all
//! SQLite transactions. Pending events are bound to one canonical endpoint.

use std::{env, fmt, net::IpAddr, path::Path, time::Duration};

use iota_storage::{
    AuthNotification, DEFAULT_NOTIFICATION_ATTEMPTS, MAX_NOTIFICATION_ATTEMPTS, SqliteSiteStore,
};
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const INVALID_URL: &str =
    "notification requires HTTPS or loopback HTTP without credentials, query or fragment";
const STORE_ERROR: &str = "authentication notification outbox unavailable";
const EVENT: &str = "iota.auth_alert.v1";
const ESCALATION: &str = "iota.security_escalation.v1";

/// Optional webhook. The receiver must deduplicate events by Idempotency-Key.
#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NotificationPolicy {
    /// TLS webhook URL, or plain HTTP on an explicit loopback address.
    pub url: String,
    /// Environment variable holding a dedicated bearer token, if required.
    #[serde(
        default,
        deserialize_with = "super::http_users::strict_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_env: Option<String>,
    /// Maximum duration of one delivery, 1–30 seconds.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Automatic attempts per round, including the first claim.
    #[serde(default = "default_attempts")]
    pub max_attempts: u64,
}

fn default_attempts() -> u64 {
    DEFAULT_NOTIFICATION_ATTEMPTS
}

fn default_timeout() -> u64 {
    5
}

impl fmt::Debug for NotificationPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationPolicy")
            .field("authenticated", &self.token_env.is_some())
            .field("timeout_secs", &self.timeout_secs)
            .field("max_attempts", &self.max_attempts)
            .finish_non_exhaustive()
    }
}

impl NotificationPolicy {
    fn endpoint(&self) -> Result<Url, String> {
        let url = Url::parse(&self.url).map_err(|_| INVALID_URL)?;
        let (scheme, rest) = self.url.split_once("://").ok_or(INVALID_URL)?;
        if !scheme.eq_ignore_ascii_case(url.scheme()) {
            return Err(INVALID_URL.into());
        }
        let authority = rest.split('/').next().unwrap_or_default();
        // Parse the supplied authority as well as the normalized URL. This
        // excludes abbreviated and integer IPv4 spellings such as 127.1.
        let host = url.host_str().ok_or(INVALID_URL)?;
        let loopback = host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|addr| addr.is_loopback())
            && (authority == host || authority.parse::<std::net::SocketAddr>().is_ok());
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
            || authority.is_empty()
            || authority.contains('@')
            || self
                .url
                .contains(|c: char| c.is_control() || c.is_whitespace() || c == '\\')
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.port() == Some(0)
        {
            return Err(INVALID_URL.into());
        }
        Ok(url)
    }

    fn validated_endpoint(&self) -> Result<Url, String> {
        if !(1..=MAX_NOTIFICATION_ATTEMPTS).contains(&self.max_attempts) {
            return Err(format!(
                "notification max_attempts must be in 1..{MAX_NOTIFICATION_ATTEMPTS}"
            ));
        }
        if !(1..=30).contains(&self.timeout_secs) {
            return Err("notification timeout_secs must be in 1..30".into());
        }
        if self
            .token_env
            .as_deref()
            .is_some_and(|name| !super::http_users::valid_variable(name))
        {
            return Err("invalid notification token_env name".into());
        }
        self.endpoint()
    }

    /// Check configuration without reading secrets or opening a connection.
    pub fn validate(&self) -> Result<(), String> {
        self.validated_endpoint().map(|_| ())
    }

    /// Resolve the credential once, before publishing the new configuration.
    pub fn prepare(&self) -> Result<Notifier, String> {
        let url = self.validated_endpoint()?;
        let token = self
            .token_env
            .as_deref()
            .map(|name| {
                env::var(name)
                    .ok()
                    .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic()))
                    .ok_or("notification token missing or invalid")
            })
            .transpose()?;
        let destination = format!("{:x}", Sha256::digest(url.as_str()));
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(self.timeout_secs))
            .build()
            .map_err(|_| "notification HTTP client unavailable")?;
        Ok(Notifier {
            client,
            url,
            token,
            destination,
            max_attempts: self.max_attempts,
        })
    }
}

/// Prepared client for one endpoint. Never log its URL, credentials or HTTP errors.
#[derive(Clone)]
pub struct Notifier {
    client: Client,
    url: Url,
    token: Option<String>,
    destination: String,
    max_attempts: u64,
}

impl fmt::Debug for Notifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notifier").finish_non_exhaustive()
    }
}

impl Notifier {
    /// Opaque key stored in the outbox instead of a URL or credential.
    pub fn destination(&self) -> &str {
        &self.destination
    }

    pub(super) async fn send_metric(&self, job: &iota_storage::monitoring::MetricDelivery) -> bool {
        let key = format!("{:x}", Sha256::digest(job.body.to_string().as_bytes()));
        let mut request = self
            .client
            .post(self.url.clone())
            .header("Idempotency-Key", key)
            .json(&job.body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token)
        }
        request
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }

    async fn send(&self, job: &AuthNotification) -> bool {
        let mut digest = Sha256::new();
        let mut body = if let Some(event) = job.escalation() {
            digest.update(ESCALATION);
            digest.update(job.site_id.as_bytes());
            digest.update(event.incident_id.to_be_bytes());
            digest.update(job.triggered_at_ms.to_be_bytes());
            digest.update(event.stage.as_bytes());
            serde_json::json!({
                "event": ESCALATION,
                "site_id": job.site_id,
                "incident_id": event.incident_id,
                "kind": event.kind,
                "stage": event.stage,
                "severity": event.severity,
                "deadline_ms": job.triggered_at_ms,
            })
        } else {
            digest.update(EVENT);
            digest.update(job.site_id.as_bytes());
            digest.update(job.first_at_ms.to_be_bytes());
            serde_json::json!({
                "event": EVENT,
                "site_id": job.site_id,
                "first_at_ms": job.first_at_ms,
                "triggered_at_ms": job.triggered_at_ms,
                "window_secs": job.window_secs,
                "alert_threshold": job.alert_threshold,
                "failures": job.alert_threshold,
            })
        };
        let event_id = format!("{:x}", digest.finalize());
        body["event_id"] = serde_json::json!(event_id);
        let mut request = self
            .client
            .post(self.url.clone())
            .header("Idempotency-Key", &event_id)
            .json(&body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        request
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }

    /// Process at most one due notification. Returns false on an idle poll.
    /// All errors are sanitized. Cancellation leaves an expiring lease.
    pub async fn deliver_due(
        &self,
        database: &Path,
        site: &str,
        now_ms: u64,
    ) -> Result<bool, String> {
        let path = database.to_owned();
        let site = site.to_owned();
        let destination = self.destination.clone();
        let limit = self.max_attempts;
        // Keep the connection (but no transaction) until settlement, so that a
        // replaced database file cannot receive an acknowledgement for another.
        let job = tokio::task::spawn_blocking(move || {
            let store = SqliteSiteStore::open_for_recovery(path)?;
            store
                .claim_auth_notification_with_limit(&site, &destination, now_ms, limit)
                .map(|job| job.map(|job| (store, job)))
        })
        .await
        .map_err(|_| STORE_ERROR)?
        .map_err(|_| STORE_ERROR)?;
        let Some((store, job)) = job else {
            return Ok(false);
        };
        let final_attempt = job.is_final_attempt();
        let escalation = job.escalation().is_some();
        let delivered = self.send(&job).await;
        tokio::task::spawn_blocking(move || store.finish_auth_notification(job, delivered))
            .await
            .map_err(|_| STORE_ERROR)?
            .map_err(|_| STORE_ERROR)?;
        if !delivered && escalation {
            return Err(if final_attempt {
                "escalation notification moved to dead letters"
            } else {
                "escalation notification failed, retry scheduled"
            }
            .into());
        }
        if !delivered && final_attempt {
            return Err("authentication notification moved to dead letters".into());
        }
        if !delivered {
            return Err("authentication notification failed, retry scheduled".into());
        }
        Ok(true)
    }
}
