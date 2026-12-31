//! One atomic revision for HTTP, archive maintenance and notification delivery.
use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::Router;
use iota_http::{
    ArchiveSchedule, HttpConfigError, SecurityPolicy, SharedSiteService, TrustedProxies,
    UserDirectory, serve_with_shutdown,
};
use iota_storage::{
    PolicyFingerprints, PolicyRejection, PolicySummary, StorageError, TimescaleDbConfig,
};
use sha2::{Digest, Sha256};
use tokio::{net::TcpListener, sync::watch, task::spawn_blocking};

use super::{
    ConfigError, HttpSection, RuntimeError, SiteConfig, archive::ArchivePolicy, notify::Notifier,
    unix_time_ms,
};

struct Snapshot {
    http: Arc<SecurityPolicy>,
    archive: Option<ArchivePolicy>,
    notifier: Option<Notifier>,
    summary: PolicySummary,
    fingerprints: PolicyFingerprints,
}

impl Snapshot {
    fn prepare(http: &HttpSection, revision: u64) -> Result<Self, RuntimeError> {
        let proxies = TrustedProxies::parse(http.trusted_proxies.as_deref().unwrap_or_default())
            .map_err(ConfigError::Invalid)?;
        let notifier = http
            .auth_notification
            .as_ref()
            .map(|config| config.prepare())
            .transpose()
            .map_err(ConfigError::Invalid)?;
        let archive = http.audit_archive.clone();
        let auth = http.security.unwrap_or_default();
        let notification = http.auth_notification.as_ref();
        let escalation = http.escalation.unwrap_or_default();
        let summary = PolicySummary {
            window_secs: auth.window_secs,
            alert_threshold: auth.alert_threshold,
            source_limit: auth.source_limit,
            token_ttl_secs: http.token_ttl_secs,
            session_ttl_secs: http.session_ttl_secs,
            trusted_proxy_count: proxies.len(),
            notifications_enabled: notification.is_some(),
            notification_timeout_secs: notification.map(|n| n.timeout_secs),
            notification_max_attempts: notification.map(|n| n.max_attempts),
            high_ack_secs: Some(escalation.high_ack_secs),
            warning_ack_secs: Some(escalation.warning_ack_secs),
            resolution_secs: Some(escalation.resolution_secs),
            escalation_notify: Some(escalation.notify),
            notification_authenticated: notification.is_some_and(|n| n.token_env.is_some()),
            archive_interval_secs: archive.as_ref().map(|a| a.interval_secs),
            archive_keep_last: archive.as_ref().map(|a| a.keep_last),
            archive_max_age_days: archive.as_ref().map(|a| a.max_age_days),
        };
        // Compare the canonical endpoint and the variable name only. Credential
        // material never enters the audit representation, even as a digest.
        let digest = |value: Option<&str>| Sha256::digest(value.unwrap_or_default()).into();
        let fingerprints = PolicyFingerprints {
            trusted_proxies: digest(Some(
                &http
                    .trusted_proxies
                    .as_deref()
                    .unwrap_or_default()
                    .join("\n"),
            )),
            notification_url: digest(notifier.as_ref().map(Notifier::destination)),
            notification_token_env: digest(notification.and_then(|n| n.token_env.as_deref())),
            archive_directory: digest(archive.as_ref().and_then(|a| a.directory.to_str())),
        };
        let policy =
            SecurityPolicy::new(auth, http.token_ttl_secs, http.session_ttl_secs, proxies)?
                .with_services(
                    revision,
                    notifier.as_ref().map(|n| n.destination().to_owned()),
                    archive.as_ref().map(|a| ArchiveSchedule {
                        interval_secs: a.interval_secs,
                        keep_last: a.keep_last,
                        max_age_days: a.max_age_days,
                    }),
                );
        Ok(Self {
            http: Arc::new(policy),
            archive,
            notifier,
            summary,
            fingerprints,
        })
    }
}

fn audit_policy(
    shared: &SharedSiteService,
    revision: u64,
    decision: Result<&Snapshot, PolicyRejection>,
) -> Result<(), StorageError> {
    let mut service = shared.lock().map_err(|_| StorageError::BackendPoisoned)?;
    service
        .record_policy_with_destination(
            unix_time_ms(),
            revision,
            decision.map(|s| (&s.summary, &s.fingerprints)),
            decision
                .ok()
                .and_then(|s| s.notifier.as_ref())
                .map(Notifier::destination),
        )
        .map_err(|_| StorageError::InvalidOperation)?;
    Ok(())
}

type Updates = watch::Receiver<Arc<Snapshot>>;

pub(super) struct SecurityRuntime {
    active: Option<watch::Sender<Arc<Snapshot>>>,
    shared: SharedSiteService,
    database: Option<TimescaleDbConfig>,
    #[cfg(unix)]
    reload: Option<Reload>,
}

impl SecurityRuntime {
    pub(super) fn prepare(
        config: &SiteConfig,
        path: Option<PathBuf>,
        shared: &SharedSiteService,
        database: Option<TimescaleDbConfig>,
    ) -> Result<Self, RuntimeError> {
        // An injected service has no independently verified snapshot target.
        if database.is_none() && config.http.audit_archive.is_some() {
            return Err(ConfigError::Invalid(
                "automatic audit archives require the site's TimescaleDB connection target".into(),
            )
            .into());
        }
        let active = if config.http.manage_accounts {
            Some(watch::channel(Arc::new(Snapshot::prepare(&config.http, 1)?)).0)
        } else {
            None
        };
        #[cfg(not(unix))]
        let _ = path;
        Ok(Self {
            #[cfg(unix)]
            reload: path
                .filter(|_| active.is_some())
                .map(|p| Reload::new(config, p, database.is_some()))
                .transpose()?,
            active,
            database,
            shared: Arc::clone(shared),
        })
    }

    pub(super) fn bind(&self, users: UserDirectory) -> Result<UserDirectory, HttpConfigError> {
        let Some(active) = &self.active else {
            return Ok(users);
        };
        let current = active.subscribe();
        users.with_security_source(move || current.borrow().http.clone())
    }

    pub(super) async fn audit_startup(&self) -> Result<(), RuntimeError> {
        let Some(active) = &self.active else {
            return Ok(());
        };
        let startup = Arc::clone(&active.borrow());
        let shared = Arc::clone(&self.shared);
        spawn_blocking(move || {
            advance_deadlines(&shared)?;
            audit_policy(&shared, 1, Ok(&startup))
        })
        .await
        .map_err(|_| RuntimeError::PolicyAudit)?
        .map_err(|_| RuntimeError::PolicyAudit)
    }

    pub(super) async fn serve(
        self,
        listener: TcpListener,
        app: Router,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let http = serve_with_shutdown(listener, app, shutdown);
        let Some(active) = self.active else {
            return http.await;
        };
        let deadlines = maintain_deadlines(active.subscribe(), Arc::clone(&self.shared));
        let archive =
            maintain_archives(active.subscribe(), Arc::clone(&self.shared), self.database);
        let notifications = deliver_notifications(active.subscribe(), Arc::clone(&self.shared));
        let serve = async move {
            #[cfg(unix)]
            let result = if let Some(reload) = self.reload {
                tokio::select! {
                    result = http => result,
                    never = reload.run(&active, Arc::clone(&self.shared)) => match never {},
                }
            } else {
                http.await
            };
            #[cfg(not(unix))]
            let result = http.await;
            // Closing the only sender lets workers finish in-flight I/O and exit.
            drop(active);
            result
        };
        let (result, (), (), ()) = tokio::join!(serve, archive, notifications, deadlines);
        result
    }
}

#[cfg(unix)]
struct Reload {
    signal: tokio::signal::unix::Signal,
    path: PathBuf,
    initial: SiteConfig,
    can_archive: bool,
}

#[cfg(unix)]
impl Reload {
    fn new(config: &SiteConfig, path: PathBuf, can_archive: bool) -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            signal: signal(SignalKind::hangup())?,
            path,
            initial: config.clone(),
            can_archive,
        })
    }

    // Explicit allowlist. Newly introduced settings are restart-only by default.
    fn read(
        path: PathBuf,
        mut initial: SiteConfig,
        revision: u64,
    ) -> Result<Snapshot, PolicyRejection> {
        let next =
            super::load_timescaledb_config(path).map_err(|_| PolicyRejection::InvalidConfig)?;
        let http = &next.http;
        initial.http.security = http.security;
        initial.http.escalation = http.escalation;
        initial.http.session_ttl_secs = http.session_ttl_secs;
        initial.http.token_ttl_secs = http.token_ttl_secs;
        initial
            .http
            .trusted_proxies
            .clone_from(&http.trusted_proxies);
        initial.http.audit_archive.clone_from(&http.audit_archive);
        initial
            .http
            .auth_notification
            .clone_from(&http.auth_notification);
        if initial != next {
            return Err(PolicyRejection::RestartRequired);
        }
        Snapshot::prepare(http, revision).map_err(|_| PolicyRejection::PreparationFailed)
    }

    async fn run(
        mut self,
        active: &watch::Sender<Arc<Snapshot>>,
        shared: SharedSiteService,
    ) -> std::convert::Infallible {
        let mut revision = 1;
        while self.signal.recv().await.is_some() {
            let path = self.path.clone();
            let initial = self.initial.clone();
            let can_archive = self.can_archive;
            let shared = Arc::clone(&shared);
            let publish = active.clone();
            // A graceful shutdown cannot cancel publication between the audit
            // commit and the watch update: both happen in the same worker.
            let next = spawn_blocking(move || {
                let candidate = Self::read(path, initial, revision + 1).and_then(|snapshot| {
                    if !can_archive && snapshot.archive.is_some() {
                        return Err(PolicyRejection::RestartRequired);
                    }
                    Ok(snapshot)
                });
                let effective = if candidate.is_ok() {
                    revision + 1
                } else {
                    revision
                };
                audit_policy(&shared, effective, candidate.as_ref().map_err(|e| *e))?;
                if let Ok(snapshot) = candidate {
                    publish.send_replace(Arc::new(snapshot));
                    Ok::<_, StorageError>(true)
                } else {
                    Ok(false)
                }
            })
            .await;
            match next {
                Ok(Ok(true)) => {
                    revision += 1;
                    eprintln!("iota: security policy reloaded, revision {revision}");
                }
                // A parser diagnostic can include raw input. Never log it.
                Ok(Ok(false)) => {
                    eprintln!("iota: security reload rejected, keeping revision {revision}")
                }
                _ => eprintln!(
                    "iota: policy audit unavailable, security reload rejected, keeping revision {revision}"
                ),
            }
        }
        std::future::pending().await
    }
}

// Read the next policy on reload or timeout. Never retain a watch borrow across I/O.
async fn wait(updates: &mut Updates, delay: Option<Duration>) -> bool {
    match delay {
        None => updates.changed().await.is_ok(),
        Some(delay) => tokio::select! {
            biased;
            change = updates.changed() => change.is_ok(),
            _ = tokio::time::sleep(delay) => true,
        },
    }
}

async fn maintain_archives(
    mut updates: Updates,
    shared: SharedSiteService,
    database: Option<TimescaleDbConfig>,
) {
    let Some(database) = database else {
        return;
    };
    loop {
        let config = updates.borrow_and_update().archive.clone();
        let delay = if let Some(config) = config {
            let target = database.clone();
            let service = Arc::clone(&shared);
            let result = spawn_blocking(move || {
                let site = service
                    .lock()
                    .map_err(|_| "site service unavailable")?
                    .site_id()
                    .to_owned();
                // Read the snapshot on its own connection without holding the service lock.
                let result = config.maintain(&target, &site, unix_time_ms());
                // A poll before the next deadline is not evidence of recovery.
                if !matches!(result, Ok((false, _)))
                    && !service.lock().is_ok_and(|mut service| {
                        service
                            .record_archive_result(unix_time_ms(), result.is_ok())
                            .is_ok()
                    })
                {
                    eprintln!("iota: automatic archive status unavailable");
                }
                result
            })
            .await;
            Some(match result {
                Ok(Ok((created, delay))) => {
                    if created {
                        eprintln!("iota: automatic audit snapshot verified");
                    }
                    delay
                }
                _ => {
                    eprintln!("iota: automatic audit maintenance failed, retrying in 60s");
                    Duration::from_secs(60)
                }
            })
        } else {
            None
        };
        if !wait(&mut updates, delay).await {
            break;
        }
    }
}

fn advance_deadlines(shared: &SharedSiteService) -> Result<(), StorageError> {
    let mut service = shared.lock().map_err(|_| StorageError::BackendPoisoned)?;
    let now = unix_time_ms();
    service
        .maintain_security_deadlines(now)
        .map_err(|error| match error {
            iota_site_service::ServiceError::Storage(error) => error,
            _ => StorageError::InvalidOperation,
        })?;
    Ok(())
}

// Independent of the HTTP sender: a slow or disabled webhook must never delay
// human deadlines. The initial pass runs before the first HTTP request.
async fn maintain_deadlines(mut updates: Updates, shared: SharedSiteService) {
    while wait(&mut updates, Some(Duration::from_secs(1))).await {
        let target = Arc::clone(&shared);
        if !matches!(
            spawn_blocking(move || advance_deadlines(&target)).await,
            Ok(Ok(()))
        ) {
            eprintln!("iota: security deadline maintenance unavailable");
        }
    }
}

async fn deliver_notifications(mut updates: Updates, shared: SharedSiteService) {
    loop {
        let notifier = updates.borrow_and_update().notifier.clone();
        let delay = if let Some(notifier) = notifier {
            Some(
                match notifier
                    .deliver_due(Arc::clone(&shared), unix_time_ms())
                    .await
                {
                    Ok(true) => Duration::from_millis(100),
                    Ok(false) => Duration::from_secs(1),
                    Err(message) => {
                        eprintln!("iota: {message}");
                        Duration::from_secs(1)
                    }
                },
            )
        } else {
            None
        };
        if !wait(&mut updates, delay).await {
            break;
        }
    }
}
