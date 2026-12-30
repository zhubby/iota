//! Live-only clock and opt-in device alerts. No outbox drain during replay.
use super::{
    ConfigError, RuntimeError,
    notify::{NotificationPolicy, Notifier},
    unix_time_ms,
};
use iota_http::SharedSiteService;
use std::{env, time::Duration};

pub(super) fn prepare(service: &SharedSiteService) -> Result<Option<Notifier>, RuntimeError> {
    let notifier = match env::var("IOTA_METRIC_WEBHOOK") {
        Err(env::VarError::NotPresent) => None,
        Err(_) => return Err(ConfigError::Invalid("invalid metric webhook".into()).into()),
        Ok(url) => Some(
            NotificationPolicy {
                url,
                token_env: env::var_os("IOTA_METRIC_TOKEN").map(|_| "IOTA_METRIC_TOKEN".into()),
                timeout_secs: 5,
                max_attempts: 5,
            }
            .prepare()
            .map_err(ConfigError::Invalid)?,
        ),
    };
    service
        .lock()
        .map_err(|_| RuntimeError::PolicyAudit)?
        .bind_metric_destination(notifier.as_ref().map(|n| n.destination().to_owned()));
    Ok(notifier)
}

pub(super) async fn maintain(service: SharedSiteService, notifier: Option<Notifier>) {
    let mut clock = tokio::time::interval(Duration::from_secs(1));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        clock.tick().await;
        let shared = service.clone();
        let pending = tokio::task::spawn_blocking(move || {
            shared.lock().ok()?.poll_metrics(unix_time_ms()).ok()
        })
        .await;
        match pending {
            Ok(Some(Some(job))) => {
                if let Some(sender) = &notifier {
                    let success = sender.send_metric(&job).await;
                    let shared = service.clone();
                    if !matches!(
                        tokio::task::spawn_blocking(move || shared
                            .lock()
                            .ok()?
                            .finish_metric(&job, success, unix_time_ms())
                            .ok())
                        .await,
                        Ok(Some(()))
                    ) {
                        eprintln!("IoTA device notification receipt unavailable");
                    }
                }
            }
            Ok(Some(None)) => {}
            _ => eprintln!("IoTA device monitoring database unavailable"),
        }
    }
}
