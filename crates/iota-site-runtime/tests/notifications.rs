//! Loopback-only checks for opt-in authentication webhook delivery.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use iota_site_runtime::notify::NotificationPolicy;
use iota_storage::{AuthPolicy, SqliteSiteStore};
use serde_json::{Value, json};

fn policy(url: &str) -> NotificationPolicy {
    serde_json::from_value(json!({"url":url})).unwrap()
}

#[test]
fn webhook_url_and_environment_validation_do_not_disclose_secrets() {
    for url in [
        "http://example.org/",
        "http://localhost/",
        "http://127.1",
        "http://2130706433",
        "http://192.0.2.1",
        "http://[2001:db8::2]/",
        "https://user:example@host/",
        "https://@host/",
        "https://host/?secret",
        "https://host/#fragment",
        "https://host:0",
        "https://host/a b",
        "file:///tmp/file",
        "https:///path",
    ] {
        let config = policy(url);
        assert!(!config.validate().unwrap_err().contains(url));
        assert!(!format!("{config:?}").contains(url));
    }
    for url in [
        "http://127.0.0.1/",
        "http://[::1]:8080/path",
        "https://example.org/",
    ] {
        let config = policy(url);
        assert_eq!(config.timeout_secs, 5);
        config.validate().unwrap();
    }
    let mut config = policy("https://example.org/private-path");
    config.timeout_secs = 0;
    assert!(config.validate().is_err());
    config.timeout_secs = 31;
    assert!(config.validate().is_err());
    config.timeout_secs = 30;
    config.token_env = Some("invalid=name".into());
    assert!(config.validate().is_err());
    config.token_env = Some("IOTA_TEST_MISSING_AUTH_WEBHOOK_VALUE".into());
    assert!(config.prepare().is_err());
    assert!(
        serde_json::from_value::<NotificationPolicy>(json!({
            "url":"https://example.org", "token":"unsupported"
        }))
        .is_err()
    );
}

#[tokio::test]
async fn local_delivery_deduplicates_retries_across_restart_and_never_follows_redirects() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("site.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = policy(&format!("http://{}/alerts", listener.local_addr().unwrap()));
    let notifier = config.prepare().unwrap();
    assert!(!format!("{notifier:?}").contains(&config.url));
    let messages = Arc::new(Mutex::new(Vec::new()));
    let captured = messages.clone();
    let receiver = Router::new().route(
        "/alerts",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let captured = captured.clone();
            async move {
                let mut captured = captured.lock().unwrap();
                captured.push((headers, body));
                let status = match captured.len() {
                    1 => StatusCode::TEMPORARY_REDIRECT,
                    2 => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::NO_CONTENT,
                };
                (status, [("location", "/alerts")])
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });

    let mut db = SqliteSiteStore::open(&path).unwrap();
    let threshold = AuthPolicy {
        alert_threshold: 2,
        ..Default::default()
    };
    let peer = Some("192.0.2.1".parse().unwrap());
    for now in [100, 110, 120] {
        db.record_peer_failure_with_notification(
            "lab",
            peer,
            now,
            threshold,
            Some(notifier.destination()),
        )
        .unwrap();
    }
    drop(db);
    let replacement = policy(&format!("{}/other", config.url)).prepare().unwrap();
    assert!(!replacement.deliver_due(&path, "lab", 120).await.unwrap());
    assert!(!notifier.deliver_due(&path, "other", 120).await.unwrap());
    assert!(!notifier.deliver_due(&path, "lab", 109).await.unwrap());
    let error = notifier.deliver_due(&path, "lab", 120).await.unwrap_err();
    assert!(!error.contains(&config.url));
    assert_eq!(messages.lock().unwrap().len(), 1);
    drop(notifier);

    let restarted = config.prepare().unwrap();
    assert!(!restarted.deliver_due(&path, "lab", 5119).await.unwrap());
    assert!(restarted.deliver_due(&path, "lab", 5120).await.is_err());
    assert!(!restarted.deliver_due(&path, "lab", 15_119).await.unwrap());
    assert!(restarted.deliver_due(&path, "lab", 15_120).await.unwrap());
    assert!(!restarted.deliver_due(&path, "lab", 200_000).await.unwrap());
    server.abort();

    let messages = messages.lock().unwrap();
    assert_eq!(messages.len(), 3);
    let event_id = messages[0].1["event_id"].as_str().unwrap();
    assert_eq!(event_id.len(), 64);
    for (headers, body) in messages.iter() {
        assert!(!headers.contains_key("authorization"));
        assert_eq!(headers["idempotency-key"], event_id);
        assert_eq!(
            *body,
            json!({
                "event":"iota.auth_alert.v1","event_id": event_id,"site_id":"lab",
                "first_at_ms":100,"triggered_at_ms":110,"alert_threshold":2,
                "window_secs":60,"failures":2,
            })
        );
    }
}

#[tokio::test]
async fn stalled_receiver_times_out_and_releases_lease_for_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("site.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = policy(&format!("http://{}/alerts", listener.local_addr().unwrap()));
    config.timeout_secs = 1;
    let notifier = config.prepare().unwrap();
    let mut db = SqliteSiteStore::open(&path).unwrap();
    db.record_peer_failure_with_notification(
        "lab",
        None,
        1,
        AuthPolicy {
            alert_threshold: 1,
            ..Default::default()
        },
        Some(notifier.destination()),
    )
    .unwrap();
    // The OS accepts the loopback connection; no HTTP response is sent.
    let attempt = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        notifier.deliver_due(&path, "lab", 1),
    )
    .await
    .expect("webhook deadline must bound a stalled receiver");
    assert!(attempt.unwrap_err().contains("retry scheduled"));
    assert!(
        db.claim_auth_notification("lab", notifier.destination(), 5_001)
            .unwrap()
            .is_some()
    );
    drop(listener);
}
