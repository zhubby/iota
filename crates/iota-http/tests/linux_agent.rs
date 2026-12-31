//! Site-scoped, read-only HTTP contracts for Linux Agent monitoring.

mod common;
use common::TestDb;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use iota_flow_graph::PointCatalog;
use iota_http::{ActorContext, HealthState, router, router_with_actor, shared_service};
use iota_site_service::SiteService;
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "local-test-token";
const ALERTS: &str = "/api/v1/sites/lab/linux-agent/alerts";
const QUEUE: &str = "/api/v1/sites/lab/linux-agent/queue";

async fn get(app: &Router, uri: &str, token: Option<&str>, expected: StatusCode) -> Value {
    let mut request = Request::builder().uri(uri);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), expected, "{uri}");
    if expected.is_success() {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    if expected.is_client_error() {
        let code = match expected {
            StatusCode::BAD_REQUEST => "bad_request",
            StatusCode::UNAUTHORIZED => "unauthorized",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::NOT_FOUND => "not_found",
            _ => unreachable!(),
        };
        assert_eq!(body["error"]["code"], code, "{uri}");
        assert!(body["error"]["message"].is_string());
    }
    body
}

async fn query(app: &Router, uri: &str) -> Value {
    get(app, uri, Some(TOKEN), StatusCode::OK).await
}

fn monitoring_router(service: SiteService) -> Router {
    let actor =
        ActorContext::with_draft_permissions("monitor", "lab", false, false, false, false, false)
            .unwrap();
    router_with_actor(
        shared_service(service),
        TOKEN,
        HealthState::new(),
        PointCatalog::new(),
        actor,
    )
    .unwrap()
}

async fn public_asset(app: &Router, uri: &str, mime: &str) -> String {
    let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    let content_type = response.headers()["content-type"].to_str().unwrap();
    assert_eq!(content_type.split(';').next(), Some(mime), "{uri}");
    assert_eq!(response.headers()["cache-control"], "no-cache", "{uri}");
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(!body.is_empty(), "empty asset at {uri}");
    assert!(!body.contains(TOKEN), "server token leaked in {uri}");
    body
}

#[tokio::test]
async fn both_routers_serve_the_agent_workbench_without_exposing_credentials() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    for app in [
        router(db.service(), TOKEN).unwrap(),
        monitoring_router(db.service()),
    ] {
        let html = public_asset(&app, "/", "text/html").await;
        for marker in [
            r#"id="root""#,
            r#"type="module""#,
            r#"src="/app.js""#,
            r#"href="/style.css""#,
        ] {
            assert!(html.contains(marker), "missing {marker} in workbench");
        }
        let app_js = public_asset(&app, "/app.js", "text/javascript").await;
        public_asset(&app, "/style.css", "text/css").await;
        for uri in ["/fan.svg", "/rack.svg"] {
            assert!(app_js.contains(uri), "missing {uri} in app.js");
            public_asset(&app, uri, "image/svg+xml").await;
        }
        for marker in [
            "agent-panel",
            "alert-filters",
            "handling-dialog",
            "alert-status",
            "agent-queue",
            "agent-alerts",
            "/linux-agent/alerts",
            "/actions",
            "/audit",
            "/linux-agent/queue",
        ] {
            assert!(app_js.contains(marker), "missing {marker} in app.js");
        }
    }
}

#[tokio::test]
async fn monitoring_remains_available_when_draft_read_is_forbidden() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    service
        .record_linux_agent_status("host-01", "disk_low", 42)
        .unwrap();
    let app = monitoring_router(service);
    get(
        &app,
        "/api/v1/sites/lab/workbench",
        Some(TOKEN),
        StatusCode::FORBIDDEN,
    )
    .await;
    assert_eq!(
        query(&app, ALERTS).await,
        json!({
            "items": [{"site_id":"lab", "agent_id":"host-01", "code":"disk_low", "occurred_at_ms":42}],
            "next_cursor": null
        })
    );
    assert_eq!(
        query(&app, QUEUE).await,
        json!({"site_id":"lab", "agent_id":null, "enabled":false,
               "connected":false, "stale":false, "queue":null})
    );
}

#[tokio::test]
async fn bearer_and_both_site_boundaries_precede_query_validation() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(db.service());
    let app_for = |site| {
        router_with_actor(
            service.clone(),
            TOKEN,
            HealthState::new(),
            PointCatalog::new(),
            ActorContext::with_permissions("viewer", site, false, false, false, false).unwrap(),
        )
        .unwrap()
    };
    let viewer = app_for("lab");
    let foreign = app_for("other");
    for path in [ALERTS, QUEUE] {
        let invalid = format!("{path}?unknown=1");
        let other_site = invalid.replace("/lab/", "/other/");
        get(&viewer, &invalid, None, StatusCode::UNAUTHORIZED).await;
        get(
            &viewer,
            &other_site,
            Some("wrong"),
            StatusCode::UNAUTHORIZED,
        )
        .await;
        // The service matches the requested site but the trusted actor does not.
        get(&foreign, &invalid, Some(TOKEN), StatusCode::NOT_FOUND).await;
        // The actor matches but the service belongs to a different site.
        get(&foreign, &other_site, Some(TOKEN), StatusCode::NOT_FOUND).await;
        get(&viewer, &invalid, Some(TOKEN), StatusCode::BAD_REQUEST).await;
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap();
            let response = viewer.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers()["allow"], "GET,HEAD");
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            let error: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(error["error"]["code"], "method_not_allowed");
        }
    }
    assert_eq!(
        query(&viewer, ALERTS).await,
        json!({"items": [], "next_cursor": null})
    );
    assert_eq!(
        query(&viewer, QUEUE).await,
        json!({"site_id":"lab", "agent_id":null, "enabled":false,
               "connected":false, "stale":false, "queue":null})
    );
    let mut service = service.lock().unwrap();
    assert!(service.linux_agent_health().unwrap().is_empty());
    assert!(service.persisted().unwrap().events.is_empty());
    assert!(service.claim_commands(0, 1).unwrap().is_empty());
}

#[tokio::test]
async fn alert_pages_keep_ties_and_filter_inclusively_without_replaying_duplicates() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    for (agent, code, at) in [
        ("a", "disk_low", 10),
        ("b", "disk_low", 20),
        ("a", "agent_disconnected", 20),
        ("a", "disk_low", 20),
        ("b", "disk_low", 20),
        ("a", "disk_low", 30),
    ] {
        service.record_linux_agent_status(agent, code, at).unwrap();
    }
    let app = router(service, TOKEN).unwrap();
    let alert = |agent: &str, code: &str, at: u64| json!({"site_id":"lab","agent_id":agent,"code":code,"occurred_at_ms":at});
    let first = query(&app, &format!("{ALERTS}?limit=2")).await;
    assert_eq!(
        first,
        json!({
            "items":[alert("a","disk_low",30), alert("b","disk_low",20)],
            "next_cursor":{"occurred_at_ms":20,"agent_id":"b","code":"disk_low"}
        })
    );
    let second = query(
        &app,
        &format!("{ALERTS}?limit=1&before_ms=20&before_agent_id=b&before_code=disk_low"),
    )
    .await;
    assert_eq!(
        second,
        json!({
            "items":[alert("a","disk_low",20)],
            "next_cursor":{"occurred_at_ms":20,"agent_id":"a","code":"disk_low"}
        })
    );
    let last = query(
        &app,
        &format!("{ALERTS}?limit=2&before_ms=20&before_agent_id=a&before_code=disk_low"),
    )
    .await;
    assert_eq!(
        last,
        json!({
            "items":[alert("a","agent_disconnected",20),alert("a","disk_low",10)],
            "next_cursor":null
        })
    );
    let filtered = query(
        &app,
        &format!("{ALERTS}?agent_id=a&code=disk_low&from_ms=10&to_ms=20&limit=200"),
    )
    .await;
    assert_eq!(
        filtered,
        json!({"items":[alert("a","disk_low",20), alert("a","disk_low",10)],"next_cursor":null})
    );
    assert_eq!(
        query(&app, &format!("{ALERTS}?from_ms=30&to_ms=30")).await,
        json!({"items":[alert("a","disk_low",30)],"next_cursor":null})
    );
    assert_eq!(
        query(&app, &format!("{ALERTS}?agent_id=missing")).await,
        json!({"items":[], "next_cursor":null})
    );
    assert!(query(&app, QUEUE).await["queue"].is_null());
}

#[tokio::test]
async fn alerts_have_a_bounded_default_page_and_reject_invalid_query_shapes() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    for at in 1..=51 {
        service
            .record_linux_agent_status("a", "degraded", at)
            .unwrap();
    }
    let app = router(service, TOKEN).unwrap();
    let page = query(&app, ALERTS).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 50);
    assert_eq!(page["next_cursor"]["occurred_at_ms"], 2);
    for params in [
        "limit=0",
        "limit=201",
        "limit=1&limit=2",
        "limit=not-a-number",
        "agent_id=",
        "agent_id=%20",
        "code=",
        "code=disk_low&code=degraded",
        "from_ms=2&to_ms=1",
        "to_ms=-1",
        "from_ms=9223372036854775808",
        "before_ms=20",
        "before_agent_id=a&before_code=disk_low",
        "before_ms=20&before_agent_id=a&before_code=",
        "site_id=other",
    ] {
        get(
            &app,
            &format!("{ALERTS}?{params}"),
            Some(TOKEN),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
}
