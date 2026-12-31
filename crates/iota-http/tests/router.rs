//! Site HTTP router contract tests.

mod common;
use common::TestDb;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use iota_assistant::{FlowDraft, flow_digest};
use iota_flow_graph::{NumericRange, PointBinding, PointCatalog, ValueKind};
use iota_http::router;
use iota_site_service::SiteService;
use iota_storage::{FlowRunPathEntry, FlowRunRecord, FlowRunState};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const MANIFEST: &[u8] = br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;

async fn response_for(app: axum::Router, request: Request<Body>) -> Response<Body> {
    app.oneshot(request).await.expect("response")
}

fn catalog() -> PointCatalog {
    let mut catalog = PointCatalog::new();
    catalog.insert(
        "sensor-01/temperature",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("°C".into()),
            writable: false,
            range: Some(NumericRange {
                min: -40.0,
                max: 125.0,
            }),
        },
    );
    catalog.insert(
        "fan-01/power",
        PointBinding {
            kind: ValueKind::Boolean,
            unit: None,
            writable: true,
            range: None,
        },
    );
    catalog.insert(
        "fan-01/rpm",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("rpm".into()),
            writable: false,
            range: Some(NumericRange {
                min: 0.0,
                max: 5000.0,
            }),
        },
    );
    catalog
}

fn draft_json() -> String {
    r#"{
      "schema_version":1,"draft_id":"draft-1","site_id":"lab","flow_id":"cooling",
      "base_revision":0,"draft_revision":1,
      "flow":{"schema_version":1,"site_id":"lab","flow_id":"cooling","revision":1,"mode":"single",
        "nodes":[
          {"id":"temp","kind":"sample","point":"sensor-01/temperature","unit":"°C"},
          {"id":"hot","kind":"threshold","above":35,"reset_below":30,"hold_ms":30000,"max_gap_ms":15000},
          {"id":"start","kind":"set","point":"fan-01/power","value":true,"timeout_ms":5000},
          {"id":"spin","kind":"verify","point":"fan-01/rpm","unit":"rpm","op":"ge","value":600},
          {"id":"done","kind":"end","result":"confirmed"},
          {"id":"alarm","kind":"alert","code":"cooling_unconfirmed"}
        ],
        "edges":[["temp.sample","hot.in"],["hot.fire","start.in"],["start.confirmed","spin.in"],
          ["start.failed","alarm.in"],["start.timeout","alarm.in"],["spin.ok","done.in"],["spin.timeout","alarm.in"]]
      },
      "simulation":{"input_set_id":"cooling-v1","report_id":"offline-run-1"}
    }"#.into()
}

fn approval_json() -> String {
    let draft: FlowDraft = serde_json::from_str(&draft_json()).expect("draft");
    format!(
        r#"{{"schema_version":1,"approval_id":"approval-1","site_id":"lab","flow_id":"cooling",
          "base_revision":0,"draft_id":"draft-1","draft_revision":1,"flow_revision":1,
          "flow_digest":"{}","device_binding":["fan-01","sensor-01"],
          "simulation":{{"input_set_id":"cooling-v1","report_id":"offline-run-1"}},
          "policy_version":"policy-v1","approver_id":"operator-1",
          "approved_at_ms":1000,"expires_at_ms":5000}}"#,
        flow_digest(&draft.flow).expect("digest")
    )
}

fn json_request(uri: &str, method: axum::http::Method, value: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Bearer local-test-token")
        .header("content-type", "application/json")
        .body(Body::from(value.to_string()))
        .expect("request")
}

fn json_request_with_token(
    uri: &str,
    method: axum::http::Method,
    value: serde_json::Value,
    token: &str,
) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(value.to_string()))
        .expect("request")
}

fn workflow_router(service: SiteService) -> axum::Router {
    let actor = iota_http::ActorContext::administrator("operator-1", "lab").expect("actor");
    iota_http::router_with_actor(
        iota_http::shared_service(service),
        "local-test-token",
        iota_http::HealthState::new(),
        catalog(),
        actor,
    )
    .expect("router")
}

fn workflow_router_from_service(service: SiteService) -> axum::Router {
    let actor = iota_http::ActorContext::administrator("operator-1", "lab").expect("actor");
    iota_http::router_with_actor(
        iota_http::shared_service(service),
        "local-test-token",
        iota_http::HealthState::new(),
        catalog(),
        actor,
    )
    .expect("router")
}

#[tokio::test]
async fn queries_require_bearer_token_and_return_site_snapshot() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    service
        .ingest(100, "iota/v1/lab/fan-01/manifest", MANIFEST)
        .expect("manifest");
    let app = router(service, "local-test-token").expect("router");

    let unauthorized = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/devices")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let authorized = response_for(
        app,
        Request::builder()
            .uri("/api/v1/sites/lab/devices")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(authorized.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(authorized.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(json["last_event_id"], 1);
    assert_eq!(json["devices"][0]["device_id"], "fan-01");
    assert!(json["devices"][0].get("last_report").is_none());
}

#[tokio::test]
async fn devices_return_sample_time_and_values_including_false_and_zero() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    service
        .ingest(100, "iota/v1/lab/fan-01/manifest", MANIFEST)
        .expect("manifest");
    service
        .ingest(
            105,
            "iota/v1/lab/fan-01/availability",
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    let example: serde_json::Value =
        serde_json::from_str(include_str!("../../../examples/devices.json")).unwrap();
    let report = &example["devices"][0]["last_report"];
    service
        .ingest(
            120,
            "iota/v1/lab/fan-01/report",
            report.to_string().as_bytes(),
        )
        .expect("report");
    let response = response_for(
        router(service, "local-test-token").expect("router"),
        Request::builder()
            .uri("/api/v1/sites/lab/devices")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json, example);
}

#[tokio::test]
async fn wrong_site_is_not_disclosed() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let app = router(service, "local-test-token").expect("router");
    let response = response_for(
        app,
        Request::builder()
            .uri("/api/v1/sites/other/devices")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn command_status_is_read_only_and_hides_payload() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    service
        .ingest(100, "iota/v1/lab/fan-01/manifest", MANIFEST)
        .expect("manifest");
    service
        .ingest(
            105,
            "iota/v1/lab/fan-01/availability",
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    service
        .ingest(
            108,
            "iota/v1/lab/fan-01/report",
            br#"{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":108,"values":{"power":false,"rpm":0}}"#,
        )
        .expect("report");
    service
        .ingest(
            110,
            "iota/v1/lab/fan-01/command",
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command");
    let app = router(service, "local-test-token").expect("router");

    let response = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/commands/cmd-1")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(json["command_id"], "cmd-1");
    assert_eq!(json["state"], "pending");
    assert_eq!(json["attempts"], 0);
    assert!(json.get("payload").is_none());

    let missing = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/commands/missing")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let fresh = TestDb::new_async().await.unwrap();
    let recreated = response_for(
        workflow_router(fresh.service()),
        json_request(
            "/api/v1/sites/lab/drafts",
            axum::http::Method::POST,
            serde_json::json!({"draft": draft_json(), "now_ms": 1200}),
        ),
    )
    .await;
    assert_eq!(recreated.status(), StatusCode::OK);
}

#[tokio::test]
async fn flow_runs_are_read_only_and_require_bearer_authorization() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    service
        .save_flow_run(&FlowRunRecord {
            site_id: "lab".into(),
            flow_id: "cooling".into(),
            revision: 1,
            run_id: "run-1".into(),
            state: FlowRunState::Ended,
            last_event_id: 8,
            trigger_event_id: Some(6),
            started_at_ms: 100,
            path: vec![FlowRunPathEntry {
                at_ms: 100,
                node_id: "done".into(),
                port: "in".into(),
                reason: "confirmed".into(),
            }],
            command_ids: vec!["cmd-1".into()],
        })
        .expect("save run");
    let app = router(service, "local-test-token").expect("router");

    let unauthorized = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/runs")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let list = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/runs")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(list.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(json[0]["run_id"], "run-1");
    assert_eq!(json[0]["state"], "ended");
    assert_eq!(json[0]["command_ids"][0], "cmd-1");

    let detail = response_for(
        app,
        Request::builder()
            .uri("/api/v1/sites/lab/runs/run-1")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(detail.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(detail.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(json["path"][0]["node_id"], "done");
}

#[test]
fn blank_token_is_rejected_at_router_construction() {
    let Some(db) = TestDb::new() else { return };
    let service = db.service();
    assert!(matches!(
        router(service, ""),
        Err(iota_http::HttpConfigError::EmptyToken)
    ));
}

#[tokio::test]
async fn health_and_readiness_report_lifecycle_without_credentials() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let health = iota_http::HealthState::new();
    let app =
        iota_http::router_with_health(service, "local-test-token", health.clone()).expect("router");

    let live = response_for(
        app.clone(),
        Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(live.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(live.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("json")["status"],
        "ok"
    );

    let unready = response_for(
        app.clone(),
        Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(unready.status(), StatusCode::SERVICE_UNAVAILABLE);

    health.set_site_ready(true);
    health.set_database_ready(true);
    health.set_mqtt_ready(true);
    health.set_http_ready(true);
    let ready = response_for(
        app.clone(),
        Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(ready.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(ready.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(json["site_ready"], true);
    assert_eq!(json["database_ready"], true);
    assert_eq!(json["mqtt_ready"], true);
    assert_eq!(json["broker_required"], false);
    assert_eq!(json["linux_agent_ready"], true);
    assert_eq!(json["broker_listener_ready"], false);
    assert_eq!(json["http_ready"], true);
    assert_eq!(json["shutting_down"], false);

    health.begin_shutdown();
    let draining = response_for(
        app,
        Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(draining.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn readyz_requires_a_configured_broker_listener() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let health = iota_http::HealthState::new();
    let app =
        iota_http::router_with_health(service, "local-test-token", health.clone()).expect("router");
    health.set_site_ready(true);
    health.set_database_ready(true);
    health.set_mqtt_ready(true);
    health.set_http_ready(true);
    health.set_broker_required(true);

    let unready = response_for(
        app.clone(),
        Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(unready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(unready.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(json["broker_required"], true);
    assert_eq!(json["broker_listener_ready"], false);

    health.set_broker_listener_ready(true);
    let ready = response_for(
        app,
        Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(ready.status(), StatusCode::OK);
}

#[tokio::test]
async fn readyz_reports_linux_agent_disconnect_as_unready() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let health = iota_http::HealthState::new();
    let app =
        iota_http::router_with_health(service, "local-test-token", health.clone()).expect("router");
    health.set_site_ready(true);
    health.set_database_ready(true);
    health.set_mqtt_ready(true);
    health.set_http_ready(true);
    health.set_linux_agent_ready(false);
    let response = response_for(
        app,
        Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(json["linux_agent_ready"], false);
}

#[tokio::test]
async fn approval_audit_and_publish_routes_are_authenticated_and_transactional() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let app = workflow_router(service);
    let draft = draft_json();
    let approval = approval_json();
    let request_body = serde_json::json!({
        "draft": draft,
        "approval": approval,
        "now_ms": 2000,
        "policy_version": "policy-v1",
        "actor_id": "operator-1"
    });

    let unauthorized = response_for(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/api/v1/sites/lab/approvals")
            .header("content-type", "application/json")
            .body(Body::from(request_body.to_string()))
            .expect("request"),
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let recorded = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/approvals",
            axum::http::Method::POST,
            request_body.clone(),
        ),
    )
    .await;
    assert_eq!(recorded.status(), StatusCode::OK);
    let body = axum::body::to_bytes(recorded.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).expect("json")["approval_id"],
        "approval-1"
    );

    let audit = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/approvals")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(audit.status(), StatusCode::OK);
    let body = axum::body::to_bytes(audit.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json.as_array().expect("array").len(), 1);
    assert_eq!(json[0]["action"], "approved");

    let published = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/flows/cooling/publish",
            axum::http::Method::POST,
            request_body.clone(),
        ),
    )
    .await;
    assert_eq!(published.status(), StatusCode::OK);
    let body = axum::body::to_bytes(published.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["flow_id"], "cooling");
    assert_eq!(json["revision"], 1);

    let active = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/flows/cooling/active")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(active.status(), StatusCode::OK);
    let body = axum::body::to_bytes(active.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).expect("json")["approval_id"],
        "approval-1"
    );

    let duplicate = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/flows/cooling/publish",
            axum::http::Method::POST,
            request_body,
        ),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn approval_routes_preserve_site_isolation_and_reject_invalid_draft() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let app = workflow_router(service);
    let wrong_site = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/other/approvals")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(wrong_site.status(), StatusCode::NOT_FOUND);

    let invalid = serde_json::json!({
        "draft": draft_json().replace("\"above\":35", "\"above\":36"),
        "approval": approval_json(),
        "now_ms": 2000,
        "policy_version": "policy-v1",
        "actor_id": "operator-1"
    });
    let response = response_for(
        app,
        json_request(
            "/api/v1/sites/lab/approvals",
            axum::http::Method::POST,
            invalid,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn approval_permissions_are_enforced_and_body_actor_is_ignored() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let shared = iota_http::shared_service(service);
    let actor = iota_http::ActorContext::with_permissions(
        "trusted-approver",
        "lab",
        false,
        false,
        true,
        false,
    )
    .expect("actor");
    let app = iota_http::router_with_actor(
        shared,
        "token",
        iota_http::HealthState::new(),
        catalog(),
        actor,
    )
    .expect("router");
    let request_body = serde_json::json!({
        "draft": draft_json(),
        "approval": approval_json().replace("operator-1", "trusted-approver"),
        "now_ms": 2000,
        "policy_version": "policy-v1",
        "actor_id": "forged-actor"
    });

    let audit = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/approvals")
            .header("authorization", "Bearer token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(audit.status(), StatusCode::FORBIDDEN);

    let recorded = response_for(
        app.clone(),
        json_request_with_token(
            "/api/v1/sites/lab/approvals",
            axum::http::Method::POST,
            request_body,
            "token",
        ),
    )
    .await;
    assert_eq!(recorded.status(), StatusCode::OK);

    let publish = response_for(
        app,
        json_request_with_token(
            "/api/v1/sites/lab/flows/cooling/publish",
            axum::http::Method::POST,
            serde_json::json!({
                "draft": draft_json(),
                "approval": approval_json(),
                "now_ms": 2000,
                "policy_version": "policy-v1",
                "actor_id": "forged-publisher"
            }),
            "token",
        ),
    )
    .await;
    assert_eq!(publish.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn actor_site_mismatch_is_hidden_as_not_found() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let actor = iota_http::ActorContext::administrator("operator", "other").expect("actor");
    let app = iota_http::router_with_actor(
        iota_http::shared_service(service),
        "token",
        iota_http::HealthState::new(),
        catalog(),
        actor,
    )
    .expect("router");
    let response = response_for(
        app,
        Request::builder()
            .uri("/api/v1/sites/lab/approvals")
            .header("authorization", "Bearer token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn draft_routes_persist_validate_and_scope_by_trusted_actor() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let app = workflow_router(service);
    let saved = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts",
            axum::http::Method::POST,
            serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
        ),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);
    let body = axum::body::to_bytes(saved.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["draft_id"], "draft-1");
    assert_eq!(json["owner_id"], "operator-1");

    let listed = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/drafts")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let body = axum::body::to_bytes(listed.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body)
            .expect("json")
            .as_array()
            .expect("array")
            .len(),
        1
    );

    let loaded = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/drafts/draft-1")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(loaded.status(), StatusCode::OK);

    let wrong_site = response_for(
        app,
        Request::builder()
            .uri("/api/v1/sites/other/drafts/draft-1")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(wrong_site.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn draft_and_approval_routes_restore_after_service_rebuild_and_replay_idempotently() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    {
        let app = workflow_router_from_service(db.service());
        let saved = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/drafts",
                axum::http::Method::POST,
                serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
            ),
        )
        .await;
        assert_eq!(saved.status(), StatusCode::OK);
        let replay = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/drafts",
                axum::http::Method::POST,
                serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
            ),
        )
        .await;
        assert_eq!(replay.status(), StatusCode::OK);
        let approval = serde_json::json!({
            "draft_id": "draft-1",
            "approval": approval_json(),
            "now_ms": 2000,
            "policy_version": "policy-v1"
        });
        let recorded = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/approvals",
                axum::http::Method::POST,
                approval.clone(),
            ),
        )
        .await;
        assert_eq!(recorded.status(), StatusCode::OK);
        let replayed = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/approvals",
                axum::http::Method::POST,
                approval,
            ),
        )
        .await;
        assert_eq!(replayed.status(), StatusCode::OK);
        let changed = serde_json::json!({
            "draft_id": "draft-1",
            "approval": approval_json().replace("policy-v1", "policy-v2"),
            "now_ms": 2000,
            "policy_version": "policy-v2"
        });
        let conflict = response_for(
            app,
            json_request(
                "/api/v1/sites/lab/approvals",
                axum::http::Method::POST,
                changed,
            ),
        )
        .await;
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(conflict.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], "conflict");
    }
    {
        let app = workflow_router_from_service(db.service());
        let loaded = response_for(
            app.clone(),
            Request::builder()
                .uri("/api/v1/sites/lab/drafts/draft-1")
                .header("authorization", "Bearer local-test-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(loaded.status(), StatusCode::OK);
        let audit = response_for(
            app,
            Request::builder()
                .uri("/api/v1/sites/lab/approvals")
                .header("authorization", "Bearer local-test-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(audit.status(), StatusCode::OK);
        let body = axum::body::to_bytes(audit.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json.as_array().expect("array").len(), 1);
    }
}

#[tokio::test]
async fn publish_replay_after_http_router_rebuild_returns_stable_conflict() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let approval = serde_json::json!({
        "draft_id": "draft-1",
        "approval": approval_json(),
        "now_ms": 2000,
        "policy_version": "policy-v1"
    });
    {
        let app = workflow_router_from_service(db.service());
        let saved = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/drafts",
                axum::http::Method::POST,
                serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
            ),
        )
        .await;
        assert_eq!(saved.status(), StatusCode::OK);
        let recorded = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/approvals",
                axum::http::Method::POST,
                approval.clone(),
            ),
        )
        .await;
        assert_eq!(recorded.status(), StatusCode::OK);
        let published = response_for(
            app,
            json_request(
                "/api/v1/sites/lab/flows/cooling/publish",
                axum::http::Method::POST,
                approval.clone(),
            ),
        )
        .await;
        assert_eq!(published.status(), StatusCode::OK);
    }
    {
        let app = workflow_router_from_service(db.service());
        let repeated = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/flows/cooling/publish",
                axum::http::Method::POST,
                approval,
            ),
        )
        .await;
        assert_eq!(repeated.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(repeated.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], "conflict");

        let active = response_for(
            app.clone(),
            Request::builder()
                .uri("/api/v1/sites/lab/flows/cooling/active")
                .header("authorization", "Bearer local-test-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(active.status(), StatusCode::OK);
        let body = axum::body::to_bytes(active.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["revision"], 1);
        assert_eq!(json["approval_id"], "approval-1");

        let audit = response_for(
            app,
            Request::builder()
                .uri("/api/v1/sites/lab/approvals")
                .header("authorization", "Bearer local-test-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(audit.status(), StatusCode::OK);
        let body = axum::body::to_bytes(audit.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json.as_array().expect("array").len(), 2);
        assert_eq!(
            json.as_array()
                .expect("array")
                .iter()
                .filter(|entry| entry["action"] == "published")
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn discard_and_revoke_conflicts_survive_http_router_rebuild() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let draft = draft_json();
    {
        let app = workflow_router_from_service(db.service());
        let saved = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/drafts",
                axum::http::Method::POST,
                serde_json::json!({"draft": draft, "now_ms": 1000}),
            ),
        )
        .await;
        assert_eq!(saved.status(), StatusCode::OK);
        let discarded = response_for(
            app,
            json_request(
                "/api/v1/sites/lab/drafts/draft-1",
                axum::http::Method::DELETE,
                serde_json::json!({"now_ms": 1100}),
            ),
        )
        .await;
        assert_eq!(discarded.status(), StatusCode::NO_CONTENT);
    }
    {
        let app = workflow_router_from_service(db.service());
        let repeated = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/drafts/draft-1",
                axum::http::Method::DELETE,
                serde_json::json!({"now_ms": 1200}),
            ),
        )
        .await;
        assert_eq!(repeated.status(), StatusCode::CONFLICT);
        let audit = response_for(
            app,
            Request::builder()
                .uri("/api/v1/sites/lab/drafts/draft-1/discard-audit")
                .header("authorization", "Bearer local-test-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(audit.status(), StatusCode::OK);
    }

    let db = TestDb::new_async().await.unwrap();
    let approval = approval_json();
    {
        let app = workflow_router_from_service(db.service());
        let saved = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/drafts",
                axum::http::Method::POST,
                serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
            ),
        )
        .await;
        assert_eq!(saved.status(), StatusCode::OK);
        let recorded = response_for(
            app.clone(),
            json_request(
                "/api/v1/sites/lab/approvals",
                axum::http::Method::POST,
                serde_json::json!({
                    "draft_id":"draft-1",
                    "approval":approval,
                    "now_ms":2000,
                    "policy_version":"policy-v1"
                }),
            ),
        )
        .await;
        assert_eq!(recorded.status(), StatusCode::OK);
        let revoked = response_for(
            app,
            json_request(
                "/api/v1/sites/lab/approvals/approval-1/revoke",
                axum::http::Method::POST,
                serde_json::json!({"approval":approval_json(), "now_ms":2100}),
            ),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);
    }
    {
        let app = workflow_router_from_service(db.service());
        let repeated = response_for(
            app,
            json_request(
                "/api/v1/sites/lab/approvals/approval-1/revoke",
                axum::http::Method::POST,
                serde_json::json!({"approval":approval_json(), "now_ms":2200}),
            ),
        )
        .await;
        assert_eq!(repeated.status(), StatusCode::CONFLICT);
    }
}

#[tokio::test]
async fn approvals_and_publish_can_reference_only_a_persisted_draft() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = workflow_router(db.service());
    let saved = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts",
            axum::http::Method::POST,
            serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
        ),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);

    let approval = serde_json::json!({
        "draft_id": "draft-1",
        "approval": approval_json(),
        "now_ms": 2000,
        "policy_version": "policy-v1"
    });
    let recorded = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/approvals",
            axum::http::Method::POST,
            approval.clone(),
        ),
    )
    .await;
    assert_eq!(recorded.status(), StatusCode::OK);

    let published = response_for(
        app,
        json_request(
            "/api/v1/sites/lab/flows/cooling/publish",
            axum::http::Method::POST,
            approval,
        ),
    )
    .await;
    assert_eq!(published.status(), StatusCode::OK);
}

#[tokio::test]
async fn draft_read_permission_does_not_grant_draft_edit() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = db.service();
    let actor = iota_http::ActorContext::with_draft_permissions(
        "reader", "lab", false, true, false, false, false,
    )
    .expect("actor");
    let app = iota_http::router_with_actor(
        iota_http::shared_service(service),
        "token",
        iota_http::HealthState::new(),
        catalog(),
        actor,
    )
    .expect("router");
    let listed = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/drafts")
            .header("authorization", "Bearer token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);

    let saved = response_for(
        app,
        json_request_with_token(
            "/api/v1/sites/lab/drafts",
            axum::http::Method::POST,
            serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
            "token",
        ),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn draft_discard_is_owner_scoped_and_records_no_site_event() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = workflow_router(db.service());
    let saved = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts",
            axum::http::Method::POST,
            serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
        ),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);

    let discarded = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts/draft-1",
            axum::http::Method::DELETE,
            serde_json::json!({"now_ms": 1100}),
        ),
    )
    .await;
    assert_eq!(discarded.status(), StatusCode::NO_CONTENT);

    let discard_audit = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/drafts/draft-1/discard-audit")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(discard_audit.status(), StatusCode::OK);
    let body = axum::body::to_bytes(discard_audit.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["draft_id"], "draft-1");
    assert_eq!(json["occurred_at_ms"], 1100);

    let duplicate_discard = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts/draft-1",
            axum::http::Method::DELETE,
            serde_json::json!({"now_ms": 1150}),
        ),
    )
    .await;
    assert_eq!(duplicate_discard.status(), StatusCode::CONFLICT);

    let missing = response_for(
        app.clone(),
        Request::builder()
            .uri("/api/v1/sites/lab/drafts/draft-1")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let recreated = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts",
            axum::http::Method::POST,
            serde_json::json!({"draft": draft_json(), "now_ms": 1200}),
        ),
    )
    .await;
    assert_eq!(recreated.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(recreated.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "conflict");
}

#[tokio::test]
async fn approval_revoke_is_audited_and_blocks_publish() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = workflow_router(db.service());
    let saved = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts",
            axum::http::Method::POST,
            serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
        ),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);
    let approval_request = serde_json::json!({
        "draft_id": "draft-1",
        "approval": approval_json(),
        "now_ms": 2000,
        "policy_version": "policy-v1"
    });
    let recorded = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/approvals",
            axum::http::Method::POST,
            approval_request,
        ),
    )
    .await;
    assert_eq!(recorded.status(), StatusCode::OK);

    let revoked = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/approvals/approval-1/revoke",
            axum::http::Method::POST,
            serde_json::json!({"approval": approval_json(), "now_ms": 2500}),
        ),
    )
    .await;
    assert_eq!(revoked.status(), StatusCode::OK);

    let duplicate_revoke = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/approvals/approval-1/revoke",
            axum::http::Method::POST,
            serde_json::json!({"approval": approval_json(), "now_ms": 2600}),
        ),
    )
    .await;
    assert_eq!(duplicate_revoke.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(duplicate_revoke.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "conflict");

    let publish = response_for(
        app,
        json_request(
            "/api/v1/sites/lab/flows/cooling/publish",
            axum::http::Method::POST,
            serde_json::json!({
                "draft_id": "draft-1",
                "approval": approval_json(),
                "now_ms": 3000,
                "policy_version": "policy-v1"
            }),
        ),
    )
    .await;
    assert_eq!(publish.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(publish.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "conflict");
}

#[tokio::test]
async fn approval_revoke_maps_permission_site_and_consumed_boundaries() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = workflow_router(db.service());
    let saved = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts",
            axum::http::Method::POST,
            serde_json::json!({"draft": draft_json(), "now_ms": 1000}),
        ),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);
    let approval = serde_json::json!({
        "draft_id": "draft-1",
        "approval": approval_json(),
        "now_ms": 2000,
        "policy_version": "policy-v1"
    });
    let recorded = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/approvals",
            axum::http::Method::POST,
            approval.clone(),
        ),
    )
    .await;
    assert_eq!(recorded.status(), StatusCode::OK);
    let published = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/flows/cooling/publish",
            axum::http::Method::POST,
            approval.clone(),
        ),
    )
    .await;
    assert_eq!(published.status(), StatusCode::OK);

    let consumed_revoke = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/approvals/approval-1/revoke",
            axum::http::Method::POST,
            serde_json::json!({"approval": approval_json(), "now_ms": 3000}),
        ),
    )
    .await;
    assert_eq!(consumed_revoke.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(consumed_revoke.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "conflict");

    let reader =
        iota_http::ActorContext::with_permissions("reader", "lab", false, false, false, false)
            .expect("actor");
    let reader_db = TestDb::new_async().await.unwrap();
    let reader_app = iota_http::router_with_actor(
        iota_http::shared_service(reader_db.service()),
        "token",
        iota_http::HealthState::new(),
        catalog(),
        reader,
    )
    .expect("router");
    let forbidden = response_for(
        reader_app,
        json_request_with_token(
            "/api/v1/sites/lab/approvals/approval-1/revoke",
            axum::http::Method::POST,
            serde_json::json!({"approval": approval_json(), "now_ms": 3000}),
            "token",
        ),
    )
    .await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(forbidden.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "forbidden");

    let wrong_site = response_for(
        app,
        json_request(
            "/api/v1/sites/other/approvals/approval-1/revoke",
            axum::http::Method::POST,
            serde_json::json!({"approval": approval_json(), "now_ms": 3000}),
        ),
    )
    .await;
    assert_eq!(wrong_site.status(), StatusCode::NOT_FOUND);
    let body = axum::body::to_bytes(wrong_site.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "not_found");
}

#[tokio::test]
async fn discard_and_revoke_require_json_bodies_with_stable_errors() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = workflow_router(db.service());

    let discard = response_for(
        app.clone(),
        Request::builder()
            .method(axum::http::Method::DELETE)
            .uri("/api/v1/sites/lab/drafts/draft-1")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(discard.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(discard.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "bad_request");

    let revoke = response_for(
        app,
        Request::builder()
            .method(axum::http::Method::POST)
            .uri("/api/v1/sites/lab/approvals/approval-1/revoke")
            .header("authorization", "Bearer local-test-token")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(revoke.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(revoke.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "bad_request");
}

#[tokio::test]
async fn http_errors_have_stable_machine_readable_codes() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = router(db.service(), "token").expect("router");
    let response = response_for(
        app,
        Request::builder()
            .uri("/api/v1/sites/lab/devices")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "unauthorized");
    assert!(json["error"]["message"].is_string());
}

#[tokio::test]
async fn malformed_json_uses_the_same_error_envelope() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = workflow_router(db.service());
    let response = response_for(
        app,
        Request::builder()
            .method(axum::http::Method::POST)
            .uri("/api/v1/sites/lab/drafts")
            .header("authorization", "Bearer local-test-token")
            .header("content-type", "application/json")
            .body(Body::from("{"))
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "bad_request");
}

#[tokio::test]
async fn workbench_compose_simulate_approve_and_publish_use_server_owned_approval() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = workflow_router(db.service());
    let compose = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/compose",
            axum::http::Method::POST,
            serde_json::json!({
                "flow_id":"cooling",
                "draft_id":"workbench-cooling",
                "draft_revision":1,
                "base_revision":0,
                "revision":1,
                "sensor":"sensor-01/temperature",
                "fan":"fan-01",
                "above":35.0,
                "reset_below":30.0,
                "hold_ms":30000,
                "max_gap_ms":15000,
                "timeout_ms":5000,
                "rpm":600.0,
                "alert_only":false
            }),
        ),
    )
    .await;
    assert_eq!(compose.status(), StatusCode::OK);
    let body = axum::body::to_bytes(compose.into_body(), usize::MAX)
        .await
        .expect("compose body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("compose json");
    assert_eq!(json["draft"]["draft_id"], "workbench-cooling");
    assert_eq!(json["draft"]["draft_revision"], 1);
    let report_id = json["review"]["report_id"]
        .as_str()
        .expect("report")
        .to_owned();
    assert!(json["review"]["cases"].as_array().expect("cases").len() >= 2);

    let simulate = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts/workbench-cooling/simulate",
            axum::http::Method::POST,
            serde_json::json!({"revision":1}),
        ),
    )
    .await;
    assert_eq!(simulate.status(), StatusCode::OK);
    let approve = response_for(
        app.clone(),
        json_request(
            "/api/v1/sites/lab/drafts/workbench-cooling/approve",
            axum::http::Method::POST,
            serde_json::json!({
                "draft_revision":1,
                "report_id":report_id,
                "now_ms":1000,
                "expires_at_ms":5000,
                "policy_version":"policy-v1"
            }),
        ),
    )
    .await;
    assert_eq!(approve.status(), StatusCode::OK);
    let body = axum::body::to_bytes(approve.into_body(), usize::MAX)
        .await
        .expect("approval body");
    let approval: serde_json::Value = serde_json::from_slice(&body).expect("approval json");
    let approval_id = approval["approval_id"].as_str().expect("approval id");
    let publish = response_for(
        app,
        json_request(
            "/api/v1/sites/lab/flows/cooling/publish",
            axum::http::Method::POST,
            serde_json::json!({"approval_id":approval_id,"now_ms":2000,"policy_version":"policy-v1"}),
        ),
    )
    .await;
    assert_eq!(publish.status(), StatusCode::OK);
    let body = axum::body::to_bytes(publish.into_body(), usize::MAX)
        .await
        .expect("publish body");
    let published: serde_json::Value = serde_json::from_slice(&body).expect("publish json");
    assert_eq!(published["flow_id"], "cooling");
    assert_eq!(published["approval_id"], approval_id);
}

#[tokio::test]
async fn workbench_uses_confirmed_device_catalog_over_static_fallback() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    service
        .ingest(100, "iota/v1/lab/fan-01/manifest", MANIFEST)
        .expect("fan manifest");
    service
        .ingest(
            101,
            "iota/v1/lab/sensor-01/manifest",
            br#"{"revision":1,"points":{"temperature":{"type":"number","unit":"\u00b0C","access":"r"}}}"#,
        )
        .expect("sensor manifest");
    service
        .confirm_device("fan-01", 1, "operator-1", 110)
        .expect("confirm fan");
    service
        .confirm_device("sensor-01", 1, "operator-1", 111)
        .expect("confirm sensor");
    let actor = iota_http::ActorContext::administrator("operator-1", "lab").expect("actor");
    let app = iota_http::router_with_actor(
        iota_http::shared_service(service),
        "local-test-token",
        iota_http::HealthState::new(),
        PointCatalog::new(),
        actor,
    )
    .expect("router");

    let response = response_for(
        app,
        json_request(
            "/api/v1/sites/lab/compose",
            axum::http::Method::POST,
            serde_json::json!({
                "flow_id":"cooling",
                "draft_id":"live-catalog-draft",
                "draft_revision":1,
                "base_revision":0,
                "revision":1,
                "sensor":"sensor-01/temperature",
                "fan":"fan-01",
                "above":35.0,
                "reset_below":30.0,
                "hold_ms":30000,
                "max_gap_ms":15000,
                "timeout_ms":5000,
                "rpm":600.0,
                "alert_only":false
            }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn workbench_reports_explicit_run_published_policy() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let actor = iota_http::ActorContext::administrator("operator-1", "lab").expect("actor");
    for run_published in [false, true] {
        let app = iota_http::router_with_actor_and_run_published(
            iota_http::shared_service(db.service()),
            "local-test-token",
            iota_http::HealthState::new(),
            PointCatalog::new(),
            actor.clone(),
            run_published,
        )
        .expect("router");
        let response = response_for(
            app,
            Request::builder()
                .uri("/api/v1/sites/lab/workbench")
                .header("authorization", "Bearer local-test-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["run_published"], run_published);
    }
}

#[tokio::test]
async fn alert_only_compose_has_no_write_points_or_actions() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = workflow_router(db.service());
    let response = response_for(
        app,
        json_request(
            "/api/v1/sites/lab/compose",
            axum::http::Method::POST,
            serde_json::json!({
                "flow_id":"alert-only",
                "sensor":"sensor-01/temperature",
                "fan":"fan-01",
                "above":35.0,
                "reset_below":30.0,
                "hold_ms":30000,
                "max_gap_ms":15000,
                "timeout_ms":5000,
                "rpm":600.0,
                "alert_only":true
            }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        json["review"]["writes"].as_array().expect("writes").len(),
        0
    );
    assert!(
        json["review"]["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .all(|case| case["actions"] == 0)
    );
}

fn team_router(db: &TestDb) -> (axum::Router, iota_http::SharedSiteService) {
    use iota_http::{HealthState, Role, UserDirectory, router_with_users, shared_service};
    let service = shared_service(db.service());
    let users = UserDirectory::new(
        "lab",
        vec![
            ("author".into(), "edit-key".into(), vec![Role::Editor]),
            ("peer".into(), "peer-key".into(), vec![Role::Editor]),
            (
                "operator-1".into(),
                "review-key".into(),
                vec![Role::Approver],
            ),
            (
                "publisher".into(),
                "publish-key".into(),
                vec![Role::Publisher],
            ),
            ("inspector".into(), "audit-key".into(), vec![Role::Auditor]),
        ],
    )
    .unwrap();
    let app =
        router_with_users(service.clone(), users, HealthState::new(), catalog(), false).unwrap();
    (app, service)
}

#[tokio::test]
async fn separate_users_own_approve_and_publish_one_draft_with_trusted_audit_identities() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    use axum::http::Method;
    use serde_json::{Value, json};
    let (app, service) = team_router(&db);
    let send = |method, path: &str, data, token: &str| {
        response_for(
            app.clone(),
            json_request_with_token(&format!("/api/v1/sites/lab/{path}"), method, data, token),
        )
    };
    let save = json!({"draft":draft_json(),"now_ms":1});
    assert_eq!(
        send(Method::POST, "drafts", save.clone(), "edit-key")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(Method::GET, "drafts/draft-1", Value::Null, "peer-key")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(Method::PUT, "drafts/draft-1", save, "peer-key")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let mut approval: Value = serde_json::from_str(&approval_json()).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    approval["approved_at_ms"] = json!(now);
    approval["expires_at_ms"] = json!(now + 3600000);
    let approve = |record: &Value| {
        json!({"draft_id":"draft-1","approval":record.to_string(),
        "now_ms":now,"policy_version":"policy-v1","actor_id":"forged"})
    };
    let mut forged = approval.clone();
    forged["approver_id"] = json!("publisher");
    assert_eq!(
        send(Method::POST, "approvals", approve(&forged), "review-key")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(Method::POST, "approvals", approve(&approval), "review-key")
            .await
            .status(),
        StatusCode::OK
    );
    let publish = json!({"approval_id":"approval-1","now_ms":1,"actor_id":"forged"});
    let path = "flows/cooling/publish";
    assert_eq!(
        send(Method::POST, path, publish.clone(), "review-key")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            Method::POST,
            path,
            json!({"draft_id":"draft-1","approval":forged.to_string(),"now_ms":now}),
            "publish-key"
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    // Neither endpoint may use an inline copy to bypass the owner's latest revision.
    let inline = json!({"draft":draft_json(),"approval":approval.to_string(),
                        "now_ms":now,"policy_version":"policy-v1"});
    for (endpoint, token) in [("approvals", "review-key"), (path, "publish-key")] {
        assert_eq!(
            send(Method::POST, endpoint, inline.clone(), token)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let published = send(Method::POST, path, publish, "publish-key").await;
    assert_eq!(published.status(), StatusCode::OK);
    let id = published.headers()["x-iota-operation-id"]
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let res = send(Method::GET, "audit/operations", Value::Null, "audit-key").await;
    let body = axum::body::to_bytes(res.into_body(), 65536).await.unwrap();
    let audit: Value = serde_json::from_slice(&body).unwrap();
    let rows = audit["items"].as_array().unwrap();
    assert_eq!(rows.len(), 9);
    assert_eq!(rows[0]["id"], id);
    assert_eq!(rows[0]["actor_id"], "publisher");
    assert_eq!(rows[0]["target"], "cooling");
    assert_eq!(rows[0]["roles"], json!(["publisher"]));
    assert_eq!(rows[5]["actor_id"], "operator-1");
    assert_eq!(rows[5]["target"], "approval-1");
    assert_eq!(rows[8]["actor_id"], "author");
    assert!(
        rows.iter()
            .all(|row| row["recorded_at_ms"].as_u64().unwrap() > 1)
    );
    assert!(!audit.to_string().contains("forged"));
    let service = service.lock().unwrap();
    let records = service.list_approval_audit().unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|entry| entry.approver_id == "operator-1")
    );
    assert!(
        records
            .iter()
            .any(|entry| entry.action == "published" && entry.actor_id == "publisher")
    );
    let active = service.active_flow("cooling").unwrap().unwrap();
    assert_eq!(active.published_by, "publisher");
    assert!(active.published_at_ms >= now);
    assert_eq!(
        service.load_draft_record("draft-1").unwrap().owner_id,
        "author"
    );
}

#[tokio::test]
async fn only_an_approver_can_review_another_owners_exact_workbench_revision() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    use axum::http::Method;
    use serde_json::{Value, json};
    async fn success(response: Response<Body>) -> Value {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let data = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status, StatusCode::OK, "{data}");
        data
    }
    let (app, service) = team_router(&db);
    let send = |method, path: &str, data, token: &str| {
        response_for(
            app.clone(),
            json_request_with_token(&format!("/api/v1/sites/lab/{path}"), method, data, token),
        )
    };
    let compose = |above| {
        send(
            Method::POST,
            "compose",
            json!({
                "flow_id":"cooling", "draft_id":"candidate",
                "sensor":"sensor-01/temperature", "fan":"fan-01",
                "above":above, "reset_below":30.0, "hold_ms":30000, "max_gap_ms":15000,
                "timeout_ms":5000, "rpm":600.0, "alert_only":false
            }),
            "edit-key",
        )
    };
    let first = success(compose(35.0).await).await;
    let report = &first["review"]["report_id"];
    let simulate = |data, key: &str| send(Method::POST, "drafts/candidate/simulate", data, key);
    let approve = |data| send(Method::POST, "drafts/candidate/approve", data, "review-key");
    let reference = json!({"revision":1, "report_id": report});
    assert_eq!(
        success(send(Method::GET, "drafts", Value::Null, "review-key").await).await,
        json!([])
    );
    assert_eq!(
        send(Method::GET, "drafts/candidate", Value::Null, "review-key")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    for token in ["peer-key", "publish-key"] {
        assert_eq!(
            simulate(reference.clone(), token).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    for request in [json!({"revision":1}), json!({"report_id":report})] {
        assert_eq!(
            simulate(request, "review-key").await.status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        approve(json!({"draft_revision":1})).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        simulate(json!({"revision":1,"report_id":"wrong"}), "review-key")
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let reviewed = success(simulate(reference.clone(), "review-key").await).await;
    assert_eq!(reviewed["draft"], first["draft"]);
    assert_eq!(reviewed["review"]["eligible"], true);

    // The author edits after the review. Neither the old reference nor a
    // relabelled copy of its report may authorize the replacement.
    let second = success(compose(36.0).await).await;
    assert_eq!(second["draft"]["draft_revision"], 2);
    assert_ne!(&second["review"]["report_id"], report);
    assert_eq!(
        simulate(reference, "review-key").await.status(),
        StatusCode::CONFLICT
    );
    for revision in [1, 2] {
        assert_eq!(
            approve(json!({"draft_revision":revision, "report_id":report}))
                .await
                .status(),
            StatusCode::CONFLICT
        );
    }
    let report = &second["review"]["report_id"];
    let reviewed =
        success(simulate(json!({"revision":2,"report_id":report}), "review-key").await).await;
    assert_eq!(reviewed["draft"], second["draft"]);
    let approval =
        success(approve(json!({"draft_revision":2,"report_id":report,"now_ms":1})).await).await;
    assert_eq!(approval["approver_id"], "operator-1");
    assert!(approval["approved_at_ms"].as_u64().unwrap() > 1);
    let released = success(
        send(
            Method::POST,
            "flows/cooling/publish",
            json!({
                "approval_id": approval["approval_id"], "now_ms":u64::MAX
            }),
            "publish-key",
        )
        .await,
    )
    .await;
    assert_eq!(released["approval_id"], approval["approval_id"]);
    let service = service.lock().unwrap();
    assert_eq!(
        service.load_draft_record("candidate").unwrap().owner_id,
        "author"
    );
    assert_eq!(
        service
            .active_flow("cooling")
            .unwrap()
            .unwrap()
            .published_by,
        "publisher"
    );
    let audit = service.operations(None, None, 50).unwrap();
    assert_eq!(audit.items.len(), 7);
    assert_eq!(audit.items[0].start.actor_id, "publisher");
    assert_eq!(audit.items[1].start.actor_id, "operator-1");
    assert_eq!(
        audit.items[1].target.as_deref(),
        approval["approval_id"].as_str()
    );
    assert_eq!(audit.items[2].status_code, Some(409));
    assert_eq!(audit.items[4].start.actor_id, "author");
    assert_eq!(audit.items[5].status_code, Some(403));
}
