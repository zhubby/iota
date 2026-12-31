//! The studio must recompile before saving, and never approve on the editor's behalf.

mod common;
use common::TestDb;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use iota_flow_graph::{PointBinding, PointCatalog, ValueKind};
use iota_http::{ActorContext, HealthState, router_with_actor, shared_service};
use serde_json::{Value, json};
use tower::ServiceExt;

fn graph() -> Value {
    json!({
        "flow_id":"high-temperature","draft_id":"studio-alert","base_revision":0,"expected_revision":0,
        "nodes":[{"id":"temp","kind":"sample","point":"sensor-01/temperature","unit":"°C"},
            {"id":"hot","kind":"threshold","above":35,"reset_below":30,"hold_ms":30000,"max_gap_ms":15000},
            {"id":"alarm","kind":"alert","code":"hot"}],
        "edges":[["temp.sample","hot.in"],["hot.fire","alarm.in"]]
    })
}

fn router(db: &TestDb, read: bool, edit: bool) -> Router {
    let service = db.service();
    let actor =
        ActorContext::with_draft_permissions("author", "lab", false, read, edit, false, false)
            .unwrap();
    let mut catalog = PointCatalog::new();
    catalog.insert(
        "sensor-01/temperature",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("°C".into()),
            writable: false,
            range: None,
        },
    );
    router_with_actor(
        shared_service(service),
        "local-studio-test",
        HealthState::new(),
        catalog,
        actor,
    )
    .unwrap()
}

async fn request(app: &Router, path: &str, body: Value, expected: StatusCode) -> Value {
    let req = Request::builder()
        .uri(format!("/api/v1/sites/lab/{path}"))
        .header("Authorization", "Bearer local-studio-test")
        .header("Content-Type", "application/json")
        .method(if body.is_null() { "GET" } else { "POST" })
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let output = to_bytes(response.into_body(), 65536).await.unwrap();
    let result: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(status, expected, "{result}");
    result
}

#[tokio::test]
async fn studio_checks_revision_binding_and_existing_approval_contract() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = router(&db, true, true);
    let preview = request(&app, "studio/preview", graph(), StatusCode::OK).await;
    assert_eq!(preview["review"]["writes"], json!([]));
    assert_eq!(preview["review"]["cases"][0]["status"], "alerted:hot");
    assert_eq!(
        request(&app, "drafts", Value::Null, StatusCode::OK).await,
        json!([])
    );
    let mut input = json!({"graph":graph(),"report_id":preview["review"]["report_id"]});
    input["graph"]["nodes"][1]["above"] = json!(40);
    request(&app, "studio/drafts", input.clone(), StatusCode::CONFLICT).await;
    input["graph"] = graph();
    assert_eq!(
        request(&app, "studio/drafts", input.clone(), StatusCode::OK).await,
        preview
    );
    request(&app, "studio/drafts", input, StatusCode::CONFLICT).await;
    let review = request(
        &app,
        "drafts/studio-alert/simulate",
        json!({"revision":1}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(preview, review);
    request(
        &app,
        "drafts/studio-alert/approve",
        json!({"draft_revision":1}),
        StatusCode::FORBIDDEN,
    )
    .await;
    let mut changed = graph();
    changed["expected_revision"] = json!(1);
    changed["base_revision"] = json!(2);
    request(&app, "studio/preview", changed, StatusCode::CONFLICT).await;
}

#[tokio::test]
async fn studio_rejects_untrusted_targets_bad_edges_and_missing_permissions() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = router(&db, true, false);
    let mut altered = graph();
    altered["edges"][0][1] = json!("alarm.in");
    let result = request(
        &app,
        "studio/preview",
        altered,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    assert!(
        result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("temp.sample")
    );
    let mut altered = graph();
    altered["approved"] = json!(true);
    request(&app, "studio/preview", altered, StatusCode::BAD_REQUEST).await;
    let mut altered = graph();
    altered["nodes"][0]["unit"] = json!("rpm");
    request(
        &app,
        "studio/preview",
        altered,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    request(
        &app,
        "studio/drafts",
        json!({"graph":graph(),"report_id":"x"}),
        StatusCode::FORBIDDEN,
    )
    .await;
    request(
        &router(&db, false, false),
        "studio/preview",
        graph(),
        StatusCode::FORBIDDEN,
    )
    .await;
    request(
        &app,
        "assistant/intent",
        json!({"question":"草稿","target":"publish"}),
        StatusCode::BAD_REQUEST,
    )
    .await;
}

#[tokio::test]
async fn studio_replay_preserves_input_order_and_retains_duplicates_without_side_effects() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = router(&db, true, false);
    let report = |at_ms: u64, seq: u64| json!({"kind":"report","at_ms":at_ms,"seq":seq,"boot_id":1,"point":"sensor-01/temperature","value":36});
    let mut input = json!({"graph":graph(),"events":[report(0,1),report(5000,1),report(15000,2),report(30000,3)]});
    let result = request(&app, "studio/replay", input.clone(), StatusCode::OK).await;
    assert_eq!(result["status"], "alerted:hot");
    assert_eq!(result["ignored"][0]["seq"], 1);
    assert_eq!(result["actions"], json!([]));
    assert!(result.get("report_id").is_none());
    assert_eq!(
        request(&app, "drafts", Value::Null, StatusCode::OK).await,
        json!([])
    );
    input["events"][2] = report(0, 2);
    request(
        &app,
        "studio/replay",
        input,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
}
