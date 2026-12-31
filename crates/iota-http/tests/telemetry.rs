//! Real authenticated history and rule requests over an isolated site.

mod common;
use common::TestDb;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use iota_flow_graph::PointCatalog;
use iota_http::{HealthState, Role, UserDirectory, router_with_users, shared_service};
use serde_json::{Value, json};

use tower::ServiceExt;

const PATH: &str = "/api/v1/sites/lab/monitoring";

async fn request(
    app: &Router,
    token: &str,
    path: &str,
    input: Option<Value>,
    status: u16,
) -> Value {
    let req = Request::builder()
        .uri(path)
        .method(if input.is_some() { "POST" } else { "GET" })
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            input.as_ref().map(Value::to_string).unwrap_or_default(),
        ))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status().as_u16(), status);
    if input.is_some() && status != 401 && status != 404 {
        assert!(response.headers().contains_key("x-iota-operation-id"));
    }
    serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap()
}

#[tokio::test]
async fn history_and_rules_are_site_scoped_and_admin_writes_are_audited() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(db.service());
    let users = UserDirectory::new(
        "lab",
        vec![
            ("root".into(), "test-admin".into(), vec![Role::Admin]),
            (
                "duty".into(),
                "test-operator".into(),
                vec![Role::Operator, Role::Publisher],
            ),
        ],
    )
    .unwrap();
    let app = router_with_users(
        service.clone(),
        users,
        HealthState::new(),
        PointCatalog::new(),
        false,
    )
    .unwrap();
    let query = "/api/v1/sites/lab/history?device_id=fan&point=rpm&from_ms=0&to_ms=100";
    request(&app, "bad", query, None, 401).await;
    request(
        &app,
        "test-admin",
        &query.replace("lab", "other"),
        None,
        404,
    )
    .await;
    request(&app, "test-admin", &format!("{query}&secret=1"), None, 400).await;
    request(&app, "test-admin", &format!("{query}&buckets=0"), None, 400).await;
    {
        let mut s = service.lock().unwrap();
        s.ingest(
            1,
            "iota/v1/lab/fan/manifest",
            br#"{"revision":1,"points":{"rpm":{"type":"number","access":"r","unit":"rpm"}}}"#,
        )
        .unwrap();
        s.ingest(
            2,
            "iota/v1/lab/fan/availability",
            br#"{"boot_id":1,"online":true}"#,
        )
        .unwrap();
        s.ingest(
            3,
            "iota/v1/lab/fan/report",
            br#"{"boot_id":1,"seq":1,"revision":1,"sampled_at_ms":3,"values":{"rpm":800}}"#,
        )
        .unwrap();
    }
    let history = request(&app, "test-operator", query, None, 200).await;
    assert_eq!(history["count"], 1);
    assert_eq!(history["avg"], 800.0);
    let rule = json!({"id":"slow","device_id":"fan","point":"rpm","condition":"low","threshold":750,"recovery":900,
       "severity":"warning","revision":0,"muted_until_ms":0,"enabled":true});
    request(&app, "test-operator", PATH, Some(rule.clone()), 403).await;
    let mut bad = rule.clone();
    bad["point"] = json!("nonexistent");
    request(&app, "test-admin", PATH, Some(bad), 400).await;
    request(&app, "test-admin", PATH, Some(rule.clone()), 200).await;
    request(&app, "test-admin", PATH, Some(rule), 409).await;
    let response = request(&app, "test-operator", PATH, None, 200).await;
    assert_eq!(response["rules"][0]["rule"]["revision"], 1);
    assert_eq!(response["delivery_enabled"], false);
    assert_eq!(service.lock().unwrap().persisted().unwrap().events.len(), 3);
}
