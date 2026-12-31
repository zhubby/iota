//! Sampling policy authorization, immutable retries and evidence.

mod common;
use common::TestDb;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use iota_flow_graph::PointCatalog;
use iota_http::{HealthState, Role, UserDirectory, router_with_users, shared_service};
use iota_site_service::configuration::AgentTarget;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const PATH: &str = "/api/v1/sites/lab/linux-agent/configuration";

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
async fn configuration_requires_admin_current_generation_and_audits_attempts() {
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
    let input =
        json!({"request_id":"try-one","boot_id":1,"expected_revision":1,"action":{"kind":"read"}});
    assert!(request(&app, "test-admin", PATH, None, 200).await["target"].is_null());
    request(&app, "test-admin", PATH, Some(input.clone()), 409).await;
    let target = AgentTarget {
        site_id: "lab".into(),
        device_id: "host".into(),
        agent_id: "agent".into(),
    };
    let report = json!({"target":target,"seq":1,"boot_id":1,"effective":{"revision":1,
        "settings":{"interval_ms":5000,"low_bytes":1,"recover_bytes":2},"previous":null},"result":null});
    {
        let mut s = service.lock().unwrap();
        s.bind_agent_configuration(Some(target)).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(
            s.record_agent_configuration(1, report.to_string().as_bytes(), now)
                .unwrap()
        );
    }
    request(&app, "bad", PATH, None, 401).await;
    request(&app, "test-admin", &PATH.replace("lab", "other"), None, 404).await;
    assert_eq!(
        request(&app, "test-operator", PATH, None, 200).await["ready"],
        true
    );
    request(&app, "test-operator", PATH, Some(input.clone()), 403).await;
    let mut other = input.clone();
    other["actor_id"] = json!("root");
    request(&app, "test-admin", PATH, Some(other), 400).await;
    let mut bad = input.clone();
    bad["action"] =
        json!({"kind":"apply","settings":{"interval_ms":200,"low_bytes":2,"recover_bytes":1}});
    request(&app, "test-admin", PATH, Some(bad), 400).await;
    let first = request(&app, "test-admin", PATH, Some(input.clone()), 200).await;
    assert_eq!(first["status"], "pending");
    assert_eq!(
        first,
        request(&app, "test-admin", PATH, Some(input.clone()), 200).await
    );
    let mut conflict = input.clone();
    conflict["action"] = json!({"kind":"sample"});
    request(&app, "test-admin", PATH, Some(conflict), 409).await;
    let jobs = request(&app, "test-admin", PATH, None, 200).await;
    assert_eq!(jobs["jobs"].as_array().unwrap().len(), 1);
    let audit = request(
        &app,
        "test-admin",
        "/api/v1/sites/lab/audit/operations",
        None,
        200,
    )
    .await;
    assert!(audit.to_string().contains("agent.configure"));
}
