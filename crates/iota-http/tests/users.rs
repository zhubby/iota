//! Several users share one router, never an identity or a permission cache.

mod common;
use common::TestDb;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use iota_flow_graph::PointCatalog;
use iota_http::{
    ActorContext, HealthState, HttpConfigError, Role, UserDirectory, router_with_actor,
    router_with_users, shared_service,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const OPERATIONS: &str = "/api/v1/sites/lab/audit/operations";
const ACTIONS: &str = "/api/v1/sites/lab/linux-agent/alerts/actions";
const ME: &str = "/api/v1/sites/lab/me";

fn directory() -> UserDirectory {
    use Role::*;
    let entries = [
        ("read", vec![Viewer]),
        ("first", vec![Operator]),
        ("second", vec![Operator, Auditor]),
        ("inspect", vec![Auditor]),
        ("author", vec![Editor]),
        ("review", vec![Approver]),
        ("release", vec![Publisher]),
        ("root", vec![Admin]),
    ];
    UserDirectory::new(
        "lab",
        entries
            .into_iter()
            .map(|(id, roles)| (id.to_string(), format!("test-{id}"), roles))
            .collect(),
    )
    .unwrap()
}

fn app(db: &TestDb) -> Router {
    let mut service = db.service();
    service
        .record_linux_agent_status("host", "disk_low", 100)
        .unwrap();
    router_with_users(
        shared_service(service),
        directory(),
        HealthState::new(),
        PointCatalog::new(),
        false,
    )
    .unwrap()
}

fn request(actor: &str, path: &str, method: &str, body: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .method(method)
        .header("authorization", format!("Bearer test-{actor}"))
        .header("x-actor-id", "forged")
        .header("x-role", "admin")
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

async fn call(app: &Router, request: Request<Body>, status: u16) -> (Value, Option<u64>) {
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), status);
    if response.status().is_success() {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    let id = response
        .headers()
        .get("x-iota-operation-id")
        .map(|v| v.to_str().unwrap().parse().unwrap());
    let body = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert!(!value.to_string().contains("Bearer test-"));
    (value, id)
}

async fn read(app: &Router, actor: &str, path: &str, status: u16) -> Value {
    let (data, id) = call(app, request(actor, path, "GET", ""), status).await;
    assert!(id.is_none());
    data
}

#[test]
fn invalid_or_ambiguous_grants_are_rejected() {
    let entry = |id: &str, token: &str, roles| (id.to_string(), token.to_string(), roles);
    let viewer = |id: &str, token: &str| entry(id, token, vec![Role::Viewer]);
    for users in [
        vec![],
        vec![viewer("", "one")],
        vec![viewer("a/b", "one")],
        vec![viewer("a", "one"), viewer("a", "two")],
        vec![entry("alice", "one", vec![])],
        vec![entry("alice", "one", vec![Role::Viewer, Role::Viewer])],
        vec![viewer("a", " ")],
        vec![viewer("a", "t t")],
        vec![viewer("a", "one,two")],
    ] {
        assert!(UserDirectory::new("lab", users).is_err());
    }
    assert!(UserDirectory::new("*", vec![viewer("a", "one")]).is_err());
    assert!(matches!(
        UserDirectory::new("lab", vec![viewer("a", "one"), viewer("b", "one")]),
        Err(HttpConfigError::DuplicateToken)
    ));
}

#[tokio::test]
async fn every_role_exposes_only_its_own_grants_and_enforces_them_before_body_parsing() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    for (id, roles, allowed) in [
        ("read", vec!["viewer"], vec![]),
        ("first", vec!["operator"], vec!["alert_handle"]),
        (
            "second",
            vec!["operator", "auditor"],
            vec!["audit_read", "alert_handle"],
        ),
        ("inspect", vec!["auditor"], vec!["audit_read"]),
        ("author", vec!["editor"], vec!["draft_read", "draft_edit"]),
        ("review", vec!["approver"], vec!["draft_read", "approve"]),
        ("release", vec!["publisher"], vec!["draft_read", "publish"]),
        (
            "root",
            vec!["admin"],
            vec![
                "audit_read",
                "alert_handle",
                "draft_read",
                "draft_edit",
                "approve",
                "publish",
            ],
        ),
    ] {
        let me = read(&app, id, ME, 200).await;
        assert_eq!(
            me,
            json!({
                "actor_id":id, "site_id":"lab", "roles":roles,
                "permissions":{
                    "audit_read":allowed.contains(&"audit_read"),"alert_handle":allowed.contains(&"alert_handle"),
                    "draft_read":allowed.contains(&"draft_read"),"draft_edit":allowed.contains(&"draft_edit"),
                    "approve":allowed.contains(&"approve"),"publish":allowed.contains(&"publish"),
                }
            })
        );
        for (route, permission) in [
            ("workbench", "draft_read"),
            ("drafts", "draft_read"),
            ("approvals", "audit_read"),
            ("audit/operations", "audit_read"),
        ] {
            read(
                &app,
                id,
                &format!("/api/v1/sites/lab/{route}"),
                if allowed.contains(&permission) {
                    200
                } else {
                    403
                },
            )
            .await;
        }
        for (method, path, permission) in [
            ("POST", "linux-agent/alerts/actions", "alert_handle"),
            ("POST", "compose", "draft_edit"),
            ("POST", "drafts", "draft_edit"),
            ("PUT", "drafts/d", "draft_edit"),
            ("DELETE", "drafts/d", "draft_edit"),
            ("POST", "drafts/d/approve", "approve"),
            ("POST", "approvals", "approve"),
            ("POST", "approvals/a/revoke", "approve"),
            ("POST", "devices/a/confirm", "publish"),
            ("POST", "flows/f/publish", "publish"),
            ("POST", "flows/f/pause", "publish"),
            ("POST", "flows/f/resume", "publish"),
        ] {
            let status = if allowed.contains(&permission) {
                400
            } else {
                403
            };
            let (_, operation) = call(
                &app,
                request(id, &format!("/api/v1/sites/lab/{path}"), method, "{"),
                status,
            )
            .await;
            assert!(operation.is_some(), "{path}");
        }
    }
    let page = read(&app, "inspect", &format!("{OPERATIONS}?limit=100"), 200).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 96);
    assert!(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["target"].is_null())
    );
}

#[tokio::test]
async fn ambiguous_or_cross_site_credentials_cannot_reach_even_basic_queries_or_create_audit_rows()
{
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    for token in ["test-first", "test-root"] {
        let mut req = request("first", ACTIONS, "POST", "{");
        req.headers_mut()
            .append("authorization", format!("Bearer {token}").parse().unwrap());
        let (data, id) = call(&app, req, 401).await;
        assert_eq!(data["error"]["code"], "unauthorized");
        assert!(id.is_none());
    }
    for (actor, path, status) in [
        ("bad", ACTIONS.to_string(), 401),
        ("first", ACTIONS.replace("lab", "remote"), 404),
    ] {
        assert!(
            call(&app, request(actor, &path, "POST", "{"), status)
                .await
                .1
                .is_none()
        );
    }
    assert_eq!(
        read(&app, "inspect", OPERATIONS, 200).await["items"],
        json!([])
    );
    let outside = router_with_actor(
        shared_service(db.service()),
        "test-foreign",
        HealthState::new(),
        PointCatalog::new(),
        ActorContext::administrator("foreign", "elsewhere").unwrap(),
    )
    .unwrap();
    for path in [
        "me",
        "devices",
        "runs",
        "events",
        "runs/x",
        "flows/f/active",
        "commands/x",
        "audit/operations",
    ] {
        let uri = format!("/api/v1/sites/lab/{path}");
        assert_eq!(
            read(&outside, "foreign", &uri, 404).await["error"]["code"],
            "not_found"
        );
    }
    let public = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(public.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_operators_keep_distinct_identities_on_conflict_replay_and_handoff() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    let ack = json!({"agent_id":"host","code":"disk_low","occurred_at_ms":100,
        "action":"acknowledge","expected_revision":0,"request_id":"handoff","note":"private note"});
    let send = |actor| {
        let req = request(actor, ACTIONS, "POST", &ack.to_string());
        let app = app.clone();
        tokio::spawn(async move { (actor, app.oneshot(req).await.unwrap()) })
    };
    let (a, b) = tokio::join!(send("first"), send("second"));
    let (a, b) = (a.unwrap(), b.unwrap());
    let ((winner, ok), (other, conflict)) = if a.1.status().is_success() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_ne!(
        ok.headers()["x-iota-operation-id"],
        conflict.headers()["x-iota-operation-id"]
    );
    let original: Value =
        serde_json::from_slice(&to_bytes(ok.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(original["actor_id"], winner);
    let (retry, _) = call(
        &app,
        request(winner, ACTIONS, "POST", &ack.to_string()),
        200,
    )
    .await;
    assert_eq!(retry, original);
    let note = json!({"action":"note","request_id":"progress","expected_revision":1,
        "agent_id":"host","code":"disk_low","occurred_at_ms":100,"note":"private progress"});
    let (_, note_id) = call(
        &app,
        request(other, ACTIONS, "POST", &note.to_string()),
        200,
    )
    .await;
    let audit = read(
        &app,
        "inspect",
        "/api/v1/sites/lab/linux-agent/alerts/audit?agent_id=host&code=disk_low&occurred_at_ms=100",
        200,
    )
    .await;
    assert_eq!(audit["items"].as_array().unwrap().len(), 2);
    assert_eq!(audit["items"][0]["actor_id"], other);
    assert_eq!(audit["items"][1], original);
    let page = read(&app, "inspect", OPERATIONS, 200).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 4);
    assert!(!page.to_string().contains("private"));
    let query = format!("{OPERATIONS}?actor_id={other}&limit=1");
    let page = read(&app, "inspect", &query, 200).await;
    let row = &page["items"][0];
    assert_eq!(row["id"], note_id.unwrap());
    assert_eq!(row["actor_id"], other);
    assert_eq!(row["status_code"], 200);
    assert_eq!(row["target"], "progress");
    assert_eq!(row["action"], "alert.handle");
    assert_eq!(
        row["resource"],
        "/api/v1/sites/{site_id}/linux-agent/alerts/actions"
    );
    assert_eq!(row["roles"], read(&app, other, ME, 200).await["roles"]);
    let page = read(
        &app,
        "inspect",
        &format!("{query}&before_id={}", page["next_before_id"]),
        200,
    )
    .await;
    assert_eq!(page["items"][0]["status_code"], 409);
    assert!(page["next_before_id"].is_null());
    for query in [
        "limit=101",
        "limit=0",
        "before_id=0",
        "before_id=9223372036854775808",
        "actor_id=",
        "a=x",
        "limit=1&limit=2",
    ] {
        let path = format!("{OPERATIONS}?{query}");
        read(&app, "read", &path, 403).await;
        assert_eq!(
            read(&app, "inspect", &path, 400).await["error"]["code"],
            "bad_request"
        );
    }
}
