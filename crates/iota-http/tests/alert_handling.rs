//! Human handling of persisted Linux Agent alerts is independent of IPC receipts.

mod common;
use common::TestDb;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode as Status},
};
use iota_device::{LINUX_AGENT_ALERT_CAPACITY, LinuxAgentQueueStatus};
use iota_flow_graph::PointCatalog;
use iota_http::{
    ActorContext, HealthState, SharedSiteService, router, router_with_actor, shared_service,
};
use iota_site_service::SiteService;
use serde_json::{Value, json};
use tower::ServiceExt;

const ALERTS: &str = "/api/v1/sites/lab/linux-agent/alerts";
const OVERVIEW: &str = "/api/v1/sites/lab/linux-agent/alerts?include_handling=true";
const ACTIONS: &str = "/api/v1/sites/lab/linux-agent/alerts/actions";
const AUDIT: &str =
    "/api/v1/sites/lab/linux-agent/alerts/audit?agent_id=a&code=disk_low&occurred_at_ms=20";
const QUEUE: &str = "/api/v1/sites/lab/linux-agent/queue";
const TOKEN: &str = "test-operator";

fn fixture(db: &TestDb) -> SiteService {
    let mut service = db.service();
    for (agent, code, at) in [
        ("b", "disk_low", 20),
        ("a", "disk_low", 20),
        ("a", "degraded", 20),
        ("a", "disk_low", 10),
    ] {
        service.record_linux_agent_status(agent, code, at).unwrap();
    }
    service
}

fn app(
    service: &SharedSiteService,
    health: &HealthState,
    actor: &str,
    handle: bool,
    audit: bool,
) -> Router {
    let mut actor =
        ActorContext::with_draft_permissions(actor, "lab", audit, false, false, false, false)
            .unwrap();
    assert!(!actor.alert_handle);
    actor.alert_handle = handle;
    router_with_actor(
        service.clone(),
        TOKEN,
        health.clone(),
        PointCatalog::new(),
        actor,
    )
    .unwrap()
}

fn change(action: &str, revision: u64, id: &str, note: &str) -> Value {
    json!({
        "agent_id": "a", "code": "disk_low", "occurred_at_ms": 20,
        "action": action, "expected_revision": revision, "request_id": id, "note": note
    })
}

async fn request(
    app: &Router,
    path: &str,
    body: Option<String>,
    token: Option<&str>,
    expected: Status,
) -> Value {
    let mut req = Request::builder().uri(path);
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let req = match body {
        Some(data) => req
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from(data)),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), expected, "{path}");
    if expected.is_success() {
        assert_eq!(response.headers()["cache-control"], "no-store", "{path}");
    }
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let data: Value = serde_json::from_slice(&bytes).unwrap();
    if expected.is_client_error() {
        let code = match expected {
            Status::BAD_REQUEST => "bad_request",
            Status::FORBIDDEN => "forbidden",
            Status::UNAUTHORIZED => "unauthorized",
            Status::NOT_FOUND => "not_found",
            Status::CONFLICT => "conflict",
            Status::METHOD_NOT_ALLOWED => "method_not_allowed",
            _ => unreachable!(),
        };
        assert_eq!(data["error"]["code"], code);
        assert!(data["error"]["message"].is_string());
    }
    data
}

async fn reject_get(app: &Router, path: &str, status: Status) {
    request(app, path, None, Some(TOKEN), status).await;
}

async fn get(app: &Router, path: &str) -> Value {
    request(app, path, None, Some(TOKEN), Status::OK).await
}

async fn post(app: &Router, data: &Value, expected: Status) -> Value {
    request(app, ACTIONS, Some(data.to_string()), Some(TOKEN), expected).await
}

#[tokio::test]
async fn audit_preserves_original_acknowledgement_after_notes_resolution_and_retries() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(fixture(&db));
    let health = HealthState::new();
    health.configure_linux_agent("lab", "a");
    health.set_linux_agent_ready(true);
    health.observe_linux_agent_queue(
        LinuxAgentQueueStatus {
            boot_id: 1,
            seq: 2,
            pending_count: 1,
            capacity: LINUX_AGENT_ALERT_CAPACITY,
            oldest_pending_at_ms: Some(20),
            last_alert_at_ms: Some(20),
            ack_timeout_ms: 5000,
        },
        25,
        26,
    );
    let first = app(&service, &health, "operator-1", true, false);
    let second = app(&service, &health, "operator-2", true, true);
    let queue = get(&first, QUEUE).await;
    assert_eq!(queue["queue"]["pending_count"], 1);
    let original = get(&first, ALERTS).await;
    assert_eq!(
        get(&second, AUDIT).await,
        json!({"items":[],"next_before_revision":null})
    );

    let mut ack = change("acknowledge", 0, "ack-1", "");
    ack.as_object_mut().unwrap().remove("note");
    let acknowledged = post(&first, &ack, Status::OK).await;
    let at = acknowledged["recorded_at_ms"].as_u64().unwrap();
    assert!(
        at > 20,
        "server recording time must not copy the alert time"
    );
    assert_eq!(
        acknowledged,
        json!({
            "actor_id":"operator-1", "action":"acknowledge", "status":"acknowledged",
            "revision":1, "recorded_at_ms":at, "request_id":"ack-1", "note":""
        })
    );
    let note = post(
        &second,
        &change("note", 1, "note-1", "检查磁盘"),
        Status::OK,
    )
    .await;
    assert_eq!(note["revision"], 2);
    assert_eq!(note["status"], "acknowledged");
    assert_eq!(note["actor_id"], "operator-2");
    assert_eq!(note["note"], "检查磁盘");
    let resolved = post(
        &second,
        &change("resolve", 2, "done-1", "扩容完成"),
        Status::OK,
    )
    .await;
    assert_eq!(resolved["revision"], 3);
    assert_eq!(resolved["status"], "resolved");
    assert_eq!(resolved["note"], "扩容完成");
    assert_eq!(post(&first, &ack, Status::OK).await, acknowledged);

    // A replay from the Agent must not erase an operator's history.
    service
        .lock()
        .unwrap()
        .record_linux_agent_status("a", "disk_low", 20)
        .unwrap();
    assert_eq!(
        get(&second, &format!("{AUDIT}&limit=2")).await,
        json!({"items":[resolved, note], "next_before_revision":2})
    );
    assert_eq!(
        get(&second, &format!("{AUDIT}&before_revision=2")).await,
        json!({"items":[acknowledged], "next_before_revision":null})
    );
    assert_eq!(get(&first, ALERTS).await, original);
    assert_eq!(get(&first, QUEUE).await["queue"], queue["queue"]);
    let mut service = service.lock().unwrap();
    assert!(service.persisted().unwrap().events.is_empty());
    assert!(service.claim_commands(0, 1).unwrap().is_empty());
}

#[tokio::test]
async fn status_filter_precedes_pagination_and_never_exposes_audit_notes() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(fixture(&db));
    let health = HealthState::new();
    let operator = app(&service, &health, "operator", true, true);
    let monitor = app(&service, &health, "viewer", false, false);
    post(
        &operator,
        &change("acknowledge", 0, "ack", "仅审计可见"),
        Status::OK,
    )
    .await;
    let page = get(&monitor, &format!("{OVERVIEW}&status=acknowledged")).await;
    assert_eq!(
        page,
        json!({
            "items":[{"site_id":"lab", "agent_id":"a", "code":"disk_low", "occurred_at_ms":20,
                      "status":"acknowledged", "revision":1}],
            "next_cursor":null, "actor_id":"viewer", "permissions":{"alert_handle":false, "audit_read":false}
        })
    );
    let open = format!("{OVERVIEW}&status=open&from_ms=20&to_ms=20&limit=1");
    let first = get(&operator, &open).await;
    assert_eq!(
        first["permissions"],
        json!({"alert_handle":true, "audit_read":true})
    );
    assert_eq!(first["items"][0]["revision"], 0);
    assert_eq!(
        first["next_cursor"],
        json!({"agent_id":"b","code":"disk_low","occurred_at_ms":20})
    );
    let second = get(
        &operator,
        &format!("{open}&before_ms=20&before_agent_id=b&before_code=disk_low"),
    )
    .await;
    assert_eq!(
        second["items"],
        json!([{"site_id":"lab", "agent_id":"a", "code":"degraded",
        "occurred_at_ms":20, "status":"open", "revision":0}])
    );
    assert_eq!(second["next_cursor"], Value::Null);
    for other in [
        AUDIT.replace("agent_id=a", "agent_id=b"),
        AUDIT.replace("disk_low", "degraded"),
        AUDIT.replace("ms=20", "ms=10"),
    ] {
        assert_eq!(get(&operator, &other).await["items"], json!([]));
    }
    post(
        &operator,
        &change("resolve", 1, "done", "已恢复"),
        Status::OK,
    )
    .await;
    let resolved = get(&monitor, &format!("{OVERVIEW}&status=resolved")).await;
    assert_eq!(resolved["items"][0]["revision"], 2);
    assert_eq!(resolved["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn alert_permissions_are_independent_and_checked_before_input_validation() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(fixture(&db));
    let health = HealthState::new();
    let handler = app(&service, &health, "handler", true, false);
    let auditor = app(&service, &health, "auditor", false, true);
    let legacy_db = TestDb::new_async().await.unwrap();
    let legacy = router(fixture(&legacy_db), TOKEN).unwrap();
    let ack = change("acknowledge", 0, "ack", "值班记录");
    for reader in [&legacy, &auditor] {
        post(reader, &ack, Status::FORBIDDEN).await;
        request(
            reader,
            ACTIONS,
            Some("{".into()),
            Some(TOKEN),
            Status::FORBIDDEN,
        )
        .await;
    }
    reject_get(&handler, AUDIT, Status::FORBIDDEN).await;
    reject_get(&handler, &format!("{AUDIT}&limit=0"), Status::FORBIDDEN).await;
    for (path, data) in [
        (ACTIONS.to_owned(), Some("{".to_owned())),
        (format!("{AUDIT}&limit=0"), None),
    ] {
        for token in [None, Some("wrong")] {
            request(&handler, &path, data.clone(), token, Status::UNAUTHORIZED).await;
        }
        request(
            &handler,
            &path.replace("/lab/", "/other/"),
            data,
            Some(TOKEN),
            Status::NOT_FOUND,
        )
        .await;
    }
    assert_eq!(get(&auditor, AUDIT).await["items"], json!([]));
    let result = post(&handler, &ack, Status::OK).await;
    assert_eq!(get(&auditor, AUDIT).await["items"], json!([result]));
}

#[tokio::test]
async fn conflicting_retries_invalid_transitions_and_stale_writers_leave_no_audit_rows() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(fixture(&db));
    let health = HealthState::new();
    let operator = app(&service, &health, "alice", true, true);
    let other = app(&service, &health, "bob", true, true);
    for action in ["note", "resolve"] {
        let early = change(action, 0, "early", "尚未确认");
        post(&operator, &early, Status::CONFLICT).await;
    }
    let ack = change("acknowledge", 0, "ack", "接手");
    let record = post(&operator, &ack, Status::OK).await;
    post(&other, &ack, Status::CONFLICT).await;
    for (field, value) in [
        ("note", json!("更改说明")),
        ("agent_id", json!("b")),
        ("occurred_at_ms", json!(10)),
        ("code", json!("degraded")),
        ("expected_revision", json!(1)),
    ] {
        let mut changed = ack.clone();
        changed[field] = value;
        post(&operator, &changed, Status::CONFLICT).await;
    }
    let again = change("acknowledge", 1, "again", "");
    let stale = change("note", 0, "stale", "旧版本");
    post(&operator, &again, Status::CONFLICT).await;
    post(&other, &stale, Status::CONFLICT).await;
    let resolve = change("resolve", 1, "done", "完成");
    let done = post(&operator, &resolve, Status::OK).await;
    let late = change("note", 2, "late", "已结束");
    post(&operator, &late, Status::CONFLICT).await;
    assert_eq!(get(&operator, AUDIT).await["items"], json!([done, record]));
}

#[tokio::test]
async fn actions_and_audit_enforce_both_site_boundaries_and_method_direction() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(fixture(&db));
    let mut actor = ActorContext::administrator("foreign", "other").unwrap();
    assert!(!actor.alert_handle);
    actor.alert_handle = true;
    let foreign = router_with_actor(
        service.clone(),
        TOKEN,
        HealthState::new(),
        PointCatalog::new(),
        actor,
    )
    .unwrap();
    let own = app(&service, &HealthState::new(), "local", true, true);
    let body = change("acknowledge", 0, "ack", "").to_string();
    for (route, data) in [(ACTIONS, Some(body.clone())), (AUDIT, None)] {
        // One site matches the actor. Only the other matches the database.
        for path in [route.to_owned(), route.replace("/lab/", "/other/")] {
            request(
                &foreign,
                &path,
                data.clone(),
                Some(TOKEN),
                Status::NOT_FOUND,
            )
            .await;
        }
    }
    reject_get(&own, ACTIONS, Status::METHOD_NOT_ALLOWED).await;
    request(
        &own,
        AUDIT,
        Some(body),
        Some(TOKEN),
        Status::METHOD_NOT_ALLOWED,
    )
    .await;
    assert_eq!(get(&own, AUDIT).await["items"], json!([]));
}

#[tokio::test]
async fn invalid_or_spoofed_actions_cannot_enter_the_audit() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(fixture(&db));
    let operator = app(&service, &HealthState::new(), "operator", true, true);
    let ack = change("acknowledge", 0, "ack", "");
    for (field, value) in [
        ("site_id", json!("lab")),
        ("actor_id", json!("forged")),
        ("recorded_at_ms", json!(123)),
        ("action", json!("reopen")),
        ("request_id", json!("bad key")),
        ("expected_revision", json!(-1)),
        ("note", json!("字".repeat(1001))),
        ("note", json!("a\0b")),
    ] {
        let mut invalid = ack.clone();
        invalid[field] = value;
        post(&operator, &invalid, Status::BAD_REQUEST).await;
    }
    for key in [
        "request_id",
        "expected_revision",
        "agent_id",
        "code",
        "occurred_at_ms",
        "action",
    ] {
        let mut missing = ack.clone();
        missing.as_object_mut().unwrap().remove(key);
        post(&operator, &missing, Status::BAD_REQUEST).await;
    }
    for param in [
        "limit=0",
        "limit=201",
        "before_revision=0",
        "code=degraded",
        "actor_id=forged",
    ] {
        reject_get(&operator, &format!("{AUDIT}&{param}"), Status::BAD_REQUEST).await;
    }
    reject_get(
        &operator,
        &format!("{OVERVIEW}&status=invalid"),
        Status::BAD_REQUEST,
    )
    .await;
    reject_get(
        &operator,
        &format!("{ALERTS}?status=open"),
        Status::BAD_REQUEST,
    )
    .await;
    request(
        &operator,
        &format!("{ACTIONS}?actor_id=forged"),
        Some(ack.to_string()),
        Some(TOKEN),
        Status::BAD_REQUEST,
    )
    .await;
    let mut absent = ack.clone();
    absent["occurred_at_ms"] = json!(30);
    post(&operator, &absent, Status::NOT_FOUND).await;
    reject_get(
        &operator,
        &AUDIT.replace("ms=20", "ms=30"),
        Status::NOT_FOUND,
    )
    .await;
    let accepted = post(&operator, &ack, Status::OK).await;
    for action in ["note", "resolve"] {
        let empty = change(action, 1, "empty", "  ");
        post(&operator, &empty, Status::BAD_REQUEST).await;
    }
    assert_eq!(get(&operator, AUDIT).await["items"], json!([accepted]));
}

#[tokio::test]
async fn handling_retains_full_i64_timestamps_and_literal_alert_codes() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut site = db.service();
    let latest = i64::MAX as u64;
    for at in [latest - 1, latest] {
        site.record_linux_agent_status("a", "a+b&c", at).unwrap();
    }
    let operator = app(
        &shared_service(site),
        &HealthState::new(),
        "operator",
        true,
        true,
    );
    let mut ack = change("acknowledge", 0, "ack-max", "已读");
    ack["code"] = json!("a+b&c");
    ack["occurred_at_ms"] = json!(latest);
    let entry = post(&operator, &ack, Status::OK).await;

    let audit = format!("{ALERTS}/audit?agent_id=a&code=a%2Bb%26c&occurred_at_ms={latest}");
    assert_eq!(get(&operator, &audit).await["items"], json!([entry]));
    let items = get(&operator, OVERVIEW).await;
    assert_eq!(items["items"][0]["occurred_at_ms"], latest);
    assert_eq!(items["items"][0]["status"], "acknowledged");
    assert_eq!(items["items"][1]["occurred_at_ms"], latest - 1);
    assert_eq!(items["items"][1]["status"], "open");
    ack["occurred_at_ms"] = json!(latest + 1);
    post(&operator, &ack, Status::BAD_REQUEST).await;
}
