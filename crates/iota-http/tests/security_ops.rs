//! Site-scoped monitoring and authenticated incident handling.

mod common;
use common::TestDb;

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use iota_flow_graph::PointCatalog;
use iota_http::{
    AuthPolicy, HealthState, Role, SecurityPolicy, UserDirectory, router_with_users, shared_service,
};
use iota_site_service::SiteService;
use iota_storage::{
    DEFAULT_NOTIFICATION_ATTEMPTS, PolicyFingerprints, PolicyRejection, PolicySummary,
    PostgresSiteStoreHandle, SiteStore,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const BASE: &str = "/api/v1/sites/lab/security";
const ACTIONS: &str = "/incidents/1/actions";
const HISTORY: &str = "/incidents/1/audit";
const OPERATIONS: &str = "/api/v1/sites/lab/audit/operations";

fn seed(service: &mut SiteService) {
    for (at, destination) in [(1, "a"), (60_001, "b")] {
        service
            .record_peer_failure_with_notification(
                None,
                at,
                AuthPolicy {
                    alert_threshold: 1,
                    ..AuthPolicy::default()
                },
                Some(&destination.repeat(64)),
            )
            .unwrap();
    }
}

fn app(service: SiteService, managed: bool, destination: Option<&str>) -> Router {
    let accounts = [
        ("root", vec![Role::Admin]),
        ("viewer", vec![Role::Viewer]),
        ("op", vec![Role::Operator]),
        ("read", vec![Role::Auditor]),
        ("oncall", vec![Role::Operator, Role::Auditor]),
    ];
    let users = UserDirectory::new(
        "lab",
        accounts
            .into_iter()
            .map(|(id, roles)| (id.into(), format!("test-{id}"), roles))
            .collect(),
    )
    .unwrap();
    let users = if managed {
        let policy = Arc::new(SecurityPolicy::default().with_services(
            1,
            destination.map(|s| s.repeat(64)),
            None,
        ));
        users
            .managed()
            .with_security_source(move || policy.clone())
            .unwrap()
    } else {
        users
    };
    router_with_users(
        shared_service(service),
        users,
        HealthState::new(),
        PointCatalog::new(),
        false,
    )
    .unwrap()
}

fn fixture(db: &TestDb, managed: bool) -> Router {
    let mut service = db.service();
    seed(&mut service);
    app(service, managed, Some("a"))
}

fn request(actor: &str, path: &str, body: Option<Value>) -> Request<Body> {
    let req = Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer test-{actor}"))
        .header("x-actor-id", "root")
        .header("x-role", "admin");
    match body {
        Some(body) => req
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap()
}

async fn call(app: &Router, request: Request<Body>, expected: u16) -> Value {
    let uri = request.uri().clone();
    let write = request.method() == "POST"
        && uri.path().starts_with(BASE)
        && (uri.path().ends_with("/actions")
            || uri.path().ends_with("/retry")
            || uri.path().ends_with("/duty-schedule")
            || uri.path().ends_with("/read")
            || uri.path().ends_with("/assignments"))
        && expected != 401;
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), expected, "{uri}");
    assert_eq!(
        response.headers().contains_key("x-iota-operation-id"),
        write,
        "{uri}"
    );
    if expected == 200 {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    for sensitive in ["test-", "token_hash", &"a".repeat(64), &"b".repeat(64)] {
        assert!(!text.contains(sensitive), "{uri}");
    }
    let data: Value = serde_json::from_slice(&bytes).unwrap();
    if expected != 200 {
        let code = match expected {
            400 => "bad_request",
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
            405 => "method_not_allowed",
            409 => "conflict",
            _ => unreachable!(),
        };
        assert_eq!(data["error"]["code"], code);
        assert!(data["error"]["message"].is_string());
    }
    data
}

async fn get(app: &Router, suffix: &str) -> Value {
    call(app, request("read", &format!("{BASE}{suffix}"), None), 200).await
}

async fn act(app: &Router, actor: &str, body: &Value, status: u16) -> Value {
    call(
        app,
        request(actor, &format!("{BASE}{ACTIONS}"), Some(body.clone())),
        status,
    )
    .await
}

fn ack() -> Value {
    json!({"action": "acknowledge", "expected_revision": 0, "request_id": "ack"})
}

#[tokio::test]
async fn managed_permissions_and_site_are_checked_before_input_or_incident_existence() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = fixture(&db, true);
    let legacy_db = TestDb::new_async().await.unwrap();
    let legacy = fixture(&legacy_db, false);
    for (router, actor) in [(&legacy, "root"), (&service, "viewer"), (&service, "op")] {
        for suffix in [
            "/status",
            "/policy-audit",
            "/incidents",
            HISTORY,
            "/incidents/missing/audit?limit=0",
        ] {
            call(
                router,
                request(actor, &format!("{BASE}{suffix}"), None),
                403,
            )
            .await;
        }
        act(router, actor, &json!(null), 403).await;
    }
    act(&service, "read", &ack(), 403).await;
    for (suffix, body) in [(HISTORY, None), (ACTIONS, Some(ack()))] {
        let path = format!("{BASE}{suffix}");
        call(&service, request("unknown", &path, body.clone()), 401).await;
        call(
            &service,
            request("root", &path.replace("/lab/", "/other/"), body),
            404,
        )
        .await;
    }
    call(
        &service,
        request("root", &format!("{BASE}{ACTIONS}"), None),
        405,
    )
    .await;
    call(
        &service,
        request("root", &format!("{BASE}{HISTORY}"), Some(ack())),
        405,
    )
    .await;
    assert_eq!(get(&service, HISTORY).await["items"], json!([]));
    let log = call(&service, request("read", OPERATIONS, None), 200).await;
    let rows = log["items"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        assert_eq!(row["status_code"], 403);
        assert_eq!(row["action"], "security.incident");
        assert_eq!(row["target"], Value::Null);
    }
}

#[tokio::test]
async fn incident_filters_and_immutable_history_survive_restart_and_replay() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut site = db.service();
    seed(&mut site);
    let router = app(site, true, Some("a"));
    let status = get(&router, "/status").await;
    assert_eq!(
        status["queue"],
        json!({
            "total":2, "due":1, "in_flight":0, "waiting":0, "paused":1,
            "dead_letters":0,"retried":0, "oldest_at_ms":1, "next_due_at_ms":1, "max_attempts":0
        })
    );
    let first = get(&router, "/incidents?status=open&limit=1").await;
    assert_eq!(first["items"][0]["reference"], 60_001);
    assert_eq!(first["next_before_id"], 2);
    let next = get(&router, "/incidents?before_id=2").await;
    assert_eq!(
        next,
        json!({"items":[{
        "id":1, "kind":"auth_failure", "reference":1, "first_at_ms":1, "last_at_ms":1,
        "assignee_id":null,"assignment_revision":0,"opened_at_ms":1,
        "occurrences":1, "status":"open", "revision":0, "recovered_at_ms":null,
        "severity":"high","ack_due_at_ms":300001,"escalated_at_ms":null,
        "resolution_due_at_ms":null,"resolution_escalated_at_ms":null
    }], "next_before_id":null})
    );
    let confirmed = act(&router, "oncall", &ack(), 200).await;
    assert_eq!(confirmed["actor_id"], "oncall");
    assert_eq!(confirmed["status"], "acknowledged");
    assert_eq!(confirmed["revision"], 1);
    assert!(confirmed["recorded_at_ms"].as_u64().unwrap() > 1);
    act(&router, "root", &ack(), 409).await;
    let mut changed = ack();
    changed["note"] = json!("内容已变");
    act(&router, "oncall", &changed, 409).await;
    let note = act(
        &router,
        "root",
        &json!({
            "action":"note", "expected_revision":1, "request_id":"investigate", "note":"核对配置"
        }),
        200,
    )
    .await;
    assert_eq!(note["actor_id"], "root");
    let page = get(&router, "/incidents?status=acknowledged&limit=1").await;
    assert_eq!(page["items"][0]["revision"], 2);
    assert_eq!(page["next_before_id"], Value::Null);
    let done = act(
        &router,
        "oncall",
        &json!({
            "action":"resolve", "expected_revision":2, "request_id":"done", "note":"复核完成"
        }),
        200,
    )
    .await;
    assert_eq!(done["status"], "resolved");
    assert_eq!(done["revision"], 3);
    assert_eq!(get(&router, "/status").await, status);
    drop(router);

    let router = app(db.service(), true, None);
    let paused = get(&router, "/status").await;
    assert_eq!(paused["queue"]["total"], 2);
    assert_eq!(paused["queue"]["paused"], 2);
    assert_eq!(paused["queue"]["due"], 0);
    assert_eq!(paused["queue"]["next_due_at_ms"], Value::Null);
    assert_eq!(act(&router, "oncall", &ack(), 200).await, confirmed);
    act(
        &router,
        "oncall",
        &json!({
            "action":"note", "expected_revision":3, "request_id":"late", "note":"追加"
        }),
        409,
    )
    .await;
    let resolved = get(&router, "/incidents?status=resolved").await;
    assert_eq!(resolved["items"][0]["revision"], 3);
    assert!(!resolved.to_string().contains("复核完成"));
    assert_eq!(
        get(&router, &format!("{HISTORY}?limit=2")).await,
        json!({
            "items":[done, note], "next_before_revision":2
        })
    );
    assert_eq!(
        get(&router, &format!("{HISTORY}?before_revision=2")).await,
        json!({
            "items":[confirmed], "next_before_revision":null
        })
    );
    let log = call(
        &router,
        request("read", &format!("{OPERATIONS}?actor_id=oncall"), None),
        200,
    )
    .await;
    assert!(!log.to_string().contains("复核完成"));
    let rows = log["items"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for (row, status) in rows.iter().zip([409, 200, 200, 409, 200]) {
        assert_eq!(row["action"], "security.incident");
        assert_eq!(row["actor_id"], "oncall");
        assert_eq!(row["status_code"], status);
        assert_eq!(
            row["target"],
            if status == 200 {
                json!("1")
            } else {
                Value::Null
            }
        );
    }
}

#[tokio::test]
async fn threshold_delivery_retry_and_recovery_are_visible_without_exposing_the_destination() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let router = app(db.service(), true, Some("a"));
    let mut worker = PostgresSiteStoreHandle::connect(&db.config()).unwrap();
    let invalid = || request("unknown", &format!("{BASE}/status"), None);
    for _ in 1..AuthPolicy::default().alert_threshold {
        call(&router, invalid(), 401).await;
    }
    assert_eq!(get(&router, "/status").await["queue"]["total"], 0);
    assert_eq!(get(&router, "/incidents").await["items"], json!([]));
    call(&router, invalid(), 401).await;
    call(&router, invalid(), 401).await;
    let summary = get(&router, "/status").await;
    assert_eq!(summary["queue"]["total"], 1);
    assert_eq!(summary["queue"]["due"], 1);
    let events = get(&router, "/incidents").await;
    assert_eq!(events["items"].as_array().unwrap().len(), 1);
    let window = &events["items"][0];
    assert_eq!(window["kind"], "auth_failure");
    assert_eq!(
        window["occurrences"],
        AuthPolicy::default().alert_threshold + 1
    );

    // Advance only the worker clock so the HTTP reader can see the lease and
    // retry delay without sleeping or contacting any external webhook.
    let claim = |worker: &mut PostgresSiteStoreHandle, at| {
        worker
            .claim_auth_notification_with_limit(
                "lab",
                &"a".repeat(64),
                at,
                DEFAULT_NOTIFICATION_ATTEMPTS,
            )
            .unwrap()
            .unwrap()
    };
    let at = summary["queue"]["oldest_at_ms"].as_u64().unwrap() + 60_000;
    let job = claim(&mut worker, at);
    assert_eq!(get(&router, "/status").await["queue"]["in_flight"], 1);
    worker.finish_auth_notification(job, false).unwrap();
    let pending = get(&router, "/status").await;
    assert_eq!(pending["queue"]["retried"], 1);
    assert_eq!(pending["queue"]["waiting"], 1);
    let next = pending["queue"]["next_due_at_ms"].as_u64().unwrap();
    let retried = claim(&mut worker, next);
    worker.finish_auth_notification(retried, true).unwrap();
    assert_eq!(get(&router, "/status").await["queue"]["total"], 0);
    let open = get(&router, "/incidents?status=open").await;
    assert_eq!(open["items"].as_array().unwrap().len(), 2);
    let delivery = &open["items"][0];
    assert_eq!(delivery["kind"], "notification_failure");
    assert_eq!(delivery["reference"], window["reference"]);
    assert_eq!(delivery["occurrences"], 1);
    assert_eq!(delivery["recovered_at_ms"], next);
}

#[tokio::test]
async fn automatic_recovery_keeps_an_open_incident_and_only_exposes_public_policy_fields() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let router = app(db.service(), true, None);
    let mut worker = PostgresSiteStoreHandle::connect(&db.config()).unwrap();
    let policy = PolicySummary {
        window_secs: 60,
        alert_threshold: 5,
        source_limit: 10,
        token_ttl_secs: 3600,
        session_ttl_secs: 600,
        trusted_proxy_count: 1,
        notifications_enabled: false,
        notification_timeout_secs: None,
        notification_max_attempts: None,
        high_ack_secs: None,
        warning_ack_secs: None,
        resolution_secs: None,
        escalation_notify: None,
        notification_authenticated: false,
        archive_interval_secs: Some(300),
        archive_keep_last: Some(5),
        archive_max_age_days: Some(3),
    };
    let private = PolicyFingerprints {
        trusted_proxies: [1; 32],
        notification_url: [2; 32],
        notification_token_env: [3; 32],
        archive_directory: [4; 32],
    };
    let initial = worker
        .record_policy_with_destination("lab", 1, 1, Ok((&policy, &private)), None)
        .unwrap();
    let rejection = worker
        .record_policy_with_destination("lab", 2, 1, Err(PolicyRejection::InvalidConfig), None)
        .unwrap();
    worker.record_archive_result("lab", 3, false).unwrap();
    worker.record_archive_result("lab", 4, false).unwrap();
    assert_eq!(
        get(&router, "/status").await["archive"]["consecutive_failures"],
        2
    );
    worker.record_archive_result("lab", 5, true).unwrap();
    assert_eq!(
        get(&router, "/status").await["archive"],
        json!({
            "last_failure_at_ms":4, "last_success_at_ms":5, "consecutive_failures":0
        })
    );
    let open = get(&router, "/incidents?status=open").await;
    assert_eq!(open["items"].as_array().unwrap().len(), 2);
    assert_eq!(open["items"][0]["kind"], "archive_failure");
    assert_eq!(open["items"][0]["occurrences"], 2);
    assert_eq!(open["items"][0]["recovered_at_ms"], 5);
    assert_eq!(open["items"][1]["kind"], "policy_rejected");
    assert_eq!(open["items"][1]["reference"], rejection);

    let page = get(&router, "/policy-audit?limit=1").await;
    assert_eq!(page["next_before_id"], rejection);
    assert_eq!(page["items"][0]["outcome"], "rejected");
    assert_eq!(page["items"][0]["reason"], "invalid_config");
    assert_eq!(page["items"][0]["after"], Value::Null);
    let previous = get(&router, &format!("/policy-audit?before_id={rejection}")).await;
    assert_eq!(previous["next_before_id"], Value::Null);
    assert_eq!(previous["items"][0]["id"], initial);
    assert_eq!(previous["items"][0]["outcome"], "applied");
    assert_eq!(previous["items"][0]["after"], json!(policy));
    for key in [
        "fingerprints",
        "notification_url",
        "notification_token_env",
        "archive_directory",
        "trusted_proxies",
    ] {
        assert!(!page.to_string().contains(key) && !previous.to_string().contains(key));
    }
}

#[tokio::test]
async fn malformed_requests_have_stable_errors_and_leave_no_committed_history() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let router = fixture(&db, true);
    for suffix in [
        "/status?destination=x",
        "/incidents?status=closed",
        "/incidents?severity=low",
        "/incidents?escalated=1",
        "/dead-letters?destination=x",
        "/dead-letters?before_id=0",
        "/dead-letters?limit=201",
        "/incidents?before_id=0",
        "/incidents?limit=1&limit=1",
        "/incidents?limit=201",
        "/policy-audit?actor_id=someone",
        "/policy-audit?before_id=0",
        "/policy-audit?limit=0",
        "/incidents/x/audit",
        "/incidents/0/audit",
        "/incidents/9223372036854775808/audit",
        "/incidents/1/audit?before_revision=0",
        "/incidents/1/audit?limit=201",
    ] {
        call(
            &router,
            request("read", &format!("{BASE}{suffix}"), None),
            400,
        )
        .await;
    }
    for (suffix, status) in [
        ("/incidents/42/actions", 404),
        ("/incidents/0/actions", 400),
        ("/incidents/1/actions?actor_id=x", 400),
    ] {
        call(
            &router,
            request("root", &format!("{BASE}{suffix}"), Some(ack())),
            status,
        )
        .await;
    }
    call(
        &router,
        request("read", &format!("{BASE}/incidents/42/audit"), None),
        404,
    )
    .await;
    for (key, value) in [
        ("actor_id", json!("root")),
        ("recorded_at_ms", json!(100)),
        ("expected_revision", json!(-1)),
        ("request_id", json!("bad key")),
        ("action", json!("reopen")),
        ("action", json!("resolve")),
    ] {
        let mut invalid = ack();
        invalid[key] = value;
        act(&router, "oncall", &invalid, 400).await;
    }
    act(
        &router,
        "oncall",
        &json!(["acknowledge", 0, "ack", ""]),
        400,
    )
    .await;
    assert_eq!(get(&router, HISTORY).await["items"], json!([]));
}

#[tokio::test]
async fn competing_acknowledgements_commit_once_but_audit_both_attempts() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let router = fixture(&db, true);
    let send = |actor: &str| {
        let mut body = ack();
        body["request_id"] = json!(actor);
        router
            .clone()
            .oneshot(request(actor, &format!("{BASE}{ACTIONS}"), Some(body)))
    };
    let (a, b) = tokio::join!(send("root"), send("oncall"));
    let (a, b) = (a.unwrap(), b.unwrap());
    let mut statuses = [a.status().as_u16(), b.status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    assert_ne!(
        a.headers()["x-iota-operation-id"],
        b.headers()["x-iota-operation-id"]
    );
    assert_eq!(
        get(&router, HISTORY).await["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let log = call(&router, request("read", OPERATIONS, None), 200).await;
    assert_eq!(log["items"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn manual_release_is_scoped_audited_and_idempotent_even_after_delivery() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    seed(&mut service);
    let mut worker = PostgresSiteStoreHandle::connect(&db.config()).unwrap();
    for (at, target) in [(1, "a"), (60_001, "b")] {
        let job = worker
            .claim_auth_notification_with_limit("lab", &target.repeat(64), at, 1)
            .unwrap()
            .unwrap();
        worker.finish_auth_notification(job, false).unwrap();
    }
    let router = app(service, true, Some("a"));
    let path = format!("{BASE}/dead-letters/1/retry");
    let body = json!({"request_id":"recover-1"});
    let retry = |actor: &str| request(actor, &path, Some(body.clone()));
    call(&router, retry("unknown"), 401).await;
    call(
        &router,
        request(
            "root",
            &path.replace("/lab/", "/other/"),
            Some(body.clone()),
        ),
        404,
    )
    .await;
    for actor in ["viewer", "op", "read"] {
        call(&router, retry(actor), 403).await;
    }
    let legacy_db = TestDb::new_async().await.unwrap();
    let legacy = fixture(&legacy_db, false);
    call(&legacy, retry("root"), 403).await;
    call(
        &legacy,
        request("root", &format!("{BASE}/dead-letters"), None),
        403,
    )
    .await;
    call(
        &router,
        request("viewer", &format!("{BASE}/dead-letters"), None),
        403,
    )
    .await;
    call(&router, request("root", &path, None), 405).await;
    for input in [
        json!({"actor_id":"root","request_id":"id"}),
        json!({"request_id":"id","destination":"elsewhere"}),
        json!({"request_id":"bad key"}),
        json!({"request_id":""}),
        json!([]),
        json!({}),
    ] {
        call(&router, request("root", &path, Some(input)), 400).await;
    }
    for (suffix, status) in [
        ("1/retry?destination=x", 400),
        ("2/retry", 409),
        ("3/retry", 404),
        ("0/retry", 400),
    ] {
        call(
            &router,
            request(
                "root",
                &format!("{BASE}/dead-letters/{suffix}"),
                Some(body.clone()),
            ),
            status,
        )
        .await;
    }
    let page = get(&router, "/dead-letters?limit=1").await;
    assert_eq!(page["next_before_id"], 2);
    assert_eq!(page["items"][0]["retryable"], false);
    let next = get(&router, "/dead-letters?before_id=2").await;
    assert_eq!(
        next["items"],
        json!([{"id":1,"incident_id":3,"first_at_ms":1,"triggered_at_ms":1,"dead_at_ms":1,"attempts":1,"reason":"delivery_failed","retryable":true}])
    );
    assert_eq!(get(&router, "/status").await["queue"]["dead_letters"], 2);
    let accepted = call(&router, retry("oncall"), 200).await;
    assert_eq!(accepted["id"], 1);
    assert_eq!(accepted["actor_id"], "oncall");
    assert_eq!(accepted["incident_id"], 3);
    assert_eq!(accepted["request_id"], "recover-1");
    let at = accepted["recorded_at_ms"].as_u64().unwrap();
    assert!(at > 1);
    let released = worker
        .claim_auth_notification_with_limit(
            "lab",
            &"a".repeat(64),
            at,
            DEFAULT_NOTIFICATION_ATTEMPTS,
        )
        .unwrap()
        .unwrap();
    worker.finish_auth_notification(released, true).unwrap();
    assert_eq!(call(&router, retry("oncall"), 200).await, accepted);
    call(&router, retry("root"), 409).await;
    call(
        &router,
        request("root", &path, Some(json!({"request_id":"another"}))),
        409,
    )
    .await;
    assert_eq!(get(&router, "/status").await["queue"]["total"], 1);
    let logs = call(
        &router,
        request("read", &format!("{OPERATIONS}?actor_id=oncall"), None),
        200,
    )
    .await;
    assert_eq!(logs["items"].as_array().unwrap().len(), 2);
    for row in logs["items"].as_array().unwrap() {
        assert_eq!(row["action"], "notification.retry");
        assert_eq!(row["target"], "1");
    }
    let filtered = get(
        &router,
        "/incidents?status=open&severity=critical&escalated=false",
    )
    .await;
    assert_eq!(filtered["items"].as_array().unwrap().len(), 2);
    assert_eq!(filtered["items"][1]["recovered_at_ms"], at);
    assert_eq!(
        worker.escalate_security_incidents("lab", 300_001).unwrap(),
        1
    );
    let overdue = get(
        &router,
        "/incidents?severity=critical&escalated=true&limit=1",
    )
    .await;
    assert_eq!(overdue["items"][0]["id"], 1);
    assert_eq!(overdue["items"][0]["escalated_at_ms"], 300001);
    assert!(overdue["next_before_id"].is_null());
}

#[tokio::test]
async fn on_call_assignment_is_audited_replayable_and_independent_of_handling() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    seed(&mut service);
    let router = app(service, true, None);
    let path = format!("{BASE}/incidents/1/assignments");
    let body = json!({"assignee_id":"oncall","expected_revision":0,"request_id":"shift-1"});
    let submit = |actor: &str| request(actor, &path, Some(body.clone()));

    for actor in ["root", "oncall"] {
        assert_eq!(
            call(
                &router,
                request(actor, &format!("{BASE}/on-call"), None),
                200
            )
            .await,
            json!({"items":["oncall","root"]}),
        );
    }
    for actor in ["op", "read", "viewer"] {
        call(
            &router,
            request(actor, &format!("{BASE}/on-call"), None),
            403,
        )
        .await;
        call(&router, submit(actor), 403).await;
    }
    let legacy_db = TestDb::new_async().await.unwrap();
    let legacy = fixture(&legacy_db, false);
    call(&legacy, submit("root"), 403).await;
    call(&router, submit("unknown"), 401).await;
    call(
        &router,
        request(
            "root",
            &path.replace("/lab/", "/other/"),
            Some(body.clone()),
        ),
        404,
    )
    .await;
    for suffix in ["/incident-stats", "/incidents/1/assignments"] {
        call(
            &legacy,
            request("root", &format!("{BASE}{suffix}"), None),
            403,
        )
        .await;
        call(
            &router,
            request("op", &format!("{BASE}{suffix}"), None),
            403,
        )
        .await;
    }
    for target in ["viewer", "read", "op", "absent"] {
        let mut invalid = body.clone();
        invalid["assignee_id"] = json!(target);
        call(&router, request("root", &path, Some(invalid)), 409).await;
    }
    for invalid in [
        json!({"expected_revision":0,"request_id":"no-target"}),
        json!({"assignee_id":"root","actor_id":"op","expected_revision":0,"request_id":"spoof"}),
        json!({"assignee_id":"","expected_revision":0,"request_id":"empty"}),
        json!({"assignee_id":"root","expected_revision":0,"request_id":"bad key"}),
        json!({"assignee_id":"root","expected_revision":-1,"request_id":"bad-revision"}),
        json!(["root", 0, "array"]),
    ] {
        call(&router, request("root", &path, Some(invalid)), 400).await;
    }
    assert_eq!(
        get(&router, "/incidents/1/assignments").await["items"],
        json!([])
    );

    let first = call(&router, submit("root"), 200).await;
    assert_eq!(first["actor_id"], "root");
    assert_eq!(first["assignee_id"], "oncall");
    assert_eq!(first["revision"], 1);
    call(&router, submit("oncall"), 409).await;
    let mine = call(
        &router,
        request(
            "oncall",
            &format!("{BASE}/incidents?assignment=mine&status=open&limit=1"),
            None,
        ),
        200,
    )
    .await;
    assert_eq!(mine["items"][0]["id"], 1);
    assert_eq!(mine["items"][0]["assignee_id"], "oncall");
    assert_eq!(mine["items"][0]["assignment_revision"], 1);
    assert_eq!(mine["items"][0]["revision"], 0);
    assert!(mine["next_before_id"].is_null());
    assert_eq!(
        get(&router, "/incidents?assignment=mine").await["items"],
        json!([])
    );
    let pending = get(&router, "/incidents?assignment=unassigned").await;
    assert_eq!(pending["items"].as_array().unwrap().len(), 1);
    assert_eq!(pending["items"][0]["id"], 2);
    assert_eq!(get(&router, "/incident-stats").await["unassigned"], 1);
    act(&router, "root", &ack(), 200).await;
    let second = call(
        &router,
        request(
            "oncall",
            &path,
            Some(json!({
                "assignee_id":null,"expected_revision":1,"request_id":"release"
            })),
        ),
        200,
    )
    .await;
    assert_eq!(second["revision"], 2);
    assert_eq!(second["assignee_id"], Value::Null);
    let stats = get(&router, "/incident-stats?from_ms=1&to_ms=60001").await;
    assert_eq!(stats["total"], 1);
    assert_eq!(stats["unassigned"], 1);
    assert_eq!(stats["acknowledged"], 1);
    assert_eq!(stats["ack_overdue"], 1);
    assert!(stats["avg_ack_ms"].as_u64().unwrap() > 0);
    assert!(stats["avg_resolution_ms"].is_null());
    act(
        &router,
        "oncall",
        &json!({
            "action":"resolve", "expected_revision":1, "request_id":"done", "note":"复核完成"
        }),
        200,
    )
    .await;
    drop(router);
    let router = app(db.service(), true, None);
    assert_eq!(call(&router, submit("root"), 200).await, first);
    call(
        &router,
        request(
            "oncall",
            &path,
            Some(json!({
                "assignee_id":"root","expected_revision":2,"request_id":"after-close"
            })),
        ),
        409,
    )
    .await;
    assert_eq!(
        get(&router, "/incidents/1/assignments?limit=1").await,
        json!({"items":[second],"next_before_revision":2})
    );
    assert_eq!(
        get(&router, "/incidents/1/assignments?before_revision=2").await,
        json!({"items":[first],"next_before_revision":null})
    );
    let log = call(&router, request("read", OPERATIONS, None), 200).await;
    let row = &log["items"][0];
    assert_eq!(row["action"], "security.assign");
    assert_eq!(row["status_code"], 409);
    assert_eq!(log["items"][1]["target"], "1");
    assert_eq!(log["items"][1]["actor_id"], "root");
    assert_eq!(get(&router, "/incident-stats").await["unassigned"], 1);
}

#[tokio::test]
async fn malformed_duty_filters_are_rejected_and_unknown_incidents_are_hidden() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let router = fixture(&db, true);
    for suffix in [
        "/incidents?assignment=someone",
        "/incidents?assignment=mine&assignment=unassigned",
        "/incident-stats?from_ms=10&to_ms=10",
        "/incident-stats?from_ms=-1",
        "/incident-stats?to_ms=0",
        "/incident-stats?to_ms=9223372036854775808",
        "/incident-stats?actor_id=someone",
        "/incidents/1/assignments?limit=0",
        "/incidents/1/assignments?before_revision=0",
        "/incidents/1/assignments?actor_id=someone",
    ] {
        call(
            &router,
            request("read", &format!("{BASE}{suffix}"), None),
            400,
        )
        .await;
    }
    for body in [
        None,
        Some(json!({"assignee_id":"root","expected_revision":0,"request_id":"missing"})),
    ] {
        call(
            &router,
            request("root", &format!("{BASE}/incidents/999/assignments"), body),
            404,
        )
        .await;
    }
    assert_eq!(
        get(&router, "/incident-stats?from_ms=60002").await,
        json!({"total":0,"open":0,"acknowledged":0,"resolved":0,"unassigned":0,
            "ack_overdue":0,"resolution_overdue":0,"avg_ack_ms":null,"avg_resolution_ms":null})
    );
}

fn rotation() -> Value {
    json!({
        "enabled":true, "starts_at_ms":0, "shift_secs":3600, "members":["oncall","root"],
        "expected_revision":0, "request_id":"weekly-roster"
    })
}

#[tokio::test]
async fn only_managed_administrators_publish_rotations_and_auditors_can_replay_history() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let open = || app(db.service(), true, None);
    let router = open();
    let path = format!("{BASE}/duty-schedule");
    let post = |actor: &str, body| request(actor, &path, Some(body));
    assert_eq!(
        get(&router, "/duty-schedule").await,
        json!({
            "revision":0, "enabled":false, "starts_at_ms":0, "shift_secs":28800, "members":[],
            "current":null, "next":null
        })
    );
    for actor in ["oncall", "op", "read", "viewer"] {
        call(&router, post(actor, json!(null)), 403).await;
    }
    let first = call(&router, post("root", rotation()), 200).await;
    assert_eq!(first["revision"], 1);
    assert_eq!(first["actor_id"], "root");
    assert_eq!(first["request_id"], "weekly-roster");
    assert!(first["recorded_at_ms"].is_u64());
    let current = get(&router, "/duty-schedule").await;
    assert_eq!(current["revision"], 1);
    assert_eq!(current["members"], json!(["oncall", "root"]));
    let start = current["current"]["starts_at_ms"].as_u64().unwrap();
    assert_eq!(start % 3_600_000, 0);
    assert_eq!(current["current"]["ends_at_ms"], start + 3_600_000);
    assert_eq!(current["next"]["starts_at_ms"], start + 3_600_000);
    assert_eq!(current["next"]["ends_at_ms"], start + 7_200_000);
    let index = ((start / 3_600_000) % 2) as usize;
    assert_eq!(
        current["current"]["scheduled_id"],
        current["members"][index]
    );
    assert_eq!(current["current"]["assignee_id"], current["members"][index]);
    assert_eq!(
        current["next"]["scheduled_id"],
        current["members"][1 - index]
    );

    let mut stale = rotation();
    stale["request_id"] = json!("new-key-stale-revision");
    call(&router, post("root", stale), 409).await;
    let mut conflict = rotation();
    conflict["members"] = json!(["root", "oncall"]);
    call(&router, post("root", conflict), 409).await;
    let mut stop = rotation();
    stop["expected_revision"] = json!(1);
    stop["request_id"] = json!("stop");
    stop["enabled"] = json!(false);
    stop["members"] = json!([]);
    let second = call(&router, post("root", stop), 200).await;
    assert_eq!(second["revision"], 2);
    drop(router);
    let router = open();
    assert_eq!(call(&router, post("root", rotation()), 200).await, first);
    let state = get(&router, "/duty-schedule").await;
    assert_eq!(state["revision"], 2);
    assert_eq!(state["enabled"], false);
    assert!(state["current"].is_null());
    assert!(state["next"].is_null());
    assert_eq!(
        get(&router, "/duty-schedule/history?limit=1").await,
        json!({"items":[second],"next_before_revision":2})
    );
    assert_eq!(
        get(&router, "/duty-schedule/history?before_revision=2").await,
        json!({"items":[first],"next_before_revision":null})
    );
    let log = call(&router, request("read", OPERATIONS, None), 200).await;
    let rows = log["items"].as_array().unwrap();
    assert_eq!(rows.len(), 9);
    assert!(rows.iter().all(|r| r["action"] == "security.schedule"));
    assert_eq!(rows[0]["target"], "1");
    assert_eq!(rows[1]["target"], "2");
    assert_eq!(rows[2]["status_code"], 409);
    assert_eq!(rows[2]["target"], Value::Null);
    assert_eq!(rows[8]["actor_id"], "oncall");
    assert_eq!(rows[8]["status_code"], 403);
}

#[tokio::test]
async fn duty_endpoints_reject_invalid_inputs_and_check_permissions_before_access() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let router = fixture(&db, true);
    let legacy_db = TestDb::new_async().await.unwrap();
    let legacy = fixture(&legacy_db, false);
    for (path, body) in [
        ("/duty-schedule", None),
        ("/duty-schedule", Some(rotation())),
        ("/duty-schedule/history", None),
        ("/handovers", None),
        ("/notifications", None),
        ("/notifications/1/read", Some(json!({}))),
    ] {
        let url = format!("{BASE}{path}");
        call(&legacy, request("root", &url, body.clone()), 403).await;
        call(&router, request("op", &url, body.clone()), 403).await;
        call(&router, request("viewer", &url, body.clone()), 403).await;
        call(
            &router,
            request("root", &url.replace("/lab/", "/other/"), body),
            404,
        )
        .await;
    }
    for path in ["/notifications?actor_id=oncall", "/notifications?limit=0"] {
        call(
            &router,
            request("read", &format!("{BASE}{path}"), None),
            403,
        )
        .await;
    }
    call(
        &router,
        request(
            "read",
            &format!("{BASE}/notifications/not-an-id/read"),
            Some(json!(null)),
        ),
        403,
    )
    .await;
    for path in [
        "/duty-schedule?now_ms=1",
        "/duty-schedule/history?before_revision=0",
        "/duty-schedule/history?limit=201",
        "/handovers?before_id=0",
        "/handovers?limit=0",
        "/handovers?before_id=1&before_id=2",
        "/notifications?actor_id=root",
        "/notifications?before_id=0",
        "/notifications?limit=201",
        "/notifications?unread=1",
        "/notifications?unread=true&unread=false",
    ] {
        call(
            &router,
            request("oncall", &format!("{BASE}{path}"), None),
            400,
        )
        .await;
    }
    let path = format!("{BASE}/duty-schedule");
    for (key, value) in [
        ("actor_id", json!("oncall")),
        ("enabled", json!("true")),
        ("members", json!(["root", "root"])),
        ("members", json!([])),
        ("starts_at_ms", json!(-1)),
        ("starts_at_ms", json!(253_402_300_800_000_u64)),
        ("shift_secs", json!(59)),
        ("shift_secs", json!(604801)),
        ("expected_revision", json!(-1)),
        ("request_id", json!("@rotation/1/1")),
    ] {
        let mut invalid = rotation();
        invalid[key] = value;
        call(&router, request("root", &path, Some(invalid)), 400).await;
    }
    let mut invalid = rotation();
    invalid["members"] = json!(["viewer"]);
    call(&router, request("root", &path, Some(invalid)), 409).await;
    call(&router, request("root", &path, Some(json!([]))), 400).await;
    assert_eq!(
        get(&router, "/duty-schedule/history").await["items"],
        json!([])
    );
    let read = format!("{BASE}/notifications/1/read");
    for body in [
        json!({"actor_id":"oncall"}),
        json!({"read_at_ms":1}),
        json!([]),
        json!(null),
    ] {
        call(&router, request("root", &read, Some(body)), 400).await;
    }
    call(
        &router,
        request("root", &format!("{read}?actor_id=oncall"), Some(json!({}))),
        400,
    )
    .await;
    call(&router, request("root", &read, Some(json!({}))), 404).await;
}

#[tokio::test]
async fn handovers_and_private_inbox_are_paginated_and_read_receipts_survive_restart() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    service
        .record_peer_failure(
            None,
            at,
            AuthPolicy {
                alert_threshold: 1,
                ..Default::default()
            },
        )
        .unwrap();
    let router = app(service, true, None);
    let path = format!("{BASE}/incidents/1/assignments");
    let assign = |actor: &str, revision| {
        request(
            "root",
            &path,
            Some(json!({
                "assignee_id":actor,"expected_revision":revision,"request_id":format!("hand-{revision}")
            })),
        )
    };
    let first = call(&router, assign("oncall", 0), 200).await;
    assert_eq!(call(&router, assign("oncall", 0), 200).await, first);
    let second = call(&router, assign("root", 1), 200).await;
    let history = get(&router, "/handovers?limit=1").await;
    let handoff = &history["items"][0];
    assert_eq!(history["items"].as_array().unwrap().len(), 1);
    assert_eq!(history["next_before_id"], handoff["id"]);
    assert_eq!(handoff["incident_id"], 1);
    assert_eq!(handoff["actor_id"], "root");
    assert_eq!(handoff["previous_assignee_id"], "oncall");
    assert_eq!(handoff["assignee_id"], "root");
    assert_eq!(handoff["revision"], 2);
    assert_eq!(handoff["reason"], "manual");
    assert_eq!(handoff["recorded_at_ms"], second["recorded_at_ms"]);
    assert_eq!(handoff["request_id"], second["request_id"]);
    assert_eq!(handoff["schedule_revision"], Value::Null);
    assert_eq!(handoff["shift_start_ms"], Value::Null);
    let page = get(&router, &format!("/handovers?before_id={}", handoff["id"])).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["previous_assignee_id"], Value::Null);
    assert_eq!(page["items"][0]["assignee_id"], "oncall");
    assert_eq!(page["next_before_id"], Value::Null);

    let inbox =
        |actor: &str, suffix: &str| request(actor, &format!("{BASE}/notifications{suffix}"), None);
    let mine = call(&router, inbox("oncall", "?limit=1&unread=true"), 200).await;
    assert_eq!(mine["unread_count"], 2);
    assert_eq!(mine["items"].as_array().unwrap().len(), 1);
    let message = &mine["items"][0];
    assert_eq!(message["incident_id"], 1);
    assert_eq!(message["kind"], "handed_off");
    assert!(message["read_at_ms"].is_null());
    assert_eq!(mine["next_before_id"], message["id"]);
    let next = call(
        &router,
        inbox("oncall", &format!("?before_id={}", message["id"])),
        200,
    )
    .await;
    assert_eq!(next["items"].as_array().unwrap().len(), 1);
    assert_eq!(next["items"][0]["kind"], "assigned");
    assert_eq!(next["unread_count"], 2);
    assert!(next["next_before_id"].is_null());
    let other = call(&router, inbox("root", ""), 200).await;
    assert_eq!(other["unread_count"], 1);
    assert_eq!(other["items"][0]["kind"], "assigned");
    assert_ne!(other["items"][0]["id"], message["id"]);
    let read = |actor: &str| {
        request(
            actor,
            &format!("{BASE}/notifications/{}/read", message["id"]),
            Some(json!({})),
        )
    };
    call(&router, read("root"), 404).await;
    let receipt = call(&router, read("oncall"), 200).await;
    assert_eq!(receipt["id"], message["id"]);
    assert!(receipt["read_at_ms"].as_u64().unwrap() >= message["recorded_at_ms"].as_u64().unwrap());
    drop(router);
    let router = app(db.service(), true, None);
    assert_eq!(call(&router, read("oncall"), 200).await, receipt);
    let unread = call(&router, inbox("oncall", "?unread=true"), 200).await;
    assert_eq!(unread["items"], next["items"]);
    assert_eq!(unread["unread_count"], 1);
    let all = call(&router, inbox("oncall", "?unread=false"), 200).await;
    assert_eq!(all["items"], json!([receipt, next["items"][0]]));
    assert_eq!(all["unread_count"], 1);
    assert_eq!(call(&router, inbox("root", ""), 200).await, other);
    let audit = call(&router, request("read", OPERATIONS, None), 200).await;
    let rows = audit["items"].as_array().unwrap();
    assert_eq!(rows[0]["action"], "security.read");
    assert_eq!(rows[0]["target"], message["id"].to_string());
    assert_eq!(rows[0]["actor_id"], "oncall");
    assert_eq!(rows[2]["status_code"], 404);
    assert_eq!(rows[2]["actor_id"], "root");
    assert_eq!(rows[2]["target"], Value::Null);
}

#[tokio::test]
async fn rotation_and_fallback_are_linked_to_schedule_revisions_and_live_permissions() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let router = app(db.service(), true, None);
    let mut worker = PostgresSiteStoreHandle::connect(&db.config()).unwrap();
    // Advance the maintenance worker on a virtual clock beyond publication
    // without sleeping or relying on how long the HTTP request took.
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 86_400_000;
    let mut change = rotation();
    change["starts_at_ms"] = json!(at);
    change["shift_secs"] = json!(60);
    call(
        &router,
        request("root", &format!("{BASE}/duty-schedule"), Some(change)),
        200,
    )
    .await;
    let planned = get(&router, "/duty-schedule").await;
    assert!(planned["current"].is_null());
    assert_eq!(planned["next"]["scheduled_id"], "oncall");
    assert_eq!(planned["next"]["starts_at_ms"], at);
    worker
        .record_archive_result("lab", at + 1000, false)
        .unwrap();
    worker.rotate_duty("lab", at + 1000).unwrap();
    worker.rotate_duty("lab", at + 1000).unwrap();
    let first = get(&router, "/handovers").await;
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    let assignment = &first["items"][0];
    assert_eq!(assignment["actor_id"], "@rotation");
    assert_eq!(assignment["assignee_id"], "oncall");
    assert_eq!(assignment["reason"], "automatic");
    assert_eq!(assignment["schedule_revision"], 1);
    assert_eq!(assignment["shift_start_ms"], at);
    let mine = || request("oncall", &format!("{BASE}/notifications"), None);
    let inbox = call(&router, mine(), 200).await;
    assert_eq!(inbox["unread_count"], 1);
    let read = format!("{BASE}/notifications/{}/read", inbox["items"][0]["id"]);

    let mut actor = worker.account("lab", "oncall").unwrap().unwrap();
    actor.roles = vec!["auditor".into()];
    actor.revision += 1;
    worker
        .change_account("lab", &actor, "root", 1, "account.roles", at + 1500)
        .unwrap();
    call(&router, mine(), 403).await;
    call(&router, request("oncall", &read, Some(json!({}))), 403).await;
    worker.rotate_duty("lab", at + 2000).unwrap();
    let latest = get(&router, "/handovers").await;
    assert_eq!(latest["items"].as_array().unwrap().len(), 2);
    let fallback = &latest["items"][0];
    assert_eq!(fallback["actor_id"], "@rotation");
    assert_eq!(fallback["previous_assignee_id"], "oncall");
    assert_eq!(fallback["assignee_id"], "root");
    assert_eq!(fallback["reason"], "unavailable");
    assert_eq!(fallback["schedule_revision"], 1);
    assert_eq!(fallback["shift_start_ms"], at);
    let pending = get(&router, "/incidents?status=open").await;
    assert_eq!(pending["items"][0]["assignment_revision"], 2);
    assert_eq!(pending["items"][0]["revision"], 0);
    assert_eq!(pending["items"][0]["assignee_id"], "root");
    assert_eq!(pending["items"][0]["ack_due_at_ms"], at + 301_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_routers_publish_one_rotation_and_return_the_same_first_read_receipt() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let first = fixture(&db, true);
    let second = app(db.service(), true, Some("a"));
    // Distinct site services ensure the database serializes both requests.
    let parallel = |path: &str, body: Value, actor: &str| {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        [&first, &second].map(|router| {
            let router = router.clone();
            let req = request(actor, &format!("{BASE}{path}"), Some(body.clone()));
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                call(&router, req, 200).await
            })
        })
    };
    let mut schedule = rotation();
    schedule["members"] = json!(["oncall"]);
    let [a, b] = parallel("/duty-schedule", schedule, "root");
    let published = a.await.unwrap();
    assert_eq!(published, b.await.unwrap());
    assert_eq!(published["revision"], 1);
    assert_eq!(
        get(&first, "/duty-schedule/history").await["items"],
        json!([published])
    );
    assert_eq!(
        get(&first, "/handovers").await["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let inbox = || request("oncall", &format!("{BASE}/notifications"), None);
    let messages = call(&second, inbox(), 200).await;
    assert_eq!(messages["unread_count"], 2);
    let id = &messages["items"][0]["id"];
    let [a, b] = parallel(&format!("/notifications/{id}/read"), json!({}), "oncall");
    let receipt = a.await.unwrap();
    assert_eq!(receipt, b.await.unwrap());
    assert!(receipt["read_at_ms"].is_u64());
    let after = call(&first, inbox(), 200).await;
    assert_eq!(after["unread_count"], 1);
    assert_eq!(after["items"][0], receipt);
}
