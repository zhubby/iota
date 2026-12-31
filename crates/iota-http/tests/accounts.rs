//! HTTP contracts for online account changes on a running site.

mod common;
use common::TestDb;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use iota_flow_graph::PointCatalog;
use iota_http::{
    HealthState, HttpConfigError, Role, UserDirectory, router_with_users, shared_service,
};
use iota_site_service::SiteService;
use serde_json::{Value, json};
use tower::ServiceExt;

const ROOT: &str = "test-bootstrap-admin";
const USER: &str = "test-bootstrap-viewer";
const ACCOUNTS: &str = "/api/v1/sites/lab/accounts";
const ME: &str = "/api/v1/sites/lab/me";
const AUDIT: &str = "/api/v1/sites/lab/audit/operations";
const ACTIONS: &str = "/api/v1/sites/lab/linux-agent/alerts/actions";

fn router(service: SiteService, managed: bool) -> Router {
    let users = UserDirectory::new(
        "lab",
        vec![
            ("root".into(), ROOT.into(), vec![Role::Admin]),
            ("sam".into(), USER.into(), vec![Role::Viewer]),
        ],
    )
    .unwrap();
    router_with_users(
        shared_service(service),
        if managed { users.managed() } else { users },
        HealthState::new(),
        PointCatalog::new(),
        false,
    )
    .unwrap()
}

fn assert_no_plaintext_tokens(db: &TestDb, secrets: &[&str]) {
    db.run(|client| {
        for table in [
            "account_revisions",
            "account_token_deadlines",
            "http_sessions",
            "http_auth_history",
            "http_auth_limits",
            "operation_audit",
            "operation_results",
        ] {
            for row in client
                .query(&format!("SELECT row_to_json(t)::text FROM {table} t"), &[])
                .unwrap()
            {
                let record = row.get::<_, String>(0);
                for secret in secrets {
                    assert!(!record.contains(secret), "plaintext credential in {table}");
                }
            }
        }
    });
}

fn app(db: &TestDb) -> Router {
    router(db.service(), true)
}

fn request(token: &str, path: &str, payload: Option<Value>) -> Request<Body> {
    let req = Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("x-actor-id", "root")
        .header("x-role", "admin");
    match payload {
        Some(data) => req
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from(data.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap()
}

async fn call(app: &Router, req: Request<Body>, status: u16) -> Value {
    let path = req.uri().path().to_owned();
    let write = req.method() == "POST" && path.starts_with("/api/v1/sites/lab/");
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status().as_u16(), status, "{path}");
    assert_eq!(
        response.headers().contains_key("x-iota-operation-id"),
        write && status != 401
    );
    if status == 200 {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(!text.contains(ROOT) && !text.contains(USER) && !text.contains("token_hash"));
    let data: Value = serde_json::from_slice(&bytes).unwrap();
    if status != 200 {
        let code = match status {
            400 => "bad_request",
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
            409 => "conflict",
            _ => unreachable!(),
        };
        assert_eq!(data["error"]["code"], code);
        assert!(data["error"]["message"].is_string());
        assert!(data.get("token").is_none());
    }
    data
}

async fn get(app: &Router, token: &str, path: &str, status: u16) -> Value {
    call(app, request(token, path, None), status).await
}

async fn manage(app: &Router, suffix: &str, payload: Value, status: u16) -> Value {
    let path = format!("{ACCOUNTS}{suffix}");
    call(app, request(ROOT, &path, Some(payload)), status).await
}

fn revision(n: u64) -> Value {
    json!({"expected_revision": n})
}

#[tokio::test]
async fn role_changes_apply_to_the_same_token_and_preserve_audit_history() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let mut service = db.service();
    service
        .record_linux_agent_status("host", "disk_low", 100)
        .unwrap();
    let app = router(service, true);
    let admin = get(&app, ROOT, ME, 200).await;
    assert_eq!(admin["permissions"]["account_manage"], true);
    let me = get(&app, USER, ME, 200).await;
    assert_eq!(me["account_revision"], 1);
    assert_eq!(me["permissions"]["account_manage"], false);
    let ack = || {
        request(
            USER,
            ACTIONS,
            Some(json!({
                "agent_id": "host", "code": "disk_low", "occurred_at_ms": 100,
                "action": "acknowledge", "expected_revision": 0, "request_id": "handoff",
                "note": "private note"
            })),
        )
    };
    call(&app, ack(), 403).await;
    let grants = json!({"expected_revision": 1, "roles": ["operator", "auditor"]});
    let update = manage(&app, "/sam/roles", grants, 200).await;
    assert!(update.get("token").is_none());
    assert_eq!(update["account"]["revision"], 2);
    let me = get(&app, USER, ME, 200).await;
    assert_eq!(me["account_revision"], 2);
    assert_eq!(me["permissions"]["alert_handle"], true);
    assert_eq!(me["permissions"]["audit_read"], true);
    get(&app, USER, AUDIT, 200).await;
    get(&app, USER, ACCOUNTS, 403).await;
    assert_eq!(call(&app, ack(), 200).await["actor_id"], "sam");
    let remove = json!({"expected_revision": 2, "roles": ["viewer"]});
    manage(&app, "/sam/roles", remove, 200).await;
    call(&app, ack(), 403).await;
    get(&app, USER, AUDIT, 403).await;
    let page = get(&app, ROOT, &format!("{AUDIT}?actor_id=sam"), 200).await;
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    for (row, status, roles) in [
        (&items[0], 403, json!(["viewer"])),
        (&items[1], 200, json!(["operator", "auditor"])),
        (&items[2], 403, json!(["viewer"])),
    ] {
        assert_eq!(row["actor_id"], "sam");
        assert_eq!(row["roles"], roles);
        assert_eq!(row["status_code"], status);
    }
    let page = get(&app, ROOT, &format!("{AUDIT}?actor_id=root"), 200).await;
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    for row in items {
        assert_eq!(row["action"], "account.roles");
        assert_eq!(row["target"], "sam");
    }
}

#[tokio::test]
async fn management_grants_require_the_admin_role_and_end_on_demotion() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    let promote = json!({"expected_revision":1, "roles":["admin"]});
    manage(&app, "/sam/roles", promote, 200).await;
    get(&app, USER, ACCOUNTS, 200).await;
    let create = json!({"actor_id":"junior","roles":["viewer"]});
    call(&app, request(USER, ACCOUNTS, Some(create)), 200).await;
    let demote = json!({"expected_revision":2,
        "roles":["viewer","operator","editor","approver","publisher","auditor"]
    });
    manage(&app, "/sam/roles", demote, 200).await;
    let me = get(&app, USER, ME, 200).await;
    assert_eq!(me["permissions"]["account_manage"], false);
    assert_eq!(me["permissions"]["publish"], true);
    get(&app, USER, ACCOUNTS, 403).await;
    let path = format!("{ACCOUNTS}/junior/issue");
    call(&app, request(USER, &path, Some(revision(1))), 403).await;
    let page = get(&app, USER, &format!("{AUDIT}?actor_id=sam"), 200).await;
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["roles"], me["roles"]);
    assert_eq!(items[0]["status_code"], 403);
    assert_eq!(items[1]["roles"], json!(["admin"]));
    assert_eq!(items[1]["target"], "junior");
}

#[tokio::test]
async fn issuance_rotation_revocation_and_reactivation_never_reveal_old_secrets() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    let create = json!({"actor_id": "on-call", "roles": ["viewer"]});
    let created = manage(&app, "", create.clone(), 200).await;
    let end = created["account"]["token_expires_at_ms"].as_u64().unwrap();
    assert!(end > 0);
    assert_eq!(
        created["account"],
        json!({
            "actor_id":"on-call", "roles":["viewer"], "enabled":true, "has_token":true, "revision":1,"token_expires_at_ms":end
        })
    );
    let first = created["token"].as_str().unwrap();
    assert_eq!(get(&app, first, ME, 200).await["actor_id"], "on-call");
    manage(&app, "", create.clone(), 409).await;
    let rotated = manage(&app, "/on-call/issue", revision(1), 200).await;
    let second = rotated["token"].as_str().unwrap();
    get(&app, first, ME, 401).await;
    get(&app, second, ME, 200).await;
    let revoked = manage(&app, "/on-call/revoke", revision(2), 200).await;
    assert!(revoked.get("token").is_none());
    assert_eq!(revoked["account"]["enabled"], true);
    assert_eq!(revoked["account"]["has_token"], false);
    get(&app, second, ME, 401).await;
    call(&app, request(second, ACTIONS, Some(json!({}))), 401).await;
    let replacement = manage(&app, "/on-call/issue", revision(3), 200).await;
    let third = replacement["token"].as_str().unwrap();
    get(&app, third, ME, 200).await;
    let disabled = manage(&app, "/on-call/disable", revision(4), 200).await;
    assert!(disabled.get("token").is_none());
    assert_eq!(disabled["account"]["enabled"], false);
    assert_eq!(disabled["account"]["has_token"], false);
    get(&app, third, ME, 401).await;
    manage(&app, "", create, 409).await;
    manage(&app, "/on-call/issue", revision(5), 409).await;
    let enabled = manage(&app, "/on-call/enable", revision(5), 200).await;
    let fourth = enabled["token"].as_str().unwrap();
    assert_eq!(get(&app, fourth, ME, 200).await["account_revision"], 6);
    for token in [first, second, third] {
        get(&app, token, ME, 401).await;
    }
    let list = get(&app, ROOT, ACCOUNTS, 200).await;
    let audit = get(&app, ROOT, AUDIT, 200).await;
    for token in [first, second, third, fourth] {
        assert!(!list.to_string().contains(token));
        assert!(!audit.to_string().contains(token));
    }
    assert!(
        list["items"]
            .as_array()
            .unwrap()
            .contains(&enabled["account"])
    );
    let items = audit["items"].as_array().unwrap();
    assert_eq!(items.len(), 9);
    let mut successes = Vec::new();
    for row in items.iter().rev() {
        assert_eq!(row["actor_id"], "root");
        assert_eq!(row["roles"], json!(["admin"]));
        if row["status_code"] == 200 {
            assert_eq!(row["target"], "on-call");
            successes.push(row["action"].as_str().unwrap());
        } else {
            assert_eq!(row["status_code"], 409);
            assert!(row["target"].is_null());
        }
    }
    assert_eq!(
        successes,
        [
            "account.create",
            "account.issue",
            "account.revoke",
            "account.issue",
            "account.disable",
            "account.enable"
        ]
    );
}

#[tokio::test]
async fn only_managed_site_admins_can_manage_other_accounts() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    let remote = ACCOUNTS.replace("/lab/", "/other/");
    let create = json!({"actor_id":"new", "roles":["admin"]});
    get(&app, ROOT, &remote, 404).await;
    call(&app, request(ROOT, &remote, Some(create.clone())), 404).await;
    let mut duplicate = request(ROOT, ACCOUNTS, Some(create.clone()));
    duplicate
        .headers_mut()
        .append("authorization", format!("Bearer {USER}").parse().unwrap());
    call(&app, duplicate, 401).await;
    assert_eq!(get(&app, ROOT, AUDIT, 200).await["items"], json!([]));

    let grants = json!({"expected_revision":1, "roles":["viewer"]});
    get(&app, USER, ACCOUNTS, 403).await;
    call(&app, request(USER, ACCOUNTS, Some(create.clone())), 403).await;
    for action in ["roles", "disable", "issue", "revoke", "enable"] {
        let path = format!("/root/{action}");
        let payload = if action == "roles" {
            grants.clone()
        } else {
            revision(1)
        };
        call(
            &app,
            request(USER, &format!("{ACCOUNTS}{path}"), Some(json!({}))),
            403,
        )
        .await;
        manage(&app, &path, payload, 409).await;
    }
    let accounts = get(&app, ROOT, ACCOUNTS, 200).await;
    assert_eq!(accounts["items"].as_array().unwrap().len(), 2);
    assert_eq!(get(&app, ROOT, ME, 200).await["account_revision"], 1);
    let static_db = TestDb::new_async().await.unwrap();
    let static_app = router(static_db.service(), false);
    let me = get(&static_app, ROOT, ME, 200).await;
    assert!(me.get("account_revision").is_none());
    assert!(me["permissions"].get("account_manage").is_none());
    get(&static_app, ROOT, ACCOUNTS, 403).await;
    manage(&static_app, "", create, 403).await;
}

#[tokio::test]
async fn invalid_inputs_missing_accounts_and_stale_revisions_preserve_existing_grants() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    let original = get(&app, ROOT, ACCOUNTS, 200).await;
    for roles in [
        json!([]),
        json!(["viewer", "viewer"]),
        json!(["unknown"]),
        json!([{"admin":null}]),
    ] {
        manage(&app, "", json!({"actor_id":"new", "roles":roles}), 400).await;
        manage(
            &app,
            "/sam/roles",
            json!({"expected_revision":1, "roles":roles}),
            400,
        )
        .await;
    }
    manage(&app, "/sam/roles", json!([1, ["admin"]]), 400).await;
    let mut duplicate = request(ROOT, &format!("{ACCOUNTS}/sam/roles"), Some(json!({})));
    *duplicate.body_mut() =
        Body::from(r#"{"expected_revision":1,"roles":["viewer"],"roles":["admin"]}"#);
    call(&app, duplicate, 400).await;
    for create in [
        json!(["new", ["admin"]]),
        json!({"actor_id":"bad/id","roles":["viewer"]}),
        json!({"actor_id":"", "roles":["viewer"]}),
        json!({"actor_id":"new","roles":["admin"],"token":"client-secret"}),
        json!({"actor_id":"new","roles":["admin"],"enabled":false}),
    ] {
        manage(&app, "", create, 400).await;
    }
    for body in [
        json!([1]),
        json!({}),
        json!({"expected_revision":-1}),
        json!({"expected_revision":1, "actor_id":"root"}),
    ] {
        manage(&app, "/sam/issue", body, 400).await;
    }
    manage(&app, "/absent/revoke", revision(1), 404).await;
    manage(&app, "/sam/disable", revision(2), 409).await;
    assert_eq!(get(&app, ROOT, ACCOUNTS, 200).await, original);
    assert_eq!(get(&app, USER, ME, 200).await["roles"], json!(["viewer"]));
    let audit = get(&app, ROOT, AUDIT, 200).await;
    assert!(!audit.to_string().contains("client-secret"));
}

#[tokio::test]
async fn restarting_with_the_original_bootstrap_does_not_resurrect_revoked_tokens() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let open = || router(db.service(), true);
    let legacy = router(db.service(), false);
    get(&legacy, ROOT, ME, 200).await;
    let app = open();
    manage(&app, "/sam/revoke", revision(1), 200).await;
    let create = json!({"actor_id":"backup","roles":["admin"]});
    let new = manage(&app, "", create, 200).await;
    let backup = new["token"].as_str().unwrap();
    let disable = request(
        backup,
        &format!("{ACCOUNTS}/root/disable"),
        Some(revision(1)),
    );
    call(&app, disable, 200).await;
    get(&app, ROOT, ME, 401).await;
    get(&legacy, ROOT, ME, 401).await;
    drop(legacy);
    drop(app);

    // Losing the management flag on restart must not re-enable the original token.
    let stale = db.service();
    assert!(matches!(
        iota_http::router(stale, ROOT),
        Err(HttpConfigError::ManagedRequired)
    ));

    let app = open();
    get(&app, ROOT, ME, 401).await;
    get(&app, USER, ME, 401).await;
    let list = get(&app, backup, ACCOUNTS, 200).await;
    let rows = list["items"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (id, enabled) in [("root", false), ("sam", true)] {
        let row = rows.iter().find(|r| r["actor_id"] == id).unwrap();
        assert_eq!(row["enabled"], enabled);
        assert_eq!(row["has_token"], false);
        assert_eq!(row["revision"], 2);
    }
    let audit = get(&app, backup, AUDIT, 200).await;
    assert_eq!(audit["items"][0]["actor_id"], "backup");
    assert_eq!(audit["items"][0]["target"], "root");
    drop(app);
    assert_no_plaintext_tokens(&db, &[ROOT, USER, backup]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_issue_requests_only_return_one_valid_token_for_one_revision() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    let issue = || {
        let req = request(ROOT, &format!("{ACCOUNTS}/sam/issue"), Some(revision(1)));
        let app = app.clone();
        tokio::spawn(async move { app.oneshot(req).await.unwrap() })
    };
    let (a, b) = tokio::join!(issue(), issue());
    let (a, b) = (a.unwrap(), b.unwrap());
    let (ok, conflict) = if a.status().is_success() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(ok.status().as_u16(), 200);
    assert_eq!(conflict.status().as_u16(), 409);
    assert_ne!(
        ok.headers()["x-iota-operation-id"],
        conflict.headers()["x-iota-operation-id"]
    );
    let result: Value =
        serde_json::from_slice(&to_bytes(ok.into_body(), 4096).await.unwrap()).unwrap();
    let rejected: Value =
        serde_json::from_slice(&to_bytes(conflict.into_body(), 4096).await.unwrap()).unwrap();
    assert!(rejected.get("token").is_none());
    let token = result["token"].as_str().unwrap();
    assert_eq!(get(&app, token, ME, 200).await["account_revision"], 2);
    get(&app, USER, ME, 401).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_or_demotion_during_body_upload_prevents_alert_commit() {
    use iota_storage::HealthAlertCursor;
    use std::{
        io::{Read, Write},
        net::TcpStream,
        time::Duration,
    };
    for (action, expected) in [
        ("roles", 403),
        ("revoke", 401),
        ("disable", 401),
        ("issue", 401),
        ("session", 401),
    ] {
        let Some(db) = TestDb::new_async().await else {
            return;
        };
        let mut service = db.service();
        service
            .record_linux_agent_status("host", "disk_low", 100)
            .unwrap();
        let shared = shared_service(service);
        let users = UserDirectory::new(
            "lab",
            vec![
                ("root".into(), ROOT.into(), vec![Role::Admin]),
                ("sam".into(), USER.into(), vec![Role::Operator]),
            ],
        )
        .unwrap()
        .managed();
        let app = router_with_users(
            shared.clone(),
            users,
            HealthState::new(),
            PointCatalog::new(),
            false,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut upload = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        upload
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(iota_http::serve_with_shutdown(
            listener,
            app.clone(),
            async move {
                stopped.await.unwrap();
            },
        ));
        let body = json!({
            "agent_id":"host", "code":"disk_low", "occurred_at_ms":100,
            "action":"acknowledge", "expected_revision":0, "request_id":"slow",
            "note":"checked disk"
        })
        .to_string();
        let issued = if action == "session" {
            Some(exchange(&app, USER).await)
        } else {
            None
        };
        let bearer = issued
            .as_ref()
            .map_or(USER, |value| value["token"].as_str().unwrap());
        write!(upload, "POST {ACTIONS} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
        let attempts = || {
            shared
                .lock()
                .unwrap()
                .operations(Some("sam"), None, 1)
                .unwrap()
                .items
                .into_iter()
                .filter(|item| item.start.action == "alert.handle")
                .collect::<Vec<_>>()
        };
        // Wait for the committed operation start, never assume timing of the socket reads.
        tokio::time::timeout(Duration::from_secs(5), async {
            while attempts().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let attempt = attempts().pop().unwrap();
        assert_eq!(attempt.status_code, None);
        let mut edit = revision(1);
        if action == "roles" {
            edit["roles"] = json!(["viewer"]);
        }
        if let Some(value) = issued {
            revoke(&app, ROOT, &value, 200).await;
        } else {
            manage(&app, &format!("/sam/{action}"), edit, 200).await;
        }
        upload.write_all(body.as_bytes()).unwrap();
        let mut response = String::new();
        upload.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected} ")),
            "{action}"
        );
        assert!(
            response
                .to_ascii_lowercase()
                .contains(&format!("x-iota-operation-id: {}\r\n", attempt.id))
        );
        let finished = attempts().pop().unwrap();
        assert_eq!(finished.status_code, Some(expected));
        assert_eq!(finished.target, None);
        let key = HealthAlertCursor {
            agent_id: "host".into(),
            code: "disk_low".into(),
            occurred_at_ms: 100,
        };
        assert!(
            shared
                .lock()
                .unwrap()
                .linux_agent_alert_audit(key, None, 5)
                .unwrap()
                .items
                .is_empty()
        );
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn binding_managed_users_closes_existing_static_access_and_blocks_downgrades() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let service = shared_service(db.service());
    let bind = |users| {
        router_with_users(
            service.clone(),
            users,
            HealthState::new(),
            PointCatalog::new(),
            false,
        )
    };
    let seed = |site: &str| {
        UserDirectory::new(site, vec![("root".into(), ROOT.into(), vec![Role::Admin])]).unwrap()
    };
    let old = bind(seed("lab")).unwrap();
    assert!(bind(seed("other").managed()).is_err());
    assert!(bind(UserDirectory::restore_managed("lab")).is_err());
    get(&old, ROOT, ME, 200).await;
    let managed = bind(seed("lab").managed()).unwrap();
    get(&old, ROOT, ME, 401).await;
    get(&managed, ROOT, ACCOUNTS, 200).await;
    assert!(bind(seed("lab")).is_err());
    assert!(
        iota_http::router_with_shared_service(service.clone(), USER, HealthState::new()).is_err()
    );
}

const SESSIONS: &str = "/api/v1/sites/lab/sessions";
const AUTH_ALERTS: &str = "/api/v1/sites/lab/auth/alerts";

async fn exchange(app: &Router, token: &str) -> Value {
    call(app, request(token, SESSIONS, Some(json!({}))), 200).await
}

async fn revoke(app: &Router, token: &str, issued: &Value, status: u16) {
    let path = format!("{SESSIONS}/{}/revoke", issued["session"]["id"]);
    let result = call(app, request(token, &path, Some(json!({}))), status).await;
    if status == 200 {
        assert_eq!(result, json!({"revoked":true}));
    }
}

#[tokio::test]
async fn session_scope_live_grants_and_single_logout_survive_restart() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let open = || router(db.service(), true);
    let app = open();
    let parent = get(&app, USER, ME, 200).await;
    assert!(parent["session_id"].is_null() && parent["session_expires_at_ms"].is_null());
    let admin = exchange(&app, ROOT).await;
    let first = exchange(&app, USER).await;
    let second = exchange(&app, USER).await;
    let one = first["token"].as_str().unwrap();
    let two = second["token"].as_str().unwrap();
    let info = &first["session"];
    assert_eq!(one.len(), 64);
    assert!(one != two && one != USER);
    assert_eq!(info["actor_id"], "sam");
    assert_eq!(
        info["expires_at_ms"].as_u64().unwrap() - info["created_at_ms"].as_u64().unwrap(),
        28_800_000
    );
    let me = get(&app, one, ME, 200).await;
    assert_eq!(me["token_expires_at_ms"], parent["token_expires_at_ms"]);
    assert_eq!(me["session_id"], info["id"]);
    assert_eq!(me["session_expires_at_ms"], info["expires_at_ms"]);
    let own = get(&app, one, SESSIONS, 200).await;
    assert_eq!(own["items"], json!([second["session"], info]));
    assert_eq!(
        get(&app, ROOT, SESSIONS, 200).await["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    get(&app, one, &SESSIONS.replace("lab", "other"), 404).await;
    revoke(&app, one, &admin, 404).await;
    get(&app, one, AUDIT, 403).await;
    manage(
        &app,
        "/sam/roles",
        json!({"expected_revision":1,"roles":["auditor"]}),
        200,
    )
    .await;
    get(&app, one, AUDIT, 200).await;
    assert_eq!(
        get(&app, two, ME, 200).await["token_expires_at_ms"],
        parent["token_expires_at_ms"]
    );
    revoke(&app, two, &first, 200).await;
    revoke(&app, two, &first, 404).await;
    get(&app, one, ME, 401).await;
    get(&app, two, ME, 200).await;
    drop(app);
    let app = open();
    get(&app, one, ME, 401).await;
    get(&app, two, ME, 200).await;
    get(&app, USER, ME, 200).await;
    manage(&app, "/sam/issue", revision(2), 200).await;
    get(&app, two, ME, 401).await;
    get(&app, USER, ME, 401).await;
    let root_session = admin["token"].as_str().unwrap();
    revoke(&app, root_session, &admin, 200).await;
    get(&app, root_session, ME, 401).await;
    assert_eq!(get(&app, ROOT, SESSIONS, 200).await["items"], json!([]));
    let audit = get(&app, ROOT, AUDIT, 200).await;
    let events = audit["items"].as_array().unwrap();
    let session_target = info["id"].to_string();
    assert!(events.iter().any(|r| r["action"] == "session.revoke"
        && r["actor_id"] == "sam"
        && r["target"] == session_target));
    assert!(
        events
            .iter()
            .any(|r| r["action"] == "session.create" && r["target"] == session_target)
    );
    drop(app);
    assert_no_plaintext_tokens(&db, &[one, two, root_session]);
    for secret in [one, two, root_session] {
        assert!(!audit.to_string().contains(secret) && !own.to_string().contains(secret));
    }
}

#[tokio::test]
async fn only_managed_primary_tokens_can_exchange_and_clients_cannot_set_expiry() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let legacy_db = TestDb::new_async().await.unwrap();
    let legacy = router(legacy_db.service(), false);
    get(&legacy, ROOT, SESSIONS, 403).await;
    get(&legacy, ROOT, AUTH_ALERTS, 403).await;
    call(&legacy, request(ROOT, SESSIONS, Some(json!({}))), 403).await;
    let app = app(&db);
    for payload in [
        json!([]),
        json!({"actor_id":"root"}),
        json!({"expires_at_ms":1}),
    ] {
        call(&app, request(USER, SESSIONS, Some(payload)), 400).await;
    }
    let issued = exchange(&app, ROOT).await;
    let session = issued["token"].as_str().unwrap();
    call(&app, request(session, SESSIONS, Some(json!({}))), 403).await;
    for id in ["0", "-1", "not-an-id", "9223372036854775808"] {
        call(
            &app,
            request(session, &format!("{SESSIONS}/{id}/revoke"), Some(json!({}))),
            400,
        )
        .await;
    }
    get(&app, session, ME, 200).await;
}

#[tokio::test]
async fn failed_logins_are_aggregated_for_auditors_without_untrusted_input() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    let wrong = "bad-credential-for-auth-test";
    get(&app, wrong, &ME.replace("lab", "other"), 404).await;
    get(&app, USER, AUTH_ALERTS, 403).await;
    for _ in 0..4 {
        get(&app, wrong, ME, 401).await;
    }
    assert_eq!(get(&app, ROOT, AUTH_ALERTS, 200).await["items"], json!([]));
    let req = Request::builder().uri(ME).body(Body::empty()).unwrap();
    call(&app, req, 401).await;
    let alerts = get(&app, ROOT, AUTH_ALERTS, 200).await;
    assert_eq!(alerts["items"].as_array().unwrap().len(), 1);
    let window = &alerts["items"][0];
    assert_eq!(window["sources"], json!([]));
    assert_eq!(window["other_failures"], 5);
    assert_eq!(window["window_secs"], 60);
    assert_eq!(window["alert_threshold"], 5);
    assert_eq!(window["failures"], 5);
    assert!(window["first_at_ms"].as_u64().unwrap() <= window["last_at_ms"].as_u64().unwrap());
    assert!(!alerts.to_string().contains(wrong));
    assert_eq!(get(&app, ROOT, AUDIT, 200).await["items"], json!([]));
    manage(
        &app,
        "/sam/roles",
        json!({"expected_revision":1,"roles":["auditor"]}),
        200,
    )
    .await;
    assert_eq!(get(&app, USER, AUTH_ALERTS, 200).await, alerts);
}

#[tokio::test]
async fn primary_expiry_caps_sessions_and_restart_never_renews_them() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let users = UserDirectory::new("lab", vec![("root".into(), ROOT.into(), vec![Role::Admin])])
        .unwrap()
        .managed()
        .with_lifetimes(1, 60)
        .unwrap();
    let app = router_with_users(
        shared_service(db.service()),
        users,
        HealthState::new(),
        PointCatalog::new(),
        false,
    )
    .unwrap();
    let parent = get(&app, ROOT, ME, 200).await;
    let issued = exchange(&app, ROOT).await;
    let session = issued["token"].as_str().unwrap();
    assert_eq!(
        parent["token_expires_at_ms"],
        issued["session"]["expires_at_ms"]
    );
    get(&app, session, ME, 200).await;
    drop(app);
    tokio::time::sleep(std::time::Duration::from_millis(1010)).await;
    let app = router(db.service(), true);
    for token in [ROOT, session] {
        get(&app, token, ME, 401).await;
        call(&app, request(token, SESSIONS, Some(json!({}))), 401).await;
    }
}

fn peer_request(token: &str, path: &str, address: &str) -> Request<Body> {
    let mut req = request(token, path, None);
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        address.parse::<std::net::SocketAddr>().unwrap(),
    ));
    req.headers_mut()
        .insert("forwarded", "for=192.0.2.123".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-for", "192.0.2.124".parse().unwrap());
    req
}

#[tokio::test]
async fn source_limit_precedes_authentication_survives_restart_and_isolates_peers() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let open = || {
        let users =
            UserDirectory::new("lab", vec![("root".into(), ROOT.into(), vec![Role::Admin])])
                .unwrap()
                .managed()
                .with_auth_policy(iota_http::AuthPolicy {
                    window_secs: 120,
                    alert_threshold: 3,
                    source_limit: 2,
                })
                .unwrap();
        router_with_users(
            shared_service(db.service()),
            users,
            HealthState::new(),
            PointCatalog::new(),
            false,
        )
        .unwrap()
    };
    let app = open();
    let a = "192.0.2.8:4000";
    let b = "[2001:db8::1]:4000";
    // Bad site paths never check a bearer, whether it would authenticate or fail.
    for token in [ROOT, "invalid"] {
        call(
            &app,
            peer_request(token, &ME.replace("lab", "remote"), a),
            404,
        )
        .await;
    }
    call(&app, peer_request("invalid", ME, a), 401).await;
    call(&app, peer_request(ROOT, ME, a), 200).await;
    call(&app, peer_request("invalid", ME, b), 401).await;
    call(
        &app,
        peer_request("invalid", ME, "[::ffff:192.0.2.8]:6000"),
        401,
    )
    .await;
    drop(app);
    let app = open();
    for token in ["invalid", ROOT] {
        let mut req = peer_request(token, SESSIONS, "192.0.2.8:7777");
        *req.method_mut() = axum::http::Method::POST;
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), 429);
        let delay = resp.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!((1..=120).contains(&delay));
        assert_eq!(resp.headers()["cache-control"], "no-store");
        assert!(!resp.headers().contains_key("x-iota-operation-id"));
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "rate_limited");
        assert!(!body.to_string().contains(token));
    }
    let alerts = call(&app, peer_request(ROOT, AUTH_ALERTS, b), 200).await;
    assert_eq!(
        alerts["policy"],
        json!({"window_secs":120,"source_limit":2,"alert_threshold":3,
        "token_ttl_secs":2592000,"session_ttl_secs":28800})
    );
    assert_eq!(alerts["items"][0]["failures"], 3);
    assert_eq!(alerts["items"][0]["other_failures"], 0);
    assert_eq!(
        alerts["items"][0]["sources"],
        json!([
        {"source":"192.0.2.8","failures":2},{"source":"2001:db8::1","failures":1}])
    );
    assert_eq!(
        call(&app, peer_request(ROOT, AUDIT, b), 200).await["items"],
        json!([])
    );
    let health = app
        .clone()
        .oneshot(peer_request("invalid", "/healthz", a))
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_unauthorized_requests_share_one_budget_without_extending_it() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let app = app(&db);
    let mut pending = Vec::new();
    for _ in 0..16 {
        pending.push(tokio::spawn(app.clone().oneshot(peer_request(
            "invalid",
            ME,
            "192.0.2.4:1234",
        ))));
    }
    let mut unauthorized = 0;
    for handle in pending {
        match handle.await.unwrap().unwrap().status().as_u16() {
            401 => unauthorized += 1,
            429 => (),
            status => panic!("unexpected status {status}"),
        }
    }
    assert_eq!(unauthorized, 10);
    let alerts = get(&app, ROOT, AUTH_ALERTS, 200).await;
    assert_eq!(alerts["items"][0]["failures"], 10);
    assert_eq!(alerts["items"][0]["sources"][0]["failures"], 10);
}
