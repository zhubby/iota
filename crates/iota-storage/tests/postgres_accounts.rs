//! Environment-gated PostgreSQL account and session contract checks.

mod common;

use iota_storage::{AccountRecord, PostgresSiteStore};

#[test]
fn postgres_accounts_and_sessions_preserve_revision_and_token_boundaries() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let site = String::from("lab");
    let token = [7_u8; 32];
    let session_token = [8_u8; 32];
    let admin = AccountRecord {
        actor_id: "admin".into(),
        roles: vec!["admin".into()],
        enabled: true,
        token_hash: Some(token),
        token_expires_at_ms: Some(100_000),
        revision: 1,
    };
    store
        .initialize_accounts(&site, std::slice::from_ref(&admin))
        .expect("initial account import");
    assert!(store.has_accounts(&site).expect("account existence"));
    let accounts = store.accounts(&site).expect("accounts");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].actor_id, admin.actor_id);
    assert_eq!(accounts[0].roles, admin.roles);
    assert_eq!(accounts[0].token_hash, admin.token_hash);
    let looked_up = store
        .account_by_token(&site, &token)
        .expect("token lookup")
        .expect("account");
    assert_eq!(looked_up.actor_id, "admin");
    let session = store
        .create_session(&site, "admin", &token, &session_token, 1_000, 10_000)
        .expect("create session");
    assert_eq!(session.actor_id, "admin");
    assert_eq!(
        store
            .session_by_token(&site, &session_token, 1_001)
            .expect("session lookup")
            .expect("active session")
            .0,
        session
    );
    assert_eq!(
        store
            .sessions(&site, Some("admin"), 1_001)
            .expect("sessions")
            .len(),
        1
    );
    assert!(
        store
            .revoke_session(&site, session.id, Some("admin"), 1_002)
            .expect("revoke session")
    );
    assert!(
        store
            .session_by_token(&site, &session_token, 1_003)
            .expect("revoked session lookup")
            .is_none()
    );
}
