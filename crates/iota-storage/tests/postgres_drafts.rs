//! Environment-gated PostgreSQL draft and approval contract checks.

mod common;

use iota_storage::{ActiveFlowRecord, ApprovalAuditEntry, DraftRecord, PostgresSiteStore};

fn approval(site: &str) -> ApprovalAuditEntry {
    ApprovalAuditEntry {
        site_id: site.to_owned(),
        approval_id: "approval-1".into(),
        action: "approved".into(),
        flow_id: "cooling".into(),
        draft_id: "draft-1".into(),
        base_revision: 0,
        draft_revision: 1,
        flow_revision: 1,
        flow_digest: "sha256:test".into(),
        device_binding: vec!["fan-01".into()],
        simulation_input_set_id: "inputs-1".into(),
        simulation_report_id: "report-1".into(),
        policy_version: "policy-1".into(),
        approver_id: "approver".into(),
        actor_id: "approver".into(),
        occurred_at_ms: 100,
        expires_at_ms: 10_000,
    }
}

#[test]
fn postgres_drafts_keep_revision_conflicts_and_approval_idempotency() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let site = String::from("lab");
    let draft = DraftRecord {
        site_id: site.clone(),
        draft_id: "draft-1".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: r#"{"nodes":[]}"#.into(),
        owner_id: "owner".into(),
        created_at_ms: 10,
        updated_at_ms: 10,
    };
    store.save_draft(&draft).expect("save draft");
    store.save_draft(&draft).expect("idempotent draft replay");
    assert_eq!(
        store
            .load_draft(&site, "draft-1", "owner")
            .expect("load")
            .unwrap(),
        draft
    );
    store
        .save_draft(&DraftRecord {
            draft_json: r#"{ "nodes" : [ ] }"#.into(),
            ..draft.clone()
        })
        .expect("JSONB normalization must preserve idempotency");
    let mut conflicting = draft.clone();
    conflicting.draft_revision = 3;
    assert!(store.save_draft(&conflicting).is_err());

    let approved = approval(&site);
    store.append_approval_audit(&approved).expect("approval");
    store
        .append_approval_audit(&approved)
        .expect("idempotent approval replay");
    assert_eq!(store.list_approval_audit(&site).expect("audit").len(), 1);

    let release = ActiveFlowRecord {
        site_id: site.clone(),
        flow_id: "cooling".into(),
        revision: 1,
        draft_id: "draft-1".into(),
        base_revision: 0,
        flow_digest: "sha256:test".into(),
        approval_id: "approval-1".into(),
        flow_json: r#"{"nodes":[]}"#.into(),
        published_at_ms: 200,
        published_by: "publisher".into(),
    };
    let mut published = approved.clone();
    published.action = "published".into();
    published.actor_id = "publisher".into();
    published.occurred_at_ms = 200;
    store
        .publish_approved_flow(&approved, &release, &published)
        .expect("publish");
    assert_eq!(
        store
            .active_flow(&site, "cooling")
            .expect("active")
            .unwrap(),
        release
    );
    assert!(
        store
            .publish_approved_flow(&approved, &release, &published)
            .is_err()
    );
}
