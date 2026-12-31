//! PostgreSQL event adapter contract tests.

#[path = "postgres/accounts.rs"]
mod accounts;
#[path = "postgres/alert_audit.rs"]
mod alert_audit;
#[path = "postgres/dead_letters.rs"]
mod dead_letters;
#[path = "postgres/operations.rs"]
mod operations;
#[path = "postgres/security.rs"]
mod security;
#[path = "postgres/security_ops.rs"]
mod security_ops;

mod common;
#[path = "common/faults.rs"]
mod faults;
use iota_site::{PersistedSite, SiteError, SiteHub};
use iota_storage::{
    ActiveFlowRecord, ApprovalAuditEntry, FlowCursor, FlowRunPathEntry, FlowRunRecord,
    FlowRunState, PostgresSiteStore, SiteHealthAlert,
};
use std::{
    sync::{Arc, Barrier},
    thread,
};

const MANIFEST: &str = r#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;

fn manifest_topic() -> &'static str {
    "iota/v1/lab/fan-01/manifest"
}

fn availability_topic() -> &'static str {
    "iota/v1/lab/fan-01/availability"
}

fn report_topic() -> &'static str {
    "iota/v1/lab/fan-01/report"
}

fn command_topic() -> &'static str {
    "iota/v1/lab/fan-01/command"
}

#[test]
fn host_health_alerts_are_durable_and_idempotent() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let alert = SiteHealthAlert {
        site_id: "lab".into(),
        agent_id: "host-01".into(),
        code: "disk_low".into(),
        occurred_at_ms: 100,
    };
    {
        let mut store = PostgresSiteStore::from_client(fixture.client());
        store.append_health_alert(&alert).expect("alert");
        store.append_health_alert(&alert).expect("duplicate alert");
        assert_eq!(
            store.list_health_alerts("lab").expect("list"),
            vec![alert.clone()]
        );
    }
    let mut store = PostgresSiteStore::from_client(fixture.client());
    assert_eq!(store.list_health_alerts("lab").expect("list"), vec![alert]);
}

fn report(seq: u64, power: bool, rpm: u64) -> String {
    format!(
        r#"{{"boot_id":8,"seq":{seq},"revision":1,"sampled_at_ms":1790000000000,"values":{{"power":{power},"rpm":{rpm}}}}}"#
    )
}

#[test]
fn committed_events_survive_store_reopen_and_restore_projection() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    {
        let mut store = PostgresSiteStore::from_client(fixture.client());
        let mut hub = SiteHub::new();
        store
            .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
            .expect("manifest");
        store
            .ingest(
                "lab",
                &mut hub,
                110,
                availability_topic(),
                br#"{"boot_id":8,"online":true}"#,
            )
            .expect("availability");
        store
            .ingest(
                "lab",
                &mut hub,
                120,
                report_topic(),
                report(1, false, 0).as_bytes(),
            )
            .expect("report");
        assert_eq!(hub.snapshot().last_event_id, 3);
        assert!(store.contains_site("lab").expect("contains"));
    }
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let restored = store.load("lab").expect("load");
    assert_eq!(restored.snapshot().last_event_id, 3);
    assert_eq!(restored.snapshot().devices[0].last_seq, Some(1));
}

#[test]
fn drafts_and_approval_audits_survive_reopen_and_idempotent_replay() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let draft = iota_storage::DraftRecord {
        site_id: "lab".into(),
        draft_id: "draft-restart".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: "{\"draft\":true}".into(),
        owner_id: "operator-1".into(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    let approved = approval_entry("approved");
    let mut revoked = approval_entry("revoked");
    revoked.actor_id = "revoker".into();
    revoked.occurred_at_ms = 2_000;
    {
        let mut store = PostgresSiteStore::from_client(fixture.client());
        store.save_draft(&draft).expect("save draft");
        store.save_draft(&draft).expect("replay draft");
        let mut changed_draft = draft.clone();
        changed_draft.draft_json = "{\"draft\":false}".into();
        assert!(matches!(
            store.save_draft(&changed_draft),
            Err(iota_storage::StorageError::DraftRevisionConflict {
                expected: 2,
                actual: 1
            })
        ));
        store.append_approval_audit(&approved).expect("approval");
        store
            .append_approval_audit(&approved)
            .expect("replay approval");
        store.revoke_approval(&approved, &revoked).expect("revoke");
        assert_eq!(
            store
                .list_drafts("lab", "operator-1")
                .expect("drafts")
                .len(),
            1
        );
        assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 2);
    }
    {
        let mut store = PostgresSiteStore::from_client(fixture.client());
        assert_eq!(
            store
                .load_draft("lab", "draft-restart", "operator-1")
                .expect("load"),
            Some(draft.clone())
        );
        assert_eq!(
            store.list_approval_audit("lab").expect("audit"),
            vec![approved.clone(), revoked.clone()]
        );
        assert!(matches!(
            store.revoke_approval(&approved, &revoked),
            Err(iota_storage::StorageError::ApprovalRevoked(id)) if id == "approval-1"
        ));
        assert!(matches!(
            store.publish_approved_flow(&approved, &release(), &approval_entry("published")),
            Err(iota_storage::StorageError::ApprovalRevoked(id)) if id == "approval-1"
        ));
        let mut changed = approved.clone();
        changed.actor_id = "other-actor".into();
        assert!(matches!(
            store.append_approval_audit(&changed),
            Err(iota_storage::StorageError::ApprovalAuditConflict(id)) if id == "approval-1"
        ));
    }
}

#[test]
fn concurrent_draft_updates_have_one_winner_and_one_revision_conflict() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let draft = iota_storage::DraftRecord {
        site_id: "lab".into(),
        draft_id: "draft-concurrent".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: "{\"version\":1}".into(),
        owner_id: "operator-1".into(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    {
        let mut seed = PostgresSiteStore::from_client(fixture.client());
        seed.save_draft(&draft).expect("seed draft");
    }

    let left = PostgresSiteStore::from_client(fixture.client());
    let right = PostgresSiteStore::from_client(fixture.client());
    let barrier = Arc::new(Barrier::new(3));
    let left_barrier = Arc::clone(&barrier);
    let right_barrier = Arc::clone(&barrier);
    let left_draft = iota_storage::DraftRecord {
        draft_revision: 2,
        draft_json: "{\"version\":2,\"winner\":\"left\"}".into(),
        updated_at_ms: 1_100,
        ..draft.clone()
    };
    let right_draft = iota_storage::DraftRecord {
        draft_revision: 2,
        draft_json: "{\"version\":2,\"winner\":\"right\"}".into(),
        updated_at_ms: 1_101,
        ..draft
    };
    let left_handle = thread::spawn(move || {
        let mut store = left;
        left_barrier.wait();
        store.save_draft(&left_draft)
    });
    let right_handle = thread::spawn(move || {
        let mut store = right;
        right_barrier.wait();
        store.save_draft(&right_draft)
    });
    barrier.wait();
    let left_result = left_handle.join().expect("left thread");
    let right_result = right_handle.join().expect("right thread");
    let successes = usize::from(left_result.is_ok()) + usize::from(right_result.is_ok());
    assert_eq!(successes, 1);
    let conflict = if left_result.is_err() {
        left_result
    } else {
        right_result
    };
    assert!(matches!(
        conflict,
        Err(iota_storage::StorageError::DraftRevisionConflict {
            expected: 3,
            actual: 2
        })
    ));

    let mut store = PostgresSiteStore::from_client(fixture.client());
    let saved = store
        .load_draft("lab", "draft-concurrent", "operator-1")
        .expect("load")
        .expect("saved");
    assert_eq!(saved.draft_revision, 2);
    assert!(saved.draft_json.contains("winner"));
}

#[test]
fn discarded_draft_is_recovered_as_a_durable_conflict_after_reopen() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let draft = iota_storage::DraftRecord {
        site_id: "lab".into(),
        draft_id: "draft-discard-restart".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: "{\"draft\":true}".into(),
        owner_id: "operator-1".into(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    {
        let mut store = PostgresSiteStore::from_client(fixture.client());
        store.save_draft(&draft).expect("save");
        store
            .discard_draft("lab", &draft.draft_id, "operator-1", "operator-1", 1_100)
            .expect("discard");
        assert!(matches!(
            store.discard_draft("lab", &draft.draft_id, "operator-1", "operator-1", 1_200),
            Err(iota_storage::StorageError::DraftDiscarded(id)) if id == draft.draft_id
        ));
        assert_eq!(
            store
                .draft_discard_audit("lab", &draft.draft_id)
                .expect("audit")
                .expect("discard audit")
                .occurred_at_ms,
            1_100
        );
    }
    {
        let mut store = PostgresSiteStore::from_client(fixture.client());
        assert!(
            store
                .load_draft("lab", &draft.draft_id, "operator-1")
                .expect("load")
                .is_none()
        );
        assert!(matches!(
            store.discard_draft("lab", &draft.draft_id, "operator-1", "operator-1", 1_300),
            Err(iota_storage::StorageError::DraftDiscarded(id)) if id == draft.draft_id
        ));
        assert_eq!(
            store
                .draft_discard_audit("lab", &draft.draft_id)
                .expect("audit")
                .expect("discard audit")
                .actor_id,
            "operator-1"
        );
        assert!(matches!(
            store.save_draft(&draft),
            Err(iota_storage::StorageError::DraftDiscarded(id)) if id == draft.draft_id
        ));
    }
}

#[test]
fn rejected_domain_input_does_not_append_a_row() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    let before = store.persisted("lab").expect("before");
    let result = store.ingest(
        "lab",
        &mut hub,
        110,
        report_topic(),
        report(1, false, 0).as_bytes(),
    );
    assert!(matches!(
        result,
        Err(iota_storage::StorageError::Site(SiteError::Registry(_)))
    ));
    assert_eq!(store.persisted("lab").expect("after"), before);
    assert_eq!(hub.events().len(), 1);
}

#[test]
fn replace_validates_before_deleting_existing_rows() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    let original = store.persisted("lab").expect("original");
    let invalid = PersistedSite {
        version: original.version,
        events: vec![original.events[0].clone(), original.events[0].clone()],
    };
    assert!(store.replace("lab", &invalid).is_err());
    assert_eq!(store.persisted("lab").expect("still there"), original);
}

#[test]
fn store_fences_site_identity_and_event_sequence() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    assert!(matches!(
        store.ingest(
            "other",
            &mut hub,
            100,
            manifest_topic(),
            MANIFEST.as_bytes()
        ),
        Err(iota_storage::StorageError::SiteMismatch)
    ));
    hub.ingest(100, manifest_topic(), MANIFEST.as_bytes())
        .expect("seed projection");
    let before = hub.clone();
    assert!(matches!(
        store.ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#
        ),
        Err(iota_storage::StorageError::EventIdMismatch {
            expected: 1,
            incoming: 2
        })
    ));
    assert_eq!(hub, before);
}

#[test]
fn flow_cursors_are_durable_and_cannot_rewind() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 3,
        run_id: "run-1".into(),
        last_event_id: 10,
        state: FlowRunState::Running,
    };
    store.save_flow_cursor(&cursor).expect("save");
    let ended = FlowCursor {
        last_event_id: 12,
        state: FlowRunState::Ended,
        ..cursor.clone()
    };
    store.save_flow_cursor(&ended).expect("advance");
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 3, "run-1")
            .expect("load"),
        Some(ended)
    );
    assert!(matches!(
        store.save_flow_cursor(&cursor),
        Err(iota_storage::StorageError::CursorRegression {
            previous: 12,
            incoming: 10
        })
    ));
}

#[test]
fn flow_run_records_are_durable_and_cannot_rewind() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let record = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: Some(3),
        started_at_ms: 100,
        path: vec![FlowRunPathEntry {
            at_ms: 100,
            node_id: "hot".into(),
            port: "in".into(),
            reason: "sample received".into(),
        }],
        command_ids: vec!["cmd-1".into()],
    };
    store.save_flow_run(&record).expect("save");
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("load"),
        Some(record.clone())
    );
    let ended = FlowRunRecord {
        state: FlowRunState::Ended,
        last_event_id: 8,
        ..record.clone()
    };
    store.save_flow_run(&ended).expect("advance");
    assert_eq!(store.list_flow_runs("lab").expect("list"), vec![ended]);
    assert!(matches!(
        store.save_flow_run(&record),
        Err(iota_storage::StorageError::FlowRunRegression {
            previous: 8,
            incoming: 4
        })
    ));
}

#[test]
fn command_events_create_a_transactional_outbox_and_recover_claims() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    store
        .ingest(
            "lab",
            &mut hub,
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command");
    let persisted = store.persisted("lab").expect("persisted");
    store
        .replace("lab", &persisted)
        .expect("replace with outbox");
    let claimed = store.claim_pending("lab", 140, 10).expect("claim");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].command_id, "cmd-1");
    assert_eq!(claimed[0].attempts, 1);
    assert_eq!(claimed[0].state, iota_storage::OutboxState::Dispatching);
    assert_eq!(store.recover_dispatching("lab").expect("recover"), 1);
    let uncertain = store
        .outbox_item("lab", "cmd-1")
        .expect("read")
        .expect("item");
    assert_eq!(uncertain.state, iota_storage::OutboxState::Uncertain);
    let persisted = store.persisted("lab").expect("persisted after claim");
    store.replace("lab", &persisted).expect("recovery replace");
    assert_eq!(
        store
            .outbox_item("lab", "cmd-1")
            .expect("read")
            .expect("item")
            .state,
        iota_storage::OutboxState::Uncertain
    );
    assert!(
        store
            .finish_dispatch("lab", "cmd-1", iota_storage::OutboxState::Sent)
            .expect("finish")
    );
    assert_eq!(
        store
            .outbox_item("lab", "cmd-1")
            .expect("read")
            .expect("item")
            .state,
        iota_storage::OutboxState::Sent
    );
}

fn approval_entry(action: &str) -> ApprovalAuditEntry {
    ApprovalAuditEntry {
        site_id: "lab".into(),
        approval_id: "approval-1".into(),
        action: action.into(),
        flow_id: "cooling".into(),
        draft_id: "draft-1".into(),
        base_revision: 0,
        draft_revision: 1,
        flow_revision: 1,
        flow_digest: "sha256:flow".into(),
        device_binding: vec!["fan-01".into(), "sensor-01".into()],
        simulation_input_set_id: "cooling-v1".into(),
        simulation_report_id: "offline-run-1".into(),
        policy_version: "policy-v1".into(),
        approver_id: "operator-1".into(),
        actor_id: "operator-1".into(),
        occurred_at_ms: 1_000,
        expires_at_ms: 5_000,
    }
}

fn release() -> ActiveFlowRecord {
    ActiveFlowRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        draft_id: "draft-1".into(),
        base_revision: 0,
        flow_digest: "sha256:flow".into(),
        approval_id: "approval-1".into(),
        flow_json: "{\"flow_id\":\"cooling\"}".into(),
        published_at_ms: 2_000,
        published_by: "operator-1".into(),
    }
}

#[test]
fn approval_audit_and_publish_are_atomic_and_single_use() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let approved = approval_entry("approved");
    store
        .append_approval_audit(&approved)
        .expect("approval audit");
    assert_eq!(
        store.list_approval_audit("lab").expect("audit"),
        vec![approved.clone()]
    );

    let mut published = approval_entry("published");
    published.actor_id = "publisher-1".into();
    published.occurred_at_ms = 2_000;
    store
        .publish_approved_flow(&approved, &release(), &published)
        .expect("publish");
    assert_eq!(
        store.active_flow("lab", "cooling").expect("active"),
        Some(release())
    );
    assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 2);
    assert!(matches!(
        store.publish_approved_flow(&approved, &release(), &published),
        Err(iota_storage::StorageError::ApprovalAlreadyConsumed(id)) if id == "approval-1"
    ));
}

#[test]
fn draft_discard_is_owner_scoped_and_durable() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let draft = iota_storage::DraftRecord {
        site_id: "lab".into(),
        draft_id: "draft-1".into(),
        flow_id: "cooling".into(),
        base_revision: 0,
        draft_revision: 1,
        draft_json: "{}".into(),
        owner_id: "operator-1".into(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    store.save_draft(&draft).expect("save");
    assert!(matches!(
        store.discard_draft("lab", "draft-1", "other", "other", 1_100),
        Err(iota_storage::StorageError::DraftOwnerMismatch)
    ));
    store
        .discard_draft("lab", "draft-1", "operator-1", "operator-1", 1_100)
        .expect("discard");
    assert!(
        store
            .load_draft("lab", "draft-1", "operator-1")
            .expect("load")
            .is_none()
    );
    assert!(matches!(
        store.discard_draft("lab", "draft-1", "operator-1", "operator-1", 1_200),
        Err(iota_storage::StorageError::DraftDiscarded(id)) if id == "draft-1"
    ));
    assert!(matches!(
        store.save_draft(&draft),
        Err(iota_storage::StorageError::DraftDiscarded(id)) if id == "draft-1"
    ));
}

#[test]
fn revoked_approval_is_audit_visible_and_blocks_publish() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let approved = approval_entry("approved");
    store.append_approval_audit(&approved).expect("approval");
    let mut revoked = approval_entry("revoked");
    revoked.actor_id = "revoker".into();
    revoked.occurred_at_ms = 2_000;
    store.revoke_approval(&approved, &revoked).expect("revoke");
    assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 2);
    let published = approval_entry("published");
    assert!(matches!(
        store.publish_approved_flow(&approved, &release(), &published),
        Err(iota_storage::StorageError::ApprovalRevoked(id)) if id == "approval-1"
    ));
}

#[test]
fn publish_rejects_stale_active_revision_without_writing_audit() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut approved = approval_entry("approved");
    approved.flow_revision = 2;
    store
        .append_approval_audit(&approved)
        .expect("approval audit");
    let mut stale = release();
    stale.base_revision = 1;
    stale.revision = 2;
    let mut published = approval_entry("published");
    published.flow_revision = 2;
    published.occurred_at_ms = 2_000;
    assert!(matches!(
        store.publish_approved_flow(&approved, &stale, &published),
        Err(iota_storage::StorageError::ActiveFlowRevisionConflict {
            expected: 1,
            actual: 0
        })
    ));
    assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 1);
    assert_eq!(store.active_flow("lab", "cooling").expect("active"), None);
}

#[test]
fn publish_rejects_expired_approval_at_transaction_boundary() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let approved = approval_entry("approved");
    store
        .append_approval_audit(&approved)
        .expect("approval audit");
    let mut expired_release = release();
    expired_release.published_at_ms = 5_000;
    let mut published = approval_entry("published");
    published.occurred_at_ms = 5_000;
    assert!(matches!(
        store.publish_approved_flow(&approved, &expired_release, &published),
        Err(iota_storage::StorageError::InvalidApprovalAction)
    ));
    assert_eq!(store.list_approval_audit("lab").expect("audit").len(), 1);
}

#[test]
fn accepted_ack_marks_a_committed_outbox_item_as_sent() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    store
        .ingest(
            "lab",
            &mut hub,
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command");
    assert_eq!(
        store
            .outbox_item("lab", "cmd-1")
            .expect("read")
            .expect("item")
            .state,
        iota_storage::OutboxState::Pending
    );
    store
        .ingest(
            "lab",
            &mut hub,
            140,
            "iota/v1/lab/fan-01/ack",
            br#"{"boot_id":8,"command_id":"cmd-1","status":"applied","report_seq":2}"#,
        )
        .expect("ack");
    assert_eq!(
        store
            .outbox_item("lab", "cmd-1")
            .expect("read")
            .expect("item")
            .state,
        iota_storage::OutboxState::Sent
    );
}

#[test]
fn flow_checkpoint_commits_command_event_outbox_and_cursor_together() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-checkpoint","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    store
        .commit_flow_checkpoint("lab", &cursor, &[command])
        .expect("atomic checkpoint");
    assert_eq!(store.persisted("lab").expect("events").events.len(), 4);
    assert_eq!(
        store
            .outbox_item("lab", "cmd-checkpoint")
            .expect("outbox")
            .expect("command")
            .state,
        iota_storage::OutboxState::Pending
    );
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-1")
            .expect("cursor")
            .expect("saved")
            .last_event_id,
        4
    );
}

#[test]
fn flow_checkpoint_commits_run_record_with_event_outbox_and_cursor() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-run-checkpoint","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    let run = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: Some(3),
        started_at_ms: 120,
        path: vec![FlowRunPathEntry {
            at_ms: 120,
            node_id: "hot".into(),
            port: "fire".into(),
            reason: "temperature exceeded threshold".into(),
        }],
        command_ids: vec!["cmd-run-checkpoint".into()],
    };
    store
        .commit_flow_checkpoint_with_run("lab", &cursor, &[command], Some(&run))
        .expect("atomic checkpoint");

    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("run"),
        Some(run.clone())
    );
    assert_eq!(store.persisted("lab").expect("events").events.len(), 4);
    assert_eq!(
        store
            .outbox_item("lab", "cmd-run-checkpoint")
            .expect("outbox")
            .expect("command")
            .state,
        iota_storage::OutboxState::Pending
    );
}

#[test]
fn flow_checkpoint_rolls_back_event_outbox_cursor_and_run_together() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let previous_cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 3,
        state: FlowRunState::Running,
    };
    store.save_flow_cursor(&previous_cursor).expect("cursor");
    store
        .save_flow_run(&FlowRunRecord {
            last_event_id: 5,
            ..FlowRunRecord {
                site_id: "lab".into(),
                flow_id: "cooling".into(),
                revision: 1,
                run_id: "run-1".into(),
                state: FlowRunState::Running,
                last_event_id: 0,
                trigger_event_id: None,
                started_at_ms: 100,
                path: Vec::new(),
                command_ids: Vec::new(),
            }
        })
        .expect("inconsistent run seed");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-run-rollback","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let next_cursor = FlowCursor {
        last_event_id: 4,
        ..previous_cursor.clone()
    };
    let run = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: None,
        started_at_ms: 100,
        path: Vec::new(),
        command_ids: Vec::new(),
    };
    assert!(matches!(
        store.commit_flow_checkpoint_with_run("lab", &next_cursor, &[command], Some(&run)),
        Err(iota_storage::StorageError::FlowRunRegression {
            previous: 5,
            incoming: 4
        })
    ));
    assert_eq!(store.persisted("lab").expect("events").events.len(), 3);
    assert!(
        store
            .outbox_item("lab", "cmd-run-rollback")
            .expect("outbox")
            .is_none()
    );
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-1")
            .expect("cursor")
            .expect("saved"),
        previous_cursor
    );
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("run")
            .expect("saved")
            .last_event_id,
        5
    );
}

#[test]
fn flow_checkpoint_commits_run_record_with_cursor_and_rolls_back_together() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-run-atomic","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    let run = FlowRunRecord {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        state: FlowRunState::Running,
        last_event_id: 4,
        trigger_event_id: Some(3),
        started_at_ms: 120,
        path: vec![],
        command_ids: vec!["cmd-run-atomic".into()],
    };
    store
        .commit_flow_checkpoint_with_run("lab", &cursor, std::slice::from_ref(&command), Some(&run))
        .expect("atomic checkpoint");
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("run"),
        Some(run.clone())
    );
    let regressed = FlowCursor {
        last_event_id: 3,
        ..cursor.clone()
    };
    let regressed_run = FlowRunRecord {
        last_event_id: 3,
        ..run.clone()
    };
    let rollback_command = iota_site::SiteEvent {
        event_id: 5,
        received_at_ms: 140,
        kind: iota_site::SiteEventKind::Ack,
        topic: "iota/v1/lab/fan-01/ack".into(),
        payload:
            br#"{"boot_id":8,"command_id":"cmd-run-atomic","status":"applied","report_seq":1}"#
                .to_vec(),
    };
    assert!(matches!(
        store.commit_flow_checkpoint_with_run(
            "lab",
            &regressed,
            &[rollback_command],
            Some(&regressed_run),
        ),
        Err(iota_storage::StorageError::CursorRegression { .. })
    ));
    assert_eq!(store.persisted("lab").expect("events").events.len(), 4);
    assert_eq!(
        store
            .outbox_item("lab", "cmd-run-atomic")
            .expect("outbox")
            .expect("command")
            .state,
        iota_storage::OutboxState::Pending
    );
    assert_eq!(
        store
            .load_flow_run("lab", "cooling", 1, "run-1")
            .expect("run"),
        Some(run)
    );
}

#[test]
fn flow_checkpoint_rolls_back_event_and_outbox_when_cursor_regresses() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    store
        .ingest(
            "lab",
            &mut hub,
            110,
            availability_topic(),
            br#"{"boot_id":8,"online":true}"#,
        )
        .expect("availability");
    store
        .ingest(
            "lab",
            &mut hub,
            120,
            report_topic(),
            report(1, false, 0).as_bytes(),
        )
        .expect("report");
    let first = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 3,
        state: FlowRunState::Running,
    };
    store.save_flow_cursor(&first).expect("seed cursor");
    let command = hub
        .ingest(
            130,
            command_topic(),
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-rollback","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command projection");
    let regressed = FlowCursor {
        last_event_id: 2,
        ..first
    };
    assert!(matches!(
        store.commit_flow_checkpoint("lab", &regressed, &[command]),
        Err(iota_storage::StorageError::CursorRegression {
            previous: 3,
            incoming: 2
        })
    ));
    assert_eq!(store.persisted("lab").expect("events").events.len(), 3);
    assert!(
        store
            .outbox_item("lab", "cmd-rollback")
            .expect("outbox")
            .is_none()
    );
    assert_eq!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-1")
            .expect("cursor")
            .expect("saved")
            .last_event_id,
        3
    );
}

#[test]
fn flow_checkpoint_rejects_cursor_ahead_of_committed_events() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = SiteHub::new();
    store
        .ingest("lab", &mut hub, 100, manifest_topic(), MANIFEST.as_bytes())
        .expect("manifest");
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 2,
        state: FlowRunState::Running,
    };
    assert!(matches!(
        store.commit_flow_checkpoint("lab", &cursor, &[]),
        Err(iota_storage::StorageError::CursorAheadOfEvents {
            cursor: 2,
            last_event: 1
        })
    ));
    assert_eq!(store.persisted("lab").expect("events").events.len(), 1);
    assert!(
        store
            .load_flow_cursor("lab", "cooling", 1, "run-1")
            .expect("cursor")
            .is_none()
    );
}

#[test]
fn health_receipts_require_the_exact_row_even_if_postgres_silently_skips_an_insert() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let base = SiteHealthAlert {
        site_id: "lab".into(),
        agent_id: "host-01".into(),
        code: "disk_low".into(),
        occurred_at_ms: 42,
    };
    store.append_health_alert(&base).unwrap();
    faults::client(&fixture).batch_execute(
        "CREATE TRIGGER skip_alert BEFORE INSERT ON site_health_alerts FOR EACH ROW EXECUTE FUNCTION skip_write();"
    ).unwrap();
    store.append_health_alert(&base).unwrap();
    for other in [
        SiteHealthAlert {
            site_id: "other".into(),
            ..base.clone()
        },
        SiteHealthAlert {
            agent_id: "host-02".into(),
            ..base.clone()
        },
        SiteHealthAlert {
            code: "degraded".into(),
            ..base.clone()
        },
        SiteHealthAlert {
            occurred_at_ms: 43,
            ..base.clone()
        },
    ] {
        assert!(store.append_health_alert(&other).is_err());
    }
    assert_eq!(store.list_health_alerts("lab").unwrap(), [base]);
}
