//! On-call handoff and incident timing use only a temporary store and caller time.

mod common;
#[path = "common/faults.rs"]
mod faults;
use std::{
    sync::{Arc, Barrier},
    thread,
};

use iota_storage::{
    AccountRecord, AlertAction, AlertChange, AssignmentChange, AuthPolicy, DutyScheduleChange,
    IncidentStats, PostgresSiteStore, StorageError,
};

fn operators(store: &mut PostgresSiteStore) {
    let admin = AccountRecord {
        actor_id: "root".into(),
        roles: vec!["admin".into()],
        enabled: true,
        token_hash: Some([1; 32]),
        token_expires_at_ms: Some(10_000_000),
        revision: 1,
    };
    let operator = AccountRecord {
        actor_id: "duty".into(),
        roles: vec!["auditor".into(), "operator".into()],
        token_hash: Some([2; 32]),
        ..admin.clone()
    };
    let expiring = AccountRecord {
        actor_id: "temp".into(),
        token_hash: Some([3; 32]),
        token_expires_at_ms: Some(50),
        ..operator.clone()
    };
    store
        .initialize_accounts("lab", &[admin, operator, expiring])
        .unwrap();
}

fn assignment(target: Option<&str>, rev: u64, request: &str) -> AssignmentChange {
    AssignmentChange {
        assignee_id: target.map(str::to_owned),
        expected_revision: rev,
        request_id: request.to_owned(),
    }
}

fn handle(db: &mut PostgresSiteStore, id: u64, revision: u64, action: AlertAction, now: u64) {
    db.handle_security_incident(
        "lab",
        id,
        &AlertChange {
            action,
            expected_revision: revision,
            request_id: format!("action-{id}-{revision}"),
            note: "checked".into(),
        },
        "root",
        now,
    )
    .unwrap();
}

#[test]
fn reassignment_uses_live_eligibility_and_replays_only_the_original_command() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    db.record_archive_result("lab", 1, false).unwrap();
    db.record_archive_result("lab", 2, true).unwrap();
    db.record_archive_result("lab", 3, false).unwrap();
    db.record_archive_result("other", 4, false).unwrap();
    assert_eq!(
        db.on_call_actors("lab", 49).unwrap(),
        ["duty", "root", "temp"]
    );
    assert_eq!(db.on_call_actors("lab", 50).unwrap(), ["duty", "root"]);
    assert!(db.on_call_actors("other", 50).unwrap().is_empty());
    let first = assignment(Some("duty"), 0, "start");
    let original = db
        .assign_security_incident("lab", 1, &first, "root", 1, 50)
        .unwrap();
    let mut demoted = db.account("lab", "duty").unwrap().unwrap();
    demoted.revision += 1;
    demoted.roles = vec!["operator".into()];
    db.change_account("lab", &demoted, "root", 1, "account.roles", 51)
        .unwrap();
    assert_eq!(db.on_call_actors("lab", 51).unwrap(), ["root"]);
    assert_eq!(
        db.assign_security_incident("lab", 1, &first, "root", 1, 52)
            .unwrap(),
        original
    );
    for (id, request) in [
        (1, assignment(Some("root"), 0, "start")),
        (1, assignment(Some("duty"), 1, "start")),
        (1, assignment(Some("duty"), 1, "unchanged")),
        (1, assignment(Some("temp"), 1, "expired")),
        (2, assignment(Some("duty"), 0, "demoted")),
        (2, assignment(Some("root"), 0, "start")),
        (2, assignment(None, 0, "unassigned")),
    ] {
        assert!(matches!(
            db.assign_security_incident("lab", id, &request, "root", 1, 53),
            Err(StorageError::AlertConflict)
        ));
    }
    let take = assignment(Some("root"), 1, "handoff");
    for (actor, rev) in [("root", 2), ("duty", 1), ("duty", 2), ("temp", 1)] {
        assert!(matches!(
            db.assign_security_incident("lab", 1, &take, actor, rev, 54),
            Err(StorageError::AccountConflict)
        ));
    }
    assert!(matches!(
        db.assign_security_incident("lab", 3, &take, "root", 1, 55),
        Err(StorageError::HealthAlertNotFound)
    ));
    let handoff = db
        .assign_security_incident("lab", 1, &take, "root", 1, 300_001)
        .unwrap();
    assert_eq!(handoff.revision, 2);
    let latest = db
        .security_incidents("lab", None, Some(2), 1)
        .unwrap()
        .items
        .remove(0);
    assert_eq!(latest.escalated_at_ms, Some(300_001));
    assert_eq!(latest.revision, 0);
    assert_eq!(latest.assignment_revision, 2);
    assert_eq!(latest.assignee_id.as_deref(), Some("root"));
    assert_eq!(latest.recovered_at_ms, Some(2));
}

#[test]
fn deadlines_and_completed_stage_means_follow_opening_time_not_repeated_failures() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    for now in [2, 10, 22] {
        db.record_peer_failure(
            "lab",
            None,
            now,
            AuthPolicy {
                alert_threshold: 2,
                ..AuthPolicy::default()
            },
        )
        .unwrap();
    }
    db.record_archive_result("lab", 50, false).unwrap();
    db.record_archive_result("lab", 60, true).unwrap();
    db.record_archive_result("lab", 70, false).unwrap();
    db.record_archive_result("other", 55, false).unwrap();
    assert_eq!(
        db.incident_stats("lab", None, Some(10), 100).unwrap(),
        IncidentStats::default()
    );
    let initial = db
        .incident_stats("lab", Some(10), Some(70), 300_010)
        .unwrap();
    assert_eq!(
        initial,
        IncidentStats {
            total: 2,
            open: 2,
            unassigned: 2,
            ack_overdue: 1,
            ..IncidentStats::default()
        }
    );
    let incidents = db.security_incidents("lab", None, None, 3).unwrap();
    let [last, second, first] = incidents.items.as_slice() else {
        panic!("expected three independent incidents");
    };
    assert_eq!(
        [first.opened_at_ms, second.opened_at_ms, last.opened_at_ms],
        [10, 50, 70]
    );
    let assignee = assignment(Some("duty"), 0, "take");
    db.assign_security_incident("lab", second.id, &assignee, "root", 1, 62)
        .unwrap();
    handle(&mut db, first.id, 0, AlertAction::Acknowledge, 31);
    handle(&mut db, first.id, 1, AlertAction::Note, 35);
    handle(&mut db, first.id, 2, AlertAction::Resolve, 43);
    handle(&mut db, second.id, 0, AlertAction::Acknowledge, 80);
    handle(&mut db, second.id, 1, AlertAction::Note, 90);
    let all = db.incident_stats("lab", None, None, 3_600_079).unwrap();
    assert_eq!(
        all,
        IncidentStats {
            total: 3,
            open: 1,
            acknowledged: 1,
            resolved: 1,
            unassigned: 1,
            ack_overdue: 1,
            resolution_overdue: 0,
            avg_ack_ms: Some(25),
            avg_resolution_ms: Some(12),
        }
    );
    let before = db
        .incident_stats("lab", Some(50), Some(70), 3_600_080)
        .unwrap();
    assert_eq!(
        (
            before.resolution_overdue,
            before.avg_ack_ms,
            before.avg_resolution_ms
        ),
        (1, Some(30), None)
    );
    handle(&mut db, second.id, 2, AlertAction::Resolve, 3_600_080);
    handle(&mut db, last.id, 0, AlertAction::Acknowledge, 300_070);
    handle(&mut db, last.id, 1, AlertAction::Resolve, 77);
    let resolved = db.incident_stats("lab", None, None, 0).unwrap();
    assert_eq!(
        resolved,
        IncidentStats {
            total: 3,
            resolved: 3,
            ack_overdue: 1,
            resolution_overdue: 1,
            avg_ack_ms: Some(100_017),
            avg_resolution_ms: Some(1_200_004),
            ..IncidentStats::default()
        }
    );
}

#[test]
fn competing_handoffs_are_serialized_and_a_suppressed_write_rolls_back_escalation() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    db.record_archive_result("lab", 7, false).unwrap();
    let mut raw = faults::client(&fixture);
    raw.batch_execute(
        "CREATE TRIGGER block_assignment BEFORE INSERT ON security_incident_assignments FOR EACH ROW EXECUTE FUNCTION skip_write();",
    )
    .unwrap();
    let first = assignment(Some("duty"), 0, "take");
    assert!(
        db.assign_security_incident("lab", 1, &first, "root", 1, 300_007)
            .is_err()
    );
    assert_eq!(
        db.security_incidents("lab", None, None, 1).unwrap().items[0].escalated_at_ms,
        None
    );
    raw.batch_execute("DROP TRIGGER block_assignment ON security_incident_assignments")
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let tasks = ["root", "duty"].map(|operator| {
        let mut db = PostgresSiteStore::from_client(fixture.client());
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            let command = assignment(Some(operator), 0, operator);
            barrier.wait();
            db.assign_security_incident("lab", 1, &command, operator, 1, 300_007)
        })
    });
    let results = tasks.map(|t| t.join().unwrap());
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(StorageError::AlertConflict)))
            .count(),
        1
    );
    for mutation in [
        "DELETE FROM security_incident_assignments",
        "UPDATE security_incident_assignments SET recorded_at_ms=0",
        "INSERT INTO security_incident_assignments SELECT * FROM security_incident_assignments",
    ] {
        assert!(raw.batch_execute(mutation).is_err());
    }
    drop((db, raw));
    let mut db = PostgresSiteStore::from_client(fixture.client());
    let history = db.incident_assignments("lab", 1, None, 10).unwrap();
    assert_eq!(history.items.len(), 1);
    assert_eq!(history.items[0].revision, 1);
}

fn schedule(start: u64, members: &[&str]) -> DutyScheduleChange {
    DutyScheduleChange {
        expected_revision: 0,
        enabled: true,
        starts_at_ms: start,
        shift_secs: 60,
        members: members.iter().map(|name| (*name).to_owned()).collect(),
        request_id: "publish".into(),
    }
}

#[test]
fn rotation_after_restart_observes_half_open_shifts_and_rejects_late_ticks() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    db.record_archive_result("lab", 1, false).unwrap();
    db.record_archive_result("other", 1, false).unwrap();
    let plan = schedule(100, &["duty", "root"]);
    let first = db.set_duty_schedule("lab", &plan, "root", 1, 5).unwrap();
    let before = db.duty_schedule("lab", 99).unwrap();
    assert!(before.current.is_none());
    let next = before.next.unwrap();
    assert_eq!((next.starts_at_ms, next.ends_at_ms), (100, 60_100));
    assert_eq!(next.scheduled_id, "duty");
    assert_eq!(db.rotate_duty("lab", 99).unwrap(), 0);
    assert_eq!(db.rotate_duty("lab", 100).unwrap(), 1);
    assert_eq!(db.duty_schedule("lab", 60_099).unwrap().current, Some(next));
    assert_eq!(db.rotate_duty("lab", 60_099).unwrap(), 0);
    drop(db);

    let mut db = PostgresSiteStore::from_client(fixture.client());
    assert_eq!(db.rotate_duty("lab", 60_100).unwrap(), 1);
    for at in [60_100, 60_099, 100] {
        assert_eq!(db.rotate_duty("lab", at).unwrap(), 0);
    }
    assert_eq!(
        db.set_duty_schedule("lab", &plan, "root", 1, 60_101)
            .unwrap(),
        first
    );
    let history = db.duty_handovers("lab", None, 10).unwrap();
    let [handoff, initial] = history.items.as_slice() else {
        panic!("expected one initial assignment and one handoff");
    };
    assert_eq!(initial.reason, "automatic");
    assert_eq!(handoff.reason, "rotation");
    assert_eq!(handoff.actor_id, "@rotation");
    assert_eq!(handoff.previous_assignee_id.as_deref(), Some("duty"));
    assert_eq!(handoff.assignee_id.as_deref(), Some("root"));
    assert_eq!(handoff.schedule_revision, Some(first.revision));
    assert_eq!(handoff.shift_start_ms, Some(60_100));
    assert!(
        db.duty_handovers("other", None, 10)
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(db.duty_schedule("other", 60_100).unwrap().revision, 0);
    // Missing several ticks while stopped must not manufacture intermediate handoffs.
    assert_eq!(db.rotate_duty("lab", 240_150).unwrap(), 1);
    let history = db.duty_handovers("lab", None, 10).unwrap();
    assert_eq!(history.items.len(), 3);
    assert_eq!(history.items[0].shift_start_ms, Some(240_100));
}

#[test]
fn automatic_handoffs_preserve_manual_assignments_releases_and_closed_incidents() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    for at in 1..=7 {
        db.record_archive_result("lab", at, at % 2 == 0).unwrap();
    }
    db.assign_security_incident("lab", 1, &assignment(Some("duty"), 0, "keep"), "root", 1, 8)
        .unwrap();
    db.set_duty_schedule("lab", &schedule(10, &["duty", "root"]), "root", 1, 10)
        .unwrap();
    db.assign_security_incident("lab", 2, &assignment(None, 1, "release"), "root", 1, 11)
        .unwrap();
    handle(&mut db, 3, 0, AlertAction::Acknowledge, 12);
    handle(&mut db, 3, 1, AlertAction::Resolve, 13);
    handle(&mut db, 4, 0, AlertAction::Acknowledge, 14);
    assert_eq!(db.rotate_duty("lab", 60_010).unwrap(), 1);
    let incidents = db.security_incidents("lab", None, None, 10).unwrap();
    let owners: Vec<_> = incidents
        .items
        .iter()
        .map(|i| (i.id, i.assignee_id.as_deref(), i.assignment_revision))
        .collect();
    assert_eq!(
        owners,
        [
            (4, Some("root"), 2),
            (3, Some("duty"), 1),
            (2, None, 2),
            (1, Some("duty"), 1)
        ]
    );
}

#[test]
fn expired_and_demoted_operators_are_skipped_and_work_resumes_when_coverage_returns() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    db.record_archive_result("lab", 1, false).unwrap();
    let plan = schedule(2, &["temp", "duty"]);
    db.set_duty_schedule("lab", &plan, "root", 1, 2).unwrap();
    assert_eq!(db.rotate_duty("lab", 49).unwrap(), 0);
    assert_eq!(db.rotate_duty("lab", 50).unwrap(), 1);
    let shift = db.duty_schedule("lab", 50).unwrap().current.unwrap();
    assert_eq!(shift.scheduled_id, "temp");
    assert_eq!(shift.assignee_id.as_deref(), Some("duty"));
    let mut duty = db.account("lab", "duty").unwrap().unwrap();
    let roles = std::mem::replace(&mut duty.roles, vec!["auditor".into()]);
    duty.revision += 1;
    db.change_account("lab", &duty, "root", 1, "account.roles", 51)
        .unwrap();
    assert_eq!(db.rotate_duty("lab", 51).unwrap(), 1);
    assert_eq!(db.rotate_duty("lab", 52).unwrap(), 0);
    assert_eq!(
        db.duty_schedule("lab", 52)
            .unwrap()
            .current
            .unwrap()
            .assignee_id,
        None
    );
    duty.roles = roles;
    duty.revision += 1;
    db.change_account("lab", &duty, "root", 1, "account.roles", 53)
        .unwrap();
    assert_eq!(db.rotate_duty("lab", 53).unwrap(), 1);
    let history = db.duty_handovers("lab", None, 10).unwrap();
    let owners: Vec<_> = history
        .items
        .iter()
        .map(|h| (h.reason.as_str(), h.assignee_id.as_deref()))
        .collect();
    assert_eq!(
        owners,
        [
            ("unavailable", Some("duty")),
            ("unavailable", None),
            ("unavailable", Some("duty")),
            ("automatic", Some("temp"))
        ]
    );
}

#[test]
fn deadline_notifications_reach_the_owner_before_handoff_exactly_once() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    db.record_archive_result("lab", 1, false).unwrap();
    db.set_duty_schedule("lab", &schedule(1, &["duty", "root"]), "root", 1, 1)
        .unwrap();
    // The new shift and the missed acknowledgement start at the same instant.
    assert_eq!(db.rotate_duty("lab", 300_001).unwrap(), 1);
    assert_eq!(db.escalate_security_incidents("lab", 300_001).unwrap(), 0);
    handle(&mut db, 1, 0, AlertAction::Acknowledge, 300_002);
    assert_eq!(db.escalate_security_incidents("lab", 3_900_001).unwrap(), 0);
    assert_eq!(db.escalate_security_incidents("lab", 3_900_010).unwrap(), 1);
    assert_eq!(db.escalate_security_incidents("lab", 3_900_011).unwrap(), 0);

    let inbox = db
        .personal_notifications("lab", "duty", true, None, 10)
        .unwrap();
    assert_eq!(inbox.unread_count, 3);
    let [handoff, ack, original] = inbox.items.as_slice() else {
        panic!("expected one of each notification for the outgoing operator");
    };
    assert_eq!(original.kind, "assigned");
    assert_eq!(handoff.kind, "handed_off");
    assert_eq!(ack.kind, "ack_overdue");
    assert_eq!(ack.recorded_at_ms, 300_001);
    let incoming = db
        .personal_notifications("lab", "root", false, None, 10)
        .unwrap();
    let [resolution, assigned] = incoming.items.as_slice() else {
        panic!("expected only the new assignment and the resolution deadline");
    };
    assert_eq!(assigned.kind, "assigned");
    assert_eq!(resolution.kind, "resolution_overdue");
    assert_eq!(resolution.recorded_at_ms, 3_900_002);
    for (site, actor) in [("other", "duty"), ("lab", "root")] {
        assert!(matches!(
            db.read_personal_notification(site, actor, ack.id, 4_000_000),
            Err(StorageError::HealthAlertNotFound)
        ));
    }
    let read = db
        .read_personal_notification("lab", "duty", ack.id, 4_000_001)
        .unwrap();
    assert_eq!(read.read_at_ms, Some(4_000_001));
    assert_eq!(
        db.read_personal_notification("lab", "duty", ack.id, 4_000_002)
            .unwrap(),
        read
    );
    let remaining = db
        .personal_notifications("lab", "duty", true, None, 10)
        .unwrap();
    assert_eq!(remaining.unread_count, 2);
    assert!(remaining.items.iter().all(|item| item.id != ack.id));
}

#[test]
fn suppressed_handover_or_notification_aborts_the_entire_operation() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    db.record_archive_result("lab", 1, false).unwrap();
    let plan = schedule(1, &["duty", "root"]);
    let mut raw = faults::client(&fixture);
    for table in ["security_handovers", "security_personal_notifications"] {
        raw.batch_execute(&format!(
            "CREATE TRIGGER block_write BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION skip_write();"
        ))
        .unwrap();
        assert!(db.set_duty_schedule("lab", &plan, "root", 1, 1).is_err());
        assert_eq!(db.duty_schedule("lab", 1).unwrap().revision, 0);
        assert!(
            db.incident_assignments("lab", 1, None, 10)
                .unwrap()
                .items
                .is_empty()
        );
        assert!(db.duty_handovers("lab", None, 10).unwrap().items.is_empty());
        raw.batch_execute(&format!("DROP TRIGGER block_write ON {table}"))
            .unwrap();
    }
    db.set_duty_schedule("lab", &plan, "root", 1, 1).unwrap();
    for kind in ["ack_overdue", "handed_off", "assigned"] {
        raw.batch_execute(&format!(
            "CREATE TRIGGER block_message BEFORE INSERT ON security_personal_notifications FOR EACH ROW WHEN (NEW.kind='{kind}') EXECUTE FUNCTION skip_write();"
        ))
        .unwrap();
        assert!(db.rotate_duty("lab", 300_001).is_err());
        let incident = &db.security_incidents("lab", None, None, 1).unwrap().items[0];
        assert_eq!(incident.escalated_at_ms, None);
        assert_eq!(incident.assignment_revision, 1);
        assert_eq!(db.duty_handovers("lab", None, 10).unwrap().items.len(), 1);
        assert_eq!(
            db.personal_notifications("lab", "duty", false, None, 10)
                .unwrap()
                .items
                .len(),
            1
        );
        raw.batch_execute("DROP TRIGGER block_message ON security_personal_notifications")
            .unwrap();
    }
    assert_eq!(db.rotate_duty("lab", 300_001).unwrap(), 1);
}

#[test]
fn competing_rotation_workers_claim_each_incident_only_once_in_bounded_batches() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut db = PostgresSiteStore::from_client(fixture.client());
    operators(&mut db);
    db.set_duty_schedule("lab", &schedule(1000, &["duty"]), "root", 1, 1)
        .unwrap();
    for at in 1..=401 {
        db.record_archive_result("lab", at, at % 2 == 0).unwrap();
    }
    let barrier = Arc::new(Barrier::new(2));
    let tasks = [(), ()].map(|()| {
        let mut worker = PostgresSiteStore::from_client(fixture.client());
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            barrier.wait();
            worker.rotate_duty("lab", 1000).unwrap()
        })
    });
    let mut counts = tasks.map(|task| task.join().unwrap());
    counts.sort_unstable();
    assert_eq!(counts, [1, 200]);
    assert_eq!(db.rotate_duty("lab", 1000).unwrap(), 0);
    assert_eq!(
        db.incident_stats("lab", None, None, 1000)
            .unwrap()
            .unassigned,
        0
    );
    let inbox = db
        .personal_notifications("lab", "duty", false, None, 200)
        .unwrap();
    assert_eq!(inbox.unread_count, 201);
    assert_eq!(inbox.items.len(), 200);
    let last = db
        .personal_notifications("lab", "duty", false, inbox.next_before_id, 200)
        .unwrap();
    assert_eq!(last.items.len(), 1);
    assert_eq!(last.items[0].incident_id, 1);
    assert_eq!(last.next_before_id, None);
}
