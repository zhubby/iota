#![allow(missing_docs)]

use iota_ops::{
    CapacityError, CapacityPlan, DrillError, FaultDrill, FaultKind, FaultStep, OPS_SCHEMA_VERSION,
    RecoveryBundle, RecoveryError,
};
use iota_site::SiteHub;
use iota_storage::{FlowCursor, FlowRunState};

fn plan() -> CapacityPlan {
    CapacityPlan {
        schema_version: OPS_SCHEMA_VERSION,
        plan_id: "capacity-24h".into(),
        site_id: "lab".into(),
        device_count: 20,
        report_interval_ms: 5_000,
        duration_ms: 24 * 60 * 60 * 1_000,
    }
}

fn persisted() -> iota_site::PersistedSite {
    let mut hub = SiteHub::new();
    hub.ingest(
        100,
        "iota/v1/lab/fan-01/manifest",
        br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#,
    )
    .expect("manifest");
    hub.persisted()
}

#[test]
fn capacity_plan_matches_documented_24_hour_baseline() {
    assert_eq!(plan().expected_reports().expect("count"), 345_600);
}

#[test]
fn capacity_plan_rejects_inexact_or_zero_parameters() {
    let mut invalid = plan();
    invalid.duration_ms = 5_001;
    assert_eq!(invalid.validate(), Err(CapacityError::DurationNotDivisible));
    invalid.duration_ms = 0;
    assert_eq!(
        invalid.validate(),
        Err(CapacityError::ZeroField("duration_ms"))
    );
}

#[test]
fn fault_drill_requires_ordered_steps_and_isolated_recovery() {
    let drill = FaultDrill {
        schema_version: OPS_SCHEMA_VERSION,
        plan_id: "capacity-24h".into(),
        steps: vec![
            FaultStep {
                at_ms: 5_000,
                kind: FaultKind::DuplicateReport,
            },
            FaultStep {
                at_ms: 10_000,
                kind: FaultKind::IsolatedRecovery,
            },
        ],
    };
    drill.validate_against(&plan()).expect("drill");
    let missing = FaultDrill {
        steps: vec![FaultStep {
            at_ms: 5_000,
            kind: FaultKind::ProcessRestart,
        }],
        ..drill
    };
    assert_eq!(
        missing.validate_against(&plan()),
        Err(DrillError::MissingIsolationStep)
    );
}

fn bundle() -> RecoveryBundle {
    RecoveryBundle {
        schema_version: OPS_SCHEMA_VERSION,
        site_id: "lab".into(),
        captured_at_ms: 123,
        external_writes_blocked: true,
        site: persisted(),
        cursors: vec![FlowCursor {
            site_id: "lab".into(),
            flow_id: "cooling".into(),
            revision: 1,
            run_id: "run-1".into(),
            last_event_id: 1,
            state: FlowRunState::Running,
        }],
    }
}

#[test]
fn recovery_bundle_validates_only_isolated_consistent_state() {
    bundle()
        .validate_for_isolated_restore()
        .expect("isolated bundle");
    let mut live = bundle();
    live.external_writes_blocked = false;
    assert_eq!(
        live.validate_for_isolated_restore(),
        Err(RecoveryError::ExternalWritesMustBeBlocked)
    );
    let mut ahead = bundle();
    ahead.cursors[0].last_event_id = 2;
    assert_eq!(
        ahead.validate_for_isolated_restore(),
        Err(RecoveryError::CursorAhead {
            cursor: 2,
            last_event: 1,
        })
    );
}

#[test]
fn recovery_bundle_rejects_incompatible_documents_and_mixed_site_evidence() {
    let mut incompatible = bundle();
    incompatible.schema_version = OPS_SCHEMA_VERSION + 1;
    assert_eq!(
        incompatible.validate_for_isolated_restore(),
        Err(RecoveryError::SchemaVersion)
    );

    let mut other_event = bundle();
    other_event.site.events[0].topic = "iota/v1/other/fan-01/manifest".into();
    assert_eq!(
        other_event.validate_for_isolated_restore(),
        Err(RecoveryError::SiteMismatch)
    );

    let mut other_cursor = bundle();
    other_cursor.cursors[0].site_id = "other".into();
    assert_eq!(
        other_cursor.validate_for_isolated_restore(),
        Err(RecoveryError::SiteMismatch)
    );

    let mut duplicate = bundle();
    duplicate.cursors.push(duplicate.cursors[0].clone());
    assert_eq!(
        duplicate.validate_for_isolated_restore(),
        Err(RecoveryError::DuplicateCursor)
    );
}
