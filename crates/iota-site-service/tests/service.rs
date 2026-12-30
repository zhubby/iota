//! Local site service contract tests.

use iota_assistant::{FlowDraft, flow_digest};
use iota_device::{
    ADAPTER_CONTRACT_VERSION, AdapterCapabilities, AdapterDescriptor, AdapterDisposition,
    LinuxAgentBinding, LinuxAgentContract, LinuxAgentHealth, SerialGatewayBinding,
    SerialGatewayContract, SourceIdentity,
};
use iota_flow_graph::{NumericRange, PointBinding, PointCatalog, ValueKind};
use iota_site::{SiteEvent, SiteEventKind};
use iota_site_service::{CoolingSettings, DispatchOutcome, SiteService, cooling_flow};
use iota_storage::{FlowCursor, FlowRunState, OutboxState};
use std::collections::BTreeSet;
use std::{
    sync::{Arc, Barrier},
    thread,
};

const MANIFEST: &[u8] = br#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
const MANIFEST_TOPIC: &str = "iota/v1/lab/fan-01/manifest";
const AVAILABILITY_TOPIC: &str = "iota/v1/lab/fan-01/availability";
const REPORT_TOPIC: &str = "iota/v1/lab/fan-01/report";
const COMMAND_TOPIC: &str = "iota/v1/lab/fan-01/command";

fn catalog() -> PointCatalog {
    let mut catalog = PointCatalog::new();
    catalog.insert(
        "sensor-01/temperature",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("°C".into()),
            writable: false,
            range: Some(NumericRange {
                min: -40.0,
                max: 125.0,
            }),
        },
    );
    catalog.insert(
        "fan-01/power",
        PointBinding {
            kind: ValueKind::Boolean,
            unit: None,
            writable: true,
            range: None,
        },
    );
    catalog.insert(
        "fan-01/rpm",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("rpm".into()),
            writable: false,
            range: Some(NumericRange {
                min: 0.0,
                max: 5000.0,
            }),
        },
    );
    catalog
}

fn draft_json() -> String {
    r#"{
      "schema_version":1,"draft_id":"draft-1","site_id":"lab","flow_id":"cooling",
      "base_revision":0,"draft_revision":1,
      "flow":{"schema_version":1,"site_id":"lab","flow_id":"cooling","revision":1,"mode":"single",
        "nodes":[
          {"id":"temp","kind":"sample","point":"sensor-01/temperature","unit":"°C"},
          {"id":"hot","kind":"threshold","above":35,"reset_below":30,"hold_ms":30000,"max_gap_ms":15000},
          {"id":"start","kind":"set","point":"fan-01/power","value":true,"timeout_ms":5000},
          {"id":"spin","kind":"verify","point":"fan-01/rpm","unit":"rpm","op":"ge","value":600},
          {"id":"done","kind":"end","result":"confirmed"},
          {"id":"alarm","kind":"alert","code":"cooling_unconfirmed"}
        ],
        "edges":[["temp.sample","hot.in"],["hot.fire","start.in"],["start.confirmed","spin.in"],
          ["start.failed","alarm.in"],["start.timeout","alarm.in"],["spin.ok","done.in"],["spin.timeout","alarm.in"]]
      },
      "simulation":{"input_set_id":"cooling-v1","report_id":"offline-run-1"}
    }"#.into()
}

fn approval_json() -> String {
    let draft: FlowDraft = serde_json::from_str(&draft_json()).expect("draft");
    format!(
        r#"{{"schema_version":1,"approval_id":"approval-1","site_id":"lab","flow_id":"cooling",
          "base_revision":0,"draft_id":"draft-1","draft_revision":1,"flow_revision":1,
          "flow_digest":"{}","device_binding":["fan-01","sensor-01"],
          "simulation":{{"input_set_id":"cooling-v1","report_id":"offline-run-1"}},
          "policy_version":"policy-v1","approver_id":"operator-1",
          "approved_at_ms":1000,"expires_at_ms":5000}}"#,
        flow_digest(&draft.flow).expect("digest")
    )
}

fn report(seq: u64, power: bool, rpm: u64) -> String {
    format!(
        r#"{{"boot_id":8,"seq":{seq},"revision":1,"sampled_at_ms":1790000000000,"values":{{"power":{power},"rpm":{rpm}}}}}"#
    )
}

fn review_catalog() -> PointCatalog {
    let mut catalog = PointCatalog::new();
    catalog.insert(
        "thermo-a/temperature",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("°C".into()),
            writable: false,
            range: Some(NumericRange {
                min: -40.0,
                max: 125.0,
            }),
        },
    );
    catalog.insert(
        "blower-b/power",
        PointBinding {
            kind: ValueKind::Boolean,
            unit: None,
            writable: true,
            range: None,
        },
    );
    catalog.insert(
        "blower-b/rpm",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("rpm".into()),
            writable: false,
            range: Some(NumericRange {
                min: 0.0,
                max: 5000.0,
            }),
        },
    );
    catalog
}

fn draft_for_flow(flow_id: &str, flow: iota_flow_graph::FlowDefinition) -> FlowDraft {
    FlowDraft {
        schema_version: iota_assistant::DRAFT_SCHEMA_VERSION,
        draft_id: format!("{flow_id}-draft"),
        site_id: "lab".into(),
        flow_id: flow_id.into(),
        base_revision: 0,
        draft_revision: 1,
        flow,
        simulation: iota_assistant::SimulationReference {
            input_set_id: "cooling-m2b-v1".into(),
            report_id: String::new(),
        },
    }
}

fn read_only_descriptor(kind: iota_device::AdapterKind, adapter_id: &str) -> AdapterDescriptor {
    AdapterDescriptor {
        adapter_id: adapter_id.into(),
        version: "0.1.0".into(),
        kind,
        contract_version: ADAPTER_CONTRACT_VERSION,
        max_devices: 4,
        max_points_per_device: 4,
        capabilities: AdapterCapabilities::read_only(),
    }
}

#[test]
fn serial_and_linux_agent_frames_share_the_site_service_boundary() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    let mut gateway = SerialGatewayContract::new(
        read_only_descriptor(iota_device::AdapterKind::SerialGateway, "rs485"),
        "gw-01",
        [SerialGatewayBinding {
            gateway_id: "gw-01".into(),
            bus_id: "rs485-a".into(),
            address: 7,
            site_id: "lab".into(),
            device_id: "fan-01".into(),
        }],
    )
    .expect("gateway");
    gateway.start().expect("gateway start");
    let source = SourceIdentity::SerialGateway {
        gateway_id: "gw-01".into(),
        bus_id: "rs485-a".into(),
        address: 7,
    };
    assert_eq!(
        gateway
            .ingest_source_frame(
                source.clone(),
                iota_device::AdapterFrame {
                    received_at_ms: 10,
                    topic: MANIFEST_TOPIC.into(),
                    payload: MANIFEST.to_vec(),
                },
            )
            .expect("manifest"),
        AdapterDisposition::ManifestRegistered
    );
    service
        .ingest_adapter_frame(iota_device::AdapterFrame {
            received_at_ms: 10,
            topic: MANIFEST_TOPIC.into(),
            payload: MANIFEST.to_vec(),
        })
        .expect("site manifest");
    let mut agent = LinuxAgentContract::new(
        read_only_descriptor(iota_device::AdapterKind::LinuxAgent, "linux"),
        "host-01",
        [LinuxAgentBinding {
            agent_id: "host-01".into(),
            site_id: "lab".into(),
            device_id: "sensor-01".into(),
            points: BTreeSet::from(["temperature".into()]),
        }],
    )
    .expect("agent");
    agent.start().expect("agent start");
    let health = agent
        .report_health(20, LinuxAgentHealth::DiskLow)
        .expect("health");
    service
        .record_linux_agent_health(health)
        .expect("record health");
    assert_eq!(
        service.linux_agent_health().expect("health list")[0].code,
        "disk_low"
    );
    assert_eq!(service.snapshot(None).devices.len(), 1);
}

#[test]
fn interleaved_live_frames_preserve_sample_times_and_strict_replay() {
    let mut service = SiteService::open_in_memory("lab").unwrap();
    let disk = |at, kind: &str, payload: &[u8]| iota_device::AdapterFrame {
        received_at_ms: at,
        topic: format!("iota/v1/lab/host-disk/{kind}"),
        payload: payload.to_vec(),
    };
    service.ingest_live_frame(disk(1, "manifest",
        br#"{"revision":1,"points":{"disk_available_bytes":{"type":"number","unit":"B","access":"r"}}}"#)).unwrap();
    service
        .ingest_live_frame(disk(2, "availability", br#"{"online":true,"boot_id":1}"#))
        .unwrap();
    let report = disk(3, "report", br#"{"boot_id":1,"seq":1,"revision":1,"sampled_at_ms":3,"values":{"disk_available_bytes":0}}"#);
    // A newer frame from another worker wins the lock.
    service.ingest(4, MANIFEST_TOPIC, MANIFEST).unwrap();
    assert!(service.ingest_adapter_frame(report.clone()).is_err());
    let stored = service.ingest_live_frame(report.clone()).unwrap();
    assert_eq!(stored.received_at_ms, 4);
    assert_eq!(stored.payload, report.payload);
    assert!(service.ingest_live_frame(report).is_err());
    let persisted = service.persisted().unwrap();
    assert_eq!(persisted.events.len(), 4);
    assert_eq!(
        iota_site::SiteHub::restore(persisted).unwrap().snapshot(),
        service.snapshot(None)
    );
}

#[test]
fn service_restores_projection_and_exposes_only_transport_claims() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    service
        .ingest(100, MANIFEST_TOPIC, MANIFEST)
        .expect("manifest");
    service
        .ingest(110, AVAILABILITY_TOPIC, br#"{"boot_id":8,"online":true}"#)
        .expect("availability");
    service
        .ingest(120, REPORT_TOPIC, report(1, false, 0).as_bytes())
        .expect("report");
    service
        .ingest(
            130,
            COMMAND_TOPIC,
            br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":5000}"#,
        )
        .expect("command");

    let claimed = service.claim_commands(140, 1).expect("claim");
    assert_eq!(claimed[0].command_id, "cmd-1");
    assert!(
        service
            .finish_command("cmd-1", OutboxState::Sent)
            .expect("finish")
    );
    assert_eq!(
        service.snapshot(Some(140)).devices[0].commands[0].state,
        "awaiting_ack"
    );

    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-1".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    service.save_flow_cursor(&cursor).expect("cursor");
    assert_eq!(
        service
            .load_flow_cursor("cooling", 1, "run-1")
            .expect("load"),
        Some(cursor)
    );
}

#[test]
fn review_generates_cases_for_custom_points_and_keeps_alert_only_read_only() {
    let service = SiteService::open_in_memory("lab").expect("service");
    let settings = CoolingSettings {
        sensor: "thermo-a/temperature".into(),
        fan: "blower-b".into(),
        above: 35.0,
        reset_below: 30.0,
        hold_ms: 30_000,
        max_gap_ms: 15_000,
        timeout_ms: 5_000,
        rpm: 600.0,
        alert_only: false,
    };
    let draft = draft_for_flow(
        "custom-cooling",
        cooling_flow("lab", "custom-cooling", 1, &settings),
    );
    let review = service
        .review_draft_with_catalog(&draft, &review_catalog())
        .expect("custom review");
    assert!(review.eligible);
    assert_eq!(review.reads, vec!["blower-b/rpm", "thermo-a/temperature"]);
    assert_eq!(review.writes, vec!["blower-b/power"]);
    assert!(review.cases.iter().any(|case| case.name == "正常确认"));

    let alert_settings = CoolingSettings {
        alert_only: true,
        ..settings
    };
    let alert_flow = cooling_flow("lab", "alert-only", 1, &alert_settings);
    let alert_draft = draft_for_flow("alert-only", alert_flow);
    let alert_review = service
        .review_draft_with_catalog(&alert_draft, &review_catalog())
        .expect("alert-only review");
    assert!(alert_review.eligible);
    assert!(alert_review.writes.is_empty());
    assert!(alert_review.cases.iter().all(|case| case.actions == 0));
}

#[test]
fn catalog_digest_drift_blocks_reviewed_publish() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    let draft = draft_json();
    let approval = approval_json();
    let original_catalog = catalog();
    service
        .save_draft(&draft, &original_catalog, "operator-1", 1_000)
        .expect("save draft");
    service
        .record_saved_approval(
            "draft-1",
            &approval,
            &original_catalog,
            2_000,
            "policy-v1",
            "operator-1",
        )
        .expect("approve");

    let mut changed_catalog = original_catalog.clone();
    changed_catalog.insert(
        "fan-01/rpm",
        PointBinding {
            kind: ValueKind::Number,
            unit: Some("rpm".into()),
            writable: false,
            range: Some(NumericRange {
                min: 0.0,
                max: 4_000.0,
            }),
        },
    );
    assert!(matches!(
        service.publish_reviewed(
            &approval,
            &changed_catalog,
            2_100,
            "policy-v1",
            "operator-1",
            &original_catalog.digest(),
        ),
        Err(iota_site_service::ServiceError::Storage(
            iota_storage::StorageError::PublishedRevisionConflict
        ))
    ));
    assert!(service.active_flow("cooling").expect("active").is_none());
}

#[test]
fn manifest_revision_change_removes_previous_confirmation_from_live_catalog() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    service
        .ingest(100, MANIFEST_TOPIC, MANIFEST)
        .expect("manifest v1");
    service
        .confirm_device("fan-01", 1, "operator-1", 110)
        .expect("confirm v1");
    assert_eq!(service.confirmed_devices().expect("confirmations").len(), 1);
    assert!(
        service
            .live_catalog()
            .expect("catalog v1")
            .contains("fan-01/power")
    );

    service
        .ingest(
            120,
            MANIFEST_TOPIC,
            br#"{"revision":2,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#,
        )
        .expect("manifest v2");
    assert_eq!(
        service
            .confirmed_devices()
            .expect("confirmations")
            .get("fan-01"),
        Some(&1)
    );
    assert!(
        !service
            .live_catalog()
            .expect("catalog v2")
            .contains("fan-01/power")
    );
}

#[test]
fn service_atomically_commits_checkpoint_and_refreshes_projection() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    service
        .ingest(100, MANIFEST_TOPIC, MANIFEST)
        .expect("manifest");
    service
        .ingest(110, AVAILABILITY_TOPIC, br#"{"boot_id":8,"online":true}"#)
        .expect("availability");
    service
        .ingest(120, REPORT_TOPIC, report(1, false, 0).as_bytes())
        .expect("report");

    let command = SiteEvent {
        event_id: 4,
        received_at_ms: 130,
        kind: SiteEventKind::Command,
        topic: COMMAND_TOPIC.into(),
        payload: br#"{"boot_id":8,"revision":1,"command_id":"cmd-atomic","point":"power","value":true,"expires_at_ms":5000}"#.to_vec(),
    };
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "run-atomic".into(),
        last_event_id: 4,
        state: FlowRunState::Running,
    };
    service
        .commit_flow_checkpoint(&cursor, &[command])
        .expect("checkpoint");

    assert_eq!(service.snapshot(None).last_event_id, 4);
    assert_eq!(
        service
            .claim_commands(140, 1)
            .expect("claim")
            .first()
            .expect("command")
            .command_id,
        "cmd-atomic"
    );
    assert_eq!(
        service
            .load_flow_cursor("cooling", 1, "run-atomic")
            .expect("load")
            .expect("cursor"),
        cursor
    );
}

#[test]
fn dispatch_pending_persists_bounded_transport_outcomes() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    service
        .ingest(100, MANIFEST_TOPIC, MANIFEST)
        .expect("manifest");
    service
        .ingest(110, AVAILABILITY_TOPIC, br#"{"boot_id":8,"online":true}"#)
        .expect("availability");
    service
        .ingest(120, REPORT_TOPIC, report(1, false, 0).as_bytes())
        .expect("report");
    for (index, (device_id, command_id)) in [
        ("fan-01", "cmd-sent"),
        ("fan-02", "cmd-uncertain"),
        ("fan-03", "cmd-failed"),
    ]
    .into_iter()
    .enumerate()
    {
        let base_time = 140 + index as u64 * 4;
        if device_id != "fan-01" {
            let device_manifest_topic = format!("iota/v1/lab/{device_id}/manifest");
            let device_availability_topic = format!("iota/v1/lab/{device_id}/availability");
            let device_report_topic = format!("iota/v1/lab/{device_id}/report");
            service
                .ingest(base_time + 1, &device_manifest_topic, MANIFEST)
                .expect("device manifest");
            service
                .ingest(
                    base_time + 2,
                    &device_availability_topic,
                    br#"{"boot_id":8,"online":true}"#,
                )
                .expect("device availability");
            service
                .ingest(
                    base_time + 3,
                    &device_report_topic,
                    report(1, false, 0).as_bytes(),
                )
                .expect("device report");
        }
        let payload = format!(
            r#"{{"boot_id":8,"revision":1,"command_id":"{command_id}","point":"power","value":true,"expires_at_ms":5000}}"#
        );
        let command_topic = format!("iota/v1/lab/{device_id}/command");
        service
            .ingest(
                if device_id == "fan-01" {
                    base_time
                } else {
                    base_time + 4
                },
                &command_topic,
                payload.as_bytes(),
            )
            .expect("command");
    }

    let first = service
        .dispatch_pending(140, 2, |item| {
            assert!(item.topic.ends_with("/command"));
            match item.command_id.as_str() {
                "cmd-sent" => DispatchOutcome::Sent,
                "cmd-uncertain" => DispatchOutcome::Uncertain,
                _ => panic!("unexpected first batch command"),
            }
        })
        .expect("first dispatch");
    assert_eq!(first.expired, 0);
    assert_eq!(first.claimed, 2);
    assert_eq!(first.records.len(), 2);
    assert_eq!(service.persisted().expect("persisted").events.len(), 12);

    let second = service
        .dispatch_pending(141, 2, |item| {
            assert_eq!(item.command_id, "cmd-failed");
            DispatchOutcome::Failed
        })
        .expect("second dispatch");
    assert_eq!(second.claimed, 1);
    assert_eq!(
        service
            .command("cmd-sent")
            .expect("sent command")
            .expect("outbox item")
            .state,
        OutboxState::Sent
    );
    assert_eq!(
        service
            .command("cmd-uncertain")
            .expect("uncertain command")
            .expect("outbox item")
            .state,
        OutboxState::Uncertain
    );
}

#[test]
fn service_records_and_publishes_approval_without_device_io() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    let draft = draft_json();
    let approval = approval_json();
    assert_eq!(
        service
            .record_approval(
                &draft,
                &approval,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1"
            )
            .expect("record approval"),
        "approval-1"
    );
    assert_eq!(service.list_approval_audit().expect("audit").len(), 1);
    let published = service
        .publish_approved_flow(
            &draft,
            &approval,
            &catalog(),
            2_000,
            "policy-v1",
            "operator-1",
        )
        .expect("publish");
    assert_eq!(published.flow_id, "cooling");
    assert_eq!(published.revision, 1);
    assert_eq!(service.list_approval_audit().expect("audit").len(), 2);
    assert_eq!(
        service
            .active_flow("cooling")
            .expect("active")
            .expect("release")
            .approval_id,
        "approval-1"
    );
    assert!(matches!(
        service.publish_approved_flow(
            &draft,
            &approval,
            &catalog(),
            2_000,
            "policy-v1",
            "operator-1",
        ),
        Err(iota_site_service::ServiceError::Storage(
            iota_storage::StorageError::ApprovalAlreadyConsumed(id)
        )) if id == "approval-1"
    ));
    assert!(service.persisted().expect("events").events.is_empty());
}

#[test]
fn drafts_and_approvals_restore_after_service_reopen_and_replay_idempotently() {
    let directory = tempfile::tempdir().expect("isolated SQLite directory");
    let path = directory.path().join("site.sqlite");
    let draft = draft_json();
    let approval = approval_json();
    {
        let mut service = SiteService::open(&path, "lab").expect("open");
        service
            .save_draft(&draft, &catalog(), "operator-1", 1_000)
            .expect("save draft");
        service
            .save_draft(&draft, &catalog(), "operator-1", 2_000)
            .expect("replay draft");
        assert_eq!(
            service
                .load_draft("draft-1", "operator-1")
                .expect("draft")
                .expect("present")
                .updated_at_ms,
            1_000
        );
        service
            .record_saved_approval(
                "draft-1",
                &approval,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1",
            )
            .expect("approval");
        service
            .record_saved_approval(
                "draft-1",
                &approval,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1",
            )
            .expect("replay approval");
    }
    {
        let service = SiteService::open(&path, "lab").expect("reopen");
        assert_eq!(
            service
                .load_draft("draft-1", "operator-1")
                .expect("draft")
                .expect("present")
                .draft_revision,
            1
        );
        let audit = service.list_approval_audit().expect("audit");
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].action, "approved");
    }
}

#[test]
fn service_rejects_modified_draft_before_storage_mutation() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    let draft = draft_json();
    let approval = approval_json();
    let changed = draft.replace("\"above\":35", "\"above\":36");
    assert!(matches!(
        service.record_approval(
            &changed,
            &approval,
            &catalog(),
            2_000,
            "policy-v1",
            "operator-1"
        ),
        Err(iota_site_service::ServiceError::ApprovalValidation(
            iota_assistant::ApprovalValidationError::FlowDigestMismatch
        ))
    ));
    assert!(service.list_approval_audit().expect("audit").is_empty());
}

#[test]
fn service_discards_owned_draft_without_device_io() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    service
        .save_draft(&draft_json(), &catalog(), "operator-1", 1_000)
        .expect("save");
    service
        .discard_draft("draft-1", "operator-1", "operator-1", 1_100)
        .expect("discard");
    assert!(
        service
            .load_draft("draft-1", "operator-1")
            .expect("load")
            .is_none()
    );
    assert!(service.persisted().expect("events").events.is_empty());
    assert!(matches!(
        service.save_draft(&draft_json(), &catalog(), "operator-1", 1_200),
        Err(iota_site_service::ServiceError::Storage(
            iota_storage::StorageError::DraftDiscarded(id)
        )) if id == "draft-1"
    ));
    assert_eq!(
        service
            .draft_discard_audit("draft-1")
            .expect("audit")
            .expect("discard audit")
            .occurred_at_ms,
        1_100
    );
    assert!(matches!(
        service.discard_draft("draft-1", "operator-1", "operator-1", 1_300),
        Err(iota_site_service::ServiceError::Storage(
            iota_storage::StorageError::DraftDiscarded(id)
        )) if id == "draft-1"
    ));
}

#[test]
fn approval_revocation_rejects_changed_immutable_payload() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    service
        .save_draft(&draft_json(), &catalog(), "operator-1", 1_000)
        .expect("save");
    service
        .record_saved_approval(
            "draft-1",
            &approval_json(),
            &catalog(),
            2_000,
            "policy-v1",
            "operator-1",
        )
        .expect("approve");
    let changed = approval_json().replace("cooling-v1", "forged-input-set");
    assert!(matches!(
        service.revoke_approval(&changed, 2_100, "operator-1"),
        Err(iota_site_service::ServiceError::Storage(
            iota_storage::StorageError::InvalidApprovalAction
        ))
    ));
    assert_eq!(service.list_approval_audit().expect("audit").len(), 1);
    service
        .revoke_approval(&approval_json(), 2_100, "operator-1")
        .expect("revoke");
}

#[test]
fn revoked_approval_cannot_publish() {
    let mut service = SiteService::open_in_memory("lab").expect("service");
    service
        .save_draft(&draft_json(), &catalog(), "operator-1", 1_000)
        .expect("save");
    service
        .record_saved_approval(
            "draft-1",
            &approval_json(),
            &catalog(),
            2_000,
            "policy-v1",
            "operator-1",
        )
        .expect("approve");
    service
        .revoke_approval(&approval_json(), 2_100, "operator-1")
        .expect("revoke");
    assert!(matches!(
        service.publish_saved_flow(&approval_json(), &catalog(), 2_200, "policy-v1", "operator-1"),
        Err(iota_site_service::ServiceError::Storage(
            iota_storage::StorageError::ApprovalRevoked(id)
        )) if id == "approval-1"
    ));
    assert_eq!(
        service
            .list_approval_audit()
            .expect("audit")
            .iter()
            .filter(|entry| entry.action == "revoked")
            .count(),
        1
    );
}

#[test]
fn discard_and_revoke_remain_conflicts_after_service_reopen() {
    let directory = tempfile::tempdir().expect("isolated SQLite directory");
    let path = directory.path().join("site.sqlite");
    let draft = draft_json();
    let approval = approval_json();
    {
        let mut service = SiteService::open(&path, "lab").expect("open");
        service
            .save_draft(&draft, &catalog(), "operator-1", 1_000)
            .expect("save");
        service
            .discard_draft("draft-1", "operator-1", "operator-1", 1_100)
            .expect("discard");
        let repeated_discard = service.discard_draft("draft-1", "operator-1", "operator-1", 1_200);
        assert!(matches!(
            repeated_discard,
            Err(iota_site_service::ServiceError::Storage(
                iota_storage::StorageError::DraftDiscarded(id)
            )) if id == "draft-1"
        ));

        // Recreate the draft under a different identity is permanently
        // rejected by the durable tombstone.
        assert!(matches!(
            service.save_draft(&draft, &catalog(), "operator-1", 1_300),
            Err(iota_site_service::ServiceError::Storage(
                iota_storage::StorageError::DraftDiscarded(id)
            )) if id == "draft-1"
        ));
    }
    {
        let mut service = SiteService::open(&path, "lab").expect("reopen");
        assert!(
            service
                .load_draft("draft-1", "operator-1")
                .expect("load")
                .is_none()
        );
        assert!(matches!(
            service.discard_draft("draft-1", "operator-1", "operator-1", 1_400),
            Err(iota_site_service::ServiceError::Storage(
                iota_storage::StorageError::DraftDiscarded(id)
            )) if id == "draft-1"
        ));

        service
            .save_draft(&draft, &catalog(), "operator-2", 1_500)
            .expect_err("discarded draft ID must remain sealed");
    }

    // Approval revocation remains durable and a replay cannot append a second
    // lifecycle row after the process is rebuilt.
    let directory = tempfile::tempdir().expect("isolated SQLite directory");
    let path = directory.path().join("site.sqlite");
    {
        let mut service = SiteService::open(&path, "lab").expect("open");
        service
            .save_draft(&draft, &catalog(), "operator-1", 1_000)
            .expect("save");
        service
            .record_saved_approval(
                "draft-1",
                &approval,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1",
            )
            .expect("approve");
        service
            .revoke_approval(&approval, 2_100, "operator-1")
            .expect("revoke");
    }
    {
        let mut service = SiteService::open(&path, "lab").expect("reopen");
        assert!(matches!(
            service.revoke_approval(&approval, 2_200, "operator-1"),
            Err(iota_site_service::ServiceError::Storage(
                iota_storage::StorageError::ApprovalRevoked(id)
            )) if id == "approval-1"
        ));
        assert_eq!(
            service
                .list_approval_audit()
                .expect("audit")
                .iter()
                .filter(|entry| entry.approval_id == "approval-1")
                .count(),
            2
        );
    }
}

#[test]
fn approval_replay_with_changed_immutable_fields_is_a_conflict_after_restart() {
    let directory = tempfile::tempdir().expect("isolated SQLite directory");
    let path = directory.path().join("site.sqlite");
    let draft = draft_json();
    let approval = approval_json();
    {
        let mut service = SiteService::open(&path, "lab").expect("open");
        service
            .save_draft(&draft, &catalog(), "operator-1", 1_000)
            .expect("save");
        service
            .record_saved_approval(
                "draft-1",
                &approval,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1",
            )
            .expect("approve");
    }
    let mut changed: serde_json::Value = serde_json::from_str(&approval).expect("approval json");
    changed["device_binding"] = serde_json::json!(["fan-01"]);
    let changed = serde_json::to_string(&changed).expect("changed approval");
    {
        let mut service = SiteService::open(&path, "lab").expect("reopen");
        assert!(matches!(
            service.record_saved_approval(
                "draft-1",
                &changed,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1",
            ),
            Err(iota_site_service::ServiceError::Storage(
                iota_storage::StorageError::ApprovalAuditConflict(id)
            )) if id == "approval-1"
        ));
        assert_eq!(service.list_approval_audit().expect("audit").len(), 1);
    }
}

#[test]
fn updating_a_persisted_draft_invalidates_the_previous_approval_after_restart() {
    let directory = tempfile::tempdir().expect("isolated SQLite directory");
    let path = directory.path().join("site.sqlite");
    let original = draft_json();
    let approval = approval_json();
    let updated = original
        .replace("\"draft_revision\":1", "\"draft_revision\":2")
        .replace("\"above\":35", "\"above\":36");
    {
        let mut service = SiteService::open(&path, "lab").expect("open");
        service
            .save_draft(&original, &catalog(), "operator-1", 1_000)
            .expect("save original");
        service
            .record_saved_approval(
                "draft-1",
                &approval,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1",
            )
            .expect("approve original");
        service
            .save_draft(&updated, &catalog(), "operator-1", 2_100)
            .expect("save updated");
    }
    {
        let mut service = SiteService::open(&path, "lab").expect("reopen");
        assert!(matches!(
            service.publish_saved_flow(&approval, &catalog(), 2_200, "policy-v1", "operator-1"),
            Err(iota_site_service::ServiceError::ApprovalValidation(_))
        ));
        assert!(service.active_flow("cooling").expect("active").is_none());
        assert_eq!(service.list_approval_audit().expect("audit").len(), 1);
    }
}

#[test]
fn repeated_publish_after_service_reopen_is_a_single_use_conflict() {
    let directory = tempfile::tempdir().expect("isolated SQLite directory");
    let path = directory.path().join("site.sqlite");
    let draft = draft_json();
    let approval = approval_json();
    let first_release;
    {
        let mut service = SiteService::open(&path, "lab").expect("open");
        service
            .save_draft(&draft, &catalog(), "operator-1", 1_000)
            .expect("save");
        service
            .record_saved_approval(
                "draft-1",
                &approval,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1",
            )
            .expect("approve");
        first_release = service
            .publish_saved_flow(&approval, &catalog(), 2_100, "policy-v1", "operator-1")
            .expect("publish");
        assert_eq!(service.list_approval_audit().expect("audit").len(), 2);
    }
    {
        let mut service = SiteService::open(&path, "lab").expect("reopen");
        let active = service
            .active_flow("cooling")
            .expect("active")
            .expect("release");
        assert_eq!(active.flow_id, first_release.flow_id);
        assert_eq!(active.revision, first_release.revision);
        assert_eq!(active.approval_id, first_release.approval_id);
        assert_eq!(active.draft_id, "draft-1");
        assert_eq!(active.published_at_ms, 2_100);
        assert!(matches!(
            service.publish_saved_flow(&approval, &catalog(), 2_200, "policy-v1", "operator-1"),
            Err(iota_site_service::ServiceError::Storage(
                iota_storage::StorageError::ApprovalAlreadyConsumed(id)
            )) if id == "approval-1"
        ));
        let audit = service.list_approval_audit().expect("audit");
        assert_eq!(audit.len(), 2);
        assert_eq!(
            audit
                .iter()
                .filter(|entry| entry.action == "published")
                .count(),
            1
        );
    }
}

#[test]
fn concurrent_publishers_have_one_winner_and_one_consumed_conflict() {
    let directory = tempfile::tempdir().expect("isolated SQLite directory");
    let path = directory.path().join("site.sqlite");
    let draft = draft_json();
    let approval = approval_json();
    {
        let mut service = SiteService::open(&path, "lab").expect("seed open");
        service
            .save_draft(&draft, &catalog(), "operator-1", 1_000)
            .expect("save");
        service
            .record_saved_approval(
                "draft-1",
                &approval,
                &catalog(),
                2_000,
                "policy-v1",
                "operator-1",
            )
            .expect("approve");
    }

    let left = SiteService::open(&path, "lab").expect("left open");
    let right = SiteService::open(&path, "lab").expect("right open");
    let barrier = Arc::new(Barrier::new(3));
    let left_barrier = Arc::clone(&barrier);
    let right_barrier = Arc::clone(&barrier);
    let left_approval = approval.clone();
    let right_approval = approval.clone();
    let left_handle = thread::spawn(move || {
        let mut service = left;
        left_barrier.wait();
        service.publish_saved_flow(
            &left_approval,
            &catalog(),
            2_100,
            "policy-v1",
            "operator-left",
        )
    });
    let right_handle = thread::spawn(move || {
        let mut service = right;
        right_barrier.wait();
        service.publish_saved_flow(
            &right_approval,
            &catalog(),
            2_100,
            "policy-v1",
            "operator-right",
        )
    });
    barrier.wait();

    let left_result = left_handle.join().expect("left thread");
    let right_result = right_handle.join().expect("right thread");
    assert_eq!(
        usize::from(left_result.is_ok()) + usize::from(right_result.is_ok()),
        1
    );
    let conflict = if left_result.is_err() {
        left_result
    } else {
        right_result
    };
    assert!(matches!(
        conflict,
        Err(iota_site_service::ServiceError::Storage(
            iota_storage::StorageError::ApprovalAlreadyConsumed(id)
        )) if id == "approval-1"
    ));

    let service = SiteService::open(&path, "lab").expect("reopen");
    let active = service
        .active_flow("cooling")
        .expect("active")
        .expect("published flow");
    assert_eq!(active.revision, 1);
    assert_eq!(active.approval_id, "approval-1");
    let audit = service.list_approval_audit().expect("audit");
    assert_eq!(audit.len(), 2);
    assert_eq!(
        audit
            .iter()
            .filter(|entry| entry.action == "published")
            .count(),
        1
    );
}

#[test]
fn linux_agent_alert_pages_survive_reopen_and_isolate_sites_in_one_store() {
    use iota_storage::HealthAlertQuery;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alerts.sqlite");
    let mut lab = SiteService::open(&path, "lab").unwrap();
    let mut other = SiteService::open(&path, "other").unwrap();
    for time in [0, 1, 2, i64::MAX as u64] {
        lab.record_linux_agent_status("host-01", "disk_low", time)
            .unwrap();
        other
            .record_linux_agent_status("host-01", "disk_low", time)
            .unwrap();
    }
    let mut query = HealthAlertQuery {
        limit: 2,
        ..Default::default()
    };
    let first = lab.query_linux_agent_alerts(&query).unwrap();
    assert_eq!(first.items[0].occurred_at_ms, i64::MAX as u64);
    assert_eq!(first.items[1].occurred_at_ms, 2);
    assert!(first.items.iter().all(|a| a.site_id == "lab"));
    drop(lab);
    let mut lab = SiteService::open(&path, "lab").unwrap();
    // Insertions on the newer side of the cursor must not shift the next page.
    lab.record_linux_agent_status("host-01", "disk_low", 3)
        .unwrap();
    query.before = Some(first.next_cursor.unwrap());
    let page = lab.query_linux_agent_alerts(&query).unwrap();
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.items[0].occurred_at_ms, 1);
    assert_eq!(page.items[1].occurred_at_ms, 0);
    assert!(page.items.iter().all(|a| a.site_id == "lab"));
    assert!(page.next_cursor.is_none());
    query.limit = 0;
    assert!(lab.query_linux_agent_alerts(&query).is_err());
    assert!(lab.persisted().unwrap().events.is_empty());
    assert!(lab.claim_commands(0, 1).unwrap().is_empty());
}

#[test]
fn operation_history_is_site_bound_and_keeps_pending_attempts_after_restart() {
    use iota_storage::OperationStart;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("operations.sqlite");
    let mut lab = SiteService::open(&path, "lab").unwrap();
    let mut other = SiteService::open(&path, "other").unwrap();
    let mut start = OperationStart {
        actor_id: "before-rotation".into(),
        roles: Vec::new(),
        action: "draft.save".into(),
        resource: "/api/v1/sites/{site_id}/drafts".into(),
        recorded_at_ms: 10,
    };
    let first = lab.begin_operation(&start).unwrap();
    assert!(other.finish_operation(first, 200, None).is_err());
    lab.finish_operation(first, 201, Some("draft-1")).unwrap();
    start.actor_id = "new-user".into();
    start.roles.push("editor".into());
    let pending = lab.begin_operation(&start).unwrap();
    drop(lab);
    let mut lab = SiteService::open(&path, "lab").unwrap();
    assert!(other.operations(None, None, 10).unwrap().items.is_empty());
    let page = lab.operations(None, None, 1).unwrap();
    let entry = &page.items[0];
    assert_eq!(entry.id, pending);
    assert_eq!(entry.start, start);
    assert_eq!(entry.status_code, None);
    assert_eq!(entry.target, None);
    let old = lab
        .operations(Some("before-rotation"), page.next_before_id, 1)
        .unwrap();
    assert_eq!(old.items[0].id, first);
    assert_eq!(old.items[0].status_code, Some(201));
    assert_eq!(old.items[0].target.as_deref(), Some("draft-1"));
    assert!(old.items[0].start.roles.is_empty());
    assert!(lab.finish_operation(first, 403, None).is_err());
    assert!(lab.persisted().unwrap().events.is_empty());
    assert!(lab.claim_commands(10, 1).unwrap().is_empty());
}

#[test]
fn account_changes_are_site_bound_and_visible_to_open_connections() {
    use iota_storage::AccountRecord;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("accounts.sqlite");
    let mut lab = SiteService::open(&path, "lab").unwrap();
    let observer = SiteService::open(&path, "lab").unwrap();
    let mut other = SiteService::open(&path, "other").unwrap();
    let admin = AccountRecord {
        actor_id: "admin".into(),
        roles: vec!["admin".into()],
        enabled: true,
        token_hash: Some([1; 32]),
        token_expires_at_ms: Some(10_000),
        revision: 1,
    };
    let mut guest = AccountRecord {
        actor_id: "guest".into(),
        roles: vec!["viewer".into()],
        token_hash: Some([2; 32]),
        ..admin.clone()
    };
    lab.initialize_accounts(&[admin.clone(), guest.clone()])
        .unwrap();
    assert!(observer.has_accounts().unwrap());
    assert!(observer.account_by_token(&[2; 32]).unwrap().as_ref() == Some(&guest));
    assert!(!other.has_accounts().unwrap());
    assert!(other.account_by_token(&[2; 32]).unwrap().is_none());
    assert!(other.account("guest").unwrap().is_none());
    assert!(observer.accounts().unwrap() == [admin.clone(), guest.clone()]);
    assert!(other.accounts().unwrap().is_empty());
    other
        .initialize_accounts(&[admin.clone(), guest.clone()])
        .unwrap();
    let before = other.accounts().unwrap();
    guest.revision = 2;
    guest.token_hash = None;
    guest.token_expires_at_ms = None;
    lab.change_account(&guest, "admin", 1, "account.revoke", 11)
        .unwrap();
    assert!(observer.account_by_token(&[2; 32]).unwrap().is_none());
    assert!(observer.account("guest").unwrap().as_ref() == Some(&guest));
    assert!(other.account_by_token(&[2; 32]).unwrap().is_some());
    assert!(observer.accounts().unwrap() == [admin, guest]);
    assert!(other.accounts().unwrap() == before);
    drop(lab);
    let mut lab = SiteService::open(&path, "lab").unwrap();
    assert!(lab.accounts().unwrap() == observer.accounts().unwrap());
    assert!(lab.persisted().unwrap().events.is_empty());
    assert!(lab.claim_commands(11, 1).unwrap().is_empty());
}
