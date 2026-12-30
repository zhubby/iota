//! Contract tests for the offline assistant answer validator.

use iota_assistant::{
    AnswerResult, ApprovalValidationError, DraftValidationError, FlowDraft, ValidationError,
    expected_result, flow_digest, validate_answer, validate_approval, validate_flow_draft,
};
use iota_flow_graph::{NumericRange, PointBinding, PointCatalog, ValueKind};
use std::fs;

fn fixture(name: &str) -> String {
    fs::read_to_string(format!("../../examples/{name}.json")).expect("fixture")
}

#[test]
fn validates_stalled_answer_and_derives_unverified() {
    let scenario = fixture("stalled");
    assert_eq!(
        expected_result(&scenario).expect("derive"),
        (1, 35_000, AnswerResult::Unverified)
    );
    let answer = r#"{
      "source":"examples/stalled.json",
      "command_id":1,
      "result":"Unverified",
      "deadline_ms":35000,
      "evidence":[
        {"event_index":3,"at_ms":30000,"role":"trigger"},
        {"event_index":4,"at_ms":30100,"role":"readback","power":true,"rpm":0},
        {"event_index":5,"at_ms":30500,"role":"ack","report_seq":8}
      ],
      "missing":["rpm_at_least_600_before_deadline"]
    }"#;
    validate_answer("examples/stalled.json", &scenario, answer).expect("valid answer");
}

#[test]
fn validates_verified_answer() {
    let scenario = fixture("cooling");
    let answer = r#"{
      "source":"examples/cooling.json",
      "command_id":1,
      "result":"Verified",
      "deadline_ms":35000,
      "evidence":[
        {"event_index":5,"at_ms":30000,"role":"trigger"},
        {"event_index":7,"at_ms":30200,"role":"readback","power":true,"rpm":0},
        {"event_index":6,"at_ms":30100,"role":"ack","report_seq":8},
        {"event_index":8,"at_ms":30500,"role":"readback","power":true,"rpm":1260}
      ],
      "missing":[]
    }"#;
    validate_answer("examples/cooling.json", &scenario, answer).expect("valid answer");
}

#[test]
fn rejects_forged_terminal_state_and_values() {
    let scenario = fixture("stalled");
    let answer = r#"{
      "source":"examples/stalled.json",
      "command_id":1,
      "result":"Verified",
      "deadline_ms":35000,
      "evidence":[
        {"event_index":3,"at_ms":30000,"role":"trigger"},
        {"event_index":4,"at_ms":30100,"role":"readback","power":true,"rpm":600},
        {"event_index":5,"at_ms":30500,"role":"ack","report_seq":8}
      ],
      "missing":[]
    }"#;
    assert_eq!(
        validate_answer("examples/stalled.json", &scenario, answer),
        Err(ValidationError::ResultMismatch)
    );
}

#[test]
fn rejects_wrong_event_index_and_unknown_fields() {
    let scenario = fixture("stalled");
    let answer = r#"{
      "source":"examples/stalled.json",
      "command_id":1,
      "result":"Unverified",
      "deadline_ms":35000,
      "evidence":[
        {"event_index":99,"at_ms":30000,"role":"trigger"},
        {"event_index":4,"at_ms":30100,"role":"readback","power":true,"rpm":0},
        {"event_index":5,"at_ms":30500,"role":"ack","report_seq":8}
      ],
      "missing":["rpm_at_least_600_before_deadline"],
      "approved":true
    }"#;
    assert!(matches!(
        validate_answer("examples/stalled.json", &scenario, answer),
        Err(ValidationError::Json(_))
    ));
}

#[test]
fn validates_missing_ack_as_unknown() {
    let scenario = fixture("stalled").replace(
        r#"{"at_ms": 30500, "input": {"type": "applied", "boot_id": 8, "command_id": 1, "report_seq": 8}}"#,
        r#"{"at_ms": 30500, "input": {"type": "tick"}}"#,
    );
    let answer = r#"{
      "source":"synthetic-missing-ack",
      "command_id":1,
      "result":"Unknown",
      "deadline_ms":35000,
      "evidence":[{"event_index":3,"at_ms":30000,"role":"trigger"}],
      "missing":["matching_ack_before_deadline"]
    }"#;
    validate_answer("synthetic-missing-ack", &scenario, answer).expect("valid unknown answer");
}

fn draft_catalog() -> PointCatalog {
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

fn draft_json(extra: &str) -> String {
    format!(
        r#"{{
          "schema_version":1,
          "draft_id":"draft-1",
          "site_id":"lab",
          "flow_id":"cooling",
          "base_revision":1,
          "draft_revision":1,
          "flow":{{
            "schema_version":1,"site_id":"lab","flow_id":"cooling","revision":2,"mode":"single",
            "nodes":[
              {{"id":"temp","kind":"sample","point":"sensor-01/temperature","unit":"°C"}},
              {{"id":"hot","kind":"threshold","above":35,"reset_below":30,"hold_ms":30000,"max_gap_ms":15000}},
              {{"id":"start","kind":"set","point":"fan-01/power","value":true,"timeout_ms":5000}},
              {{"id":"spin","kind":"verify","point":"fan-01/rpm","unit":"rpm","op":"ge","value":600}},
              {{"id":"done","kind":"end","result":"confirmed"}},
              {{"id":"alarm","kind":"alert","code":"cooling_unconfirmed"}}
            ],
            "edges":[["temp.sample","hot.in"],["hot.fire","start.in"],["start.confirmed","spin.in"],["start.failed","alarm.in"],["start.timeout","alarm.in"],["spin.ok","done.in"],["spin.timeout","alarm.in"]]
          }},
          "simulation":{{"input_set_id":"cooling-v1","report_id":"offline-run-1"}}{extra}
        }}"#
    )
}

#[test]
fn validates_unpublished_flow_draft_against_catalog() {
    let validated = validate_flow_draft(&draft_json(""), &draft_catalog()).expect("draft");
    assert_eq!(validated.draft_id, "draft-1");
    assert_eq!(validated.compiled.revision, 2);
    assert_eq!(validated.compiled.write_points, vec!["fan-01/power"]);
}

#[test]
fn draft_rejects_revision_conflict_and_forged_approval_fields() {
    let conflict = draft_json("").replace("\"base_revision\":1", "\"base_revision\":2");
    assert_eq!(
        validate_flow_draft(&conflict, &draft_catalog()),
        Err(DraftValidationError::RevisionConflict)
    );
    let forged = draft_json(",\"approved\":true");
    assert!(matches!(
        validate_flow_draft(&forged, &draft_catalog()),
        Err(DraftValidationError::Json(_))
    ));
}

fn approval_json(draft: &str, extra: &str) -> String {
    let draft: FlowDraft = serde_json::from_str(draft).expect("draft JSON");
    format!(
        r#"{{
          "schema_version":1,
          "approval_id":"approval-1",
          "site_id":"{}",
          "flow_id":"{}",
          "base_revision":{},
          "draft_id":"{}",
          "draft_revision":{},
          "flow_revision":{},
          "flow_digest":"{}",
          "device_binding":["fan-01","sensor-01"],
          "simulation":{{"input_set_id":"{}","report_id":"{}"}},
          "policy_version":"policy-v1",
          "approver_id":"operator-1",
          "approved_at_ms":1000,
          "expires_at_ms":5000{}
        }}"#,
        draft.site_id,
        draft.flow_id,
        draft.base_revision,
        draft.draft_id,
        draft.draft_revision,
        draft.flow.revision,
        flow_digest(&draft.flow).expect("flow digest"),
        draft.simulation.input_set_id,
        draft.simulation.report_id,
        extra
    )
}

#[test]
fn validates_immutable_approval_against_current_draft_and_policy() {
    let draft = draft_json("");
    let approval = approval_json(&draft, "");
    let validated = validate_approval(&draft, &approval, &draft_catalog(), 2_000, "policy-v1")
        .expect("approval");
    assert_eq!(validated.approval_id, "approval-1");
    assert_eq!(validated.draft_id, "draft-1");
    assert_eq!(validated.compiled.write_points, vec!["fan-01/power"]);
    assert_eq!(validated.expires_at_ms, 5_000);
}

#[test]
fn approval_is_invalid_after_draft_content_changes() {
    let draft = draft_json("");
    let approval = approval_json(&draft, "");
    let changed = draft.replace("\"above\":35", "\"above\":36");
    assert_eq!(
        validate_approval(&changed, &approval, &draft_catalog(), 2_000, "policy-v1"),
        Err(ApprovalValidationError::FlowDigestMismatch)
    );
}

#[test]
fn approval_rechecks_policy_and_expiry() {
    let draft = draft_json("");
    let approval = approval_json(&draft, "");
    assert_eq!(
        validate_approval(&draft, &approval, &draft_catalog(), 2_000, "policy-v2"),
        Err(ApprovalValidationError::PolicyMismatch)
    );
    assert_eq!(
        validate_approval(&draft, &approval, &draft_catalog(), 5_000, "policy-v1"),
        Err(ApprovalValidationError::Expired)
    );
    assert_eq!(
        validate_approval(&draft, &approval, &draft_catalog(), 500, "policy-v1"),
        Err(ApprovalValidationError::NotYetValid)
    );
}

#[test]
fn approval_rejects_forged_status_and_wrong_binding() {
    let draft = draft_json("");
    let forged = approval_json(&draft, ",\"approved\":true");
    assert!(matches!(
        validate_approval(&draft, &forged, &draft_catalog(), 2_000, "policy-v1"),
        Err(ApprovalValidationError::Json(_))
    ));

    let wrong_binding = approval_json(&draft, "").replace(
        "\"device_binding\":[\"fan-01\",\"sensor-01\"]",
        "\"device_binding\":[\"fan-01\"]",
    );
    assert_eq!(
        validate_approval(&draft, &wrong_binding, &draft_catalog(), 2_000, "policy-v1",),
        Err(ApprovalValidationError::DeviceBindingMismatch)
    );
}

#[test]
fn approval_rejects_revision_and_evidence_drift() {
    let draft = draft_json("");
    let approval = approval_json(&draft, "");
    let wrong_revision = approval.replace("\"draft_revision\":1", "\"draft_revision\":2");
    assert_eq!(
        validate_approval(
            &draft,
            &wrong_revision,
            &draft_catalog(),
            2_000,
            "policy-v1"
        ),
        Err(ApprovalValidationError::RevisionMismatch)
    );
    let wrong_report = approval.replace("offline-run-1", "offline-run-2");
    assert_eq!(
        validate_approval(&draft, &wrong_report, &draft_catalog(), 2_000, "policy-v1"),
        Err(ApprovalValidationError::SimulationMismatch)
    );
    let invalid_expiry = approval.replace("\"expires_at_ms\":5000", "\"expires_at_ms\":1000");
    assert_eq!(
        validate_approval(
            &draft,
            &invalid_expiry,
            &draft_catalog(),
            2_000,
            "policy-v1"
        ),
        Err(ApprovalValidationError::InvalidExpiry)
    );
}
