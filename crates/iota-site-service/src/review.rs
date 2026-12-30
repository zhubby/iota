use crate::ServiceError;
use iota_assistant::FlowDraft;
use iota_flow_graph::{FlowDefinition, PointCatalog, SimulationEvent, SimulationStatus, simulate};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};

/// One deterministic virtual trace used to review a draft.
#[derive(Clone, Debug, Serialize)]
pub struct ReviewCase {
    /// Stable case name.
    pub name: String,
    /// Simulation terminal status.
    pub status: String,
    /// Last virtual timestamp.
    pub at_ms: u64,
    /// Number of side-effect intents.
    pub actions: usize,
    /// Path entries, suitable for a read-only preview.
    pub path: Vec<iota_flow_graph::PathEntry>,
}

/// Structured review output shown before approval.
#[derive(Clone, Debug, Serialize)]
pub struct FlowReview {
    /// Content-addressed review identity.
    pub report_id: String,
    /// Read point IDs.
    pub reads: Vec<String>,
    /// Write point IDs.
    pub writes: Vec<String>,
    /// Human-readable changes.
    pub changes: Vec<String>,
    /// Candidate simulation cases.
    pub cases: Vec<ReviewCase>,
    /// Baseline cases from the same deterministic input set.
    pub baseline: Vec<ReviewCase>,
    /// True when compile and positive/negative cases are safe to approve.
    pub eligible: bool,
    /// Bounded diagnostics.
    pub diagnostics: Vec<String>,
}

/// A hand-editable structured cooling flow request.
#[derive(Clone, Debug, serde::Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CoolingSettings {
    /// Temperature point without device prefix.
    pub sensor: String,
    /// Fan device identity.
    pub fan: String,
    /// Trigger threshold.
    pub above: f64,
    /// Re-arm threshold.
    pub reset_below: f64,
    /// Required high duration.
    pub hold_ms: u64,
    /// Maximum accepted sample gap.
    pub max_gap_ms: u64,
    /// Set acknowledgement timeout.
    pub timeout_ms: u64,
    /// Minimum rotation speed.
    pub rpm: f64,
    /// Alert without writing a fan command.
    #[serde(default)]
    pub alert_only: bool,
}

/// Creates a deterministic cooling graph from the constrained form.
pub fn cooling_flow(
    site_id: &str,
    flow_id: &str,
    revision: u64,
    settings: &CoolingSettings,
) -> FlowDefinition {
    let sensor = if settings.sensor.contains('/') {
        settings.sensor.clone()
    } else {
        format!("sensor-01/{}", settings.sensor)
    };
    let fan_power = format!("{}/power", settings.fan);
    let fan_rpm = format!("{}/rpm", settings.fan);
    let (nodes, edges) = if settings.alert_only {
        (
            vec![
                json!({"id":"temp","kind":"sample","point":sensor,"unit":"°C"}),
                json!({"id":"hot","kind":"threshold","above":settings.above,"reset_below":settings.reset_below,"hold_ms":settings.hold_ms,"max_gap_ms":settings.max_gap_ms}),
                json!({"id":"alarm","kind":"alert","code":"cooling_threshold"}),
            ],
            vec![
                json!(["temp.sample", "hot.in"]),
                json!(["hot.fire", "alarm.in"]),
            ],
        )
    } else {
        (
            vec![
                json!({"id":"temp","kind":"sample","point":sensor,"unit":"°C"}),
                json!({"id":"hot","kind":"threshold","above":settings.above,"reset_below":settings.reset_below,"hold_ms":settings.hold_ms,"max_gap_ms":settings.max_gap_ms}),
                json!({"id":"start","kind":"set","point":fan_power,"value":true,"timeout_ms":settings.timeout_ms}),
                json!({"id":"spin","kind":"verify","point":fan_rpm,"unit":"rpm","op":"ge","value":settings.rpm}),
                json!({"id":"done","kind":"end","result":"confirmed"}),
                json!({"id":"alarm","kind":"alert","code":"cooling_unconfirmed"}),
            ],
            vec![
                json!(["temp.sample", "hot.in"]),
                json!(["hot.fire", "start.in"]),
                json!(["start.confirmed", "spin.in"]),
                json!(["start.failed", "alarm.in"]),
                json!(["start.timeout", "alarm.in"]),
                json!(["spin.ok", "done.in"]),
                json!(["spin.timeout", "alarm.in"]),
            ],
        )
    };
    serde_json::from_value(json!({
        "schema_version":1,"site_id":site_id,"flow_id":flow_id,"revision":revision,
        "mode":"single","nodes":nodes,"edges":edges
    }))
    .expect("cooling template is a static valid envelope")
}

fn case(
    name: &str,
    flow: &FlowDefinition,
    catalog: &PointCatalog,
    events: Vec<SimulationEvent>,
) -> ReviewCase {
    match simulate(flow, catalog, &events) {
        Ok(report) => {
            let (status, at_ms) = match report.status {
                SimulationStatus::Running => {
                    ("running".into(), events.last().map(event_time).unwrap_or(0))
                }
                SimulationStatus::Ended { at_ms, result } => (format!("ended:{result}"), at_ms),
                SimulationStatus::Alerted { at_ms, code } => (format!("alerted:{code}"), at_ms),
            };
            ReviewCase {
                name: name.into(),
                status,
                at_ms,
                actions: report.actions.len(),
                path: report.path,
            }
        }
        Err(error) => ReviewCase {
            name: name.into(),
            status: format!("error:{error}"),
            at_ms: 0,
            actions: 0,
            path: Vec::new(),
        },
    }
}
fn event_time(event: &SimulationEvent) -> u64 {
    match event {
        SimulationEvent::PointReport { at_ms, .. }
        | SimulationEvent::CommandApplied { at_ms, .. }
        | SimulationEvent::CommandUnknown { at_ms, .. }
        | SimulationEvent::Tick { at_ms } => *at_ms,
    }
}

fn cooling_cases(flow: &FlowDefinition, catalog: &PointCatalog) -> Vec<ReviewCase> {
    let sensor = flow
        .nodes
        .iter()
        .find_map(|node| match node {
            iota_flow_graph::Node::Sample { point, .. } => Some(point.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "sensor-01/temperature".into());
    let fan_power = flow.nodes.iter().find_map(|node| match node {
        iota_flow_graph::Node::Set { point, .. } => Some(point.clone()),
        _ => None,
    });
    let fan_rpm = flow.nodes.iter().find_map(|node| match node {
        iota_flow_graph::Node::Verify { point, .. } => Some(point.clone()),
        _ => None,
    });
    let mut normal = Vec::new();
    for (at, seq) in [(0, 1), (15_000, 2), (30_000, 3)] {
        normal.push(SimulationEvent::PointReport {
            boot_id: 1,
            at_ms: at,
            point: sensor.clone(),
            value: json!(36.0),
            seq,
        });
    }
    let mut cases = vec![case("高温触发", flow, catalog, normal.clone())];
    if let (Some(fan_power), Some(fan_rpm)) = (fan_power, fan_rpm) {
        let mut confirmed = normal.clone();
        confirmed.extend([
            SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 30_100,
                point: fan_power.clone(),
                value: json!(false),
                seq: 1,
            },
            SimulationEvent::CommandApplied {
                boot_id: 2,
                at_ms: 30_200,
                node_id: "start".into(),
                applied: true,
                report_seq: 2,
                reason: None,
            },
            SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 30_300,
                point: fan_power.clone(),
                value: json!(true),
                seq: 2,
            },
            SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 30_400,
                point: fan_rpm.clone(),
                value: json!(800),
                seq: 3,
            },
        ]);
        cases.push(case("正常确认", flow, catalog, confirmed));

        let mut missing_ack = normal.clone();
        missing_ack.extend([
            SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 30_100,
                point: fan_power.clone(),
                value: json!(false),
                seq: 1,
            },
            SimulationEvent::Tick { at_ms: 35_000 },
        ]);
        cases.push(case("缺回执", flow, catalog, missing_ack));

        let mut out_of_order = normal.clone();
        out_of_order.extend([
            SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 30_100,
                point: fan_power.clone(),
                value: json!(false),
                seq: 1,
            },
            SimulationEvent::CommandApplied {
                boot_id: 2,
                at_ms: 30_200,
                node_id: "start".into(),
                applied: true,
                report_seq: 2,
                reason: None,
            },
            SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 30_300,
                point: fan_power.clone(),
                value: json!(true),
                seq: 2,
            },
            SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 30_400,
                point: fan_rpm.clone(),
                value: json!(500),
                seq: 3,
            },
            SimulationEvent::PointReport {
                boot_id: 2,
                at_ms: 30_500,
                point: fan_rpm,
                value: json!(800),
                seq: 2,
            },
            SimulationEvent::Tick { at_ms: 35_000 },
        ]);
        cases.push(case("乱序与转速不足", flow, catalog, out_of_order));
    } else {
        cases.push(case("告警-only", flow, catalog, normal));
    }
    cases
}

impl crate::SiteService {
    fn review_flow_with_catalog(
        &self,
        flow: &FlowDefinition,
        catalog: &PointCatalog,
    ) -> Result<FlowReview, ServiceError> {
        let compiled = iota_flow_graph::compile(flow, catalog).map_err(|e| {
            ServiceError::ApprovalValidation(iota_assistant::ApprovalValidationError::Draft(
                iota_assistant::DraftValidationError::FlowInvalid(e.to_string()),
            ))
        })?;
        let cases = cooling_cases(flow, catalog);
        let baseline = self
            .active_flow(&flow.flow_id)?
            .and_then(|release| serde_json::from_str::<FlowDefinition>(&release.flow_json).ok())
            .map(|previous| cooling_cases(&previous, catalog))
            .unwrap_or_default();
        let diagnostics = cases
            .iter()
            .filter(|c| c.status.starts_with("error"))
            .map(|c| c.status.clone())
            .collect::<Vec<_>>();
        let input_set_id = "cooling-m2b-v1";
        let canonical = serde_json::to_vec(flow).map_err(|e| {
            ServiceError::ApprovalValidation(iota_assistant::ApprovalValidationError::Json(
                e.to_string(),
            ))
        })?;
        let catalog_digest = catalog.digest();
        let report_id = format!(
            "sha256:{:x}",
            Sha256::digest(
                [
                    canonical.as_slice(),
                    serde_json::to_vec(&cases).unwrap_or_default().as_slice(),
                    serde_json::to_vec(&baseline).unwrap_or_default().as_slice(),
                    input_set_id.as_bytes(),
                    catalog_digest.as_bytes(),
                ]
                .concat()
            )
        );
        Ok(FlowReview {
            report_id,
            reads: compiled.read_points,
            writes: compiled.write_points,
            changes: vec![format!("流程 {} revision {}", flow.flow_id, flow.revision)],
            cases,
            baseline,
            eligible: diagnostics.is_empty(),
            diagnostics,
        })
    }

    /// Reviews an already identified draft without changing its identity.
    pub fn review_draft(&self, draft: &FlowDraft) -> Result<FlowReview, ServiceError> {
        if draft.site_id != self.site_id() {
            return Err(ServiceError::Storage(
                iota_storage::StorageError::SiteMismatch,
            ));
        }
        self.review_flow_with_catalog(&draft.flow, &self.live_catalog()?)
    }

    /// Reviews a draft against a caller-provided deterministic catalog.
    pub fn review_draft_with_catalog(
        &self,
        draft: &FlowDraft,
        catalog: &PointCatalog,
    ) -> Result<FlowReview, ServiceError> {
        if draft.site_id != self.site_id() {
            return Err(ServiceError::Storage(
                iota_storage::StorageError::SiteMismatch,
            ));
        }
        self.review_flow_with_catalog(&draft.flow, catalog)
    }

    /// Builds a review report from the constrained cooling editor.
    pub fn review_cooling(
        &self,
        flow_id: &str,
        revision: u64,
        settings: &CoolingSettings,
    ) -> Result<(FlowDraft, FlowReview), ServiceError> {
        let flow = cooling_flow(self.site_id(), flow_id, revision, settings);
        let mut review = self.review_flow_with_catalog(&flow, &self.live_catalog()?)?;
        let input_set_id = "cooling-m2b-v1";
        let draft = FlowDraft {
            schema_version: 1,
            draft_id: format!("{flow_id}-draft"),
            site_id: self.site_id().into(),
            flow_id: flow_id.into(),
            base_revision: self.active_flow(flow_id)?.map(|r| r.revision).unwrap_or(0),
            draft_revision: 1,
            flow,
            simulation: iota_assistant::SimulationReference {
                input_set_id: input_set_id.into(),
                report_id: review.report_id.clone(),
            },
        };
        review.changes = vec![format!("流程 {flow_id} revision {revision}")];
        Ok((draft, review))
    }
}
