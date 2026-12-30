//! Graph preview has no publication or device-write path. Only a reviewed graph
//! with the current baseline and catalog digest can become an owned draft.
use super::{
    ApiError, ApiJson, ApiState, ComposeResponse, accounts::Object, authorize_actor, now_ms,
    recorded, validation_catalog, write,
};
use axum::{
    Extension, Json, Router,
    extract::Path,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use iota_assistant::{FlowDraft, SimulationReference};
use iota_flow_graph::{
    Edge, FlowDefinition, FlowMode, Node, SimulationEvent, SimulationStatus, simulate,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub(super) fn routes() -> Router {
    Router::new()
        .route("/api/v1/sites/{site_id}/studio/preview", post(preview))
        .route("/api/v1/sites/{site_id}/studio/replay", post(replay))
        .route(
            "/api/v1/sites/{site_id}/studio/drafts",
            write(
                "draft.studio",
                |a| a.actor.draft_read && a.actor.draft_edit,
                post(save),
            ),
        )
        .route(
            "/api/v1/sites/{site_id}/assistant/intent",
            get(config).merge(write("assistant.intent", |_| true, post(intent))),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    flow_id: String,
    draft_id: String,
    base_revision: u64,
    expected_revision: u64,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Save {
    graph: Graph,
    report_id: String,
}

// Custom experiments are deliberately separate from the fixed approval cases.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Input {
    Report {
        at_ms: u64,
        boot_id: u64,
        seq: u64,
        point: String,
        value: Value,
    },
    Ack {
        at_ms: u64,
        boot_id: u64,
        report_seq: u64,
        node_id: String,
        applied: bool,
    },
    Unknown {
        at_ms: u64,
        boot_id: u64,
        node_id: String,
    },
    Tick {
        at_ms: u64,
    },
}
impl From<Input> for SimulationEvent {
    fn from(value: Input) -> Self {
        match value {
            Input::Report {
                at_ms,
                boot_id,
                seq,
                point,
                value,
            } => Self::PointReport {
                at_ms,
                boot_id,
                seq,
                point,
                value,
            },
            Input::Ack {
                at_ms,
                boot_id,
                report_seq,
                node_id,
                applied,
            } => Self::CommandApplied {
                at_ms,
                boot_id,
                report_seq,
                node_id,
                applied,
                reason: None,
            },
            Input::Unknown {
                at_ms,
                boot_id,
                node_id,
            } => Self::CommandUnknown {
                at_ms,
                boot_id,
                node_id,
                reason: None,
            },
            Input::Tick { at_ms } => Self::Tick { at_ms },
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replay {
    graph: Graph,
    events: Vec<Input>,
}

async fn replay(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
    ApiJson(Object(request)): ApiJson<Object<Replay>>,
) -> Result<Response, ApiError> {
    authorize_actor(&state.actor, &site, |a| a.draft_read)?;
    let catalog = {
        let service = state.checked_service()?;
        if service.site_id() != site {
            return Err(ApiError::NotFound);
        }
        validation_catalog(&state, &service)?
    };
    let Graph {
        flow_id,
        nodes,
        edges,
        ..
    } = request.graph;
    if nodes.len() > 48
        || edges.len() > 96
        || request.events.is_empty()
        || request.events.len() > 512
    {
        return Err(ApiError::BadRequest);
    }
    let flow = FlowDefinition {
        site_id: site,
        flow_id,
        nodes,
        edges,
        schema_version: 1,
        mode: FlowMode::Single,
        revision: 1,
    };
    let events = request
        .events
        .into_iter()
        .map(SimulationEvent::from)
        .collect::<Vec<_>>();
    let result = match simulate(&flow, &catalog, &events) {
        Ok(result) => result,
        Err(error) => return Ok(invalid("invalid_trace", error.to_string())),
    };
    let status = match result.status {
        SimulationStatus::Running => "running".into(),
        SimulationStatus::Ended { result, .. } => format!("ended:{result}"),
        SimulationStatus::Alerted { code, .. } => format!("alerted:{code}"),
    };
    let actions=result.actions.iter().map(|a|json!({
        "at_ms":a.at_ms,"node_id":a.node_id,"point":a.point,"value":a.value,"deadline_ms":a.deadline_ms
    })).collect::<Vec<_>>();
    let ignored=result.ignored_reports.iter().map(|r|json!({
        "at_ms":r.at_ms,"point":r.point,"seq":r.seq,"accepted_seq":r.accepted_seq,"reason":r.reason
    })).collect::<Vec<_>>();
    Ok(
        Json(json!({"status":status,"path":result.path,"actions":actions,"ignored":ignored}))
            .into_response(),
    )
}

fn invalid(code: &str, message: String) -> Response {
    let detail: String = message.chars().take(256).collect();
    (
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({"error":{"code":code,"message":detail}})),
    )
        .into_response()
}

async fn preview(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
    ApiJson(Object(graph)): ApiJson<Object<Graph>>,
) -> Result<Response, ApiError> {
    process(&state, site, graph, None)
}

async fn save(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
    ApiJson(Object(input)): ApiJson<Object<Save>>,
) -> Result<Response, ApiError> {
    process(&state, site, input.graph, Some(input.report_id))
}

fn process(
    state: &ApiState,
    site: String,
    graph: Graph,
    report: Option<String>,
) -> Result<Response, ApiError> {
    authorize_actor(&state.actor, &site, |a| a.draft_read)?;
    let mut service = state.checked_service()?;
    if site != service.site_id() {
        return Err(ApiError::NotFound);
    }
    if graph.draft_id.is_empty()
        || graph.draft_id.len() > 192
        || !graph.draft_id.as_bytes()[0].is_ascii_alphanumeric()
        || !graph
            .draft_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
        || graph.nodes.len() > 48
        || graph.edges.len() > 96
    {
        return Err(ApiError::BadRequest);
    }
    let owner = &state.actor.actor_id;
    let old = service
        .load_draft(&graph.draft_id, owner)
        .map_err(ApiError::from_service)?;
    let active = service
        .active_flow(&graph.flow_id)
        .map_err(ApiError::from_service)?;
    if active.as_ref().map_or(0, |d| d.revision) != graph.base_revision
        || old.as_ref().map_or(0, |d| d.draft_revision) != graph.expected_revision
        || old.as_ref().is_some_and(|d| d.flow_id != graph.flow_id)
    {
        return Err(ApiError::Conflict);
    }
    let catalog = validation_catalog(state, &service)?;
    let flow = FlowDefinition {
        schema_version: 1,
        mode: FlowMode::Single,
        flow_id: graph.flow_id.clone(),
        site_id: site.clone(),
        revision: graph
            .base_revision
            .checked_add(1)
            .ok_or(ApiError::Conflict)?,
        nodes: graph.nodes,
        edges: graph.edges,
    };
    if let Err(error) = iota_flow_graph::compile(&flow, &catalog) {
        return Ok(invalid("invalid_graph", format!("流程校验失败 · {error}")));
    }
    let mut draft = FlowDraft {
        schema_version: iota_assistant::DRAFT_SCHEMA_VERSION,
        draft_id: graph.draft_id,
        site_id: site,
        flow_id: graph.flow_id,
        base_revision: graph.base_revision,
        draft_revision: graph
            .expected_revision
            .checked_add(1)
            .ok_or(ApiError::Conflict)?,
        simulation: SimulationReference {
            input_set_id: "cooling-m2b-v1".into(),
            report_id: String::new(),
        },
        flow,
    };
    let review = service
        .review_draft_with_catalog(&draft, &catalog)
        .map_err(ApiError::from_service)?;
    draft.simulation.report_id.clone_from(&review.report_id);
    if let Some(report) = report {
        if report != review.report_id {
            return Err(ApiError::Conflict);
        }
        let body = serde_json::to_string(&draft).map_err(|_| ApiError::Internal)?;
        service
            .save_draft(&body, &catalog, owner, now_ms()?)
            .map_err(ApiError::from_service)?;
        let id = draft.draft_id.clone();
        return Ok(recorded(&id, Json(ComposeResponse { draft, review })));
    }
    Ok(Json(ComposeResponse { draft, review }).into_response())
}

// The optional model only returns a constrained intent. No device data,
// session identifiers, credentials or tools are added to its request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Question {
    question: String,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Topic {
    Status,
    History,
    Run,
    Draft,
    Unknown,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    topic: Topic,
    above: Option<f64>,
    seconds: Option<u32>,
    fan: Option<bool>,
}

fn model() -> Option<String> {
    std::env::var("IOTA_STUDIO_OLLAMA_MODEL")
        .ok()
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 96
                && !name.to_ascii_lowercase().contains("cloud")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        })
}

async fn config(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if state.checked_service()?.site_id() != site {
        return Err(ApiError::NotFound);
    }
    Ok(Json(json!({"model":model()})))
}

static LOCAL_MODEL: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

async fn intent(
    Extension(state): Extension<ApiState>,
    Path(site): Path<String>,
    ApiJson(Object(request)): ApiJson<Object<Question>>,
) -> Result<Response, ApiError> {
    if state.checked_service()?.site_id() != site {
        return Err(ApiError::NotFound);
    }
    let model = model().ok_or(ApiError::NotFound)?;
    if request.question.trim().is_empty() || request.question.chars().count() > 256 {
        return Err(ApiError::BadRequest);
    }
    let Ok(_permit) = LOCAL_MODEL.try_acquire() else {
        return Ok(unavailable());
    };
    let result = classify(&model, &request.question, "http://127.0.0.1:11434/api/chat").await;
    if state.checked_service()?.site_id() != site {
        return Err(ApiError::NotFound);
    }
    Ok(match result {
        Some(value) => recorded(&model, Json(value)),
        None => unavailable(),
    })
}

fn unavailable() -> Response {
    (axum::http::StatusCode::SERVICE_UNAVAILABLE,Json(json!({"error":{"code":"local_model_unavailable","message":"本机模型忙、不可用或返回格式异常。可切换到本地规则。"}}))).into_response()
}

async fn classify(model: &str, question: &str, url: &str) -> Option<Intent> {
    let request = json!({"model":model,"stream":false,"think":false,"format":"json","options":{"temperature":0,"num_predict":96},
        "messages":[{"role":"system","content":"仅对用户提问分类为 JSON。topic 只允许 status 设备状态、history 点位历史、run 流程或告警诊断、draft 新建温度草稿、unknown 其他含直接控制与发布。生成草稿时 above 为摄氏度，seconds 为保持秒数，fan 表示请求开启风扇，其余字段忽略。未指定参数用 null。只返回 topic, above, seconds, fan 四个字段。"},
        {"role":"user","content":question}]});
    let mut response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(7))
        .build()
        .ok()?
        .post(url)
        .json(&request)
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 16384 {
            return None;
        }
        bytes.extend_from_slice(&chunk)
    }
    let result: Value = serde_json::from_slice(&bytes).ok()?;
    if result["done"] != true || !result["message"]["tool_calls"].is_null() {
        return None;
    }
    serde_json::from_str(result["message"]["content"].as_str()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_model_contract_only_accepts_constrained_intent() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api/chat", listener.local_addr().unwrap());
        let app = Router::new().route(
            "/api/chat",
            post(|Json(request): Json<Value>| async move {
                assert_eq!(request["model"], "test");
                assert_eq!(request["stream"], false);
                assert!(request.get("tools").is_none());
                let content = match request["messages"][1]["content"].as_str().unwrap() {
                    "valid" => json!({"topic":"draft","above":39,"seconds":5,"fan":false}),
                    "invalid" => json!({"topic":"draft","approved":true}),
                    "large" => json!({"topic":"status","unused":"x".repeat(17000)}),
                    _ => json!({"topic":"publish"}),
                };
                Json(json!({"done":true,"message":{"content":content.to_string()}}))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let valid = classify("test", "valid", &url).await.unwrap();
        assert!(matches!(valid.topic, Topic::Draft));
        assert_eq!(valid.above, Some(39.0));
        for prompt in ["invalid", "large", "publish"] {
            assert!(classify("test", prompt, &url).await.is_none())
        }
        server.abort();
    }
}
