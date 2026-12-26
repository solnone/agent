//! Unit and integration tests for `RigRefundAgent`, `FallbackRefundAgent`, and token usage telemetry.

use std::sync::atomic::{AtomicUsize, Ordering};

use domain::AuditLogRepository;
use infrastructure::{
    InMemoryAuditLogRepository, InMemoryOrderRepository, InMemoryRefundCaseRepository,
    verify_audit_chain,
};
use metrics_exporter_prometheus::PrometheusBuilder;
use rig_core::completion::{
    Usage,
    message::{ToolFunction, ToolName},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use super::finalization::{
    FINALIZE_INSTRUCTION, build_finalization_messages, parse_decision_or_clarify,
    try_parse_decision,
};
use super::rig_agent::{MAX_TOOL_TURNS, format_timeout, is_slow_call};
use super::tool_loop::{execute_read_only_calls, execute_turn_tool_calls};
use super::usage::{LlmUsageAccumulator, LlmUsageSummary, record_call_usage_metrics};
use super::*;
use crate::{
    intent::{RefundIntentDecision, RefundIntentEnvelope},
    tools::{CheckRefundPolicyTool, LookupOrderTool, SubmitRefundDecisionTool},
};
use domain::RefundPolicyConfig;
use infrastructure::{AppConfig, LlmProviderKind};
use rig_core::{
    completion::{
        Message,
        message::{ToolCall, ToolResultContent, UserContent},
    },
    tool::Tool,
};
use secrecy::SecretString;
use std::{sync::Arc, time::Duration};

async fn spawn_mock_http_sequence(
    responses: Vec<(u16, String)>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        for (status, body) in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0_u8; 8192];
            let _ = stream.read(&mut buf).await;
            let reason = match status {
                200 => "OK",
                404 => "Not Found",
                500 => "Internal Server Error",
                _ => "Status",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (addr, handle)
}

fn openai_text_response(content: &str, usage_json: Option<&str>) -> String {
    let msg = serde_json::json!({
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "created": 1_700_000_000_u64,
        "model": "test-model",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": content },
            "finish_reason": "stop"
        }]
    });
    let mut obj = msg;
    if let Some(usage) = usage_json {
        obj["usage"] = serde_json::from_str(usage).unwrap();
    }
    obj.to_string()
}

fn openai_tool_call_response(
    call_id: &str,
    tool_name: &str,
    arguments_json: &str,
    usage_json: &str,
) -> String {
    serde_json::json!({
        "id": "chatcmpl-tool-test",
        "object": "chat.completion",
        "created": 1_700_000_000_u64,
        "model": "test-model",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": serde_json::Value::Null,
                "tool_calls": [{
                    "id": call_id,
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "arguments": arguments_json
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": serde_json::from_str::<serde_json::Value>(usage_json).unwrap()
    })
    .to_string()
}

fn sample_input() -> AgentAnalysisInput {
    AgentAnalysisInput {
        customer_line_id: "U-1".to_owned(),
        trace_id: "trace-fb".to_owned(),
        workflow_id: Some("wf-fb".to_owned()),
        history: Vec::new(),
        latest_message: "我要退款".to_owned(),
    }
}

#[test]
fn format_timeout_renders_whole_seconds_and_subsecond_millis() {
    assert_eq!(format_timeout(Duration::from_secs(45)), "45s");
    assert_eq!(format_timeout(Duration::from_millis(150)), "150ms");
}

#[test]
fn is_slow_call_flags_latency_above_half_timeout_budget() {
    assert!(!is_slow_call(
        Duration::from_millis(800),
        Duration::from_secs(1)
    ));
    assert!(!is_slow_call(
        Duration::from_secs(22),
        Duration::from_secs(45)
    ));
    assert!(is_slow_call(
        Duration::from_millis(22_500),
        Duration::from_secs(45)
    ));
    assert!(is_slow_call(
        Duration::from_secs(30),
        Duration::from_secs(45)
    ));
}

#[test]
fn usage_accumulator_sums_multi_turn_handles_partial_missing_and_fallback_total() {
    let empty = LlmUsageAccumulator::new("openai", "gpt-test");
    assert_eq!(empty.finish(), None);

    let mut acc = LlmUsageAccumulator::new("sidrune", "gpt-5.4-mini");
    // Call 1: full usage with cached tokens
    acc.record(
        &Usage::new()
            .input_tokens(1_000)
            .output_tokens(120)
            .cached_input_tokens(400)
            .total_tokens(1_120),
    );
    // Call 2: missing total_tokens -> derived from input + output
    acc.record(&Usage::new().input_tokens(800).output_tokens(80));
    // Call 3: provider omitted all usage counters
    acc.record(&Usage::new());

    assert_eq!(
        acc.finish(),
        Some(LlmUsageSummary {
            provider: "sidrune".to_owned(),
            model: "gpt-5.4-mini".to_owned(),
            calls: 3,
            usage_reported_calls: 2,
            input_tokens: 1_800,
            output_tokens: 200,
            cached_input_tokens: Some(400),
            total_tokens: 2_000,
        })
    );

    // Saturating addition avoids overflow panics near u64::MAX.
    let mut sat = LlmUsageAccumulator::new("gemini", "gemini-test");
    sat.record(&Usage::new().input_tokens(u64::MAX - 5).output_tokens(10));
    sat.record(&Usage::new().input_tokens(100).output_tokens(u64::MAX - 5));
    let summary = sat.finish().unwrap();
    assert_eq!(summary.input_tokens, u64::MAX);
    assert_eq!(summary.output_tokens, u64::MAX);
    assert_eq!(summary.total_tokens, u64::MAX);
    assert_eq!(summary.cached_input_tokens, None);
}

#[test]
fn record_call_usage_metrics_emits_token_counters_histograms_and_missing_counter() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();

    metrics::with_local_recorder(&recorder, || {
        // Complete usage with positive cached_input_tokens
        record_call_usage_metrics(
            "openai",
            "gpt-test",
            "rig model call",
            &Usage::new()
                .input_tokens(1_200)
                .output_tokens(150)
                .cached_input_tokens(300)
                .total_tokens(1_350),
        );
        // Zero cached_input_tokens should not emit cached_input series
        record_call_usage_metrics(
            "gemini",
            "gemini-test",
            "rig structured finalization",
            &Usage::new()
                .input_tokens(500)
                .output_tokens(75)
                .cached_input_tokens(0),
        );
        // Missing usage emits llm_usage_missing_total
        record_call_usage_metrics("sidrune", "sidrune-test", "rig model call", &Usage::new());
    });

    let rendered = handle.render();
    assert!(
        rendered.contains(
            r#"llm_tokens_total{provider="openai",model="gpt-test",stage="rig model call",token_type="input"} 1200"#
        ),
        "missing openai input counter in:\n{rendered}"
    );
    assert!(
        rendered.contains(
            r#"llm_tokens_total{provider="openai",model="gpt-test",stage="rig model call",token_type="output"} 150"#
        ),
        "missing openai output counter in:\n{rendered}"
    );
    assert!(
        rendered.contains(
            r#"llm_tokens_total{provider="openai",model="gpt-test",stage="rig model call",token_type="cached_input"} 300"#
        ),
        "missing openai cached_input counter in:\n{rendered}"
    );
    assert!(
        !rendered.contains(
            r#"model="gemini-test",stage="rig structured finalization",token_type="cached_input""#
        ),
        "zero cached_input_tokens must not emit cached_input series:\n{rendered}"
    );
    assert!(
        rendered.contains("llm_call_tokens"),
        "missing llm_call_tokens histogram in:\n{rendered}"
    );
    assert!(
        rendered.contains(
            r#"llm_usage_missing_total{provider="sidrune",model="sidrune-test",stage="rig model call"} 1"#
        ),
        "missing llm_usage_missing_total counter in:\n{rendered}"
    );
    assert!(!rendered.contains("workflow_id"));
    assert!(!rendered.contains("trace_id"));
    assert!(!rendered.contains("customer_line_id"));
    assert!(!rendered.contains("order_no"));
}

#[tokio::test]
async fn rig_agent_records_token_usage_in_audit_log_across_tool_loop_and_finalization() {
    let responses = vec![
        (
            200,
            openai_tool_call_response(
                "call-1",
                LookupOrderTool::NAME,
                r#"{"order_no":"ORD-MISSING"}"#,
                r#"{"prompt_tokens":1000,"completion_tokens":50,"total_tokens":1050,"prompt_tokens_details":{"cached_tokens":200}}"#,
            ),
        ),
        (
            200,
            openai_text_response(
                "我會先幫您確認訂單資訊，請提供退款原因。",
                Some(r#"{"prompt_tokens":1200,"completion_tokens":80,"total_tokens":1280}"#),
            ),
        ),
        (
            200,
            openai_text_response(
                r#"{"kind":"NeedClarification","missing_fields":["reason"],"reply_text":"請提供退款原因"}"#,
                Some(r#"{"prompt_tokens":1300,"completion_tokens":40,"total_tokens":1340}"#),
            ),
        ),
    ];
    let (addr, server_task) = spawn_mock_http_sequence(responses).await;

    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-usage-test"),
        &format!("http://{addr}/v1"),
        "usage-model",
        orders,
        cases,
        audit_logs.clone(),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let out = agent.analyze(sample_input()).await.unwrap();
    server_task.await.unwrap();
    assert!(matches!(
        out.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "請提供退款原因"
    ));
    assert_eq!(out.tool_calls.len(), 1);

    let entries = audit_logs.list_all_ordered(20).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    let analyzed = entries
        .iter()
        .find(|e| e.action == "LLM_AGENT_ANALYZED")
        .unwrap();
    assert_eq!(
        analyzed.payload_json["llm_usage"],
        serde_json::json!({
            "provider": "sidrune",
            "model": "usage-model",
            "calls": 3,
            "usage_reported_calls": 3,
            "input_tokens": 3500,
            "output_tokens": 170,
            "cached_input_tokens": 200,
            "total_tokens": 3670
        })
    );
}

#[tokio::test]
async fn rig_agent_succeeds_fail_open_when_provider_omits_usage() {
    let responses = vec![(
        200,
        openai_text_response(
            r#"{"kind":"OutOfScope","reply_text":"僅協助處理退款相關問題。"}"#,
            None,
        ),
    )];
    let (addr, server_task) = spawn_mock_http_sequence(responses).await;

    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-no-usage"),
        &format!("http://{addr}/v1"),
        "no-usage-model",
        orders,
        cases,
        audit_logs.clone(),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let out = agent.analyze(sample_input()).await.unwrap();
    server_task.await.unwrap();
    assert!(matches!(
        out.decision,
        RefundIntentDecision::OutOfScope { .. }
    ));

    let entries = audit_logs.list_all_ordered(20).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    let analyzed = entries
        .iter()
        .find(|e| e.action == "LLM_AGENT_ANALYZED")
        .unwrap();
    assert_eq!(
        analyzed.payload_json["llm_usage"],
        serde_json::json!({
            "provider": "sidrune",
            "model": "no-usage-model",
            "calls": 1,
            "usage_reported_calls": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0
        })
    );
    assert!(
        analyzed.payload_json["llm_usage"]
            .get("cached_input_tokens")
            .is_none()
    );
}

#[tokio::test]
async fn rig_agent_failover_records_fallback_usage_in_audit_log() {
    let (primary_addr, primary_task) = spawn_mock_http_sequence(vec![(
        500,
        r#"{"error":{"message":"upstream failure"}}"#.to_owned(),
    )])
    .await;
    let (fallback_addr, fallback_task) = spawn_mock_http_sequence(vec![(
        200,
        openai_text_response(
            r#"{"kind":"NeedClarification","missing_fields":["order_no"],"reply_text":"請提供訂單編號"}"#,
            Some(r#"{"prompt_tokens":600,"completion_tokens":30,"total_tokens":630}"#),
        ),
    )])
    .await;

    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let primary = Arc::new(
        RigRefundAgent::from_sidrune(
            &SecretString::from("sk-primary"),
            &format!("http://{primary_addr}/v1"),
            "primary-model",
            orders.clone(),
            cases.clone(),
            audit_logs.clone(),
            RefundPolicyConfig::default(),
        )
        .with_call_timeout(Duration::from_secs(5)),
    );
    let fallback = Arc::new(
        RigRefundAgent::from_sidrune(
            &SecretString::from("sk-fallback"),
            &format!("http://{fallback_addr}/v1"),
            "fallback-model",
            orders,
            cases,
            audit_logs.clone(),
            RefundPolicyConfig::default(),
        )
        .with_call_timeout(Duration::from_secs(5)),
    );
    let agent = FallbackRefundAgent::new(primary, fallback, "sidrune", "openai");

    let out = agent.analyze(sample_input()).await.unwrap();
    primary_task.await.unwrap();
    fallback_task.await.unwrap();
    assert!(matches!(
        out.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "請提供訂單編號"
    ));

    let entries = audit_logs.list_all_ordered(20).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    let analyzed = entries
        .iter()
        .find(|e| e.action == "LLM_AGENT_ANALYZED")
        .unwrap();
    assert_eq!(
        analyzed.payload_json["llm_usage"],
        serde_json::json!({
            "provider": "sidrune",
            "model": "fallback-model",
            "calls": 1,
            "usage_reported_calls": 1,
            "input_tokens": 600,
            "output_tokens": 30,
            "total_tokens": 630
        })
    );
}

#[tokio::test]
async fn mock_agent_omits_llm_usage_from_audit_log() {
    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let agent = MockRefundAgent::new(
        orders,
        cases,
        audit_logs.clone(),
        RefundPolicyConfig::default(),
    );

    let _ = agent.analyze(sample_input()).await.unwrap();
    let entries = audit_logs.list_all_ordered(20).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    let analyzed = entries
        .iter()
        .find(|e| e.action == "LLM_AGENT_ANALYZED")
        .unwrap();
    assert!(analyzed.payload_json.get("llm_usage").is_none());
}

#[tokio::test]
async fn rig_agent_enforces_configured_call_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-timeout-test"),
        &format!("http://{addr}/v1"),
        "test-model",
        orders,
        cases,
        audit_logs,
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_millis(150));

    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let on_progress: AgentProgressCallback = {
        let recorded = Arc::clone(&recorded);
        Arc::new(move |progress| {
            recorded.lock().unwrap().push(progress);
        })
    };

    let err = agent
        .analyze_with_progress(
            AgentAnalysisInput {
                customer_line_id: "U-1".to_owned(),
                trace_id: "trace-timeout".to_owned(),
                workflow_id: Some("wf-timeout".to_owned()),
                history: Vec::new(),
                latest_message: "我要退款".to_owned(),
            },
            Some(on_progress),
        )
        .await
        .unwrap_err();

    server_task.abort();
    let events = recorded.lock().unwrap().clone();
    assert_eq!(
        events,
        vec![AgentAnalysisProgress {
            stage: "rig model call".to_owned(),
            turn: 0,
        }]
    );
    match err {
        AgentError::Provider(msg) => {
            assert!(
                msg.contains("rig model call timed out after 150ms"),
                "unexpected provider error message: {msg}"
            );
        }
        other => panic!("expected AgentError::Provider timeout, got {other:?}"),
    }
}

#[test]
fn parse_decision_or_clarify_handles_direct_fenced_and_malformed_json() {
    let need_json =
        r#"{"kind":"NeedClarification","missing_fields":["order_no"],"reply_text":"請提供編號"}"#;
    assert!(matches!(
        parse_decision_or_clarify(need_json),
        RefundIntentDecision::NeedClarification { .. }
    ));

    let ready_fenced = "```json\n{\"kind\":\"ReadyForEvaluation\",\"order_no\":\"ORD-2026-001\",\"requested_minor\":1200,\"reason\":\"wrong item\",\"customer_summary\":\"summary\"}\n```";
    assert!(matches!(
        parse_decision_or_clarify(ready_fenced),
        RefundIntentDecision::ReadyForEvaluation {
            ref order_no,
            requested_minor: Some(1200),
            ..
        } if order_no == "ORD-2026-001"
    ));

    let oos_prose = "Here is the output: {\"kind\":\"OutOfScope\",\"reply_text\":\"僅處理退款\"}";
    assert!(matches!(
        parse_decision_or_clarify(oos_prose),
        RefundIntentDecision::OutOfScope { .. }
    ));

    let malformed = "Sorry, I cannot output JSON right now.";
    assert!(matches!(
        parse_decision_or_clarify(malformed),
        RefundIntentDecision::NeedClarification { .. }
    ));
}

#[tokio::test]
async fn execute_read_only_calls_rejects_unpermitted_tool_and_invalid_args() {
    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let trace = crate::tools::new_tool_trace_recorder();
    let lookup_tool = LookupOrderTool::new("U-1", orders.clone(), trace.clone());
    let policy_tool =
        CheckRefundPolicyTool::new("U-1", orders, cases, RefundPolicyConfig::default(), trace);

    let unpermitted = ToolCall::from_wire(
        "call-1",
        ToolFunction::new(
            ToolName::new("execute_refund").unwrap(),
            serde_json::json!({ "amount": 9999 }),
        ),
    );
    let results = execute_read_only_calls(&lookup_tool, &policy_tool, &[unpermitted])
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    match &results[0] {
        UserContent::ToolResult(res) => match &res.content[0] {
            ToolResultContent::Json { value } => {
                assert!(
                    value["error"]
                        .as_str()
                        .unwrap()
                        .contains("is not permitted")
                );
            }
            other => panic!("expected Json tool result, got {other:?}"),
        },
        other => panic!("expected ToolResult, got {other:?}"),
    }

    let bad_args = ToolCall::from_wire(
        "call-2",
        ToolFunction::new(
            ToolName::new(CheckRefundPolicyTool::NAME).unwrap(),
            serde_json::json!({ "requested_minor": 100 }),
        ),
    );
    let bad_results = execute_read_only_calls(&lookup_tool, &policy_tool, &[bad_args])
        .await
        .unwrap();
    assert_eq!(bad_results.len(), 1);
    match &bad_results[0] {
        UserContent::ToolResult(res) => match &res.content[0] {
            ToolResultContent::Json { value } => {
                assert!(
                    value["error"]
                        .as_str()
                        .unwrap()
                        .contains("invalid check_refund_policy args")
                );
            }
            other => panic!("expected Json tool result, got {other:?}"),
        },
        other => panic!("expected ToolResult, got {other:?}"),
    }
}

#[tokio::test]
async fn execute_read_only_calls_runs_multiple_tools_and_preserves_order() {
    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let trace = crate::tools::new_tool_trace_recorder();
    let lookup_tool = LookupOrderTool::new("U-1", orders.clone(), trace.clone());
    let policy_tool =
        CheckRefundPolicyTool::new("U-1", orders, cases, RefundPolicyConfig::default(), trace);

    let calls = vec![
        ToolCall::from_wire(
            "call-lookup",
            ToolFunction::new(
                ToolName::new(LookupOrderTool::NAME).unwrap(),
                serde_json::json!({ "order_no": "ORD-MISSING-1" }),
            ),
        ),
        ToolCall::from_wire(
            "call-policy",
            ToolFunction::new(
                ToolName::new(CheckRefundPolicyTool::NAME).unwrap(),
                serde_json::json!({ "order_no": "ORD-MISSING-1" }),
            ),
        ),
    ];

    let results = execute_read_only_calls(&lookup_tool, &policy_tool, &calls)
        .await
        .unwrap();
    assert_eq!(results.len(), 2);

    let ids: Vec<_> = results
        .iter()
        .map(|item| match item {
            UserContent::ToolResult(res) => res.call.clone(),
            other => panic!("expected ToolResult, got {other:?}"),
        })
        .collect();
    assert_eq!(ids, vec![calls[0].id.clone(), calls[1].id.clone()]);
}

struct StubAgent {
    kind: StubOutcome,
}

enum StubOutcome {
    OkReply(&'static str),
    ProviderErr(&'static str),
    ToolErr(&'static str),
}

#[async_trait]
impl RefundAgent for StubAgent {
    async fn analyze(&self, _input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        match self.kind {
            StubOutcome::OkReply(reply) => Ok(AgentAnalysisOutput {
                decision: RefundIntentDecision::NeedClarification {
                    missing_fields: vec!["order_no".to_owned()],
                    reply_text: reply.to_owned(),
                },
                tool_calls: Vec::new(),
                injection_flagged: false,
            }),
            StubOutcome::ProviderErr(msg) => Err(AgentError::Provider(msg.to_owned())),
            StubOutcome::ToolErr(msg) => Err(AgentError::ToolExecution(msg.to_owned())),
        }
    }
}

#[tokio::test]
async fn fallback_agent_fails_over_on_provider_error_and_preserves_non_provider_errors() {
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let on_progress: AgentProgressCallback = {
        let recorded = Arc::clone(&recorded);
        Arc::new(move |progress| {
            recorded.lock().unwrap().push(progress);
        })
    };

    let failover = FallbackRefundAgent::new(
        Arc::new(StubAgent {
            kind: StubOutcome::ProviderErr("upstream timeout"),
        }),
        Arc::new(StubAgent {
            kind: StubOutcome::OkReply("from fallback"),
        }),
        "sidrune",
        "gemini",
    );

    let out = failover
        .analyze_with_progress(sample_input(), Some(on_progress))
        .await
        .unwrap();
    assert_eq!(
        out.decision,
        RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned()],
            reply_text: "from fallback".to_owned(),
        }
    );
    let events = recorded.lock().unwrap().clone();
    assert!(
        events.iter().any(|e| e.stage == "fallback provider"),
        "expected fallback progress event, got {events:?}"
    );

    let non_provider = FallbackRefundAgent::new(
        Arc::new(StubAgent {
            kind: StubOutcome::ToolErr("bad args"),
        }),
        Arc::new(StubAgent {
            kind: StubOutcome::OkReply("should not run"),
        }),
        "sidrune",
        "gemini",
    );
    assert!(matches!(
        non_provider.analyze(sample_input()).await,
        Err(AgentError::ToolExecution(_))
    ));
}

#[tokio::test]
async fn rig_timeout_fails_over_to_fallback_agent() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let primary = Arc::new(
        RigRefundAgent::from_sidrune(
            &SecretString::from("sk-timeout-test"),
            &format!("http://{addr}/v1"),
            "test-model",
            orders.clone(),
            cases.clone(),
            audit_logs.clone(),
            RefundPolicyConfig::default(),
        )
        .with_call_timeout(Duration::from_millis(100))
        .with_max_tokens(Some(512)),
    );
    let fallback = Arc::new(MockRefundAgent::new(
        orders,
        cases,
        audit_logs,
        RefundPolicyConfig::default(),
    ));
    let agent = FallbackRefundAgent::new(primary, fallback, "sidrune", "mock");

    let out = agent.analyze(sample_input()).await.unwrap();
    server_task.abort();
    assert!(matches!(
        out.decision,
        RefundIntentDecision::NeedClarification { .. }
    ));
}

#[test]
fn build_refund_agent_rejects_production_mock_primary_and_fallback() {
    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let mut config = AppConfig::from_lookup(|_| None).unwrap();

    // Development's offline mock remains available.
    assert!(
        build_refund_agent(
            &config,
            orders.clone(),
            cases.clone(),
            audit_logs.clone(),
            RefundPolicyConfig::default(),
        )
        .is_ok()
    );

    config.app_env = infrastructure::AppEnvironment::Production;
    assert!(matches!(
        build_refund_agent(
            &config,
            orders.clone(),
            cases.clone(),
            audit_logs.clone(),
            RefundPolicyConfig::default(),
        ),
        Err(AgentError::Configuration(reason)) if reason.contains("mock LLM")
    ));

    config.llm_provider = LlmProviderKind::Sidrune;
    config.sidrune_api_key = Some(SecretString::from("sk-sidrune"));
    config.llm_fallback_provider = Some(LlmProviderKind::Mock);
    assert!(matches!(
        build_refund_agent(
            &config,
            orders,
            cases,
            audit_logs,
            RefundPolicyConfig::default(),
        ),
        Err(AgentError::Configuration(reason)) if reason.contains("mock LLM")
    ));
}

#[test]
fn build_refund_agent_supports_fallback_provider_and_rejects_duplicate() {
    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let mut config = AppConfig::from_lookup(|_| None).unwrap();
    config.llm_provider = LlmProviderKind::Sidrune;
    config.sidrune_api_key = Some(SecretString::from("sk-sidrune"));
    config.llm_max_tokens = Some(1024);

    config.llm_fallback_provider = Some(LlmProviderKind::Gemini);
    config.gemini_api_key = None;
    assert!(matches!(
        build_refund_agent(
            &config,
            orders.clone(),
            cases.clone(),
            audit_logs.clone(),
            RefundPolicyConfig::default(),
        ),
        Err(AgentError::Configuration(_))
    ));

    config.gemini_api_key = Some(SecretString::from("gemini-key"));
    assert!(
        build_refund_agent(
            &config,
            orders.clone(),
            cases.clone(),
            audit_logs.clone(),
            RefundPolicyConfig::default(),
        )
        .is_ok()
    );

    config.llm_fallback_provider = Some(LlmProviderKind::Sidrune);
    assert!(matches!(
        build_refund_agent(
            &config,
            orders,
            cases,
            audit_logs,
            RefundPolicyConfig::default(),
        ),
        Err(AgentError::Configuration(_))
    ));
}

#[tokio::test]
async fn fallback_circuit_breaker_opens_after_threshold_bypasses_primary_and_recovers_after_cooldown()
 {
    struct CountingPrimaryAgent {
        calls: Arc<AtomicUsize>,
        failures: usize,
    }

    #[async_trait]
    impl RefundAgent for CountingPrimaryAgent {
        async fn analyze(
            &self,
            _input: AgentAnalysisInput,
        ) -> Result<AgentAnalysisOutput, AgentError> {
            let idx = self.calls.fetch_add(1, Ordering::AcqRel);
            if idx < self.failures {
                return Err(AgentError::Provider("primary timeout".to_owned()));
            }
            Ok(AgentAnalysisOutput {
                decision: RefundIntentDecision::NeedClarification {
                    missing_fields: vec!["order_no".to_owned()],
                    reply_text: "from primary".to_owned(),
                },
                tool_calls: Vec::new(),
                injection_flagged: false,
            })
        }
    }

    let primary_calls = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let on_progress: AgentProgressCallback = {
        let recorded = Arc::clone(&recorded);
        Arc::new(move |progress| {
            recorded.lock().unwrap().push(progress);
        })
    };

    let agent = FallbackRefundAgent::new(
        Arc::new(CountingPrimaryAgent {
            calls: Arc::clone(&primary_calls),
            failures: 2,
        }),
        Arc::new(StubAgent {
            kind: StubOutcome::OkReply("from fallback"),
        }),
        "sidrune",
        "gemini",
    )
    .with_circuit_breaker(2, Duration::from_millis(60));

    // Calls 1 & 2 hit primary, fail, and open the circuit breaker.
    for _ in 0..2 {
        let out = agent.analyze(sample_input()).await.unwrap();
        assert!(matches!(
            out.decision,
            RefundIntentDecision::NeedClarification { ref reply_text, .. }
            if reply_text == "from fallback"
        ));
    }
    assert_eq!(primary_calls.load(Ordering::Acquire), 2);

    // Call 3 while circuit is open bypasses primary completely.
    let bypassed = agent
        .analyze_with_progress(sample_input(), Some(on_progress))
        .await
        .unwrap();
    assert!(matches!(
        bypassed.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "from fallback"
    ));
    assert_eq!(primary_calls.load(Ordering::Acquire), 2);
    assert!(
        recorded
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.stage == "fallback provider (circuit open)")
    );

    // After cooldown elapses, call 4 probes primary, succeeds, and closes the circuit.
    tokio::time::sleep(Duration::from_millis(75)).await;
    for expected_calls in [3, 4] {
        let out = agent.analyze(sample_input()).await.unwrap();
        assert!(matches!(
            out.decision,
            RefundIntentDecision::NeedClarification { ref reply_text, .. }
            if reply_text == "from primary"
        ));
        assert_eq!(primary_calls.load(Ordering::Acquire), expected_calls);
    }
}

#[tokio::test]
async fn rig_agent_classifies_http_404_as_model_not_found() {
    let body = r#"{"error":{"message":"The model `retired-model` does not exist","type":"invalid_request_error","code":"model_not_found"}}"#;
    let (addr, server_task) = spawn_mock_http_sequence(vec![(404, body.to_owned())]).await;

    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-404-test"),
        &format!("http://{addr}/v1"),
        "retired-model",
        orders,
        cases,
        audit_logs,
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let err = agent.analyze(sample_input()).await.unwrap_err();
    server_task.await.unwrap();
    match err {
        AgentError::ModelNotFound {
            provider, model, ..
        } => {
            assert_eq!(provider, "sidrune");
            assert_eq!(model, "retired-model");
        }
        other => panic!("expected AgentError::ModelNotFound, got {other:?}"),
    }
}

#[tokio::test]
async fn fallback_circuit_breaker_trips_immediately_on_model_not_found() {
    struct ModelNotFoundPrimary {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl RefundAgent for ModelNotFoundPrimary {
        async fn analyze(
            &self,
            _input: AgentAnalysisInput,
        ) -> Result<AgentAnalysisOutput, AgentError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Err(AgentError::ModelNotFound {
                provider: "sidrune",
                model: "retired-model".to_owned(),
                detail: "HTTP 404".to_owned(),
            })
        }
    }

    let primary_calls = Arc::new(AtomicUsize::new(0));
    let agent = FallbackRefundAgent::new(
        Arc::new(ModelNotFoundPrimary {
            calls: Arc::clone(&primary_calls),
        }),
        Arc::new(StubAgent {
            kind: StubOutcome::OkReply("from fallback"),
        }),
        "sidrune",
        "gemini",
    )
    .with_circuit_breaker(3, Duration::from_secs(60));

    // Even with threshold=3, a single 404 immediately trips the circuit and fails over.
    let first = agent.analyze(sample_input()).await.unwrap();
    assert!(matches!(
        first.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "from fallback"
    ));
    assert_eq!(primary_calls.load(Ordering::Acquire), 1);

    // Second call bypasses primary completely without hitting 404 again.
    let second = agent.analyze(sample_input()).await.unwrap();
    assert!(matches!(
        second.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "from fallback"
    ));
    assert_eq!(primary_calls.load(Ordering::Acquire), 1);
}

#[test]
fn refund_intent_envelope_schema_has_root_object_type() {
    let schema = schemars::schema_for!(RefundIntentEnvelope);
    let json = serde_json::to_value(schema).unwrap();
    assert_eq!(json["type"], "object");
    assert!(json["properties"]["decision"].is_object());
}

#[test]
fn try_parse_decision_handles_envelope_and_prose_with_braces() {
    let env_json =
        r#"note {ignored} {"decision":{"kind":"OutOfScope","reply_text":"你好"}} tail {x}"#;
    assert_eq!(
        try_parse_decision(env_json),
        Some(RefundIntentDecision::OutOfScope {
            reply_text: "你好".to_owned(),
        })
    );
}

#[tokio::test]
async fn rig_agent_classifies_http_401_as_authentication_error() {
    let body =
        r#"{"error":{"message":"Incorrect API key provided","type":"invalid_request_error"}}"#;
    let (addr, server_task) = spawn_mock_http_sequence(vec![(401, body.to_owned())]).await;

    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-bad-key"),
        &format!("http://{addr}/v1"),
        "gpt-4o-mini",
        Arc::new(InMemoryOrderRepository::new()),
        Arc::new(InMemoryRefundCaseRepository::new()),
        Arc::new(InMemoryAuditLogRepository::new()),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let err = agent.analyze(sample_input()).await.unwrap_err();
    server_task.await.unwrap();
    assert!(matches!(
        err,
        AgentError::Authentication {
            provider: "sidrune",
            ..
        }
    ));
}

#[tokio::test]
async fn fallback_half_open_allows_only_one_concurrent_probe() {
    struct SlowProbePrimary {
        calls: Arc<AtomicUsize>,
        fail_first: bool,
        notify: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl RefundAgent for SlowProbePrimary {
        async fn analyze(
            &self,
            _input: AgentAnalysisInput,
        ) -> Result<AgentAnalysisOutput, AgentError> {
            let n = self.calls.fetch_add(1, Ordering::AcqRel);
            if n == 0 && self.fail_first {
                return Err(AgentError::Provider("initial outage".to_owned()));
            }
            self.notify.notified().await;
            Ok(AgentAnalysisOutput {
                decision: RefundIntentDecision::NeedClarification {
                    missing_fields: vec!["order_no".to_owned()],
                    reply_text: "recovered".to_owned(),
                },
                tool_calls: Vec::new(),
                injection_flagged: false,
            })
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(tokio::sync::Notify::new());
    let agent = Arc::new(
        FallbackRefundAgent::new(
            Arc::new(SlowProbePrimary {
                calls: Arc::clone(&calls),
                fail_first: true,
                notify: Arc::clone(&notify),
            }),
            Arc::new(StubAgent {
                kind: StubOutcome::OkReply("from fallback"),
            }),
            "openai",
            "gemini",
        )
        .with_circuit_breaker(1, Duration::from_millis(30)),
    );

    // Trip the breaker.
    let _ = agent.analyze(sample_input()).await.unwrap();
    assert_eq!(calls.load(Ordering::Acquire), 1);
    tokio::time::sleep(Duration::from_millis(45)).await;

    // Launch two concurrent calls after cooldown: only one should probe primary.
    let a1 = Arc::clone(&agent);
    let probe_task = tokio::spawn(async move { a1.analyze(sample_input()).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(15)).await;
    let bypassed = agent.analyze(sample_input()).await.unwrap();
    assert!(matches!(
        bypassed.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "from fallback"
    ));
    assert_eq!(calls.load(Ordering::Acquire), 2);

    notify.notify_waiters();
    let probed = probe_task.await.unwrap();
    assert!(matches!(
        probed.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "recovered"
    ));
}

#[tokio::test]
async fn rig_agent_accepts_submit_refund_decision_terminal_tool_in_single_round_trip() {
    let responses = vec![(
        200,
        openai_tool_call_response(
            "call-decision",
            SubmitRefundDecisionTool::NAME,
            r#"{"decision":{"kind":"OutOfScope","reply_text":"僅協助處理退款問題。"}}"#,
            r#"{"prompt_tokens":500,"completion_tokens":35,"total_tokens":535}"#,
        ),
    )];
    let (addr, server_task) = spawn_mock_http_sequence(responses).await;

    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-terminal-tool"),
        &format!("http://{addr}/v1"),
        "decision-model",
        Arc::new(InMemoryOrderRepository::new()),
        Arc::new(InMemoryRefundCaseRepository::new()),
        audit_logs.clone(),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let out = agent.analyze(sample_input()).await.unwrap();
    server_task.await.unwrap();
    assert_eq!(
        out.decision,
        RefundIntentDecision::OutOfScope {
            reply_text: "僅協助處理退款問題。".to_owned(),
        }
    );
    assert!(
        out.tool_calls
            .iter()
            .any(|t| t.tool_name == SubmitRefundDecisionTool::NAME && t.succeeded)
    );
    let entries = audit_logs.list_all_ordered(10).await.unwrap();
    let analyzed = entries
        .iter()
        .find(|e| e.action == "LLM_AGENT_ANALYZED")
        .unwrap();
    assert_eq!(analyzed.payload_json["llm_usage"]["calls"], 1);
}

#[tokio::test]
async fn rig_agent_recovers_from_malformed_submit_refund_decision_args_on_next_turn() {
    let responses = vec![
        (
            200,
            openai_tool_call_response(
                "call-bad",
                SubmitRefundDecisionTool::NAME,
                r#"{"decision":{"kind":"InvalidVariant"}}"#,
                r#"{"prompt_tokens":400,"completion_tokens":20,"total_tokens":420}"#,
            ),
        ),
        (
            200,
            openai_tool_call_response(
                "call-good",
                SubmitRefundDecisionTool::NAME,
                r#"{"decision":{"kind":"NeedClarification","missing_fields":["order_no"],"reply_text":"請提供訂單編號"}}"#,
                r#"{"prompt_tokens":450,"completion_tokens":25,"total_tokens":475}"#,
            ),
        ),
    ];
    let (addr, server_task) = spawn_mock_http_sequence(responses).await;

    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-retry-tool"),
        &format!("http://{addr}/v1"),
        "decision-model",
        Arc::new(InMemoryOrderRepository::new()),
        Arc::new(InMemoryRefundCaseRepository::new()),
        Arc::new(InMemoryAuditLogRepository::new()),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let out = agent.analyze(sample_input()).await.unwrap();
    server_task.await.unwrap();
    assert_eq!(
        out.decision,
        RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned()],
            reply_text: "請提供訂單編號".to_owned(),
        }
    );
    assert_eq!(out.tool_calls.len(), 2);
    assert!(!out.tool_calls[0].succeeded);
    assert!(out.tool_calls[1].succeeded);
}

#[tokio::test]
async fn rig_agent_sends_native_multi_turn_messages_with_alternating_roles() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 16_384];
        let mut received = Vec::new();
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&received);
            if let Some(header_end) = text.find("\r\n\r\n") {
                let headers = &text[..header_end];
                let content_len = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if received.len() >= header_end + 4 + content_len {
                    break;
                }
            }
        }
        let body = openai_tool_call_response(
            "call-mt",
            SubmitRefundDecisionTool::NAME,
            r#"{"decision":{"kind":"NeedClarification","missing_fields":["reason"],"reply_text":"請問原因？"}}"#,
            r#"{"prompt_tokens":300,"completion_tokens":20,"total_tokens":320}"#,
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        String::from_utf8_lossy(&received).into_owned()
    });

    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-mt"),
        &format!("http://{addr}/v1"),
        "mt-model",
        Arc::new(InMemoryOrderRepository::new()),
        Arc::new(InMemoryRefundCaseRepository::new()),
        Arc::new(InMemoryAuditLogRepository::new()),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let input = AgentAnalysisInput {
        customer_line_id: "U-MT".to_owned(),
        trace_id: "trace-mt".to_owned(),
        workflow_id: Some("wf-mt".to_owned()),
        history: vec![
            crate::intent::ConversationTurn {
                role: crate::intent::TurnRole::Customer,
                text: "我想退款".to_owned(),
            },
            crate::intent::ConversationTurn {
                role: crate::intent::TurnRole::Assistant,
                text: "請問您的訂單編號？".to_owned(),
            },
        ],
        latest_message: "ORD-2026-001".to_owned(),
    };
    let _ = agent.analyze(input).await.unwrap();
    let raw_req = server_task.await.unwrap();
    let (_, body_str) = raw_req.split_once("\r\n\r\n").unwrap();
    let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap();
    let msgs = parsed["messages"].as_array().unwrap();
    let roles: Vec<&str> = msgs
        .iter()
        .map(|m| m["role"].as_str().unwrap_or(""))
        .collect();
    // Expect system, user, assistant, user
    assert_eq!(roles, vec!["system", "user", "assistant", "user"]);
    assert!(
        parsed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["function"]["name"] == SubmitRefundDecisionTool::NAME)
    );
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = vec![0_u8; 16_384];
    let mut received = Vec::new();
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        received.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&received);
        if let Some(header_end) = text.find("\r\n\r\n") {
            let headers = &text[..header_end];
            let content_len = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if received.len() >= header_end + 4 + content_len {
                break;
            }
        }
    }
    String::from_utf8_lossy(&received).into_owned()
}

async fn spawn_capturing_mock_server(
    responses: Vec<(u16, String)>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut captured = Vec::with_capacity(responses.len());
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut stream).await;
            captured.push(req);
            let reason = if status == 200 { "OK" } else { "ERROR" };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
        captured
    });
    (addr, handle)
}

#[test]
fn build_finalization_messages_merges_trailing_user_tool_results_and_alternates() {
    let dummy_call = ToolCall::from_wire(
        "call-1",
        ToolFunction::new(
            ToolName::new(LookupOrderTool::NAME).unwrap(),
            serde_json::json!({ "order_no": null }),
        ),
    );
    let messages = vec![
        Message::user("<customer_message>我想退貨</customer_message>"),
        Message::assistant("請問訂單編號？"),
        Message::User {
            content: vec![UserContent::tool_result(
                dummy_call.id,
                dummy_call.function.name,
                vec![ToolResultContent::json(serde_json::json!({ "orders": [] }))],
            )],
        },
    ];

    let (earlier, prompt) = build_finalization_messages(&messages, FINALIZE_INSTRUCTION);
    assert_eq!(earlier.len(), 2);
    assert!(matches!(earlier[0], Message::User { .. }));
    assert!(matches!(earlier[1], Message::Assistant(_)));
    assert!(matches!(prompt, Message::User { .. }));

    let prompt_json = serde_json::to_string(&prompt).unwrap();
    assert!(prompt_json.contains("[tool_result lookup_order]"));
    assert!(prompt_json.contains("Convert the conversation and tool findings"));
    assert!(!prompt_json.contains("\"tool_result\""));
}

#[tokio::test]
async fn finalization_preserves_security_preamble_and_alternates_roles_after_tool_exhaustion() {
    let parallel_lookup = |id: &str| {
        openai_tool_call_response(
            id,
            LookupOrderTool::NAME,
            r#"{"order_no":null}"#,
            r#"{"prompt_tokens":100,"completion_tokens":10,"total_tokens":110}"#,
        )
    };
    let responses = vec![
        (200, parallel_lookup("call-0")),
        (200, parallel_lookup("call-1")),
        (200, parallel_lookup("call-2")),
        (200, parallel_lookup("call-3")),
        (
            200,
            openai_text_response(
                r#"{"decision":{"kind":"NeedClarification","missing_fields":["order_no"],"reply_text":"請提供訂單編號"}}"#,
                Some(r#"{"prompt_tokens":200,"completion_tokens":20,"total_tokens":220}"#),
            ),
        ),
    ];
    let (addr, server_task) = spawn_capturing_mock_server(responses).await;
    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-fin"),
        &format!("http://{addr}/v1"),
        "fin-model",
        Arc::new(InMemoryOrderRepository::new()),
        Arc::new(InMemoryRefundCaseRepository::new()),
        Arc::new(InMemoryAuditLogRepository::new()),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let out = agent.analyze(sample_input()).await.unwrap();
    let captured = server_task.await.unwrap();
    assert_eq!(captured.len(), 5);
    assert!(matches!(
        out.decision,
        RefundIntentDecision::NeedClarification { .. }
    ));

    let (_, body_str) = captured[4].split_once("\r\n\r\n").unwrap();
    let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap();
    let msgs = parsed["messages"].as_array().unwrap();
    assert_eq!(msgs[0]["role"].as_str(), Some("system"));
    let sys_content = msgs[0]["content"].to_string();
    assert!(
        sys_content.contains("SECURITY BOUNDARIES (NON-NEGOTIABLE)"),
        "system message missing security preamble: {sys_content}"
    );
    let roles: Vec<&str> = msgs[1..]
        .iter()
        .map(|m| m["role"].as_str().unwrap_or(""))
        .collect();
    for pair in roles.windows(2) {
        assert_ne!(pair[0], pair[1], "adjacent roles must alternate: {roles:?}");
    }
    assert_eq!(roles.last().copied(), Some("user"));
}

fn tool_exhaustion_call_responses() -> Vec<(u16, String)> {
    (0..MAX_TOOL_TURNS)
        .map(|i| {
            (
                200,
                openai_tool_call_response(
                    &format!("call-{i}"),
                    LookupOrderTool::NAME,
                    r#"{"order_no":null}"#,
                    r#"{"prompt_tokens":100,"completion_tokens":10,"total_tokens":110}"#,
                ),
            )
        })
        .collect()
}

fn spawn_exhaustion_agent(addr: std::net::SocketAddr, model: &str) -> RigRefundAgent {
    RigRefundAgent::from_sidrune(
        &SecretString::from("sk-fin"),
        &format!("http://{addr}/v1"),
        model,
        Arc::new(InMemoryOrderRepository::new()),
        Arc::new(InMemoryRefundCaseRepository::new()),
        Arc::new(InMemoryAuditLogRepository::new()),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5))
}

#[tokio::test]
async fn tool_loop_exhaustion_finalization_auth_error_is_not_downgraded() {
    let mut responses = tool_exhaustion_call_responses();
    responses.push((
        401,
        r#"{"error":{"message":"Incorrect API key provided","type":"invalid_request_error"}}"#
            .to_owned(),
    ));
    let (addr, server_task) = spawn_capturing_mock_server(responses).await;
    let agent = spawn_exhaustion_agent(addr, "fin-model");

    let err = agent.analyze(sample_input()).await.unwrap_err();
    assert_eq!(server_task.await.unwrap().len(), 5);
    assert!(matches!(
        err,
        AgentError::Authentication {
            provider: "sidrune",
            ..
        }
    ));
}

#[tokio::test]
async fn tool_loop_exhaustion_finalization_model_not_found_is_not_downgraded() {
    let mut responses = tool_exhaustion_call_responses();
    responses.push((
        404,
        r#"{"error":{"message":"The model `retired-model` does not exist","type":"invalid_request_error","code":"model_not_found"}}"#
            .to_owned(),
    ));
    let (addr, server_task) = spawn_capturing_mock_server(responses).await;
    let agent = spawn_exhaustion_agent(addr, "retired-model");

    let err = agent.analyze(sample_input()).await.unwrap_err();
    assert_eq!(server_task.await.unwrap().len(), 5);
    match err {
        AgentError::ModelNotFound {
            provider, model, ..
        } => {
            assert_eq!(provider, "sidrune");
            assert_eq!(model, "retired-model");
        }
        other => panic!("expected AgentError::ModelNotFound, got {other:?}"),
    }
}

#[tokio::test]
async fn tool_loop_exhaustion_finalization_transient_error_still_falls_back_to_clarification() {
    let mut responses = tool_exhaustion_call_responses();
    responses.push((
        500,
        r#"{"error":{"message":"upstream temporarily unavailable"}}"#.to_owned(),
    ));
    let (addr, server_task) = spawn_capturing_mock_server(responses).await;
    let agent = spawn_exhaustion_agent(addr, "fin-model");

    let out = agent.analyze(sample_input()).await.unwrap();
    assert_eq!(server_task.await.unwrap().len(), 5);
    assert!(matches!(
        out.decision,
        RefundIntentDecision::NeedClarification { .. }
    ));
}

#[tokio::test]
async fn execute_turn_tool_calls_rejects_parallel_read_and_decision_and_duplicate_decisions() {
    let orders = Arc::new(InMemoryOrderRepository::new());
    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let trace = crate::tools::new_tool_trace_recorder();
    let lookup_tool = LookupOrderTool::new("U-1", orders.clone(), trace.clone());
    let policy_tool = CheckRefundPolicyTool::new(
        "U-1",
        orders,
        cases,
        RefundPolicyConfig::default(),
        trace.clone(),
    );
    let decision_tool = SubmitRefundDecisionTool::new(trace);

    let mk_decision = |id: &str| {
        ToolCall::from_wire(
            id,
            ToolFunction::new(
                ToolName::new(SubmitRefundDecisionTool::NAME).unwrap(),
                serde_json::json!({
                    "decision": {
                        "kind": "NeedClarification",
                        "missing_fields": ["order_no"],
                        "reply_text": "請問訂單編號？"
                    }
                }),
            ),
        )
    };
    let lookup_call = ToolCall::from_wire(
        "call-lookup",
        ToolFunction::new(
            ToolName::new(LookupOrderTool::NAME).unwrap(),
            serde_json::json!({ "order_no": null }),
        ),
    );

    // Parallel lookup_order + submit_refund_decision must NOT short-circuit.
    let (res_parallel, accepted_parallel) = execute_turn_tool_calls(
        &lookup_tool,
        &policy_tool,
        &decision_tool,
        &[lookup_call, mk_decision("call-dec")],
    )
    .await
    .unwrap();
    assert!(accepted_parallel.is_none());
    let rendered_parallel = serde_json::to_string(&res_parallel).unwrap();
    assert!(rendered_parallel.contains("orders"));
    assert!(rendered_parallel.contains("same turn as read-only tools"));

    // Duplicate submit_refund_decision calls in one turn must be rejected.
    let (res_dup, accepted_dup) = execute_turn_tool_calls(
        &lookup_tool,
        &policy_tool,
        &decision_tool,
        &[mk_decision("call-d1"), mk_decision("call-d2")],
    )
    .await
    .unwrap();
    assert!(accepted_dup.is_none());
    let rendered_dup = serde_json::to_string(&res_dup).unwrap();
    assert!(rendered_dup.contains("only once per turn"));
}

#[tokio::test]
async fn rig_agent_parallel_read_and_decision_waits_for_next_informed_turn() {
    let parallel_body = serde_json::json!({
        "id": "chatcmpl-par",
        "object": "chat.completion",
        "model": "par-model",
        "choices": [{
            "index": 0,
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "c-read",
                        "type": "function",
                        "function": { "name": LookupOrderTool::NAME, "arguments": "{\"order_no\":null}" }
                    },
                    {
                        "id": "c-dec",
                        "type": "function",
                        "function": {
                            "name": SubmitRefundDecisionTool::NAME,
                            "arguments": "{\"decision\":{\"kind\":\"NeedClarification\",\"missing_fields\":[\"order_no\"],\"reply_text\":\"premature\"}}"
                        }
                    }
                ]
            }
        }],
        "usage": { "prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120 }
    })
    .to_string();
    let informed_body = openai_tool_call_response(
        "c-final",
        SubmitRefundDecisionTool::NAME,
        r#"{"decision":{"kind":"NeedClarification","missing_fields":["reason"],"reply_text":"informed reply"}}"#,
        r#"{"prompt_tokens":150,"completion_tokens":20,"total_tokens":170}"#,
    );
    let (addr, server_task) =
        spawn_capturing_mock_server(vec![(200, parallel_body), (200, informed_body)]).await;

    let agent = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-par"),
        &format!("http://{addr}/v1"),
        "par-model",
        Arc::new(InMemoryOrderRepository::new()),
        Arc::new(InMemoryRefundCaseRepository::new()),
        Arc::new(InMemoryAuditLogRepository::new()),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let out = agent.analyze(sample_input()).await.unwrap();
    let captured = server_task.await.unwrap();
    assert_eq!(captured.len(), 2);
    assert!(matches!(
        out.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "informed reply"
    ));
    assert!(captured[1].contains("same turn as read-only tools"));
}

#[tokio::test]
async fn rig_agent_deadline_truncation_reports_effective_timeout_and_fallback_shares_budget() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let primary_hang = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let primary = RigRefundAgent::from_sidrune(
        &SecretString::from("sk-hang"),
        &format!("http://{addr}/v1"),
        "hang-model",
        Arc::new(InMemoryOrderRepository::new()),
        Arc::new(InMemoryRefundCaseRepository::new()),
        Arc::new(InMemoryAuditLogRepository::new()),
        RefundPolicyConfig::default(),
    )
    .with_call_timeout(Duration::from_secs(5));

    let tight_err = primary
        .analyze_with_deadline(
            sample_input(),
            None,
            Some(Instant::now() + Duration::from_millis(120)),
        )
        .await
        .unwrap_err();
    match tight_err {
        AgentError::Provider(msg) => {
            assert!(
                msg.contains("ms") && !msg.contains("after 5s"),
                "expected truncated effective timeout in ms, got: {msg}"
            );
        }
        other => panic!("expected Provider timeout error, got {other:?}"),
    }
    primary_hang.abort();

    // Verify FallbackRefundAgent caps primary and succeeds via fallback within shared budget.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let primary_hang2 = tokio::spawn(async move {
        let (_stream, _) = listener2.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let primary2 = Arc::new(
        RigRefundAgent::from_sidrune(
            &SecretString::from("sk-hang-2"),
            &format!("http://{addr2}/v1"),
            "hang-model-2",
            Arc::new(InMemoryOrderRepository::new()),
            Arc::new(InMemoryRefundCaseRepository::new()),
            Arc::new(InMemoryAuditLogRepository::new()),
            RefundPolicyConfig::default(),
        )
        .with_call_timeout(Duration::from_secs(5)),
    );
    let fallback = Arc::new(StubAgent {
        kind: StubOutcome::OkReply("fallback within shared budget"),
    });
    let composite = FallbackRefundAgent::new(primary2, fallback, "primary", "fallback")
        .with_budgets(Duration::from_millis(600), Duration::from_millis(120));

    let started = Instant::now();
    let out = composite.analyze(sample_input()).await.unwrap();
    let elapsed = started.elapsed();
    primary_hang2.abort();

    assert!(elapsed < Duration::from_millis(600), "elapsed={elapsed:?}");
    assert!(matches!(
        out.decision,
        RefundIntentDecision::NeedClarification { ref reply_text, .. }
        if reply_text == "fallback within shared budget"
    ));
}
