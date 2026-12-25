//! Offline deterministic `Temporal` workflow history replay compatibility tests.
//!
//! Guards against accidental non-deterministic edits to `RefundWorkflow` in CI by replaying
//! committed Golden Workflow History JSON fixtures without requiring a live Temporal server.

#![allow(clippy::unwrap_used)]

use temporalio_client::WorkflowHistory;
use temporalio_sdk::workflow_replayer::{
    WorkflowReplayError, WorkflowReplayFailure, WorkflowReplayer, WorkflowReplayerOptions,
};
use workflows::RefundWorkflow;

const GOLDEN_FIXTURES: &[(&str, &[u8])] = &[
    (
        "clarification_timeout.json",
        include_bytes!("fixtures/clarification_timeout.json"),
    ),
    (
        "auto_approved_refund.json",
        include_bytes!("fixtures/auto_approved_refund.json"),
    ),
    (
        "timeout_reconcile_succeeded.json",
        include_bytes!("fixtures/timeout_reconcile_succeeded.json"),
    ),
    (
        "human_approval_sla_escalated_timeout.json",
        include_bytes!("fixtures/human_approval_sla_escalated_timeout.json"),
    ),
];

fn build_replayer() -> WorkflowReplayer {
    let options = WorkflowReplayerOptions::new()
        .register_workflow::<RefundWorkflow>()
        .unwrap()
        .build();
    WorkflowReplayer::new(options).unwrap()
}

#[tokio::test]
async fn offline_replay_golden_workflow_histories_are_deterministic() {
    let replayer = build_replayer();
    for (name, raw_json) in GOLDEN_FIXTURES {
        let decoded = WorkflowHistory::from_json(raw_json)
            .unwrap_or_else(|err| panic!("failed decoding golden fixture {name}: {err}"));
        replayer
            .replay_workflow(decoded)
            .await
            .unwrap_or_else(|err| panic!("golden fixture {name} failed replay: {err}"));
    }
}

#[tokio::test]
async fn offline_replay_detects_non_deterministic_activity_mismatch() {
    let base_json = std::str::from_utf8(GOLDEN_FIXTURES[0].1).unwrap();
    let replayer = build_replayer();

    for (label, mutated) in [
        (
            "activity_type",
            base_json.replace(
                "RefundActivities::notify_line_customer",
                "legacy_unexpected_activity",
            ),
        ),
        (
            "activity_id",
            base_json.replace("\"activity_id\": \"1\"", "\"activity_id\": \"999\""),
        ),
    ] {
        assert_ne!(
            mutated, base_json,
            "mutation for {label} did not alter golden fixture"
        );
        let decoded = WorkflowHistory::from_json(mutated.as_bytes()).unwrap();
        let err = replayer.replay_workflow(decoded).await.unwrap_err();
        assert!(
            matches!(
                err,
                WorkflowReplayError::Replay(WorkflowReplayFailure::Nondeterminism { .. })
            ),
            "expected nondeterminism replay failure for {label} mismatch, got: {err:?}"
        );
    }
}
