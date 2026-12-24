//! Offline deterministic `Temporal` workflow history replay compatibility tests.
//!
//! Guards against accidental non-deterministic edits to `RefundWorkflow` in CI without
//! requiring a live Temporal server.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;

use domain::RefundCaseStatus;
use serde::Serialize;
use temporalio_client::WorkflowHistory;
use temporalio_common::protos::temporal::api::{
    common::v1::{ActivityType, Payload, Payloads, WorkflowType},
    enums::v1::EventType,
    history::v1::{
        ActivityTaskCompletedEventAttributes, ActivityTaskScheduledEventAttributes,
        ActivityTaskStartedEventAttributes, History, HistoryEvent, TimerFiredEventAttributes,
        TimerStartedEventAttributes, WorkflowExecutionCompletedEventAttributes,
        WorkflowExecutionStartedEventAttributes, WorkflowTaskCompletedEventAttributes,
        WorkflowTaskScheduledEventAttributes, WorkflowTaskStartedEventAttributes,
        history_event::Attributes,
    },
    sdk::v1::WorkflowTaskCompletedMetadata,
    taskqueue::v1::TaskQueue,
};
use temporalio_sdk::workflow_replayer::{
    WorkflowReplayError, WorkflowReplayFailure, WorkflowReplayer, WorkflowReplayerOptions,
};
use workflows::{RefundWorkflow, RefundWorkflowInput, RefundWorkflowOutput, RefundWorkflowTimings};

const REPLAY_WORKFLOW_ID: &str = "refund-replay-timeout-1";
const REPLAY_RUN_ID: &str = "run-replay-timeout-1";
const REPLAY_TASK_QUEUE: &str = "ReplayTaskQueue";

fn json_payload<T: Serialize>(value: &T) -> Payload {
    let mut metadata = HashMap::new();
    metadata.insert("encoding".to_owned(), b"json/plain".to_vec());
    Payload {
        metadata,
        data: serde_json::to_vec(value).unwrap(),
        external_payloads: Vec::new(),
    }
}

fn replay_task_queue() -> TaskQueue {
    TaskQueue {
        name: REPLAY_TASK_QUEUE.to_owned(),
        kind: 0,
        normal_name: String::new(),
    }
}

fn make_event(
    event_id: i64,
    secs: u64,
    event_type: EventType,
    attributes: Attributes,
) -> HistoryEvent {
    HistoryEvent {
        event_id,
        event_time: Some((std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)).into()),
        event_type: event_type as i32,
        version: 0,
        task_id: event_id,
        worker_may_ignore: false,
        user_metadata: None,
        links: Vec::new(),
        principal: None,
        event_group_markers: Vec::new(),
        attributes: Some(attributes),
    }
}

fn push_workflow_task(events: &mut Vec<HistoryEvent>, start_id: i64, secs: u64, req_id: &str) {
    events.push(make_event(
        start_id,
        secs,
        EventType::WorkflowTaskScheduled,
        Attributes::WorkflowTaskScheduledEventAttributes(WorkflowTaskScheduledEventAttributes {
            task_queue: Some(replay_task_queue()),
            start_to_close_timeout: std::time::Duration::from_secs(10).try_into().ok(),
            attempt: 1,
        }),
    ));
    events.push(make_event(
        start_id + 1,
        secs,
        EventType::WorkflowTaskStarted,
        Attributes::WorkflowTaskStartedEventAttributes(WorkflowTaskStartedEventAttributes {
            scheduled_event_id: start_id,
            identity: "replay-worker".to_owned(),
            request_id: req_id.to_owned(),
            ..Default::default()
        }),
    ));
    events.push(make_event(
        start_id + 2,
        secs,
        EventType::WorkflowTaskCompleted,
        Attributes::WorkflowTaskCompletedEventAttributes(WorkflowTaskCompletedEventAttributes {
            scheduled_event_id: start_id,
            started_event_id: start_id + 1,
            identity: "replay-worker".to_owned(),
            sdk_metadata: Some(WorkflowTaskCompletedMetadata {
                core_used_flags: vec![1, 2, 3],
                ..Default::default()
            }),
            ..Default::default()
        }),
    ));
}

fn push_notify_activity(
    events: &mut Vec<HistoryEvent>,
    start_id: i64,
    wft_completed_id: i64,
    secs: u64,
    activity_id: &str,
    activity_name: &str,
) {
    events.push(make_event(
        start_id,
        secs,
        EventType::ActivityTaskScheduled,
        Attributes::ActivityTaskScheduledEventAttributes(ActivityTaskScheduledEventAttributes {
            activity_id: activity_id.to_owned(),
            activity_type: Some(ActivityType {
                name: activity_name.to_owned(),
            }),
            task_queue: Some(replay_task_queue()),
            start_to_close_timeout: std::time::Duration::from_secs(15).try_into().ok(),
            workflow_task_completed_event_id: wft_completed_id,
            ..Default::default()
        }),
    ));
    events.push(make_event(
        start_id + 1,
        secs,
        EventType::ActivityTaskStarted,
        Attributes::ActivityTaskStartedEventAttributes(ActivityTaskStartedEventAttributes {
            scheduled_event_id: start_id,
            identity: "replay-worker".to_owned(),
            request_id: "act-req-1".to_owned(),
            attempt: 1,
            ..Default::default()
        }),
    ));
    events.push(make_event(
        start_id + 2,
        secs,
        EventType::ActivityTaskCompleted,
        Attributes::ActivityTaskCompletedEventAttributes(ActivityTaskCompletedEventAttributes {
            result: Some(Payloads {
                payloads: vec![json_payload(&())],
            }),
            scheduled_event_id: start_id,
            started_event_id: start_id + 1,
            identity: "replay-worker".to_owned(),
            ..Default::default()
        }),
    ));
}

fn build_clarification_timeout_history(activity_id: &str, activity_name: &str) -> History {
    let wf_input = RefundWorkflowInput {
        customer_line_id: "U-REPLAY-CUST".to_owned(),
        trace_id: "trace-replay-timeout".to_owned(),
        timings: RefundWorkflowTimings::fast_for_test(),
    };
    let wf_output = RefundWorkflowOutput {
        final_status: RefundCaseStatus::Expired,
        case_id: None,
        order_no: None,
        provider_tx_id: None,
        summary: "customer clarification timeout".to_owned(),
    };

    let mut events = vec![make_event(
        1,
        1_700_000_000,
        EventType::WorkflowExecutionStarted,
        Attributes::WorkflowExecutionStartedEventAttributes(
            WorkflowExecutionStartedEventAttributes {
                workflow_type: Some(WorkflowType {
                    name: "RefundWorkflow".to_owned(),
                }),
                task_queue: Some(replay_task_queue()),
                input: Some(Payloads {
                    payloads: vec![json_payload(&wf_input)],
                }),
                original_execution_run_id: REPLAY_RUN_ID.to_owned(),
                first_execution_run_id: REPLAY_RUN_ID.to_owned(),
                attempt: 1,
                workflow_id: REPLAY_WORKFLOW_ID.to_owned(),
                ..Default::default()
            },
        ),
    )];
    push_workflow_task(&mut events, 2, 1_700_000_000, "req-1");
    events.push(make_event(
        5,
        1_700_000_000,
        EventType::TimerStarted,
        Attributes::TimerStartedEventAttributes(TimerStartedEventAttributes {
            timer_id: "1".to_owned(),
            start_to_fire_timeout: std::time::Duration::from_secs(15).try_into().ok(),
            workflow_task_completed_event_id: 4,
        }),
    ));
    events.push(make_event(
        6,
        1_700_000_015,
        EventType::TimerFired,
        Attributes::TimerFiredEventAttributes(TimerFiredEventAttributes {
            timer_id: "1".to_owned(),
            started_event_id: 5,
        }),
    ));
    push_workflow_task(&mut events, 7, 1_700_000_015, "req-2");
    push_notify_activity(
        &mut events,
        10,
        9,
        1_700_000_015,
        activity_id,
        activity_name,
    );
    push_workflow_task(&mut events, 13, 1_700_000_015, "req-3");
    events.push(make_event(
        16,
        1_700_000_015,
        EventType::WorkflowExecutionCompleted,
        Attributes::WorkflowExecutionCompletedEventAttributes(
            WorkflowExecutionCompletedEventAttributes {
                result: Some(Payloads {
                    payloads: vec![json_payload(&wf_output)],
                }),
                workflow_task_completed_event_id: 15,
                ..Default::default()
            },
        ),
    ));

    History { events }
}

fn build_replayer() -> WorkflowReplayer {
    let options = WorkflowReplayerOptions::new()
        .register_workflow::<RefundWorkflow>()
        .unwrap()
        .build();
    WorkflowReplayer::new(options).unwrap()
}

#[tokio::test]
async fn offline_replay_clarification_timeout_history_is_deterministic() {
    let history =
        build_clarification_timeout_history("1", "RefundActivities::notify_line_customer");
    let json_bytes = serde_json::to_vec(&history).unwrap();
    let decoded = WorkflowHistory::from_json(&json_bytes).unwrap();

    build_replayer().replay_workflow(decoded).await.unwrap();
}

#[tokio::test]
async fn offline_replay_detects_non_deterministic_activity_mismatch() {
    for (label, activity_id, activity_name) in [
        ("activity_type", "1", "legacy_unexpected_activity"),
        (
            "activity_id",
            "999",
            "RefundActivities::notify_line_customer",
        ),
    ] {
        let history = build_clarification_timeout_history(activity_id, activity_name);
        let json_bytes = serde_json::to_vec(&history).unwrap();
        let decoded = WorkflowHistory::from_json(&json_bytes).unwrap();

        let err = build_replayer().replay_workflow(decoded).await.unwrap_err();
        assert!(
            matches!(
                err,
                WorkflowReplayError::Replay(WorkflowReplayFailure::Nondeterminism { .. })
            ),
            "expected nondeterminism replay failure for {label} mismatch, got: {err:?}"
        );
    }
}
