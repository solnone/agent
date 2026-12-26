//! Finalization prompt rendering and resilient structured decision parsing.

use rig_core::completion::{
    Message,
    message::{AssistantContent, UserContent},
};
use tracing::warn;

use crate::{
    guardrails::{SYSTEM_PREAMBLE, sanitize_agent_decision},
    intent::{RefundIntentDecision, RefundIntentEnvelope},
};

const FINALIZE_PREAMBLE_SUFFIX: &str = "\n\nFINALIZATION MODE:\n- Do NOT invoke any tools.\n- Convert the conversation and summarized tool findings into ONLY a valid JSON object matching the provided schema.";
pub(super) const FINALIZE_INSTRUCTION: &str = "Convert the conversation and tool findings into a JSON object matching {\"decision\": <RefundIntentDecision>}.";

pub(super) fn finalization_preamble() -> String {
    format!("{SYSTEM_PREAMBLE}{FINALIZE_PREAMBLE_SUFFIX}")
}

fn render_user_message_text(content: &[UserContent]) -> String {
    let mut parts = Vec::with_capacity(content.len());
    for item in content {
        match item {
            UserContent::Text(t) => parts.push(t.text.clone()),
            UserContent::ToolResult(tr) => {
                let body = tr
                    .content
                    .iter()
                    .map(|c| {
                        c.as_text().map_or_else(
                            || serde_json::to_string(c).unwrap_or_default(),
                            str::to_owned,
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                parts.push(format!("[tool_result {}] {body}", tr.name.as_str()));
            }
            other => {
                if let Ok(json) = serde_json::to_string(other) {
                    parts.push(json);
                }
            }
        }
    }
    parts.join("\n")
}

fn render_assistant_message_text(content: &[AssistantContent]) -> String {
    let mut parts = Vec::with_capacity(content.len());
    for item in content {
        match item {
            AssistantContent::Text(t) => parts.push(t.text.clone()),
            AssistantContent::ToolCall(tc) => {
                parts.push(format!(
                    "[tool_call {}] {}",
                    tc.function.name.as_str(),
                    tc.function.arguments_value()
                ));
            }
            other => {
                if let Ok(json) = serde_json::to_string(other) {
                    parts.push(json);
                }
            }
        }
    }
    parts.join("\n")
}

pub(super) fn build_finalization_messages(
    messages: &[Message],
    instruction: &str,
) -> (Vec<Message>, Message) {
    let mut turns: Vec<(bool, String)> = Vec::new();
    for msg in messages {
        let (is_user, text) = match msg {
            Message::User { content } => (true, render_user_message_text(content)),
            Message::Assistant(assistant) => {
                (false, render_assistant_message_text(&assistant.content))
            }
            Message::System { content } => (true, content.clone()),
        };
        if text.trim().is_empty() {
            continue;
        }
        if turns.is_empty() && !is_user {
            continue;
        }
        if let Some((last_is_user, last_text)) = turns.last_mut()
            && *last_is_user == is_user
        {
            last_text.push('\n');
            last_text.push_str(&text);
        } else {
            turns.push((is_user, text));
        }
    }

    if let Some((true, last_text)) = turns.last_mut() {
        last_text.push('\n');
        last_text.push_str(instruction);
    } else {
        turns.push((true, instruction.to_owned()));
    }

    let mut plain_messages: Vec<Message> = turns
        .into_iter()
        .map(|(is_user, text)| {
            if is_user {
                Message::user(text)
            } else {
                Message::assistant(text)
            }
        })
        .collect();
    let prompt = plain_messages
        .pop()
        .unwrap_or_else(|| Message::user(instruction));
    (plain_messages, prompt)
}

fn parse_decision_slice(slice: &str) -> Option<RefundIntentDecision> {
    if let Ok(env) = serde_json::from_str::<RefundIntentEnvelope>(slice) {
        return Some(env.decision);
    }
    serde_json::from_str::<RefundIntentDecision>(slice).ok()
}

pub(super) fn try_parse_decision(raw_text: &str) -> Option<RefundIntentDecision> {
    let trimmed = raw_text.trim();
    if let Some(parsed) = parse_decision_slice(trimmed) {
        return Some(parsed);
    }
    // Scan balanced JSON objects so prose containing unrelated braces does not defeat extraction.
    let bytes = trimmed.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = trimmed[start..].find('{') {
        let obj_start = start + rel;
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escape = false;
        for (idx, &b) in bytes[obj_start..].iter().enumerate() {
            if in_string {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let candidate = &trimmed[obj_start..=obj_start + idx];
                        if let Some(parsed) = parse_decision_slice(candidate) {
                            return Some(parsed);
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
        start = obj_start + 1;
    }
    None
}

pub(super) fn parse_decision_or_clarify(raw_text: &str) -> RefundIntentDecision {
    if let Some(parsed) = try_parse_decision(raw_text) {
        return sanitize_agent_decision(parsed);
    }
    warn!("LLM returned non-JSON or invalid RefundIntentDecision; falling back to clarification");
    RefundIntentDecision::NeedClarification {
        missing_fields: vec!["order_no".to_owned(), "reason".to_owned()],
        reply_text: "請提供您的訂單編號與退款原因，我來為您確認是否符合退款資格。".to_owned(),
    }
}
