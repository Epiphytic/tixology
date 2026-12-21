//! Bounded metadata capture. No native strings or identifiers cross this boundary.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{self, Receiver, SyncSender, TrySendError},
};

use serde_json::Value;

use crate::Engine;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    Startup,
    StartupProbe,
    User,
    Assistant,
    Tool,
    Lifecycle,
    Compaction,
    Unknown,
    GapOverflow,
}

#[derive(Default)]
struct Loss {
    dropped: AtomicU64,
    tail_gap: AtomicBool,
}

/// Single-producer handle. The engine only attempts nonblocking sends.
pub struct Observer {
    send: SyncSender<Observation>,
    loss: Arc<Loss>,
}

/// Drain observations off the native session thread. On close, an outstanding
/// overflow marker follows all observations already queued.
pub struct Observations {
    recv: Receiver<Observation>,
    loss: Arc<Loss>,
}

pub fn observation_channel(capacity: usize) -> Option<(Observer, Observations)> {
    if !(1..=4096).contains(&capacity) {
        return None;
    }
    let (send, recv) = mpsc::sync_channel(capacity);
    let loss = Arc::new(Loss::default());
    Some((
        Observer {
            send,
            loss: loss.clone(),
        },
        Observations { recv, loss },
    ))
}

impl Observer {
    pub(crate) fn emit(&self, event: Observation) {
        if self.loss.tail_gap.load(Ordering::Relaxed) {
            if self.send.try_send(Observation::GapOverflow).is_err() {
                self.lost();
                return;
            }
            self.loss.tail_gap.store(false, Ordering::Release);
        }
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            self.send.try_send(event)
        {
            self.lost();
        }
    }

    fn lost(&self) {
        self.loss.dropped.fetch_add(1, Ordering::Relaxed);
        self.loss.tail_gap.store(true, Ordering::Release);
    }
}

impl Observations {
    pub fn recv(&self) -> Option<Observation> {
        match self.recv.recv() {
            Ok(event) => Some(event),
            Err(_) if self.loss.tail_gap.swap(false, Ordering::AcqRel) => {
                Some(Observation::GapOverflow)
            }
            Err(_) => None,
        }
    }

    pub fn dropped(&self) -> u64 {
        self.loss.dropped.load(Ordering::Relaxed)
    }
}

pub(crate) fn outgoing_prompt(engine: Engine, frame: &Value) -> bool {
    match engine {
        Engine::Claude => frame["type"] == "user",
        Engine::OpenCode => frame["method"] == "session/prompt",
        Engine::Codex | Engine::Sol => frame["method"] == "turn/start",
    }
}

pub(crate) fn observe(engine: Engine, frame: &Value, mut emit: impl FnMut(Observation)) {
    match engine {
        Engine::Codex | Engine::Sol => emit(codex(frame)),
        Engine::Claude => claude(frame, emit),
        Engine::OpenCode => {
            let update = frame["params"]["update"]["sessionUpdate"].as_str();
            emit(match update {
                Some("agent_message_chunk" | "agent_thought_chunk" | "plan") => {
                    Observation::Assistant
                }
                Some("tool_call" | "tool_call_update") => Observation::Tool,
                Some("user_message_chunk" | "usage_update" | "session_info_update") => {
                    Observation::Lifecycle
                }
                None if frame["result"]["stopReason"].is_string() => Observation::Lifecycle,
                _ => Observation::Unknown,
            });
        }
    }
}

fn codex(frame: &Value) -> Observation {
    use Observation::*;
    match frame["method"].as_str() {
        Some("item/started" | "item/completed") => match frame["params"]["item"]["type"].as_str() {
            Some("userMessage") => Lifecycle,
            Some("agentMessage" | "reasoning" | "plan") => Assistant,
            Some(
                "commandExecution"
                | "fileChange"
                | "mcpToolCall"
                | "dynamicToolCall"
                | "webSearch"
                | "imageView"
                | "imageGeneration"
                | "collabAgentToolCall",
            ) => Tool,
            Some("contextCompaction") => Compaction,
            _ => Unknown,
        },
        Some(
            "item/agentMessage/delta"
            | "item/reasoning/summaryTextDelta"
            | "item/reasoning/textDelta"
            | "item/reasoning/summaryPartAdded"
            | "item/plan/delta",
        ) => Assistant,
        Some(
            "item/commandExecution/outputDelta"
            | "item/fileChange/outputDelta"
            | "item/mcpToolCall/progress"
            | "item/commandExecution/requestApproval"
            | "item/fileChange/requestApproval"
            | "item/tool/call",
        ) => Tool,
        Some("thread/compacted") => Compaction,
        Some(
            "thread/started"
            | "thread/status/changed"
            | "turn/started"
            | "turn/completed"
            | "turn/diff/updated"
            | "turn/plan/updated"
            | "thread/tokenUsage/updated",
        ) => Lifecycle,
        None if frame.get("id").is_some()
            && (frame.get("result").is_some() || frame.get("error").is_some()) =>
        {
            Lifecycle
        }
        _ => Unknown,
    }
}

fn claude(frame: &Value, mut emit: impl FnMut(Observation)) {
    use Observation::*;
    match frame["type"].as_str() {
        Some("system") => emit(match frame["subtype"].as_str() {
            Some("compact_boundary") => Compaction,
            Some("init" | "status" | "task_notification" | "task_started" | "task_progress") => {
                Lifecycle
            }
            _ => Unknown,
        }),
        Some("assistant" | "user") => {
            let fallback = if frame["type"] == "assistant" {
                Assistant
            } else if frame["isReplay"] == true {
                Lifecycle
            } else {
                User
            };
            if let Some(blocks) = frame["message"]["content"].as_array() {
                for block in blocks.iter().take(64) {
                    emit(match block["type"].as_str() {
                        Some(
                            "tool_use" | "tool_result" | "server_tool_use" | "mcp_tool_use"
                            | "mcp_tool_result",
                        ) => Tool,
                        Some("text" | "thinking" | "redacted_thinking" | "image" | "document") => {
                            fallback
                        }
                        _ => Unknown,
                    });
                }
                if blocks.len() > 64 {
                    emit(GapOverflow);
                }
                if blocks.is_empty() {
                    emit(Unknown);
                }
            } else {
                emit(if frame["message"]["content"].is_string() {
                    fallback
                } else {
                    Unknown
                });
            }
        }
        Some("result" | "control_response" | "control_request" | "keep_alive") => emit(Lifecycle),
        Some("tool_progress" | "tool_use_summary") => emit(Tool),
        // Do not infer coverage for new SDK frame formats from their text.
        _ => emit(Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn native_tool_frame_is_visible_without_copying_its_arguments() {
        let frame = json!({
            "method":"item/started",
            "params":{"item":{"type":"commandExecution","id":"PRIVATE_ID","command":"PRIVATE_ARGUMENT"}}
        });
        assert_eq!(codex(&frame), Observation::Tool);
        assert_eq!(
            codex(&json!({"method":"future-private-method","text":"CANARY"})),
            Observation::Unknown
        );
    }

    #[test]
    fn claude_classifies_blocks_in_order_and_marks_unsupported_coverage() {
        let mut events = Vec::new();
        observe(
            Engine::Claude,
            &json!({"type":"assistant","message":{"content":[
                {"type":"text","text":"PRIVATE_PROMPT"},{"type":"tool_use","input":{"token":"PRIVATE_ARGUMENT"}},
                {"type":"future","id":"PRIVATE_ID"}
            ]}}),
            |event| events.push(event),
        );
        assert_eq!(
            events,
            [
                Observation::Assistant,
                Observation::Tool,
                Observation::Unknown
            ]
        );
    }

    #[test]
    fn a_full_channel_preserves_gap_order_even_at_disconnect() {
        use Observation::*;
        let (observer, drain) = observation_channel(1).unwrap();
        observer.emit(Startup);
        observer.emit(User);
        assert_eq!(drain.recv(), Some(Startup));
        observer.emit(Assistant);
        drop(observer);
        assert_eq!(drain.recv(), Some(GapOverflow));
        assert_eq!(drain.recv(), Some(GapOverflow));
        assert_eq!(drain.recv(), None);
        assert_eq!(drain.dropped(), 2);
    }
}
