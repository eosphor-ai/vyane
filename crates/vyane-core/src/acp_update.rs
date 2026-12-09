//! Project harness stream events onto Agent Client Protocol `session/update`
//! notifications.
//!
//! The projection is pure. It does not read configuration, open a session,
//! spawn a process, or send bytes. Text copied out of an event is limited to
//! a fixed UTF-8 byte cap per field, and every cut is on a character
//! boundary. Answer deltas are the one exception: they are copied whole, so
//! the client can rebuild the exact answer.

use serde_json::{Value, json};

use crate::text::{redact_credentials as redact, truncate_utf8};
use crate::{HarnessStreamEvent, PlanEntry};

/// UTF-8 byte cap for a tool name copied into a `tool_call` update.
pub const MAX_TOOL_NAME_BYTES: usize = 128;

/// UTF-8 byte cap for a tool summary copied into a `tool_call` update.
pub const MAX_TOOL_SUMMARY_BYTES: usize = 1024;

/// UTF-8 byte cap for a tool result copied into a `tool_call_update`.
pub const MAX_TOOL_OUTPUT_BYTES: usize = 2048;

/// UTF-8 byte cap for one reasoning fragment copied into an
/// `agent_thought_chunk` update.
pub const MAX_THOUGHT_BYTES: usize = 8192;

/// Most plan entries copied into one `plan` update. Later entries are dropped.
pub const MAX_PLAN_ENTRIES: usize = 64;

/// UTF-8 byte cap for the content of one plan entry.
pub const MAX_PLAN_ENTRY_BYTES: usize = 512;

/// Most tool-call file locations attached to one `tool_call` update.
pub const MAX_TOOL_LOCATIONS: usize = 16;

/// UTF-8 byte cap for one file path in `tool_call.locations`.
pub const MAX_TOOL_LOCATION_PATH_BYTES: usize = 512;

/// Largest tool summary scanned for JSON file locations.
const MAX_LOCATION_SCAN_BYTES: usize = 64 * 1024;

const JSONRPC_VERSION: &str = "2.0";

/// Semantic ACP `tool_call.kind` classification derived from a tool name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolCallKind {
    Read,
    Edit,
    Execute,
    Search,
    Other,
}

impl ToolCallKind {
    /// Wire token used by ACP `tool_call` updates.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Edit => "edit",
            Self::Execute => "execute",
            Self::Search => "search",
            Self::Other => "other",
        }
    }
}

impl std::fmt::Display for ToolCallKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One workspace file location referenced by a tool call.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ToolCallLocation {
    pub path: String,
    pub line: Option<u64>,
}

/// Classify a harness tool name onto a semantic ACP [`ToolCallKind`].
///
/// Matching splits camelCase and punctuation tokens (`_`, `-`, `.`, `/`, `:`),
/// so names like `Read`, `read_file`, `readFile`, `Edit`, `file_change`,
/// `search_replace`, `Bash`, `command_execution`, `run_terminal_cmd`, `Grep`,
/// and `web_search` classify accurately without false substring matches (such
/// as matching `thread` as `read`).
#[must_use]
pub fn classify_tool_kind(name: &str) -> ToolCallKind {
    let tokens = tool_name_tokens(name);
    if tokens.is_empty() {
        return ToolCallKind::Other;
    }

    // Check edit/mutation verbs first so `search_replace` classifies as `Edit`.
    let is_edit = tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "edit"
                | "multiedit"
                | "write"
                | "patch"
                | "replace"
                | "delete"
                | "remove"
                | "create"
                | "modify"
                | "update"
                | "rename"
                | "move"
                | "mkdir"
        )
    }) || has_pair(&tokens, "file", "change");
    if is_edit {
        return ToolCallKind::Edit;
    }

    let is_execute = tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "bash"
                | "shell"
                | "exec"
                | "execute"
                | "command"
                | "cmd"
                | "terminal"
                | "powershell"
                | "pwsh"
                | "sh"
                | "zsh"
        )
    });
    if is_execute {
        return ToolCallKind::Execute;
    }

    let is_search = tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "grep" | "glob" | "search" | "find" | "ripgrep" | "rg" | "locate"
        )
    });
    if is_search {
        return ToolCallKind::Search;
    }

    let is_read = tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "read" | "view" | "cat" | "ls" | "readdir" | "stat" | "inspect" | "open"
        )
    }) || has_pair(&tokens, "list", "dir")
        || has_pair(&tokens, "list", "directory")
        || has_pair(&tokens, "list", "files")
        || has_pair(&tokens, "get", "file");
    if is_read {
        return ToolCallKind::Read;
    }

    ToolCallKind::Other
}

/// Build a structured JSON-object `rawInput` payload from a tool summary.
///
/// The summary is first bounded to [`MAX_TOOL_SUMMARY_BYTES`] on a UTF-8
/// character boundary. When the bounded text parses as a JSON object, its keys
/// are preserved at the top level alongside `"summary"` (unless the object
/// already provides `"summary"`). Non-object JSON values are placed under
/// `"args"` alongside `"summary"`. Plain text summaries become
/// `{"summary": ...}`. The return value is always a JSON object.
#[must_use]
pub fn structured_raw_input(summary: &str) -> Value {
    let bounded = truncate_utf8(summary, MAX_TOOL_SUMMARY_BYTES);
    match serde_json::from_str::<Value>(bounded) {
        Ok(Value::Object(mut map)) => {
            map.entry("summary".to_string())
                .or_insert_with(|| Value::String(bounded.to_string()));
            Value::Object(map)
        }
        Ok(other) if !bounded.trim().is_empty() => json!({
            "summary": bounded,
            "args": other,
        }),
        _ => json!({
            "summary": bounded,
        }),
    }
}

/// Extract bounded workspace file locations from a JSON tool input summary.
///
/// Recognizes single-object path fields (`file_path`, `path`, `target_file`,
/// `notebook_path`, `file`, `filename`, `old_path`, `new_path`), optional
/// positive line fields (`line`, `start_line`), and nested `changes`/`edits`/
/// `files` arrays (including top-level arrays such as Codex `file_change`).
#[must_use]
pub fn extract_tool_locations(summary: &str) -> Vec<ToolCallLocation> {
    if summary.len() > MAX_LOCATION_SCAN_BYTES {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_str::<Value>(summary) else {
        return Vec::new();
    };
    let mut locations = Vec::new();
    collect_locations(&parsed, &mut locations);
    locations
}

/// Project one [`HarnessStreamEvent`] into an ACP `session/update` notification.
///
/// `tool_call_id` is written only for [`HarnessStreamEvent::ToolUse`] and
/// [`HarnessStreamEvent::ToolResult`]. The caller supplies it, so repeating the
/// same event and id repeats the same `toolCallId`, and a caller that passes
/// the id of the matching `ToolUse` links the result to that call. Other events
/// ignore it.
///
/// - [`HarnessStreamEvent::Delta`]: an empty delta (`""`) returns `None`. Any
///   other delta becomes an `agent_message_chunk` whose `content` is a text
///   block. The text is copied whole.
/// - [`HarnessStreamEvent::ReasoningDelta`]: an empty fragment returns `None`.
///   Any other fragment becomes an `agent_thought_chunk` text block, limited to
///   [`MAX_THOUGHT_BYTES`].
/// - [`HarnessStreamEvent::ToolUse`]: becomes a `tool_call`. `name` and `title`
///   are the tool name, `kind` is classified semantically via
///   [`classify_tool_kind`] (`read`, `edit`, `execute`, `search`, or `other`),
///   `status` is `in_progress`, `rawInput` is a structured JSON object built by
///   [`structured_raw_input`], and `locations` is included when file paths can
///   be extracted via [`extract_tool_locations`]. The name is limited to
///   [`MAX_TOOL_NAME_BYTES`] and the summary to [`MAX_TOOL_SUMMARY_BYTES`].
/// - [`HarnessStreamEvent::ToolResult`]: becomes a `tool_call_update` with
///   `status` `failed` when `is_error` is set and `completed` otherwise. A
///   non-empty summary is copied as one text content block, after values that
///   look like keys or tokens are masked, limited to [`MAX_TOOL_OUTPUT_BYTES`].
/// - [`HarnessStreamEvent::Plan`]: becomes a `plan`. Entry content is trimmed,
///   entries left empty are dropped, content is limited to
///   [`MAX_PLAN_ENTRY_BYTES`], and at most [`MAX_PLAN_ENTRIES`] entries are
///   kept. A plan with no entries left returns `None`.
///
/// A cut never splits a UTF-8 character.
pub fn project_session_update(
    session_id: &str,
    event: &HarnessStreamEvent,
    tool_call_id: &str,
) -> Option<Value> {
    let update = match event {
        HarnessStreamEvent::Delta(text) => {
            if text.is_empty() {
                return None;
            }
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": text }
            })
        }
        HarnessStreamEvent::ReasoningDelta(text) => {
            if text.is_empty() {
                return None;
            }
            json!({
                "sessionUpdate": "agent_thought_chunk",
                "content": {
                    "type": "text",
                    "text": truncate_utf8(text, MAX_THOUGHT_BYTES),
                }
            })
        }
        HarnessStreamEvent::ToolUse { name, summary } => {
            let truncated_name = truncate_utf8(name, MAX_TOOL_NAME_BYTES);
            let kind = classify_tool_kind(truncated_name);
            let raw_input = structured_raw_input(summary);
            let locations = extract_tool_locations(summary);
            let mut update = json!({
                "sessionUpdate": "tool_call",
                "toolCallId": tool_call_id,
                "title": truncated_name,
                "name": truncated_name,
                "kind": kind.as_str(),
                "status": "in_progress",
                "rawInput": raw_input,
            });
            if !locations.is_empty() {
                let encoded: Vec<Value> = locations
                    .into_iter()
                    .map(|loc| match loc.line {
                        Some(line) => json!({ "path": loc.path, "line": line }),
                        None => json!({ "path": loc.path }),
                    })
                    .collect();
                update["locations"] = Value::Array(encoded);
            }
            update
        }
        HarnessStreamEvent::ToolResult {
            summary, is_error, ..
        } => {
            let status = if *is_error { "failed" } else { "completed" };
            let mut update = json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": tool_call_id,
                "status": status,
            });
            // Mask before the cut, so a key split by the cap is still masked.
            let output = redact(summary);
            let output = truncate_utf8(&output, MAX_TOOL_OUTPUT_BYTES);
            if !output.is_empty() {
                update["content"] = json!([{
                    "type": "content",
                    "content": { "type": "text", "text": output }
                }]);
            }
            update
        }
        HarnessStreamEvent::Plan { entries } => {
            let entries = plan_entries(entries);
            if entries.is_empty() {
                return None;
            }
            json!({
                "sessionUpdate": "plan",
                "entries": entries,
            })
        }
    };
    Some(notification(session_id, update))
}

fn notification(session_id: &str, update: Value) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "method": "session/update",
        "params": {
            "sessionId": session_id,
            "update": update,
        }
    })
}

fn plan_entries(entries: &[PlanEntry]) -> Vec<Value> {
    entries
        .iter()
        .filter_map(|entry| {
            let content = truncate_utf8(entry.content.trim(), MAX_PLAN_ENTRY_BYTES);
            if content.is_empty() {
                return None;
            }
            Some(json!({
                "content": content,
                "priority": entry.priority.as_str(),
                "status": entry.status.as_str(),
            }))
        })
        .take(MAX_PLAN_ENTRIES)
        .collect()
}

fn tool_name_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;

    for ch in name.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn has_pair(tokens: &[String], first: &str, second: &str) -> bool {
    tokens
        .windows(2)
        .any(|window| window[0] == first && window[1] == second)
}

const PATH_KEYS: &[&str] = &[
    "file_path",
    "path",
    "target_file",
    "notebook_path",
    "file",
    "filename",
    "old_path",
    "new_path",
];

const LINE_KEYS: &[&str] = &["line", "start_line"];

const NESTED_LOCATION_ARRAYS: &[&str] = &["changes", "edits", "files"];

fn collect_locations(value: &Value, out: &mut Vec<ToolCallLocation>) {
    if out.len() >= MAX_TOOL_LOCATIONS {
        return;
    }
    match value {
        Value::Object(map) => {
            let line = LINE_KEYS
                .iter()
                .find_map(|key| map.get(*key).and_then(Value::as_u64))
                .filter(|&line| line > 0);
            for key in PATH_KEYS {
                if let Some(raw_path) = map.get(*key).and_then(Value::as_str) {
                    push_location(raw_path, line, out);
                    if out.len() >= MAX_TOOL_LOCATIONS {
                        return;
                    }
                }
            }
            for array_key in NESTED_LOCATION_ARRAYS {
                if let Some(Value::Array(items)) = map.get(*array_key) {
                    for item in items {
                        collect_locations(item, out);
                        if out.len() >= MAX_TOOL_LOCATIONS {
                            return;
                        }
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_locations(item, out);
                if out.len() >= MAX_TOOL_LOCATIONS {
                    return;
                }
            }
        }
        _ => {}
    }
}

fn push_location(raw_path: &str, line: Option<u64>, out: &mut Vec<ToolCallLocation>) {
    if out.len() >= MAX_TOOL_LOCATIONS {
        return;
    }
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return;
    }
    let bounded = truncate_utf8(trimmed, MAX_TOOL_LOCATION_PATH_BYTES);
    if bounded.is_empty() {
        return;
    }
    let candidate = ToolCallLocation {
        path: bounded.to_string(),
        line,
    };
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}
