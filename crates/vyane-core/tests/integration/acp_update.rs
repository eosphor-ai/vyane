//! Projection of harness stream events onto ACP `session/update` notifications.
//!
//! The byte caps below are written as literals. They must not follow
//! `MAX_TOOL_SUMMARY_BYTES` or `MAX_TOOL_NAME_BYTES`, so a larger cap in the
//! implementation fails these fixtures. The same holds for the thought,
//! tool output, and plan caps.

use vyane_core::{
    HarnessStreamEvent, PlanEntry, PlanEntryPriority, PlanEntryStatus, ToolCallKind,
    ToolCallLocation, classify_tool_kind, extract_tool_locations, project_session_update,
    structured_raw_input,
};

const SESSION_ID: &str = "sess-1";
const TOOL_CALL_ID: &str = "call-7";

#[test]
fn empty_delta_is_dropped() {
    let event = HarnessStreamEvent::Delta(String::new());
    assert!(project_session_update(SESSION_ID, &event, TOOL_CALL_ID).is_none());
}

#[test]
fn delta_projects_to_agent_message_chunk() {
    let event = HarnessStreamEvent::Delta("hello 你".to_string());
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");

    assert!(note.get("id").is_none());
    assert_eq!(note["jsonrpc"].as_str(), Some("2.0"));
    assert_eq!(note["method"].as_str(), Some("session/update"));
    assert_eq!(note["params"]["sessionId"].as_str(), Some(SESSION_ID));
    assert_eq!(
        note["params"]["update"]["sessionUpdate"].as_str(),
        Some("agent_message_chunk")
    );
    assert_eq!(
        note["params"]["update"]["content"]["type"].as_str(),
        Some("text")
    );
    assert_eq!(
        note["params"]["update"]["content"]["text"].as_str(),
        Some("hello 你")
    );
    assert!(note["params"]["update"].get("toolCallId").is_none());
    assert_eq!(
        sorted_keys(note.pointer("/params/update").expect("update")),
        vec!["content", "sessionUpdate"]
    );
}

#[test]
fn whitespace_delta_is_kept() {
    let event = HarnessStreamEvent::Delta(" ".to_string());
    let note = project_session_update(SESSION_ID, &event, "").expect("notification");
    assert_eq!(
        note["params"]["update"]["content"]["text"].as_str(),
        Some(" ")
    );
}

#[test]
fn tool_use_projects_to_tool_call() {
    let event = HarnessStreamEvent::ToolUse {
        name: "Read".to_string(),
        summary: r#"{"path":"src/lib.rs"}"#.to_string(),
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let update = note.pointer("/params/update").expect("update");

    assert!(note.get("id").is_none());
    assert_eq!(note["jsonrpc"].as_str(), Some("2.0"));
    assert_eq!(note["method"].as_str(), Some("session/update"));
    assert_eq!(note["params"]["sessionId"].as_str(), Some(SESSION_ID));
    assert_eq!(update["sessionUpdate"].as_str(), Some("tool_call"));
    assert_eq!(update["toolCallId"].as_str(), Some(TOOL_CALL_ID));
    assert_eq!(update["title"].as_str(), Some("Read"));
    assert_eq!(update["name"].as_str(), Some("Read"));
    assert_eq!(update["kind"].as_str(), Some("read"));
    assert_eq!(update["status"].as_str(), Some("in_progress"));
    assert!(update["rawInput"].is_object());
    assert_eq!(update["rawInput"]["path"].as_str(), Some("src/lib.rs"));
    assert_eq!(
        update["rawInput"]["summary"].as_str(),
        Some(r#"{"path":"src/lib.rs"}"#)
    );
    assert_eq!(
        update["locations"],
        serde_json::json!([{ "path": "src/lib.rs" }])
    );
    assert_eq!(
        sorted_keys(update),
        vec![
            "kind",
            "locations",
            "name",
            "rawInput",
            "sessionUpdate",
            "status",
            "title",
            "toolCallId",
        ]
    );
}

#[test]
fn tool_call_id_is_caller_supplied() {
    let event = HarnessStreamEvent::ToolUse {
        name: "Read".to_string(),
        summary: "src/lib.rs".to_string(),
    };
    let first = project_session_update(SESSION_ID, &event, "call-1").expect("first");
    let second = project_session_update(SESSION_ID, &event, "call-2").expect("second");
    assert_eq!(
        first
            .pointer("/params/update/toolCallId")
            .and_then(|value| value.as_str()),
        Some("call-1")
    );
    assert_eq!(
        second
            .pointer("/params/update/toolCallId")
            .and_then(|value| value.as_str()),
        Some("call-2")
    );
}

#[test]
fn tool_name_is_capped_at_128_bytes_on_a_char_boundary() {
    let name = format!("{}Z", "n".repeat(128));
    let event = HarnessStreamEvent::ToolUse {
        name,
        summary: "short".to_string(),
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    assert_eq!(
        note.pointer("/params/update/name")
            .and_then(|value| value.as_str()),
        Some("n".repeat(128).as_str())
    );
    assert_eq!(
        note.pointer("/params/update/title")
            .and_then(|value| value.as_str()),
        Some("n".repeat(128).as_str())
    );

    // 127 ASCII bytes plus a 3-byte character. Byte 128 is inside that character.
    let name = format!("{}你", "n".repeat(127));
    assert_eq!(name.len(), 130);
    assert!(!name.is_char_boundary(128));
    let event = HarnessStreamEvent::ToolUse {
        name,
        summary: "short".to_string(),
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let projected = note
        .pointer("/params/update/name")
        .and_then(|value| value.as_str())
        .expect("name");
    assert_eq!(projected, "n".repeat(127));
    assert_eq!(projected.len(), 127);
    assert!(projected.is_char_boundary(projected.len()));
}

#[test]
fn tool_summary_is_capped_at_1024_bytes() {
    let summary = format!("{}Z", "a".repeat(1024));
    let event = HarnessStreamEvent::ToolUse {
        name: "Read".to_string(),
        summary,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let raw = note
        .pointer("/params/update/rawInput/summary")
        .and_then(|value| value.as_str())
        .expect("rawInput.summary");
    assert_eq!(raw, "a".repeat(1024));
    assert_eq!(raw.len(), 1024);
    assert!(!raw.ends_with('Z'));
}

#[test]
fn tool_summary_truncation_keeps_utf8_boundaries() {
    // 1022 ASCII bytes, then U+4F60 (UTF-8 E4 BD A0). Index 1024 is the last
    // byte of that character, which is not a character boundary.
    let summary = format!("{}你tail", "a".repeat(1022));
    assert_eq!(summary.len(), 1022 + "你".len() + "tail".len());
    assert!(!summary.is_char_boundary(1024));
    let event = HarnessStreamEvent::ToolUse {
        name: "Read".to_string(),
        summary,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let raw = note
        .pointer("/params/update/rawInput/summary")
        .and_then(|value| value.as_str())
        .expect("rawInput.summary");
    assert_eq!(raw, "a".repeat(1022));
    assert_eq!(raw.len(), 1022);
    assert!(raw.len() <= 1024);
    assert!(raw.is_char_boundary(raw.len()));
    assert!(!raw.contains('你'));

    // The same character fits when the prefix leaves a full 3 bytes under the cap.
    let summary = format!("{}你", "b".repeat(1021));
    assert_eq!(summary.len(), 1024);
    let event = HarnessStreamEvent::ToolUse {
        name: "Read".to_string(),
        summary,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let raw = note
        .pointer("/params/update/rawInput/summary")
        .and_then(|value| value.as_str())
        .expect("rawInput.summary");
    assert_eq!(raw.len(), 1024);
    assert!(raw.ends_with('你'));

    // A 4-byte character that begins one byte before the cap is dropped whole.
    let summary = format!("{}😀", "c".repeat(1023));
    assert_eq!("😀".len(), 4);
    assert!(!summary.is_char_boundary(1024));
    let event = HarnessStreamEvent::ToolUse {
        name: "Read".to_string(),
        summary,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let raw = note
        .pointer("/params/update/rawInput/summary")
        .and_then(|value| value.as_str())
        .expect("rawInput.summary");
    assert_eq!(raw, "c".repeat(1023));
    assert!(!raw.contains('😀'));
}

fn sorted_keys(value: &serde_json::Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

// --- Byte-exact regression for the shapes that existed before reasoning,
// tool results, and plans were projected. Any change to these strings is a
// wire change for ACP clients.

#[test]
fn delta_wire_bytes_are_unchanged() {
    let event = HarnessStreamEvent::Delta("hello 你".to_string());
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    assert_eq!(
        serde_json::to_string(&note).expect("serialize"),
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-1","update":{"content":{"text":"hello 你","type":"text"},"sessionUpdate":"agent_message_chunk"}}}"#
    );
}

#[test]
fn tool_use_wire_shape_emits_structured_raw_input_semantic_kind_and_locations() {
    let event = HarnessStreamEvent::ToolUse {
        name: "Read".to_string(),
        summary: r#"{"path":"src/lib.rs"}"#.to_string(),
    };
    assert_eq!(event.tool_kind(), Some(ToolCallKind::Read));
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    assert_eq!(
        serde_json::to_string(&note).expect("serialize"),
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-1","update":{"kind":"read","locations":[{"path":"src/lib.rs"}],"name":"Read","rawInput":{"path":"src/lib.rs","summary":"{\"path\":\"src/lib.rs\"}"},"sessionUpdate":"tool_call","status":"in_progress","title":"Read","toolCallId":"call-7"}}}"#
    );

    let bash = HarnessStreamEvent::ToolUse {
        name: "Bash".to_string(),
        summary: "cargo test --workspace".to_string(),
    };
    let note = project_session_update(SESSION_ID, &bash, TOOL_CALL_ID).expect("notification");
    let update = note.pointer("/params/update").expect("update");
    assert_eq!(update["kind"].as_str(), Some("execute"));
    assert_eq!(
        update["rawInput"],
        serde_json::json!({ "summary": "cargo test --workspace" })
    );
    assert!(update.get("locations").is_none());
}

#[test]
fn classify_tool_kind_covers_all_semantic_categories_and_avoids_false_matches() {
    for read in [
        "Read",
        "read_file",
        "readFile",
        "ViewFile",
        "ls",
        "list_dir",
        "list_files",
        "get_file",
    ] {
        assert_eq!(classify_tool_kind(read), ToolCallKind::Read, "{read}");
    }
    for edit in [
        "Edit",
        "Write",
        "MultiEdit",
        "NotebookEdit",
        "write_file",
        "edit_file",
        "file_change",
        "apply_patch",
        "search_replace",
        "StrReplaceFile",
        "delete_file",
    ] {
        assert_eq!(classify_tool_kind(edit), ToolCallKind::Edit, "{edit}");
    }
    for execute in [
        "Bash",
        "Shell",
        "exec_command",
        "command_execution",
        "command",
        "run_terminal_cmd",
        "powershell",
    ] {
        assert_eq!(
            classify_tool_kind(execute),
            ToolCallKind::Execute,
            "{execute}"
        );
    }
    for search in [
        "Grep",
        "Glob",
        "web_search",
        "codebase_search",
        "find_by_name",
        "tool_search",
        "rg",
    ] {
        assert_eq!(classify_tool_kind(search), ToolCallKind::Search, "{search}");
    }
    for other in ["stub.echo", "thread_info", "todo", "custom_mcp", ""] {
        assert_eq!(classify_tool_kind(other), ToolCallKind::Other, "{other}");
    }
}

#[test]
fn structured_raw_input_and_locations_handle_objects_arrays_and_plain_text() {
    let parsed_obj = structured_raw_input(r#"{"file_path":"src/main.rs","line":42}"#);
    assert_eq!(parsed_obj["file_path"], "src/main.rs");
    assert_eq!(parsed_obj["line"], 42);
    assert_eq!(
        parsed_obj["summary"],
        r#"{"file_path":"src/main.rs","line":42}"#
    );

    let with_summary = structured_raw_input(r#"{"summary":"custom","path":"a.rs"}"#);
    assert_eq!(with_summary["summary"], "custom");
    assert_eq!(with_summary["path"], "a.rs");

    let parsed_arr = structured_raw_input(r#"[{"path":"a.rs"},{"path":"b.rs"}]"#);
    assert!(parsed_arr["args"].is_array());
    assert_eq!(
        parsed_arr["summary"],
        r#"[{"path":"a.rs"},{"path":"b.rs"}]"#
    );

    let plain = structured_raw_input("ls -la");
    assert_eq!(plain, serde_json::json!({ "summary": "ls -la" }));

    assert_eq!(
        extract_tool_locations(r#"{"file_path":"src/main.rs","line":42}"#),
        vec![ToolCallLocation {
            path: "src/main.rs".into(),
            line: Some(42),
        }]
    );
    assert_eq!(
        extract_tool_locations(
            r#"[{"path":"a.rs"},{"path":"a.rs"},{"path":"b.rs","start_line":7}]"#
        ),
        vec![
            ToolCallLocation {
                path: "a.rs".into(),
                line: None,
            },
            ToolCallLocation {
                path: "b.rs".into(),
                line: Some(7),
            },
        ]
    );
    assert!(extract_tool_locations("plain text").is_empty());
    assert!(extract_tool_locations(r#"{"path":"bad\npath"}"#).is_empty());
}

// --- Reasoning.

#[test]
fn empty_reasoning_is_dropped() {
    let event = HarnessStreamEvent::ReasoningDelta(String::new());
    assert!(project_session_update(SESSION_ID, &event, TOOL_CALL_ID).is_none());
}

#[test]
fn reasoning_projects_to_agent_thought_chunk() {
    let event = HarnessStreamEvent::ReasoningDelta("先读文件 then edit".to_string());
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let update = note.pointer("/params/update").expect("update");
    assert!(note.get("id").is_none());
    assert_eq!(note["method"].as_str(), Some("session/update"));
    assert_eq!(note["params"]["sessionId"].as_str(), Some(SESSION_ID));
    assert_eq!(
        update["sessionUpdate"].as_str(),
        Some("agent_thought_chunk")
    );
    assert_eq!(update["content"]["type"].as_str(), Some("text"));
    assert_eq!(
        update["content"]["text"].as_str(),
        Some("先读文件 then edit")
    );
    assert_eq!(sorted_keys(update), vec!["content", "sessionUpdate"]);

    let event = HarnessStreamEvent::ReasoningDelta(" ".to_string());
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    assert_eq!(
        note.pointer("/params/update/content/text")
            .and_then(|value| value.as_str()),
        Some(" ")
    );
}

#[test]
fn reasoning_is_capped_at_8192_bytes_on_a_char_boundary() {
    // 8191 ASCII bytes, then a 3-byte character that crosses the cap.
    let text = format!("{}你tail", "r".repeat(8191));
    assert!(!text.is_char_boundary(8192));
    let event = HarnessStreamEvent::ReasoningDelta(text);
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let projected = note
        .pointer("/params/update/content/text")
        .and_then(|value| value.as_str())
        .expect("text");
    assert_eq!(projected, "r".repeat(8191));

    // Chinese text only: 2731 characters are 8193 bytes; 2730 fit.
    let text = "思".repeat(2731);
    assert_eq!(text.len(), 8193);
    let event = HarnessStreamEvent::ReasoningDelta(text);
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let projected = note
        .pointer("/params/update/content/text")
        .and_then(|value| value.as_str())
        .expect("text");
    assert_eq!(projected, "思".repeat(2730));
    assert_eq!(projected.len(), 8190);
}

// --- Tool results.

#[test]
fn successful_tool_result_projects_to_completed_update() {
    let event = HarnessStreamEvent::ToolResult {
        name: "Read".to_string(),
        summary: "42 lines".to_string(),
        is_error: false,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    assert_eq!(
        serde_json::to_string(&note).expect("serialize"),
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-1","update":{"content":[{"content":{"text":"42 lines","type":"text"},"type":"content"}],"sessionUpdate":"tool_call_update","status":"completed","toolCallId":"call-7"}}}"#
    );
}

#[test]
fn failed_tool_result_projects_to_failed_update() {
    let event = HarnessStreamEvent::ToolResult {
        name: "Bash".to_string(),
        summary: "permission denied".to_string(),
        is_error: true,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let update = note.pointer("/params/update").expect("update");
    assert_eq!(update["sessionUpdate"].as_str(), Some("tool_call_update"));
    assert_eq!(update["toolCallId"].as_str(), Some(TOOL_CALL_ID));
    assert_eq!(update["status"].as_str(), Some("failed"));
    assert_eq!(
        update
            .pointer("/content/0/content/text")
            .and_then(|value| value.as_str()),
        Some("permission denied")
    );
}

#[test]
fn tool_result_tool_call_id_matches_the_caller_id() {
    let use_event = HarnessStreamEvent::ToolUse {
        name: "Read".to_string(),
        summary: "src/lib.rs".to_string(),
    };
    let result_event = HarnessStreamEvent::ToolResult {
        name: "Read".to_string(),
        summary: "ok".to_string(),
        is_error: false,
    };
    let call = project_session_update(SESSION_ID, &use_event, "call-9").expect("call");
    let first = project_session_update(SESSION_ID, &result_event, "call-9").expect("first");
    let again = project_session_update(SESSION_ID, &result_event, "call-9").expect("again");
    assert_eq!(
        call.pointer("/params/update/toolCallId"),
        first.pointer("/params/update/toolCallId")
    );
    assert_eq!(first, again);
}

#[test]
fn empty_tool_result_has_no_content() {
    let event = HarnessStreamEvent::ToolResult {
        name: "Write".to_string(),
        summary: String::new(),
        is_error: false,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let update = note.pointer("/params/update").expect("update");
    assert_eq!(
        sorted_keys(update),
        vec!["sessionUpdate", "status", "toolCallId"]
    );
    assert_eq!(update["status"].as_str(), Some("completed"));
}

#[test]
fn tool_result_masks_key_samples() {
    let sample = "sk-live-4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c";
    let secrets = [
        sample,
        "hunter2-sample",
        "opaque-value",
        "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
    ];
    for summary in [
        format!("exported {sample} to env"),
        "password=hunter2-sample".to_string(),
        "Authorization: Bearer opaque-value".to_string(),
        "ghp_0123456789abcdefghijklmnopqrstuvwxyz".to_string(),
    ] {
        let event = HarnessStreamEvent::ToolResult {
            name: "Bash".to_string(),
            summary,
            is_error: true,
        };
        let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
        let wire = serde_json::to_string(&note).expect("serialize");
        assert!(wire.contains("[redacted]"), "{wire}");
        for secret in secrets {
            assert!(!wire.contains(secret), "{wire}");
        }
    }
}

#[test]
fn tool_result_key_cut_by_the_cap_is_still_masked() {
    // The key starts before the 2048-byte cap and ends after it. Masking
    // happens before the cut, so no prefix of the key reaches the wire.
    let sample = "sk-live-4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c";
    let summary = format!("{} {sample}", "o".repeat(2040));
    let event = HarnessStreamEvent::ToolResult {
        name: "Bash".to_string(),
        summary,
        is_error: false,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let text = note
        .pointer("/params/update/content/0/content/text")
        .and_then(|value| value.as_str())
        .expect("text");
    assert!(text.len() <= 2048);
    assert!(!text.contains("sk-"), "{text}");
}

#[test]
fn tool_result_is_capped_at_2048_bytes_on_a_char_boundary() {
    let summary = format!("{}你tail", "a".repeat(2046));
    assert!(!summary.is_char_boundary(2048));
    let event = HarnessStreamEvent::ToolResult {
        name: "Read".to_string(),
        summary,
        is_error: false,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let text = note
        .pointer("/params/update/content/0/content/text")
        .and_then(|value| value.as_str())
        .expect("text");
    assert_eq!(text, "a".repeat(2046));

    let summary = "结".repeat(700);
    assert_eq!(summary.len(), 2100);
    let event = HarnessStreamEvent::ToolResult {
        name: "Read".to_string(),
        summary,
        is_error: false,
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let text = note
        .pointer("/params/update/content/0/content/text")
        .and_then(|value| value.as_str())
        .expect("text");
    assert_eq!(text, "结".repeat(682));
    assert_eq!(text.len(), 2046);
}

// --- Plans.

fn entry(content: &str, priority: PlanEntryPriority, status: PlanEntryStatus) -> PlanEntry {
    PlanEntry {
        content: content.to_string(),
        priority,
        status,
    }
}

#[test]
fn plan_projects_entries_in_order() {
    let event = HarnessStreamEvent::Plan {
        entries: vec![
            entry(
                "Read the config",
                PlanEntryPriority::High,
                PlanEntryStatus::Completed,
            ),
            entry(
                "  修改解析器  ",
                PlanEntryPriority::Medium,
                PlanEntryStatus::InProgress,
            ),
            entry(
                "Run tests",
                PlanEntryPriority::Low,
                PlanEntryStatus::Pending,
            ),
        ],
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    assert_eq!(
        serde_json::to_string(&note).expect("serialize"),
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-1","update":{"entries":[{"content":"Read the config","priority":"high","status":"completed"},{"content":"修改解析器","priority":"medium","status":"in_progress"},{"content":"Run tests","priority":"low","status":"pending"}],"sessionUpdate":"plan"}}}"#
    );
}

#[test]
fn empty_plan_is_dropped() {
    let event = HarnessStreamEvent::Plan {
        entries: Vec::new(),
    };
    assert!(project_session_update(SESSION_ID, &event, TOOL_CALL_ID).is_none());

    let event = HarnessStreamEvent::Plan {
        entries: vec![
            entry("", PlanEntryPriority::High, PlanEntryStatus::Pending),
            entry(" \t\n", PlanEntryPriority::Low, PlanEntryStatus::Completed),
        ],
    };
    assert!(project_session_update(SESSION_ID, &event, TOOL_CALL_ID).is_none());
}

#[test]
fn plan_drops_blank_entries_and_keeps_the_rest() {
    let event = HarnessStreamEvent::Plan {
        entries: vec![
            entry("  ", PlanEntryPriority::High, PlanEntryStatus::Pending),
            entry("step", PlanEntryPriority::Low, PlanEntryStatus::Pending),
        ],
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let entries = note
        .pointer("/params/update/entries")
        .and_then(|value| value.as_array())
        .expect("entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["content"].as_str(), Some("step"));
    assert!(note["params"]["update"].get("toolCallId").is_none());
}

#[test]
fn plan_is_capped_at_64_entries_and_512_bytes_each() {
    let entries = (0..70)
        .map(|index| {
            entry(
                &format!("step {index}"),
                PlanEntryPriority::Medium,
                PlanEntryStatus::Pending,
            )
        })
        .collect();
    let event = HarnessStreamEvent::Plan { entries };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let entries = note
        .pointer("/params/update/entries")
        .and_then(|value| value.as_array())
        .expect("entries");
    assert_eq!(entries.len(), 64);
    assert_eq!(entries[63]["content"].as_str(), Some("step 63"));

    // 511 ASCII bytes, then a 3-byte character that crosses the cap.
    let content = format!("{}计划", "p".repeat(511));
    assert!(!content.is_char_boundary(512));
    let event = HarnessStreamEvent::Plan {
        entries: vec![entry(
            &content,
            PlanEntryPriority::High,
            PlanEntryStatus::Pending,
        )],
    };
    let note = project_session_update(SESSION_ID, &event, TOOL_CALL_ID).expect("notification");
    let projected = note
        .pointer("/params/update/entries/0/content")
        .and_then(|value| value.as_str())
        .expect("content");
    assert_eq!(projected, "p".repeat(511));
}
