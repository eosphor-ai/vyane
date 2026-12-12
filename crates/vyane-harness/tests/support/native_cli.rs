//! Standalone, std-only fake CLI compiled by native_cli.rs into a temp directory.

use std::io::{Read as _, Write as _};

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn emit_response(args: &[String], text: &str) {
    // Deliberately use CRLF for both protocols, even on Unix.
    if args.iter().any(|arg| arg == "--output-format") {
        let escaped = json_escape(text);
        print!(
            "{{\"type\":\"result\",\"result\":{escaped},\"session_id\":\"fixture-session\",\"usage\":{{\"input_tokens\":2,\"output_tokens\":3}}}}\r\n"
        );
    } else {
        let output = args
            .windows(2)
            .find(|pair| pair[0] == "-o")
            .expect("last message path");
        std::fs::write(&output[1], text).expect("last message");
        let escaped = json_escape(text);
        print!("{{\"type\":\"thread.started\",\"thread_id\":\"fixture-session\"}}\r\n");
        print!(
            "{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":{escaped}}}}}\r\n"
        );
        print!(
            "{{\"type\":\"turn.completed\",\"usage\":{{\"input_tokens\":2,\"output_tokens\":3}}}}\r\n"
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = std::env::var("VYANE_FIXTURE_MODE").unwrap_or_default();

    if mode == "exit_early_zero" {
        std::process::exit(0);
    }
    if mode == "exit_early_nonzero" {
        if let Ok(err_text) = std::env::var("VYANE_FIXTURE_STDERR") {
            let _ = writeln!(std::io::stderr(), "{err_text}");
        }
        std::process::exit(17);
    }

    let directory = std::env::var_os("VYANE_FIXTURE_DIR").expect("fixture directory");
    let directory = std::path::Path::new(&directory);
    let mut argv = std::fs::File::create(directory.join("argv.bin")).expect("argv capture");
    for arg in &args {
        argv.write_all(&(arg.len() as u64).to_le_bytes())
            .expect("length");
        argv.write_all(arg.as_bytes()).expect("argument");
    }
    std::fs::write(
        directory.join("cwd.txt"),
        std::env::current_dir()
            .expect("cwd")
            .to_string_lossy()
            .as_bytes(),
    )
    .expect("cwd capture");

    if mode == "echo_stream_before_eof" {
        // Fill stdout (streaming / Codex) or stderr (one-shot Claude) past
        // typical OS pipe buffer sizes BEFORE reading stdin. If the parent
        // awaited stdin before draining child pipes, both pipes would deadlock.
        let chunk = "x".repeat(4096);
        let is_claude = args.iter().any(|arg| arg == "--output-format");
        let is_claude_stream = args
            .windows(2)
            .any(|pair| pair == ["--output-format", "stream-json"]);
        if is_claude && !is_claude_stream {
            let mut stderr = std::io::stderr().lock();
            for _ in 0..40 {
                let _ = writeln!(stderr, "diag:{chunk}");
            }
            let _ = stderr.flush();
        } else {
            let mut stdout = std::io::stdout().lock();
            if is_claude_stream {
                for _ in 0..40 {
                    let _ = write!(
                        stdout,
                        "{{\"type\":\"assistant\",\"message\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{chunk}\"}}]}}}}\r\n"
                    );
                }
            } else {
                for _ in 0..40 {
                    let _ = write!(
                        stdout,
                        "{{\"type\":\"item.completed\",\"item\":{{\"type\":\"reasoning\",\"text\":\"{chunk}\"}}}}\r\n"
                    );
                }
            }
            let _ = stdout.flush();
        }
    }

    let mut stdin_bytes = Vec::new();
    std::io::stdin()
        .read_to_end(&mut stdin_bytes)
        .expect("stdin capture");
    std::fs::write(directory.join("stdin.bin"), &stdin_bytes).expect("stdin write");

    if mode == "echo" || mode == "echo_stream_before_eof" {
        let prompt = String::from_utf8(stdin_bytes).expect("utf8 stdin");
        emit_response(&args, &prompt);
    } else {
        emit_response(&args, "fixture final\r\n");
    }
}
