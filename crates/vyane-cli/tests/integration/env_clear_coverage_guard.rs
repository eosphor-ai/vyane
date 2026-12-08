//! `cargo llvm-cov` collects child profiles only when `LLVM_PROFILE_FILE`
//! survives `Command::env_clear()`. This test reads the integration-test
//! sources and fails when a cleared command does not call
//! `CommandEnvExt::preserve_llvm_profile_file` before the next clear.

use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn env_clear_keeps_llvm_profile_file() {
    assert_eq!(
        unpaired_lines("fn run() {\n    .env_clear()\n}\n"),
        vec![2],
        "a cleared command with no preserve call must fail"
    );
    assert_eq!(
        unpaired_lines("fn run() {\n    .env_clear()\n    .preserve_llvm_profile_file()\n}\n"),
        Vec::<usize>::new(),
        "preserve before the next clear must pass"
    );
    assert_eq!(
        unpaired_lines(".env_clear()\n.preserve_llvm_profile_file()\n.env_clear()\n"),
        vec![3],
        "one preserve call pairs only the clear before it"
    );
    assert_eq!(
        unpaired_lines("// .env_clear()\n/* .env_clear() */\n"),
        Vec::<usize>::new(),
        "comments are not calls"
    );
    assert_eq!(
        unpaired_lines("/*\n.env_clear()\n*/\n.env_clear()\n"),
        vec![4],
        "a block comment must not hide a later call or shift its line"
    );
    assert_eq!(
        unpaired_lines(
            "const X: &str = r#\" .env_clear() \"#;\n.env_clear()\n.preserve_llvm_profile_file()\n"
        ),
        Vec::<usize>::new(),
        "a raw string is not a call, and the real call stays paired"
    );
    assert_eq!(
        unpaired_lines("const X: &str = r#\" .preserve_llvm_profile_file() \"#;\n.env_clear()\n"),
        vec![2],
        "a preserve mention inside a string does not pair a call"
    );
    assert_eq!(
        unpaired_lines("let _quote = '\"';\n.env_clear()\n"),
        vec![2],
        "a quote character literal must not start a string"
    );

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut failures = Vec::new();
    let mut calls = 0usize;
    scan_dir(&root, &mut failures, &mut calls).expect("read CLI integration test sources");
    assert!(
        calls >= 36,
        "scanner saw {calls} `.env_clear()` calls; expected at least 36 visible call sites"
    );
    assert!(
        failures.is_empty(),
        "each `.env_clear()` must be paired with `.preserve_llvm_profile_file()` before the next `.env_clear()`:\n{}",
        failures.join("\n")
    );
}

fn unpaired_lines(source: &str) -> Vec<usize> {
    unpaired_env_clear_lines(&mask_comments_and_strings(source))
}

fn scan_dir(dir: &Path, failures: &mut Vec<String>, calls: &mut usize) -> std::io::Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            scan_dir(&path, failures, calls)?;
            continue;
        }
        if !file_type.is_file() || path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        if excluded(&path) {
            continue;
        }
        let masked = mask_comments_and_strings(&fs::read_to_string(&path)?);
        *calls += masked.matches(".env_clear()").count();
        for line in unpaired_env_clear_lines(&masked) {
            failures.push(format!("{}:{line}", relative_test_path(&path)));
        }
    }
    Ok(())
}

fn excluded(path: &Path) -> bool {
    let relative = relative_test_path(path);
    relative == "tests/common/mod.rs" || relative == "tests/integration/env_clear_coverage_guard.rs"
}

fn relative_test_path(path: &Path) -> String {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let relative = match path.strip_prefix(manifest) {
        Ok(relative) => relative,
        Err(_) => path,
    };
    relative.to_string_lossy().replace('\\', "/")
}

fn unpaired_env_clear_lines(source: &str) -> Vec<usize> {
    let needle = ".env_clear()";
    let pair = ".preserve_llvm_profile_file()";
    let mut lines = Vec::new();
    let mut offset = 0;
    while let Some(found) = source[offset..].find(needle) {
        let start = offset + found;
        let after = start + needle.len();
        let next = source[after..]
            .find(needle)
            .map(|index| after + index)
            .unwrap_or(source.len());
        if !source[after..next].contains(pair) {
            lines.push(line_number(source, start));
        }
        offset = after;
    }
    lines
}

fn line_number(source: &str, byte_index: usize) -> usize {
    source[..byte_index]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count()
        + 1
}

fn mask_comments_and_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut index = 0;
    while index < bytes.len() {
        if starts_with(bytes, index, b"//") {
            index = push_until_byte(bytes, index, &mut out, b'\n');
            continue;
        }
        if starts_with(bytes, index, b"/*") {
            index = push_block_comment(bytes, index, &mut out);
            continue;
        }
        if !ident_continue_before(bytes, index) {
            if let Some(end) = char_literal_end(bytes, index) {
                push_source(source, index, end, &mut out);
                index = end;
                continue;
            }
            if let Some(end) = string_like_end(bytes, index) {
                push_masked(bytes, index, end, &mut out);
                index = end;
                continue;
            }
        }
        let Some(ch) = source[index..].chars().next() else {
            break;
        };
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn push_block_comment(bytes: &[u8], start: usize, out: &mut String) -> usize {
    let mut index = start;
    let mut depth = 0usize;
    while index < bytes.len() {
        if starts_with(bytes, index, b"/*") {
            depth += 1;
            out.push(' ');
            out.push(' ');
            index += 2;
            continue;
        }
        if depth > 0 && starts_with(bytes, index, b"*/") {
            depth -= 1;
            out.push(' ');
            out.push(' ');
            index += 2;
            if depth == 0 {
                return index;
            }
            continue;
        }
        push_masked(bytes, index, index + 1, out);
        index += 1;
    }
    index
}

fn string_like_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    if matches!(bytes.get(index), Some(b'b' | b'c')) {
        let after_prefix = index + 1;
        match bytes.get(after_prefix) {
            Some(b'"' | b'r') => index = after_prefix,
            _ => return None,
        }
    }
    match bytes.get(index) {
        Some(b'r') => raw_string_end(bytes, index),
        Some(b'"') => cooked_string_end(bytes, index),
        _ => None,
    }
}

fn raw_string_end(bytes: &[u8], r_index: usize) -> Option<usize> {
    let mut index = r_index + 1;
    let mut hashes = 0usize;
    while bytes.get(index) == Some(&b'#') {
        hashes += 1;
        index += 1;
    }
    if bytes.get(index) != Some(&b'"') {
        return None;
    }
    index += 1;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            let after = index + 1;
            let hashes_end = after + hashes;
            if hashes_end <= bytes.len()
                && bytes[after..hashes_end].iter().all(|byte| *byte == b'#')
            {
                return Some(hashes_end);
            }
        }
        index += 1;
    }
    None
}

fn cooked_string_end(bytes: &[u8], quote_index: usize) -> Option<usize> {
    let mut index = quote_index + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return Some(index + 1),
            _ => index += 1,
        }
    }
    None
}

fn char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    match bytes.get(start + 1)? {
        b'\\' => {
            let mut index = start + 2;
            if matches!(bytes.get(index), Some(b'x' | b'u')) {
                while index < bytes.len() && bytes[index] != b'\'' && index - start < 16 {
                    index += 1;
                }
                if bytes.get(index) == Some(&b'\'') {
                    return Some(index + 1);
                }
                return None;
            }
            if bytes.get(start + 3) == Some(&b'\'') {
                return Some(start + 4);
            }
            None
        }
        b'\'' => None,
        byte if byte.is_ascii() => {
            if bytes.get(start + 2) == Some(&b'\'') {
                Some(start + 3)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn ident_continue_before(bytes: &[u8], index: usize) -> bool {
    index > 0 && matches!(bytes[index - 1], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_')
}

fn starts_with(bytes: &[u8], index: usize, prefix: &[u8]) -> bool {
    bytes.get(index..index + prefix.len()) == Some(prefix)
}

fn push_until_byte(bytes: &[u8], start: usize, out: &mut String, stop: u8) -> usize {
    let mut index = start;
    while index < bytes.len() && bytes[index] != stop {
        out.push(' ');
        index += 1;
    }
    index
}

fn push_masked(bytes: &[u8], start: usize, end: usize, out: &mut String) {
    for &byte in &bytes[start..end] {
        if byte == b'\n' {
            out.push('\n');
        } else {
            out.push(' ');
        }
    }
}

fn push_source(source: &str, start: usize, end: usize, out: &mut String) {
    if let Some(text) = source.get(start..end) {
        out.push_str(text);
    }
}
