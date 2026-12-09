//! Text and encoding helpers shared across the workspace.
//!
//! Every function here is byte-exact: callers persist, compare, or display
//! the output, so changing a result is a format change, not a refactor.

use sha2::{Digest as _, Sha256};

/// Text written in place of a masked credential by [`redact_credentials`].
pub const REDACTED: &str = "[redacted]";

/// Largest character boundary of `text` at or below `index`.
///
/// `index` is clamped to `text.len()` first, so the result is always a valid
/// slice end.
#[must_use]
pub fn floor_char_boundary(text: &str, index: usize) -> usize {
    let mut end = index.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Longest prefix of `text` whose UTF-8 length is at most `max_bytes`.
///
/// A multi-byte character that would be split by the cap is left out
/// entirely, so the slice index is always a character boundary.
#[must_use]
pub fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    &text[..floor_char_boundary(text, max_bytes)]
}

/// Lowercase hexadecimal encoding of `bytes`, two characters per byte.
#[must_use]
pub fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Lowercase hexadecimal SHA-256 digest of `bytes` (64 characters).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    lower_hex(&Sha256::digest(bytes))
}

/// True when `value` is exactly `len` lowercase hexadecimal characters.
#[must_use]
pub fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk_",
    "pk_",
    "rk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "glpat-",
    "hf_",
    "npm_",
    "AKIA",
    "ASIA",
    "AIza",
    "eyJ",
];

const SECRET_KEY_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "accesskey",
    "authorization",
    "credential",
    "credentials",
    "bearer",
];

/// Mask text that looks like a key or token: known credential prefixes, long
/// mixed letter and digit runs, and the value after a name such as `password`,
/// `token`, or `Authorization`. It errs toward masking.
///
/// Each masked word becomes [`REDACTED`]; trailing punctuation that is part
/// of the word run (`.`, `-`, `_`, `/`, `+`, `~`) is kept.
#[must_use]
pub fn redact_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut mask_value = false;
    for (is_word, segment) in segments(text) {
        if !is_word {
            if mask_value && !segment.chars().all(is_value_separator) {
                mask_value = false;
            }
            out.push_str(segment);
            continue;
        }
        let core = segment.trim_end_matches(is_word_edge);
        let tail = &segment[core.len()..];
        if is_secret_key(core) || (mask_value && core.eq_ignore_ascii_case("basic")) {
            // Keep the name and mask what follows it. `Authorization: Bearer x`
            // and `Authorization: Basic x` keep the mask armed across the
            // scheme word.
            mask_value = true;
            out.push_str(segment);
        } else if mask_value || looks_secret(core) {
            mask_value = false;
            out.push_str(REDACTED);
            out.push_str(tail);
        } else {
            out.push_str(segment);
        }
    }
    out
}

fn segments(text: &str) -> Vec<(bool, &str)> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut current: Option<bool> = None;
    for (index, ch) in text.char_indices() {
        let word = is_word_char(ch);
        match current {
            Some(kind) if kind == word => {}
            Some(kind) => {
                parts.push((kind, &text[start..index]));
                start = index;
                current = Some(word);
            }
            None => current = Some(word),
        }
    }
    if let Some(kind) = current {
        parts.push((kind, &text[start..]));
    }
    parts
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '+' | '/' | '.' | '~')
}

fn is_word_edge(ch: char) -> bool {
    matches!(ch, '.' | '-' | '_' | '/' | '+' | '~')
}

fn is_value_separator(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '=' | ':' | '"' | '\'' | '[' | ']' | '{' | '}'
    )
}

fn is_secret_key(word: &str) -> bool {
    let normalized: String = word
        .chars()
        .filter(|ch| !matches!(ch, '-' | '_'))
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    SECRET_KEY_SUFFIXES
        .iter()
        .any(|suffix| normalized.ends_with(suffix))
}

fn looks_secret(word: &str) -> bool {
    if word.len() >= 10
        && SECRET_PREFIXES
            .iter()
            .any(|prefix| word.starts_with(prefix))
    {
        return true;
    }
    if word.len() < 24 || word.contains('.') {
        return false;
    }
    let digits = word.chars().filter(char::is_ascii_digit).count();
    let letters = word.chars().filter(char::is_ascii_alphabetic).count();
    digits >= 2 && letters >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_never_splits_a_character() {
        assert_eq!(truncate_utf8("你好", 4), "你");
        assert_eq!(truncate_utf8("你好", 2), "");
        assert_eq!(truncate_utf8("你好", 0), "");
        assert_eq!(truncate_utf8("ab", 8), "ab");
        assert_eq!(truncate_utf8("ab", 2), "ab");
        let cut = truncate_utf8("你好世界", 8);
        assert!("你好世界".is_char_boundary(cut.len()));
        assert_eq!(floor_char_boundary("你好", 99), 6);
        assert_eq!(floor_char_boundary("你好", 5), 3);
    }

    #[test]
    fn hex_helpers_match_known_vectors() {
        assert_eq!(lower_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(lower_hex(&[]), "");
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_lower_hex(&sha256_hex(b"abc"), 64));
        assert!(!is_lower_hex("ABCDEF", 6));
        assert!(!is_lower_hex("abc", 4));
    }

    #[test]
    fn redact_credentials_masks_keys_and_keeps_ordinary_text() {
        let sample = "sk-live-4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c";
        let out = redact_credentials(&format!("ran with {sample} ok"));
        assert_eq!(out, "ran with [redacted] ok");
        assert_eq!(redact_credentials("token: zz9-plain"), "token: [redacted]");
        assert_eq!(
            redact_credentials("Authorization: Bearer abc"),
            "Authorization: Bearer [redacted]"
        );
        assert_eq!(
            redact_credentials("密码 password=hunter2 回声"),
            "密码 password=[redacted] 回声"
        );
        for text in ["exit 0", "read src/lib.rs", "回声 line two", ""] {
            assert_eq!(redact_credentials(text), text);
        }
    }
}
