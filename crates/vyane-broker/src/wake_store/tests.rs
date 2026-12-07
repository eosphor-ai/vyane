#![allow(clippy::unwrap_used)]

use std::fs::OpenOptions;
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use tempfile::TempDir;

use super::*;
use crate::wake_policy::{
    WakeAllowlist, WakeDecision, WakeDenyReason, WakePolicyConfig, WakeRequest,
};

const RAW_SECRET: &str = "sk-livesecretvalue123";

fn at(seconds: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000 + seconds, 0).unwrap()
}

fn envelope(event_id: &str, key: &str) -> ValidatedWakeEnvelope {
    WakeEnvelope {
        idempotency_key: key.to_string(),
        message_kind: WAKE_MESSAGE_KIND.to_string(),
        event_id: event_id.to_string(),
        event_type: "run_finished".to_string(),
        source_label: "local-runner".to_string(),
        occurred_at: "2026-01-02T03:04:05.123456789Z".to_string(),
        category: "decision".to_string(),
        summary: "A run   needs a decision".to_string(),
    }
    .validate()
    .expect("valid envelope")
}

fn dead_letter(event_id: &str) -> NewDeadLetter {
    NewDeadLetter {
        sender: "planner".to_string(),
        target: "reviewer".to_string(),
        transport_idempotency_key: format!("transport-{event_id}"),
        envelope: envelope(event_id, &format!("key-{event_id}")),
        attempts: 3,
        failure_class: FailureClass::Transient,
        last_error_code: "wake_sink_server_error",
        last_error_summary: format!("HTTP 503 Authorization: Bearer {RAW_SECRET} retry later"),
        dead_lettered_at: at(10),
    }
}

fn store_path(dir: &TempDir, name: &str) -> PathBuf {
    dir.path().join(name)
}

/// Write `bytes` as a private snapshot, bypassing the encoder.
fn write_raw(path: &Path, bytes: &[u8]) {
    write_private_snapshot(path, bytes).expect("write raw snapshot");
}

fn raw_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn entries_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// Dead letters
// ---------------------------------------------------------------------------

#[test]
fn dead_letters_survive_restart_and_replay_removes_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");

    let mut store = FileDeadLetterStore::load(&path, 16).unwrap();
    assert!(store.is_empty());
    assert!(!path.exists(), "loading a missing file must not create it");
    let first = store.push_and_save(dead_letter("evt-1")).unwrap();
    let second = store.push_and_save(dead_letter("evt-2")).unwrap();
    let before = store.list();
    drop(store);

    let mut restarted = FileDeadLetterStore::load(&path, 16).unwrap();
    assert_eq!(restarted.list(), before);
    assert_eq!(restarted.list()[0].id, first.id);
    assert_eq!(restarted.list()[1].id, second.id);

    let replay = restarted.take_for_replay("evt-1");
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0].envelope.event_id, "evt-1");
    // Taking for replay alone does not touch the disk.
    assert_eq!(FileDeadLetterStore::load(&path, 16).unwrap().len(), 2);

    let removed = restarted.remove_by_event_id("evt-1").unwrap();
    assert_eq!(removed, replay);
    assert!(restarted.remove_by_event_id("evt-1").unwrap().is_empty());
    drop(restarted);

    let mut reloaded = FileDeadLetterStore::load(&path, 16).unwrap();
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded.list()[0].envelope.event_id, "evt-2");
    let disk = std::fs::read_to_string(&path).unwrap();
    assert!(!disk.contains("evt-1"));

    // Ids keep increasing across restarts.
    let third = reloaded.push_and_save(dead_letter("evt-3")).unwrap();
    assert!(third.id > second.id);
    assert_eq!(
        reloaded.remove(second.id).unwrap().map(|r| r.id),
        Some(second.id)
    );
    assert_eq!(FileDeadLetterStore::load(&path, 16).unwrap().len(), 1);

    // Only the snapshot is left; no temporary files linger.
    assert_eq!(
        entries_in(dir.path()),
        vec!["dead-letters.json".to_string()]
    );
}

#[test]
fn dead_letter_snapshot_never_holds_raw_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    let record = store.push_and_save(dead_letter("evt-1")).unwrap();
    assert!(!record.last_error_summary.contains(RAW_SECRET));

    let disk = std::fs::read_to_string(&path).unwrap();
    assert!(!disk.contains(RAW_SECRET), "raw secret reached disk");
    assert!(disk.contains("[REDACTED]"));
    assert!(disk.contains(DEAD_LETTER_STORE_SCHEMA));
}

#[test]
fn redaction_is_stable_across_round_trips() {
    for raw in [
        format!("Authorization: Bearer {RAW_SECRET} retry"),
        format!("token={RAW_SECRET}; api_key=\"{RAW_SECRET}\""),
        format!("{RAW_SECRET} x-api-key: {RAW_SECRET}"),
    ] {
        let once = redact_error_summary(&raw);
        assert!(!once.contains(RAW_SECRET));
        assert_eq!(redact_error_summary(&once), once);
    }
    // A value glued to the placeholder is still a secret.
    let glued = redact_error_summary("token=[REDACTED]tail");
    assert!(!glued.contains("tail"), "{glued}");
}

#[test]
fn hand_edited_secret_is_redacted_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("evt-1")).unwrap();
    drop(store);

    let mut json = raw_json(&path);
    json["records"][0]["last_error_summary"] =
        Value::String(format!("Authorization: Bearer {RAW_SECRET}"));
    write_raw(&path, json.to_string().as_bytes());

    let restored = FileDeadLetterStore::load(&path, 4).unwrap();
    let summary = &restored.list()[0].last_error_summary;
    assert!(
        !summary.contains(RAW_SECRET),
        "load must re-redact summaries"
    );
}

#[test]
fn tampered_envelope_is_rejected_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("evt-1")).unwrap();
    drop(store);
    let original = raw_json(&path);

    let mut secret = original.clone();
    secret["records"][0]["envelope"]["summary"] = Value::String("token=abc".into());
    write_raw(&path, secret.to_string().as_bytes());
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Malformed("envelope"))
    ));

    let mut unsanitized = original.clone();
    unsanitized["records"][0]["envelope"]["summary"] = Value::String("two  spaces".into());
    write_raw(&path, unsanitized.to_string().as_bytes());
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Malformed("envelope"))
    ));

    let mut extra = original.clone();
    extra["records"][0]["raw_payload"] = Value::String("body".into());
    write_raw(&path, extra.to_string().as_bytes());
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Malformed("record"))
    ));

    let mut stale_id = original.clone();
    stale_id["next_id"] = Value::from(1);
    write_raw(&path, stale_id.to_string().as_bytes());
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Malformed("id"))
    ));

    let mut attempts = original;
    attempts["records"][0]["attempts"] = Value::from(MAX_WAKE_RETRY_ATTEMPTS + 1);
    write_raw(&path, attempts.to_string().as_bytes());
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Malformed("attempts"))
    ));
}

#[test]
fn unknown_error_code_is_restored_as_fixed_token() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("evt-1")).unwrap();
    drop(store);

    let mut json = raw_json(&path);
    json["records"][0]["last_error_code"] = Value::String("future_code".into());
    write_raw(&path, json.to_string().as_bytes());
    let restored = FileDeadLetterStore::load(&path, 4).unwrap();
    assert_eq!(
        restored.list()[0].last_error_code,
        RESTORED_UNKNOWN_ERROR_CODE
    );

    json["records"][0]["last_error_code"] = Value::String("Not A Token".into());
    write_raw(&path, json.to_string().as_bytes());
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Malformed("last_error_code"))
    ));
}

#[test]
fn smaller_capacity_on_restart_keeps_newest() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 8).unwrap();
    for event in ["evt-1", "evt-2", "evt-3"] {
        store.push_and_save(dead_letter(event)).unwrap();
    }
    drop(store);

    let restored = FileDeadLetterStore::load(&path, 2).unwrap();
    let events: Vec<_> = restored
        .list()
        .into_iter()
        .map(|record| record.envelope.event_id)
        .collect();
    assert_eq!(events, ["evt-2", "evt-3"]);
    assert_eq!(restored.queue().evicted_count(), 1);
    assert!(matches!(
        FileDeadLetterStore::load(&path, 0),
        Err(WakeStoreError::Capacity(_))
    ));
}

#[test]
fn failed_save_rolls_back_memory() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("evt-1")).unwrap();

    // Replace the snapshot with a directory so the next save cannot land.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(
        store.push_and_save(dead_letter("evt-2")),
        Err(WakeStoreError::NotAFile)
    ));
    assert_eq!(store.len(), 1);
    assert!(matches!(
        store.remove_by_event_id("evt-1"),
        Err(WakeStoreError::NotAFile)
    ));
    assert_eq!(store.len(), 1);
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::NotAFile)
    ));
}

// ---------------------------------------------------------------------------
// Fail-closed file checks (shared by both stores)
// ---------------------------------------------------------------------------

#[test]
fn corrupt_json_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    write_raw(&path, b"{\"schema\": \"vyane.broker.dead_letters\", \"vers");
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Malformed("json"))
    ));
    let policy_path = store_path(&dir, "policy.json");
    write_raw(&policy_path, b"[]");
    assert!(matches!(
        FileWakePolicyStore::new(&policy_path).load_state(),
        Err(WakeStoreError::Malformed("root"))
    ));
}

#[test]
fn wrong_schema_or_version_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("evt-1")).unwrap();
    drop(store);

    let mut json = raw_json(&path);
    json["version"] = Value::from(DEAD_LETTER_STORE_VERSION + 1);
    write_raw(&path, json.to_string().as_bytes());
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Schema)
    ));

    json["version"] = Value::from(DEAD_LETTER_STORE_VERSION);
    json["schema"] = Value::String(WAKE_POLICY_STORE_SCHEMA.into());
    write_raw(&path, json.to_string().as_bytes());
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::Schema)
    ));

    // A dead-letter snapshot is not a policy snapshot.
    json["schema"] = Value::String(DEAD_LETTER_STORE_SCHEMA.into());
    write_raw(&path, json.to_string().as_bytes());
    assert!(matches!(
        FileWakePolicyStore::new(&path).load_state(),
        Err(WakeStoreError::Schema)
    ));
}

#[test]
fn oversized_file_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    write_raw(&path, b"{}");
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(MAX_WAKE_STORE_FILE_BYTES + 1).unwrap();
    drop(file);
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::TooLarge { .. })
    ));
    assert!(matches!(
        FileWakePolicyStore::new(&path).load_state(),
        Err(WakeStoreError::TooLarge { .. })
    ));
    let too_big = vec![b' '; usize::try_from(MAX_WAKE_STORE_FILE_BYTES).unwrap() + 1];
    let other = store_path(&dir, "other.json");
    assert!(matches!(
        write_private_snapshot(&other, &too_big),
        Err(WakeStoreError::TooLarge { .. })
    ));
    assert!(!other.exists());
}

/// Create a symlink, or `None` when this platform or account cannot.
fn try_symlink(target: &Path, link: &Path) -> Option<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).ok()
    }
}

#[test]
fn symlinked_snapshot_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = store_path(&dir, "real.json");
    let mut store = FileDeadLetterStore::load(&real, 4).unwrap();
    store.push_and_save(dead_letter("evt-1")).unwrap();
    drop(store);
    let real_bytes = std::fs::read(&real).unwrap();

    let link = store_path(&dir, "link.json");
    if try_symlink(&real, &link).is_none() {
        eprintln!("skipping: symlinks are not available to this account");
        return;
    }
    assert!(matches!(
        FileDeadLetterStore::load(&link, 4),
        Err(WakeStoreError::Symlink)
    ));
    assert!(matches!(
        FileWakePolicyStore::new(&link).load_state(),
        Err(WakeStoreError::Symlink)
    ));
    assert!(matches!(
        write_private_snapshot(&link, b"{}"),
        Err(WakeStoreError::Symlink)
    ));
    assert_eq!(std::fs::read(&real).unwrap(), real_bytes, "target changed");
}

#[cfg(unix)]
#[test]
fn non_private_snapshot_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("evt-1")).unwrap();
    drop(store);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0, "snapshot must be created private");

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        FileDeadLetterStore::load(&path, 4),
        Err(WakeStoreError::NotPrivate(PrivateProblem::Mode))
    ));
}

#[test]
fn saved_snapshot_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("evt-1")).unwrap();
    assert_eq!(
        private_problem(SecureTarget::Path(&path), None, false).unwrap(),
        None
    );
}

// ---------------------------------------------------------------------------
// Wake policy
// ---------------------------------------------------------------------------

fn policy() -> WakePolicy {
    let allowlist = WakeAllowlist::new()
        .allow("planner", "reviewer", WakeCategory::Decision)
        .unwrap();
    let mut config = WakePolicyConfig::new(allowlist);
    config.dedup_window = Duration::from_secs(60 * 60);
    config.storm_window = Duration::from_secs(5 * 60);
    config.storm_max_events = 2;
    WakePolicy::new(config).unwrap()
}

fn evaluate(policy: &mut WakePolicy, key: &str, now: DateTime<Utc>) -> WakeDecision {
    let envelope = envelope(key, key);
    policy.evaluate(
        &WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &envelope,
        },
        now,
    )
}

#[test]
fn policy_dedup_and_cooldown_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = FileWakePolicyStore::new(store_path(&dir, "policy.json"));

    let mut fresh = policy();
    assert!(!store.load_into(&mut fresh, at(0)).unwrap());

    let mut before = policy();
    assert!(evaluate(&mut before, "evt-1", at(0)).is_allow());
    assert!(evaluate(&mut before, "evt-2", at(10)).is_allow());
    store.save(&before).unwrap();
    drop(before);

    let mut after = policy();
    assert!(store.load_into(&mut after, at(20)).unwrap());
    assert_eq!(after.dedup_len(), 2);
    assert_eq!(after.storm_keys(), 1);
    // The same event is still a duplicate after the restart.
    assert_eq!(
        evaluate(&mut after, "evt-1", at(30)),
        WakeDecision::Deny {
            reason: WakeDenyReason::Duplicate
        }
    );
    // The storm window still counts the two pre-restart wakes.
    assert!(matches!(
        evaluate(&mut after, "evt-3", at(30)),
        WakeDecision::Deny {
            reason: WakeDenyReason::RateLimited { .. }
        }
    ));
    // Once the storm window passes, a new event is allowed again.
    assert!(evaluate(&mut after, "evt-3", at(5 * 60 + 11)).is_allow());
}

#[test]
fn policy_expired_entries_are_pruned_on_load_and_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "policy.json");
    let store = FileWakePolicyStore::new(&path);

    let mut before = policy();
    assert!(evaluate(&mut before, "evt-old", at(0)).is_allow());
    store.save(&before).unwrap();
    drop(before);

    // Past both windows: nothing is restored, and the key may be used again.
    let mut after = policy();
    assert!(store.load_into(&mut after, at(2 * 60 * 60)).unwrap());
    assert_eq!(after.dedup_len(), 0);
    assert_eq!(after.storm_keys(), 0);
    store.save(&after).unwrap();
    let disk = std::fs::read_to_string(&path).unwrap();
    assert!(!disk.contains("evt-old"), "expired key was written back");
    assert!(evaluate(&mut after, "evt-old", at(2 * 60 * 60 + 1)).is_allow());

    // Save prunes too: a key whose window passed before the save is dropped.
    let mut aging = policy();
    assert!(evaluate(&mut aging, "evt-a", at(0)).is_allow());
    assert!(evaluate(&mut aging, "evt-b", at(60 * 60 + 5)).is_allow());
    store.save(&aging).unwrap();
    let state = store.load_state().unwrap().unwrap();
    let keys: Vec<_> = state
        .dedup
        .iter()
        .map(|entry| entry.idempotency_key.as_str())
        .collect();
    assert_eq!(keys, ["evt-b"]);
}

#[test]
fn policy_state_is_validated_before_restore() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "policy.json");
    let store = FileWakePolicyStore::new(&path);
    let mut before = policy();
    assert!(evaluate(&mut before, "evt-1", at(0)).is_allow());
    store.save(&before).unwrap();
    let original = raw_json(&path);

    // A record stamped after the high-water mark is rejected, and the target
    // policy keeps its own state.
    let mut future = original.clone();
    future["dedup"][0]["recorded_at"] = Value::String("2099-01-01T00:00:00Z".into());
    write_raw(&path, future.to_string().as_bytes());
    let mut target = policy();
    assert!(evaluate(&mut target, "evt-local", at(5)).is_allow());
    assert!(matches!(
        store.load_into(&mut target, at(10)),
        Err(WakeStoreError::Policy(WakePolicyError::Limit(
            "dedup.recorded_at"
        )))
    ));
    assert_eq!(target.dedup_len(), 1);

    let mut duplicate = original.clone();
    let entry = duplicate["dedup"][0].clone();
    duplicate["dedup"].as_array_mut().unwrap().push(entry);
    write_raw(&path, duplicate.to_string().as_bytes());
    assert!(matches!(
        store.load_into(&mut policy(), at(10)),
        Err(WakeStoreError::Policy(WakePolicyError::Limit("dedup")))
    ));

    let mut bad_sender = original.clone();
    bad_sender["dedup"][0]["sender"] = Value::String("bad sender\n".into());
    write_raw(&path, bad_sender.to_string().as_bytes());
    assert!(matches!(
        store.load_state(),
        Err(WakeStoreError::Malformed("sender"))
    ));

    let mut bad_category = original.clone();
    bad_category["storm"][0]["category"] = Value::String("everything".into());
    write_raw(&path, bad_category.to_string().as_bytes());
    assert!(matches!(
        store.load_state(),
        Err(WakeStoreError::Malformed("category"))
    ));

    let mut no_high_water = original.clone();
    no_high_water["high_water"] = Value::Null;
    write_raw(&path, no_high_water.to_string().as_bytes());
    assert!(matches!(
        store.load_into(&mut policy(), at(10)),
        Err(WakeStoreError::Policy(WakePolicyError::Limit("high_water")))
    ));

    let mut wrong_version = original;
    wrong_version["version"] = Value::from(WAKE_POLICY_STORE_VERSION + 1);
    write_raw(&path, wrong_version.to_string().as_bytes());
    assert!(matches!(store.load_state(), Err(WakeStoreError::Schema)));
}

#[test]
fn restored_policy_respects_smaller_limits() {
    let dir = tempfile::tempdir().unwrap();
    let store = FileWakePolicyStore::new(store_path(&dir, "policy.json"));
    let mut before = policy();
    for (offset, key) in [(0, "evt-1"), (1, "evt-2")] {
        assert!(evaluate(&mut before, key, at(offset)).is_allow());
    }
    store.save(&before).unwrap();

    let allowlist = WakeAllowlist::new()
        .allow("planner", "reviewer", WakeCategory::Decision)
        .unwrap();
    let mut config = WakePolicyConfig::new(allowlist);
    config.dedup_capacity = 1;
    config.storm_max_events = 1;
    let mut small = WakePolicy::new(config).unwrap();
    assert!(store.load_into(&mut small, at(2)).unwrap());
    assert_eq!(small.dedup_len(), 1);
    let state = small.export_state();
    assert_eq!(state.dedup[0].idempotency_key, "evt-2");
    assert_eq!(state.storm[0].admitted_at, vec![at(1)]);
}
