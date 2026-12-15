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

// ---------------------------------------------------------------------------
// Atomic rename commit boundary & post-rename directory fsync semantics
// ---------------------------------------------------------------------------

fn write_failing_dir_sync(
    kind: io::ErrorKind,
) -> impl FnOnce(&Path, &[u8]) -> Result<SnapshotCommitOutcome, WakeStoreError> {
    move |path, bytes| {
        write_private_snapshot_with(path, bytes, write_and_sync, replace_snapshot, |_parent| {
            Err(SecureFileError::from(io::Error::new(
                kind,
                "injected parent dir fsync failure",
            )))
        })
    }
}

#[test]
fn write_private_snapshot_reports_committed_on_normal_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "snapshot.json");

    let outcome = write_private_snapshot(&path, b"{}\n").unwrap();
    assert_eq!(outcome, SnapshotCommitOutcome::Committed);
    assert!(outcome.is_dir_synced());
    assert_eq!(outcome.dir_sync_error_kind(), None);
    assert_eq!(std::fs::read(&path).unwrap(), b"{}\n");
    assert_eq!(
        private_problem(SecureTarget::Path(&path), None, false).unwrap(),
        None
    );
    assert_eq!(entries_in(dir.path()), vec!["snapshot.json".to_string()]);
}

#[test]
fn pre_rename_failures_preserve_disk_and_roll_back_memory() {
    let dir = tempfile::tempdir().unwrap();
    let dlq_path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&dlq_path, 4).unwrap();
    let first = store.push_and_save(dead_letter("evt-1")).unwrap();
    let disk_before = std::fs::read(&dlq_path).unwrap();
    let next_id_before = store.queue().next_id();
    let evicted_before = store.queue().evicted_count();

    // Inject failure during temp-file write/sync (before rename).
    let push_err = store
        .push_and_save_with(dead_letter("evt-2"), |path, bytes| {
            write_private_snapshot_with(
                path,
                bytes,
                |_file, _bytes| {
                    Err(WakeStoreError::Io {
                        operation: "sync",
                        source: io::Error::other("injected file sync failure"),
                    })
                },
                replace_snapshot,
                sync_parent_dir,
            )
        })
        .unwrap_err();
    assert!(matches!(
        push_err,
        WakeStoreError::Io {
            operation: "sync",
            ..
        }
    ));
    assert_eq!(store.len(), 1);
    assert_eq!(store.list()[0].id, first.id);
    assert_eq!(store.queue().next_id(), next_id_before);
    assert_eq!(store.queue().evicted_count(), evicted_before);
    assert_eq!(std::fs::read(&dlq_path).unwrap(), disk_before);
    assert_eq!(
        entries_in(dir.path()),
        vec!["dead-letters.json".to_string()],
        "failed pre-rename write must clean up its temp file"
    );

    // Inject failure during atomic rename itself.
    let remove_err = store
        .remove_by_event_id_with("evt-1", |path, bytes| {
            write_private_snapshot_with(
                path,
                bytes,
                write_and_sync,
                |_src, _dst| {
                    Err(SecureFileError::from(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "injected rename failure",
                    )))
                },
                sync_parent_dir,
            )
        })
        .unwrap_err();
    assert!(matches!(
        remove_err,
        WakeStoreError::Io {
            operation: "rename",
            ..
        }
    ));
    assert_eq!(store.len(), 1);
    assert_eq!(store.list()[0].id, first.id);
    assert_eq!(std::fs::read(&dlq_path).unwrap(), disk_before);
    assert_eq!(
        entries_in(dir.path()),
        vec!["dead-letters.json".to_string()],
        "failed rename must clean up its temp file"
    );

    // Same pre-rename guarantee for FileWakePolicyStore: disk stays untouched
    // and caller receives Err so rolling back in-memory WakePolicy is exact.
    let policy_path = store_path(&dir, "policy.json");
    let policy_store = FileWakePolicyStore::new(&policy_path);
    let mut live_policy = policy();
    assert!(evaluate(&mut live_policy, "evt-1", at(0)).is_allow());
    policy_store.save(&live_policy).unwrap();
    let policy_disk_before = std::fs::read(&policy_path).unwrap();

    assert!(evaluate(&mut live_policy, "evt-2", at(10)).is_allow());
    let policy_err = policy_store
        .save_with(&live_policy, |path, bytes| {
            write_private_snapshot_with(
                path,
                bytes,
                write_and_sync,
                |_src, _dst| Err(SecureFileError::from(io::Error::other("rename failed"))),
                sync_parent_dir,
            )
        })
        .unwrap_err();
    assert!(matches!(
        policy_err,
        WakeStoreError::Io {
            operation: "rename",
            ..
        }
    ));
    assert_eq!(std::fs::read(&policy_path).unwrap(), policy_disk_before);
    let mut reloaded_policy = policy();
    assert!(
        policy_store
            .load_into(&mut reloaded_policy, at(20))
            .unwrap()
    );
    assert_eq!(reloaded_policy.dedup_len(), 1);
    assert_eq!(
        entries_in(dir.path()),
        vec!["dead-letters.json".to_string(), "policy.json".to_string()]
    );
}

#[test]
fn post_rename_dir_sync_failure_keeps_dead_letter_memory_and_disk_in_sync() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    let first = store.push_and_save(dead_letter("evt-1")).unwrap();

    // Direct save reports CommittedWithoutDirSync without failing the commit.
    let outcome = store
        .save_with(write_failing_dir_sync(io::ErrorKind::InvalidInput))
        .unwrap();
    assert_eq!(
        outcome,
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::InvalidInput
        }
    );
    assert!(!outcome.is_dir_synced());
    assert_eq!(
        outcome.dir_sync_error_kind(),
        Some(io::ErrorKind::InvalidInput)
    );

    // push_and_save: atomic rename committed evt-2 on disk, so dir-sync
    // failure must NOT roll back in-memory state.
    let (second, push_outcome) = store
        .push_and_save_with(
            dead_letter("evt-2"),
            write_failing_dir_sync(io::ErrorKind::InvalidInput),
        )
        .unwrap();
    assert_eq!(
        push_outcome,
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::InvalidInput
        }
    );
    assert_eq!(second.envelope.event_id, "evt-2");
    assert_eq!(store.len(), 2);
    let reloaded = FileDeadLetterStore::load(&path, 4).unwrap();
    assert_eq!(reloaded.list(), store.list());
    assert_eq!(reloaded.queue().next_id(), store.queue().next_id());
    assert_eq!(
        reloaded.queue().evicted_count(),
        store.queue().evicted_count()
    );

    // Redaction and privacy invariants remain intact on the committed file.
    let disk_text = std::fs::read_to_string(&path).unwrap();
    assert!(!disk_text.contains(RAW_SECRET));
    assert_eq!(
        private_problem(SecureTarget::Path(&path), None, false).unwrap(),
        None
    );

    // remove_by_event_id: atomic rename removed evt-1 on disk, so dir-sync
    // failure (e.g., EIO / Other) must NOT re-insert evt-1 in memory.
    let (removed, remove_event_outcome) = store
        .remove_by_event_id_with("evt-1", write_failing_dir_sync(io::ErrorKind::Other))
        .unwrap();
    assert_eq!(
        remove_event_outcome,
        Some(SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::Other
        })
    );
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].id, first.id);
    assert_eq!(store.len(), 1);
    assert_eq!(store.list()[0].id, second.id);
    let reloaded = FileDeadLetterStore::load(&path, 4).unwrap();
    assert_eq!(reloaded.list(), store.list());

    // remove(id): atomic rename removed evt-2 on disk, so dir-sync failure
    // must keep memory empty to match disk.
    let (removed_second, remove_id_outcome) = store
        .remove_with(
            second.id,
            write_failing_dir_sync(io::ErrorKind::PermissionDenied),
        )
        .unwrap()
        .unwrap();
    assert_eq!(removed_second.id, second.id);
    assert_eq!(
        remove_id_outcome,
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::PermissionDenied
        }
    );
    assert!(store.is_empty());
    let reloaded = FileDeadLetterStore::load(&path, 4).unwrap();
    assert!(reloaded.is_empty());
    assert_eq!(
        entries_in(dir.path()),
        vec!["dead-letters.json".to_string()]
    );
}

#[test]
fn post_rename_dir_sync_failure_keeps_policy_store_memory_and_disk_in_sync() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "policy.json");
    let store = FileWakePolicyStore::new(&path);

    let mut live_policy = policy();
    assert!(evaluate(&mut live_policy, "evt-1", at(0)).is_allow());
    store.save(&live_policy).unwrap();
    let prior_state = live_policy.export_state();

    // Forward commit: admit evt-2 and save with a failing post-rename dir sync.
    // Because the rename already committed on disk, save succeeds so callers
    // do not falsely roll back their in-memory WakePolicy.
    assert!(evaluate(&mut live_policy, "evt-2", at(10)).is_allow());
    let outcome = store
        .save_with(&live_policy, write_failing_dir_sync(io::ErrorKind::Other))
        .unwrap();
    assert_eq!(
        outcome,
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::Other
        }
    );

    let mut reloaded = policy();
    assert!(store.load_into(&mut reloaded, at(20)).unwrap());
    assert_eq!(reloaded.dedup_len(), 2);
    assert_eq!(
        evaluate(&mut reloaded, "evt-2", at(30)),
        WakeDecision::Deny {
            reason: WakeDenyReason::Duplicate
        }
    );

    // Rollback commit: save the rebuilt prior snapshot with a failing
    // post-rename dir sync. Save still reports Ok so the caller commits the
    // in-memory rollback instead of diverging from the already-renamed disk file.
    let mut rolled_back = policy();
    rolled_back
        .restore_state(prior_state, at(0))
        .expect("restore prior state");
    let rollback_outcome = store
        .save_with(
            &rolled_back,
            write_failing_dir_sync(io::ErrorKind::InvalidInput),
        )
        .unwrap();
    assert_eq!(
        rollback_outcome,
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::InvalidInput
        }
    );

    let mut reloaded_after_rollback = policy();
    assert!(
        store
            .load_into(&mut reloaded_after_rollback, at(20))
            .unwrap()
    );
    assert_eq!(reloaded_after_rollback.dedup_len(), 1);
    assert!(evaluate(&mut reloaded_after_rollback, "evt-2", at(30)).is_allow());
    assert_eq!(
        private_problem(SecureTarget::Path(&path), None, false).unwrap(),
        None
    );
    assert_eq!(entries_in(dir.path()), vec!["policy.json".to_string()]);
}

#[test]
fn symlink_refusal_runs_before_rename_even_when_dir_sync_would_fail() {
    let dir = tempfile::tempdir().unwrap();
    let real = store_path(&dir, "real.json");
    write_raw(&real, b"{\"keep\":true}\n");
    let before = std::fs::read(&real).unwrap();

    let link = store_path(&dir, "link.json");
    if try_symlink(&real, &link).is_none() {
        eprintln!("skipping: symlinks are not available to this account");
        return;
    }

    let err = write_failing_dir_sync(io::ErrorKind::Other)(&link, b"{}\n").unwrap_err();
    assert!(matches!(err, WakeStoreError::Symlink));
    assert_eq!(std::fs::read(&real).unwrap(), before);
}

// ---------------------------------------------------------------------------
// Observability metrics & SnapshotCommitOutcome
// ---------------------------------------------------------------------------

static_assertions::assert_impl_all!(FileDeadLetterStore: Send, Sync);
static_assertions::assert_impl_all!(FileWakePolicyStore: Send, Sync, Clone);
static_assertions::assert_impl_all!(crate::SnapshotCommitOutcome: Send, Sync, Copy, Clone, Eq);
static_assertions::assert_impl_all!(crate::WakeStoreMetrics: Send, Sync, Copy, Clone, Default, Eq);
static_assertions::assert_impl_all!(
    crate::DeadLetterSummary: Send,
    Sync,
    Copy,
    Clone,
    Default,
    Eq
);

#[test]
fn dead_letter_store_metrics_track_clean_saves_and_noops() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 8).unwrap();

    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 0,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: None,
        }
    );

    // Clean push_and_save_with_outcome increments commits_total and records Committed.
    let (first, outcome) = store
        .push_and_save_with_outcome(dead_letter("evt-1"))
        .unwrap();
    assert_eq!(outcome, SnapshotCommitOutcome::Committed);
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 1,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );

    // Direct save_with_outcome also increments commits_total.
    let save_outcome = store.save_with_outcome().unwrap();
    assert_eq!(save_outcome, SnapshotCommitOutcome::Committed);
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 2,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );

    // No-op removals must not write or increment commits_total.
    let (missing_records, missing_outcome) = store
        .remove_by_event_id_with_outcome("evt-missing")
        .unwrap();
    assert!(missing_records.is_empty());
    assert_eq!(missing_outcome, None);
    assert_eq!(store.remove_with_outcome(999).unwrap(), None);
    assert_eq!(store.metrics().commits_total, 2);

    // Matching remove_by_event_id_with_outcome writes and increments commits_total.
    let (removed, remove_outcome) = store.remove_by_event_id_with_outcome("evt-1").unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].id, first.id);
    assert_eq!(remove_outcome, Some(SnapshotCommitOutcome::Committed));
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 3,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );

    // Matching remove_with_outcome writes and increments commits_total.
    let (second, _) = store
        .push_and_save_with_outcome(dead_letter("evt-2"))
        .unwrap();
    let (removed_second, remove_id_outcome) =
        store.remove_with_outcome(second.id).unwrap().unwrap();
    assert_eq!(removed_second.id, second.id);
    assert_eq!(remove_id_outcome, SnapshotCommitOutcome::Committed);
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 5,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );
}

#[test]
fn dead_letter_store_metrics_track_dir_sync_fallbacks_and_ignore_pre_rename_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 8).unwrap();

    let first = store.push_and_save(dead_letter("evt-1")).unwrap();
    let disk_after_first = std::fs::read(&path).unwrap();
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 1,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );

    // Pre-rename failure must NOT increment commits_total, must roll back memory,
    // and must leave disk untouched.
    let pre_rename_err = store
        .push_and_save_with(dead_letter("evt-pre-fail"), |p, bytes| {
            write_private_snapshot_with(
                p,
                bytes,
                write_and_sync,
                |_src, _dst| {
                    Err(SecureFileError::from(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "injected pre-rename failure",
                    )))
                },
                sync_parent_dir,
            )
        })
        .unwrap_err();
    assert!(matches!(
        pre_rename_err,
        WakeStoreError::Io {
            operation: "rename",
            ..
        }
    ));
    assert_eq!(store.len(), 1);
    assert_eq!(store.list()[0].id, first.id);
    assert_eq!(std::fs::read(&path).unwrap(), disk_after_first);
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 1,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );

    // Injected post-rename dir-sync failure increments BOTH commits_total and
    // post_rename_dir_sync_failures, records CommittedWithoutDirSync, and keeps
    // memory == disk.
    let (second, fallback_outcome) = store
        .push_and_save_with(
            dead_letter("evt-2"),
            write_failing_dir_sync(io::ErrorKind::InvalidInput),
        )
        .unwrap();
    assert_eq!(
        fallback_outcome,
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::InvalidInput
        }
    );
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 2,
            post_rename_dir_sync_failures: 1,
            last_commit_outcome: Some(SnapshotCommitOutcome::CommittedWithoutDirSync {
                error_kind: io::ErrorKind::InvalidInput
            }),
        }
    );
    let reloaded = FileDeadLetterStore::load(&path, 8).unwrap();
    assert_eq!(reloaded.list(), store.list());
    assert_eq!(store.len(), 2);
    assert_eq!(store.list()[1].id, second.id);

    // Pre-rename failure on removal also leaves metrics, memory, and disk unchanged.
    let disk_after_second = std::fs::read(&path).unwrap();
    let remove_err = store
        .remove_by_event_id_with("evt-1", |p, bytes| {
            write_private_snapshot_with(
                p,
                bytes,
                |_file, _bytes| {
                    Err(WakeStoreError::Io {
                        operation: "sync",
                        source: io::Error::other("injected sync failure"),
                    })
                },
                replace_snapshot,
                sync_parent_dir,
            )
        })
        .unwrap_err();
    assert!(matches!(
        remove_err,
        WakeStoreError::Io {
            operation: "sync",
            ..
        }
    ));
    assert_eq!(store.len(), 2);
    assert_eq!(std::fs::read(&path).unwrap(), disk_after_second);
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 2,
            post_rename_dir_sync_failures: 1,
            last_commit_outcome: Some(SnapshotCommitOutcome::CommittedWithoutDirSync {
                error_kind: io::ErrorKind::InvalidInput
            }),
        }
    );

    // Subsequent clean save advances commits_total and clears last_commit_outcome
    // back to Committed while retaining cumulative post_rename_dir_sync_failures.
    let clean_outcome = store.save_with_outcome().unwrap();
    assert_eq!(clean_outcome, SnapshotCommitOutcome::Committed);
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 3,
            post_rename_dir_sync_failures: 1,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );
}

#[test]
fn policy_store_metrics_track_clean_fallback_and_pre_rename_failures() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "policy.json");
    let store = FileWakePolicyStore::new(&path);

    assert_eq!(store.metrics(), WakeStoreMetrics::default());

    let mut live_policy = policy();
    assert!(evaluate(&mut live_policy, "evt-1", at(0)).is_allow());
    let first_outcome = store.save_with_outcome(&live_policy).unwrap();
    assert_eq!(first_outcome, SnapshotCommitOutcome::Committed);
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 1,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );
    let disk_after_first = std::fs::read(&path).unwrap();

    // Pre-rename failure must NOT increment commits_total and leaves disk untouched.
    let mut candidate = policy();
    assert!(evaluate(&mut candidate, "evt-pre-fail", at(5)).is_allow());
    let err = store
        .save_with(&candidate, |p, bytes| {
            write_private_snapshot_with(
                p,
                bytes,
                write_and_sync,
                |_src, _dst| Err(SecureFileError::from(io::Error::other("rename failed"))),
                sync_parent_dir,
            )
        })
        .unwrap_err();
    assert!(matches!(
        err,
        WakeStoreError::Io {
            operation: "rename",
            ..
        }
    ));
    assert_eq!(std::fs::read(&path).unwrap(), disk_after_first);
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 1,
            post_rename_dir_sync_failures: 0,
            last_commit_outcome: Some(SnapshotCommitOutcome::Committed),
        }
    );

    // Post-rename dir-sync failure increments BOTH counters and keeps memory == disk.
    assert!(evaluate(&mut live_policy, "evt-2", at(10)).is_allow());
    let fallback_outcome = store
        .save_with(
            &live_policy,
            write_failing_dir_sync(io::ErrorKind::Unsupported),
        )
        .unwrap();
    assert_eq!(
        fallback_outcome,
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::Unsupported
        }
    );
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 2,
            post_rename_dir_sync_failures: 1,
            last_commit_outcome: Some(SnapshotCommitOutcome::CommittedWithoutDirSync {
                error_kind: io::ErrorKind::Unsupported
            }),
        }
    );
    assert_eq!(
        store.load_state().unwrap(),
        Some(live_policy.export_state())
    );
    let mut reloaded = policy();
    assert!(store.load_into(&mut reloaded, at(10)).unwrap());
    assert_eq!(reloaded.export_state(), live_policy.export_state());

    // Non-IO SecureFileError without an io::ErrorKind falls back to ErrorKind::Other.
    let non_io_outcome = store
        .save_with(&live_policy, |p, bytes| {
            write_private_snapshot_with(p, bytes, write_and_sync, replace_snapshot, |_parent| {
                Err(SecureFileError::PinnedDirectoryClosed)
            })
        })
        .unwrap();
    assert_eq!(
        non_io_outcome,
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::Other
        }
    );
    assert_eq!(
        store.metrics(),
        WakeStoreMetrics {
            commits_total: 3,
            post_rename_dir_sync_failures: 2,
            last_commit_outcome: Some(SnapshotCommitOutcome::CommittedWithoutDirSync {
                error_kind: io::ErrorKind::Other
            }),
        }
    );

    // Cloned store preserves the metrics snapshot and tracks future commits independently.
    let cloned = store.clone();
    assert_eq!(cloned.metrics(), store.metrics());
    assert_eq!(
        cloned.save_with_outcome(&live_policy).unwrap(),
        SnapshotCommitOutcome::Committed
    );
    assert_eq!(cloned.metrics().commits_total, 4);
    assert_eq!(store.metrics().commits_total, 3);
}

#[test]
fn policy_store_clone_copies_metrics_snapshot_not_shared_counters() {
    let dir = tempfile::tempdir().unwrap();
    let path = store_path(&dir, "policy.json");
    let store = FileWakePolicyStore::new(&path);
    let mut live_policy = policy();
    assert!(evaluate(&mut live_policy, "evt-1", at(0)).is_allow());
    assert_eq!(
        store.save_with_outcome(&live_policy).unwrap(),
        SnapshotCommitOutcome::Committed
    );

    let cloned = store.clone();
    let snapshot = store.metrics();
    assert_eq!(cloned.metrics(), snapshot);
    assert_eq!(snapshot.commits_total, 1);
    assert_eq!(snapshot.post_rename_dir_sync_failures, 0);

    // A fallback commit on the original must not move the clone's counters.
    assert!(evaluate(&mut live_policy, "evt-2", at(5)).is_allow());
    assert_eq!(
        store
            .save_with(
                &live_policy,
                write_failing_dir_sync(io::ErrorKind::PermissionDenied),
            )
            .unwrap(),
        SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::PermissionDenied
        }
    );
    assert_eq!(store.metrics().commits_total, 2);
    assert_eq!(store.metrics().post_rename_dir_sync_failures, 1);
    assert_eq!(cloned.metrics(), snapshot);

    // A clean commit on the clone must not move the original's counters.
    assert_eq!(
        cloned.save_with_outcome(&live_policy).unwrap(),
        SnapshotCommitOutcome::Committed
    );
    assert_eq!(cloned.metrics().commits_total, 2);
    assert_eq!(cloned.metrics().post_rename_dir_sync_failures, 0);
    assert_eq!(
        cloned.metrics().last_commit_outcome,
        Some(SnapshotCommitOutcome::Committed)
    );
    assert_eq!(store.metrics().commits_total, 2);
    assert_eq!(store.metrics().post_rename_dir_sync_failures, 1);
    assert_eq!(
        store.metrics().last_commit_outcome,
        Some(SnapshotCommitOutcome::CommittedWithoutDirSync {
            error_kind: io::ErrorKind::PermissionDenied
        })
    );
}

#[test]
fn outcome_and_metrics_debug_never_leak_paths_or_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let secret_dir = dir.path().join("tenant-secret-path-segment");
    std::fs::create_dir(&secret_dir).unwrap();
    let dlq_path = secret_dir.join("sensitive-dead-letters.json");
    let policy_path = secret_dir.join("sensitive-policy.json");

    let mut dlq_store = FileDeadLetterStore::load(&dlq_path, 4).unwrap();
    let (_, clean_outcome) = dlq_store
        .push_and_save_with_outcome(dead_letter("evt-secret-1"))
        .unwrap();
    let clean_metrics = dlq_store.metrics();

    // Inject a post-rename dir-sync error whose message contains both the path
    // and a raw secret to ensure neither can leak into SnapshotCommitOutcome or
    // WakeStoreMetrics.
    let leaked_path_str = dlq_path.display().to_string();
    let (_, fallback_outcome) = dlq_store
        .push_and_save_with(dead_letter("evt-secret-2"), |p, bytes| {
            write_private_snapshot_with(p, bytes, write_and_sync, replace_snapshot, |parent| {
                Err(SecureFileError::from(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "dir sync failed at {} bearer {RAW_SECRET}",
                        parent.display()
                    ),
                )))
            })
        })
        .unwrap();
    let fallback_metrics = dlq_store.metrics();

    let policy_store = FileWakePolicyStore::new(&policy_path);
    let mut live_policy = policy();
    assert!(evaluate(&mut live_policy, "evt-secret-policy", at(0)).is_allow());
    let policy_outcome = policy_store
        .save_with(&live_policy, |p, bytes| {
            write_private_snapshot_with(p, bytes, write_and_sync, replace_snapshot, |parent| {
                Err(SecureFileError::from(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "policy dir sync failed at {} token={RAW_SECRET}",
                        parent.display()
                    ),
                )))
            })
        })
        .unwrap();
    let policy_metrics = policy_store.metrics();

    let debug_outputs = [
        format!("{clean_outcome:?}"),
        format!("{clean_metrics:?}"),
        format!("{fallback_outcome:?}"),
        format!("{fallback_metrics:?}"),
        format!("{policy_outcome:?}"),
        format!("{policy_metrics:?}"),
    ];

    for output in &debug_outputs {
        assert!(
            !output.contains(&leaked_path_str),
            "debug output leaked full path: {output}"
        );
        assert!(
            !output.contains("tenant-secret-path-segment"),
            "debug output leaked parent path segment: {output}"
        );
        assert!(
            !output.contains("sensitive-dead-letters.json"),
            "debug output leaked dead-letter filename: {output}"
        );
        assert!(
            !output.contains("sensitive-policy.json"),
            "debug output leaked policy filename: {output}"
        );
        assert!(
            !output.contains(RAW_SECRET),
            "debug output leaked secret: {output}"
        );
        assert!(
            !output.contains("evt-secret"),
            "debug output leaked event id: {output}"
        );
    }
}

#[test]
fn file_dead_letter_store_summary_matches_queue_and_hides_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let secret_dir = dir.path().join("tenant-secret-path-segment");
    std::fs::create_dir(&secret_dir).unwrap();
    let path = secret_dir.join("sensitive-dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 8).unwrap();

    assert_eq!(store.summary(), DeadLetterSummary::default());
    assert_eq!(store.summary(), store.queue().summary());
    assert!(store.is_empty());

    let mut earliest = dead_letter("evt-secret-1");
    earliest.sender = format!("sender-{RAW_SECRET}");
    earliest.target = format!("C:\\tenant-secret-path-segment\\{RAW_SECRET}.json");
    earliest.failure_class = FailureClass::Permanent;
    earliest.dead_lettered_at = at(1);
    let mut middle = dead_letter("evt-secret-2");
    middle.failure_class = FailureClass::Transient;
    middle.dead_lettered_at = at(4);
    let mut latest = dead_letter("evt-secret-3");
    latest.failure_class = FailureClass::Uncertain;
    latest.dead_lettered_at = at(9);

    store.push_and_save(earliest).unwrap();
    store.push_and_save(middle).unwrap();
    store.push_and_save(latest).unwrap();

    let summary = store.summary();
    assert_eq!(store.len(), 3);
    assert_eq!(summary, store.queue().summary());
    assert_eq!(
        summary,
        DeadLetterSummary {
            total: 3,
            transient: 1,
            permanent: 1,
            uncertain: 1,
            oldest_failed_at: Some(at(1)),
            newest_failed_at: Some(at(9)),
        }
    );
    assert_eq!(summary.count(FailureClass::Permanent), 1);
    let retained = store.list();
    assert!(retained[0].sender.contains(RAW_SECRET));
    assert!(retained[0].target.contains("tenant-secret-path-segment"));
    assert_eq!(retained[0].envelope.event_id, "evt-secret-1");

    let debug = format!("{summary:?}");
    let leaked_path = path.display().to_string();
    for secret in [
        RAW_SECRET,
        "tenant-secret-path-segment",
        "sensitive-dead-letters.json",
        "evt-secret",
        "Bearer",
        "Authorization",
        leaked_path.as_str(),
    ] {
        assert!(!debug.contains(secret), "{secret} leaked in {debug}");
    }
    assert!(debug.contains("total: 3"), "{debug}");
    assert!(debug.contains("transient: 1"), "{debug}");
    assert!(debug.contains("permanent: 1"), "{debug}");
    assert!(debug.contains("uncertain: 1"), "{debug}");
}

#[test]
fn write_path_queue_appends_and_recovers_evictions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dead.json");
    let mut store = FileDeadLetterStore::load(&path, 2).unwrap();
    let mut previous = vec![];
    for event in ["one", "two", "three"] {
        store.push_and_save(dead_letter(event)).unwrap();
        let next = std::fs::read(&path).unwrap();
        assert!(next.starts_with(&previous));
        previous = next;
    }
    assert_eq!(
        FileDeadLetterStore::load(&path, 2).unwrap().list(),
        store.list()
    );
    assert_eq!(
        FileDeadLetterStore::load(&path, 4).unwrap().list(),
        store.list()
    );
}

#[test]
fn torn_admission_recovers_last_synced_windows_and_rejects_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wake.json");
    let store = FileWakePolicyStore::new(&path);
    let mut live = policy();
    assert!(evaluate(&mut live, "one", at(0)).is_allow());
    store.save(&live).unwrap();
    let first = std::fs::read(&path).unwrap();
    let saved = live.export_state();
    assert!(evaluate(&mut live, "two", at(1)).is_allow());
    store.save(&live).unwrap();
    let mut both = std::fs::read(&path).unwrap();
    assert!(both.starts_with(&first));
    for cut in [1, 9, FRAME_HEADER + 1, both.len() - first.len() - 1] {
        write_raw(&path, &both[..first.len() + cut]);
        let restart = FileWakePolicyStore::new(&path);
        assert_eq!(restart.load_state().unwrap(), Some(saved.clone()));
        restart.save(&live).unwrap();
        assert_eq!(restart.load_state().unwrap(), Some(live.export_state()));
    }
    both[first.len() + FRAME_HEADER + 2] ^= 1;
    write_raw(&path, &both);
    assert!(FileWakePolicyStore::new(&path).load_state().is_err());
}

#[test]
fn queue_ack_replay_and_compaction_preserve_exact_ids() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut store = FileDeadLetterStore::load(&path, 8).unwrap();
    let mut compacted = false;
    let mut len = 0;
    for i in 0..100 {
        store.push_and_save(dead_letter(&format!("e{i}"))).unwrap();
        let size = path.metadata().unwrap().len();
        compacted |= size < len;
        len = size;
    }
    assert!(compacted);
    let before = std::fs::read(&path).unwrap();
    let id = store.list()[2].id;
    store.remove(id).unwrap().unwrap();
    let after = std::fs::read(&path).unwrap();
    assert!(after.starts_with(&before));
    assert_eq!(
        FileDeadLetterStore::load(&path, 8).unwrap().list(),
        store.list()
    );
    write_raw(&path, &after[..after.len() - 2]);
    let mut reopened = FileDeadLetterStore::load(&path, 8).unwrap();
    assert!(reopened.remove(id).unwrap().is_some());
    assert_eq!(reopened.list(), store.list());
}

#[test]
fn policy_log_replays_fifo_expiry_clock_rollback_and_multiple_windows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wake.json");
    let mut allow = WakeAllowlist::new();
    for target in ["a", "b", "z"] {
        allow = allow
            .allow("planner", target, WakeCategory::Decision)
            .unwrap();
    }
    let mut config = WakePolicyConfig::new(allow);
    config.dedup_capacity = 3;
    config.dedup_window = Duration::from_secs(7);
    config.storm_window = Duration::from_secs(5);
    config.storm_max_events = 3;
    let mut live = WakePolicy::new(config.clone()).unwrap();
    let store = FileWakePolicyStore::new(&path);
    for (i, (target, time)) in [
        ("z", 0),
        ("a", 1),
        ("b", 1),
        ("a", 0),
        ("b", 3),
        ("z", 6),
        ("a", 7),
        ("b", 8),
        ("a", 20),
        ("b", 21),
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("entry-{i}");
        let envelope = envelope(&key, &key);
        let req = WakeRequest {
            sender: "planner",
            target,
            envelope: &envelope,
        };
        assert!(live.evaluate(&req, at(time)).is_allow());
        store.save(&live).unwrap();
        let restart = FileWakePolicyStore::new(&path);
        assert_eq!(restart.load_state().unwrap(), Some(live.export_state()));
        let mut restored = WakePolicy::new(config.clone()).unwrap();
        restart.load_into(&mut restored, at(time)).unwrap();
        assert_eq!(restored.export_state(), live.export_state());
        assert_eq!(
            restored.evaluate(&req, at(time)),
            WakeDecision::Deny {
                reason: WakeDenyReason::Duplicate
            }
        );
    }
}

#[test]
fn queue_append_refuses_a_stale_length_without_losing_the_last_acknowledged_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut store = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("one")).unwrap();
    let mut stale = FileDeadLetterStore::load(&path, 4).unwrap();
    store.push_and_save(dead_letter("two")).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(stale.push_and_save(dead_letter("three")).is_err());
    assert_eq!(stale.len(), 1);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        FileDeadLetterStore::load(&path, 4).unwrap().list(),
        store.list()
    );
}
