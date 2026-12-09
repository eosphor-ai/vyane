//! Behavior contract for queue claim/lease (P1-A) and real
//! acceptance-criteria verification before completion (P1-B).

use crate::common;
use std::sync::Barrier;

use chrono::{DateTime, TimeDelta, Utc};
use rusqlite::Connection;
use tempfile::TempDir;
use vyane_goal::{
    AcceptanceCriterion, AcceptanceVerification, CriterionResult, CriterionStatus, GoalEventKind,
    GoalStatus, GoalStore, GoalStoreError, NewGoal, SqliteGoalStore, criterion_key,
};

const OWNER: &str = "owner-a";
const TTL: u64 = 60;

fn timestamp(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(seconds, 0).expect("valid test timestamp")
}

fn fixture() -> (TempDir, SqliteGoalStore) {
    let directory = common::private_tempdir();
    let store =
        SqliteGoalStore::open(directory.path().join("goals.sqlite3")).expect("open goal store");
    (directory, store)
}

fn queued_goal(store: &SqliteGoalStore, id: &str, at: DateTime<Utc>) {
    let mut goal = NewGoal::new(format!("Goal {id}"), at);
    goal.id = Some(id.to_string());
    store.create(OWNER, goal).expect("create goal");
}

// --- P1-A: claim / lease ---------------------------------------------------

#[test]
fn concurrent_claim_lets_exactly_one_worker_win() {
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    queued_goal(&store, "contested", base);

    let workers = 4;
    let barrier = Barrier::new(workers);
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|index| {
                let store = store.clone();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    store.claim(
                        OWNER,
                        "contested",
                        &format!("worker-{index}"),
                        TTL,
                        base + TimeDelta::seconds(1),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("claim thread"))
            .collect()
    });

    let winners: Vec<_> = results.iter().filter(|result| result.is_ok()).collect();
    assert_eq!(
        winners.len(),
        1,
        "exactly one concurrent claim must win, got {results:?}"
    );
    for result in &results {
        if let Err(error) = result {
            assert!(
                matches!(
                    error,
                    GoalStoreError::LeaseHeld { .. } | GoalStoreError::InvalidStatus { .. }
                ),
                "loser must be rejected by the lease gate, got {error:?}"
            );
        }
    }
    // The winning claim is observable: in_progress, leased, fenced.
    let record = store.get(OWNER, "contested").expect("get").expect("record");
    assert_eq!(record.status, GoalStatus::InProgress);
    assert!(record.claimed_by.is_some());
    assert_eq!(record.claim_generation, 1);
    // Exactly one claimed event was appended.
    let events = store.events(OWNER, "contested").expect("events");
    let claimed_events = events
        .iter()
        .filter(|event| event.kind == GoalEventKind::Claimed)
        .count();
    assert_eq!(claimed_events, 1);
}

#[test]
fn concurrent_claim_next_never_hands_out_the_same_goal() {
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    queued_goal(&store, "first", base);
    queued_goal(&store, "second", base + TimeDelta::seconds(1));

    let workers = 4;
    let barrier = Barrier::new(workers);
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|index| {
                let store = store.clone();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    store.claim_next(
                        OWNER,
                        &format!("worker-{index}"),
                        TTL,
                        base + TimeDelta::seconds(2),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("claim_next thread"))
            .collect()
    });

    let mut claimed_ids: Vec<String> = results
        .into_iter()
        .filter_map(|result| result.expect("claim_next must not error"))
        .map(|record| record.id)
        .collect();
    claimed_ids.sort();
    assert_eq!(
        claimed_ids,
        ["first", "second"],
        "two queued goals must be claimed exactly once each; extra workers get None"
    );
}

#[test]
fn claim_is_rejected_while_lease_is_active_and_reclaim_succeeds_after_expiry() {
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    queued_goal(&store, "leased", base);
    let claimed = store
        .claim(OWNER, "leased", "worker-1", TTL, base)
        .expect("initial claim");
    assert_eq!(claimed.claimed_by.as_deref(), Some("worker-1"));
    assert_eq!(
        claimed.claim_expires_at,
        Some(base + TimeDelta::seconds(60))
    );
    assert_eq!(claimed.claim_generation, 1);
    assert_eq!(claimed.status, GoalStatus::InProgress);

    // Active lease: both direct claim and reclaim are refused.
    assert!(matches!(
        store.claim(OWNER, "leased", "worker-2", TTL, base + TimeDelta::seconds(30)),
        Err(GoalStoreError::LeaseHeld { held_by, .. }) if held_by == "worker-1"
    ));
    assert!(matches!(
        store.reclaim(
            OWNER,
            "leased",
            "worker-2",
            TTL,
            base + TimeDelta::seconds(30)
        ),
        Err(GoalStoreError::LeaseHeld { .. })
    ));

    // Expired lease: reclaim takes over with a fresh lease and fencing bump.
    let reclaimed = store
        .reclaim(
            OWNER,
            "leased",
            "worker-2",
            TTL,
            base + TimeDelta::seconds(61),
        )
        .expect("reclaim after expiry");
    assert_eq!(reclaimed.claimed_by.as_deref(), Some("worker-2"));
    assert_eq!(
        reclaimed.claim_expires_at,
        Some(base + TimeDelta::seconds(121))
    );
    assert_eq!(reclaimed.claim_generation, 2);

    let events = store.events(OWNER, "leased").expect("events");
    assert_eq!(
        events.iter().map(|event| event.kind).collect::<Vec<_>>(),
        [
            GoalEventKind::Created,
            GoalEventKind::Claimed,
            GoalEventKind::Reclaimed
        ]
    );
    assert_eq!(events[2].detail.as_deref(), Some("worker-2"));
}

#[test]
fn heartbeat_renewal_extends_the_lease_and_guards_identity_and_expiry() {
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    queued_goal(&store, "beating", base);
    store
        .claim(OWNER, "beating", "worker-1", TTL, base)
        .expect("claim");

    // Renewal by another worker is refused.
    assert!(matches!(
        store.renew_lease(OWNER, "beating", "worker-2", TTL, base + TimeDelta::seconds(30)),
        Err(GoalStoreError::LeaseHeld { held_by, .. }) if held_by == "worker-1"
    ));

    // Renewal by the holder extends the lease from the renewal instant.
    let renewed = store
        .renew_lease(
            OWNER,
            "beating",
            "worker-1",
            TTL,
            base + TimeDelta::seconds(30),
        )
        .expect("renew");
    assert_eq!(
        renewed.claim_expires_at,
        Some(base + TimeDelta::seconds(90))
    );
    assert_eq!(
        renewed.claim_generation, 1,
        "renewal must not change fencing"
    );

    // The renewed lease is honored: reclaim at t+70 (past original expiry) fails.
    assert!(matches!(
        store.reclaim(
            OWNER,
            "beating",
            "worker-2",
            TTL,
            base + TimeDelta::seconds(70)
        ),
        Err(GoalStoreError::LeaseHeld { .. })
    ));

    // After the renewed lease lapses, the holder can no longer renew.
    assert!(matches!(
        store.renew_lease(
            OWNER,
            "beating",
            "worker-1",
            TTL,
            base + TimeDelta::seconds(91)
        ),
        Err(GoalStoreError::LeaseExpired { .. })
    ));
}

#[test]
fn double_start_is_rejected_but_unleased_manual_work_can_be_claimed() {
    let (_directory, store) = fixture();
    let at = timestamp(1_700_000_000);
    queued_goal(&store, "manual", at);
    store.start(OWNER, "manual", at).expect("first start");

    // Self-transition (double start) is no longer allowed.
    assert!(matches!(
        store.start(OWNER, "manual", at),
        Err(GoalStoreError::InvalidStatus {
            status: GoalStatus::InProgress,
            ..
        })
    ));
    // A worker may establish the first lease over genuinely unleased work.
    let claimed = store
        .claim(OWNER, "manual", "worker-1", TTL, at)
        .expect("claim unleased work");
    assert_eq!(claimed.claimed_by.as_deref(), Some("worker-1"));
    assert_eq!(claimed.claim_generation, 1);
}

#[test]
fn claim_validates_worker_and_lease_bounds() {
    let (_directory, store) = fixture();
    let at = timestamp(1_700_000_000);
    queued_goal(&store, "bounds", at);
    assert!(matches!(
        store.claim(OWNER, "bounds", "   ", TTL, at),
        Err(GoalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.claim(OWNER, "bounds", "worker-1", 0, at),
        Err(GoalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.claim(OWNER, "bounds", "worker-1", 86_401, at),
        Err(GoalStoreError::InvalidInput(_))
    ));
    assert_eq!(
        store
            .get(OWNER, "bounds")
            .expect("get")
            .expect("record")
            .status,
        GoalStatus::Queued
    );
}

// --- P1-B: acceptance criteria become real ---------------------------------

fn goal_with_criteria(store: &SqliteGoalStore, id: &str, at: DateTime<Utc>) {
    let mut goal = NewGoal::new(format!("Goal {id}"), at);
    goal.id = Some(id.to_string());
    goal.acceptance_criteria = vec![
        AcceptanceCriterion::new("custom", "cmd:true"),
        AcceptanceCriterion::new("custom", "cmd:true"),
    ];
    store.create(OWNER, goal).expect("create goal");
}

fn satisfied_result(
    index: usize,
    criterion: &AcceptanceCriterion,
    cwd: &std::path::Path,
) -> CriterionResult {
    CriterionResult {
        criterion_index: index,
        criterion_key: criterion_key(index, criterion),
        kind: criterion.kind.clone(),
        target: criterion.target.clone(),
        status: CriterionStatus::Satisfied,
        command: vec!["true".into()],
        cwd: cwd.to_string_lossy().into_owned(),
        exit_code: Some(0),
        duration_ms: 1,
        stdout_tail: String::new(),
        stderr_tail: String::new(),
        detail: "verified".into(),
    }
}

fn record_independent_verification(
    store: &SqliteGoalStore,
    id: &str,
    worker_id: Option<&str>,
    indices: &[usize],
    at: DateTime<Utc>,
) {
    // Keep a real workdir alive while the store re-runs the claimed commands.
    let workdir = common::private_tempdir();
    let record = store.get(OWNER, id).expect("get").expect("record");
    let results = indices
        .iter()
        .map(|index| satisfied_result(*index, &record.acceptance_criteria[*index], workdir.path()))
        .collect::<Vec<_>>();
    let verification = AcceptanceVerification {
        goal_id: id.into(),
        all_satisfied: results.len() == record.acceptance_criteria.len()
            && results
                .iter()
                .all(|result| result.status == CriterionStatus::Satisfied),
        summary: format!("independent verification for {id}"),
        results,
    };
    store
        .record_verification(OWNER, id, worker_id, &verification, workdir.path(), at)
        .expect("record independent verification");
}

#[test]
fn done_is_rejected_while_acceptance_criteria_are_unsatisfied() {
    let (_directory, store) = fixture();
    let at = timestamp(1_700_000_000);
    goal_with_criteria(&store, "gated", at);
    store.start(OWNER, "gated", at).expect("start");

    assert!(matches!(
        store.done(OWNER, "gated", None, Some("looks done"), None, at),
        Err(GoalStoreError::CriteriaUnsatisfied { remaining: 2, .. })
    ));
    // Rejection leaves no trace: still in_progress, no completed event.
    let record = store.get(OWNER, "gated").expect("get").expect("record");
    assert_eq!(record.status, GoalStatus::InProgress);
    assert_eq!(record.revision, 1);
    assert_eq!(store.events(OWNER, "gated").expect("events").len(), 2);

    // Bare self-report (or partial independent evidence) is still not enough.
    store
        .satisfy_criterion(OWNER, "gated", None, 0, at)
        .expect("self-report first");
    assert!(matches!(
        store.done(OWNER, "gated", None, None, None, at),
        Err(GoalStoreError::CriteriaUnsatisfied { remaining: 2, .. })
    ));
    record_independent_verification(&store, "gated", None, &[0], at + TimeDelta::seconds(1));
    assert!(matches!(
        store.done(OWNER, "gated", None, None, None, at + TimeDelta::seconds(2)),
        Err(GoalStoreError::CriteriaUnsatisfied { remaining: 1, .. })
    ));

    // All criteria independently verified: completion goes through.
    record_independent_verification(&store, "gated", None, &[1], at + TimeDelta::seconds(3));
    store
        .satisfy_criterion(OWNER, "gated", None, 1, at + TimeDelta::seconds(4))
        .expect("persist second satisfied_at");
    let completed = store
        .done(
            OWNER,
            "gated",
            None,
            Some("verified"),
            None,
            at + TimeDelta::seconds(5),
        )
        .expect("complete");
    assert_eq!(completed.status, GoalStatus::Completed);
}

#[test]
fn satisfy_criterion_persists_satisfied_at_and_appends_an_event() {
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    goal_with_criteria(&store, "verified", base);
    store.start(OWNER, "verified", base).expect("start");

    let updated = store
        .satisfy_criterion(OWNER, "verified", None, 0, base + TimeDelta::seconds(5))
        .expect("satisfy");
    assert_eq!(
        updated.acceptance_criteria[0].satisfied_at,
        Some(base + TimeDelta::seconds(5))
    );
    assert_eq!(updated.acceptance_criteria[1].satisfied_at, None);

    // Persisted, not just in-memory: reread from the database.
    let reread = store.get(OWNER, "verified").expect("get").expect("record");
    assert_eq!(
        reread.acceptance_criteria[0].satisfied_at,
        Some(base + TimeDelta::seconds(5))
    );

    let events = store.events(OWNER, "verified").expect("events");
    let satisfied = events
        .iter()
        .find(|event| event.kind == GoalEventKind::CriterionSatisfied)
        .expect("criterion_satisfied event");
    assert_eq!(satisfied.stage.as_deref(), Some("custom"));
    assert_eq!(satisfied.detail.as_deref(), Some("cmd:true"));

    // A criterion cannot be satisfied twice.
    assert!(matches!(
        store.satisfy_criterion(OWNER, "verified", None, 0, base + TimeDelta::seconds(6)),
        Err(GoalStoreError::InvalidInput(_))
    ));
    // Out-of-range index is rejected.
    assert!(matches!(
        store.satisfy_criterion(OWNER, "verified", None, 9, base + TimeDelta::seconds(6)),
        Err(GoalStoreError::InvalidInput(_))
    ));
}

#[test]
fn satisfy_criterion_requires_an_in_progress_goal() {
    let (_directory, store) = fixture();
    let at = timestamp(1_700_000_000);
    goal_with_criteria(&store, "not-running", at);
    assert!(matches!(
        store.satisfy_criterion(OWNER, "not-running", None, 0, at),
        Err(GoalStoreError::InvalidStatus {
            status: GoalStatus::Queued,
            ..
        })
    ));
}

#[test]
fn explicit_waiver_records_an_auditable_event_before_completion() {
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    goal_with_criteria(&store, "waived", base);
    store.start(OWNER, "waived", base).expect("start");
    store
        .satisfy_criterion(OWNER, "waived", None, 0, base + TimeDelta::seconds(1))
        .expect("satisfy first");

    let completed = store
        .done(
            OWNER,
            "waived",
            None,
            Some("shipping anyway"),
            Some("reviewer unavailable before deadline"),
            base + TimeDelta::seconds(2),
        )
        .expect("complete with waiver");
    assert_eq!(completed.status, GoalStatus::Completed);
    // Waiver never forges verification data.
    assert_eq!(completed.acceptance_criteria[1].satisfied_at, None);

    let events = store.events(OWNER, "waived").expect("events");
    let kinds: Vec<_> = events.iter().map(|event| event.kind).collect();
    assert_eq!(
        kinds,
        [
            GoalEventKind::Created,
            GoalEventKind::Started,
            GoalEventKind::CriterionSatisfied,
            GoalEventKind::CriteriaWaived,
            GoalEventKind::Completed
        ]
    );
    let waive_event = &events[3];
    assert_eq!(waive_event.to_status, GoalStatus::InProgress);
    let detail = waive_event.detail.as_deref().expect("waive detail");
    assert!(detail.contains("1:custom"));
    assert!(detail.contains("reviewer unavailable before deadline"));
    assert_eq!(
        events
            .iter()
            .map(|event| event.revision)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3, 4]
    );
}

#[test]
fn waiver_and_completion_commit_atomically() {
    let (directory, store) = fixture();
    let at = timestamp(1_700_000_000);
    goal_with_criteria(&store, "atomic-waive", at);
    store.start(OWNER, "atomic-waive", at).expect("start");

    // Force the completed event insert to fail after the waive event succeeded.
    let connection =
        Connection::open(directory.path().join("goals.sqlite3")).expect("open mutation connection");
    connection
        .execute_batch(
            "CREATE TRIGGER reject_completed BEFORE INSERT ON goal_events \
             WHEN NEW.kind = 'completed' \
             BEGIN SELECT RAISE(ABORT, 'injected completion failure'); END;",
        )
        .expect("install failure trigger");
    drop(connection);

    assert!(
        store
            .done(OWNER, "atomic-waive", None, None, Some("waive it"), at)
            .is_err()
    );
    // The half-applied waiver must have rolled back with the completion.
    let record = store
        .get(OWNER, "atomic-waive")
        .expect("get")
        .expect("record");
    assert_eq!(record.status, GoalStatus::InProgress);
    assert_eq!(record.revision, 1);
    assert_eq!(
        store.events(OWNER, "atomic-waive").expect("events").len(),
        2
    );
}

// --- schema v1 -> v2 migration ---------------------------------------------

const MIGRATION_0001: &str = include_str!("../../migrations/0001_goals.sql");

#[test]
fn v1_database_upgrades_in_place_and_supports_claims() {
    let directory = common::private_tempdir();
    let path = directory.path().join("goals.sqlite3");
    {
        let connection = Connection::open(&path).expect("create v1 database");
        connection
            .execute_batch(MIGRATION_0001)
            .expect("apply v1 schema");
        connection
            .pragma_update(None, "user_version", 1_u32)
            .expect("stamp v1");
        connection
            .execute(
                "INSERT INTO goals (owner, id, record_schema, title, description, status, \
                 priority, parent_goal_id, acceptance_json, created_at_ms, started_at_ms, \
                 updated_at_ms, finished_at_ms, revision, completion_summary, failure_reason, \
                 pause_reason, cancel_reason) VALUES ('owner-a', 'legacy', 1, 'Legacy goal', \
                 '', 'queued', 2, NULL, '[]', 1700000000000, NULL, 1700000000000, NULL, 0, \
                 NULL, NULL, NULL, NULL)",
                [],
            )
            .expect("insert legacy goal");
        connection
            .execute(
                "INSERT INTO goal_events (event_id, owner, goal_id, revision, occurred_at_ms, \
                 kind, from_status, to_status, stage, detail) VALUES ('legacy-event', \
                 'owner-a', 'legacy', 0, 1700000000000, 'created', NULL, 'queued', NULL, NULL)",
                [],
            )
            .expect("insert legacy event");
    }
    // 0600 is enforced on open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict permissions");
    }

    let store = SqliteGoalStore::open(&path).expect("upgrade to v2");
    let record = store
        .get(OWNER, "legacy")
        .expect("get")
        .expect("legacy record");
    assert_eq!(record.claimed_by, None);
    assert_eq!(record.claim_generation, 0);
    // Pre-existing events survive the goal_events rebuild.
    assert_eq!(store.events(OWNER, "legacy").expect("events").len(), 1);
    // The upgraded database supports the new lease semantics.
    let at = timestamp(1_700_000_100);
    let claimed = store
        .claim(OWNER, "legacy", "worker-1", TTL, at)
        .expect("claim on upgraded database");
    assert_eq!(claimed.claim_generation, 1);
}

// --- review follow-up: the store itself fences stale workers ----------------

#[test]
fn stale_worker_writes_are_fenced_out_after_reclaim() {
    // Review probes 1/2 for PR #8: A claims, its lease expires, B reclaims
    // (claim_generation superseded) — every write path from stale A must be
    // rejected by the store itself, not by a hoped-for verifier layer.
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    goal_with_criteria(&store, "fenced", base);
    store
        .claim(OWNER, "fenced", "worker-a", TTL, base)
        .expect("A claims");
    let reclaimed = store
        .reclaim(
            OWNER,
            "fenced",
            "worker-b",
            TTL,
            base + TimeDelta::seconds(61),
        )
        .expect("B reclaims after expiry");
    assert_eq!(reclaimed.claim_generation, 2);
    let now = base + TimeDelta::seconds(62);

    // Stale A: every write path is rejected while B's lease is active.
    assert!(matches!(
        store.satisfy_criterion(OWNER, "fenced", Some("worker-a"), 0, now),
        Err(GoalStoreError::LeaseHeld { held_by, .. }) if held_by == "worker-b"
    ));
    assert!(matches!(
        store.done(OWNER, "fenced", Some("worker-a"), None, Some("stale waive"), now),
        Err(GoalStoreError::LeaseHeld { held_by, .. }) if held_by == "worker-b"
    ));
    assert!(matches!(
        store.fail(OWNER, "fenced", Some("worker-a"), "stale failure", now),
        Err(GoalStoreError::LeaseHeld { held_by, .. }) if held_by == "worker-b"
    ));
    assert!(matches!(
        store.pause(OWNER, "fenced", Some("worker-a"), None, now),
        Err(GoalStoreError::LeaseHeld { .. })
    ));
    assert!(matches!(
        store.cancel(OWNER, "fenced", Some("worker-a"), None, now),
        Err(GoalStoreError::LeaseHeld { .. })
    ));
    // Anonymous writes are equally rejected while a lease is active.
    assert!(matches!(
        store.done(OWNER, "fenced", None, None, Some("anonymous waive"), now),
        Err(GoalStoreError::LeaseHeld { .. })
    ));

    // Nothing leaked: B's tenure is untouched.
    let record = store.get(OWNER, "fenced").expect("get").expect("record");
    assert_eq!(record.status, GoalStatus::InProgress);
    assert_eq!(record.claimed_by.as_deref(), Some("worker-b"));
    assert!(
        record
            .acceptance_criteria
            .iter()
            .all(|criterion| criterion.satisfied_at.is_none())
    );

    // The holder itself passes the fence (progress + verification-backed done).
    store
        .progress(
            OWNER,
            "fenced",
            Some("worker-b"),
            "fence",
            "holder progress",
            now,
        )
        .expect("holder progress");
    assert!(matches!(
        store.progress(
            OWNER,
            "fenced",
            Some("worker-a"),
            "fence",
            "stale progress",
            now,
        ),
        Err(GoalStoreError::LeaseHeld { held_by, .. }) if held_by == "worker-b"
    ));
    record_independent_verification(&store, "fenced", Some("worker-b"), &[0, 1], now);
    store
        .satisfy_criterion(OWNER, "fenced", Some("worker-b"), 0, now)
        .expect("holder satisfies");
    store
        .satisfy_criterion(OWNER, "fenced", Some("worker-b"), 1, now)
        .expect("holder satisfies second");
    let completed = store
        .done(
            OWNER,
            "fenced",
            Some("worker-b"),
            Some("verified"),
            None,
            now,
        )
        .expect("holder completes");
    assert_eq!(completed.status, GoalStatus::Completed);
}

#[test]
fn terminal_states_release_the_lease() {
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);

    for (id, terminal) in [
        ("t-done", "done"),
        ("t-fail", "fail"),
        ("t-cancel", "cancel"),
    ] {
        queued_goal(&store, id, base);
        store
            .claim(OWNER, id, "worker-1", TTL, base)
            .expect("claim");
        let record = match terminal {
            "done" => store
                .done(OWNER, id, Some("worker-1"), None, None, base)
                .expect("done"),
            "fail" => store
                .fail(OWNER, id, Some("worker-1"), "broken", base)
                .expect("fail"),
            _ => store
                .cancel(OWNER, id, Some("worker-1"), None, base)
                .expect("cancel"),
        };
        assert!(record.status.is_terminal());
        assert_eq!(record.claimed_by, None, "{terminal} must clear claimed_by");
        assert_eq!(
            record.claim_expires_at, None,
            "{terminal} must clear claim_expires_at"
        );
        assert_eq!(
            record.claim_generation, 1,
            "{terminal} must preserve the tenure history"
        );
    }
}

#[test]
fn pause_releases_the_lease_and_resumed_goals_are_unleased() {
    let (_directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    queued_goal(&store, "pausable", base);
    store
        .claim(OWNER, "pausable", "worker-1", TTL, base)
        .expect("claim");

    // Non-holder and anonymous pause are rejected while the lease is active.
    assert!(matches!(
        store.pause(OWNER, "pausable", Some("worker-2"), None, base),
        Err(GoalStoreError::LeaseHeld { held_by, .. }) if held_by == "worker-1"
    ));
    assert!(matches!(
        store.pause(OWNER, "pausable", None, None, base),
        Err(GoalStoreError::LeaseHeld { .. })
    ));

    // Holder pause releases the lease.
    let paused = store
        .pause(
            OWNER,
            "pausable",
            Some("worker-1"),
            Some("stepping away"),
            base,
        )
        .expect("holder pauses");
    assert_eq!(paused.status, GoalStatus::Paused);
    assert_eq!(paused.claimed_by, None);
    assert_eq!(paused.claim_expires_at, None);
    assert_eq!(paused.claim_generation, 1);

    // Resume yields an unleased in_progress goal (chosen semantics: the lease
    // is cleared at pause, so nothing stale can survive a pause/resume cycle).
    let resumed = store
        .resume(OWNER, "pausable", None, base + TimeDelta::seconds(1))
        .expect("resume");
    assert_eq!(resumed.status, GoalStatus::InProgress);
    assert_eq!(resumed.claimed_by, None);
    assert_eq!(resumed.claim_expires_at, None);

    let reclaimed = store
        .claim(
            OWNER,
            "pausable",
            "worker-2",
            TTL,
            base + TimeDelta::seconds(2),
        )
        .expect("claim resumed goal");
    assert_eq!(reclaimed.claimed_by.as_deref(), Some("worker-2"));
    assert_eq!(reclaimed.claim_generation, 2);
}

// --- same-process multi-instance contention & VFS lock safety --------------

const CLAIM_CHILD_MODE_ENV: &str = "VYANE_GOAL_CLAIM_CHILD_MODE";
const CLAIM_CHILD_DB_ENV: &str = "VYANE_GOAL_CLAIM_CHILD_DB";
const CLAIM_CHILD_WORKER_ENV: &str = "VYANE_GOAL_CLAIM_CHILD_WORKER";

#[test]
fn same_process_goal_handles_share_one_engine_across_aliased_and_readonly_handles() {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;

    struct ExternalWriterGuard(Option<Connection>);
    impl Drop for ExternalWriterGuard {
        fn drop(&mut self) {
            if let Some(connection) = self.0.take() {
                let _ = connection.execute_batch("ROLLBACK");
                drop(connection);
            }
        }
    }

    let directory = common::private_tempdir();
    std::fs::create_dir(directory.path().join("nested")).expect("create nested alias directory");
    let direct = directory.path().join("goals.sqlite3");
    let dotted = directory.path().join(".").join("goals.sqlite3");
    let via_parent = directory
        .path()
        .join("nested")
        .join("..")
        .join("goals.sqlite3");
    #[cfg(any(windows, target_os = "macos"))]
    let mixed_case = directory.path().join("Goals.SQLITE3");
    #[cfg(not(any(windows, target_os = "macos")))]
    let mixed_case = directory.path().join(".").join(".").join("goals.sqlite3");
    let other = directory.path().join("other.sqlite3");

    let base = timestamp(1_700_000_000);
    let store_direct = SqliteGoalStore::open(&direct).expect("open direct goal store");
    let store_via_parent = SqliteGoalStore::open(&via_parent).expect("open parent-aliased store");
    let store_readonly =
        SqliteGoalStore::open_readonly(&mixed_case).expect("open readonly aliased store");
    let store_other = SqliteGoalStore::open(&other).expect("open distinct goal store");

    queued_goal(&store_direct, "seeded-1", base);
    queued_goal(&store_other, "other-1", base);

    let external_connection = Connection::open(&direct).expect("open external writer connection");
    external_connection
        .execute_batch("BEGIN IMMEDIATE")
        .expect("hold external WAL writer lock");
    let mut external_guard = ExternalWriterGuard(Some(external_connection));

    let (writer_started_tx, writer_started_rx) = std::sync::mpsc::channel();
    let (writer_done_tx, writer_done_rx) = std::sync::mpsc::channel();
    let writer_store = store_direct.clone();
    let writer = std::thread::spawn(move || {
        writer_started_tx.send(()).expect("signal writer start");
        let claimed = writer_store.claim(
            OWNER,
            "seeded-1",
            "worker-a",
            TTL,
            base + TimeDelta::seconds(1),
        );
        writer_done_tx.send(claimed).expect("send writer result");
    });
    writer_started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("writer thread started");
    // Give the writer thread a moment to enter `SqliteGoalStore::connection`
    // and block on `BEGIN IMMEDIATE` inside SQLite's busy handler.
    std::thread::sleep(Duration::from_millis(60));

    // A distinct database file must remain completely independent and unblocked.
    let other_claimed = store_other
        .claim(
            OWNER,
            "other-1",
            "worker-other",
            TTL,
            base + TimeDelta::seconds(1),
        )
        .expect("distinct goal database must not share the same-process lock");
    assert_eq!(other_claimed.claim_generation, 1);

    let (rw_read_tx, rw_read_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        rw_read_tx
            .send(store_via_parent.get(OWNER, "seeded-1"))
            .expect("send aliased read result");
    });
    let rw_read_overlap = rw_read_rx.recv_timeout(Duration::from_millis(80));

    let (ro_read_tx, ro_read_rx) = std::sync::mpsc::channel();
    let ro_reader = std::thread::spawn(move || {
        ro_read_tx
            .send(store_readonly.get(OWNER, "seeded-1"))
            .expect("send readonly read result");
    });
    let ro_read_overlap = ro_read_rx.recv_timeout(Duration::from_millis(80));

    let (reopen_tx, reopen_rx) = std::sync::mpsc::channel();
    let reopener = std::thread::spawn(move || {
        reopen_tx
            .send(SqliteGoalStore::open(&dotted).map(|_| ()))
            .expect("send reopen result");
    });
    let reopen_overlap = reopen_rx.recv_timeout(Duration::from_millis(80));

    let (ro_open_tx, ro_open_rx) = std::sync::mpsc::channel();
    let ro_open_path = directory
        .path()
        .join("nested")
        .join("..")
        .join("goals.sqlite3");
    let ro_reopener = std::thread::spawn(move || {
        ro_open_tx
            .send(SqliteGoalStore::open_readonly(&ro_open_path).map(|_| ()))
            .expect("send readonly reopen result");
    });
    let ro_open_overlap = ro_open_rx.recv_timeout(Duration::from_millis(80));

    // Release the external writer before asserting so all spawned threads drain
    // cleanly even when a pre-fix baseline fails the overlap assertions below.
    drop(external_guard.0.take());

    // Writable handles share one resident engine: reads use pooled WAL
    // readers and complete against the last committed snapshot while the
    // aliased writer waits for the external lock. Read-only handles reuse the
    // same resident engine. Neither opens a short-lived connection, so the
    // former per-call serialization is no longer needed for VFS lock safety.
    let rw_loaded = rw_read_overlap
        .expect("aliased read must not wait behind a blocked writer")
        .expect("aliased read succeeded")
        .expect("seeded goal exists");
    assert_eq!(
        rw_loaded.claim_generation, 0,
        "read sees the pre-claim snapshot"
    );
    let ro_loaded = ro_read_overlap
        .expect("readonly read must not wait behind a blocked writer")
        .expect("readonly read succeeded")
        .expect("seeded goal exists");
    assert_eq!(
        ro_loaded.claim_generation, 0,
        "read sees the pre-claim snapshot"
    );
    ro_open_overlap
        .expect("readonly open must not wait behind a blocked writer")
        .expect("readonly open succeeded");
    // An aliased writable open repeats its locked schema validation on the
    // resident writer connection, so it still waits for the in-flight write.
    assert!(
        matches!(reopen_overlap, Err(RecvTimeoutError::Timeout)),
        "aliased same-process open ran while another handle's write was in flight: {reopen_overlap:?}"
    );

    let claimed = writer_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("writer must complete after external lock releases")
        .expect("writer claim must succeed");
    assert_eq!(claimed.claim_generation, 1);

    reopen_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("aliased open must unblock once the write commits")
        .expect("aliased open succeeded");
    let after = store_direct
        .get(OWNER, "seeded-1")
        .expect("read after claim")
        .expect("seeded goal exists");
    assert_eq!(after.claim_generation, 1);

    writer.join().expect("join writer");
    reader.join().expect("join aliased reader");
    ro_reader.join().expect("join readonly reader");
    reopener.join().expect("join reopener");
    ro_reopener.join().expect("join readonly reopener");
}

fn aliased_goal_db_paths_labeled(
    directory: &std::path::Path,
    count: usize,
) -> Vec<(&'static str, std::path::PathBuf)> {
    let nested = directory.join("nested");
    if !nested.exists() {
        std::fs::create_dir(&nested).expect("create nested alias directory");
    }
    let direct = ("goals.sqlite3", directory.join("goals.sqlite3"));
    let dotted = ("./goals.sqlite3", directory.join(".").join("goals.sqlite3"));
    let via_parent = (
        "nested/../goals.sqlite3",
        directory.join("nested").join("..").join("goals.sqlite3"),
    );
    #[cfg(any(windows, target_os = "macos"))]
    let mixed_case = ("Goals.SQLITE3", directory.join("Goals.SQLITE3"));
    #[cfg(not(any(windows, target_os = "macos")))]
    let mixed_case = (
        "././goals.sqlite3",
        directory.join(".").join(".").join("goals.sqlite3"),
    );

    let variants = [direct, dotted, via_parent, mixed_case];
    (0..count)
        .map(|index| variants[index % variants.len()].clone())
        .collect()
}

fn aliased_goal_db_paths(directory: &std::path::Path, count: usize) -> Vec<std::path::PathBuf> {
    aliased_goal_db_paths_labeled(directory, count)
        .into_iter()
        .map(|(_, path)| path)
        .collect()
}

fn aliased_write_stress_paths(
    directory: &std::path::Path,
    count: usize,
) -> Vec<(&'static str, std::path::PathBuf)> {
    let subdir = directory.join("subdir");
    if !subdir.exists() {
        std::fs::create_dir(&subdir).expect("create subdir alias directory");
    }
    let direct = ("goal.db", directory.join("goal.db"));
    let dotted = ("./goal.db", directory.join(".").join("goal.db"));
    let via_subdir = (
        "subdir/../goal.db",
        directory.join("subdir").join("..").join("goal.db"),
    );
    #[cfg(any(windows, target_os = "macos"))]
    let platform_a = ("GOAL.DB", directory.join("GOAL.DB"));
    #[cfg(not(any(windows, target_os = "macos")))]
    let platform_a = (
        "./subdir/../goal.db",
        directory
            .join(".")
            .join("subdir")
            .join("..")
            .join("goal.db"),
    );
    #[cfg(any(windows, target_os = "macos"))]
    let platform_b = (
        "SubDir/../Goal.Db",
        directory.join("SubDir").join("..").join("Goal.Db"),
    );
    #[cfg(not(any(windows, target_os = "macos")))]
    let platform_b = (
        "subdir/./../goal.db",
        directory
            .join("subdir")
            .join(".")
            .join("..")
            .join("goal.db"),
    );

    let variants = [direct, dotted, via_subdir, platform_a, platform_b];
    (0..count)
        .map(|index| variants[index % variants.len()].clone())
        .collect()
}

fn is_expected_claim_error(error: &GoalStoreError) -> bool {
    matches!(
        error,
        GoalStoreError::LeaseHeld { .. } | GoalStoreError::InvalidStatus { .. }
    )
}

fn is_expected_reclaim_error(error: &GoalStoreError) -> bool {
    matches!(
        error,
        GoalStoreError::LeaseHeld { .. } | GoalStoreError::InvalidStatus { .. }
    )
}

fn is_expected_renew_error(error: &GoalStoreError, allow_status_transition: bool) -> bool {
    matches!(
        error,
        GoalStoreError::LeaseHeld { .. } | GoalStoreError::LeaseExpired { .. }
    ) || (allow_status_transition && matches!(error, GoalStoreError::InvalidStatus { .. }))
}

fn is_expected_transition_error(error: &GoalStoreError) -> bool {
    matches!(
        error,
        GoalStoreError::LeaseHeld { .. } | GoalStoreError::InvalidStatus { .. }
    )
}

fn is_expected_resume_error(error: &GoalStoreError) -> bool {
    matches!(error, GoalStoreError::InvalidStatus { .. })
}

fn run_contenders_from_paths<T, F>(
    paths: Vec<std::path::PathBuf>,
    action: F,
) -> Vec<vyane_goal::Result<T>>
where
    T: Send + 'static,
    F: Fn(usize, &SqliteGoalStore) -> vyane_goal::Result<T> + Send + Sync + 'static,
{
    let barrier = std::sync::Arc::new(Barrier::new(paths.len()));
    let action = std::sync::Arc::new(action);
    let handles = paths
        .into_iter()
        .enumerate()
        .map(|(index, path)| {
            let barrier = std::sync::Arc::clone(&barrier);
            let action = std::sync::Arc::clone(&action);
            std::thread::spawn(move || {
                let opened = SqliteGoalStore::open(path);
                // Every contender must arrive at the barrier even if setup
                // failed; unwrapping before `wait()` strands peer threads.
                barrier.wait();
                let store = opened?;
                action(index, &store)
            })
        })
        .collect::<Vec<_>>();
    handles
        .into_iter()
        .map(|handle| handle.join().expect("contender thread panicked"))
        .collect()
}

#[test]
fn contender_open_failure_releases_barrier_and_propagates_error_without_hanging() {
    const CONTENDERS: usize = 8;
    let (directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    queued_goal(&store, "barrier-goal", base);

    let invalid_dir_as_db = directory.path().join("not-a-regular-file.sqlite3");
    std::fs::create_dir(&invalid_dir_as_db).expect("create directory fixture");

    let mut paths = aliased_goal_db_paths(directory.path(), CONTENDERS);
    paths[3] = invalid_dir_as_db;

    let (tx, rx) = std::sync::mpsc::channel();
    let runner = std::thread::spawn(move || {
        let results = run_contenders_from_paths(paths, move |index, contender_store| {
            contender_store.claim(
                OWNER,
                "barrier-goal",
                &format!("worker-{index}"),
                TTL,
                base + TimeDelta::seconds(1),
            )
        });
        tx.send(results).expect("report contender outcomes");
    });

    let results = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("contender open failure must not strand peer threads at the barrier");
    runner.join().expect("join contender runner");

    assert!(
        matches!(
            results[3],
            Err(GoalStoreError::InvalidInput(_) | GoalStoreError::Io(_))
        ),
        "expected open failure on directory fixture, got {:?}",
        results[3]
    );
    let winners = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(winners, 1, "expected exactly one claim winner: {results:?}");
    let expected_rejections = results
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != 3)
        .filter(|(_, result)| {
            matches!(
                result,
                Err(GoalStoreError::LeaseHeld { .. } | GoalStoreError::InvalidStatus { .. })
            )
        })
        .count();
    assert_eq!(
        expected_rejections,
        CONTENDERS - 2,
        "unexpected non-winner errors: {results:?}"
    );
}

#[test]
fn concurrent_claims_and_reclaims_from_separate_aliased_stores_have_one_winner() {
    const CONTENDERS: usize = 12;
    const ROUNDS: i64 = 5;

    let (directory, store) = fixture();
    let base = timestamp(1_700_000_000);

    for round in 0..ROUNDS {
        let goal_id = format!("aliased-contested-{round}");
        let created_at = base + TimeDelta::seconds(round * 200);
        queued_goal(&store, &goal_id, created_at);

        let claim_goal_id = goal_id.clone();
        let claim_at = created_at + TimeDelta::seconds(1);
        let claim_results = run_contenders_from_paths(
            aliased_goal_db_paths(directory.path(), CONTENDERS),
            move |index, contender_store| {
                contender_store.claim(
                    OWNER,
                    &claim_goal_id,
                    &format!("worker-{index}"),
                    TTL,
                    claim_at,
                )
            },
        );
        let claim_winners: Vec<_> = claim_results
            .iter()
            .filter_map(|result| result.as_ref().ok())
            .collect();
        assert_eq!(
            claim_winners.len(),
            1,
            "round {round} claim must have one winner: {claim_results:?}"
        );
        assert_eq!(claim_winners[0].claim_generation, 1);
        for result in &claim_results {
            if let Err(error) = result {
                assert!(
                    matches!(
                        error,
                        GoalStoreError::LeaseHeld { .. } | GoalStoreError::InvalidStatus { .. }
                    ),
                    "round {round} unexpected claim error: {error:?}"
                );
            }
        }

        let reclaim_goal_id = goal_id.clone();
        let reclaim_at = claim_at + TimeDelta::seconds(61);
        let reclaim_results = run_contenders_from_paths(
            aliased_goal_db_paths(directory.path(), CONTENDERS),
            move |index, contender_store| {
                contender_store.reclaim(
                    OWNER,
                    &reclaim_goal_id,
                    &format!("reclaimer-{index}"),
                    TTL,
                    reclaim_at,
                )
            },
        );
        let reclaim_winners: Vec<_> = reclaim_results
            .iter()
            .filter_map(|result| result.as_ref().ok())
            .collect();
        assert_eq!(
            reclaim_winners.len(),
            1,
            "round {round} reclaim must have one winner: {reclaim_results:?}"
        );
        assert_eq!(reclaim_winners[0].claim_generation, 2);
        for result in &reclaim_results {
            if let Err(error) = result {
                assert!(
                    matches!(error, GoalStoreError::LeaseHeld { .. }),
                    "round {round} unexpected reclaim error: {error:?}"
                );
            }
        }

        let ro = SqliteGoalStore::open_readonly(directory.path().join("goals.sqlite3"))
            .expect("open readonly goal store");
        let events = ro.events(OWNER, &goal_id).expect("read events");
        assert_eq!(
            events.iter().map(|event| event.kind).collect::<Vec<_>>(),
            [
                GoalEventKind::Created,
                GoalEventKind::Claimed,
                GoalEventKind::Reclaimed,
            ]
        );
    }
}

#[test]
fn two_child_processes_claiming_the_same_goal_have_one_winner() {
    let (directory, store) = fixture();
    let path = directory.path().join("goals.sqlite3");
    let base = timestamp(1_700_000_000);
    queued_goal(&store, "cross-process-goal", base);

    let exe = std::env::current_exe().expect("resolve test executable");
    let mut first = std::process::Command::new(&exe)
        .args([
            "--exact",
            "claim_lease::goal_claim_child_process_helper",
            "--nocapture",
        ])
        .env(CLAIM_CHILD_MODE_ENV, "claim")
        .env(CLAIM_CHILD_DB_ENV, &path)
        .env(CLAIM_CHILD_WORKER_ENV, "child-a")
        .spawn()
        .expect("spawn first child");
    let mut second = std::process::Command::new(&exe)
        .args([
            "--exact",
            "claim_lease::goal_claim_child_process_helper",
            "--nocapture",
        ])
        .env(CLAIM_CHILD_MODE_ENV, "claim")
        .env(CLAIM_CHILD_DB_ENV, &path)
        .env(CLAIM_CHILD_WORKER_ENV, "child-b")
        .spawn()
        .expect("spawn second child");

    let first_code = first.wait().expect("wait first child").code();
    let second_code = second.wait().expect("wait second child").code();
    let mut codes = [first_code, second_code];
    codes.sort();
    assert_eq!(
        codes,
        [Some(0), Some(42)],
        "expected one cross-process claim winner (0) and one lease-rejected loser (42)"
    );

    let record = store
        .get(OWNER, "cross-process-goal")
        .expect("get goal")
        .expect("goal exists");
    assert_eq!(record.claim_generation, 1);
    assert!(matches!(
        record.claimed_by.as_deref(),
        Some("child-a" | "child-b")
    ));
}

#[test]
fn goal_claim_child_process_helper() {
    let Some(mode) = std::env::var_os(CLAIM_CHILD_MODE_ENV) else {
        return;
    };
    assert_eq!(mode.to_str(), Some("claim"));
    let path = std::path::PathBuf::from(
        std::env::var_os(CLAIM_CHILD_DB_ENV).expect("goal child database path"),
    );
    let worker = std::env::var(CLAIM_CHILD_WORKER_ENV).expect("goal child worker");
    let store = SqliteGoalStore::open(path).expect("open child goal store");
    let at = timestamp(1_700_000_001);
    match store.claim(OWNER, "cross-process-goal", &worker, TTL, at) {
        Ok(_) => {}
        Err(GoalStoreError::LeaseHeld { .. } | GoalStoreError::InvalidStatus { .. }) => {
            std::process::exit(42);
        }
        Err(error) => panic!("unexpected cross-process goal claim error: {error:?}"),
    }
}

#[test]
fn concurrent_writes_across_aliased_paths_serialize_claims_renewals_and_transitions() {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    const WORKERS: usize = 10;
    const ROUNDS: i64 = 4;
    const LEASE_STEPS: usize = 6;
    const TRANSITION_STEPS: usize = 6;

    struct AliasStressState {
        tick: AtomicU64,
        claim_wins: AtomicU64,
        reclaim_wins: AtomicU64,
        renew_ok: AtomicU64,
        progress_ok: AtomicU64,
        pause_ok: AtomicU64,
        resume_ok: AtomicU64,
        done_ok: AtomicU64,
        unexpected_count: AtomicU64,
        unexpected_errors: Mutex<Vec<String>>,
        winning_tenures: Mutex<HashSet<(String, u64)>>,
    }

    fn record_unexpected(
        state: &AliasStressState,
        round: i64,
        worker: usize,
        op: &str,
        alias: &str,
        error: &GoalStoreError,
    ) {
        state.unexpected_count.fetch_add(1, Ordering::SeqCst);
        let mut errors = state
            .unexpected_errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if errors.len() < 64 {
            errors.push(format!(
                "round={round} worker={worker} op={op} alias={alias} kind={} error=\"{error}\" debug={error:?}",
                error.as_str()
            ));
        }
    }

    fn record_unique_tenure(state: &AliasStressState, goal_id: &str, generation: u64) {
        let mut tenures = state
            .winning_tenures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(
            tenures.insert((goal_id.to_string(), generation)),
            "duplicate winning tenure observed for ({goal_id}, generation {generation})"
        );
    }

    let directory = common::private_tempdir();
    let aliases = aliased_write_stress_paths(directory.path(), WORKERS);
    let seed_store = SqliteGoalStore::open(&aliases[0].1).expect("open seed goal.db");
    let base = timestamp(1_700_000_000);

    let state = Arc::new(AliasStressState {
        tick: AtomicU64::new(1),
        claim_wins: AtomicU64::new(0),
        reclaim_wins: AtomicU64::new(0),
        renew_ok: AtomicU64::new(0),
        progress_ok: AtomicU64::new(0),
        pause_ok: AtomicU64::new(0),
        resume_ok: AtomicU64::new(0),
        done_ok: AtomicU64::new(0),
        unexpected_count: AtomicU64::new(0),
        unexpected_errors: Mutex::new(Vec::new()),
        winning_tenures: Mutex::new(HashSet::new()),
    });

    for round in 0..ROUNDS {
        let lease_goal_id = format!("alias-lease-{round}");
        let transition_goal_id = format!("alias-transition-{round}");
        let round_base = base + TimeDelta::seconds(round * 10_000);
        queued_goal(&seed_store, &lease_goal_id, round_base);
        queued_goal(&seed_store, &transition_goal_id, round_base);

        let lease_barrier = Arc::new(Barrier::new(WORKERS));
        let transition_barrier = Arc::new(Barrier::new(WORKERS));
        let finalize_barrier = Arc::new(Barrier::new(WORKERS));

        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(WORKERS);
            for (worker, (alias_label, alias_path)) in aliases.iter().enumerate() {
                let state = Arc::clone(&state);
                let lease_barrier = Arc::clone(&lease_barrier);
                let transition_barrier = Arc::clone(&transition_barrier);
                let finalize_barrier = Arc::clone(&finalize_barrier);
                let alias_label = *alias_label;
                let alias_path = alias_path.clone();
                let lease_goal_id = lease_goal_id.clone();
                let transition_goal_id = transition_goal_id.clone();
                handles.push(scope.spawn(move || {
                    let holder = format!("alias-worker-{worker}");
                    let opened = SqliteGoalStore::open(&alias_path);
                    lease_barrier.wait();
                    let mut store = match opened {
                        Ok(store) => store,
                        Err(error) => {
                            record_unexpected(
                                &state,
                                round,
                                worker,
                                "SqliteGoalStore::open",
                                alias_label,
                                &error,
                            );
                            transition_barrier.wait();
                            finalize_barrier.wait();
                            return;
                        }
                    };

                    // Phase 1: concurrent lease claim / renew / progress / reclaim across aliases.
                    for step in 0..LEASE_STEPS {
                        if step % 3 == 0 {
                            match SqliteGoalStore::open(&alias_path) {
                                Ok(reopened) => store = reopened,
                                Err(error) => record_unexpected(
                                    &state,
                                    round,
                                    worker,
                                    "SqliteGoalStore::reopen_rw",
                                    alias_label,
                                    &error,
                                ),
                            }
                        }
                        let tick = state.tick.fetch_add(1, Ordering::SeqCst);
                        let now =
                            round_base + TimeDelta::seconds(i64::try_from(tick).unwrap_or(1) * 40);
                        match store.claim(OWNER, &lease_goal_id, &holder, TTL, now) {
                            Ok(claimed) => {
                                state.claim_wins.fetch_add(1, Ordering::SeqCst);
                                record_unique_tenure(&state, &claimed.id, claimed.claim_generation);
                                match store.renew_lease(
                                    OWNER,
                                    &lease_goal_id,
                                    &holder,
                                    TTL,
                                    now + TimeDelta::seconds(5),
                                ) {
                                    Ok(renewed) => {
                                        assert_eq!(
                                            renewed.claim_generation, claimed.claim_generation,
                                            "renew_lease must not change claim_generation"
                                        );
                                        state.renew_ok.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Err(error) if is_expected_renew_error(&error, false) => {}
                                    Err(error) => record_unexpected(
                                        &state,
                                        round,
                                        worker,
                                        "renew_lease(after_claim)",
                                        alias_label,
                                        &error,
                                    ),
                                }
                            }
                            Err(error) if is_expected_claim_error(&error) => {}
                            Err(error) => record_unexpected(
                                &state,
                                round,
                                worker,
                                "claim(lease_goal)",
                                alias_label,
                                &error,
                            ),
                        }

                        match store.reclaim(OWNER, &lease_goal_id, &holder, TTL, now) {
                            Ok(reclaimed) => {
                                state.reclaim_wins.fetch_add(1, Ordering::SeqCst);
                                record_unique_tenure(
                                    &state,
                                    &reclaimed.id,
                                    reclaimed.claim_generation,
                                );
                                match store.renew_lease(
                                    OWNER,
                                    &lease_goal_id,
                                    &holder,
                                    TTL,
                                    now + TimeDelta::seconds(5),
                                ) {
                                    Ok(renewed) => {
                                        assert_eq!(
                                            renewed.claim_generation, reclaimed.claim_generation,
                                            "renew_lease must preserve fencing generation"
                                        );
                                        state.renew_ok.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Err(error) if is_expected_renew_error(&error, false) => {}
                                    Err(error) => record_unexpected(
                                        &state,
                                        round,
                                        worker,
                                        "renew_lease(after_reclaim)",
                                        alias_label,
                                        &error,
                                    ),
                                }
                                match store.progress(
                                    OWNER,
                                    &lease_goal_id,
                                    Some(&holder),
                                    "alias-stress",
                                    "holder progress across alias",
                                    now + TimeDelta::seconds(6),
                                ) {
                                    Ok(_) => {
                                        state.progress_ok.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Err(GoalStoreError::LeaseHeld { .. }) => {}
                                    Err(error) => record_unexpected(
                                        &state,
                                        round,
                                        worker,
                                        "progress(lease_goal)",
                                        alias_label,
                                        &error,
                                    ),
                                }
                            }
                            Err(error) if is_expected_reclaim_error(&error) => {}
                            Err(error) => record_unexpected(
                                &state,
                                round,
                                worker,
                                "reclaim(lease_goal)",
                                alias_label,
                                &error,
                            ),
                        }
                    }

                    // Phase 2: concurrent lifecycle transitions (claim / renew / progress / pause / resume) across aliases.
                    transition_barrier.wait();
                    for step in 0..TRANSITION_STEPS {
                        let tick = state.tick.fetch_add(1, Ordering::SeqCst);
                        let now =
                            round_base + TimeDelta::seconds(i64::try_from(tick).unwrap_or(1) * 10);
                        match store.claim(OWNER, &transition_goal_id, &holder, TTL, now) {
                            Ok(claimed) => {
                                state.claim_wins.fetch_add(1, Ordering::SeqCst);
                                record_unique_tenure(&state, &claimed.id, claimed.claim_generation);
                                if let Err(error) = store.renew_lease(
                                    OWNER,
                                    &transition_goal_id,
                                    &holder,
                                    TTL,
                                    now + TimeDelta::seconds(2),
                                ) {
                                    if !is_expected_renew_error(&error, true) {
                                        record_unexpected(
                                            &state,
                                            round,
                                            worker,
                                            "renew_lease(transition_goal)",
                                            alias_label,
                                            &error,
                                        );
                                    }
                                } else {
                                    state.renew_ok.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                            Err(error) if is_expected_claim_error(&error) => {}
                            Err(error) => record_unexpected(
                                &state,
                                round,
                                worker,
                                "claim(transition_goal)",
                                alias_label,
                                &error,
                            ),
                        }

                        match store.progress(
                            OWNER,
                            &transition_goal_id,
                            Some(&holder),
                            "transition",
                            "aliased transition progress",
                            now + TimeDelta::seconds(3),
                        ) {
                            Ok(_) => {
                                state.progress_ok.fetch_add(1, Ordering::SeqCst);
                            }
                            Err(error) if is_expected_transition_error(&error) => {}
                            Err(error) => record_unexpected(
                                &state,
                                round,
                                worker,
                                "progress(transition_goal)",
                                alias_label,
                                &error,
                            ),
                        }

                        if (worker + step) % 2 == 0 {
                            match store.pause(
                                OWNER,
                                &transition_goal_id,
                                Some(&holder),
                                Some("aliased pause"),
                                now + TimeDelta::seconds(4),
                            ) {
                                Ok(paused) => {
                                    assert_eq!(paused.status, GoalStatus::Paused);
                                    assert_eq!(paused.claimed_by, None);
                                    state.pause_ok.fetch_add(1, Ordering::SeqCst);
                                }
                                Err(error) if is_expected_transition_error(&error) => {}
                                Err(error) => record_unexpected(
                                    &state,
                                    round,
                                    worker,
                                    "pause(transition_goal)",
                                    alias_label,
                                    &error,
                                ),
                            }
                        } else {
                            match store.resume(
                                OWNER,
                                &transition_goal_id,
                                None,
                                now + TimeDelta::seconds(5),
                            ) {
                                Ok(resumed) => {
                                    assert_eq!(resumed.status, GoalStatus::InProgress);
                                    assert_eq!(resumed.claimed_by, None);
                                    state.resume_ok.fetch_add(1, Ordering::SeqCst);
                                }
                                Err(error) if is_expected_resume_error(&error) => {}
                                Err(error) => record_unexpected(
                                    &state,
                                    round,
                                    worker,
                                    "resume(transition_goal)",
                                    alias_label,
                                    &error,
                                ),
                            }
                        }
                    }

                    // Phase 3: settle the transition goal via concurrent aliased writes.
                    finalize_barrier.wait();
                    let final_tick = state.tick.fetch_add(1, Ordering::SeqCst);
                    let settle_at = round_base
                        + TimeDelta::seconds(i64::try_from(final_tick).unwrap_or(1) * 80);
                    let _ = store
                        .resume(OWNER, &transition_goal_id, None, settle_at)
                        .map_err(|error| {
                            if !is_expected_resume_error(&error) {
                                record_unexpected(
                                    &state,
                                    round,
                                    worker,
                                    "resume(finalize)",
                                    alias_label,
                                    &error,
                                );
                            }
                        });
                    match store.done(
                        OWNER,
                        &transition_goal_id,
                        Some(&holder),
                        Some("settled via alias"),
                        None,
                        settle_at + TimeDelta::seconds(1),
                    ) {
                        Ok(completed) => {
                            assert_eq!(completed.status, GoalStatus::Completed);
                            assert_eq!(completed.claimed_by, None);
                            state.done_ok.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(error) if is_expected_transition_error(&error) => {}
                        Err(error) => record_unexpected(
                            &state,
                            round,
                            worker,
                            "done(finalize)",
                            alias_label,
                            &error,
                        ),
                    }
                }));
            }
            for handle in handles {
                handle.join().expect("aliased write stress worker panicked");
            }
        });

        // Verify durable state and event log integrity through an aliased readonly handle.
        let (_, ro_alias_path) = &aliases[usize::try_from(round).unwrap_or(0) % aliases.len()];
        let ro =
            SqliteGoalStore::open_readonly(ro_alias_path).expect("open readonly via path alias");

        let lease_record = ro
            .get(OWNER, &lease_goal_id)
            .expect("read lease goal via alias")
            .expect("lease goal exists");
        assert_eq!(lease_record.status, GoalStatus::InProgress);
        assert!(
            lease_record.claim_generation >= 1,
            "round {round} lease goal must have at least one winning claim"
        );
        let lease_events = ro
            .events(OWNER, &lease_goal_id)
            .expect("read lease goal events via alias");
        assert_eq!(
            lease_events
                .iter()
                .map(|event| event.revision)
                .collect::<Vec<_>>(),
            (0..u64::try_from(lease_events.len()).expect("len fits u64")).collect::<Vec<_>>(),
            "round {round} lease goal event revisions must remain strictly contiguous"
        );

        let transition_record = ro
            .get(OWNER, &transition_goal_id)
            .expect("read transition goal via alias")
            .expect("transition goal exists");
        assert_eq!(
            transition_record.status,
            GoalStatus::Completed,
            "round {round} transition goal must settle to Completed"
        );
        assert_eq!(transition_record.claimed_by, None);
        let transition_events = ro
            .events(OWNER, &transition_goal_id)
            .expect("read transition goal events via alias");
        assert_eq!(
            transition_events
                .iter()
                .map(|event| event.revision)
                .collect::<Vec<_>>(),
            (0..u64::try_from(transition_events.len()).expect("len fits u64")).collect::<Vec<_>>(),
            "round {round} transition goal event revisions must remain strictly contiguous"
        );
        assert_eq!(
            transition_events
                .iter()
                .filter(|event| event.kind == GoalEventKind::Completed)
                .count(),
            1,
            "round {round} transition goal must have exactly one Completed event"
        );
    }

    let unexpected_count = state.unexpected_count.load(Ordering::SeqCst);
    let unexpected = state
        .unexpected_errors
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(
        unexpected_count == 0 && unexpected.is_empty(),
        "aliased write stress observed {unexpected_count} unexpected error(s):\n{}",
        unexpected.join("\n")
    );
    assert!(
        state.claim_wins.load(Ordering::SeqCst) >= u64::try_from(ROUNDS * 2).expect("rounds u64"),
        "expected at least one claim win per goal across rounds"
    );
    assert!(
        state.reclaim_wins.load(Ordering::SeqCst) > 0,
        "expected concurrent aliased reclaims to succeed"
    );
    assert!(
        state.renew_ok.load(Ordering::SeqCst) > 0,
        "expected concurrent aliased lease renewals to succeed"
    );
    assert!(
        state.progress_ok.load(Ordering::SeqCst) > 0,
        "expected concurrent aliased progress writes to succeed"
    );
    assert!(
        state.pause_ok.load(Ordering::SeqCst) > 0,
        "expected concurrent aliased pause transitions to succeed"
    );
    assert_eq!(
        state.done_ok.load(Ordering::SeqCst),
        u64::try_from(ROUNDS).expect("rounds u64"),
        "expected exactly one aliased completion win per round"
    );
}

mod hammer_harness {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use vyane_goal::GoalStoreError;

    pub(super) struct WorkerProbe {
        pub(super) alias: &'static str,
        pub(super) last_start_ms: AtomicU64,
        pub(super) in_op: AtomicBool,
        pub(super) op: Mutex<&'static str>,
    }

    impl WorkerProbe {
        pub(super) fn new(alias: &'static str) -> Arc<Self> {
            Arc::new(Self {
                alias,
                last_start_ms: AtomicU64::new(0),
                in_op: AtomicBool::new(false),
                op: Mutex::new("idle"),
            })
        }
    }

    pub(super) struct HammerShared {
        pub(super) stop: AtomicBool,
        pub(super) stalled: AtomicBool,
        pub(super) in_flight: AtomicUsize,
        pub(super) max_in_flight: AtomicUsize,
        pub(super) completed: AtomicU64,
        pub(super) seq: AtomicU64,
        pub(super) lease_tick: AtomicU64,
        pub(super) origin: Instant,
        pub(super) stall_ms: u64,
        pub(super) unexpected_error_count: AtomicU64,
        pub(super) unexpected_errors: Mutex<Vec<String>>,
        pub(super) winning_tenures: Mutex<HashSet<(String, u64)>>,
    }

    impl HammerShared {
        pub(super) fn new(stall_ms: u64) -> Arc<Self> {
            Arc::new(Self {
                stop: AtomicBool::new(false),
                stalled: AtomicBool::new(false),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                completed: AtomicU64::new(0),
                seq: AtomicU64::new(0),
                lease_tick: AtomicU64::new(1),
                origin: Instant::now(),
                stall_ms,
                unexpected_error_count: AtomicU64::new(0),
                unexpected_errors: Mutex::new(Vec::new()),
                winning_tenures: Mutex::new(HashSet::new()),
            })
        }
    }

    pub(super) fn elapsed_ms(origin: Instant) -> u64 {
        u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(super) fn record_error(
        shared: &HammerShared,
        worker: usize,
        op: &str,
        alias: &str,
        error: &GoalStoreError,
    ) {
        shared.unexpected_error_count.fetch_add(1, Ordering::SeqCst);
        let mut errors = shared
            .unexpected_errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if errors.len() < 64 {
            errors.push(format!(
                "worker={worker} op={op} alias={alias} kind={} error=\"{error}\" debug={error:?}",
                error.as_str()
            ));
        }
    }

    pub(super) fn snapshot_unexpected_errors(shared: &HammerShared) -> Vec<String> {
        shared
            .unexpected_errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn format_hammer_diagnostics(
        shared: &HammerShared,
        probes: &[Arc<WorkerProbe>],
        recorded_errors: &[String],
    ) -> String {
        let now = elapsed_ms(shared.origin);
        let completed = shared.completed.load(Ordering::SeqCst);
        let in_flight = shared.in_flight.load(Ordering::SeqCst);
        let max_in_flight = shared.max_in_flight.load(Ordering::SeqCst);
        let unexpected_total = shared.unexpected_error_count.load(Ordering::SeqCst);
        let mut lines = vec![format!(
            "elapsed_ms={now} completed={completed} in_flight={in_flight} max_in_flight={max_in_flight} unexpected_errors={unexpected_total}"
        )];
        for (index, probe) in probes.iter().enumerate() {
            let start = probe.last_start_ms.load(Ordering::SeqCst);
            let in_op = probe.in_op.load(Ordering::SeqCst);
            let op = *probe
                .op
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            lines.push(format!(
                "  worker={index} alias={} in_op={in_op} op={op} op_elapsed_ms={}",
                probe.alias,
                now.saturating_sub(start)
            ));
        }
        if !recorded_errors.is_empty() {
            lines.push(format!(
                "  recorded_unexpected_errors ({} shown of {unexpected_total}):",
                recorded_errors.len()
            ));
            for entry in recorded_errors {
                lines.push(format!("    {entry}"));
            }
        }
        lines.join("\n")
    }

    pub(super) fn check_hammer_unexpected_errors(
        shared: &HammerShared,
        probes: &[Arc<WorkerProbe>],
    ) -> Result<(), String> {
        let unexpected_count = shared.unexpected_error_count.load(Ordering::SeqCst);
        let recorded_errors = snapshot_unexpected_errors(shared);
        if unexpected_count == 0 && recorded_errors.is_empty() {
            return Ok(());
        }
        Err(format!(
            "hammer observed {unexpected_count} unexpected store/SQLite error(s):\n{}",
            format_hammer_diagnostics(shared, probes, &recorded_errors)
        ))
    }

    pub(super) fn record_tenure(shared: &HammerShared, goal_id: &str, generation: u64) {
        let mut tenures = shared
            .winning_tenures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let inserted = tenures.insert((goal_id.to_string(), generation));
        assert!(
            inserted,
            "duplicate winning tenure observed for ({goal_id}, generation {generation})"
        );
    }

    pub(super) fn run_hammer_op(
        shared: &HammerShared,
        probe: &WorkerProbe,
        name: &'static str,
        body: impl FnOnce(),
    ) {
        if shared.stalled.load(Ordering::SeqCst) {
            return;
        }
        probe
            .last_start_ms
            .store(elapsed_ms(shared.origin), Ordering::SeqCst);
        *probe
            .op
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = name;
        probe.in_op.store(true, Ordering::SeqCst);
        let in_flight = shared.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        shared.max_in_flight.fetch_max(in_flight, Ordering::SeqCst);
        body();
        shared.in_flight.fetch_sub(1, Ordering::SeqCst);
        probe.in_op.store(false, Ordering::SeqCst);
        shared.completed.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn hammer_diagnostics_report_non_empty_unexpected_errors_without_deadlock() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let shared = hammer_harness::HammerShared::new(1_000);
    let probes = vec![
        hammer_harness::WorkerProbe::new("canonical"),
        hammer_harness::WorkerProbe::new("dot-slash"),
    ];

    assert_eq!(
        hammer_harness::check_hammer_unexpected_errors(&shared, &probes),
        Ok(())
    );

    *probes[1]
        .op
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = "contender.claim";
    probes[1].in_op.store(true, Ordering::SeqCst);
    hammer_harness::record_error(
        &shared,
        1,
        "contender.claim",
        "dot-slash",
        &GoalStoreError::CorruptData("simulated unexpected store failure".to_string()),
    );

    let (tx, rx) = std::sync::mpsc::channel();
    let shared_for_thread = Arc::clone(&shared);
    let probes_for_thread = probes.clone();
    std::thread::spawn(move || {
        let report =
            hammer_harness::check_hammer_unexpected_errors(&shared_for_thread, &probes_for_thread);
        let _ = tx.send(report);
    });

    let report = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("hammer error diagnostics deadlocked with non-empty unexpected_errors")
        .expect_err("expected non-empty unexpected_errors to return diagnostic error");

    assert!(
        report.contains("hammer observed 1 unexpected store/SQLite error(s):"),
        "missing error count header:\n{report}"
    );
    assert!(
        report.contains("unexpected_errors=1"),
        "missing summary unexpected_errors metric:\n{report}"
    );
    assert!(
        report.contains("worker=1 alias=dot-slash in_op=true op=contender.claim"),
        "missing worker probe line:\n{report}"
    );
    assert!(
        report.contains("recorded_unexpected_errors (1 shown of 1):"),
        "missing recorded error section:\n{report}"
    );
    assert!(
        report.contains("worker=1 op=contender.claim alias=dot-slash kind=corrupt_data"),
        "missing recorded error metadata:\n{report}"
    );
    assert!(
        report.contains("simulated unexpected store failure"),
        "missing recorded error message:\n{report}"
    );
}

#[test]
fn same_process_multi_instance_open_close_and_lease_claim_hammer() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use hammer_harness::{
        HammerShared, WorkerProbe, check_hammer_unexpected_errors, elapsed_ms,
        format_hammer_diagnostics, record_error, record_tenure, run_hammer_op,
        snapshot_unexpected_errors,
    };

    const HAMMER_QUEUE_OWNER: &str = "hammer-queue-owner";

    let threads = std::env::var("VYANE_STORE_HAMMER_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(8)
        .clamp(4, 16);
    let duration_ms = std::env::var("VYANE_STORE_HAMMER_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1_200);
    let stall_ms = std::env::var("VYANE_STORE_HAMMER_STALL_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(20_000);

    let (directory, store) = fixture();
    let base = timestamp(1_700_000_000);
    queued_goal(&store, "shared-lease-goal", base);

    let aliased_paths = aliased_goal_db_paths_labeled(directory.path(), threads);
    let shared = HammerShared::new(stall_ms);
    let probes: Vec<Arc<WorkerProbe>> = aliased_paths
        .iter()
        .map(|(alias, _)| WorkerProbe::new(alias))
        .collect();

    let mut joins = Vec::with_capacity(threads);
    for (worker, probe) in probes.iter().enumerate() {
        let (alias, path) = aliased_paths[worker].clone();
        let shared = Arc::clone(&shared);
        let probe = Arc::clone(probe);
        joins.push(std::thread::spawn(move || {
            let holder = format!("hammer-worker-{worker}");
            let mut local_store = match SqliteGoalStore::open(&path) {
                Ok(opened) => Some(opened),
                Err(error) => {
                    record_error(
                        &shared,
                        worker,
                        "SqliteGoalStore::open(init)",
                        alias,
                        &error,
                    );
                    None
                }
            };
            let mut iteration = 0_u64;
            while !shared.stop.load(Ordering::SeqCst) && !shared.stalled.load(Ordering::SeqCst) {
                iteration = iteration.wrapping_add(1);
                match worker % 4 {
                    0 => run_hammer_op(&shared, &probe, "reopen_rw_and_read", || {
                        match SqliteGoalStore::open(&path) {
                            Ok(reopened) => {
                                if let Err(error) = reopened.get(OWNER, "shared-lease-goal") {
                                    record_error(&shared, worker, "reopen.get", alias, &error);
                                }
                                if let Err(error) = reopened.next_queued(HAMMER_QUEUE_OWNER) {
                                    record_error(
                                        &shared,
                                        worker,
                                        "reopen.next_queued",
                                        alias,
                                        &error,
                                    );
                                }
                            }
                            Err(error) => record_error(
                                &shared,
                                worker,
                                "SqliteGoalStore::open",
                                alias,
                                &error,
                            ),
                        }
                    }),
                    1 => run_hammer_op(&shared, &probe, "reopen_ro_and_inspect", || {
                        match SqliteGoalStore::open_readonly(&path) {
                            Ok(readonly) => {
                                if let Err(error) = readonly.get(OWNER, "shared-lease-goal") {
                                    record_error(&shared, worker, "readonly.get", alias, &error);
                                }
                                if let Err(error) = readonly.events(OWNER, "shared-lease-goal") {
                                    record_error(&shared, worker, "readonly.events", alias, &error);
                                }
                            }
                            Err(error) => {
                                record_error(
                                    &shared,
                                    worker,
                                    "SqliteGoalStore::open_readonly",
                                    alias,
                                    &error,
                                );
                            }
                        }
                    }),
                    2 => run_hammer_op(&shared, &probe, "create_claim_next_complete", || {
                        if iteration.is_multiple_of(4) || local_store.is_none() {
                            match SqliteGoalStore::open(&path) {
                                Ok(reopened) => local_store = Some(reopened),
                                Err(error) => {
                                    record_error(
                                        &shared,
                                        worker,
                                        "writer.reopen_rw",
                                        alias,
                                        &error,
                                    );
                                    return;
                                }
                            }
                        }
                        let Some(writer_store) = local_store.as_ref() else {
                            return;
                        };
                        let seq = shared.seq.fetch_add(1, Ordering::SeqCst);
                        let id = format!("queue-item-{seq}");
                        let at =
                            base + TimeDelta::seconds(i64::try_from(seq % 10_000).unwrap_or(0));
                        let mut goal = NewGoal::new(format!("Queue {id}"), at);
                        goal.id = Some(id);
                        if let Err(error) = writer_store.create(HAMMER_QUEUE_OWNER, goal) {
                            record_error(&shared, worker, "writer.create", alias, &error);
                            return;
                        }
                        match writer_store.claim_next(
                            HAMMER_QUEUE_OWNER,
                            &holder,
                            TTL,
                            at + TimeDelta::seconds(1),
                        ) {
                            Ok(Some(claimed)) => {
                                record_tenure(&shared, &claimed.id, claimed.claim_generation);
                                if let Err(error) = writer_store.done(
                                    HAMMER_QUEUE_OWNER,
                                    &claimed.id,
                                    Some(&holder),
                                    Some("settled"),
                                    None,
                                    at + TimeDelta::seconds(2),
                                ) {
                                    record_error(&shared, worker, "writer.done", alias, &error);
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                record_error(&shared, worker, "writer.claim_next", alias, &error);
                            }
                        }
                    }),
                    _ => run_hammer_op(&shared, &probe, "contend_shared_lease", || {
                        if iteration.is_multiple_of(4) || local_store.is_none() {
                            match SqliteGoalStore::open(&path) {
                                Ok(reopened) => local_store = Some(reopened),
                                Err(error) => {
                                    record_error(
                                        &shared,
                                        worker,
                                        "contender.reopen_rw",
                                        alias,
                                        &error,
                                    );
                                    return;
                                }
                            }
                        }
                        let Some(contender_store) = local_store.as_ref() else {
                            return;
                        };
                        let tick = shared.lease_tick.fetch_add(1, Ordering::SeqCst);
                        let offset = i64::try_from(tick).unwrap_or(1) * 35;
                        let now = base + TimeDelta::seconds(offset);
                        match contender_store.claim(OWNER, "shared-lease-goal", &holder, TTL, now) {
                            Ok(claimed) => {
                                record_tenure(&shared, &claimed.id, claimed.claim_generation);
                            }
                            Err(error) if is_expected_claim_error(&error) => {}
                            Err(error) => {
                                record_error(&shared, worker, "contender.claim", alias, &error);
                            }
                        }
                        match contender_store.reclaim(OWNER, "shared-lease-goal", &holder, TTL, now)
                        {
                            Ok(reclaimed) => {
                                record_tenure(&shared, &reclaimed.id, reclaimed.claim_generation);
                                if let Err(error) = contender_store.renew_lease(
                                    OWNER,
                                    "shared-lease-goal",
                                    &holder,
                                    TTL,
                                    now + TimeDelta::seconds(5),
                                ) && !is_expected_renew_error(&error, false)
                                {
                                    record_error(
                                        &shared,
                                        worker,
                                        "contender.renew_lease",
                                        alias,
                                        &error,
                                    );
                                }
                                if let Err(error) = contender_store.progress(
                                    OWNER,
                                    "shared-lease-goal",
                                    Some(&holder),
                                    "hammer",
                                    "aliased holder progress",
                                    now + TimeDelta::seconds(6),
                                ) && !matches!(error, GoalStoreError::LeaseHeld { .. })
                                {
                                    record_error(
                                        &shared,
                                        worker,
                                        "contender.progress",
                                        alias,
                                        &error,
                                    );
                                }
                            }
                            Err(error) if is_expected_reclaim_error(&error) => {}
                            Err(error) => {
                                record_error(&shared, worker, "contender.reclaim", alias, &error);
                            }
                        }
                    }),
                }
            }
        }));
    }

    let deadline = Instant::now() + Duration::from_millis(duration_ms);
    while Instant::now() < deadline {
        let now = elapsed_ms(shared.origin);
        for (index, probe) in probes.iter().enumerate() {
            let start = probe.last_start_ms.load(Ordering::SeqCst);
            if probe.in_op.load(Ordering::SeqCst) && now.saturating_sub(start) >= shared.stall_ms {
                shared.stalled.store(true, Ordering::SeqCst);
                shared.stop.store(true, Ordering::SeqCst);
                let op = *probe
                    .op
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let recorded_errors = snapshot_unexpected_errors(&shared);
                let diagnostics = format_hammer_diagnostics(&shared, &probes, &recorded_errors);
                panic!(
                    "worker {index} (alias={}) stalled in `{op}` for {}ms (budget {}ms)\n{diagnostics}",
                    probe.alias,
                    now.saturating_sub(start),
                    shared.stall_ms
                );
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    shared.stop.store(true, Ordering::SeqCst);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for join in joins {
            join.join().expect("hammer worker panicked");
        }
        let _ = tx.send(());
    });
    if rx.recv_timeout(Duration::from_millis(stall_ms)).is_err() {
        let recorded_errors = snapshot_unexpected_errors(&shared);
        let diagnostics = format_hammer_diagnostics(&shared, &probes, &recorded_errors);
        panic!("same-process goal-store workers stalled past shutdown budget\n{diagnostics}");
    }

    if let Err(report) = check_hammer_unexpected_errors(&shared, &probes) {
        panic!("{report}");
    }
    let completed = shared.completed.load(Ordering::SeqCst);
    let max_in_flight = shared.max_in_flight.load(Ordering::SeqCst);
    assert!(completed > 0, "hammer completed no operations");
    assert!(
        max_in_flight >= 2,
        "hammer never overlapped store operations (max_in_flight={max_in_flight})"
    );
}
