//! Public contract for the bounded collaboration session.

#![allow(clippy::unwrap_used)]

use vyane_core::{ModelId, Protocol, ProviderId, Target};
use vyane_kernel::{
    COLLABORATION_MAX_PARTICIPANTS_CAP, COLLABORATION_MAX_ROUNDS_CAP, CollaborationError,
    CollaborationLimits, CollaborationPattern, CollaborationSession, CollaborationStatus,
    DEFAULT_COLLABORATION_MAX_PARTICIPANTS, DEFAULT_COLLABORATION_MAX_ROUNDS, RoundOutcome,
    RoundRecord,
};

use CollaborationPattern::{Consensus as ConsensusPattern, Debate, Review};
use RoundOutcome::{Consensus, Continue, Stopped};

fn fake(name: &str) -> Target {
    Target {
        provider: ProviderId::new("fake"),
        protocol: Protocol::OpenaiChat,
        harness: None,
        model: ModelId::new(name),
    }
}

fn pair() -> Vec<Target> {
    vec![fake("a"), fake("b")]
}

fn limits(max_rounds: u32, max_participants: usize) -> CollaborationLimits {
    CollaborationLimits {
        max_rounds,
        max_participants,
    }
}

fn record(round: u32, name: &str, outcome: RoundOutcome) -> RoundRecord {
    RoundRecord::new(round, fake(name), outcome)
}

fn session(pattern: CollaborationPattern, max_rounds: u32) -> CollaborationSession {
    CollaborationSession::new(pattern, pair(), limits(max_rounds, 4)).unwrap()
}

// ---- closed enums -----------------------------------------------------------

#[test]
fn pattern_tokens_round_trip_and_reject_unknown() {
    for (pattern, token) in [
        (Review, "review"),
        (ConsensusPattern, "consensus"),
        (Debate, "debate"),
    ] {
        assert_eq!(pattern.as_str(), token);
        assert_eq!(pattern.to_string(), token);
        let json = serde_json::to_string(&pattern).unwrap();
        assert_eq!(json, format!("\"{token}\""));
        assert_eq!(
            serde_json::from_str::<CollaborationPattern>(&json).unwrap(),
            pattern
        );
    }
    for bad in ["\"vote\"", "\"Review\"", "\"\"", "1"] {
        assert!(serde_json::from_str::<CollaborationPattern>(bad).is_err());
    }
    assert_eq!(Review.min_participants(), 1);
    assert_eq!(ConsensusPattern.min_participants(), 2);
    assert_eq!(Debate.min_participants(), 2);
}

#[test]
fn status_tokens_round_trip_reject_unknown_and_classify_terminal() {
    for (status, token, terminal) in [
        (CollaborationStatus::InProgress, "in_progress", false),
        (CollaborationStatus::Converged, "converged", true),
        (CollaborationStatus::Stopped, "stopped", true),
        (
            CollaborationStatus::MaxRoundsReached,
            "max_rounds_reached",
            true,
        ),
    ] {
        assert_eq!(status.as_str(), token);
        assert_eq!(status.to_string(), token);
        assert_eq!(status.is_terminal(), terminal);
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, format!("\"{token}\""));
        assert_eq!(
            serde_json::from_str::<CollaborationStatus>(&json).unwrap(),
            status
        );
    }
    for bad in ["\"done\"", "\"InProgress\"", "\"timeout\""] {
        assert!(serde_json::from_str::<CollaborationStatus>(bad).is_err());
    }
}

// ---- limits -----------------------------------------------------------------

#[test]
fn limits_default_and_serde_contract() {
    let default = CollaborationLimits::default();
    assert_eq!(default.max_rounds, DEFAULT_COLLABORATION_MAX_ROUNDS);
    assert_eq!(default.max_rounds, 4);
    assert_eq!(
        default.max_participants,
        DEFAULT_COLLABORATION_MAX_PARTICIPANTS
    );
    assert_eq!(default.max_participants, 4);
    assert!(default.validate().is_ok());

    let empty: CollaborationLimits = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, default);
    let partial: CollaborationLimits = serde_json::from_str(r#"{"max_rounds":2}"#).unwrap();
    assert_eq!(partial, limits(2, 4));
    let full = limits(16, 16);
    let back: CollaborationLimits =
        serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
    assert_eq!(back, full);

    assert!(
        serde_json::from_str::<CollaborationLimits>(r#"{"max_rounds":2,"endpoint":"x"}"#).is_err()
    );
    assert!(serde_json::from_str::<CollaborationLimits>(r#"{"max_round":2}"#).is_err());
}

#[test]
fn limits_validate_rejects_zero_and_over_cap() {
    assert_eq!(COLLABORATION_MAX_ROUNDS_CAP, 16);
    assert_eq!(COLLABORATION_MAX_PARTICIPANTS_CAP, 16);
    assert!(limits(1, 1).validate().is_ok());
    assert!(limits(16, 16).validate().is_ok());
    assert_eq!(
        limits(0, 4).validate(),
        Err(CollaborationError::InvalidMaxRounds { value: 0 })
    );
    assert_eq!(
        limits(17, 4).validate(),
        Err(CollaborationError::InvalidMaxRounds { value: 17 })
    );
    assert_eq!(
        limits(4, 0).validate(),
        Err(CollaborationError::InvalidMaxParticipants { value: 0 })
    );
    assert_eq!(
        limits(4, 17).validate(),
        Err(CollaborationError::InvalidMaxParticipants { value: 17 })
    );
    // Invalid limits also block construction.
    assert_eq!(
        CollaborationSession::new(Review, vec![fake("a")], limits(0, 4)),
        Err(CollaborationError::InvalidMaxRounds { value: 0 })
    );
    assert_eq!(
        CollaborationSession::new(Review, vec![fake("a")], limits(4, 17)),
        Err(CollaborationError::InvalidMaxParticipants { value: 17 })
    );
}

// ---- construction -----------------------------------------------------------

#[test]
fn new_exposes_initial_state() {
    let s = CollaborationSession::new(Debate, pair(), limits(3, 4)).unwrap();
    assert_eq!(s.pattern(), Debate);
    assert_eq!(s.participants(), pair().as_slice());
    assert_eq!(s.limits(), limits(3, 4));
    assert!(s.rounds().is_empty());
    assert_eq!(s.status(), CollaborationStatus::InProgress);
    assert_eq!(s.current_round(), 1);
}

#[test]
fn new_enforces_participant_rules() {
    assert_eq!(
        CollaborationSession::new(Review, Vec::new(), CollaborationLimits::default()),
        Err(CollaborationError::TooFewParticipants {
            pattern: Review,
            count: 0,
            min: 1
        })
    );
    assert!(
        CollaborationSession::new(Review, vec![fake("a")], CollaborationLimits::default()).is_ok()
    );
    for pattern in [ConsensusPattern, Debate] {
        assert_eq!(
            CollaborationSession::new(pattern, vec![fake("a")], CollaborationLimits::default()),
            Err(CollaborationError::TooFewParticipants {
                pattern,
                count: 1,
                min: 2
            })
        );
    }
    let three = vec![fake("a"), fake("b"), fake("c")];
    assert_eq!(
        CollaborationSession::new(ConsensusPattern, three, limits(4, 2)),
        Err(CollaborationError::TooManyParticipants { count: 3, max: 2 })
    );
    assert_eq!(
        CollaborationSession::new(
            Review,
            vec![fake("a"), fake("b"), fake("a")],
            CollaborationLimits::default()
        ),
        Err(CollaborationError::DuplicateParticipant { index: 2 })
    );
    // Same model under a different provider is a different participant.
    let mut other = fake("a");
    other.provider = ProviderId::new("fake-two");
    assert!(
        CollaborationSession::new(
            Debate,
            vec![fake("a"), other],
            CollaborationLimits::default()
        )
        .is_ok()
    );
}

// ---- review -----------------------------------------------------------------

#[test]
fn review_converges_on_first_approval() {
    let mut s = session(Review, 4);
    assert_eq!(
        s.record_round(record(1, "a", Continue)).unwrap(),
        CollaborationStatus::InProgress
    );
    assert_eq!(
        s.record_round(record(1, "b", Continue)).unwrap(),
        CollaborationStatus::InProgress
    );
    assert_eq!(s.current_round(), 2);
    assert_eq!(
        s.record_round(record(2, "b", Consensus)).unwrap(),
        CollaborationStatus::Converged
    );
    assert_eq!(s.status(), CollaborationStatus::Converged);
    assert_eq!(s.current_round(), 2);
    assert_eq!(s.rounds().len(), 3);
}

#[test]
fn review_single_reviewer_reaches_max_rounds() {
    let mut s = CollaborationSession::new(Review, vec![fake("a")], limits(2, 1)).unwrap();
    assert_eq!(
        s.record_round(record(1, "a", Continue)).unwrap(),
        CollaborationStatus::InProgress
    );
    assert_eq!(
        s.record_round(record(2, "a", Continue)).unwrap(),
        CollaborationStatus::MaxRoundsReached
    );
    assert_eq!(s.current_round(), 2);
    assert_eq!(
        s.record_round(record(3, "a", Consensus)),
        Err(CollaborationError::AlreadyTerminated {
            status: CollaborationStatus::MaxRoundsReached
        })
    );
}

#[test]
fn review_stop_halts_immediately() {
    let mut s = session(Review, 4);
    assert_eq!(
        s.record_round(record(1, "a", Stopped)).unwrap(),
        CollaborationStatus::Stopped
    );
    assert_eq!(s.rounds().len(), 1);
}

// ---- consensus --------------------------------------------------------------

#[test]
fn consensus_needs_every_participant_in_the_same_round() {
    let mut s = session(ConsensusPattern, 4);
    // Round 1: one agrees, one does not.
    assert_eq!(
        s.record_round(record(1, "a", Consensus)).unwrap(),
        CollaborationStatus::InProgress
    );
    assert_eq!(s.current_round(), 1);
    assert_eq!(
        s.record_round(record(1, "b", Continue)).unwrap(),
        CollaborationStatus::InProgress
    );
    assert_eq!(s.current_round(), 2);
    // Round 2: both agree, recorded in reverse order.
    assert_eq!(
        s.record_round(record(2, "b", Consensus)).unwrap(),
        CollaborationStatus::InProgress
    );
    assert_eq!(
        s.record_round(record(2, "a", Consensus)).unwrap(),
        CollaborationStatus::Converged
    );
    assert_eq!(s.rounds().len(), 4);
}

#[test]
fn consensus_reaches_max_rounds_without_agreement() {
    let mut s = session(ConsensusPattern, 2);
    for round in 1..=2 {
        s.record_round(record(round, "a", Consensus)).unwrap();
        s.record_round(record(round, "b", Continue)).unwrap();
    }
    assert_eq!(s.status(), CollaborationStatus::MaxRoundsReached);
    assert_eq!(s.rounds().len(), 4);
}

#[test]
fn consensus_stop_halts_even_after_partial_agreement() {
    let mut s = session(ConsensusPattern, 4);
    s.record_round(record(1, "a", Consensus)).unwrap();
    assert_eq!(
        s.record_round(record(1, "b", Stopped)).unwrap(),
        CollaborationStatus::Stopped
    );
}

// ---- debate -----------------------------------------------------------------

#[test]
fn debate_converges_after_multiple_rounds() {
    let mut s =
        CollaborationSession::new(Debate, vec![fake("a"), fake("b"), fake("c")], limits(3, 3))
            .unwrap();
    for name in ["a", "b", "c"] {
        s.record_round(record(1, name, Continue)).unwrap();
    }
    s.record_round(record(2, "a", Consensus)).unwrap();
    s.record_round(record(2, "b", Consensus)).unwrap();
    s.record_round(record(2, "c", Continue)).unwrap();
    assert_eq!(s.current_round(), 3);
    s.record_round(record(3, "c", Consensus)).unwrap();
    s.record_round(record(3, "a", Consensus)).unwrap();
    assert_eq!(
        s.record_round(record(3, "b", Consensus)).unwrap(),
        CollaborationStatus::Converged
    );
    assert_eq!(s.rounds().len(), 9);
}

#[test]
fn debate_reaches_max_rounds_and_stops_immediately() {
    let mut s = session(Debate, 1);
    s.record_round(record(1, "a", Continue)).unwrap();
    assert_eq!(
        s.record_round(record(1, "b", Consensus)).unwrap(),
        CollaborationStatus::MaxRoundsReached
    );

    let mut s = session(Debate, 4);
    s.record_round(record(1, "a", Continue)).unwrap();
    s.record_round(record(1, "b", Continue)).unwrap();
    assert_eq!(
        s.record_round(record(2, "b", Stopped)).unwrap(),
        CollaborationStatus::Stopped
    );
    assert_eq!(
        s.record_round(record(2, "a", Consensus)),
        Err(CollaborationError::AlreadyTerminated {
            status: CollaborationStatus::Stopped
        })
    );
}

// ---- record rejection -------------------------------------------------------

#[test]
fn record_rejects_unknown_participant() {
    let mut s = session(Debate, 4);
    let before = s.clone();
    assert_eq!(
        s.record_round(record(1, "intruder", Consensus)),
        Err(CollaborationError::UnknownParticipant)
    );
    assert_eq!(s, before);
}

#[test]
fn record_rejects_duplicate_round_target() {
    let mut s = session(ConsensusPattern, 4);
    s.record_round(record(1, "a", Continue)).unwrap();
    let before = s.clone();
    assert_eq!(
        s.record_round(record(1, "a", Consensus)),
        Err(CollaborationError::DuplicateRoundRecord { round: 1 })
    );
    assert_eq!(s, before);
}

#[test]
fn record_rejects_out_of_range_skipped_and_regressed_rounds() {
    let mut s = session(Debate, 3);
    let before = s.clone();
    assert_eq!(
        s.record_round(record(0, "a", Continue)),
        Err(CollaborationError::RoundOutOfRange {
            round: 0,
            max_rounds: 3
        })
    );
    assert_eq!(
        s.record_round(record(4, "a", Continue)),
        Err(CollaborationError::RoundOutOfRange {
            round: 4,
            max_rounds: 3
        })
    );
    assert_eq!(
        s.record_round(record(u32::MAX, "a", Continue)),
        Err(CollaborationError::RoundOutOfRange {
            round: u32::MAX,
            max_rounds: 3
        })
    );
    // Skip ahead before round 1 starts.
    assert_eq!(
        s.record_round(record(2, "a", Continue)),
        Err(CollaborationError::UnexpectedRound {
            round: 2,
            expected: 1
        })
    );
    assert_eq!(s, before);

    // Skip ahead while round 1 is only partly recorded.
    s.record_round(record(1, "a", Continue)).unwrap();
    assert_eq!(
        s.record_round(record(2, "a", Continue)),
        Err(CollaborationError::UnexpectedRound {
            round: 2,
            expected: 1
        })
    );
    s.record_round(record(1, "b", Continue)).unwrap();

    // Regress to a closed round.
    assert_eq!(
        s.record_round(record(1, "a", Continue)),
        Err(CollaborationError::UnexpectedRound {
            round: 1,
            expected: 2
        })
    );
    assert_eq!(
        s.record_round(record(3, "a", Continue)),
        Err(CollaborationError::UnexpectedRound {
            round: 3,
            expected: 2
        })
    );
    assert_eq!(s.rounds().len(), 2);
}

#[test]
fn record_rejects_after_every_terminal_status() {
    let mut converged = session(Review, 4);
    converged.record_round(record(1, "a", Consensus)).unwrap();
    let mut stopped = session(ConsensusPattern, 4);
    stopped.record_round(record(1, "a", Stopped)).unwrap();
    let mut exhausted = session(Debate, 1);
    exhausted.record_round(record(1, "a", Continue)).unwrap();
    exhausted.record_round(record(1, "b", Continue)).unwrap();

    for (mut s, status) in [
        (converged, CollaborationStatus::Converged),
        (stopped, CollaborationStatus::Stopped),
        (exhausted, CollaborationStatus::MaxRoundsReached),
    ] {
        assert_eq!(s.status(), status);
        let before = s.clone();
        assert_eq!(
            s.record_round(record(1, "b", Consensus)),
            Err(CollaborationError::AlreadyTerminated { status })
        );
        assert_eq!(s, before);
    }
}

#[test]
fn stored_records_are_bounded_by_rounds_times_participants() {
    let max_rounds = COLLABORATION_MAX_ROUNDS_CAP;
    let participants: Vec<Target> = (0..COLLABORATION_MAX_PARTICIPANTS_CAP)
        .map(|index| fake(&format!("p{index}")))
        .collect();
    let mut s = CollaborationSession::new(
        Debate,
        participants.clone(),
        limits(max_rounds, COLLABORATION_MAX_PARTICIPANTS_CAP),
    )
    .unwrap();
    // Every participant keeps arguing and tries to over-record.
    for round in 1..=max_rounds + 2 {
        for participant in &participants {
            let _ = s.record_round(RoundRecord::new(round, participant.clone(), Continue));
            let _ = s.record_round(RoundRecord::new(round, participant.clone(), Continue));
        }
    }
    assert_eq!(s.status(), CollaborationStatus::MaxRoundsReached);
    assert_eq!(
        s.rounds().len(),
        max_rounds as usize * COLLABORATION_MAX_PARTICIPANTS_CAP
    );
}

#[test]
fn error_messages_are_closed_and_carry_no_target_identity() {
    let errors = [
        CollaborationError::InvalidMaxRounds { value: 0 },
        CollaborationError::InvalidMaxParticipants { value: 17 },
        CollaborationError::TooFewParticipants {
            pattern: Debate,
            count: 1,
            min: 2,
        },
        CollaborationError::TooManyParticipants { count: 5, max: 4 },
        CollaborationError::DuplicateParticipant { index: 1 },
        CollaborationError::AlreadyTerminated {
            status: CollaborationStatus::Stopped,
        },
        CollaborationError::UnknownParticipant,
        CollaborationError::RoundOutOfRange {
            round: 0,
            max_rounds: 4,
        },
        CollaborationError::UnexpectedRound {
            round: 3,
            expected: 2,
        },
        CollaborationError::DuplicateRoundRecord { round: 1 },
    ];
    for error in errors {
        let message = error.to_string();
        assert!(!message.is_empty());
        assert!(!message.contains("fake"));
        let _: &dyn std::error::Error = &error;
    }
    assert_eq!(
        CollaborationError::TooFewParticipants {
            pattern: ConsensusPattern,
            count: 1,
            min: 2
        }
        .to_string(),
        "consensus collaboration needs at least 2 participants, got 1"
    );
}
