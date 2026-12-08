//! Collaboration rounds and a bounded convergence contract, recorded without
//! running anything.
//!
//! [`RoundRecord`] stores a caller-supplied [`Target`] and a closed outcome:
//! continue, consensus, or stopped. [`Target`] carries no credential and no
//! endpoint. Constructing a record does not dispatch, call a model, or
//! contact GitHub.
//!
//! [`CollaborationSession`] is a pure state machine over those records for
//! three closed patterns ([`CollaborationPattern`]): review, consensus, and
//! debate. It validates who may record and which round may be recorded, and
//! decides when the session converges, stops, or runs out of rounds. It holds
//! no prompt text, no credential, and no endpoint, and it performs no I/O.
//!
//! # Round numbering
//!
//! Session rounds are **1-based**: the first round is `1` and the last is
//! `limits.max_rounds`. The session rejects round `0`. A standalone
//! [`RoundRecord`] still accepts any `u32`; only the session enforces the
//! range.
//!
//! # Progression
//!
//! Exactly one round is open at a time
//! ([`CollaborationSession::current_round`]). Each declared participant
//! records at most once per round, in any order. The next round opens only
//! after every participant has recorded the current one, so a round cannot be
//! skipped or revisited.
//!
//! # Participants
//!
//! Participants are distinct [`Target`]s, at least one and at most
//! `limits.max_participants`. [`CollaborationPattern::Review`] accepts a
//! single reviewer. [`CollaborationPattern::Consensus`] and
//! [`CollaborationPattern::Debate`] require at least two, so a lone
//! participant cannot agree with itself.
//!
//! # Convergence
//!
//! * `Stopped` from any participant ends the session as
//!   [`CollaborationStatus::Stopped`] immediately, in every pattern.
//! * [`CollaborationPattern::Review`]: the first `Consensus` (approval) from
//!   any participant ends the session as [`CollaborationStatus::Converged`].
//! * [`CollaborationPattern::Consensus`] and [`CollaborationPattern::Debate`]:
//!   the session converges only when every declared participant records
//!   `Consensus` in the same round.
//! * Otherwise a completed round opens the next one, or ends the session as
//!   [`CollaborationStatus::MaxRoundsReached`] after round `max_rounds`.
//!
//! Stored records are therefore bounded by `max_rounds * participants.len()`.

use std::fmt;

use serde::{Deserialize, Serialize};
use vyane_core::Target;

/// Closed outcome of one collaboration round.
///
/// These three variants are the whole set. An unrecognized token does not
/// deserialize into this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundOutcome {
    /// Another round may be recorded later. This variant starts nothing.
    Continue,
    /// The round ended because the participants agreed.
    Consensus,
    /// The round ended because collaboration stopped.
    Stopped,
}

impl RoundOutcome {
    /// Stable snake_case token matching the serde rename for this outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::Consensus => "consensus",
            Self::Stopped => "stopped",
        }
    }
}

impl fmt::Display for RoundOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One recorded collaboration round.
///
/// Audit data only. `target` is an identity the caller already has, including
/// a fake target in tests. Nothing here resolves an endpoint or performs I/O.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundRecord {
    /// Caller-chosen round number. The kernel does not allocate or advance it.
    pub round: u32,
    /// Loggable target identity. No credential and no endpoint.
    pub target: Target,
    pub outcome: RoundOutcome,
}

impl RoundRecord {
    /// Record `outcome` for `round` against `target`.
    ///
    /// This only builds the record. It does not call the target.
    #[must_use]
    pub const fn new(round: u32, target: Target, outcome: RoundOutcome) -> Self {
        Self {
            round,
            target,
            outcome,
        }
    }
}

/// Closed set of collaboration patterns.
///
/// An unrecognized token does not deserialize into this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollaborationPattern {
    /// One or more reviewers; the first approval (`Consensus`) converges.
    Review,
    /// Every participant must record `Consensus` in the same round.
    Consensus,
    /// Participants argue across rounds; converges when every participant
    /// records `Consensus` in the same round.
    Debate,
}

impl CollaborationPattern {
    /// Stable snake_case token matching the serde rename for this pattern.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Consensus => "consensus",
            Self::Debate => "debate",
        }
    }

    /// Smallest number of distinct participants this pattern accepts.
    ///
    /// `Review` accepts one reviewer. `Consensus` and `Debate` need two, so a
    /// single participant cannot trivially agree with itself.
    #[must_use]
    pub const fn min_participants(self) -> usize {
        match self {
            Self::Review => 1,
            Self::Consensus | Self::Debate => 2,
        }
    }
}

impl fmt::Display for CollaborationPattern {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Default for [`CollaborationLimits::max_rounds`].
pub const DEFAULT_COLLABORATION_MAX_ROUNDS: u32 = 4;
/// Default for [`CollaborationLimits::max_participants`].
pub const DEFAULT_COLLABORATION_MAX_PARTICIPANTS: usize = 4;
/// Hard upper bound accepted for [`CollaborationLimits::max_rounds`].
pub const COLLABORATION_MAX_ROUNDS_CAP: u32 = 16;
/// Hard upper bound accepted for [`CollaborationLimits::max_participants`].
pub const COLLABORATION_MAX_PARTICIPANTS_CAP: usize = 16;

/// Hard caps for one collaboration session.
///
/// Missing fields take their defaults; unknown fields are rejected. Values
/// are checked by [`CollaborationLimits::validate`], which
/// [`CollaborationSession::new`] always calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CollaborationLimits {
    /// Number of rounds allowed, `1..=16`. Default `4`.
    pub max_rounds: u32,
    /// Number of distinct participants allowed, `1..=16`. Default `4`.
    pub max_participants: usize,
}

impl Default for CollaborationLimits {
    fn default() -> Self {
        Self {
            max_rounds: DEFAULT_COLLABORATION_MAX_ROUNDS,
            max_participants: DEFAULT_COLLABORATION_MAX_PARTICIPANTS,
        }
    }
}

impl CollaborationLimits {
    /// Reject a zero or over-cap value for either limit.
    ///
    /// # Errors
    ///
    /// [`CollaborationError::InvalidMaxRounds`] or
    /// [`CollaborationError::InvalidMaxParticipants`].
    pub const fn validate(&self) -> Result<(), CollaborationError> {
        if self.max_rounds == 0 || self.max_rounds > COLLABORATION_MAX_ROUNDS_CAP {
            return Err(CollaborationError::InvalidMaxRounds {
                value: self.max_rounds,
            });
        }
        if self.max_participants == 0 || self.max_participants > COLLABORATION_MAX_PARTICIPANTS_CAP
        {
            return Err(CollaborationError::InvalidMaxParticipants {
                value: self.max_participants,
            });
        }
        Ok(())
    }
}

/// Closed lifecycle status of a collaboration session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollaborationStatus {
    /// More records are expected.
    InProgress,
    /// The pattern's convergence rule was met.
    Converged,
    /// A participant recorded `Stopped`.
    Stopped,
    /// Every participant finished the last allowed round without converging.
    MaxRoundsReached,
}

impl CollaborationStatus {
    /// Stable snake_case token matching the serde rename for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Converged => "converged",
            Self::Stopped => "stopped",
            Self::MaxRoundsReached => "max_rounds_reached",
        }
    }

    /// Whether the session accepts no further records.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::InProgress)
    }
}

impl fmt::Display for CollaborationStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Why a collaboration session could not be created or could not accept a
/// record.
///
/// Messages carry only counts, round numbers, and closed tokens. They never
/// include prompt text, credentials, or endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollaborationError {
    /// `max_rounds` is zero or above the hard cap.
    InvalidMaxRounds { value: u32 },
    /// `max_participants` is zero or above the hard cap.
    InvalidMaxParticipants { value: usize },
    /// Fewer participants than the pattern requires.
    TooFewParticipants {
        pattern: CollaborationPattern,
        count: usize,
        min: usize,
    },
    /// More participants than `max_participants`.
    TooManyParticipants { count: usize, max: usize },
    /// The participant at `index` repeats an earlier participant.
    DuplicateParticipant { index: usize },
    /// The session already reached a terminal status.
    AlreadyTerminated { status: CollaborationStatus },
    /// The record's target is not a declared participant.
    UnknownParticipant,
    /// The round number is `0` or above `max_rounds`.
    RoundOutOfRange { round: u32, max_rounds: u32 },
    /// The round number is in range but is not the open round.
    UnexpectedRound { round: u32, expected: u32 },
    /// This participant already recorded this round.
    DuplicateRoundRecord { round: u32 },
}

impl fmt::Display for CollaborationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidMaxRounds { value } => write!(
                formatter,
                "max_rounds must be in 1..={COLLABORATION_MAX_ROUNDS_CAP}, got {value}"
            ),
            Self::InvalidMaxParticipants { value } => write!(
                formatter,
                "max_participants must be in 1..={COLLABORATION_MAX_PARTICIPANTS_CAP}, got {value}"
            ),
            Self::TooFewParticipants {
                pattern,
                count,
                min,
            } => write!(
                formatter,
                "{pattern} collaboration needs at least {min} participants, got {count}"
            ),
            Self::TooManyParticipants { count, max } => write!(
                formatter,
                "collaboration allows at most {max} participants, got {count}"
            ),
            Self::DuplicateParticipant { index } => write!(
                formatter,
                "participant at index {index} duplicates an earlier participant"
            ),
            Self::AlreadyTerminated { status } => write!(
                formatter,
                "collaboration already ended with status {status}"
            ),
            Self::UnknownParticipant => {
                formatter.write_str("round record target is not a declared participant")
            }
            Self::RoundOutOfRange { round, max_rounds } => {
                write!(formatter, "round {round} is outside 1..={max_rounds}")
            }
            Self::UnexpectedRound { round, expected } => {
                write!(formatter, "round {round} is not the open round {expected}")
            }
            Self::DuplicateRoundRecord { round } => {
                write!(formatter, "participant already recorded round {round}")
            }
        }
    }
}

impl std::error::Error for CollaborationError {}

/// Bounded, pure collaboration state machine.
///
/// Holds the declared participants, the limits, and the accepted
/// [`RoundRecord`]s. It performs no I/O and never contacts a target; the
/// caller runs each round elsewhere and feeds the outcome to
/// [`CollaborationSession::record_round`]. See the module docs for round
/// numbering and convergence rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaborationSession {
    pattern: CollaborationPattern,
    participants: Vec<Target>,
    limits: CollaborationLimits,
    rounds: Vec<RoundRecord>,
    status: CollaborationStatus,
    current_round: u32,
}

impl CollaborationSession {
    /// Start a session in round `1` with status
    /// [`CollaborationStatus::InProgress`].
    ///
    /// # Errors
    ///
    /// Invalid limits, an empty or oversized participant list, fewer
    /// participants than the pattern needs, or a duplicated participant.
    pub fn new(
        pattern: CollaborationPattern,
        participants: Vec<Target>,
        limits: CollaborationLimits,
    ) -> Result<Self, CollaborationError> {
        limits.validate()?;
        let count = participants.len();
        let min = pattern.min_participants();
        if count < min {
            return Err(CollaborationError::TooFewParticipants {
                pattern,
                count,
                min,
            });
        }
        if count > limits.max_participants {
            return Err(CollaborationError::TooManyParticipants {
                count,
                max: limits.max_participants,
            });
        }
        for (index, participant) in participants.iter().enumerate() {
            if participants[..index].contains(participant) {
                return Err(CollaborationError::DuplicateParticipant { index });
            }
        }
        Ok(Self {
            pattern,
            participants,
            limits,
            rounds: Vec::new(),
            status: CollaborationStatus::InProgress,
            current_round: 1,
        })
    }

    #[must_use]
    pub const fn pattern(&self) -> CollaborationPattern {
        self.pattern
    }

    #[must_use]
    pub fn participants(&self) -> &[Target] {
        &self.participants
    }

    #[must_use]
    pub const fn limits(&self) -> CollaborationLimits {
        self.limits
    }

    /// Accepted records in the order they were recorded.
    #[must_use]
    pub fn rounds(&self) -> &[RoundRecord] {
        &self.rounds
    }

    #[must_use]
    pub const fn status(&self) -> CollaborationStatus {
        self.status
    }

    /// The open round (1-based). After a terminal status this is the round
    /// in which the session ended.
    #[must_use]
    pub const fn current_round(&self) -> u32 {
        self.current_round
    }

    /// Accept one participant's outcome for the open round and return the
    /// resulting status.
    ///
    /// A rejected record leaves the session unchanged.
    ///
    /// # Errors
    ///
    /// [`CollaborationError::AlreadyTerminated`],
    /// [`CollaborationError::UnknownParticipant`],
    /// [`CollaborationError::RoundOutOfRange`],
    /// [`CollaborationError::UnexpectedRound`], or
    /// [`CollaborationError::DuplicateRoundRecord`].
    pub fn record_round(
        &mut self,
        record: RoundRecord,
    ) -> Result<CollaborationStatus, CollaborationError> {
        if self.status.is_terminal() {
            return Err(CollaborationError::AlreadyTerminated {
                status: self.status,
            });
        }
        if !self.participants.contains(&record.target) {
            return Err(CollaborationError::UnknownParticipant);
        }
        if record.round == 0 || record.round > self.limits.max_rounds {
            return Err(CollaborationError::RoundOutOfRange {
                round: record.round,
                max_rounds: self.limits.max_rounds,
            });
        }
        if record.round != self.current_round {
            return Err(CollaborationError::UnexpectedRound {
                round: record.round,
                expected: self.current_round,
            });
        }
        if self
            .open_round_records()
            .any(|existing| existing.target == record.target)
        {
            return Err(CollaborationError::DuplicateRoundRecord {
                round: record.round,
            });
        }

        let outcome = record.outcome;
        self.rounds.push(record);

        self.status = match outcome {
            RoundOutcome::Stopped => CollaborationStatus::Stopped,
            RoundOutcome::Consensus if self.pattern == CollaborationPattern::Review => {
                CollaborationStatus::Converged
            }
            RoundOutcome::Continue | RoundOutcome::Consensus => self.close_round_if_complete(),
        };
        Ok(self.status)
    }

    fn open_round_records(&self) -> impl Iterator<Item = &RoundRecord> {
        let round = self.current_round;
        self.rounds
            .iter()
            .rev()
            .take_while(move |existing| existing.round == round)
    }

    fn close_round_if_complete(&mut self) -> CollaborationStatus {
        let mut recorded = 0usize;
        let mut all_consensus = true;
        for existing in self.open_round_records() {
            recorded += 1;
            all_consensus &= existing.outcome == RoundOutcome::Consensus;
        }
        if recorded < self.participants.len() {
            return CollaborationStatus::InProgress;
        }
        let converges = match self.pattern {
            // A Review approval converges on record, so a complete Review
            // round here never holds a Consensus.
            CollaborationPattern::Review => false,
            CollaborationPattern::Consensus | CollaborationPattern::Debate => all_consensus,
        };
        if converges {
            CollaborationStatus::Converged
        } else if self.current_round >= self.limits.max_rounds {
            CollaborationStatus::MaxRoundsReached
        } else {
            self.current_round += 1;
            CollaborationStatus::InProgress
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{RoundOutcome, RoundRecord};
    use vyane_core::{ModelId, Protocol, ProviderId, Target};

    fn fake_target() -> Target {
        Target {
            provider: ProviderId::new("fake"),
            protocol: Protocol::OpenaiChat,
            harness: None,
            model: ModelId::new("fake-target"),
        }
    }

    #[test]
    fn fake_target_round_is_continue_consensus_or_stopped() {
        let target = fake_target();
        let cases = [
            (0, RoundOutcome::Continue, "continue"),
            (1, RoundOutcome::Consensus, "consensus"),
            (2, RoundOutcome::Stopped, "stopped"),
        ];

        for (round, outcome, token) in cases {
            let record = RoundRecord::new(round, target.clone(), outcome);
            assert_eq!(record.round, round);
            assert_eq!(record.target, target);
            assert_eq!(record.target.provider.as_str(), "fake");
            assert_eq!(record.target.model.as_str(), "fake-target");
            assert!(record.target.harness.is_none());
            assert_eq!(record.outcome, outcome);
            assert_eq!(record.outcome.as_str(), token);
            assert_eq!(record.outcome.to_string(), token);

            let json = serde_json::to_string(&record).unwrap();
            let back: RoundRecord = serde_json::from_str(&json).unwrap();
            assert_eq!(back, record);
            assert_eq!(
                serde_json::to_string(&outcome).unwrap(),
                format!("\"{token}\"")
            );
        }

        assert!(serde_json::from_str::<RoundOutcome>("\"retry\"").is_err());
        assert!(serde_json::from_str::<RoundOutcome>("\"github\"").is_err());

        let mut value =
            serde_json::to_value(RoundRecord::new(0, target, RoundOutcome::Stopped)).unwrap();
        value.as_object_mut().unwrap().insert(
            "channel".to_string(),
            serde_json::Value::String("github".to_string()),
        );
        assert!(serde_json::from_value::<RoundRecord>(value).is_err());
    }
}
