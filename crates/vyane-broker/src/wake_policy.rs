//! Delivery policy for validated wake envelopes: an allowlist, idempotency
//! dedup, and storm control.
//!
//! [`WakePolicy::evaluate`] answers one question for one request: may this
//! wake be delivered now? The answer is a [`WakeDecision`]. The policy does no
//! I/O, never sleeps, and reads no clock. The caller passes the current time
//! on every call, so tests and replays are deterministic.
//!
//! Checks run in a fixed order, and only an allowed request changes state:
//!
//! 1. **Allowlist, fail-closed.** A request is considered only when its exact
//!    `(sender, target, category)` triple was added to the [`WakeAllowlist`].
//!    An empty allowlist denies everything. There are no wildcards.
//! 2. **Idempotency dedup.** A second request from the same sender with the
//!    same idempotency key inside the dedup window is [`WakeDenyReason::Duplicate`].
//!    The table holds at most `dedup_capacity` keys; when it is full the
//!    oldest key is dropped first, so memory stays bounded.
//! 3. **Storm control.** A sliding window per `(target, category)` admits at
//!    most `storm_max_events` wakes per `storm_window`. Past that the answer
//!    is [`WakeDenyReason::RateLimited`] with the time left until the oldest
//!    counted wake leaves the window. At most `storm_max_keys` pairs are
//!    tracked; when the table is full of live windows a new pair is denied
//!    ([`WakeDenyReason::StormTableFull`]) rather than evicting a limited one.
//!
//! A denied request is never recorded. In particular a rate-limited request
//! does not use up its idempotency key, so the sender can retry it later.
//!
//! Time handling: the policy keeps the latest time it has seen and never goes
//! behind it. A caller clock that steps backwards is treated as no time having
//! passed, so windows do not shrink, no duration is negative, and nothing
//! panics. Only the `now` argument is read. Timestamps inside the envelope are
//! caller-supplied data and do not move the windows.
//!
//! Decisions carry fixed reason codes only. They never repeat a sender,
//! target, key, or summary.
//!
//! The policy is plain state behind `&mut self`. Share one instance across
//! tasks with a mutex.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use thiserror::Error;
use vyane_core::{InvalidIdentifier, validate_identifier};

use crate::wake_envelope::{MAX_WAKE_TEXT_BYTES, ValidatedWakeEnvelope, WakeCategory};

/// Default number of idempotency keys remembered.
pub const DEFAULT_DEDUP_CAPACITY: usize = 1024;
/// Default time an idempotency key stays remembered.
pub const DEFAULT_DEDUP_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
/// Default storm window.
pub const DEFAULT_STORM_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Default number of wakes admitted per storm window and `(target, category)`.
pub const DEFAULT_STORM_MAX_EVENTS: usize = 3;
/// Default number of `(target, category)` windows tracked.
pub const DEFAULT_STORM_MAX_KEYS: usize = 1024;

/// Upper bound for `dedup_capacity`.
pub const MAX_DEDUP_CAPACITY: usize = 1 << 20;
/// Upper bound for `storm_max_events`.
pub const MAX_STORM_EVENTS: usize = 1 << 16;
/// Upper bound for `storm_max_keys`.
pub const MAX_STORM_KEYS: usize = 1 << 16;
/// Upper bound for either window.
pub const MAX_WINDOW: Duration = Duration::from_secs(366 * 24 * 60 * 60);

/// The policy could not be built.
///
/// Messages name the field. They do not include a supplied value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WakePolicyError {
    /// An allowlist entry had an invalid sender or target.
    #[error("{0}")]
    Field(InvalidIdentifier),
    /// A limit was zero or above its maximum.
    #[error("{0} is out of range")]
    Limit(&'static str),
}

/// The exact `(sender, target, category)` triples that may be delivered.
///
/// The default list is empty and allows nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WakeAllowlist {
    entries: HashSet<(String, String, WakeCategory)>,
}

impl WakeAllowlist {
    /// An empty allowlist.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Allow `category` wakes from `sender` to `target`.
    ///
    /// Both names must pass the shared identifier rule.
    pub fn allow(
        mut self,
        sender: &str,
        target: &str,
        category: WakeCategory,
    ) -> Result<Self, WakePolicyError> {
        validate_identifier("sender", sender, MAX_WAKE_TEXT_BYTES)
            .map_err(WakePolicyError::Field)?;
        validate_identifier("target", target, MAX_WAKE_TEXT_BYTES)
            .map_err(WakePolicyError::Field)?;
        self.entries
            .insert((sender.to_string(), target.to_string(), category));
        Ok(self)
    }

    /// Number of allowed triples.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is allowed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn permits(&self, sender: &str, target: &str, category: WakeCategory) -> bool {
        self.entries
            .contains(&(sender.to_string(), target.to_string(), category))
    }
}

/// Limits for a [`WakePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakePolicyConfig {
    /// Who may wake whom, per category.
    pub allowlist: WakeAllowlist,
    /// Idempotency keys remembered at once, `1..=MAX_DEDUP_CAPACITY`.
    pub dedup_capacity: usize,
    /// How long a key is remembered. Positive, at most [`MAX_WINDOW`].
    pub dedup_window: Duration,
    /// Storm window length. Positive, at most [`MAX_WINDOW`].
    pub storm_window: Duration,
    /// Wakes admitted per window and `(target, category)`,
    /// `1..=MAX_STORM_EVENTS`.
    pub storm_max_events: usize,
    /// `(target, category)` windows tracked at once, `1..=MAX_STORM_KEYS`.
    pub storm_max_keys: usize,
}

impl WakePolicyConfig {
    /// Defaults around `allowlist`.
    #[must_use]
    pub fn new(allowlist: WakeAllowlist) -> Self {
        Self {
            allowlist,
            dedup_capacity: DEFAULT_DEDUP_CAPACITY,
            dedup_window: DEFAULT_DEDUP_WINDOW,
            storm_window: DEFAULT_STORM_WINDOW,
            storm_max_events: DEFAULT_STORM_MAX_EVENTS,
            storm_max_keys: DEFAULT_STORM_MAX_KEYS,
        }
    }

    fn validate(&self) -> Result<(TimeDelta, TimeDelta), WakePolicyError> {
        check_count("dedup_capacity", self.dedup_capacity, MAX_DEDUP_CAPACITY)?;
        check_count("storm_max_events", self.storm_max_events, MAX_STORM_EVENTS)?;
        check_count("storm_max_keys", self.storm_max_keys, MAX_STORM_KEYS)?;
        Ok((
            check_window("dedup_window", self.dedup_window)?,
            check_window("storm_window", self.storm_window)?,
        ))
    }
}

fn check_count(field: &'static str, value: usize, max: usize) -> Result<(), WakePolicyError> {
    if (1..=max).contains(&value) {
        Ok(())
    } else {
        Err(WakePolicyError::Limit(field))
    }
}

fn check_window(field: &'static str, value: Duration) -> Result<TimeDelta, WakePolicyError> {
    if value.is_zero() || value > MAX_WINDOW {
        return Err(WakePolicyError::Limit(field));
    }
    TimeDelta::from_std(value).map_err(|_| WakePolicyError::Limit(field))
}

/// One wake the caller wants to deliver.
#[derive(Debug, Clone, Copy)]
pub struct WakeRequest<'a> {
    /// Who is sending. Matched exactly against the allowlist.
    pub sender: &'a str,
    /// Who would be woken. Matched exactly against the allowlist.
    pub target: &'a str,
    /// The validated envelope. Its category and idempotency key are used.
    pub envelope: &'a ValidatedWakeEnvelope,
}

/// Why a request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeDenyReason {
    /// The `(sender, target, category)` triple is not on the allowlist.
    NotAllowed,
    /// The sender already used this idempotency key inside the dedup window.
    Duplicate,
    /// The `(target, category)` window is full.
    RateLimited {
        /// Time until the oldest counted wake leaves the window. Positive.
        retry_after: Duration,
    },
    /// Every storm slot is held by a live window, so a new pair is refused.
    StormTableFull,
}

impl WakeDenyReason {
    /// Stable snake_case token.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotAllowed => "not_allowed",
            Self::Duplicate => "duplicate",
            Self::RateLimited { .. } => "rate_limited",
            Self::StormTableFull => "storm_table_full",
        }
    }
}

impl std::fmt::Display for WakeDenyReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

/// The policy answer for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeDecision {
    /// Deliver. The request is now recorded.
    Allow,
    /// Do not deliver. Nothing was recorded.
    Deny {
        /// Why.
        reason: WakeDenyReason,
    },
}

impl WakeDecision {
    /// True for [`WakeDecision::Allow`].
    #[must_use]
    pub const fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    const fn deny(reason: WakeDenyReason) -> Self {
        Self::Deny { reason }
    }
}

/// One remembered idempotency key, as exported by [`WakePolicy::export_state`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeDedupEntry {
    /// Sender that used the key.
    pub sender: String,
    /// The envelope idempotency key.
    pub idempotency_key: String,
    /// Policy time when the allowed wake was recorded.
    pub recorded_at: DateTime<Utc>,
}

/// One storm window, as exported by [`WakePolicy::export_state`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeStormEntry {
    /// Woken target.
    pub target: String,
    /// Wake category.
    pub category: WakeCategory,
    /// Policy times of the wakes still counted in the window, oldest first.
    pub admitted_at: Vec<DateTime<Utc>>,
}

/// Live dedup and storm state of a [`WakePolicy`].
///
/// The allowlist and limits are configuration and are not part of the state.
/// A restarted process rebuilds the policy from its configuration and then
/// calls [`WakePolicy::restore_state`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WakePolicyState {
    /// Latest policy time seen. `None` only for a policy that never ran.
    pub high_water: Option<DateTime<Utc>>,
    /// Remembered idempotency keys, oldest first.
    pub dedup: Vec<WakeDedupEntry>,
    /// Tracked storm windows.
    pub storm: Vec<WakeStormEntry>,
}

type DedupKey = (String, String);
type StormKey = (String, &'static str);

/// Allowlist, dedup, and storm control in one bounded state machine.
#[derive(Debug)]
pub struct WakePolicy {
    allowlist: WakeAllowlist,
    dedup_capacity: usize,
    dedup_window: TimeDelta,
    storm_window: TimeDelta,
    storm_max_events: usize,
    storm_max_keys: usize,
    high_water: Option<DateTime<Utc>>,
    /// Oldest first. Insertion order is time order because time never goes back.
    dedup_order: VecDeque<(DateTime<Utc>, DedupKey)>,
    dedup_seen: HashSet<DedupKey>,
    storm: BTreeMap<StormKey, VecDeque<DateTime<Utc>>>,
}

impl WakePolicy {
    /// Build a policy. Zero or oversized limits are rejected.
    pub fn new(config: WakePolicyConfig) -> Result<Self, WakePolicyError> {
        let (dedup_window, storm_window) = config.validate()?;
        Ok(Self {
            allowlist: config.allowlist,
            dedup_capacity: config.dedup_capacity,
            dedup_window,
            storm_window,
            storm_max_events: config.storm_max_events,
            storm_max_keys: config.storm_max_keys,
            high_water: None,
            dedup_order: VecDeque::new(),
            dedup_seen: HashSet::new(),
            storm: BTreeMap::new(),
        })
    }

    /// Decide `request` at `now`, and record it when it is allowed.
    pub fn evaluate(&mut self, request: &WakeRequest<'_>, now: DateTime<Utc>) -> WakeDecision {
        let now = self.advance(now);
        let category = request.envelope.category;
        if !self
            .allowlist
            .permits(request.sender, request.target, category)
        {
            return WakeDecision::deny(WakeDenyReason::NotAllowed);
        }

        self.expire_dedup(now);
        let dedup_key = (
            request.sender.to_string(),
            request.envelope.idempotency_key.clone(),
        );
        if self.dedup_seen.contains(&dedup_key) {
            return WakeDecision::deny(WakeDenyReason::Duplicate);
        }

        if let Err(reason) = self.admit_storm(request.target, category, now) {
            return WakeDecision::deny(reason);
        }
        self.remember(dedup_key, now);
        WakeDecision::Allow
    }

    /// Idempotency keys currently remembered.
    #[must_use]
    pub fn dedup_len(&self) -> usize {
        self.dedup_order.len()
    }

    /// `(target, category)` windows currently tracked.
    #[must_use]
    pub fn storm_keys(&self) -> usize {
        self.storm.len()
    }

    /// Export the live dedup and storm state.
    ///
    /// Entries already outside their window at the latest policy time are
    /// left out, so a snapshot never carries expired state.
    #[must_use]
    pub fn export_state(&self) -> WakePolicyState {
        let Some(now) = self.high_water else {
            return WakePolicyState::default();
        };
        let dedup = self
            .dedup_order
            .iter()
            .filter(|(at, _)| Self::live(*at, self.dedup_window, now))
            .map(|(at, (sender, key))| WakeDedupEntry {
                sender: sender.clone(),
                idempotency_key: key.clone(),
                recorded_at: *at,
            })
            .collect();
        let storm = self
            .storm
            .iter()
            .filter_map(|((target, category), stamps)| {
                let admitted_at: Vec<_> = stamps
                    .iter()
                    .copied()
                    .filter(|at| Self::live(*at, self.storm_window, now))
                    .collect();
                if admitted_at.is_empty() {
                    return None;
                }
                let category = WakeCategory::parse(category).ok()?;
                Some(WakeStormEntry {
                    target: target.clone(),
                    category,
                    admitted_at,
                })
            })
            .collect();
        WakePolicyState {
            high_water: Some(now),
            dedup,
            storm,
        }
    }

    /// Replace the dedup and storm state with `state`, as of `now`.
    ///
    /// The policy time becomes the latest of `now`, the restored high-water
    /// mark, and this policy's own high-water mark. Entries that have left
    /// their window by then are dropped. When `state` holds more than this
    /// policy's limits allow, the newest entries are kept.
    ///
    /// The state is validated before anything changes. An invalid sender,
    /// target, or key fails with [`WakePolicyError::Field`]. A timestamp
    /// after the restored high-water mark, a missing high-water mark on a
    /// non-empty state, or a repeated key fails with
    /// [`WakePolicyError::Limit`]. On error the policy is unchanged.
    pub fn restore_state(
        &mut self,
        state: WakePolicyState,
        now: DateTime<Utc>,
    ) -> Result<(), WakePolicyError> {
        let has_entries = !state.dedup.is_empty() || !state.storm.is_empty();
        let saved_high_water = match state.high_water {
            Some(at) => Some(at),
            None if has_entries => return Err(WakePolicyError::Limit("high_water")),
            None => None,
        };

        let mut dedup: Vec<(DateTime<Utc>, DedupKey)> = Vec::with_capacity(state.dedup.len());
        let mut dedup_keys = HashSet::with_capacity(state.dedup.len());
        for entry in state.dedup {
            validate_identifier("sender", &entry.sender, MAX_WAKE_TEXT_BYTES)
                .map_err(WakePolicyError::Field)?;
            validate_identifier(
                "idempotency_key",
                &entry.idempotency_key,
                MAX_WAKE_TEXT_BYTES,
            )
            .map_err(WakePolicyError::Field)?;
            if saved_high_water.is_some_and(|high| entry.recorded_at > high) {
                return Err(WakePolicyError::Limit("dedup.recorded_at"));
            }
            let key = (entry.sender, entry.idempotency_key);
            if !dedup_keys.insert(key.clone()) {
                return Err(WakePolicyError::Limit("dedup"));
            }
            dedup.push((entry.recorded_at, key));
        }

        let mut storm: Vec<(StormKey, Vec<DateTime<Utc>>)> = Vec::with_capacity(state.storm.len());
        let mut storm_keys = HashSet::with_capacity(state.storm.len());
        for entry in state.storm {
            validate_identifier("target", &entry.target, MAX_WAKE_TEXT_BYTES)
                .map_err(WakePolicyError::Field)?;
            if entry
                .admitted_at
                .iter()
                .any(|at| saved_high_water.is_some_and(|high| *at > high))
            {
                return Err(WakePolicyError::Limit("storm.admitted_at"));
            }
            let key: StormKey = (entry.target, entry.category.as_str());
            if !storm_keys.insert(key.clone()) {
                return Err(WakePolicyError::Limit("storm"));
            }
            storm.push((key, entry.admitted_at));
        }

        let mut effective = now;
        for candidate in [saved_high_water, self.high_water].into_iter().flatten() {
            effective = effective.max(candidate);
        }

        // Dedup: oldest first, live only, newest `dedup_capacity` kept.
        dedup.sort_by_key(|(at, _)| *at);
        dedup.retain(|(at, _)| Self::live(*at, self.dedup_window, effective));
        let skip = dedup.len().saturating_sub(self.dedup_capacity);
        let dedup_order: VecDeque<_> = dedup.into_iter().skip(skip).collect();
        let dedup_seen = dedup_order.iter().map(|(_, key)| key.clone()).collect();

        // Storm: live stamps only, newest `storm_max_events` per window, and
        // the `storm_max_keys` windows with the latest activity.
        let mut windows: Vec<(StormKey, VecDeque<DateTime<Utc>>)> = storm
            .into_iter()
            .filter_map(|(key, mut stamps)| {
                stamps.sort_unstable();
                stamps.retain(|at| Self::live(*at, self.storm_window, effective));
                let skip = stamps.len().saturating_sub(self.storm_max_events);
                let stamps: VecDeque<_> = stamps.into_iter().skip(skip).collect();
                (!stamps.is_empty()).then_some((key, stamps))
            })
            .collect();
        if windows.len() > self.storm_max_keys {
            windows.sort_by_key(|(_, stamps)| std::cmp::Reverse(stamps.back().copied()));
            windows.truncate(self.storm_max_keys);
        }

        self.high_water = Some(effective);
        self.dedup_order = dedup_order;
        self.dedup_seen = dedup_seen;
        self.storm = windows.into_iter().collect();
        Ok(())
    }

    /// Never go behind the latest time seen.
    fn advance(&mut self, now: DateTime<Utc>) -> DateTime<Utc> {
        let effective = self.high_water.map_or(now, |latest| latest.max(now));
        self.high_water = Some(effective);
        effective
    }

    /// An entry stamped `at` is live while `at + window > now`.
    fn live(at: DateTime<Utc>, window: TimeDelta, now: DateTime<Utc>) -> bool {
        at.checked_add_signed(window).is_none_or(|end| end > now)
    }

    fn expire_dedup(&mut self, now: DateTime<Utc>) {
        while let Some((at, _)) = self.dedup_order.front() {
            if Self::live(*at, self.dedup_window, now) {
                break;
            }
            if let Some((_, key)) = self.dedup_order.pop_front() {
                self.dedup_seen.remove(&key);
            }
        }
    }

    fn remember(&mut self, key: DedupKey, now: DateTime<Utc>) {
        while self.dedup_order.len() >= self.dedup_capacity {
            let Some((_, oldest)) = self.dedup_order.pop_front() else {
                break;
            };
            self.dedup_seen.remove(&oldest);
        }
        self.dedup_seen.insert(key.clone());
        self.dedup_order.push_back((now, key));
    }

    /// Count one wake against `(target, category)`, or say why not.
    fn admit_storm(
        &mut self,
        target: &str,
        category: WakeCategory,
        now: DateTime<Utc>,
    ) -> Result<(), WakeDenyReason> {
        let key: StormKey = (target.to_string(), category.as_str());
        let window = self.storm_window;
        if let Some(stamps) = self.storm.get_mut(&key) {
            while stamps
                .front()
                .is_some_and(|at| !Self::live(*at, window, now))
            {
                stamps.pop_front();
            }
            if stamps.len() >= self.storm_max_events {
                let retry_after = stamps
                    .front()
                    .and_then(|oldest| oldest.checked_add_signed(window))
                    .and_then(|end| (end - now).to_std().ok())
                    .filter(|left| !left.is_zero())
                    .unwrap_or(Duration::from_millis(1));
                return Err(WakeDenyReason::RateLimited { retry_after });
            }
            stamps.push_back(now);
            return Ok(());
        }

        if self.storm.len() >= self.storm_max_keys {
            self.storm.retain(|_, stamps| {
                stamps
                    .back()
                    .is_some_and(|latest| Self::live(*latest, window, now))
            });
            if self.storm.len() >= self.storm_max_keys {
                return Err(WakeDenyReason::StormTableFull);
            }
        }
        self.storm.insert(key, VecDeque::from([now]));
        Ok(())
    }
}
