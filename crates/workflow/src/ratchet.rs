//! Deterministic, bounded replay of independently accepted quality evidence.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use sha2::{Digest, Sha256};

use crate::{
    governance::{Error, ReviewedQuality, verified_quality},
    quality::{Comparison, MAX_SCORE, Pin},
};

pub const MAX_WINDOW: usize = 64;
pub const MAX_REVISIONS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    pub scope: Pin,
    /// The floor already approved by governance, in hundredths of a point.
    pub approved_minimum: u16,
    pub target: u16,
    pub window: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Series {
    pub policy: Pin,
    pub workflow: Pin,
    pub rubric: Pin,
    pub provider: Pin,
    pub measurement_plan: Pin,
    pub fallback_providers: [Option<Pin>; 4],
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Revision {
    pub ticket: String,
    pub number: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub scope: Pin,
    pub version: u64,
    pub revision: Revision,
    pub accepted_at: i64,
    pub decision: Pin,
    pub series: Series,
    pub old_floor: u16,
    pub new_floor: u16,
    pub window: Vec<Revision>,
    pub head: Pin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FloorPin {
    scope: Pin,
    policy: Pin,
    floor: u16,
}

/// The authoritative head retained beside the append-only scope log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub version: u64,
    pub head: Pin,
}

/// A persisted receipt beside independently authenticated acceptance inputs.
pub struct ReplayEntry<'a> {
    pub active_policy: Pin,
    pub accepted_at: i64,
    pub reviewed: &'a ReviewedQuality<'a>,
    pub receipt: &'a Receipt,
}

/// Keep one state per scope. The host persists this state and its receipt in
/// one transaction or takes the same scope lock for updates and effects.
#[derive(Debug)]
pub struct Ratchet {
    config: Config,
    floor: u16,
    floor_version: u64,
    series: Option<Series>,
    window: VecDeque<(Revision, u16)>,
    accepted: BTreeMap<Revision, Receipt>,
    decisions: BTreeSet<Pin>,
    last_accepted_at: Option<i64>,
    head: Pin,
}

impl Ratchet {
    pub fn new(config: Config) -> Result<Self, Error> {
        if !(2..=MAX_WINDOW).contains(&config.window)
            || config.approved_minimum > config.target
            || config.target > MAX_SCORE
        {
            return Err(Error::Rule);
        }
        let mut hash = Sha256::new();
        hash.update(b"tixology/quality-ratchet-config/v1\0");
        hash.update(config.scope);
        hash.update(config.approved_minimum.to_be_bytes());
        hash.update(config.target.to_be_bytes());
        hash.update((config.window as u64).to_be_bytes());
        Ok(Self {
            config,
            floor: config.approved_minimum,
            floor_version: 0,
            series: None,
            window: VecDeque::new(),
            accepted: BTreeMap::new(),
            decisions: BTreeSet::new(),
            last_accepted_at: None,
            head: hash.finalize().into(),
        })
    }

    pub fn scope(&self) -> Pin {
        self.config.scope
    }
    pub fn version(&self) -> u64 {
        self.accepted.len() as u64
    }
    pub fn floor(&self) -> u16 {
        self.floor
    }
    pub fn floor_version(&self) -> u64 {
        self.floor_version
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            version: self.version(),
            head: self.head,
        }
    }

    /// Rebuild the ordered log through the independently retained checkpoint.
    /// Revalidate authenticated inputs, every retained receipt and the final head.
    pub fn replay<'a>(
        config: Config,
        now: i64,
        checkpoint: Checkpoint,
        entries: impl IntoIterator<Item = ReplayEntry<'a>>,
    ) -> Result<Self, Error> {
        let mut state = Self::new(config)?;
        for entry in entries {
            let version = state.version();
            if version >= checkpoint.version || entry.receipt.version != version + 1 {
                return Err(Error::RevisionConflict);
            }
            let rebuilt = state.record(
                version,
                entry.active_policy,
                entry.accepted_at,
                now,
                Some(entry.reviewed),
            )?;
            if rebuilt != *entry.receipt {
                return Err(Error::RevisionConflict);
            }
        }
        if state.checkpoint() != checkpoint {
            return Err(Error::RevisionConflict);
        }
        Ok(state)
    }

    pub fn pin(&self, active_policy: Pin) -> FloorPin {
        FloorPin {
            scope: self.scope(),
            policy: active_policy,
            floor: self.floor,
        }
    }

    /// `reviewed` and `accepted_at` come from authenticated acceptance evidence.
    /// `active_policy` and `expected_version` come from the serialized scope read.
    /// Replaying the same accepted revision returns its original receipt.
    pub fn record(
        &mut self,
        expected_version: u64,
        active_policy: Pin,
        accepted_at: i64,
        now: i64,
        reviewed: Option<&ReviewedQuality<'_>>,
    ) -> Result<Receipt, Error> {
        let reviewed = reviewed.ok_or(Error::Quality)?;
        let work = reviewed.work;
        if work.revision == 0
            || work.ticket.trim().is_empty()
            || work.ticket.len() > 128
            || work.ticket.chars().any(char::is_control)
            || accepted_at < 0
            || accepted_at > now
            || reviewed.comparison != Comparison::Conclusive
        {
            return Err(Error::Quality);
        }
        let revision = Revision {
            ticket: work.ticket.clone(),
            number: work.revision,
        };
        let evidence = verified_quality(work, reviewed)?;
        let candidate = evidence.candidate_pin;
        if candidate.scope != self.scope() {
            return Err(Error::WrongScope);
        }
        let series = Series {
            policy: work.policy,
            workflow: work.workflow,
            rubric: candidate.rubric,
            provider: candidate.provider,
            measurement_plan: candidate.measurement_plan,
            fallback_providers: reviewed
                .candidate
                .fallbacks
                .map(|source| source.map(|item| item.provider)),
        };
        if let Some(previous) = self.accepted.get(&revision) {
            return if previous.decision == reviewed.decision_digest
                && previous.series == series
                && previous.accepted_at == accepted_at
            {
                Ok(previous.clone())
            } else {
                Err(Error::RevisionConflict)
            };
        }
        if expected_version != self.version()
            || self.last_accepted_at.is_some_and(|last| last > accepted_at)
            || self.decisions.contains(&reviewed.decision_digest)
        {
            return Err(Error::RevisionConflict);
        }
        if active_policy != work.policy {
            return Err(Error::StalePolicy);
        }
        if self.accepted.len() >= MAX_REVISIONS {
            return Err(Error::Limit);
        }
        let (numerator, denominator) = evidence.candidate.ok_or(Error::Quality)?.score.parts();
        let score = u16::try_from(numerator / denominator).map_err(|_| Error::Quality)?;
        if score < self.floor {
            return Err(Error::QualityFloor {
                required: self.floor,
                policy: active_policy,
            });
        }
        if self.series != Some(series) {
            self.window.clear();
            self.series = Some(series);
        }
        if self.window.len() == self.config.window {
            self.window.pop_front();
        }
        self.window.push_back((revision.clone(), score));
        let old_floor = self.floor;
        if self.window.len() == self.config.window {
            let minimum = self
                .window
                .iter()
                .map(|(_, score)| *score)
                .min()
                .unwrap_or(old_floor);
            self.floor = old_floor.max(self.config.target.min(minimum));
        }
        if self.floor > old_floor {
            self.floor_version = self.version() + 1;
        }
        self.last_accepted_at = Some(accepted_at);
        let version = self.version() + 1;
        let mut hash = Sha256::new();
        hash.update(b"tixology/quality-ratchet-receipt/v1\0");
        hash.update(self.head);
        hash.update(version.to_be_bytes());
        hash.update((revision.ticket.len() as u64).to_be_bytes());
        hash.update(revision.ticket.as_bytes());
        hash.update(revision.number.to_be_bytes());
        hash.update(accepted_at.to_be_bytes());
        hash.update(series.workflow);
        hash.update(reviewed.decision_digest);
        hash.update(self.floor.to_be_bytes());
        self.head = hash.finalize().into();
        let receipt = Receipt {
            scope: self.scope(),
            version,
            revision: revision.clone(),
            accepted_at,
            decision: reviewed.decision_digest,
            series,
            old_floor,
            new_floor: self.floor,
            window: self
                .window
                .iter()
                .map(|(revision, _)| revision.clone())
                .collect(),
            head: self.head,
        };
        self.accepted.insert(revision, receipt.clone());
        self.decisions.insert(reviewed.decision_digest);
        Ok(receipt)
    }
}
