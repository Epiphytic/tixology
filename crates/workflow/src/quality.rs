//! Deterministic quality policy over scoped evidence verified by the caller.
//! This evaluator does not admit transitions or issue authority.
use std::{cmp::Ordering, collections::BTreeSet};

pub type Pin = [u8; 32];
pub const MAX_SCORE: u16 = 1000;
pub const MAX_REVIEWS: usize = 32;
pub const MAX_GATES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Dimension {
    Review,
    Maintainability,
    TestQuality,
    Documentation,
    Correctness,
}

const DIMENSIONS: [Dimension; 5] = [
    Dimension::Review,
    Dimension::Maintainability,
    Dimension::TestQuality,
    Dimension::Documentation,
    Dimension::Correctness,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Absolute { target: u16 },
    Improvement { minimum: u16 },
    NonRegression { tolerance: u16 },
    AbsoluteOrImprovement { target: u16, minimum: u16 },
    AbsoluteAndNonRegression { target: u16, tolerance: u16 },
    Ratcheting { confirmed_minimum: u16 },
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub digest: Pin,
    pub mode: Mode,
    /// Whole percentages for review, maintainability, test quality, and documentation.
    pub weights: [u16; 4],
    pub review_quorum: usize,
    pub floor: u16,
    /// Maximum permitted losses, in score units, indexed by Dimension.
    pub protected: [Option<u16>; 5],
    /// Authorized alternate providers, indexed by the four non-review dimensions.
    pub fallbacks: [Option<Pin>; 4],
    pub required_gates: Vec<GateId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub artifact: Pin,
    pub head: Pin,
    pub base: Pin,
    pub scope: Pin,
    pub rubric: Pin,
    pub provider: Pin,
    /// Pins units, configuration, repetition count, aggregation, and uncertainty rule.
    pub measurement_plan: Pin,
}

impl Snapshot {
    fn comparable(self, other: Self) -> bool {
        self.base == other.base
            && self.scope == other.scope
            && self.rubric == other.rubric
            && self.provider == other.provider
            && self.measurement_plan == other.measurement_plan
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewVerdict {
    Approve(u16),
    Reject,
}

#[derive(Clone, Copy, Debug)]
pub struct Review {
    /// Stable reviewer identity across signing-key rotation, resolved by the caller.
    pub principal: Pin,
    /// Actual verified signing key for this evidence.
    pub signer: Pin,
    pub evidence: Pin,
    /// Verified against the artifact's participation history by the caller.
    pub independent: bool,
    pub verdict: ReviewVerdict,
}

#[derive(Clone, Copy, Debug)]
pub struct Measurement {
    pub score: u16,
    pub evidence: Pin,
}

#[derive(Clone, Copy, Debug)]
pub struct Fallback {
    pub provider: Pin,
    pub measurement: Measurement,
}

#[derive(Clone, Debug)]
pub struct Sample {
    pub expected: Snapshot,
    pub observed: Snapshot,
    pub reviews: Vec<Review>,
    /// Maintainability, test quality, documentation, and correctness.
    pub measurements: [Option<Measurement>; 4],
    pub fallbacks: [Option<Fallback>; 4],
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum GateId {
    Artifact,
    Grants,
    Participation,
    Configured(Pin),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum GateState {
    Passed,
    Failed,
    Stale,
    Missing,
    Conflicting,
}

#[derive(Clone, Copy, Debug)]
pub struct EvidenceGate {
    pub id: GateId,
    pub state: GateState,
    pub evidence: Option<Pin>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Comparison {
    Conclusive,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ComparisonState {
    Comparable,
    Missing,
    Incomparable,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fraction {
    numerator: i64,
    denominator: i64,
}

impl Fraction {
    fn new(numerator: i64, denominator: i64) -> Self {
        let (mut a, mut b) = (numerator.abs(), denominator);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        Self {
            numerator: numerator / a,
            denominator: denominator / a,
        }
    }

    pub fn parts(self) -> (i64, i64) {
        (self.numerator, self.denominator)
    }

    fn integer(value: u16) -> Self {
        Self::new(i64::from(value), 1)
    }

    fn plus(self, other: Self) -> Self {
        Self::new(
            self.numerator * other.denominator + other.numerator * self.denominator,
            self.denominator * other.denominator,
        )
    }

    fn minus(self, other: Self) -> Self {
        self.plus(Self {
            numerator: -other.numerator,
            ..other
        })
    }

    fn weight(self, weight: u16) -> Self {
        Self::new(self.numerator * i64::from(weight), self.denominator * 100)
    }
}

impl PartialOrd for Fraction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Fraction {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.numerator * other.denominator).cmp(&(other.numerator * self.denominator))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scores {
    pub score: Fraction,
    pub components: [Option<Fraction>; 5],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Outcome {
    Pass,
    Reject,
    Hold,
    Arbitration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    Gate(GateId, GateState),
    CandidatePin,
    InputLimit,
    InvalidPolicy,
    InvalidReview,
    RejectedReview,
    ConflictingReviews,
    ReviewQuorum,
    InvalidMeasurement(Dimension),
    MissingMeasurement(Dimension),
    Comparison(ComparisonState),
    Floor,
    ProtectedRegression(Dimension),
    Score,
    Absolute,
    Improvement,
    NonRegression,
    AbsoluteAndNonRegression,
    Ratcheting,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub reason: Reason,
    pub policy_digest: Pin,
    pub candidate_pin: Snapshot,
    pub baseline_pin: Option<Snapshot>,
    pub candidate: Option<Scores>,
    pub baseline: Option<Scores>,
    pub comparison: ComparisonState,
    pub change: Option<Fraction>,
    pub dimension_changes: [Option<Fraction>; 5],
    pub evidence: Vec<Pin>,
    pub decision_digest: Option<Pin>,
}

fn review_score(reviews: &[Review], quorum: usize) -> Result<Fraction, Reason> {
    let mut sum = 0;
    let mut count = 0;
    let mut rejected = false;
    let mut principals = BTreeSet::new();
    let mut signers = BTreeSet::new();
    let mut evidence = BTreeSet::new();
    for review in reviews {
        if !review.independent
            || !principals.insert(review.principal)
            || !signers.insert(review.signer)
            || !evidence.insert(review.evidence)
        {
            return Err(Reason::InvalidReview);
        }
        match review.verdict {
            ReviewVerdict::Approve(score) if score <= MAX_SCORE => {
                sum += i64::from(score);
                count += 1;
            }
            ReviewVerdict::Approve(_) => return Err(Reason::InvalidReview),
            ReviewVerdict::Reject => rejected = true,
        }
    }
    if rejected {
        return Err(if count == 0 {
            Reason::RejectedReview
        } else {
            Reason::ConflictingReviews
        });
    }
    if count < quorum {
        return Err(Reason::ReviewQuorum);
    }
    Ok(Fraction::new(sum, count as i64))
}

fn components(sample: &Sample, policy: &Policy) -> Result<[Option<Fraction>; 5], Reason> {
    let mut components = [None; 5];
    components[0] = Some(review_score(&sample.reviews, policy.review_quorum)?);
    for (index, dimension) in DIMENSIONS[1..].iter().copied().enumerate() {
        let measurement = match (sample.measurements[index], sample.fallbacks[index]) {
            (measurement, None) => measurement,
            (None, Some(fallback)) if Some(fallback.provider) == policy.fallbacks[index] => {
                Some(fallback.measurement)
            }
            _ => return Err(Reason::InvalidMeasurement(dimension)),
        };
        if let Some(measurement) = measurement {
            if measurement.score > MAX_SCORE {
                return Err(Reason::InvalidMeasurement(dimension));
            }
            components[index + 1] = Some(Fraction::integer(measurement.score));
        }
    }
    Ok(components)
}

fn total(policy: &Policy, components: [Option<Fraction>; 5]) -> Result<Scores, Reason> {
    let mut score = Fraction::integer(0);
    for ((weight, component), dimension) in policy.weights.iter().zip(components).zip(DIMENSIONS) {
        if *weight > 0 {
            let value = component.ok_or(Reason::MissingMeasurement(dimension))?;
            score = score.plus(value.weight(*weight));
        }
    }
    Ok(Scores { score, components })
}

fn valid_policy(policy: &Policy) -> bool {
    let bounded = |value| value <= MAX_SCORE;
    let improvement = |value| value > 0 && bounded(value);
    let mode = match policy.mode {
        Mode::Absolute { target } => bounded(target),
        Mode::Improvement { minimum } => improvement(minimum),
        Mode::NonRegression { tolerance } => bounded(tolerance),
        Mode::AbsoluteOrImprovement { target, minimum } => bounded(target) && improvement(minimum),
        Mode::AbsoluteAndNonRegression { target, tolerance } => {
            bounded(target) && bounded(tolerance)
        }
        Mode::Ratcheting { confirmed_minimum } => bounded(confirmed_minimum),
    };
    mode && bounded(policy.floor)
        && (1..=MAX_REVIEWS).contains(&policy.review_quorum)
        && policy.weights.iter().copied().map(u32::from).sum::<u32>() == 100
        && policy.protected.iter().flatten().copied().all(bounded)
        && policy
            .required_gates
            .iter()
            .all(|id| matches!(id, GateId::Configured(_)))
        && policy.required_gates.iter().collect::<BTreeSet<_>>().len()
            == policy.required_gates.len()
}

fn failed_gate(policy: &Policy, gates: &[EvidenceGate]) -> Option<Reason> {
    let mut required = BTreeSet::from([GateId::Artifact, GateId::Grants, GateId::Participation]);
    required.extend(&policy.required_gates);
    let mut first_hold = None;
    for id in required {
        let mut matches = gates.iter().filter(|gate| gate.id == id);
        if matches
            .clone()
            .any(|gate| gate.state == GateState::Failed && gate.evidence.is_some())
        {
            return Some(Reason::Gate(id, GateState::Failed));
        }
        let state = match (matches.next(), matches.next()) {
            (_, Some(_)) => GateState::Conflicting,
            (None, _) => GateState::Missing,
            (Some(gate), _)
                if matches!(gate.state, GateState::Passed | GateState::Failed)
                    && gate.evidence.is_none() =>
            {
                GateState::Missing
            }
            (Some(gate), _) => gate.state,
        };
        if state != GateState::Passed && first_hold.is_none() {
            first_hold = Some(Reason::Gate(id, state));
        }
    }
    first_hold
}

fn mode_decision(
    mode: Mode,
    candidate: Fraction,
    change: Option<Fraction>,
    comparison: ComparisonState,
) -> Reason {
    let absolute = |target| candidate >= Fraction::integer(target);
    let delta = |threshold| change.is_some_and(|change| change >= threshold);
    let gain = |minimum| delta(Fraction::integer(minimum));
    let retained = |tolerance| delta(Fraction::integer(0).minus(Fraction::integer(tolerance)));
    match mode {
        Mode::Absolute { target } => {
            if absolute(target) {
                Reason::Absolute
            } else {
                Reason::Score
            }
        }
        Mode::Ratcheting { confirmed_minimum } => {
            if absolute(confirmed_minimum) {
                Reason::Ratcheting
            } else {
                Reason::Score
            }
        }
        Mode::AbsoluteOrImprovement { target, .. } if absolute(target) => Reason::Absolute,
        _ if change.is_none() => Reason::Comparison(comparison),
        Mode::AbsoluteAndNonRegression { target, .. } if !absolute(target) => Reason::Score,
        Mode::Improvement { minimum } | Mode::AbsoluteOrImprovement { minimum, .. }
            if gain(minimum) =>
        {
            Reason::Improvement
        }
        Mode::NonRegression { tolerance } if retained(tolerance) => Reason::NonRegression,
        Mode::AbsoluteAndNonRegression { tolerance, .. } if retained(tolerance) => {
            Reason::AbsoluteAndNonRegression
        }
        _ => Reason::Score,
    }
}

fn compare_samples(
    policy: &Policy,
    baseline: &Sample,
    candidate: &Sample,
    candidate_scores: Scores,
    result: &mut Assessment,
) -> ComparisonState {
    let Ok(base_components) = components(baseline, policy) else {
        return ComparisonState::Incomparable;
    };
    result.dimension_changes = std::array::from_fn(|index| {
        if index > 0
            && baseline.fallbacks[index - 1].map(|source| source.provider)
                != candidate.fallbacks[index - 1].map(|source| source.provider)
        {
            return None;
        }
        Some(candidate_scores.components[index]?.minus(base_components[index]?))
    });
    result.baseline = total(policy, base_components).ok();
    if let Some(base_scores) = result.baseline
        && policy
            .weights
            .iter()
            .zip(result.dimension_changes)
            .all(|(&weight, change)| weight == 0 || change.is_some())
    {
        result.change = Some(candidate_scores.score.minus(base_scores.score));
        ComparisonState::Comparable
    } else {
        ComparisonState::Incomparable
    }
}

fn decide(
    policy: &Policy,
    baseline: Option<&Sample>,
    candidate: &Sample,
    comparison: Comparison,
    gates: &[EvidenceGate],
    result: &mut Assessment,
) -> Reason {
    if gates.len() > MAX_GATES
        || policy.required_gates.len() > MAX_GATES - 3
        || candidate.reviews.len() > MAX_REVIEWS
        || baseline.is_some_and(|sample| sample.reviews.len() > MAX_REVIEWS)
    {
        return Reason::InputLimit;
    }
    if candidate.expected != candidate.observed {
        return Reason::CandidatePin;
    }
    if let Some(gate) = failed_gate(policy, gates) {
        return gate;
    }
    if !valid_policy(policy) {
        return Reason::InvalidPolicy;
    }
    let candidate_scores =
        match components(candidate, policy).and_then(|values| total(policy, values)) {
            Ok(scores) => scores,
            Err(reason) => return reason,
        };
    result.candidate = Some(candidate_scores);
    if let Some(baseline) = baseline {
        result.comparison = if baseline.expected != baseline.observed
            || !baseline.observed.comparable(candidate.observed)
        {
            ComparisonState::Incomparable
        } else if comparison == Comparison::Uncertain {
            ComparisonState::Uncertain
        } else {
            compare_samples(policy, baseline, candidate, candidate_scores, result)
        };
    }
    if candidate_scores.score < Fraction::integer(policy.floor) {
        return Reason::Floor;
    }
    for (dimension, tolerance) in DIMENSIONS.into_iter().zip(policy.protected) {
        if let Some(tolerance) = tolerance {
            let Some(change) = result.dimension_changes[dimension as usize] else {
                return if let Some(baseline) = baseline
                    && dimension != Dimension::Review
                    && baseline.fallbacks[dimension as usize - 1].map(|source| source.provider)
                        != candidate.fallbacks[dimension as usize - 1].map(|source| source.provider)
                {
                    Reason::Comparison(ComparisonState::Incomparable)
                } else if result.comparison == ComparisonState::Comparable {
                    Reason::MissingMeasurement(dimension)
                } else {
                    Reason::Comparison(result.comparison)
                };
            };
            if change < Fraction::integer(0).minus(Fraction::integer(tolerance)) {
                return Reason::ProtectedRegression(dimension);
            }
        }
    }
    mode_decision(
        policy.mode,
        candidate_scores.score,
        result.change,
        result.comparison,
    )
}

/// Returns an auditable recommendation for the supplied exact snapshots.
pub fn evaluate(
    policy: &Policy,
    baseline: Option<&Sample>,
    candidate: &Sample,
    comparison: Comparison,
    gates: &[EvidenceGate],
) -> Assessment {
    let mut result = Assessment {
        outcome: Outcome::Hold,
        reason: Reason::InputLimit,
        policy_digest: policy.digest,
        candidate_pin: candidate.expected,
        baseline_pin: baseline.map(|sample| sample.expected),
        candidate: None,
        baseline: None,
        comparison: ComparisonState::Missing,
        change: None,
        dimension_changes: [None; 5],
        evidence: Vec::new(),
        decision_digest: None,
    };
    result.reason = decide(policy, baseline, candidate, comparison, gates, &mut result);
    result.outcome = match result.reason {
        Reason::Absolute
        | Reason::Improvement
        | Reason::NonRegression
        | Reason::AbsoluteAndNonRegression
        | Reason::Ratcheting => Outcome::Pass,
        Reason::ConflictingReviews => Outcome::Arbitration,
        Reason::Gate(_, GateState::Failed)
        | Reason::RejectedReview
        | Reason::Floor
        | Reason::ProtectedRegression(_)
        | Reason::Score => Outcome::Reject,
        _ => Outcome::Hold,
    };
    if result.reason != Reason::InputLimit {
        result.evidence = evidence(gates, baseline, candidate);
        result.decision_digest = Some(canonical::digest(
            policy, baseline, candidate, comparison, gates, &result,
        ));
    }
    result
}

fn evidence(gates: &[EvidenceGate], baseline: Option<&Sample>, candidate: &Sample) -> Vec<Pin> {
    let mut evidence: BTreeSet<Pin> = gates.iter().filter_map(|gate| gate.evidence).collect();
    for sample in [baseline, Some(candidate)].into_iter().flatten() {
        evidence.extend(sample.reviews.iter().map(|review| review.evidence));
        evidence.extend(
            sample
                .measurements
                .iter()
                .flatten()
                .map(|item| item.evidence),
        );
        evidence.extend(
            sample
                .fallbacks
                .iter()
                .flatten()
                .map(|item| item.measurement.evidence),
        );
    }
    evidence.into_iter().collect()
}

mod canonical;
