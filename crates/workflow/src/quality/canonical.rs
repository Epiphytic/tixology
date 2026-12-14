use super::*;
use sha2::{Digest, Sha256};

pub(super) fn digest(
    policy: &Policy,
    baseline: Option<&Sample>,
    candidate: &Sample,
    comparison: Comparison,
    gates: &[EvidenceGate],
    assessment: &Assessment,
) -> Pin {
    let mut record = Record(Sha256::new());
    record.0.update(b"tixology-quality-decision-v1\0");
    record.policy(policy);
    record.option(baseline, Record::sample);
    record.sample(candidate);
    record.byte(comparison as u8);
    let mut gates = gates.to_vec();
    gates.sort_unstable_by_key(|gate| (gate.id, gate.state, gate.evidence));
    record.byte(gates.len() as u8);
    for gate in gates {
        record.gate(gate.id);
        record.byte(gate.state as u8);
        record.option(gate.evidence, Record::pin);
    }
    record.byte(assessment.outcome as u8);
    record.reason(assessment.reason);
    record.byte(assessment.comparison as u8);
    record.option(assessment.baseline, Record::scores);
    record.option(assessment.candidate, Record::scores);
    record.option(assessment.change, Record::fraction);
    for change in assessment.dimension_changes {
        record.option(change, Record::fraction);
    }
    record.0.finalize().into()
}

struct Record(Sha256);

impl Record {
    fn byte(&mut self, value: u8) {
        self.0.update([value]);
    }

    fn integer(&mut self, value: u16) {
        self.0.update(value.to_be_bytes());
    }

    fn pin(&mut self, value: Pin) {
        self.0.update(value);
    }

    fn option<T>(&mut self, value: Option<T>, field: impl FnOnce(&mut Self, T)) {
        self.byte(u8::from(value.is_some()));
        if let Some(value) = value {
            field(self, value);
        }
    }

    fn gate(&mut self, id: GateId) {
        match id {
            GateId::Artifact => self.byte(0),
            GateId::Grants => self.byte(1),
            GateId::Participation => self.byte(2),
            GateId::Configured(id) => {
                self.byte(3);
                self.pin(id);
            }
        }
    }

    fn policy(&mut self, policy: &Policy) {
        self.pin(policy.digest);
        let (tag, first, second) = match policy.mode {
            Mode::Absolute { target } => (0, target, 0),
            Mode::Improvement { minimum } => (1, minimum, 0),
            Mode::NonRegression { tolerance } => (2, tolerance, 0),
            Mode::AbsoluteOrImprovement { target, minimum } => (3, target, minimum),
            Mode::AbsoluteAndNonRegression { target, tolerance } => (4, target, tolerance),
            Mode::Ratcheting { confirmed_minimum } => (5, confirmed_minimum, 0),
        };
        self.byte(tag);
        self.integer(first);
        self.integer(second);
        for weight in policy.weights {
            self.integer(weight);
        }
        self.0.update((policy.review_quorum as u64).to_be_bytes());
        self.integer(policy.floor);
        for limit in policy.protected {
            self.option(limit, Self::integer);
        }
        for fallback in policy.fallbacks {
            self.option(fallback, Self::pin);
        }
        let mut required = policy.required_gates.clone();
        required.sort_unstable();
        self.byte(required.len() as u8);
        for gate in required {
            self.gate(gate);
        }
    }

    fn snapshot(&mut self, pin: Snapshot) {
        for field in [
            pin.artifact,
            pin.head,
            pin.base,
            pin.scope,
            pin.rubric,
            pin.provider,
            pin.measurement_plan,
        ] {
            self.pin(field);
        }
    }

    fn sample(&mut self, sample: &Sample) {
        self.snapshot(sample.expected);
        self.snapshot(sample.observed);
        let mut reviews = sample.reviews.clone();
        reviews.sort_unstable_by_key(|review| {
            (
                review.principal,
                review.signer,
                review.evidence,
                review.independent,
                verdict(review.verdict),
            )
        });
        self.byte(reviews.len() as u8);
        for review in reviews {
            self.pin(review.principal);
            self.pin(review.signer);
            self.pin(review.evidence);
            self.byte(u8::from(review.independent));
            let (tag, score) = verdict(review.verdict);
            self.byte(tag);
            self.integer(score);
        }
        for measurement in sample.measurements {
            self.option(measurement, Self::measurement);
        }
        for fallback in sample.fallbacks {
            self.option(fallback, |record, fallback| {
                record.pin(fallback.provider);
                record.measurement(fallback.measurement);
            });
        }
    }

    fn measurement(&mut self, value: Measurement) {
        self.integer(value.score);
        self.pin(value.evidence);
    }

    fn fraction(&mut self, value: Fraction) {
        self.0.update(value.numerator.to_be_bytes());
        self.0.update(value.denominator.to_be_bytes());
    }

    fn scores(&mut self, scores: Scores) {
        self.fraction(scores.score);
        for component in scores.components {
            self.option(component, Self::fraction);
        }
    }

    fn reason(&mut self, reason: Reason) {
        self.byte(match reason {
            Reason::Gate(..) => 0,
            Reason::CandidatePin => 1,
            Reason::InputLimit => 2,
            Reason::InvalidPolicy => 3,
            Reason::InvalidReview => 4,
            Reason::RejectedReview => 5,
            Reason::ConflictingReviews => 6,
            Reason::ReviewQuorum => 7,
            Reason::InvalidMeasurement(_) => 8,
            Reason::MissingMeasurement(_) => 9,
            Reason::Comparison(_) => 10,
            Reason::Floor => 11,
            Reason::ProtectedRegression(_) => 12,
            Reason::Score => 13,
            Reason::Absolute => 14,
            Reason::Improvement => 15,
            Reason::NonRegression => 16,
            Reason::AbsoluteAndNonRegression => 17,
            Reason::Ratcheting => 18,
        });
        match reason {
            Reason::Gate(id, state) => {
                self.gate(id);
                self.byte(state as u8);
            }
            Reason::InvalidMeasurement(dimension)
            | Reason::MissingMeasurement(dimension)
            | Reason::ProtectedRegression(dimension) => self.byte(dimension as u8),
            Reason::Comparison(state) => self.byte(state as u8),
            _ => {}
        }
    }
}

fn verdict(value: ReviewVerdict) -> (u8, u16) {
    match value {
        ReviewVerdict::Approve(score) => (0, score),
        ReviewVerdict::Reject => (1, 0),
    }
}
