use std::collections::{BTreeMap, BTreeSet};

use super::{Error, Field, GateRules, Level, ResolvedPolicy, Source, WorkPin};
use crate::quality::{self, Comparison, EvidenceGate, Outcome, Pin, Policy, Sample};

#[derive(Clone, Debug, Default)]
pub struct Emergency {
    pub suspended: bool,
    pub revoked_keys: BTreeSet<Pin>,
    pub revoked_grants: BTreeSet<Pin>,
}

impl Emergency {
    pub(super) fn check(&self, key: Pin, grant: Pin) -> Result<(), Error> {
        if self.suspended {
            return Err(Error::Suspension);
        }
        if self.revoked_keys.contains(&key) || self.revoked_grants.contains(&grant) {
            return Err(Error::Revoked);
        }
        Ok(())
    }
}

/// Current authenticated executor grant, read from the host before an effect.
#[derive(Clone, Debug)]
pub struct ExecutionGrant {
    pub id: Pin,
    pub key: Pin,
    pub operation: Pin,
    pub work: WorkPin,
    pub valid_from: i64,
    pub valid_until: i64,
}

/// Authenticated quality receipt and the verified inputs needed to recompute it.
/// The caller must authenticate the binding to the exact work and decision digest.
pub struct ReviewedQuality<'a> {
    pub work: &'a WorkPin,
    pub decision_digest: Pin,
    pub policy: &'a Policy,
    pub baseline: Option<&'a Sample>,
    pub candidate: &'a Sample,
    pub comparison: Comparison,
    pub gates: &'a [EvidenceGate],
}

pub struct Execution<'a> {
    pub expected: &'a WorkPin,
    pub observed: &'a WorkPin,
    pub actor_key: Pin,
    pub operation: Pin,
    pub grant: Option<&'a ExecutionGrant>,
    pub emergency: &'a Emergency,
    pub now: i64,
    pub passed_gates: &'a BTreeSet<Pin>,
    pub quality: Option<&'a ReviewedQuality<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicySource {
    pub policy: Pin,
    pub level: Level,
    pub source: Source,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Requirements {
    pub pinned_policy: Pin,
    pub current_policy: Pin,
    pub gates: GateRules,
    pub gate_sources: BTreeMap<Pin, PolicySource>,
    pub floor_source: PolicySource,
}

/// Describe effective gate requirements even when execution is denied.
pub fn requirements(pin: &ResolvedPolicy, active: &ResolvedPolicy) -> Requirements {
    let origin = |policy: &ResolvedPolicy| {
        let (level, source) = policy
            .source(Field::Gates)
            .expect("resolved policy has gates");
        PolicySource {
            policy: policy.digest(),
            level,
            source,
        }
    };
    let pinned_source = origin(pin);
    let current_source = origin(active);
    let gates = pin.gates().combine(active.gates());
    let gate_sources = gates
        .required
        .iter()
        .map(|&gate| {
            let source = if pin.gates().required.contains(&gate) {
                pinned_source
            } else {
                current_source
            };
            (gate, source)
        })
        .collect();
    let floor_source = if active.gates().score_floor > pin.gates().score_floor {
        current_source
    } else {
        pinned_source
    };
    Requirements {
        pinned_policy: pin.digest(),
        current_policy: active.digest(),
        gates,
        gate_sources,
        floor_source,
    }
}

/// Check gates and current authority just before an effect. Use the active
/// policy as the pin for new work. Use the stored pin for pending work.
pub fn check_execution(
    pin: &ResolvedPolicy,
    active: &ResolvedPolicy,
    request: &Execution<'_>,
) -> Result<Requirements, Error> {
    if request.emergency.suspended {
        return Err(Error::Suspension);
    }
    if request.observed != request.expected || request.expected.policy != pin.digest() {
        return Err(Error::StalePolicy);
    }
    let grant = request.grant.ok_or(Error::MissingGrant)?;
    if grant.key != request.actor_key
        || grant.operation != request.operation
        || grant.work != *request.expected
        || !(grant.valid_from..grant.valid_until).contains(&request.now)
    {
        return Err(Error::MissingGrant);
    }
    request.emergency.check(grant.key, grant.id)?;
    let required = requirements(pin, active);
    if let Some(&gate) = required
        .gates
        .required
        .difference(request.passed_gates)
        .next()
    {
        return Err(Error::MissingGate {
            gate,
            policy: required.gate_sources[&gate].policy,
        });
    }
    if required.gates.score_floor > 0 {
        let reviewed = request.quality.ok_or(Error::Quality)?;
        if reviewed.work != request.expected || reviewed.policy.digest != pin.digest() {
            return Err(Error::Quality);
        }
        let evidence = quality::evaluate(
            reviewed.policy,
            reviewed.baseline,
            reviewed.candidate,
            reviewed.comparison,
            reviewed.gates,
        );
        let score = evidence.candidate.ok_or(Error::Quality)?.score.parts();
        if evidence.outcome != Outcome::Pass
            || evidence.decision_digest != Some(reviewed.decision_digest)
            || evidence.policy_digest != pin.digest()
            || evidence.candidate_pin.artifact != request.expected.artifact
            || evidence.candidate_pin.head != request.expected.head
        {
            return Err(Error::Quality);
        }
        if score.0 < i64::from(required.gates.score_floor) * score.1 {
            return Err(Error::QualityFloor {
                required: required.gates.score_floor,
                policy: required.floor_source.policy,
            });
        }
    }
    Ok(required)
}
