use std::collections::{BTreeMap, BTreeSet};

use super::{Error, Field, GateRules, Level, ResolvedPolicy, Source, WorkPin};
use crate::{
    quality::{self, Assessment, Comparison, EvidenceGate, Outcome, Pin, Policy, Sample},
    ratchet::{FloorPin, Ratchet},
};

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RatchetFloorSource {
    pub scope: Pin,
    /// Zero identifies the approved starting floor.
    pub receipt_version: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Requirements {
    pub pinned_policy: Pin,
    pub current_policy: Pin,
    pub gates: GateRules,
    pub gate_sources: BTreeMap<Pin, PolicySource>,
    pub floor_source: PolicySource,
    pub ratchet_floor_source: Option<RatchetFloorSource>,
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
        ratchet_floor_source: None,
    }
}

/// Check gates and current authority just before an effect. Use the active
/// policy as the pin for new work. Use the stored pin for pending work.
pub fn check_execution(
    pin: &ResolvedPolicy,
    active: &ResolvedPolicy,
    request: &Execution<'_>,
) -> Result<Requirements, Error> {
    check(pin, active, request, None)
}

/// For a ratcheted scope, use the current scoped state under the same host
/// transaction or lock as the protected effect.
pub fn check_execution_with_ratchet(
    pin: &ResolvedPolicy,
    active: &ResolvedPolicy,
    request: &Execution<'_>,
    current: &Ratchet,
    pending: FloorPin,
) -> Result<Requirements, Error> {
    check(pin, active, request, Some((current, pending)))
}

fn check(
    pin: &ResolvedPolicy,
    active: &ResolvedPolicy,
    request: &Execution<'_>,
    ratchet: Option<(&Ratchet, FloorPin)>,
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
    let mut required = requirements(pin, active);
    if let Some((current, pending)) = ratchet {
        if pending != current.pin(active.digest()) {
            return Err(Error::StalePolicy);
        }
        if current.floor() > required.gates.score_floor {
            required.gates.score_floor = current.floor();
            let (level, source) = active
                .source(Field::Gates)
                .expect("resolved policy has gates");
            required.floor_source = PolicySource {
                policy: active.digest(),
                level,
                source,
            };
            required.ratchet_floor_source = Some(RatchetFloorSource {
                scope: current.scope(),
                receipt_version: current.floor_version(),
            });
        }
    }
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
    if required.gates.score_floor > 0 || ratchet.is_some() {
        let reviewed = request.quality.ok_or(Error::Quality)?;
        let evidence = verified_quality(request.expected, reviewed)?;
        if ratchet.is_some_and(|(current, _)| evidence.candidate_pin.scope != current.scope()) {
            return Err(Error::Quality);
        }
        let score = evidence.candidate.ok_or(Error::Quality)?.score.parts();
        if i128::from(score.0) < i128::from(required.gates.score_floor) * i128::from(score.1) {
            return Err(Error::QualityFloor {
                required: required.gates.score_floor,
                policy: required.floor_source.policy,
            });
        }
    }
    Ok(required)
}

pub(crate) fn verified_quality(
    work: &WorkPin,
    reviewed: &ReviewedQuality<'_>,
) -> Result<Assessment, Error> {
    if reviewed.work != work || reviewed.policy.digest != work.policy {
        return Err(Error::Quality);
    }
    let evidence = quality::evaluate(
        reviewed.policy,
        reviewed.baseline,
        reviewed.candidate,
        reviewed.comparison,
        reviewed.gates,
    );
    if evidence.outcome != Outcome::Pass
        || evidence.decision_digest != Some(reviewed.decision_digest)
        || evidence.policy_digest != work.policy
        || evidence.candidate_pin.artifact != work.artifact
        || evidence.candidate_pin.head != work.head
    {
        return Err(Error::Quality);
    }
    Ok(evidence)
}
