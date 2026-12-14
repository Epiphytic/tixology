//! Run local, deterministic boundary fixtures against resolved preview packages.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use super::{DEVELOPMENT, REVIEW, Step, resolution::ResolvedPackage};
use crate::{
    AdapterOperation, BoundaryFixture, Denied, EventKind, Facts, Guard, LeaseWindow, Package,
    SelectionEvent, SelectionState,
};

pub const VERSION: u32 = 1;

pub fn source_digest() -> [u8; 32] {
    Sha256::digest(include_bytes!("qualification.rs")).into()
}

pub struct Trial {
    pub approval_gate_enabled: bool,
    pub handoff_state: String,
    pub output_state: String,
    pub transitions: Vec<TrialTransition>,
}

pub struct TrialTransition {
    pub package: String,
    pub transition: String,
    pub fixtures: Vec<BoundaryFixture>,
}

/// Exercise the exact selected development and independent review edges. The
/// fixtures provide synthetic facts and evidence and make no durable effects.
pub fn run(resolved: &[ResolvedPackage<'_>], gate: bool) -> Result<Trial, String> {
    let [development, review] = resolved else {
        return Err("qualification requires the development and review handoff".into());
    };
    let [entry] = development.contract.inputs.as_slice() else {
        return Err("qualification requires one development input".into());
    };
    let ([handoff], [review_input]) = (
        development.outputs.as_slice(),
        review.contract.inputs.as_slice(),
    ) else {
        return Err("qualification requires one handoff port".into());
    };
    handoff
        .check_handoff(review_input)
        .map_err(|error| error.to_string())?;
    let [output] = review.outputs.as_slice() else {
        return Err("qualification requires one selected review output".into());
    };
    if !review
        .steps
        .iter()
        .any(|step| step.operation == Some(AdapterOperation::ReviewTechnical))
    {
        return Err("qualification requires independent technical review".into());
    }
    let mut stage = entry.state.clone();
    let mut transitions = Vec::new();
    for segment in resolved {
        let source = [DEVELOPMENT, REVIEW]
            .into_iter()
            .find(|source| {
                <[u8; 32]>::from(Sha256::digest(source)) == segment.contract.source_sha256
            })
            .ok_or("unknown qualification package source")?;
        let package = Package::parse_turtle(source).map_err(|error| error.to_string())?;
        if package.digest() != &segment.contract.package_digest {
            return Err("qualification source does not match package digest".into());
        }
        // A replacement role uses its own lease and accepted-intake state. Only
        // the selected state crosses the port into the next package.
        for step in &segment.steps {
            stage = exercise(&package, step, &stage, gate)?;
            transitions.push(TrialTransition {
                package: package.id().to_owned(),
                transition: step.transition.clone(),
                fixtures: step.fixtures.clone(),
            });
        }
        if !segment.outputs.iter().any(|port| port.state == stage) {
            return Err("qualification did not reach the resolved output".into());
        }
    }
    Ok(Trial {
        approval_gate_enabled: gate,
        handoff_state: handoff.state.clone(),
        output_state: output.state.clone(),
        transitions,
    })
}

fn exercise(package: &Package, step: &Step, stage: &str, gate: bool) -> Result<String, String> {
    let lease = step
        .required_true
        .contains(&Guard::ActiveRoleLease)
        .then_some(LeaseWindow {
            generation: &step.role,
            issued_at: 10,
            expires_at: 20,
        });
    let prior = BTreeSet::new();
    let state = SelectionState {
        stage,
        revision: 2,
        now: 11,
        last_event_at: 10,
        last_sequence: 4,
        lease,
        accepted_requests: &prior,
    };
    let event = SelectionEvent {
        role: &step.role,
        event: &step.event,
        kind: EventKind::Signed,
        revision: state.revision,
        sequence: state.last_sequence + 1,
        request_id: &step.transition,
        lease_generation: lease.map(|lease| lease.generation),
    };
    let accepted = BTreeSet::from([event.request_id.to_owned()]);
    let facts = Facts {
        approval_gate_enabled: gate,
        ..Facts::new(true, true, true)
    };
    let supplied = step.evidence.iter().copied().collect();
    let evaluate = |state, event, facts| package.evaluate_event(state, event, facts, &supplied);
    let error = |fixture| format!("qualification failed for {} ({fixture})", step.transition);
    let selected = evaluate(state, event, facts).map_err(|_| error("handoffSuccess"))?;
    if selected.id() != step.transition
        || selected.next_state() != step.to
        || selected.operation() != step.operation
    {
        return Err(error("selected transition differs from lock"));
    }
    if !step.evidence.is_empty()
        && !matches!(
            package.evaluate_event(state, event, facts, &BTreeSet::new()),
            Err(Denied::Evidence)
        )
    {
        return Err(error("missing evidence"));
    }
    if step.required_true.contains(&Guard::IndependentReviewer)
        && !matches!(
            evaluate(
                state,
                event,
                Facts {
                    independent_reviewer: false,
                    ..facts
                }
            ),
            Err(Denied::Guard)
        )
    {
        return Err(error("reviewer independence"));
    }
    for &fixture in &step.fixtures {
        let passed = match fixture {
            BoundaryFixture::HandoffSuccess => true,
            BoundaryFixture::StaleRevision => matches!(
                evaluate(
                    state,
                    SelectionEvent {
                        revision: 1,
                        ..event
                    },
                    facts
                ),
                Err(Denied::Guard)
            ),
            BoundaryFixture::DuplicateDelivery => {
                matches!(
                    evaluate(
                        SelectionState {
                            accepted_requests: &accepted,
                            ..state
                        },
                        event,
                        facts
                    ),
                    Err(Denied::Guard)
                )
            }
            BoundaryFixture::ExpiredLease => lease.is_some_and(|lease| {
                matches!(
                    evaluate(
                        SelectionState {
                            now: lease.expires_at,
                            ..state
                        },
                        event,
                        facts
                    ),
                    Err(Denied::Guard)
                )
            }),
            BoundaryFixture::ApprovalGateEnabled => gate,
            BoundaryFixture::ApprovalGateDisabled => !gate,
            _ => return Err(error("unsupported qualification fixture")),
        };
        if !passed {
            return Err(error(fixture.name()));
        }
    }
    Ok(selected.next_state().to_owned())
}
