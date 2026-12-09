const PREVIEW: &str = include_str!("fixtures/predetermined-tree-lifecycle.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_the_lifecycle_qualification_package() {
    assert_eq!(
        tixology_workflow::Package::parse_turtle(PREVIEW).unwrap_err(),
        tixology_workflow::ValidationError::Schema
    );
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::PREVIEW;
    use std::collections::BTreeSet;

    use tixology_workflow::{
        BoundaryFixture, Denied, EventKind, Evidence, Facts, LeaseWindow, Package, SelectionEvent,
        SelectionState, ValidationError,
    };

    const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
    const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";

    fn iri(local: &str) -> String {
        format!("{BUILD}{local}")
    }

    fn lease() -> LeaseWindow<'static> {
        LeaseWindow {
            generation: "generation-2",
            issued_at: 100,
            expires_at: 120,
        }
    }

    fn facts() -> Facts {
        Facts {
            independent_integrator: true,
            integration_authorized: true,
            independent_hold_controller: true,
            independent_maintainer: true,
            rework_available: true,
            ..Facts::new(true, false, true)
        }
    }

    #[test]
    fn start_build_leaves_the_claimed_state() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        let start = iri("start-build");
        let claimed = iri("claimed");
        let accepted_requests = ["claim-11".to_owned()].into();
        let state = SelectionState {
            stage: &claimed,
            revision: 4,
            now: 110,
            last_event_at: 105,
            last_sequence: 11,
            lease: Some(lease()),
            accepted_requests: &accepted_requests,
        };
        let event = SelectionEvent {
            role: BUILDER,
            event: &start,
            kind: EventKind::Signed,
            revision: 4,
            sequence: 12,
            request_id: "start-12",
            lease_generation: Some(lease().generation),
        };
        let proof = &[Evidence::BuilderStart].into();
        let evaluate =
            |state, event, proof: &_| package.evaluate_event(state, event, facts(), proof);
        let transition = evaluate(state, event, proof).unwrap();
        assert_eq!(transition.id(), iri("start-build-transition"));
        assert_eq!(transition.next_state(), iri("in-progress"));
        assert_eq!(
            transition.boundary_fixtures(),
            &[
                BoundaryFixture::HandoffSuccess,
                BoundaryFixture::StaleRevision,
                BoundaryFixture::ExpiredLease,
                BoundaryFixture::DuplicateDelivery,
            ]
            .into()
        );

        for (state, event) in [
            (
                state,
                SelectionEvent {
                    revision: 3,
                    ..event
                },
            ),
            (
                state,
                SelectionEvent {
                    sequence: 11,
                    ..event
                },
            ),
            (
                state,
                SelectionEvent {
                    sequence: 13,
                    ..event
                },
            ),
            (
                SelectionState {
                    last_sequence: u64::MAX,
                    ..state
                },
                SelectionEvent {
                    sequence: 0,
                    ..event
                },
            ),
            (
                state,
                SelectionEvent {
                    request_id: "claim-11",
                    ..event
                },
            ),
            (
                state,
                SelectionEvent {
                    request_id: "",
                    ..event
                },
            ),
            (
                state,
                SelectionEvent {
                    lease_generation: Some("generation-1"),
                    ..event
                },
            ),
            (
                state,
                SelectionEvent {
                    lease_generation: None,
                    ..event
                },
            ),
            (SelectionState { now: 104, ..state }, event),
            (
                SelectionState {
                    now: lease().expires_at,
                    ..state
                },
                event,
            ),
            (
                SelectionState {
                    now: lease().issued_at - 1,
                    last_event_at: 0,
                    ..state
                },
                event,
            ),
        ] {
            assert_eq!(evaluate(state, event, proof).unwrap_err(), Denied::Guard);
        }
        assert_eq!(
            evaluate(
                state,
                SelectionEvent {
                    kind: EventKind::Automatic,
                    ..event
                },
                proof
            )
            .unwrap_err(),
            Denied::EventKind
        );
        let reviewer = iri("ontology-reviewer");
        assert_eq!(
            evaluate(
                state,
                SelectionEvent {
                    role: &reviewer,
                    ..event
                },
                proof
            )
            .unwrap_err(),
            Denied::Unavailable
        );
        assert_eq!(
            evaluate(state, event, &BTreeSet::new()).unwrap_err(),
            Denied::Evidence
        );
        assert_eq!(
            package
                .evaluate(
                    &claimed,
                    BUILDER,
                    &start,
                    EventKind::Signed,
                    Facts {
                        active_role_lease: true,
                        ..Facts::new(true, true, true)
                    },
                    proof
                )
                .unwrap_err(),
            Denied::Guard
        );

        let applied_requests = ["claim-11".to_owned(), event.request_id.to_owned()].into();
        let after = SelectionState {
            stage: transition.next_state(),
            last_event_at: state.now,
            last_sequence: event.sequence,
            accepted_requests: &applied_requests,
            ..state
        };
        assert_eq!(
            evaluate(after, event, proof).unwrap_err(),
            Denied::Unavailable
        );
        assert_eq!(evaluate(state, event, proof).unwrap().id(), transition.id());
    }

    #[test]
    fn fresh_event_is_a_positive_only_guard() {
        let negative = PREVIEW.replace(
            "w:independentHoldController, w:freshEvent ;\n    w:requireFalse w:activeRoleLease .",
            "w:independentHoldController ;\n    w:requireFalse w:activeRoleLease, w:freshEvent .",
        );
        assert_ne!(negative, PREVIEW);
        assert_eq!(
            Package::parse_turtle(&negative).unwrap_err(),
            ValidationError::Schema
        );
    }

    struct Step {
        role: &'static str,
        event: &'static str,
        target: &'static str,
        evidence: &'static [Evidence],
        live_lease: bool,
    }

    fn play(package: &Package, steps: &[Step]) {
        let mut stage = package.initial();
        let mut accepted = BTreeSet::new();
        let mut last_event_at = 100;
        let mut generation = String::new();
        for (index, step) in steps.iter().enumerate() {
            let previous = index as u64;
            let now = 101 + previous;
            let request = format!("req-{index}");
            if step.event.starts_with("claim-") {
                generation = format!("generation-{index}");
            }
            let role = iri(step.role);
            let event = iri(step.event);
            let state = SelectionState {
                stage,
                revision: 4,
                now,
                last_event_at,
                last_sequence: previous,
                lease: step.live_lease.then_some(LeaseWindow {
                    generation: &generation,
                    issued_at: 100,
                    expires_at: 200,
                }),
                accepted_requests: &accepted,
            };
            let event = SelectionEvent {
                role: &role,
                event: &event,
                kind: EventKind::Signed,
                revision: 4,
                sequence: previous + 1,
                request_id: &request,
                lease_generation: step.live_lease.then_some(generation.as_str()),
            };
            let evidence = step.evidence.iter().copied().collect();
            assert_eq!(
                package
                    .evaluate_event(
                        state,
                        SelectionEvent {
                            revision: 3,
                            ..event
                        },
                        facts(),
                        &evidence
                    )
                    .unwrap_err(),
                Denied::Guard,
                "{} accepted a stale revision",
                step.event
            );
            let transition = package
                .evaluate_event(state, event, facts(), &evidence)
                .unwrap_or_else(|error| panic!("{} from {stage}: {error:?}", step.event));
            assert_eq!(transition.next_state(), iri(step.target));
            stage = transition.next_state();
            assert!(accepted.insert(request));
            last_event_at = now;
        }
        assert!(package.is_terminal(stage));
    }

    macro_rules! step {
    ($role:literal, $event:literal, $target:literal, $lease:literal $(, $evidence:ident)*) => {
        Step {
            role: $role,
            event: $event,
            target: $target,
            evidence: &[$(Evidence::$evidence),*],
            live_lease: $lease,
        }
    };
}

    #[test]
    fn signed_lifecycle_preserves_review_closeout_and_checkpointed_hold() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        assert_eq!(package.initial(), iri("design-scoped"));
        #[rustfmt::skip]
    let steps = [
        step!("phase-reviewer", "accept-phase", "enrollment", false, PhaseReview),
        step!("builder", "enroll", "ready", false, WorktreeEnrollment),
        step!("builder", "claim-build", "claimed", true),
        step!("builder", "start-build", "in-progress", true, BuilderStart),
        step!("hold-controller", "request-builder-hold", "hold-requested", true, HoldRequest),
        step!("builder", "acknowledge-builder-hold", "on-hold", true, HoldCheckpoint),
        step!("hold-controller", "resume-builder-hold", "ready", false, ResolvedHold),
        step!("builder", "claim-build", "claimed", true),
        step!("builder", "start-build", "in-progress", true, BuilderStart),
        step!("builder", "submit", "committed", true, Artifact, BuilderStart),
        step!("phase-reviewer", "dispatch-artifact", "ontology-ready", false, CommittedArtifact),
        step!("ontology-reviewer", "claim-ontology-review", "ontology-in-review", true),
        step!("ontology-reviewer", "approve-ontology", "technical-review-ready", true, OntologyReview),
        step!("technical-reviewer", "claim-technical-review", "technical-in-review", true),
        step!("technical-reviewer", "approve-technical", "ready-to-push", true, TechnicalReview),
        step!("integrator", "claim-integration", "integrating", true),
        step!("maintainer", "integration-head-changed", "rework-enrollment", true, ObservedIntegrationHeadChange),
        step!("builder", "enroll-rework", "ready", false, WorktreeEnrollment, ReworkBasis),
        step!("builder", "claim-build", "claimed", true),
        step!("builder", "start-build", "in-progress", true, BuilderStart),
        step!("builder", "submit", "committed", true, Artifact, BuilderStart),
        step!("phase-reviewer", "dispatch-artifact", "ontology-ready", false, CommittedArtifact),
        step!("ontology-reviewer", "claim-ontology-review", "ontology-in-review", true),
        step!("ontology-reviewer", "approve-ontology", "technical-review-ready", true, OntologyReview),
        step!("technical-reviewer", "claim-technical-review", "technical-in-review", true),
        step!("technical-reviewer", "approve-technical", "ready-to-push", true, TechnicalReview),
        step!("integrator", "claim-integration", "integrating", true),
        step!("integrator", "integrate", "closeout-ready", true, VerifiedTaskSingleParentIntegration),
        step!("integrator", "closeout", "done", false, VerifiedTaskCloseout),
    ];
        play(&package, &steps);
    }

    #[test]
    fn review_rejection_requires_independent_evidence_and_routes_to_rework() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        let accepted = ["review-claim".to_owned()].into();
        for (review, required_evidence, wrong_evidence) in [
            (
                "ontology",
                Evidence::OntologyReview,
                Evidence::TechnicalReview,
            ),
            (
                "technical",
                Evidence::TechnicalReview,
                Evidence::OntologyReview,
            ),
        ] {
            let stage = iri(&format!("{review}-in-review"));
            let reviewer = iri(&format!("{review}-reviewer"));
            let request_changes = iri(&format!("request-{review}-changes"));
            let state = SelectionState {
                stage: &stage,
                revision: 4,
                now: 110,
                last_event_at: 105,
                last_sequence: 11,
                lease: Some(lease()),
                accepted_requests: &accepted,
            };
            let event = SelectionEvent {
                role: &reviewer,
                event: &request_changes,
                kind: EventKind::Signed,
                revision: 4,
                sequence: 12,
                request_id: "request-changes",
                lease_generation: Some(lease().generation),
            };
            let evidence = &[required_evidence].into();
            let select =
                |event, facts, proof: &_| package.evaluate_event(state, event, facts, proof);
            assert_eq!(
                select(event, facts(), &[wrong_evidence].into()).unwrap_err(),
                Denied::Evidence
            );
            for denied_facts in [
                Facts {
                    independent_reviewer: false,
                    ..facts()
                },
                Facts {
                    rework_available: false,
                    ..facts()
                },
            ] {
                assert_eq!(
                    select(event, denied_facts, evidence).unwrap_err(),
                    Denied::Guard
                );
            }
            for denied_event in [
                SelectionEvent {
                    lease_generation: Some("superseded"),
                    ..event
                },
                SelectionEvent {
                    revision: 3,
                    ..event
                },
                SelectionEvent {
                    request_id: "review-claim",
                    ..event
                },
            ] {
                assert_eq!(
                    select(denied_event, facts(), evidence).unwrap_err(),
                    Denied::Guard
                );
            }
            assert_eq!(
                select(
                    SelectionEvent {
                        role: BUILDER,
                        ..event
                    },
                    facts(),
                    evidence
                )
                .unwrap_err(),
                Denied::Unavailable
            );
            assert_eq!(
                select(
                    SelectionEvent {
                        kind: EventKind::Automatic,
                        ..event
                    },
                    facts(),
                    evidence
                )
                .unwrap_err(),
                Denied::EventKind
            );
            for inactive_state in [
                SelectionState {
                    lease: None,
                    ..state
                },
                SelectionState {
                    now: lease().expires_at,
                    ..state
                },
            ] {
                assert_eq!(
                    package
                        .evaluate_event(
                            inactive_state,
                            SelectionEvent {
                                lease_generation: None,
                                ..event
                            },
                            facts(),
                            evidence,
                        )
                        .unwrap_err(),
                    Denied::Guard,
                    "{review} rejection accepted without a live lease"
                );
            }
            let transition = select(event, facts(), evidence).unwrap();
            assert_eq!(transition.next_state(), iri("rework-enrollment"));
            assert_eq!(
                transition.operation().unwrap().name(),
                "requestReviewChanges"
            );
            let rework = iri("enroll-rework");
            let accepted_after_review =
                ["review-claim".to_owned(), event.request_id.to_owned()].into();
            let rework_state = SelectionState {
                stage: transition.next_state(),
                now: 111,
                last_event_at: state.now,
                last_sequence: event.sequence,
                lease: None,
                accepted_requests: &accepted_after_review,
                ..state
            };
            let enroll = SelectionEvent {
                role: BUILDER,
                event: &rework,
                sequence: 13,
                request_id: "rework-enrollment",
                lease_generation: None,
                ..event
            };
            assert_eq!(
                package
                    .evaluate_event(
                        rework_state,
                        enroll,
                        facts(),
                        &[Evidence::WorktreeEnrollment].into()
                    )
                    .unwrap_err(),
                Denied::Evidence
            );
            assert_eq!(
                package
                    .evaluate_event(
                        rework_state,
                        enroll,
                        facts(),
                        &[Evidence::WorktreeEnrollment, Evidence::ReworkBasis].into()
                    )
                    .unwrap()
                    .next_state(),
                iri("ready")
            );
        }
    }

    #[test]
    fn held_builder_cannot_advance_or_resume_with_a_live_lease() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        let accepted = BTreeSet::new();
        let hold = iri("hold-requested");
        let held = iri("on-hold");
        let start = iri("start-build");
        let submit = iri("submit");
        let claim = iri("claim-build");
        let acknowledge = iri("acknowledge-builder-hold");
        let resume = iri("resume-builder-hold");
        let controller = iri("hold-controller");
        let state = SelectionState {
            stage: &hold,
            revision: 4,
            now: 110,
            last_event_at: 109,
            last_sequence: 6,
            lease: Some(lease()),
            accepted_requests: &accepted,
        };
        let event = SelectionEvent {
            role: BUILDER,
            event: &acknowledge,
            kind: EventKind::Signed,
            revision: 4,
            sequence: 7,
            request_id: "checkpoint",
            lease_generation: Some(lease().generation),
        };
        let evidence = &[
            Evidence::HoldCheckpoint,
            Evidence::Artifact,
            Evidence::BuilderStart,
        ]
        .into();
        for disallowed in [&start, &submit, &claim] {
            assert_eq!(
                package
                    .evaluate_event(
                        state,
                        SelectionEvent {
                            event: disallowed,
                            ..event
                        },
                        facts(),
                        evidence
                    )
                    .unwrap_err(),
                Denied::Unavailable
            );
        }
        assert_eq!(
            package
                .evaluate_event(
                    SelectionState {
                        now: lease().expires_at,
                        ..state
                    },
                    event,
                    facts(),
                    evidence,
                )
                .unwrap_err(),
            Denied::Guard
        );
        for generation in [event.lease_generation, Some("generation-1"), None] {
            assert_eq!(
                package
                    .evaluate_event(
                        SelectionState {
                            stage: &held,
                            ..state
                        },
                        SelectionEvent {
                            event: &resume,
                            role: &controller,
                            lease_generation: generation,
                            ..event
                        },
                        facts(),
                        &[Evidence::ResolvedHold].into(),
                    )
                    .unwrap_err(),
                Denied::Guard
            );
        }
    }
}
