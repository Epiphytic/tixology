const PREVIEW: &str = include_str!("fixtures/predetermined-tree-lifecycle.ttl");
const CLAIM_PREVIEW: &str =
    include_str!("../packages/predetermined-tree-lifecycle-claim-preview.ttl");
const WORKING_PREVIEW: &str =
    include_str!("../packages/predetermined-tree-lifecycle-working-preview.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_the_lifecycle_qualification_package() {
    for source in [PREVIEW, CLAIM_PREVIEW, WORKING_PREVIEW] {
        assert_eq!(
            tixology_workflow::Package::parse_turtle(source).unwrap_err(),
            tixology_workflow::ValidationError::Schema
        );
    }
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::{CLAIM_PREVIEW, PREVIEW, WORKING_PREVIEW};
    use std::collections::BTreeSet;

    use tixology_workflow::{
        ArchivedPackage, BoundaryFixture, Denied, EventKind, Evidence, Facts, LeaseWindow, Package,
        SelectionEvent, SelectionState, ValidationError,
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
    fn staged_builder_expiry_returns_claimed_work_to_ready() {
        let package = Package::parse_turtle(CLAIM_PREVIEW).unwrap();
        assert_eq!(
            package.id(),
            "https://tixology.dev/workflows/predetermined-tree-lifecycle-preview"
        );
        assert_eq!(package.version(), "0.4.0-preview");
        assert_eq!(
            package
                .digest()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63"
        );
        let claimed = iri("claimed");
        let controller = iri("hold-controller");
        let expiry = iri("expire-builder-claim");
        let accepted_requests = ["claim-3".to_owned()].into();
        let state = SelectionState {
            stage: &claimed,
            revision: 4,
            now: lease().expires_at,
            last_event_at: 105,
            last_sequence: 3,
            lease: Some(lease()),
            accepted_requests: &accepted_requests,
        };
        let event = SelectionEvent {
            role: &controller,
            event: &expiry,
            kind: EventKind::Automatic,
            revision: 4,
            sequence: 4,
            request_id: "expire-4",
            lease_generation: None,
        };
        let evaluate =
            |state, event| package.evaluate_event(state, event, facts(), &BTreeSet::new());
        let transition = evaluate(state, event).unwrap();
        assert_eq!(transition.id(), iri("expire-builder-claim-transition"));
        assert_eq!(transition.next_state(), iri("ready"));
        assert_eq!(
            evaluate(
                SelectionState {
                    now: state.now - 1,
                    ..state
                },
                SelectionEvent {
                    lease_generation: Some(lease().generation),
                    ..event
                },
            )
            .unwrap_err(),
            Denied::Guard
        );
        assert_eq!(
            evaluate(
                state,
                SelectionEvent {
                    revision: 3,
                    ..event
                }
            )
            .unwrap_err(),
            Denied::Guard
        );
        assert_eq!(
            evaluate(
                state,
                SelectionEvent {
                    sequence: 3,
                    ..event
                }
            )
            .unwrap_err(),
            Denied::Guard
        );
    }

    #[test]
    fn expired_working_roles_require_an_unconfirmed_hold() {
        let package = Package::parse_turtle(WORKING_PREVIEW).unwrap();
        assert_eq!(package.version(), "0.5.0-preview");
        assert_eq!(
            package.id(),
            "https://tixology.dev/workflows/predetermined-tree-lifecycle-preview"
        );
        assert_eq!(
            package
                .digest()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
        );
        let controller = iri("hold-controller");
        let expiry = iri("expire-working-role");
        let accepted_requests = ["started-6".to_owned()].into();
        for (working, held) in [
            ("in-progress", "builder-hold-unconfirmed"),
            ("ontology-in-review", "ontology-in-review-hold-unconfirmed"),
            (
                "technical-in-review",
                "technical-in-review-hold-unconfirmed",
            ),
            ("integrating", "integrating-hold-unconfirmed"),
        ] {
            let working = iri(working);
            let state = SelectionState {
                stage: &working,
                revision: 4,
                now: lease().expires_at,
                last_event_at: 105,
                last_sequence: 6,
                lease: Some(lease()),
                accepted_requests: &accepted_requests,
            };
            let event = SelectionEvent {
                role: &controller,
                event: &expiry,
                kind: EventKind::Automatic,
                revision: 4,
                sequence: 7,
                request_id: "working-expiry-7",
                lease_generation: None,
            };
            let proof = &[Evidence::ResolvedHold].into();
            let evaluate =
                |state, event, proof: &_| package.evaluate_event(state, event, facts(), proof);
            assert_eq!(
                evaluate(state, event, proof).unwrap().next_state(),
                iri(held)
            );
            let replayed = SelectionEvent {
                request_id: "started-6",
                ..event
            };
            assert_eq!(evaluate(state, replayed, proof).unwrap_err(), Denied::Guard);
            assert_eq!(
                evaluate(state, event, &BTreeSet::new()).unwrap_err(),
                Denied::Evidence
            );
            assert_eq!(
                evaluate(
                    SelectionState {
                        now: state.now - 1,
                        ..state
                    },
                    SelectionEvent {
                        lease_generation: Some(lease().generation),
                        ..event
                    },
                    proof
                )
                .unwrap_err(),
                Denied::Guard
            );
            assert_eq!(
                evaluate(
                    state,
                    SelectionEvent {
                        revision: 3,
                        ..event
                    },
                    proof
                )
                .unwrap_err(),
                Denied::Guard
            );
        }
    }

    #[test]
    fn staged_unconfirmed_builder_hold_resumes_to_a_fresh_claim() {
        let package = Package::parse_turtle(WORKING_PREVIEW).unwrap();
        let held = iri("builder-hold-unconfirmed");
        let ready = iri("ready");
        let controller = iri("hold-controller");
        let resume = iri("resume-builder-hold");
        let claim = iri("claim-build");
        let proof = [Evidence::ResolvedHold].into();
        let requests = BTreeSet::new();
        let no_evidence = BTreeSet::new();
        let state = SelectionState {
            stage: &held,
            revision: 4,
            now: 121,
            last_event_at: 120,
            last_sequence: 7,
            lease: Some(lease()),
            accepted_requests: &requests,
        };
        let event = SelectionEvent {
            role: &controller,
            event: &resume,
            kind: EventKind::Signed,
            revision: 4,
            sequence: 8,
            request_id: "resume-8",
            lease_generation: None,
        };
        assert_eq!(
            package
                .evaluate_event(state, event, facts(), &no_evidence)
                .unwrap_err(),
            Denied::Evidence
        );
        assert_eq!(
            package
                .evaluate_event(
                    state,
                    SelectionEvent {
                        lease_generation: Some(lease().generation),
                        ..event
                    },
                    facts(),
                    &proof,
                )
                .unwrap_err(),
            Denied::Guard
        );
        assert_eq!(
            package
                .evaluate_event(state, event, facts(), &proof)
                .unwrap()
                .next_state(),
            ready
        );

        let accepted = [event.request_id.to_owned()].into();
        let released = SelectionState {
            stage: &ready,
            now: 122,
            last_event_at: state.now,
            last_sequence: event.sequence,
            lease: None,
            accepted_requests: &accepted,
            ..state
        };
        // A delivered resume cannot select a second transition.
        assert_eq!(
            package
                .evaluate_event(released, event, facts(), &proof)
                .unwrap_err(),
            Denied::Unavailable
        );
        let replacement = LeaseWindow {
            generation: "generation-3",
            issued_at: released.now,
            expires_at: 150,
        };
        let claiming = SelectionState {
            lease: Some(replacement),
            ..released
        };
        let fresh_claim = SelectionEvent {
            role: BUILDER,
            event: &claim,
            sequence: 9,
            request_id: "claim-9",
            lease_generation: Some(replacement.generation),
            ..event
        };
        assert_eq!(
            package
                .evaluate_event(
                    claiming,
                    SelectionEvent {
                        lease_generation: Some(lease().generation),
                        ..fresh_claim
                    },
                    facts(),
                    &no_evidence,
                )
                .unwrap_err(),
            Denied::Guard
        );
        assert_eq!(
            package
                .evaluate_event(
                    claiming,
                    SelectionEvent {
                        request_id: event.request_id,
                        ..fresh_claim
                    },
                    facts(),
                    &no_evidence,
                )
                .unwrap_err(),
            Denied::Guard
        );
        assert_eq!(
            package
                .evaluate_event(claiming, fresh_claim, facts(), &no_evidence)
                .unwrap()
                .next_state(),
            iri("claimed")
        );
    }

    #[test]
    fn start_build_leaves_the_claimed_state() {
        for source in [PREVIEW, CLAIM_PREVIEW, WORKING_PREVIEW] {
            assert_start_build_requires_current_lease_and_evidence(
                &Package::parse_turtle(source).unwrap(),
            );
        }
    }

    fn assert_start_build_requires_current_lease_and_evidence(package: &Package) {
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

    #[derive(Clone, Copy)]
    struct Step {
        role: &'static str,
        event: &'static str,
        target: &'static str,
        evidence: &'static [Evidence],
        live_lease: bool,
    }

    fn play(package: &Package, steps: &[Step]) {
        play_with_policy(package, steps, facts());
    }

    fn play_with_policy(package: &Package, steps: &[Step], facts: Facts) {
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
                        facts,
                        &evidence
                    )
                    .unwrap_err(),
                Denied::Guard,
                "{} accepted a stale revision",
                step.event
            );
            let transition = package
                .evaluate_event(state, event, facts, &evidence)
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

    fn check_declared_boundaries(package: &Package, source: &str) {
        use BoundaryFixture::*;
        let archive = ArchivedPackage::parse_turtle(source).unwrap();
        assert_eq!(&archive.digest, package.digest());
        let accepted_requests = ["delivered".to_owned()].into();
        for edge in archive.steps {
            let (_, _, transition) = package
                .steps_at(&edge.from)
                .find(|(_, _, step)| step.id() == edge.id)
                .unwrap();
            let fixtures = transition.boundary_fixtures();
            for required in [HandoffSuccess, StaleRevision, DuplicateDelivery] {
                assert!(fixtures.contains(&required), "{}: {required:?}", edge.id);
            }
            let active_lease = fixtures.contains(&ExpiredLease);
            let state = SelectionState {
                stage: &edge.from,
                revision: 7,
                now: 110,
                last_event_at: 105,
                last_sequence: 3,
                lease: active_lease.then(lease),
                accepted_requests: &accepted_requests,
            };
            let event = SelectionEvent {
                role: &edge.role,
                event: &edge.event,
                kind: EventKind::Signed,
                revision: 7,
                sequence: 4,
                request_id: "new-request",
                lease_generation: active_lease.then_some(lease().generation),
            };
            let approval_gate_enabled = fixtures.contains(&ApprovalGateEnabled)
                || ["request-approval", "approve-task", "reject-task"]
                    .iter()
                    .any(|name| edge.event == iri(name));
            let facts = Facts {
                approval_gate_enabled,
                ..facts()
            };
            let select = |state, event, facts| {
                package.evaluate_event(state, event, facts, transition.evidence())
            };
            assert_eq!(
                select(state, event, facts)
                    .unwrap_or_else(|error| panic!("{}: {error:?}", edge.id))
                    .id(),
                edge.id
            );
            use Evidence::{
                ApprovedTaskAuthorization, TaskAuthorizationDecision, TaskAuthorizationRequest,
                TechnicalReview,
            };
            let required: &[Evidence] = match edge.id.strip_prefix(BUILD) {
                Some("approve-technical-with-gate-transition") => &[TechnicalReview],
                Some("request-approval-transition") => &[TaskAuthorizationRequest],
                Some("approve-task-transition") => {
                    &[TaskAuthorizationDecision, ApprovedTaskAuthorization]
                }
                Some("reject-task-transition") => &[TaskAuthorizationDecision],
                _ => &[],
            };
            if !required.is_empty() {
                let mut invalid_facts = vec![(
                    "independent reviewer",
                    Facts {
                        independent_reviewer: false,
                        ..facts
                    },
                )];
                if edge.event != iri("approve-technical") {
                    invalid_facts.push((
                        "enabled approval gate",
                        Facts {
                            approval_gate_enabled: false,
                            ..facts
                        },
                    ));
                }
                if edge.event == iri("reject-task") {
                    invalid_facts.push((
                        "available rework",
                        Facts {
                            rework_available: false,
                            ..facts
                        },
                    ));
                }
                for (missing, invalid) in invalid_facts {
                    assert_eq!(
                        select(state, event, invalid).map(|chosen| chosen.id()),
                        Err(Denied::Guard),
                        "{} without {missing}",
                        edge.id
                    );
                }
                let evidence = required.iter().copied().collect();
                assert_eq!(
                    package
                        .evaluate_event(state, event, facts, &evidence)
                        .unwrap()
                        .id(),
                    edge.id
                );
                for missing in required {
                    let mut incomplete = evidence.clone();
                    incomplete.remove(missing);
                    assert_eq!(
                        package
                            .evaluate_event(state, event, facts, &incomplete)
                            .map(|chosen| chosen.id()),
                        Err(Denied::Evidence),
                        "{} without {missing:?}",
                        edge.id
                    );
                }
            }
            for invalid in [
                SelectionEvent {
                    revision: 6,
                    ..event
                },
                SelectionEvent {
                    request_id: "delivered",
                    ..event
                },
            ] {
                assert_eq!(
                    select(state, invalid, facts).unwrap_err(),
                    Denied::Guard,
                    "{}",
                    edge.id
                );
            }
            if active_lease {
                let expired = SelectionState {
                    now: lease().expires_at,
                    ..state
                };
                assert_eq!(
                    select(expired, event, facts).unwrap_err(),
                    Denied::Guard,
                    "{}",
                    edge.id
                );
            }
            if fixtures.contains(&ApprovalGateEnabled) || fixtures.contains(&ApprovalGateDisabled) {
                let opposite_policy = Facts {
                    approval_gate_enabled: !approval_gate_enabled,
                    ..facts
                };
                assert_ne!(select(state, event, opposite_policy).unwrap().id(), edge.id);
            }
        }
    }

    #[test]
    fn standalone_packages_cover_both_intakes_and_reach_closeout() {
        for (file, intake) in [
            (
                "predetermined-tree-lifecycle-preview.ttl",
                step!(
                    "phase-reviewer",
                    "accept-phase",
                    "enrollment",
                    false,
                    PhaseReview
                ),
            ),
            (
                "suggestion-pool-lifecycle-preview.ttl",
                step!(
                    "tix-reviewer",
                    "accept-suggestion",
                    "enrollment",
                    false,
                    TixReview
                ),
            ),
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("packages")
                .join(file);
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let package = Package::parse_turtle(&source).unwrap();
            assert_eq!(package.version(), "0.3.0-preview");
            check_declared_boundaries(&package, &source);

            #[rustfmt::skip]
            let build_and_review = [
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
                step!("hold-controller", "request-role-hold", "ontology-in-review-hold-requested", true, HoldRequest),
                step!("hold-controller", "expire-role-hold", "ontology-in-review-hold-unconfirmed", false, ResolvedHold),
                step!("hold-controller", "resume-role-hold", "ontology-ready", false, ResolvedHold),
                step!("ontology-reviewer", "claim-ontology-review", "ontology-in-review", true),
                step!("ontology-reviewer", "approve-ontology", "technical-review-ready", true, OntologyReview),
                step!("technical-reviewer", "claim-technical-review", "technical-in-review", true),
            ];
            #[rustfmt::skip]
            let approval_request = [
                step!("technical-reviewer", "approve-technical", "approval-request-ready", true, TechnicalReview),
                step!("phase-reviewer", "request-approval", "waiting-for-approval", false, TaskAuthorizationRequest),
            ];
            #[rustfmt::skip]
            let integrate_and_close = [
                step!("integrator", "claim-integration", "integrating", true),
                step!("integrator", "integrate", "closeout-ready", true, VerifiedTaskSingleParentIntegration),
                step!("integrator", "closeout", "done", false, VerifiedTaskCloseout),
            ];
            for (approval_gate_enabled, reject_first) in
                [(false, false), (true, false), (true, true)]
            {
                let mut steps = vec![
                    intake,
                    step!("builder", "enroll", "ready", false, WorktreeEnrollment),
                ];
                steps.extend(build_and_review);
                if approval_gate_enabled {
                    steps.extend(approval_request);
                    if reject_first {
                        steps.extend([
                            step!(
                                "approver",
                                "reject-task",
                                "rework-enrollment",
                                false,
                                TaskAuthorizationDecision
                            ),
                            step!(
                                "builder",
                                "enroll-rework",
                                "ready",
                                false,
                                WorktreeEnrollment,
                                ReworkBasis
                            ),
                        ]);
                        steps.extend(build_and_review);
                        steps.extend(approval_request);
                    }
                    steps.push(step!(
                        "approver",
                        "approve-task",
                        "ready-to-push",
                        false,
                        TaskAuthorizationDecision,
                        ApprovedTaskAuthorization
                    ));
                } else {
                    steps.push(step!(
                        "technical-reviewer",
                        "approve-technical",
                        "ready-to-push",
                        true,
                        TechnicalReview
                    ));
                }
                steps.extend(integrate_and_close);
                play_with_policy(
                    &package,
                    &steps,
                    Facts {
                        approval_gate_enabled,
                        ..facts()
                    },
                );
            }
        }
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
    fn non_builder_hold_resolution_restores_the_same_stage_through_a_fresh_claim() {
        let source = PREVIEW.replace("0.1.0-qualification", "0.2.0-role-hold-qualification");
        let companion = include_str!("fixtures/predetermined-tree-role-hold.ttl");
        let package = Package::parse_turtle(&format!("{source}\n{companion}")).unwrap();
        let original = Package::parse_turtle(PREVIEW).unwrap();
        assert_ne!(package.digest(), original.digest());
        let accepted = BTreeSet::new();

        for (role_name, active, ready, claim, advance) in [
            (
                "ontology-reviewer",
                "ontology-in-review",
                "ontology-ready",
                "claim-ontology-review",
                "approve-ontology",
            ),
            (
                "technical-reviewer",
                "technical-in-review",
                "technical-review-ready",
                "claim-technical-review",
                "approve-technical",
            ),
            (
                "integrator",
                "integrating",
                "ready-to-push",
                "claim-integration",
                "integrate",
            ),
        ] {
            let pending = format!("{active}-hold-requested");
            let confirmed = format!("{active}-hold-confirmed");
            let unconfirmed = format!("{active}-hold-unconfirmed");
            let evaluate = |stage: &str,
                            (actor, name, proof): (&str, &str, Option<Evidence>),
                            (now, window, generation),
                            guard_facts,
                            sequence| {
                package
                    .evaluate_event(
                        SelectionState {
                            stage: &iri(stage),
                            revision: 4,
                            now,
                            last_event_at: 109,
                            last_sequence: 6,
                            lease: window,
                            accepted_requests: &accepted,
                        },
                        SelectionEvent {
                            role: &iri(actor),
                            event: &iri(name),
                            kind: EventKind::Signed,
                            revision: 4,
                            sequence,
                            request_id: "next-event",
                            lease_generation: generation,
                        },
                        guard_facts,
                        &proof.into_iter().collect(),
                    )
                    .map(|transition| transition.next_state())
            };
            let live = (110, Some(lease()), Some(lease().generation));
            let wrong_generation = (110, live.1, Some("fenced-generation"));
            let expired = (lease().expires_at, live.1, None);
            let released = (110, None, None);
            let released_old_generation = (110, None, live.2);
            let replacement = LeaseWindow {
                generation: "generation-3",
                issued_at: 120,
                expires_at: 140,
            };

            let request = Some(Evidence::HoldRequest);
            let checkpoint = Some(Evidence::HoldCheckpoint);
            let resolved = Some(Evidence::ResolvedHold);
            let hold = ("hold-controller", "request-role-hold", request);
            let acknowledge = (role_name, "acknowledge-role-hold", checkpoint);
            let expire = ("hold-controller", "expire-role-hold", resolved);
            let force = ("hold-controller", "force-role-hold", request);
            let resume = ("hold-controller", "resume-role-hold", resolved);
            let reclaim = (role_name, claim, None);
            let select = |stage: &str, event, clock| evaluate(stage, event, clock, facts(), 7);

            assert!(
                original
                    .steps_at(&iri(active))
                    .all(|(_, event, _)| event != iri(hold.1)),
                "{active} declares a role hold in the original package"
            );
            assert_eq!(select(active, hold, live), Ok(iri(&pending).as_str()));
            let conflicted = Facts {
                independent_hold_controller: false,
                ..facts()
            };
            assert_eq!(
                evaluate(active, hold, live, conflicted, 7),
                Err(Denied::Guard)
            );
            assert_eq!(
                select(&pending, (role_name, advance, None), live),
                Err(Denied::Unavailable)
            );
            assert_eq!(
                select(&pending, ("builder", acknowledge.1, checkpoint), live),
                Err(Denied::Unavailable)
            );
            assert_eq!(
                select(&pending, acknowledge, wrong_generation),
                Err(Denied::Guard)
            );
            assert_eq!(
                select(&pending, acknowledge, live),
                Ok(iri(&confirmed).as_str())
            );
            assert_eq!(
                select(&pending, (acknowledge.0, acknowledge.1, None), live),
                Err(Denied::Evidence),
                "{active} accepted an acknowledgment without a checkpoint"
            );
            assert_eq!(select(&pending, acknowledge, expired), Err(Denied::Guard));
            assert_eq!(select(&pending, expire, live), Err(Denied::Guard));
            assert_eq!(
                select(&pending, (expire.0, expire.1, None), expired),
                Err(Denied::Evidence)
            );
            assert_eq!(
                select(&pending, expire, expired),
                Ok(iri(&unconfirmed).as_str())
            );
            assert_eq!(
                select(&pending, force, wrong_generation),
                Err(Denied::Guard)
            );
            assert_eq!(
                select(&pending, force, live),
                Ok(iri(&unconfirmed).as_str())
            );

            assert_eq!(
                select(&pending, force, expired),
                Err(Denied::Guard),
                "{active} accepted a forced stop at lease expiry"
            );

            for (stage, event, clock) in [
                (&pending, force, live),
                (&pending, expire, expired),
                (&confirmed, resume, released),
                (&unconfirmed, resume, released),
            ] {
                assert_eq!(
                    evaluate(stage, event, clock, conflicted, 7),
                    Err(Denied::Guard),
                    "{stage} accepted {} from a controller without independence",
                    event.1
                );
            }

            for (stage, event, clock) in [
                (active, hold, live),
                (&pending, acknowledge, live),
                (&pending, force, live),
                (&pending, expire, expired),
                (&confirmed, resume, released),
                (&unconfirmed, resume, released),
            ] {
                assert_eq!(
                    evaluate(stage, event, clock, facts(), 6),
                    Err(Denied::Guard),
                    "{stage} accepted {} with a stale sequence",
                    event.1
                );
            }

            for held in [&confirmed, &unconfirmed] {
                assert_eq!(
                    select(held, (resume.0, resume.1, None), released),
                    Err(Denied::Evidence),
                    "{held} accepted a resume without hold resolution evidence"
                );
                assert_eq!(
                    evaluate(
                        held,
                        resume,
                        released,
                        Facts {
                            phase_ready: false,
                            ..facts()
                        },
                        7,
                    ),
                    Err(Denied::Guard),
                    "{held} accepted a resume before phase readiness"
                );
                assert_eq!(select(held, resume, live), Err(Denied::Guard));
                assert_eq!(
                    select(held, resume, released_old_generation),
                    Err(Denied::Guard)
                );
                assert_eq!(select(held, resume, released), Ok(iri(ready).as_str()));
            }

            // The shared selector checks lease generation for the fresh claim.
            assert_eq!(
                select(ready, reclaim, (125, Some(replacement), live.2)),
                Err(Denied::Guard)
            );
            assert_eq!(
                select(
                    ready,
                    reclaim,
                    (125, Some(replacement), Some(replacement.generation))
                ),
                Ok(iri(active).as_str())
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
