use std::{collections::BTreeSet, fs, path::PathBuf};
use tixology_workflow::{
    AdapterOperation, Denied, EventKind, Evidence, Facts, Package, Transition,
};

const WORKFLOWS: &str = "https://tixology.dev/workflows/";
const READY: Facts = Facts::new(true, true, true);

type Step = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Evidence,
    AdapterOperation,
);

const PACKAGES: [(&str, &str, &str, Step); 2] = [
    (
        "predetermined-tree",
        "1.0.0",
        "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c",
        (
            "phase-dependency-review",
            "phase-reviewer",
            "accept-phase",
            "enrollment",
            Evidence::PhaseReview,
            AdapterOperation::ReviewPhaseDependencies,
        ),
    ),
    (
        "suggestion-pool",
        "1.0.0",
        "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36",
        (
            "suggestion-review",
            "tix-reviewer",
            "accept-suggestion",
            "enrollment",
            Evidence::TixReview,
            AdapterOperation::ReviewTix,
        ),
    ),
];

const SHARED_PATH: [Step; 6] = [
    (
        "enrollment",
        "builder",
        "enroll",
        "artifact-ready",
        Evidence::WorktreeEnrollment,
        AdapterOperation::EnrollWorktree,
    ),
    (
        "artifact-ready",
        "builder",
        "submit",
        "ontology-ready",
        Evidence::Artifact,
        AdapterOperation::SubmitArtifact,
    ),
    (
        "ontology-ready",
        "ontology-reviewer",
        "approve-ontology",
        "tix-ready",
        Evidence::OntologyReview,
        AdapterOperation::ReviewOntology,
    ),
    (
        "tix-ready",
        "tix-reviewer",
        "approve-tix",
        "integration-ready",
        Evidence::TixReview,
        AdapterOperation::ReviewTix,
    ),
    (
        "integration-ready",
        "integrator",
        "integrate",
        "closeout-ready",
        Evidence::Integration,
        AdapterOperation::Integrate,
    ),
    (
        "closeout-ready",
        "integrator",
        "closeout",
        "done",
        Evidence::Integration,
        AdapterOperation::Closeout,
    ),
];

fn package_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packages")
}

fn package(name: &str) -> Package {
    let path = package_dir().join(format!("{name}.ttl"));
    let source =
        fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    Package::parse_turtle(&source).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn iri(local: &str) -> String {
    format!("{WORKFLOWS}reviewed-build#{local}")
}

fn evaluate(
    package: &Package,
    step: Step,
    kind: EventKind,
    facts: Facts,
    evidence: BTreeSet<Evidence>,
) -> Result<&Transition, Denied> {
    let (state, role, event, _, _, _) = step;
    package.evaluate(&iri(state), &iri(role), &iri(event), kind, facts, &evidence)
}

fn assert_denied(
    package: &Package,
    step: Step,
    kind: EventKind,
    facts: Facts,
    evidence: BTreeSet<Evidence>,
    denied: Denied,
) {
    assert_eq!(
        evaluate(package, step, kind, facts, evidence).unwrap_err(),
        denied,
        "{}: {} as {}",
        package.id(),
        step.2,
        step.1,
    );
}

#[test]
fn every_shipped_package_has_a_named_conformance_path() {
    let shipped: BTreeSet<_> = fs::read_dir(package_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|suffix| suffix == "ttl"))
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .collect();
    let covered = PACKAGES
        .map(|(name, _, _, _)| name.to_owned())
        .into_iter()
        // These sources use the explicit event traces in lifecycle_conformance.
        .chain([
            "predetermined-tree-lifecycle-preview".to_owned(),
            "predetermined-tree-lifecycle-claim-preview".to_owned(),
            "predetermined-tree-lifecycle-working-preview".to_owned(),
            "suggestion-pool-lifecycle-preview".to_owned(),
        ])
        // The phased preview uses phased_coordinator_conformance.
        .chain(["phased-coordinator".to_owned()])
        // The merge recovery contract is checked below.
        .chain(["predetermined-tree-merge-recovery-preview".to_owned()])
        .collect();
    assert_eq!(shipped, covered);
    for (name, version, digest, _) in PACKAGES {
        let package = package(name);
        assert_eq!(
            package.version(),
            version,
            "{name}: update the version fixture"
        );
        let actual: String = package
            .digest()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            actual, digest,
            "{name}: review the path fixtures for the changed package"
        );
    }
}

const MERGE_RECOVERY_SOURCE: &str =
    include_str!("../packages/predetermined-tree-merge-recovery-preview.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_merge_recovery_package() {
    assert!(Package::parse_turtle(MERGE_RECOVERY_SOURCE).is_err());
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn merge_recovery_requires_replayed_evidence_and_the_live_integrator_lease() {
    use tixology_workflow::{LeaseWindow, SelectionEvent, SelectionState};

    let package = Package::parse_turtle(MERGE_RECOVERY_SOURCE).unwrap();
    assert_eq!(package.version(), "0.6.0-merge-recovery-preview");
    let stage = iri("integrating");
    let role = iri("integrator");
    let action = iri("integrate");
    let state = SelectionState {
        stage: &stage,
        revision: 1,
        now: 2,
        last_event_at: 1,
        last_sequence: 3,
        lease: Some(LeaseWindow {
            generation: "current",
            issued_at: 1,
            expires_at: 3,
        }),
        accepted_requests: &BTreeSet::new(),
    };
    let event = SelectionEvent {
        role: &role,
        event: &action,
        kind: EventKind::Signed,
        revision: 1,
        sequence: 4,
        request_id: "verified-merge",
        lease_generation: Some("current"),
    };
    let facts = Facts {
        phase_ready: true,
        independent_integrator: true,
        integration_authorized: true,
        ..Facts::default()
    };
    assert_eq!(
        package
            .evaluate_event(
                state,
                event,
                facts,
                &[Evidence::VerifiedTaskSingleParentIntegration].into(),
            )
            .unwrap_err(),
        Denied::Evidence
    );
    let evidence = [Evidence::VerifiedTaskReplayedIntegration].into();
    assert_eq!(
        package
            .evaluate_event(SelectionState { now: 3, ..state }, event, facts, &evidence)
            .unwrap_err(),
        Denied::Guard
    );
    let transition = package
        .evaluate_event(state, event, facts, &evidence)
        .unwrap();
    assert_eq!(transition.id(), iri("integrate-transition"));
    assert_eq!(transition.next_state(), iri("closeout-ready"));
    assert_eq!(
        transition.operation(),
        Some(AdapterOperation::RecordTaskIntegration)
    );
    assert_eq!(transition.evidence(), &evidence);
    assert!(!package.is_terminal(transition.next_state()));
}

#[test]
fn both_intakes_reach_terminal_closeout_through_verified_handoffs() {
    for (name, _, _, intake) in PACKAGES {
        let package = package(name);
        assert_eq!(package.id(), format!("{WORKFLOWS}{name}"));
        let mut state = package.initial();
        for step @ (from, _, event, to, evidence, operation) in
            [intake].into_iter().chain(SHARED_PATH)
        {
            assert_eq!(state, iri(from), "{name}: {event}");
            assert!(!package.is_terminal(state), "{name}: {event}");
            let transition = evaluate(&package, step, EventKind::Signed, READY, [evidence].into())
                .unwrap_or_else(|denied| panic!("{name}: {event}: {denied:?}"));
            assert_eq!(transition.id(), iri(&format!("{event}-transition")));
            assert_eq!(transition.next_state(), iri(to), "{name}: {event}");
            assert_eq!(transition.operation(), Some(operation), "{name}: {event}");
            assert_eq!(transition.evidence(), &[evidence].into(), "{name}: {event}");
            state = transition.next_state();
        }
        assert!(package.is_terminal(state), "{name}");
    }
}

#[test]
fn handoffs_deny_missing_evidence_and_automatic_events() {
    for (name, _, _, intake) in PACKAGES {
        let package = package(name);
        for step @ (_, _, _, _, evidence, _) in [intake].into_iter().chain(SHARED_PATH) {
            assert_denied(
                &package,
                step,
                EventKind::Signed,
                READY,
                BTreeSet::new(),
                Denied::Evidence,
            );
            assert_denied(
                &package,
                step,
                EventKind::Automatic,
                READY,
                [evidence].into(),
                Denied::EventKind,
            );
        }
    }
}

#[test]
fn wrong_roles_and_out_of_order_events_cannot_advance() {
    let known_steps: Vec<_> = PACKAGES
        .into_iter()
        .map(|(_, _, _, step)| step)
        .chain(SHARED_PATH)
        .collect();
    let roles: BTreeSet<_> = known_steps.iter().map(|step| step.1).collect();
    for (name, _, _, intake) in PACKAGES {
        let package = package(name);
        let path: Vec<_> = [intake].into_iter().chain(SHARED_PATH).collect();
        let terminal = path.last().unwrap().3;
        for state in path.iter().map(|step| step.0).chain([terminal]) {
            for &role in &roles {
                for &(_, _, event, to, evidence, operation) in &known_steps {
                    if path
                        .iter()
                        .any(|step| (step.0, step.1, step.2) == (state, role, event))
                    {
                        continue;
                    }
                    assert_denied(
                        &package,
                        (state, role, event, to, evidence, operation),
                        EventKind::Signed,
                        READY,
                        [evidence].into(),
                        Denied::Unavailable,
                    );
                }
            }
        }
    }
}

#[test]
fn handoff_guards_require_only_the_expected_facts() {
    for (name, _, _, intake) in PACKAGES {
        let package = package(name);
        for step @ (_, _, event, _, evidence, operation) in [intake].into_iter().chain(SHARED_PATH)
        {
            for phase_ready in [false, true] {
                for current_revision in [false, true] {
                    for independent_reviewer in [false, true] {
                        let facts = Facts::new(phase_ready, current_revision, independent_reviewer);
                        let permitted = match operation {
                            AdapterOperation::EnrollWorktree => phase_ready,
                            AdapterOperation::ReviewPhaseDependencies
                            | AdapterOperation::ReviewOntology
                            | AdapterOperation::ReviewTix => {
                                current_revision && independent_reviewer
                            }
                            AdapterOperation::SubmitArtifact
                            | AdapterOperation::Integrate
                            | AdapterOperation::Closeout => current_revision,
                            #[cfg(feature = "workflow-role-preview")]
                            AdapterOperation::ReviewTechnical
                            | AdapterOperation::RequestReviewChanges
                            | AdapterOperation::EnrollRework
                            | AdapterOperation::RecordTaskIntegration
                            | AdapterOperation::RequestBuilderHold
                            | AdapterOperation::AcknowledgeBuilderHold
                            | AdapterOperation::ResumeBuilderHold
                            | AdapterOperation::RequestTaskAuthorization
                            | AdapterOperation::ApproveTaskAuthorization
                            | AdapterOperation::RejectTaskAuthorization
                            | AdapterOperation::StartBuildExecution
                            | AdapterOperation::DispatchCommittedArtifact
                            | AdapterOperation::InvalidateIntegrationHead => {
                                panic!("preview operation in official path")
                            }
                        };
                        let result =
                            evaluate(&package, step, EventKind::Signed, facts, [evidence].into());
                        if permitted {
                            assert!(result.is_ok(), "{name}: {event} with {facts:?}: {result:?}");
                        } else {
                            assert_eq!(
                                result.unwrap_err(),
                                Denied::Guard,
                                "{name}: {event} with {facts:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn acceptance_only_packages_leave_rejections_to_the_reviewer_workflow() {
    for (name, _, _, intake) in PACKAGES {
        let package = package(name);
        let reject = if name == "predetermined-tree" {
            "reject-phase"
        } else {
            "reject-suggestion"
        };
        for (step, rejection) in [
            (intake, reject),
            (SHARED_PATH[2], "reject-ontology"),
            (SHARED_PATH[3], "reject-tix"),
        ] {
            let (from, role, _, to, evidence, operation) = step;
            assert_denied(
                &package,
                (from, role, rejection, to, evidence, operation),
                EventKind::Signed,
                READY,
                [evidence].into(),
                Denied::Unavailable,
            );
        }
    }
}

#[test]
fn repeated_event_at_the_same_input_evaluates_again_and_is_denied_at_the_next_state() {
    for (name, _, _, intake) in PACKAGES {
        let first_parse = package(name);
        let second_parse = package(name);
        assert_eq!(first_parse.digest(), second_parse.digest(), "{name}");
        // A second evaluation with the old state returns the same transition.
        // W2c owns durable state, deduplication, and server receipts.
        for step @ (_, role, event, next, evidence, operation) in
            [intake].into_iter().chain(SHARED_PATH)
        {
            let first = evaluate(
                &first_parse,
                step,
                EventKind::Signed,
                READY,
                [evidence].into(),
            )
            .unwrap();
            let replay = evaluate(
                &second_parse,
                step,
                EventKind::Signed,
                READY,
                [evidence].into(),
            )
            .unwrap();
            assert_eq!(first.id(), replay.id(), "{name}: {event}");
            assert_eq!(first.next_state(), replay.next_state(), "{name}: {event}");
            assert_eq!(first.operation(), replay.operation(), "{name}: {event}");
            assert_denied(
                &second_parse,
                (next, role, event, next, evidence, operation),
                EventKind::Signed,
                READY,
                [evidence].into(),
                Denied::Unavailable,
            );
        }
    }
}

const REVIEWED_PREVIEW: &str =
    include_str!("../../domain/fixtures/role-lease-reviewed-predetermined-tree.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_reviewed_preview_source() {
    assert_eq!(
        Package::parse_turtle(REVIEWED_PREVIEW).err(),
        Some(tixology_workflow::ValidationError::Schema)
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn reviewed_preview_retains_the_phase_enrollment_and_builder_handoffs() {
    let package = Package::parse_turtle(REVIEWED_PREVIEW).unwrap();
    assert_eq!(package.id(), format!("{WORKFLOWS}predetermined-tree"));
    assert_eq!(package.version(), "2.0.0-role-lease-preview.2");

    let mut state = package.initial();
    for (step, facts) in [
        (PACKAGES[0].3, READY),
        (SHARED_PATH[0], READY),
        (
            SHARED_PATH[1],
            Facts {
                active_role_lease: true,
                ..READY
            },
        ),
    ] {
        let (_, _, event, to, evidence, operation) = step;
        assert_eq!(state, iri(step.0), "{event}");
        let transition =
            evaluate(&package, step, EventKind::Signed, facts, [evidence].into()).unwrap();
        assert_eq!(transition.id(), iri(&format!("{event}-transition")));
        assert_eq!(transition.next_state(), iri(to));
        assert_eq!(transition.operation(), Some(operation));
        state = transition.next_state();
    }
    assert_eq!(state, iri("ontology-ready"));
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn reviewed_preview_requires_all_three_facts_for_each_approval() {
    let package = Package::parse_turtle(REVIEWED_PREVIEW).unwrap();
    let verified = Facts {
        active_role_lease: true,
        ..READY
    };
    let mut state = iri("ontology-ready");
    for (role, event, next, evidence, wrong_review, operation) in [
        (
            "ontology-reviewer",
            "approve-ontology",
            "technical-review-ready",
            "ontologyReview",
            Evidence::TechnicalReview,
            "reviewOntology",
        ),
        (
            "technical-reviewer",
            "approve-technical",
            "integration-ready",
            "technicalReview",
            Evidence::OntologyReview,
            "reviewTechnical",
        ),
    ] {
        let steps: Vec<_> = package.steps_at(&state).collect();
        let [(declared_role, declared_event, declared)] = steps.as_slice() else {
            panic!("expected one signed approval in {state}");
        };
        assert_eq!(*declared_role, iri(role));
        assert_eq!(*declared_event, iri(event));
        assert_eq!(
            declared
                .evidence()
                .iter()
                .map(|item| item.name())
                .collect::<Vec<_>>(),
            [evidence]
        );
        let evaluate = |facts, evidence: &_| {
            package.evaluate(
                &state,
                declared_role,
                declared_event,
                EventKind::Signed,
                facts,
                evidence,
            )
        };
        for (name, incomplete) in [
            (
                "activeRoleLease",
                Facts {
                    active_role_lease: false,
                    ..verified
                },
            ),
            (
                "currentRevision",
                Facts {
                    current_revision: false,
                    ..verified
                },
            ),
            (
                "independentReviewer",
                Facts {
                    independent_reviewer: false,
                    ..verified
                },
            ),
        ] {
            assert_eq!(
                evaluate(incomplete, declared.evidence()).unwrap_err(),
                Denied::Guard,
                "{event} without {name}"
            );
        }
        for wrong in [Evidence::TixReview, wrong_review] {
            assert_eq!(
                evaluate(verified, &[wrong].into()).unwrap_err(),
                Denied::Evidence,
                "{event} with {} evidence",
                wrong.name()
            );
        }
        let transition = evaluate(verified, declared.evidence()).unwrap();
        assert_eq!(transition.id(), iri(&format!("{event}-transition")));
        assert_eq!(transition.operation().unwrap().name(), operation);
        assert_eq!(transition.next_state(), iri(next));
        state = transition.next_state().to_owned();
    }
    assert_eq!(state, iri("integration-ready"));
    assert_eq!(
        package
            .steps_at(&state)
            .map(|(_, event, _)| event)
            .collect::<Vec<_>>(),
        [iri("integrate")]
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn role_preview_versions_have_distinct_pinned_identities() {
    let original = include_str!("../../domain/fixtures/role-lease-predetermined-tree.ttl");
    for (source, version, digest, contract) in [
        (
            original,
            "2.0.0-role-lease-preview.1",
            "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd",
            "a716c7a01ee677969593210b5a02893a895951c34def1ce172de3d67d562d952",
        ),
        (
            REVIEWED_PREVIEW,
            "2.0.0-role-lease-preview.2",
            "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79",
            "105591b5fb72efa093b36bc1d1a941fb89087f2137efbeb6ea16e07bb768dd1d",
        ),
    ] {
        let package = Package::parse_turtle(source).unwrap();
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(package.version(), version);
        assert_eq!(hex(package.digest()), digest);
        assert_eq!(hex(package.contract_digest()), contract);
    }
}
