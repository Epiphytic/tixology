#![cfg(feature = "workflow-role-preview")]

use tixology_workflow::{AdapterOperation, Evidence, Package};

const PACKAGE_ID: &str = "https://tixology.dev/workflows/phased-coordinator";

#[test]
fn validates_phased_coordinator_as_its_own_versioned_contract() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("packages/phased-coordinator.ttl");
    let source = std::fs::read_to_string(path).expect("the phased coordinator Turtle package");
    let package = Package::parse_turtle(&source).expect("valid phased coordinator package");
    assert_eq!(package.id(), PACKAGE_ID);
    assert_eq!(package.version(), "0.1.0-preview");
    for source in tixology_workflow::OFFICIAL_PACKAGE_SOURCES {
        let other = Package::parse_turtle(source).unwrap();
        assert_ne!(package.id(), other.id());
        assert_ne!(package.digest(), other.digest());
    }
    let intake = package
        .transitions()
        .find(|step| step.operation() == Some(AdapterOperation::ReviewPhaseDependencies))
        .expect("the package requires independent phase intake");
    assert!(intake.evidence().contains(&Evidence::PhaseReview));
}

#[test]
fn dispatch_names_the_phase_coordinator() {
    let source = include_str!("../packages/phased-coordinator.ttl");
    let parsed = tixology_workflow::ArchivedPackage::parse_turtle(source).unwrap();
    let dispatch = parsed
        .steps
        .iter()
        .find(|step| {
            step.operation.as_deref()
                == Some("https://tixology.dev/workflow/v1#dispatchCommittedArtifact")
        })
        .unwrap();
    assert_eq!(dispatch.role, format!("{PACKAGE_ID}#coordinator"));
}

#[test]
fn phased_intake_reaches_terminal_closeout_through_verified_handoffs() {
    use Evidence::*;
    use std::collections::BTreeSet;
    use tixology_workflow::{
        Denied, EventKind, Facts, LeaseWindow, SelectionEvent, SelectionState,
    };

    const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
    let coordinator = format!("{PACKAGE_ID}#coordinator");
    let package =
        Package::parse_turtle(include_str!("../packages/phased-coordinator.ttl")).unwrap();
    type Step<'a> = (&'a str, &'a str, &'a str, &'a [Evidence], bool);
    let path: [Step<'_>; 13] = [
        (
            "accept-phase",
            "phase-reviewer",
            "enrollment",
            &[PhaseReview],
            false,
        ),
        ("enroll", "builder", "ready", &[WorktreeEnrollment], false),
        ("claim-build", "builder", "claimed", &[], true),
        (
            "start-build",
            "builder",
            "in-progress",
            &[BuilderStart],
            true,
        ),
        (
            "submit",
            "builder",
            "committed",
            &[Artifact, BuilderStart],
            true,
        ),
        (
            "dispatch-artifact",
            &coordinator,
            "ontology-ready",
            &[CommittedArtifact],
            false,
        ),
        (
            "claim-ontology-review",
            "ontology-reviewer",
            "ontology-in-review",
            &[],
            true,
        ),
        (
            "approve-ontology",
            "ontology-reviewer",
            "technical-review-ready",
            &[OntologyReview],
            true,
        ),
        (
            "claim-technical-review",
            "technical-reviewer",
            "technical-in-review",
            &[],
            true,
        ),
        (
            "approve-technical",
            "technical-reviewer",
            "ready-to-push",
            &[TechnicalReview],
            true,
        ),
        ("claim-integration", "integrator", "integrating", &[], true),
        (
            "integrate",
            "integrator",
            "closeout-ready",
            &[VerifiedTaskSingleParentIntegration],
            true,
        ),
        (
            "closeout",
            "integrator",
            "done",
            &[VerifiedTaskCloseout],
            false,
        ),
    ];
    let mut stage = package.initial();
    let mut accepted = BTreeSet::new();
    let facts = Facts {
        phase_ready: true,
        independent_reviewer: true,
        independent_integrator: true,
        integration_authorized: true,
        ..Facts::default()
    };
    for (index, (action, role, next, evidence, leased)) in path.into_iter().enumerate() {
        let last_sequence = index as u64;
        let sequence = last_sequence + 1;
        let role = if role == coordinator {
            coordinator.clone()
        } else {
            format!("{BUILD}{role}")
        };
        let event_iri = format!("{BUILD}{action}");
        let evidence = evidence.iter().copied().collect();
        let state = SelectionState {
            stage,
            revision: 1,
            now: sequence,
            last_event_at: last_sequence,
            last_sequence,
            lease: leased.then_some(LeaseWindow {
                generation: &role,
                issued_at: 1,
                expires_at: 100,
            }),
            accepted_requests: &accepted,
        };
        let event = SelectionEvent {
            role: &role,
            event: &event_iri,
            kind: EventKind::Signed,
            revision: 1,
            sequence,
            request_id: action,
            lease_generation: leased.then_some(role.as_str()),
        };
        let denied = |invalid| {
            package
                .evaluate_event(state, invalid, facts, &evidence)
                .unwrap_err()
        };
        assert_eq!(
            denied(SelectionEvent {
                revision: 2,
                ..event
            }),
            Denied::Guard
        );
        if index > 0 {
            assert_eq!(
                denied(SelectionEvent {
                    request_id: "accept-phase",
                    ..event
                }),
                Denied::Guard
            );
        }
        if leased {
            assert_eq!(
                denied(SelectionEvent {
                    lease_generation: Some("wrong"),
                    ..event
                }),
                Denied::Guard
            );
        }
        if action == "dispatch-artifact" {
            let reviewer = format!("{BUILD}phase-reviewer");
            assert_eq!(
                denied(SelectionEvent {
                    role: &reviewer,
                    ..event
                }),
                Denied::Unavailable
            );
        }
        let transition = package
            .evaluate_event(state, event, facts, &evidence)
            .unwrap_or_else(|denied| panic!("{action}: {denied:?}"));
        assert_eq!(transition.id(), format!("{event_iri}-transition"));
        stage = transition.next_state();
        assert_eq!(stage, format!("{BUILD}{next}"));
        accepted.insert(action.to_owned());
    }
    assert!(package.is_terminal(stage));
}
