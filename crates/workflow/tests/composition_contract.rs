#![cfg(feature = "workflow-role-preview")]

use std::collections::BTreeSet;
use tixology_workflow::{
    AdapterOperation, BoundaryFixture, Denied, EventKind, Evidence, Facts, LeaseWindow, Package,
    SelectionEvent, SelectionState, ValidationError, WORKFLOW_ENGINE_VERSION,
    composition::{
        DiscoveryError, Port, PortShape, Provider, Step, catalog_contracts, contract_for,
    },
};

const DEVELOPMENT: &str =
    include_str!("../packages/predetermined-tree-lifecycle-working-preview.ttl");
const REVIEW: &str = include_str!("../packages/suggestion-pool-lifecycle-preview.ttl");

fn select_step<'a>(
    package: &'a Package,
    step: &Step,
    stage: &str,
    sequence: u64,
    gate: bool,
) -> &'a str {
    let lease = LeaseWindow {
        generation: "preview-generation",
        issued_at: 10,
        expires_at: 20,
    };
    let prior = BTreeSet::from(["previous-request".to_owned()]);
    let state = SelectionState {
        stage,
        revision: 2,
        now: 11,
        last_event_at: 10,
        last_sequence: sequence - 1,
        lease: Some(lease),
        accepted_requests: &prior,
    };
    let event = SelectionEvent {
        role: &step.role,
        event: &step.event,
        kind: EventKind::Signed,
        revision: 2,
        sequence,
        request_id: "current-request",
        lease_generation: Some(lease.generation),
    };
    let facts = Facts {
        approval_gate_enabled: gate,
        ..Facts::new(true, true, true)
    };
    let evidence = step.evidence.iter().copied().collect();
    let evaluate = |state, event, facts| package.evaluate_event(state, event, facts, &evidence);
    if !step.evidence.is_empty() {
        assert_eq!(
            package
                .evaluate_event(state, event, facts, &BTreeSet::new())
                .unwrap_err(),
            Denied::Evidence
        );
    }
    if step.provider != Provider::Builder {
        assert_eq!(
            evaluate(
                state,
                event,
                Facts {
                    independent_reviewer: false,
                    ..facts
                }
            )
            .unwrap_err(),
            Denied::Guard
        );
    }
    for fixture in &step.fixtures {
        match fixture {
            BoundaryFixture::HandoffSuccess => {
                assert_eq!(evaluate(state, event, facts).unwrap().id(), step.transition);
            }
            BoundaryFixture::StaleRevision => {
                assert_eq!(
                    evaluate(
                        state,
                        SelectionEvent {
                            revision: 1,
                            ..event
                        },
                        facts
                    )
                    .unwrap_err(),
                    Denied::Guard
                );
            }
            BoundaryFixture::DuplicateDelivery => {
                assert_eq!(
                    evaluate(
                        state,
                        SelectionEvent {
                            request_id: "previous-request",
                            ..event
                        },
                        facts
                    )
                    .unwrap_err(),
                    Denied::Guard
                );
            }
            BoundaryFixture::ExpiredLease => {
                assert_eq!(
                    evaluate(
                        SelectionState {
                            now: lease.expires_at,
                            ..state
                        },
                        event,
                        facts
                    )
                    .unwrap_err(),
                    Denied::Guard
                );
            }
            BoundaryFixture::ApprovalGateEnabled => assert!(gate),
            BoundaryFixture::ApprovalGateDisabled => assert!(!gate),
            fixture => panic!("no selector case for {fixture:?}"),
        }
    }
    let selected = evaluate(state, event, facts).unwrap();
    assert_eq!(selected.id(), step.transition);
    assert_eq!(selected.operation(), step.operation);
    assert_eq!(selected.next_state(), step.to);
    selected.next_state()
}

#[test]
fn composes_development_with_independent_ontology_and_technical_review() {
    let [development, review] = catalog_contracts().unwrap();
    let development_package = Package::parse_turtle(DEVELOPMENT).unwrap();
    let review_package = Package::parse_turtle(REVIEW).unwrap();
    assert_eq!(development.steps[0].provider.required_actions(), ["claim"]);
    assert_eq!(
        development.steps[1].provider.required_actions(),
        ["approve"]
    );
    assert_eq!(development.inputs[0].evidence, Evidence::BuilderStart);
    assert_eq!(
        development.outputs[0].shape,
        PortShape::DispatchedArtifactV1
    );
    assert_eq!(development.outputs[0].evidence, Evidence::CommittedArtifact);
    assert_eq!(
        review.steps[1].operation,
        Some(AdapterOperation::ReviewOntology)
    );
    assert_eq!(
        review.steps[3].operation,
        Some(AdapterOperation::ReviewTechnical)
    );
    assert_eq!(
        review.steps[3].provider.required_actions(),
        ["read", "approve"]
    );
    development.outputs[0]
        .check_handoff(&review.inputs[0])
        .unwrap();

    for gate in [false, true] {
        let mut state = development.inputs[0].state.as_str();
        let mut sequence = 1;
        for step in &development.steps {
            state = select_step(&development_package, step, state, sequence, gate);
            sequence += 1;
        }
        assert_eq!(state, review.inputs[0].state);
        for step in &review.steps[..3] {
            state = select_step(&review_package, step, state, sequence, gate);
            sequence += 1;
        }
        let branch = usize::from(gate);
        state = select_step(
            &review_package,
            &review.steps[3 + branch],
            state,
            sequence,
            gate,
        );
        assert_eq!(state, review.outputs[branch].state);
        assert_eq!(review.outputs[branch].evidence, Evidence::TechnicalReview);
        assert!(state.ends_with(if gate {
            "#approval-request-ready"
        } else {
            "#ready-to-push"
        }));
    }
}

#[test]
fn refuses_unsupported_package_source_engine_and_port() {
    assert!(contract_for(DEVELOPMENT, WORKFLOW_ENGINE_VERSION).is_ok());
    assert!(contract_for(REVIEW, WORKFLOW_ENGINE_VERSION).is_ok());
    assert_eq!(
        contract_for(REVIEW, WORKFLOW_ENGINE_VERSION + 1).unwrap_err(),
        DiscoveryError::UnsupportedEngine
    );
    for source in [
        include_str!("../packages/suggestion-pool.ttl").to_owned(),
        REVIEW.replace("0.3.0-preview", "9.0.0-preview"),
        REVIEW.replace("w:reviewTechnical", "w:reviewTix"),
        format!("{REVIEW}\n# Changed bytes with an equivalent graph\n"),
    ] {
        assert!(Package::parse_turtle(&source).is_ok());
        assert_eq!(
            contract_for(&source, WORKFLOW_ENGINE_VERSION).unwrap_err(),
            DiscoveryError::UnsupportedPackage
        );
    }
    for declaration in [
        "w:providerMode w:arbitrary",
        "w:requiredAction w:grant",
        "w:operation w:executeCommand",
    ] {
        let source = format!("{REVIEW}\nbuild:claim-technical-review-transition {declaration} .\n");
        assert_eq!(
            Package::parse_turtle(&source).unwrap_err(),
            ValidationError::Schema
        );
        assert_eq!(
            contract_for(&source, WORKFLOW_ENGINE_VERSION).unwrap_err(),
            DiscoveryError::UnsupportedPackage
        );
    }
    assert_eq!(
        PortShape::try_from("dispatched-artifact/v2"),
        Err(DiscoveryError::UnsupportedPort)
    );
    assert_eq!(
        PortShape::try_from("dispatched-artifact/v1"),
        Ok(PortShape::DispatchedArtifactV1)
    );
    let [development, review] = catalog_contracts().unwrap();
    let output = &development.outputs[0];
    let input = &review.inputs[0];
    for mismatched in [
        Port {
            shape: PortShape::StartedBuildV1,
            state: input.state.clone(),
            evidence: input.evidence,
        },
        Port {
            shape: input.shape,
            state: "urn:wrong-state".into(),
            evidence: input.evidence,
        },
        Port {
            shape: input.shape,
            state: input.state.clone(),
            evidence: Evidence::Artifact,
        },
    ] {
        assert_eq!(
            output.check_handoff(&mismatched),
            Err(DiscoveryError::IncompatiblePort)
        );
    }
}

#[test]
fn resolver_rejects_unreachable_required_transition() {
    use tixology_workflow::composition::resolution::{ResolveError, resolve};

    let [mut development, _] = catalog_contracts().unwrap();
    development.steps[1].from = "urn:test:unreachable".into();
    assert_eq!(
        resolve(
            &[&development],
            &[],
            &[],
            &[],
            WORKFLOW_ENGINE_VERSION,
            false
        )
        .unwrap_err(),
        ResolveError::UnreachableTransition
    );
}

#[test]
fn resolver_preserves_step_order_when_provider_lists_operations_in_reverse() {
    use tixology_workflow::{
        Guard,
        composition::resolution::{Connection, ExternalInput, ProviderAuthority, resolve},
    };

    let [development, mut review] = catalog_contracts().unwrap();
    // Extend the fixture projection with the existing ontology changes-requested edge.
    let graph = Package::parse_turtle(REVIEW).unwrap();
    let from = review.steps[1].from.clone();
    let (role, event, rule) = graph
        .steps_at(&from)
        .find(|(_, _, rule)| rule.operation() == Some(AdapterOperation::RequestReviewChanges))
        .unwrap();
    review.steps.insert(
        2,
        Step {
            transition: rule.id().into(),
            from: from.clone(),
            to: rule.next_state().into(),
            role: role.into(),
            event: event.into(),
            operation: rule.operation(),
            evidence: rule.evidence().iter().copied().collect(),
            required_true: vec![
                Guard::CurrentRevision,
                Guard::IndependentReviewer,
                Guard::ActiveRoleLease,
                Guard::ReworkAvailable,
                Guard::FreshEvent,
            ],
            required_false: Vec::new(),
            fixtures: rule.boundary_fixtures().iter().copied().collect(),
            provider: Provider::OntologyReview,
        },
    );

    let select = |ontology_operations: [&str; 2]| {
        let capabilities = [
            (Provider::Builder, &["submitArtifact"][..]),
            (
                Provider::ArtifactDispatch,
                &["dispatchCommittedArtifact"][..],
            ),
            (Provider::OntologyReview, &ontology_operations[..]),
            (Provider::TechnicalReview, &["reviewTechnical"][..]),
        ];
        let scopes: Vec<_> = capabilities
            .iter()
            .map(|(provider, operations)| {
                let actions = provider
                    .required_actions()
                    .iter()
                    .map(|name| (*name).into())
                    .collect::<Vec<String>>();
                let operations = operations
                    .iter()
                    .map(|name| (*name).into())
                    .collect::<Vec<String>>();
                (provider.capability(), actions, operations)
            })
            .collect();
        let providers: Vec<_> = scopes
            .iter()
            .map(|(capability, actions, operations)| ProviderAuthority {
                capability,
                actions,
                operations,
            })
            .collect();
        resolve(
            &[&review, &development],
            &[Connection {
                from: &development.id,
                to: &review.id,
                shape: "dispatched-artifact/v1",
            }],
            &[ExternalInput {
                package: &development.id,
                shape: "started-build/v1",
            }],
            &providers,
            WORKFLOW_ENGINE_VERSION,
            false,
        )
        .unwrap()[1]
            .steps
            .iter()
            .filter(|step| step.provider == Provider::OntologyReview)
            .filter_map(|step| step.operation.map(AdapterOperation::name))
            .collect::<Vec<_>>()
    };
    let expected = ["reviewOntology", "requestReviewChanges"];
    assert_eq!(select(expected), expected);
    assert_eq!(select([expected[1], expected[0]]), expected);
}

#[test]
fn qualification_refuses_unrecognized_package_source() {
    use tixology_workflow::composition::{qualification, resolution::ResolvedPackage};

    let [mut development, review] = catalog_contracts().unwrap();
    development.source_sha256[0] ^= 1;
    let resolved = [
        ResolvedPackage {
            contract: &development,
            steps: development.steps.iter().collect(),
            outputs: vec![&development.outputs[0]],
        },
        ResolvedPackage {
            contract: &review,
            steps: review.steps[..4].iter().collect(),
            outputs: vec![&review.outputs[0]],
        },
    ];
    assert_eq!(
        qualification::run(&resolved, false).err().as_deref(),
        Some("unknown qualification package source")
    );
}
