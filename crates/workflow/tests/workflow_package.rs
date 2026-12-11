use tixology_workflow::{
    AdapterArgument, AdapterOperation, ArchivedPackage, BoundaryFixture, Denied, EventKind,
    Evidence, Facts, Package, ValidationError,
};

#[test]
fn official_inventory_matches_the_shipped_sources() {
    assert_eq!(
        tixology_workflow::OFFICIAL_PACKAGE_SOURCES,
        [
            include_str!("../packages/predetermined-tree.ttl"),
            include_str!("../packages/suggestion-pool.ttl"),
        ]
    );
}

const PREFIX: &str =
    "@prefix w: <https://tixology.dev/workflow/v1#> .\n@prefix p: <urn:example:flow-package:> .\n";
const GRAPH: &str = r#"
p:package a w:Workflow ; w:version "1.0.0" ; w:initial p:ready ; w:terminal p:done .
p:ready a w:State .
p:done a w:State .
p:builder a w:Role .
p:submit a w:SignedEvent .
p:publish a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:submit ;
    w:to p:done ; w:requireTrue w:phaseReady ; w:requireEvidence w:artifact ;
    w:operation w:submitArtifact .
"#;

fn validate(graph: &str) -> Result<Package, ValidationError> {
    Package::parse_turtle(&format!("{PREFIX}{graph}"))
}

#[test]
fn accepts_allowlisted_boundary_fixtures_in_the_workflow_digest() {
    let fixtures = "p:publish w:boundaryFixture w:handoffSuccess, w:workerDeathBeforeCommit,
        w:workerDeathAfterCommitBeforeReply, w:workerDeathAfterNotificationBeforeClaim,
        w:disconnectAndReplay, w:duplicateDelivery, w:staleRevision, w:expiredLease,
        w:approvalGateEnabled, w:approvalGateDisabled .";
    let graph = format!("{GRAPH}\n{fixtures}");
    let package = validate(&graph).unwrap();
    assert_eq!(
        package.transitions().next().unwrap().boundary_fixtures(),
        &[
            BoundaryFixture::HandoffSuccess,
            BoundaryFixture::WorkerDeathBeforeCommit,
            BoundaryFixture::WorkerDeathAfterCommitBeforeReply,
            BoundaryFixture::WorkerDeathAfterNotificationBeforeClaim,
            BoundaryFixture::DisconnectAndReplay,
            BoundaryFixture::DuplicateDelivery,
            BoundaryFixture::StaleRevision,
            BoundaryFixture::ExpiredLease,
            BoundaryFixture::ApprovalGateEnabled,
            BoundaryFixture::ApprovalGateDisabled,
        ]
        .into_iter()
        .collect()
    );
    assert_ne!(package.digest(), validate(GRAPH).unwrap().digest());
    assert_ne!(
        package.contract_digest(),
        validate(GRAPH).unwrap().contract_digest()
    );
    let equivalent = validate(&format!(
        "{fixtures}\n{GRAPH}\np:publish w:boundaryFixture w:handoffSuccess ."
    ))
    .unwrap();
    assert_eq!(equivalent.digest(), package.digest());
    let archive = ArchivedPackage::parse_turtle(&format!("{PREFIX}{graph}")).unwrap();
    assert_eq!(&archive.digest, package.digest());
}

#[test]
fn rejects_unknown_boundary_fixtures_and_fixtures_outside_transitions() {
    for declaration in [
        "p:publish w:boundaryFixture <urn:external:execute> .",
        "p:publish w:boundaryFixture w:unknownFixture .",
        "p:publish w:boundaryFixture \"1.0.0\" .",
        "p:ready w:boundaryFixture w:handoffSuccess .",
        "p:package w:boundaryFixture w:handoffSuccess .",
    ] {
        assert_eq!(
            validate(&format!("{GRAPH}\n{declaration}")).unwrap_err(),
            ValidationError::Schema,
            "{declaration}"
        );
    }
}

fn role_lease_graph() -> String {
    GRAPH.replace(
        "w:requireTrue w:phaseReady",
        "w:requireTrue w:activeRoleLease",
    )
}

#[test]
fn archive_reads_declared_edges_and_uses_the_canonical_graph_digest() {
    let source = format!("{PREFIX}{}", role_lease_graph());
    let archive = ArchivedPackage::parse_turtle(&source).unwrap();
    assert_eq!(archive.id, "urn:example:flow-package:package");
    assert_eq!(archive.version, "1.0.0");
    assert_eq!(archive.steps[0].id, "urn:example:flow-package:publish");
    assert_eq!(archive.steps[0].from, "urn:example:flow-package:ready");
    assert_eq!(archive.steps[0].role, "urn:example:flow-package:builder");
    assert_eq!(archive.steps[0].event, "urn:example:flow-package:submit");
    let equivalent =
        ArchivedPackage::parse_turtle(&format!("# Archive comment\n{source}")).unwrap();
    assert_eq!(archive.digest, equivalent.digest);
    let ordinary = ArchivedPackage::parse_turtle(&format!("{PREFIX}{GRAPH}")).unwrap();
    assert_ne!(archive.digest, ordinary.digest);
    assert_eq!(ordinary.digest, *validate(GRAPH).unwrap().digest());
    assert_eq!(
        ArchivedPackage::parse_turtle(&" ".repeat(1024 * 1024)).unwrap_err(),
        ValidationError::Limit
    );
}

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_active_role_lease() {
    assert!(matches!(
        validate(&role_lease_graph()),
        Err(ValidationError::Schema)
    ));
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn signed_artifact_requires_an_active_role_lease_and_artifact_evidence() {
    let package = validate(&role_lease_graph()).unwrap();
    let evaluate = |facts, evidence: &_| {
        package.evaluate(
            package.initial(),
            "urn:example:flow-package:builder",
            "urn:example:flow-package:submit",
            EventKind::Signed,
            facts,
            evidence,
        )
    };
    let artifact_evidence = [Evidence::Artifact].into_iter().collect();
    let facts = Facts {
        phase_ready: true,
        current_revision: true,
        independent_reviewer: true,
        ..Facts::default()
    };
    assert!(matches!(
        evaluate(facts, &artifact_evidence),
        Err(Denied::Guard)
    ));

    let verified = Facts {
        active_role_lease: true,
        ..facts
    };
    assert!(matches!(
        evaluate(verified, &Default::default()),
        Err(Denied::Evidence)
    ));
    let transition = evaluate(verified, &artifact_evidence).unwrap();
    assert_eq!(transition.id(), "urn:example:flow-package:publish");
    assert_eq!(transition.next_state(), "urn:example:flow-package:done");
    assert_eq!(
        transition.operation(),
        Some(tixology_workflow::AdapterOperation::SubmitArtifact)
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn preview_guards_preserve_overlap_detection() {
    for guard in ["w:activeRoleLease", "w:independentMaintainer"] {
        let graph = GRAPH.replace("w:phaseReady", guard);
        let second = "\np:duplicate a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:submit ; w:to p:done .";
        assert_eq!(
            validate(&format!("{graph}{second}")).err(),
            Some(ValidationError::Ambiguous)
        );
        let exclusive = second.replace(
            "w:to p:done",
            &format!("w:to p:done ; w:requireFalse {guard}"),
        );
        assert!(validate(&format!("{graph}{exclusive}")).is_ok());
    }
}

#[test]
fn graph_order_prefixes_and_duplicate_statements_do_not_change_the_digest() {
    let graph = validate(GRAPH).unwrap();
    let equivalent = format!("{GRAPH}\np:ready a w:State .")
        .replace(
            "p:ready a w:State .\np:done a w:State .",
            "p:done a w:State .\np:ready a w:State .",
        )
        .replace("w:", "workflow:");
    let equivalent = Package::parse_turtle(&format!(
        "{}{equivalent}",
        PREFIX.replace("w:", "workflow:")
    ))
    .unwrap();
    assert_eq!(graph.digest(), equivalent.digest());
    assert_eq!(graph.contract_digest(), equivalent.contract_digest());
    assert_ne!(
        graph.digest(),
        validate(&GRAPH.replace("1.0.0", "1.0.1")).unwrap().digest()
    );
    assert_eq!(graph.initial(), "urn:example:flow-package:ready");
}

#[test]
fn distinguishes_guard_evidence_and_unavailable_event_denial() {
    let package = validate(GRAPH).unwrap();
    let state = "urn:example:flow-package:ready";
    let role = "urn:example:flow-package:builder";
    let event = "urn:example:flow-package:submit";
    assert!(matches!(
        package.evaluate(
            state,
            role,
            event,
            EventKind::Signed,
            Facts::default(),
            &Default::default()
        ),
        Err(Denied::Guard)
    ));
    let facts = Facts {
        phase_ready: true,
        ..Facts::default()
    };
    assert!(matches!(
        package.evaluate(
            state,
            role,
            event,
            EventKind::Signed,
            facts,
            &Default::default()
        ),
        Err(Denied::Evidence)
    ));
    assert!(matches!(
        package.evaluate(
            package.initial(),
            role,
            "urn:example:flow-package:unknown",
            EventKind::Signed,
            facts,
            &Default::default()
        ),
        Err(Denied::Unavailable)
    ));
    let transition = package
        .evaluate(
            state,
            role,
            event,
            EventKind::Signed,
            facts,
            &[Evidence::Artifact].into_iter().collect(),
        )
        .unwrap();
    assert_eq!(transition.id(), "urn:example:flow-package:publish");
    assert_eq!(transition.next_state(), "urn:example:flow-package:done");
}

#[test]
fn automatic_evaluation_cannot_fire_a_signed_event() {
    let package = validate(GRAPH).unwrap();
    let facts = Facts {
        phase_ready: true,
        ..Facts::default()
    };
    assert!(matches!(
        package.evaluate(
            package.initial(),
            "urn:example:flow-package:builder",
            "urn:example:flow-package:submit",
            EventKind::Automatic,
            facts,
            &[Evidence::Artifact].into_iter().collect(),
        ),
        Err(Denied::EventKind)
    ));
}

#[test]
fn treats_overlapping_rules_as_ambiguous_even_with_the_same_target() {
    let second = "\np:duplicate a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:submit ; w:to p:done .";
    assert!(matches!(
        validate(&format!("{GRAPH}{second}")),
        Err(ValidationError::Ambiguous)
    ));
    let exclusive = second.replace("w:to p:done", "w:to p:done ; w:requireFalse w:phaseReady");
    assert!(validate(&format!("{GRAPH}{exclusive}")).is_ok());
}

#[test]
fn rejects_closed_schema_violations() {
    for graph in [
        GRAPH.replace("w:submitArtifact", "<urn:tool:shell>"),
        GRAPH.replace("w:phaseReady", "w:dependsOnRemoteShell"),
        GRAPH.replace("w:to p:done", "w:to p:missing"),
        GRAPH.replace("w:role p:builder", "w:role p:missing"),
        GRAPH.replace("w:version", "w:unknown"),
        GRAPH.replace(
            "w:requireEvidence w:artifact",
            "w:requireEvidence w:unknown",
        ),
        GRAPH.replace("p:builder a w:Role", "[] a w:Role"),
        GRAPH.replace("w:initial p:ready", "w:initial p:ready, p:done"),
        GRAPH.replace(
            "w:requireTrue w:phaseReady",
            "w:requireTrue w:phaseReady ; w:requireFalse w:phaseReady",
        ),
        GRAPH.replace("p:submit a w:SignedEvent", "p:submit a w:AutomaticEvent"),
    ] {
        assert!(validate(&graph).is_err(), "{graph}");
    }
}

#[test]
fn rejects_unreachable_declared_states_and_automatic_cycles() {
    assert!(matches!(
        validate(&format!("{GRAPH}\np:isolated a w:State .")),
        Err(ValidationError::Reachability)
    ));
    let graph = format!(
        "{GRAPH}\np:tick a w:AutomaticEvent .\np:loop a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:tick ; w:to p:ready ."
    );
    assert!(matches!(
        validate(&graph),
        Err(ValidationError::AutomaticCycle)
    ));
}

#[test]
fn rejects_oversized_input_and_emitted_duplicate_triples() {
    let large = format!("{GRAPH}#{}", "x".repeat(256 * 1024));
    assert!(matches!(validate(&large), Err(ValidationError::Limit)));
    let large = format!("{GRAPH}{}", "p:done a w:State .\n".repeat(2048));
    assert!(matches!(validate(&large), Err(ValidationError::Limit)));
    let long_namespace = "a".repeat(60_000);
    let expanded = format!("@prefix p: <urn:{long_namespace}:> .\np:a p:b p:c .\np:d p:e p:f .");
    assert!(matches!(
        Package::parse_turtle(&expanded),
        Err(ValidationError::Limit)
    ));
}

#[test]
fn rejects_competing_automatic_events_at_the_same_state() {
    let competing = format!("{GRAPH}
        p:tick a w:AutomaticEvent .
        p:tock a w:AutomaticEvent .
        p:auto1 a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:tick ; w:to p:done ; w:requireTrue w:phaseReady .
        p:auto2 a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:tock ; w:to p:done .
    ");
    assert!(matches!(
        validate(&competing),
        Err(ValidationError::Ambiguous)
    ));
    let exclusive = competing.replace(
        "w:event p:tock ; w:to p:done",
        "w:event p:tock ; w:to p:done ; w:requireFalse w:phaseReady",
    );
    assert!(validate(&exclusive).is_ok());
}

#[test]
fn contract_digest_ignores_only_the_workflow_version() {
    let package = validate(GRAPH).unwrap();
    let changed_version = validate(&GRAPH.replace("1.0.0", "1-next")).unwrap();
    assert_ne!(package.digest(), package.contract_digest());
    assert_ne!(package.digest(), changed_version.digest());
    assert_eq!(package.contract_digest(), changed_version.contract_digest());
    for changed in [
        GRAPH.replace("w:requireTrue w:phaseReady ;", ""),
        GRAPH.replace("w:operation w:submitArtifact", "w:operation w:reviewTix"),
    ] {
        assert_ne!(
            package.contract_digest(),
            validate(&changed).unwrap().contract_digest()
        );
    }
}

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_technical_review_evidence_and_operation_independently() {
    for graph in [
        GRAPH.replace(
            "w:requireEvidence w:artifact",
            "w:requireEvidence w:technicalReview",
        ),
        GRAPH.replace(
            "w:operation w:submitArtifact",
            "w:operation w:reviewTechnical",
        ),
    ] {
        assert_eq!(validate(&graph).err(), Some(ValidationError::Schema));
    }
}

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_each_rework_term() {
    for graph in [
        GRAPH.replace("w:phaseReady", "w:reworkAvailable"),
        GRAPH.replace("w:artifact", "w:rejectedAttempt"),
        GRAPH.replace("w:submitArtifact", "w:requestReviewChanges"),
        GRAPH.replace("w:submitArtifact", "w:enrollRework"),
    ] {
        assert_eq!(validate(&graph).err(), Some(ValidationError::Schema));
    }
}

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_each_task_integration_term() {
    for graph in [
        GRAPH.replace("w:phaseReady", "w:independentIntegrator"),
        GRAPH.replace("w:phaseReady", "w:integrationAuthorized"),
        GRAPH.replace("w:artifact", "w:verifiedTaskIntegration"),
        GRAPH.replace("w:submitArtifact", "w:recordTaskIntegration"),
    ] {
        assert_eq!(validate(&graph).err(), Some(ValidationError::Schema));
    }
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn integration_independence_and_authorization_are_distinct_guard_facts() {
    for (term, independently_verified) in [
        ("w:independentIntegrator", true),
        ("w:integrationAuthorized", false),
    ] {
        let package = validate(&GRAPH.replace("w:phaseReady", term)).unwrap();
        let evaluate = |independent_integrator| {
            package.evaluate(
                package.initial(),
                "urn:example:flow-package:builder",
                "urn:example:flow-package:submit",
                EventKind::Signed,
                Facts {
                    independent_integrator,
                    integration_authorized: !independent_integrator,
                    ..Facts::default()
                },
                &[Evidence::Artifact].into(),
            )
        };
        assert!(evaluate(independently_verified).is_ok(), "{term}");
        assert_eq!(
            evaluate(!independently_verified).unwrap_err(),
            Denied::Guard,
            "{term}"
        );
    }
}

#[test]
fn automatic_self_edges_remain_outside_the_workflow_graph() {
    let clock = "
        p:clock a w:AutomaticEvent .
        p:expiry a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:clock ;
            w:to p:ready ; w:requireTrue w:currentRevision ; w:requireEvidence w:artifact .
    ";
    assert_eq!(
        validate(&format!("{GRAPH}{clock}")).err(),
        Some(ValidationError::AutomaticCycle)
    );
    let with_adapter = clock.replace(
        "w:to p:ready",
        "w:to p:ready ; w:operation w:submitArtifact",
    );
    assert_eq!(
        validate(&format!("{GRAPH}{with_adapter}")).err(),
        Some(ValidationError::Schema)
    );
}

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_each_builder_hold_term() {
    for graph in [
        GRAPH.replace("w:phaseReady", "w:independentHoldController"),
        GRAPH.replace("w:artifact", "w:holdRequest"),
        GRAPH.replace("w:artifact", "w:holdCheckpoint"),
        GRAPH.replace("w:artifact", "w:resolvedHold"),
        GRAPH.replace("w:submitArtifact", "w:requestBuilderHold"),
        GRAPH.replace("w:submitArtifact", "w:acknowledgeBuilderHold"),
        GRAPH.replace("w:submitArtifact", "w:resumeBuilderHold"),
    ] {
        assert_eq!(validate(&graph).err(), Some(ValidationError::Schema));
    }
}

#[cfg(feature = "workflow-role-preview")]
const HOLD_GRAPH: &str = "
p:hold-controller a w:Role .
p:request-builder-hold a w:SignedEvent .
p:acknowledge-builder-hold a w:SignedEvent .
p:resume-builder-hold a w:SignedEvent .
p:request-builder-hold-transition a w:Transition ; w:from p:ready ; w:role p:hold-controller ;
    w:event p:request-builder-hold ; w:to p:ready ; w:requireEvidence w:holdRequest ;
    w:operation w:requestBuilderHold ; w:requireTrue w:currentRevision, w:independentHoldController .
p:acknowledge-builder-hold-transition a w:Transition ; w:from p:ready ; w:role p:builder ;
    w:event p:acknowledge-builder-hold ; w:to p:ready ; w:requireEvidence w:holdCheckpoint ;
    w:operation w:acknowledgeBuilderHold ; w:requireTrue w:currentRevision, w:activeRoleLease .
p:resume-builder-hold-transition a w:Transition ; w:from p:ready ; w:role p:hold-controller ;
    w:event p:resume-builder-hold ; w:to p:ready ; w:requireEvidence w:resolvedHold ;
    w:operation w:resumeBuilderHold ;
    w:requireTrue w:currentRevision, w:phaseReady, w:independentHoldController ;
    w:requireFalse w:activeRoleLease .
";

#[cfg(feature = "workflow-role-preview")]
#[test]
fn preview_grammar_accepts_the_signed_builder_hold_self_edges() {
    let package = validate(&format!("{GRAPH}{HOLD_GRAPH}")).unwrap();
    assert_eq!(package.steps_at(package.initial()).count(), 4);
}

#[cfg(feature = "workflow-role-preview")]
const HOLD_STATE: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";

#[cfg(feature = "workflow-role-preview")]
#[test]
fn signed_hold_acknowledgment_requires_current_live_lease_and_checkpoint() {
    let package = validate(include_str!(
        "../../domain/fixtures/role-lease-hold-predetermined-tree.ttl"
    ))
    .unwrap();
    let event = "https://tixology.dev/workflows/reviewed-build#acknowledge-builder-hold";
    let role = "https://tixology.dev/workflows/reviewed-build#builder";
    let step = package
        .steps_at(HOLD_STATE)
        .find(|(candidate_role, candidate_event, _)| {
            *candidate_role == role && *candidate_event == event
        })
        .unwrap()
        .2;
    assert_eq!(
        step.evidence()
            .iter()
            .map(|item| item.name())
            .collect::<Vec<_>>(),
        ["holdCheckpoint"]
    );
    let live = Facts {
        active_role_lease: true,
        ..Facts::new(false, true, false)
    };
    let evaluate = |kind, facts, evidence: &_| {
        package.evaluate(HOLD_STATE, role, event, kind, facts, evidence)
    };
    for facts in [
        Facts {
            active_role_lease: false,
            ..live
        },
        Facts {
            current_revision: false,
            ..live
        },
    ] {
        assert_eq!(
            evaluate(EventKind::Signed, facts, step.evidence()).unwrap_err(),
            Denied::Guard
        );
    }
    assert_eq!(
        evaluate(EventKind::Signed, live, &Default::default()).unwrap_err(),
        Denied::Evidence
    );
    assert_eq!(
        evaluate(EventKind::Automatic, live, step.evidence()).unwrap_err(),
        Denied::EventKind
    );
    let accepted = evaluate(EventKind::Signed, live, step.evidence()).unwrap();
    assert_eq!(accepted.next_state(), HOLD_STATE);
    assert_eq!(
        accepted.operation().unwrap().name(),
        "acknowledgeBuilderHold"
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn signed_controller_hold_edges_require_independence_and_resume_requires_a_retired_lease() {
    let package = validate(include_str!(
        "../../domain/fixtures/role-lease-hold-predetermined-tree.ttl"
    ))
    .unwrap();
    let controller = "https://tixology.dev/workflows/reviewed-build#hold-controller";
    let current = Facts::new(true, true, false);
    assert!(!current.independent_hold_controller);
    let independent = Facts {
        independent_hold_controller: true,
        ..current
    };
    for (event, operation, evidence) in [
        (
            "https://tixology.dev/workflows/reviewed-build#request-builder-hold",
            "requestBuilderHold",
            "holdRequest",
        ),
        (
            "https://tixology.dev/workflows/reviewed-build#resume-builder-hold",
            "resumeBuilderHold",
            "resolvedHold",
        ),
    ] {
        let step = package
            .steps_at(HOLD_STATE)
            .find(|(role, candidate_event, _)| *role == controller && *candidate_event == event)
            .unwrap()
            .2;
        let proofs = step.evidence();
        assert_eq!(
            proofs.iter().map(|item| item.name()).collect::<Vec<_>>(),
            [evidence]
        );
        let evaluate = |role, kind, facts, proofs: &_| {
            package.evaluate(HOLD_STATE, role, event, kind, facts, proofs)
        };
        let accepted = evaluate(controller, EventKind::Signed, independent, proofs).unwrap();
        assert_eq!(accepted.next_state(), HOLD_STATE);
        assert_eq!(accepted.operation().unwrap().name(), operation);
        for facts in [
            current,
            Facts {
                current_revision: false,
                ..independent
            },
        ] {
            assert_eq!(
                evaluate(controller, EventKind::Signed, facts, proofs).unwrap_err(),
                Denied::Guard
            );
        }
        assert_eq!(
            evaluate(
                controller,
                EventKind::Signed,
                independent,
                &Default::default()
            )
            .unwrap_err(),
            Denied::Evidence
        );
        assert_eq!(
            evaluate(controller, EventKind::Automatic, independent, proofs).unwrap_err(),
            Denied::EventKind
        );
        assert_eq!(
            evaluate(
                "https://tixology.dev/workflows/reviewed-build#builder",
                EventKind::Signed,
                independent,
                proofs
            )
            .unwrap_err(),
            Denied::Unavailable
        );
        let live_lease = Facts {
            active_role_lease: true,
            ..independent
        };
        assert_eq!(
            package
                .evaluate(
                    package.initial(),
                    controller,
                    event,
                    EventKind::Signed,
                    independent,
                    proofs
                )
                .unwrap_err(),
            Denied::Unavailable
        );
        if operation == "requestBuilderHold" {
            assert!(evaluate(controller, EventKind::Signed, live_lease, proofs).is_ok());
        }
        if operation == "resumeBuilderHold" {
            for facts in [
                live_lease,
                Facts {
                    phase_ready: false,
                    ..independent
                },
            ] {
                assert_eq!(
                    evaluate(controller, EventKind::Signed, facts, proofs).unwrap_err(),
                    Denied::Guard
                );
            }
        }
    }
}

#[test]
fn task_authorization_vocabulary_is_preview_only() {
    for (baseline, term) in [
        ("w:artifact", "w:taskAuthorizationRequest"),
        ("w:artifact", "w:taskAuthorizationDecision"),
        ("w:artifact", "w:approvedTaskAuthorization"),
        ("w:submitArtifact", "w:requestTaskAuthorization"),
        ("w:submitArtifact", "w:approveTaskAuthorization"),
        ("w:submitArtifact", "w:rejectTaskAuthorization"),
    ] {
        let parsed = validate(&GRAPH.replace(baseline, term));
        #[cfg(feature = "workflow-role-preview")]
        assert!(parsed.is_ok(), "{term}: {:?}", parsed.err());
        #[cfg(not(feature = "workflow-role-preview"))]
        assert_eq!(parsed.err(), Some(ValidationError::Schema), "{term}");
    }
}

#[test]
fn build_dispatch_vocabulary_is_preview_only() {
    for (baseline, term) in [
        ("w:artifact", "w:builderStart"),
        ("w:artifact", "w:committedArtifact"),
        ("w:submitArtifact", "w:startBuildExecution"),
        ("w:submitArtifact", "w:dispatchCommittedArtifact"),
    ] {
        let parsed = validate(&GRAPH.replace(baseline, term));
        #[cfg(feature = "workflow-role-preview")]
        assert!(parsed.is_ok(), "{term}: {:?}", parsed.err());
        #[cfg(not(feature = "workflow-role-preview"))]
        assert_eq!(parsed.err(), Some(ValidationError::Schema), "{term}");
    }
}

#[test]
fn single_parent_integration_evidence_is_preview_only() {
    let parsed = validate(&GRAPH.replace("w:artifact", "w:verifiedTaskSingleParentIntegration"));
    #[cfg(feature = "workflow-role-preview")]
    assert!(parsed.is_ok(), "{:?}", parsed.err());
    #[cfg(not(feature = "workflow-role-preview"))]
    assert_eq!(parsed.err(), Some(ValidationError::Schema));
}

#[test]
fn verified_task_closeout_evidence_is_preview_only() {
    let parsed = validate(&GRAPH.replace("w:artifact", "w:verifiedTaskCloseout"));
    #[cfg(feature = "workflow-role-preview")]
    assert!(parsed.is_ok(), "{:?}", parsed.err());
    #[cfg(not(feature = "workflow-role-preview"))]
    assert_eq!(parsed.err(), Some(ValidationError::Schema));
}

#[test]
fn changed_head_vocabulary_is_preview_only() {
    for (baseline, term) in [
        ("w:phaseReady", "w:independentMaintainer"),
        ("w:artifact", "w:observedIntegrationHeadChange"),
        ("w:artifact", "w:reworkBasis"),
        ("w:submitArtifact", "w:invalidateIntegrationHead"),
    ] {
        let parsed = validate(&GRAPH.replace(baseline, term));
        #[cfg(feature = "workflow-role-preview")]
        assert!(parsed.is_ok(), "{term}: {:?}", parsed.err());
        #[cfg(not(feature = "workflow-role-preview"))]
        assert_eq!(parsed.err(), Some(ValidationError::Schema), "{term}");
    }
}

#[test]
fn registered_signed_adapter_accepts_typed_context_bindings() {
    let declarations = "p:publish w:argument w:taskId, w:workRevision .";
    let bound = validate(&format!("{GRAPH}\n{declarations}")).unwrap();
    let adapter = bound.transitions().next().unwrap().adapter().unwrap();
    assert_eq!(adapter.operation, AdapterOperation::SubmitArtifact);
    assert_eq!(
        adapter.arguments,
        [AdapterArgument::TaskId, AdapterArgument::WorkRevision]
            .into_iter()
            .collect()
    );
    assert_ne!(bound.digest(), validate(GRAPH).unwrap().digest());
    assert_ne!(
        bound.contract_digest(),
        validate(GRAPH).unwrap().contract_digest()
    );

    for graph in [
        format!("{GRAPH}\np:publish w:argument <urn:external:execute> ."),
        format!("{GRAPH}\np:publish w:argument \"1.0.0\" ."),
        format!("{GRAPH}\np:ready w:argument w:taskId ."),
        format!(
            "{}\n{declarations}",
            GRAPH.replace(" ;\n    w:operation w:submitArtifact", "")
        ),
        format!(
            "{}\n{declarations}",
            GRAPH.replace("w:SignedEvent", "w:AutomaticEvent")
        ),
    ] {
        assert_eq!(validate(&graph).unwrap_err(), ValidationError::Schema);
    }
}
