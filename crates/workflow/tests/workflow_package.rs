use tixology_workflow::{Denied, EventKind, Evidence, Facts, Package, ValidationError};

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
fn shipped_intake_models_converge_on_verified_integration() {
    let package_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("packages");
    for strategy in ["predetermined-tree", "suggestion-pool"] {
        let source = std::fs::read_to_string(package_dir.join(format!("{strategy}.ttl"))).unwrap();
        let package = Package::parse_turtle(&source).unwrap();
        let base = "https://tixology.dev/workflows/";
        assert_eq!(package.id(), format!("{base}{strategy}"));
        let iri = |local: &str| format!("{base}reviewed-build#{local}");
        let facts = Facts {
            phase_ready: true,
            current_revision: true,
            independent_reviewer: true,
        };
        let (role, event, evidence) = if strategy == "predetermined-tree" {
            ("phase-reviewer", "accept-phase", Evidence::PhaseReview)
        } else {
            ("tix-reviewer", "accept-suggestion", Evidence::TixReview)
        };
        for stale_facts in [
            Facts {
                independent_reviewer: false,
                ..facts
            },
            Facts {
                current_revision: false,
                ..facts
            },
        ] {
            assert!(matches!(
                package.evaluate(
                    package.initial(),
                    &iri(role),
                    &iri(event),
                    EventKind::Signed,
                    stale_facts,
                    &[evidence].into_iter().collect()
                ),
                Err(Denied::Guard)
            ));
        }
        let mut state = package.initial();
        for (role, event, evidence) in [
            (role, event, evidence),
            ("builder", "enroll", Evidence::WorktreeEnrollment),
            ("builder", "submit", Evidence::Artifact),
            (
                "ontology-reviewer",
                "approve-ontology",
                Evidence::OntologyReview,
            ),
            ("tix-reviewer", "approve-tix", Evidence::TixReview),
            ("integrator", "integrate", Evidence::Integration),
            ("integrator", "closeout", Evidence::Integration),
        ] {
            state = package
                .evaluate(
                    state,
                    &iri(role),
                    &iri(event),
                    EventKind::Signed,
                    facts,
                    &[evidence].into_iter().collect(),
                )
                .unwrap()
                .next_state();
        }
        assert!(package.is_terminal(state));
    }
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
