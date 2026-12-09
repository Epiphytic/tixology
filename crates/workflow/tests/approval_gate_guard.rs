use tixology_workflow::{Package, ValidationError};

const GRAPH: &str = r#"
@prefix w: <https://tixology.dev/workflow/v1#> .
@prefix p: <urn:approval-gate-test:> .

p:package a w:Workflow ; w:version "1.0.0" ; w:initial p:reviewed ;
    w:terminal p:approval, p:integration .
p:reviewed a w:State .
p:approval a w:State .
p:integration a w:State .
p:coordinator a w:Role .
p:advance a w:SignedEvent .
p:require-approval a w:Transition ; w:from p:reviewed ; w:role p:coordinator ;
    w:event p:advance ; w:to p:approval ; w:requireTrue w:approvalGateEnabled ;
    w:operation w:submitArtifact .
p:skip-approval a w:Transition ; w:from p:reviewed ; w:role p:coordinator ;
    w:event p:advance ; w:to p:integration ; w:requireFalse w:approvalGateEnabled ;
    w:operation w:submitArtifact .
"#;

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn approval_gate_guard_requires_preview_feature() {
    assert_eq!(
        Package::parse_turtle(GRAPH).unwrap_err(),
        ValidationError::Schema
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn approval_gate_selects_exactly_one_branch() {
    use tixology_workflow::{EventKind, Facts};

    let package = Package::parse_turtle(GRAPH).unwrap();
    let select = |facts| {
        package
            .evaluate(
                "urn:approval-gate-test:reviewed",
                "urn:approval-gate-test:coordinator",
                "urn:approval-gate-test:advance",
                EventKind::Signed,
                facts,
                &Default::default(),
            )
            .unwrap()
            .next_state()
    };

    assert_eq!(
        select(Facts::default()),
        "urn:approval-gate-test:integration"
    );
    assert_eq!(
        select(Facts::new(true, true, true)),
        "urn:approval-gate-test:integration"
    );
    assert_eq!(
        select(Facts {
            approval_gate_enabled: true,
            ..Facts::default()
        }),
        "urn:approval-gate-test:approval"
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn approval_gate_overlapping_branches_are_invalid() {
    let overlap = GRAPH.replace(
        "w:requireFalse w:approvalGateEnabled",
        "w:requireTrue w:approvalGateEnabled",
    );
    assert_eq!(
        Package::parse_turtle(&overlap).unwrap_err(),
        ValidationError::Ambiguous
    );
}
