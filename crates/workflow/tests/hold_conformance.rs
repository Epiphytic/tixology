use tixology_workflow::Package;

const HOLD_PREVIEW: &str =
    include_str!("../../domain/fixtures/role-lease-hold-predetermined-tree.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_builder_hold_preview() {
    assert_eq!(
        Package::parse_turtle(HOLD_PREVIEW).err(),
        Some(tixology_workflow::ValidationError::Schema)
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn builder_hold_preview_inherits_the_rework_package_with_only_signed_self_edges() {
    let package = Package::parse_turtle(HOLD_PREVIEW).unwrap();
    let original = include_str!("../../domain/fixtures/role-lease-rework-predetermined-tree.ttl");
    let inherited = HOLD_PREVIEW
        .replace("2.0.0-role-lease-preview.5", "2.0.0-role-lease-preview.3")
        .replace("build:hold-controller a w:Role .\n", "")
        .replace("build:request-builder-hold a w:SignedEvent .\n", "")
        .replace("build:acknowledge-builder-hold a w:SignedEvent .\n", "")
        .replace("build:resume-builder-hold a w:SignedEvent .\n", "");
    let (before, new_edges) = inherited
        .split_once("build:request-builder-hold-transition a w:Transition ;")
        .unwrap();
    let (_, after) = new_edges
        .split_once("build:approve-ontology-transition a w:Transition ;")
        .unwrap();
    assert_eq!(
        format!("{before}build:approve-ontology-transition a w:Transition ;{after}"),
        original
    );

    let state = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
    let steps: Vec<_> = package.steps_at(state).collect();
    assert_eq!(steps.len(), 4);
    assert_eq!(
        steps
            .iter()
            .filter(|(_, _, step)| step.next_state() == state)
            .count(),
        3
    );

    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(package.digest()),
        "d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582"
    );
    assert_eq!(
        hex(package.contract_digest()),
        "6422e302a43f14cae15da56a5a2a6a3b8cdda72a8dbedbb05b8a883610d08c66"
    );
}
