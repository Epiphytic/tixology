use tixology_workflow::{
    AdapterOperation, BoundaryFixture, Denied, EventKind, Evidence, Facts, Package,
};

const PACKAGE: &str = include_str!("../packages/predetermined-tree.ttl");
const DECLARATIONS: &str = include_str!("fixtures/predetermined-tree-submit.ttl");
const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";

#[test]
fn declared_submit_fixtures_run_against_the_shipped_package() {
    let declared = Package::parse_turtle(&format!("{PACKAGE}\n{DECLARATIONS}")).unwrap();
    let package = Package::parse_turtle(PACKAGE).unwrap();
    let transition_id = format!("{BUILD}submit-transition");
    let declarations: std::collections::BTreeSet<_> = declared
        .transitions()
        .flat_map(|transition| {
            transition
                .boundary_fixtures()
                .iter()
                .map(move |fixture| (transition.id(), *fixture))
        })
        .collect();

    let initial_state = format!("{BUILD}artifact-ready");
    let next_state = format!("{BUILD}ontology-ready");
    let builder = format!("{BUILD}builder");
    let wrong_role = format!("{BUILD}ontology-reviewer");
    let event = format!("{BUILD}submit");
    let current_revision = 2;
    // The caller supplies revision and evidence. Evaluation has no input for a
    // clock, lease generation, or request ID and makes no writes.
    let evaluate = |state: &str, role: &str, request_revision| {
        package.evaluate(
            state,
            role,
            &event,
            EventKind::Signed,
            Facts::new(false, request_revision == current_revision, false),
            &[Evidence::Artifact].into(),
        )
    };

    let ordered_fixtures = [
        BoundaryFixture::StaleRevision,
        BoundaryFixture::HandoffSuccess,
    ];
    assert_eq!(
        declarations,
        ordered_fixtures
            .map(|fixture| (transition_id.as_str(), fixture))
            .into()
    );

    let mut state = initial_state.as_str();
    for fixture in ordered_fixtures {
        match fixture {
            BoundaryFixture::StaleRevision => {
                assert_eq!(evaluate(state, &builder, 1).unwrap_err(), Denied::Guard);
            }
            BoundaryFixture::HandoffSuccess => {
                assert_eq!(
                    evaluate(state, &wrong_role, 2).unwrap_err(),
                    Denied::Unavailable
                );
                let transition = evaluate(state, &builder, 2).unwrap();
                assert_eq!(transition.id(), transition_id);
                assert_eq!(transition.next_state(), next_state);
                assert_eq!(
                    transition.operation(),
                    Some(AdapterOperation::SubmitArtifact)
                );
                assert_eq!(transition.evidence(), &[Evidence::Artifact].into());
                state = transition.next_state();
            }
            _ => panic!("fixture has no conformance case: {fixture:?}"),
        }
    }
    assert_eq!(
        evaluate(state, &builder, 2).unwrap_err(),
        Denied::Unavailable
    );
}
