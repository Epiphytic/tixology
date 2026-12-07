use tixology_workflow::Package;

const PRIOR: &str =
    include_str!("../../domain/fixtures/role-lease-changed-head-predetermined-tree.ttl");

const PHASE_CHILD: &str =
    include_str!("../../domain/fixtures/role-lease-phase-child-predetermined-tree.ttl");

#[test]
fn phase_child_source_changes_only_the_version_of_preview_ten() {
    assert_eq!(
        PHASE_CHILD,
        PRIOR.replace(
            "\"2.0.0-role-lease-preview.10\"",
            "\"2.0.0-role-lease-preview.11\"",
        )
    );
}

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_phase_child_preview() {
    assert_eq!(
        Package::parse_turtle(PHASE_CHILD).err(),
        Some(tixology_workflow::ValidationError::Schema)
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn phase_child_is_a_new_package_with_the_same_contract_as_preview_ten() {
    let prior = Package::parse_turtle(PRIOR).unwrap();
    let phase_child = Package::parse_turtle(PHASE_CHILD).unwrap();
    assert_eq!(phase_child.id(), prior.id());
    assert_eq!(phase_child.version(), "2.0.0-role-lease-preview.11");
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(prior.digest()),
        "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c"
    );
    assert_eq!(
        hex(phase_child.digest()),
        "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984"
    );
    assert_eq!(
        hex(phase_child.contract_digest()),
        "8ee7aa6baabb4a4a3aba1b7b589a334ff98ebb91c157d8a0f9ce33b5df5a6a3a"
    );
    assert_eq!(phase_child.contract_digest(), prior.contract_digest());
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn phase_child_and_preview_ten_evaluate_inherited_maintainer_and_closeout_actions() {
    use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts};

    let iri = |local| format!("https://tixology.dev/workflows/reviewed-build#{local}");
    for source in [PRIOR, PHASE_CHILD] {
        let package = Package::parse_turtle(source).unwrap();
        for (state, role, event, evidence, facts, next, operation) in [
            (
                "integration-ready",
                "maintainer",
                "integration-head-changed",
                Evidence::ObservedIntegrationHeadChange,
                Facts {
                    independent_maintainer: true,
                    rework_available: true,
                    ..Facts::new(false, true, false)
                },
                "rework-enrollment",
                AdapterOperation::InvalidateIntegrationHead,
            ),
            (
                "closeout-ready",
                "integrator",
                "closeout",
                Evidence::VerifiedTaskCloseout,
                Facts {
                    independent_integrator: true,
                    ..Facts::new(true, true, false)
                },
                "done",
                AdapterOperation::Closeout,
            ),
        ] {
            let accepted = package
                .evaluate(
                    &iri(state),
                    &iri(role),
                    &iri(event),
                    EventKind::Signed,
                    facts,
                    &[evidence].into(),
                )
                .unwrap();
            assert_eq!(accepted.next_state(), iri(next));
            assert_eq!(accepted.operation(), Some(operation));
        }
    }
}
