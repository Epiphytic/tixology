use tixology_workflow::Package;

const INTEGRATION_PREVIEW: &str =
    include_str!("../../domain/fixtures/role-lease-integration-predetermined-tree.ttl");

const SINGLE_PARENT_PREVIEW: &str =
    include_str!("../../domain/fixtures/role-lease-squash-integration-predetermined-tree.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_task_integration_preview() {
    for source in [INTEGRATION_PREVIEW, SINGLE_PARENT_PREVIEW] {
        assert_eq!(
            Package::parse_turtle(source).err(),
            Some(tixology_workflow::ValidationError::Schema)
        );
    }
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn task_integration_preview_has_an_exact_phase_only_identity() {
    let package = Package::parse_turtle(INTEGRATION_PREVIEW).unwrap();
    assert_eq!(
        package.id(),
        "https://tixology.dev/workflows/predetermined-tree"
    );
    assert_eq!(package.version(), "2.0.0-role-lease-preview.4");
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(package.digest()),
        "40930aaffd1e6581b77c3e8d1dc90795ff029de67830e57132f38de1e430f524"
    );
    assert_eq!(
        hex(package.contract_digest()),
        "1b5e38c9f17df95d1a48417b269f2e4938c2d76ddfd9e89d4b3c420b1a98fa7c"
    );
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::*;
    use std::collections::BTreeSet;
    use tixology_workflow::{AdapterOperation, Denied, EventKind, Evidence, Facts, Transition};

    const INTEGRATION_READY: &str =
        "https://tixology.dev/workflows/reviewed-build#integration-ready";
    const CLOSEOUT_READY: &str = "https://tixology.dev/workflows/reviewed-build#closeout-ready";
    const INTEGRATOR: &str = "https://tixology.dev/workflows/reviewed-build#integrator";
    const INTEGRATE: &str = "https://tixology.dev/workflows/reviewed-build#integrate";
    const CLOSEOUT: &str = "https://tixology.dev/workflows/reviewed-build#closeout";

    fn verified() -> Facts {
        Facts {
            active_role_lease: true,
            independent_integrator: true,
            integration_authorized: true,
            ..Facts::new(true, true, false)
        }
    }

    #[test]
    fn single_parent_preview_keeps_the_build_dispatch_contract_and_exact_identity() {
        let package = Package::parse_turtle(SINGLE_PARENT_PREVIEW).unwrap();
        assert_eq!(
            package.id(),
            "https://tixology.dev/workflows/predetermined-tree"
        );
        assert_eq!(package.version(), "2.0.0-role-lease-preview.8");
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            hex(package.digest()),
            "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32"
        );
        assert_eq!(
            hex(package.contract_digest()),
            "e19db3c2e3a2d8effae248af8905cbdc070a6084ae57d64f78cf75110b5ee039"
        );

        let base =
            include_str!("../../domain/fixtures/role-lease-build-dispatch-predetermined-tree.ttl");
        let transition = "build:integrate-transition a w:Transition ;";
        let closeout = "build:closeout-transition a w:Transition ;";
        let (preview_before, updated_tail) = SINGLE_PARENT_PREVIEW.split_once(transition).unwrap();
        let (base_before, base_tail) = base.split_once(transition).unwrap();
        assert_eq!(
            preview_before.replace("preview.8", "preview.7"),
            base_before
        );
        assert_eq!(
            updated_tail.split_once(closeout).unwrap().1,
            base_tail.split_once(closeout).unwrap().1
        );
    }

    #[test]
    fn classic_and_single_parent_integration_evidence_cannot_substitute_for_each_other() {
        let classic = Package::parse_turtle(INTEGRATION_PREVIEW).unwrap();
        let single_parent = Package::parse_turtle(SINGLE_PARENT_PREVIEW).unwrap();
        let new_evidence = Evidence::VerifiedTaskSingleParentIntegration;
        let evaluate = |package: &Package, evidence| {
            package
                .evaluate(
                    INTEGRATION_READY,
                    INTEGRATOR,
                    INTEGRATE,
                    EventKind::Signed,
                    verified(),
                    &[evidence].into(),
                )
                .map(|step| step.next_state().to_owned())
        };
        assert_eq!(
            evaluate(&single_parent, Evidence::VerifiedTaskIntegration),
            Err(Denied::Evidence)
        );
        assert_eq!(evaluate(&classic, new_evidence), Err(Denied::Evidence));
        assert_eq!(
            evaluate(&single_parent, new_evidence).unwrap(),
            CLOSEOUT_READY
        );
        assert_eq!(
            evaluate(&classic, Evidence::VerifiedTaskIntegration).unwrap(),
            CLOSEOUT_READY
        );
    }

    #[test]
    fn task_integration_requires_all_five_facts_and_verified_task_evidence() {
        for (source, evidence) in integration_cases() {
            check_required_integration_facts(source, evidence);
        }
    }

    fn integration_cases() -> [(&'static str, Evidence); 2] {
        [
            (INTEGRATION_PREVIEW, Evidence::VerifiedTaskIntegration),
            (
                SINGLE_PARENT_PREVIEW,
                Evidence::VerifiedTaskSingleParentIntegration,
            ),
        ]
    }

    fn check_required_integration_facts(source: &str, proof: Evidence) {
        let package = Package::parse_turtle(source).unwrap();
        let facts = verified();
        let mut defaults = Facts::new(true, true, true);
        defaults.active_role_lease = true;
        let run = |facts, evidence: &BTreeSet<_>| -> Result<&Transition, Denied> {
            package.evaluate(
                INTEGRATION_READY,
                INTEGRATOR,
                INTEGRATE,
                EventKind::Signed,
                facts,
                evidence,
            )
        };
        let evidence = [proof].into();
        for (missing, incomplete) in [
            (
                "currentRevision",
                Facts {
                    current_revision: false,
                    ..facts
                },
            ),
            (
                "phaseReady",
                Facts {
                    phase_ready: false,
                    ..facts
                },
            ),
            (
                "activeRoleLease",
                Facts {
                    active_role_lease: false,
                    ..facts
                },
            ),
            (
                "independentIntegrator",
                Facts {
                    integration_authorized: true,
                    ..defaults
                },
            ),
            (
                "integrationAuthorized",
                Facts {
                    independent_integrator: true,
                    ..defaults
                },
            ),
        ] {
            assert_eq!(
                run(incomplete, &evidence).unwrap_err(),
                Denied::Guard,
                "integration without {missing}"
            );
        }
        for unverified in [BTreeSet::new(), [Evidence::Integration].into()] {
            assert_eq!(run(facts, &unverified).unwrap_err(), Denied::Evidence);
        }
        let step = run(facts, &evidence).unwrap();
        assert_eq!(
            step.id(),
            "https://tixology.dev/workflows/reviewed-build#integrate-transition"
        );
        assert_eq!(
            step.operation(),
            Some(AdapterOperation::RecordTaskIntegration)
        );
        assert_eq!(step.next_state(), CLOSEOUT_READY);
        assert_eq!(step.evidence(), &evidence);
    }

    #[test]
    fn verified_task_evidence_only_applies_to_the_signed_integrator_step() {
        for (source, evidence) in integration_cases() {
            check_integration_boundaries(source, evidence);
        }
    }

    fn check_integration_boundaries(source: &str, proof: Evidence) {
        let package = Package::parse_turtle(source).unwrap();
        let facts = verified();
        let evidence = [proof].into();
        for (state, role, event, kind, denied) in [
            (
                INTEGRATION_READY,
                "https://tixology.dev/workflows/reviewed-build#technical-reviewer",
                INTEGRATE,
                EventKind::Signed,
                Denied::Unavailable,
            ),
            (
                "https://tixology.dev/workflows/reviewed-build#technical-review-ready",
                INTEGRATOR,
                INTEGRATE,
                EventKind::Signed,
                Denied::Unavailable,
            ),
            (
                CLOSEOUT_READY,
                INTEGRATOR,
                INTEGRATE,
                EventKind::Signed,
                Denied::Unavailable,
            ),
            (
                INTEGRATION_READY,
                INTEGRATOR,
                CLOSEOUT,
                EventKind::Signed,
                Denied::Unavailable,
            ),
            (
                INTEGRATION_READY,
                INTEGRATOR,
                INTEGRATE,
                EventKind::Automatic,
                Denied::EventKind,
            ),
            (
                CLOSEOUT_READY,
                INTEGRATOR,
                CLOSEOUT,
                EventKind::Signed,
                Denied::Evidence,
            ),
        ] {
            assert_eq!(
                package
                    .evaluate(state, role, event, kind, facts, &evidence)
                    .unwrap_err(),
                denied,
                "{state} {role} {event}"
            );
        }
        let steps: Vec<_> = package.steps_at(CLOSEOUT_READY).collect();
        let [(role, event, closeout)] = steps.as_slice() else {
            panic!("expected exactly one declared closeout");
        };
        assert_eq!((*role, *event), (INTEGRATOR, CLOSEOUT));
        assert_eq!(closeout.operation(), Some(AdapterOperation::Closeout));
        assert_eq!(closeout.evidence(), &[Evidence::Integration].into());
    }
}
