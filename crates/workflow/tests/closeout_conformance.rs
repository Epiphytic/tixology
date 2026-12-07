use tixology_workflow::Package;

const CLOSEOUT_PREVIEW: &str =
    include_str!("../../domain/fixtures/role-lease-closeout-predetermined-tree.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_closeout_preview() {
    assert_eq!(
        Package::parse_turtle(CLOSEOUT_PREVIEW).err(),
        Some(tixology_workflow::ValidationError::Schema)
    );
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::*;
    use tixology_workflow::{AdapterOperation, Denied, EventKind, Evidence, Facts};

    const SOURCE: &str = "https://tixology.dev/workflows/reviewed-build#closeout-ready";
    const INTEGRATOR: &str = "https://tixology.dev/workflows/reviewed-build#integrator";
    const CLOSEOUT: &str = "https://tixology.dev/workflows/reviewed-build#closeout";
    const DONE: &str = "https://tixology.dev/workflows/reviewed-build#done";

    #[test]
    fn preview_closeout_has_exact_identity_and_inherits_the_prior_graph() {
        let preview = Package::parse_turtle(CLOSEOUT_PREVIEW).unwrap();
        let prior = include_str!(
            "../../domain/fixtures/role-lease-squash-integration-predetermined-tree.ttl"
        );
        let delimiter = "build:closeout-transition a w:Transition ;";
        assert_eq!(
            CLOSEOUT_PREVIEW
                .split_once(delimiter)
                .unwrap()
                .0
                .replace("preview.9", "preview.8"),
            prior.split_once(delimiter).unwrap().0
        );
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(preview.version(), "2.0.0-role-lease-preview.9");
        assert_eq!(
            hex(preview.digest()),
            "e52d857efca1ec1970469311ae0678f754ea8fbb72978b3340aed568792ac311"
        );
        assert_eq!(
            hex(preview.contract_digest()),
            "7dbb11023baf83364c7b9a30dc2c11913601cb2da49111b0f0af0e26547ea6e3"
        );
    }

    #[test]
    fn signed_closeout_requires_distinct_evidence_and_current_independent_scope_without_a_lease() {
        let package = Package::parse_turtle(CLOSEOUT_PREVIEW).unwrap();
        let closeout_evidence = &[Evidence::VerifiedTaskCloseout].into();
        let eligible = Facts {
            independent_integrator: true,
            ..Facts::new(true, true, false)
        };
        assert!(!eligible.active_role_lease && !eligible.integration_authorized);
        let evaluate = |state, role, kind, facts, evidence: &_| {
            package.evaluate(state, role, CLOSEOUT, kind, facts, evidence)
        };
        let accepted = evaluate(
            SOURCE,
            INTEGRATOR,
            EventKind::Signed,
            eligible,
            closeout_evidence,
        )
        .unwrap();
        assert_eq!(accepted.id(), format!("{CLOSEOUT}-transition"));
        assert_eq!(accepted.operation(), Some(AdapterOperation::Closeout));
        assert_eq!(accepted.next_state(), DONE);
        assert_eq!(package.steps_at(DONE).count(), 0);

        for facts in [
            Facts {
                current_revision: false,
                ..eligible
            },
            Facts {
                phase_ready: false,
                ..eligible
            },
            Facts {
                independent_integrator: false,
                ..eligible
            },
        ] {
            assert_eq!(
                evaluate(
                    SOURCE,
                    INTEGRATOR,
                    EventKind::Signed,
                    facts,
                    closeout_evidence
                )
                .unwrap_err(),
                Denied::Guard
            );
        }
        for evidence in [
            [Evidence::Integration].into(),
            [Evidence::VerifiedTaskSingleParentIntegration].into(),
            Default::default(),
        ] {
            assert_eq!(
                evaluate(SOURCE, INTEGRATOR, EventKind::Signed, eligible, &evidence).unwrap_err(),
                Denied::Evidence
            );
        }
        assert_eq!(
            evaluate(
                SOURCE,
                INTEGRATOR,
                EventKind::Automatic,
                eligible,
                closeout_evidence
            )
            .unwrap_err(),
            Denied::EventKind
        );
        assert_eq!(
            evaluate(
                DONE,
                INTEGRATOR,
                EventKind::Signed,
                eligible,
                closeout_evidence
            )
            .unwrap_err(),
            Denied::Unavailable
        );
        let reviewer = "https://tixology.dev/workflows/reviewed-build#technical-reviewer";
        assert_eq!(
            evaluate(
                SOURCE,
                reviewer,
                EventKind::Signed,
                eligible,
                closeout_evidence
            )
            .unwrap_err(),
            Denied::Unavailable
        );
        let integration = "https://tixology.dev/workflows/reviewed-build#integration-ready";
        assert_eq!(
            evaluate(
                integration,
                INTEGRATOR,
                EventKind::Signed,
                eligible,
                closeout_evidence
            )
            .unwrap_err(),
            Denied::Unavailable
        );

        let prior = Package::parse_turtle(include_str!(
            "../../domain/fixtures/role-lease-squash-integration-predetermined-tree.ttl"
        ))
        .unwrap();
        assert_eq!(
            prior
                .evaluate(
                    SOURCE,
                    INTEGRATOR,
                    CLOSEOUT,
                    EventKind::Signed,
                    eligible,
                    closeout_evidence
                )
                .unwrap_err(),
            Denied::Evidence
        );
    }
}
