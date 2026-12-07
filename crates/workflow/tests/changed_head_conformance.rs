use tixology_workflow::Package;

const CHANGED_HEAD: &str =
    include_str!("../../domain/fixtures/role-lease-changed-head-predetermined-tree.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_changed_head_preview() {
    assert_eq!(
        Package::parse_turtle(CHANGED_HEAD).err(),
        Some(tixology_workflow::ValidationError::Schema)
    );
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::*;
    use tixology_workflow::{Denied, EventKind, Evidence, Facts};

    fn iri(local: &str) -> String {
        format!("https://tixology.dev/workflows/reviewed-build#{local}")
    }

    #[test]
    fn changed_head_preview_has_exact_identity() {
        let preview = Package::parse_turtle(CHANGED_HEAD).unwrap();
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            preview.id(),
            "https://tixology.dev/workflows/predetermined-tree"
        );
        assert_eq!(preview.version(), "2.0.0-role-lease-preview.10");
        assert_eq!(
            hex(preview.digest()),
            "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c"
        );
        assert_eq!(
            hex(preview.contract_digest()),
            "8ee7aa6baabb4a4a3aba1b7b589a334ff98ebb91c157d8a0f9ce33b5df5a6a3a"
        );
    }

    #[test]
    fn invalidation_requires_signed_independent_maintainer_with_rework_available() {
        let preview = Package::parse_turtle(CHANGED_HEAD).unwrap();
        let archived = Package::parse_turtle(include_str!(
            "../../domain/fixtures/role-lease-closeout-predetermined-tree.ttl"
        ))
        .unwrap();
        let state = iri("integration-ready");
        let role = iri("maintainer");
        let event = iri("integration-head-changed");
        let evidence = &[Evidence::ObservedIntegrationHeadChange].into();
        let current = Facts {
            rework_available: true,
            ..Facts::new(false, true, false)
        };
        assert!(!current.independent_maintainer && !current.active_role_lease);
        let verified = Facts {
            independent_maintainer: true,
            ..current
        };
        let evaluate = |package: &Package, state: &str, role: &str, kind, facts, proofs: &_| {
            package
                .evaluate(state, role, &event, kind, facts, proofs)
                .map(|rule| {
                    (
                        rule.id().to_owned(),
                        rule.next_state().to_owned(),
                        rule.operation(),
                    )
                })
        };

        let expected = (
            iri("invalidate-integration-head-transition"),
            iri("rework-enrollment"),
            Some(tixology_workflow::AdapterOperation::InvalidateIntegrationHead),
        );
        assert_eq!(
            evaluate(
                &preview,
                &state,
                &role,
                EventKind::Signed,
                verified,
                evidence
            )
            .unwrap(),
            expected
        );
        let live_lease = Facts {
            active_role_lease: true,
            ..verified
        };
        assert!(
            evaluate(
                &preview,
                &state,
                &role,
                EventKind::Signed,
                live_lease,
                evidence
            )
            .is_ok()
        );
        for facts in [
            Facts {
                independent_integrator: true,
                independent_reviewer: true,
                independent_hold_controller: true,
                ..current
            },
            Facts {
                current_revision: false,
                ..verified
            },
            Facts {
                rework_available: false,
                ..verified
            },
        ] {
            assert_eq!(
                evaluate(&preview, &state, &role, EventKind::Signed, facts, evidence),
                Err(Denied::Guard)
            );
        }
        assert_eq!(
            evaluate(
                &preview,
                &state,
                &role,
                EventKind::Signed,
                verified,
                &[Evidence::VerifiedTaskSingleParentIntegration].into()
            ),
            Err(Denied::Evidence)
        );
        assert_eq!(
            evaluate(
                &preview,
                &state,
                &role,
                EventKind::Automatic,
                verified,
                evidence
            ),
            Err(Denied::EventKind)
        );
        assert_eq!(
            evaluate(
                &preview,
                &state,
                &iri("integrator"),
                EventKind::Signed,
                verified,
                evidence
            ),
            Err(Denied::Unavailable)
        );
        assert_eq!(
            evaluate(
                &preview,
                &iri("closeout-ready"),
                &role,
                EventKind::Signed,
                verified,
                evidence
            ),
            Err(Denied::Unavailable)
        );
        assert_eq!(
            evaluate(
                &archived,
                &state,
                &role,
                EventKind::Signed,
                verified,
                evidence
            ),
            Err(Denied::Unavailable)
        );
    }

    #[test]
    fn replacement_enrollment_requires_the_new_typed_basis_and_ordinary_enrollment_evidence() {
        let preview = Package::parse_turtle(CHANGED_HEAD).unwrap();
        let archived = Package::parse_turtle(include_str!(
            "../../domain/fixtures/role-lease-closeout-predetermined-tree.ttl"
        ))
        .unwrap();
        let state = iri("rework-enrollment");
        let role = iri("builder");
        let event = iri("enroll-rework");
        let worktree = Evidence::WorktreeEnrollment;
        let basis = Evidence::ReworkBasis;
        let facts = Facts {
            rework_available: true,
            ..Facts::new(true, true, false)
        };
        let evaluate = |package: &Package, proofs: &_| {
            package
                .evaluate(&state, &role, &event, EventKind::Signed, facts, proofs)
                .map(|rule| rule.next_state().to_owned())
        };
        for incomplete in [
            [worktree, Evidence::RejectedAttempt].into(),
            [worktree].into(),
            [basis].into(),
        ] {
            assert_eq!(evaluate(&preview, &incomplete), Err(Denied::Evidence));
        }
        assert_eq!(
            evaluate(&preview, &[worktree, basis].into()).unwrap(),
            iri("artifact-ready")
        );
        assert_eq!(
            evaluate(&archived, &[worktree, Evidence::RejectedAttempt].into()).unwrap(),
            iri("artifact-ready")
        );
        assert_eq!(
            evaluate(&archived, &[worktree, basis].into()),
            Err(Denied::Evidence)
        );
    }
}
