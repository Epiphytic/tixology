use tixology_workflow::Package;

const PREVIEW: &str =
    include_str!("../../domain/fixtures/role-lease-build-dispatch-predetermined-tree.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_build_dispatch_preview() {
    assert_eq!(
        Package::parse_turtle(PREVIEW).err(),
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

    fn verified() -> Facts {
        Facts {
            active_role_lease: true,
            ..Facts::new(true, true, true)
        }
    }

    #[test]
    fn build_dispatch_preview_has_exact_package_identity() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            package.id(),
            "https://tixology.dev/workflows/predetermined-tree"
        );
        assert_eq!(package.version(), "2.0.0-role-lease-preview.7");
        assert_eq!(
            hex(package.digest()),
            "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254"
        );
        assert_eq!(
            hex(package.contract_digest()),
            "69b09aaadd3af18c8ff9d7372703e676a04f2b3fd518eb83b7ec15555d1da4e4"
        );
    }

    #[test]
    fn build_dispatch_preview_keeps_gate_free_independent_intake() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        assert_eq!(package.steps_at(package.initial()).count(), 1);
        let accepted = package
            .evaluate(
                package.initial(),
                &iri("phase-reviewer"),
                &iri("accept-phase"),
                EventKind::Signed,
                Facts::new(false, true, true),
                &[Evidence::PhaseReview].into(),
            )
            .unwrap();
        assert_eq!(accepted.next_state(), iri("enrollment"));
    }

    #[test]
    fn archived_role_previews_submit_directly_for_review_without_start_evidence() {
        for source in [
            include_str!("../../domain/fixtures/role-lease-predetermined-tree.ttl"),
            include_str!("../../domain/fixtures/role-lease-reviewed-predetermined-tree.ttl"),
            include_str!("../../domain/fixtures/role-lease-rework-predetermined-tree.ttl"),
            include_str!("../../domain/fixtures/role-lease-integration-predetermined-tree.ttl"),
            include_str!("../../domain/fixtures/role-lease-hold-predetermined-tree.ttl"),
            include_str!(
                "../../domain/fixtures/role-lease-task-authorization-predetermined-tree.ttl"
            ),
        ] {
            let package = Package::parse_turtle(source).unwrap();
            let accepted = package
                .evaluate(
                    &iri("artifact-ready"),
                    &iri("builder"),
                    &iri("submit"),
                    EventKind::Signed,
                    verified(),
                    &[Evidence::Artifact].into(),
                )
                .unwrap();
            assert_eq!(accepted.next_state(), iri("ontology-ready"));
        }
    }

    #[test]
    fn builder_start_is_a_signed_self_edge_for_a_current_live_lease() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        let stage = iri("artifact-ready");
        let role = iri("builder");
        let event = iri("start-build");
        let evidence = &[Evidence::BuilderStart].into();
        let evaluate =
            |kind, facts, proofs: &_| package.evaluate(&stage, &role, &event, kind, facts, proofs);
        let accepted = evaluate(EventKind::Signed, verified(), evidence).unwrap();
        assert_eq!(accepted.id(), iri("start-build-transition"));
        assert_eq!(accepted.next_state(), stage);
        assert_eq!(accepted.operation().unwrap().name(), "startBuildExecution");
        for facts in [
            Facts {
                current_revision: false,
                ..verified()
            },
            Facts {
                phase_ready: false,
                ..verified()
            },
            Facts {
                active_role_lease: false,
                ..verified()
            },
        ] {
            assert_eq!(
                evaluate(EventKind::Signed, facts, evidence).unwrap_err(),
                Denied::Guard
            );
        }
        assert_eq!(
            evaluate(EventKind::Signed, verified(), &Default::default()).unwrap_err(),
            Denied::Evidence
        );
        assert_eq!(
            evaluate(EventKind::Automatic, verified(), evidence).unwrap_err(),
            Denied::EventKind
        );
    }

    #[test]
    fn submit_requires_start_and_artifact_then_waits_for_independent_dispatch() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        let ready = iri("artifact-ready");
        let committed = iri("artifact-committed");
        let builder = iri("builder");
        let submit = iri("submit");
        let start = Evidence::BuilderStart;
        let evaluate = |proofs: &_| {
            package.evaluate(
                &ready,
                &builder,
                &submit,
                EventKind::Signed,
                verified(),
                proofs,
            )
        };
        assert_eq!(
            evaluate(&[Evidence::Artifact].into()).unwrap_err(),
            Denied::Evidence
        );
        assert_eq!(evaluate(&[start].into()).unwrap_err(), Denied::Evidence);
        let accepted = evaluate(&[Evidence::Artifact, start].into()).unwrap();
        assert_eq!(accepted.id(), iri("submit-transition"));
        assert_eq!(accepted.next_state(), committed);
        assert_eq!(accepted.operation().unwrap().name(), "submitArtifact");

        let dispatcher = iri("phase-reviewer");
        let dispatch = iri("dispatch-artifact");
        assert_eq!(package.steps_at(&committed).count(), 1);
        let evidence = &[Evidence::CommittedArtifact].into();
        let evaluate = |stage, role, kind, facts, proofs: &_| {
            package.evaluate(stage, role, &dispatch, kind, facts, proofs)
        };
        let independent_dispatch = Facts::new(true, true, true);
        let accepted = evaluate(
            &committed,
            &dispatcher,
            EventKind::Signed,
            independent_dispatch,
            evidence,
        )
        .unwrap();
        assert_eq!(accepted.id(), iri("dispatch-artifact-transition"));
        assert_eq!(accepted.next_state(), iri("ontology-ready"));
        assert_eq!(
            accepted.operation().unwrap().name(),
            "dispatchCommittedArtifact"
        );
        for facts in [
            Facts::new(false, true, true),
            Facts::new(true, false, true),
            Facts::new(true, true, false),
        ] {
            assert_eq!(
                evaluate(&committed, &dispatcher, EventKind::Signed, facts, evidence).unwrap_err(),
                Denied::Guard
            );
        }
        assert_eq!(
            evaluate(
                &committed,
                &dispatcher,
                EventKind::Signed,
                independent_dispatch,
                &[Evidence::Artifact].into()
            )
            .unwrap_err(),
            Denied::Evidence
        );
        assert_eq!(
            evaluate(
                &committed,
                &dispatcher,
                EventKind::Automatic,
                independent_dispatch,
                evidence
            )
            .unwrap_err(),
            Denied::EventKind
        );
        assert_eq!(
            evaluate(
                &committed,
                &builder,
                EventKind::Signed,
                independent_dispatch,
                evidence
            )
            .unwrap_err(),
            Denied::Unavailable
        );
        assert_eq!(
            evaluate(
                &ready,
                &dispatcher,
                EventKind::Signed,
                independent_dispatch,
                evidence
            )
            .unwrap_err(),
            Denied::Unavailable
        );
    }
}
