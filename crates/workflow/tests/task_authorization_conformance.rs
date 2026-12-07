use tixology_workflow::Package;

const PREVIEW: &str =
    include_str!("../../domain/fixtures/role-lease-task-authorization-predetermined-tree.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_task_authorization_preview() {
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

    #[test]
    fn task_authorization_preview_has_exact_package_identity() {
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
        assert_eq!(package.version(), "2.0.0-role-lease-preview.6");
        assert_eq!(
            hex(package.digest()),
            "726214fb63c1e52a4bbe0e010c8349dac6baf5e7e6437ab9f334dece72589e91"
        );
        assert_eq!(
            hex(package.contract_digest()),
            "32c360a40466c3f901f314532d4c24bfab78846a83d0d6c7e1d123156924e9d7"
        );
    }

    #[test]
    fn archived_reviewed_packages_accept_intake_without_task_authorization() {
        for source in [
            include_str!("../../domain/fixtures/role-lease-predetermined-tree.ttl"),
            include_str!("../../domain/fixtures/role-lease-reviewed-predetermined-tree.ttl"),
            include_str!("../../domain/fixtures/role-lease-rework-predetermined-tree.ttl"),
            include_str!("../../domain/fixtures/role-lease-integration-predetermined-tree.ttl"),
            include_str!("../../domain/fixtures/role-lease-hold-predetermined-tree.ttl"),
        ] {
            let package = Package::parse_turtle(source).unwrap();
            let (role, event, _) = package
                .steps_at(package.initial())
                .find(|(_, event, _)| event.ends_with("#accept-phase"))
                .unwrap();
            let accepted = package
                .evaluate(
                    package.initial(),
                    role,
                    event,
                    EventKind::Signed,
                    Facts::new(false, true, true),
                    &[Evidence::PhaseReview].into(),
                )
                .unwrap();
            assert_eq!(accepted.next_state(), iri("enrollment"));
        }
    }

    #[test]
    fn intake_requires_phase_review_and_positive_task_authorization() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        let initial = package.initial();
        let phase_review = Evidence::PhaseReview;
        let approved = Evidence::ApprovedTaskAuthorization;
        let decision = Evidence::TaskAuthorizationDecision;
        let evaluate = |proofs: &_| {
            package.evaluate(
                initial,
                &iri("phase-reviewer"),
                &iri("accept-phase"),
                EventKind::Signed,
                Facts::new(false, true, true),
                proofs,
            )
        };
        assert_eq!(
            evaluate(&[phase_review].into()).unwrap_err(),
            Denied::Evidence
        );
        assert_eq!(
            evaluate(&[phase_review, decision].into()).unwrap_err(),
            Denied::Evidence
        );
        assert_eq!(evaluate(&[approved].into()).unwrap_err(), Denied::Evidence);
        assert_eq!(
            evaluate(&[phase_review, approved].into())
                .unwrap()
                .next_state(),
            iri("enrollment")
        );
    }

    #[test]
    fn task_authorization_actions_are_signed_current_revision_self_edges() {
        let package = Package::parse_turtle(PREVIEW).unwrap();
        let initial = package.initial();
        assert_eq!(initial, iri("phase-dependency-review"));
        assert_eq!(package.steps_at(initial).count(), 4);
        for (action, role, operation, evidence) in [
            (
                "request",
                "task-authorization-owner",
                "requestTaskAuthorization",
                "taskAuthorizationRequest",
            ),
            (
                "approve",
                "task-authorizer",
                "approveTaskAuthorization",
                "taskAuthorizationDecision",
            ),
            (
                "reject",
                "task-authorizer",
                "rejectTaskAuthorization",
                "taskAuthorizationDecision",
            ),
        ] {
            let event = iri(&format!("{action}-task-authorization"));
            let role = iri(role);
            let edge = package
                .steps_at(initial)
                .find(|(actor, trigger, _)| *actor == role && *trigger == event)
                .unwrap()
                .2;
            let proofs = edge.evidence();
            assert_eq!(
                proofs.iter().map(|proof| proof.name()).collect::<Vec<_>>(),
                [evidence]
            );
            let evaluate = |state, actor, kind, facts, proofs: &_| {
                package.evaluate(state, actor, &event, kind, facts, proofs)
            };
            let current = Facts::new(false, true, false);
            let accepted = evaluate(initial, &role, EventKind::Signed, current, proofs).unwrap();
            assert_eq!(accepted.next_state(), initial);
            assert_eq!(accepted.id(), format!("{event}-transition"));
            assert_eq!(accepted.operation().unwrap().name(), operation);
            assert_eq!(
                evaluate(initial, &role, EventKind::Automatic, current, proofs).unwrap_err(),
                Denied::EventKind
            );
            assert_eq!(
                evaluate(initial, &role, EventKind::Signed, Facts::default(), proofs).unwrap_err(),
                Denied::Guard
            );
            assert_eq!(
                evaluate(
                    initial,
                    &role,
                    EventKind::Signed,
                    current,
                    &Default::default()
                )
                .unwrap_err(),
                Denied::Evidence
            );
            let unrelated = iri("phase-reviewer");
            assert_eq!(
                evaluate(initial, &unrelated, EventKind::Signed, current, proofs).unwrap_err(),
                Denied::Unavailable
            );
            let enrollment = iri("enrollment");
            assert_eq!(
                evaluate(&enrollment, &role, EventKind::Signed, current, proofs).unwrap_err(),
                Denied::Unavailable
            );
        }
    }
}
