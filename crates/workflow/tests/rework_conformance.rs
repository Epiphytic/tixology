use tixology_workflow::Package;

const REWORK_PREVIEW: &str =
    include_str!("../../domain/fixtures/role-lease-rework-predetermined-tree.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_rework_preview() {
    assert_eq!(
        Package::parse_turtle(REWORK_PREVIEW).err(),
        Some(tixology_workflow::ValidationError::Schema)
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn signed_rework_preview_has_an_exact_phase_only_identity() {
    let package = Package::parse_turtle(REWORK_PREVIEW).unwrap();
    assert_eq!(
        package.id(),
        "https://tixology.dev/workflows/predetermined-tree"
    );
    assert_eq!(package.version(), "2.0.0-role-lease-preview.3");
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(package.digest()),
        "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8"
    );
    assert_eq!(
        hex(package.contract_digest()),
        "b6c5b4785251124aa8492506bb256016c51ceefd6b477d8a91dbfc23546ac7fa"
    );
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::*;
    use std::collections::BTreeSet;
    use tixology_workflow::{AdapterOperation, Denied, EventKind, Evidence, Facts, Transition};

    fn iri(local: &str) -> String {
        format!("https://tixology.dev/workflows/reviewed-build#{local}")
    }

    const REVIEW_OUTCOMES: [(&str, &str, &str, &str, &str, Evidence, Evidence); 2] = [
        (
            "ontology-ready",
            "ontology-reviewer",
            "request-ontology-changes",
            "approve-ontology",
            "technical-review-ready",
            Evidence::OntologyReview,
            Evidence::TechnicalReview,
        ),
        (
            "technical-review-ready",
            "technical-reviewer",
            "request-technical-changes",
            "approve-technical",
            "integration-ready",
            Evidence::TechnicalReview,
            Evidence::OntologyReview,
        ),
    ];

    #[test]
    fn changes_require_role_evidence_and_all_four_facts_but_approval_does_not_need_rework() {
        let package = Package::parse_turtle(REWORK_PREVIEW).unwrap();
        let mut at_limit = Facts::new(true, true, true);
        at_limit.active_role_lease = true;
        let verified = Facts {
            rework_available: true,
            ..at_limit
        };

        for (from, role, reject, approve, approval_destination, required, wrong) in REVIEW_OUTCOMES
        {
            let run = |event: &str, kind, facts, evidence: BTreeSet<_>| {
                package.evaluate(&iri(from), &iri(role), &iri(event), kind, facts, &evidence)
            };
            assert_eq!(package.steps_at(&iri(from)).count(), 2, "{role}");
            for (fact, missing) in [
                ("reworkAvailable", at_limit),
                (
                    "currentRevision",
                    Facts {
                        current_revision: false,
                        ..verified
                    },
                ),
                (
                    "independentReviewer",
                    Facts {
                        independent_reviewer: false,
                        ..verified
                    },
                ),
                (
                    "activeRoleLease",
                    Facts {
                        active_role_lease: false,
                        ..verified
                    },
                ),
            ] {
                assert_eq!(
                    run(reject, EventKind::Signed, missing, [required].into()).unwrap_err(),
                    Denied::Guard,
                    "{reject} without {fact}"
                );
            }
            assert_eq!(
                run(reject, EventKind::Signed, verified, [wrong].into()).unwrap_err(),
                Denied::Evidence,
                "{reject} with evidence from the other review stage"
            );
            assert_eq!(
                run(reject, EventKind::Automatic, verified, [required].into()).unwrap_err(),
                Denied::EventKind,
                "{reject}"
            );
            let rejection = run(reject, EventKind::Signed, verified, [required].into()).unwrap();
            assert_eq!(rejection.id(), iri(&format!("{reject}-transition")));
            assert_eq!(
                rejection.operation(),
                Some(AdapterOperation::RequestReviewChanges)
            );
            assert_eq!(rejection.next_state(), iri("rework-enrollment"));
            let approval = run(approve, EventKind::Signed, at_limit, [required].into()).unwrap();
            assert_eq!(approval.id(), iri(&format!("{approve}-transition")));
            assert_eq!(approval.next_state(), iri(approval_destination));
        }
        assert_eq!(
            package
                .evaluate(
                    &iri("ontology-ready"),
                    &iri("technical-reviewer"),
                    &iri("request-ontology-changes"),
                    EventKind::Signed,
                    verified,
                    &[Evidence::OntologyReview].into(),
                )
                .unwrap_err(),
            Denied::Unavailable
        );
    }

    #[test]
    fn rework_enrollment_requires_a_rejection_and_fresh_enrollment_without_a_role_lease() {
        let package = Package::parse_turtle(REWORK_PREVIEW).unwrap();
        assert_eq!(package.steps_at(&iri("rework-enrollment")).count(), 1);
        let unavailable = Facts::new(true, true, false);
        let verified = Facts {
            rework_available: true,
            ..unavailable
        };
        let evidence = [Evidence::WorktreeEnrollment, Evidence::RejectedAttempt];
        let enroll = |kind, facts, evidence: BTreeSet<_>| -> Result<&Transition, Denied> {
            package.evaluate(
                &iri("rework-enrollment"),
                &iri("builder"),
                &iri("enroll-rework"),
                kind,
                facts,
                &evidence,
            )
        };
        for (fact, missing) in [
            ("reworkAvailable", unavailable),
            (
                "currentRevision",
                Facts {
                    current_revision: false,
                    ..verified
                },
            ),
            (
                "phaseReady",
                Facts {
                    phase_ready: false,
                    ..verified
                },
            ),
        ] {
            assert_eq!(
                enroll(EventKind::Signed, missing, evidence.into()).unwrap_err(),
                Denied::Guard,
                "rework enrollment without {fact}"
            );
        }
        for item in evidence {
            assert_eq!(
                enroll(EventKind::Signed, verified, [item].into()).unwrap_err(),
                Denied::Evidence,
                "rework enrollment with only {item:?}"
            );
        }
        assert_eq!(
            enroll(EventKind::Automatic, verified, evidence.into()).unwrap_err(),
            Denied::EventKind
        );
        let transition = enroll(EventKind::Signed, verified, evidence.into()).unwrap();
        assert_eq!(transition.id(), iri("enroll-rework-transition"));
        assert_eq!(transition.operation(), Some(AdapterOperation::EnrollRework));
        assert_eq!(transition.next_state(), iri("artifact-ready"));
        let replacement = package
            .evaluate(
                transition.next_state(),
                &iri("builder"),
                &iri("submit"),
                EventKind::Signed,
                Facts {
                    active_role_lease: true,
                    ..unavailable
                },
                &[Evidence::Artifact].into(),
            )
            .unwrap();
        assert_eq!(replacement.next_state(), iri("ontology-ready"));
    }
}
