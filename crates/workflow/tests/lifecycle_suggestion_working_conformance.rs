const SUCCESSOR: &str = include_str!("fixtures/suggestion-pool-lifecycle-working-preview.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_the_working_suggestion_fixture() {
    use tixology_workflow::{Package, ValidationError};
    assert_eq!(
        Package::parse_turtle(SUCCESSOR).unwrap_err(),
        ValidationError::Schema
    );
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::SUCCESSOR;
    use oxttl::TurtleParser;
    use std::collections::BTreeSet;
    use tixology_workflow::{
        Denied, EventKind, Evidence, Facts, LeaseWindow, Package, SelectionEvent, SelectionState,
        WORKFLOW_VOCABULARY,
    };

    const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
    const IRI: &str = "https://tixology.dev/workflows/suggestion-pool-lifecycle-preview";
    const WORKING_IRI: &str = "https://tixology.dev/workflows/predetermined-tree-lifecycle-preview";
    const WORKING: &str =
        include_str!("../packages/predetermined-tree-lifecycle-working-preview.ttl");
    const OLD_SUGGESTION: &str = include_str!("../packages/suggestion-pool-lifecycle-preview.ttl");

    fn iri(local: &str) -> String {
        format!("{BUILD}{local}")
    }

    type Statement = (String, String, String);

    fn statements(source: &str) -> BTreeSet<Statement> {
        TurtleParser::new()
            .for_slice(source.as_bytes())
            .map(|triple| {
                let triple = triple.unwrap();
                (
                    triple.subject.to_string(),
                    triple.predicate.to_string(),
                    triple.object.to_string(),
                )
            })
            .collect()
    }

    fn term(value: &str) -> String {
        format!("<{value}>")
    }

    #[test]
    fn successor_exactly_replaces_intake_and_removes_task_approval() {
        let old = statements(OLD_SUGGESTION);
        let actual = statements(SUCCESSOR);
        let mut expected = statements(WORKING);
        let remove: BTreeSet<_> = [
            "design-scoped",
            "accept-phase",
            "accept-phase-transition",
            "approve-technical-with-gate-transition",
            "request-approval-transition",
            "approve-task-transition",
            "reject-task-transition",
            "approval-request-ready",
            "waiting-for-approval",
            "approver",
            "request-approval",
            "approve-task",
            "reject-task",
        ]
        .into_iter()
        .map(|name| term(&iri(name)))
        .collect();
        let technical = term(&iri("approve-technical-transition"));
        expected.retain(|(subject, predicate, object)| {
            subject != &term(WORKING_IRI)
                && !remove.contains(subject)
                && !(subject == &technical
                    && ((predicate == &term(&format!("{WORKFLOW_VOCABULARY}requireFalse"))
                        && object == &term(&format!("{WORKFLOW_VOCABULARY}approvalGateEnabled")))
                        || (predicate == &term(&format!("{WORKFLOW_VOCABULARY}boundaryFixture"))
                            && object
                                == &term(&format!("{WORKFLOW_VOCABULARY}approvalGateDisabled")))))
        });
        for name in [
            "suggestion-review",
            "tix-reviewer",
            "accept-suggestion",
            "accept-suggestion-transition",
        ] {
            expected.extend(
                old.iter()
                    .filter(|(subject, _, _)| subject == &term(&iri(name)))
                    .cloned(),
            );
        }
        for (subject, predicate, object) in old
            .into_iter()
            .filter(|(subject, _, _)| subject == &term(IRI))
        {
            let object = if predicate == term(&format!("{WORKFLOW_VOCABULARY}version")) {
                "\"0.4.0-working-preview\"".to_owned()
            } else {
                object
            };
            expected.insert((subject, predicate, object));
        }
        let missing: Vec<_> = expected.difference(&actual).collect();
        let unexpected: Vec<_> = actual.difference(&expected).collect();
        assert!(
            missing.is_empty() && unexpected.is_empty(),
            "{} missing, {} unexpected; first missing {:?}, first unexpected {:?}",
            missing.len(),
            unexpected.len(),
            missing.first(),
            unexpected.first()
        );
        for (class, count) in [
            ("Transition", 46),
            ("State", 27),
            ("Role", 8),
            ("SignedEvent", 25),
            ("AutomaticEvent", 2),
        ] {
            let key = term(&format!("{WORKFLOW_VOCABULARY}{class}"));
            assert_eq!(
                actual
                    .iter()
                    .filter(|(_, predicate, object)| predicate
                        == "<http://www.w3.org/1999/02/22-rdf-syntax-ns#type>"
                        && object == &key)
                    .count(),
                count,
                "{class}"
            );
        }
        assert!(
            actual
                .iter()
                .any(|(subject, _, _)| subject == &term(&iri("phase-reviewer")))
        );
    }

    #[test]
    fn successor_keeps_a_distinct_pinned_identity() {
        use sha2::{Digest, Sha256};
        let package = Package::parse_turtle(SUCCESSOR).unwrap();
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(package.id(), IRI);
        assert_eq!(package.version(), "0.4.0-working-preview");
        assert_eq!(package.initial(), iri("suggestion-review"));
        assert_eq!(
            hex(&Sha256::digest(SUCCESSOR)),
            "02ed8d5f5c8b0e00a1ecf9d9e17d0945eedd49d4a6b536ea59d1bfd2747d4b75"
        );
        assert_eq!(
            hex(package.digest()),
            "38eb8535e770c7983321d8a00b6d6e4abf3957c93cb7cb7e8a444b81f571be6f"
        );
        assert_eq!(
            hex(package.contract_digest()),
            "5756d8df04be62caded40e1b9cd8d3f2a249c681bfe885c4722e01978c9c659b"
        );
        let old = Package::parse_turtle(OLD_SUGGESTION).unwrap();
        assert_ne!(old.digest(), package.digest());
        assert_ne!(old.contract_digest(), package.contract_digest());
    }

    #[derive(Clone, Copy)]
    struct Case<'a> {
        stage: &'a str,
        role: &'a str,
        event: &'a str,
        kind: EventKind,
        ordinal: u64,
        lease: Option<LeaseWindow<'a>>,
        now: u64,
    }

    impl Case<'_> {
        fn select<'a>(
            self,
            package: &'a Package,
            revision: u64,
            sequence: u64,
            accepted: bool,
            facts: Facts,
            evidence: &[Evidence],
        ) -> Result<&'a str, Denied> {
            let request_id = "selection-fixture";
            let accepted_requests = if accepted {
                BTreeSet::from([request_id.to_string()])
            } else {
                BTreeSet::new()
            };
            package
                .evaluate_event(
                    SelectionState {
                        stage: &iri(self.stage),
                        revision: 1,
                        now: self.now,
                        last_event_at: 100,
                        last_sequence: self.ordinal - 1,
                        lease: self.lease,
                        accepted_requests: &accepted_requests,
                    },
                    SelectionEvent {
                        role: &iri(self.role),
                        event: &iri(self.event),
                        kind: self.kind,
                        revision,
                        sequence,
                        request_id,
                        lease_generation: self
                            .lease
                            .filter(|lease| self.now < lease.expires_at)
                            .map(|lease| lease.generation),
                    },
                    facts,
                    &evidence.iter().copied().collect(),
                )
                .map(|selected| selected.next_state())
        }
    }

    fn lease() -> LeaseWindow<'static> {
        LeaseWindow {
            generation: "scope",
            issued_at: 100,
            expires_at: 120,
        }
    }

    #[test]
    fn signed_suggestion_enrollment_and_claim_require_exact_boundaries() {
        let pkg = Package::parse_turtle(SUCCESSOR).unwrap();
        let facts = Facts::new(true, true, true);
        for (stage, role, event, target, ordinal, window, evidence) in [
            (
                "suggestion-review",
                "tix-reviewer",
                "accept-suggestion",
                "enrollment",
                1,
                None,
                Some(Evidence::TixReview),
            ),
            (
                "enrollment",
                "builder",
                "enroll",
                "ready",
                2,
                None,
                Some(Evidence::WorktreeEnrollment),
            ),
            (
                "ready",
                "builder",
                "claim-build",
                "claimed",
                3,
                Some(lease()),
                None,
            ),
        ] {
            let case = Case {
                stage,
                role,
                event,
                kind: EventKind::Signed,
                ordinal,
                lease: window,
                now: 110,
            };
            let proof: Vec<_> = evidence.into_iter().collect();
            assert_eq!(
                case.select(&pkg, 1, ordinal, false, facts, &proof),
                Ok(iri(target).as_str()),
                "{event}"
            );
            assert_eq!(
                case.select(&pkg, 2, ordinal, false, facts, &proof),
                Err(Denied::Guard)
            );
            assert_eq!(
                case.select(&pkg, 1, ordinal + 1, false, facts, &proof),
                Err(Denied::Guard)
            );
            assert_eq!(
                case.select(&pkg, 1, ordinal, true, facts, &proof),
                Err(Denied::Guard)
            );
            if evidence.is_some() {
                assert_eq!(
                    case.select(&pkg, 1, ordinal, false, facts, &[]),
                    Err(Denied::Evidence)
                );
            } else {
                assert_eq!(
                    Case {
                        lease: None,
                        ..case
                    }
                    .select(&pkg, 1, ordinal, false, facts, &proof),
                    Err(Denied::Guard)
                );
            }
        }
    }

    #[test]
    fn five_automatic_expiries_wait_for_the_fenced_lease() {
        let pkg = Package::parse_turtle(SUCCESSOR).unwrap();
        let facts = Facts::new(true, true, true);
        for (stage, event, target, proof) in [
            ("claimed", "expire-builder-claim", "ready", &[][..]),
            (
                "in-progress",
                "expire-working-role",
                "builder-hold-unconfirmed",
                &[Evidence::ResolvedHold][..],
            ),
            (
                "ontology-in-review",
                "expire-working-role",
                "ontology-in-review-hold-unconfirmed",
                &[Evidence::ResolvedHold][..],
            ),
            (
                "technical-in-review",
                "expire-working-role",
                "technical-in-review-hold-unconfirmed",
                &[Evidence::ResolvedHold][..],
            ),
            (
                "integrating",
                "expire-working-role",
                "integrating-hold-unconfirmed",
                &[Evidence::ResolvedHold][..],
            ),
        ] {
            let case = Case {
                stage,
                role: "hold-controller",
                event,
                kind: EventKind::Automatic,
                ordinal: 11,
                lease: Some(lease()),
                now: 120,
            };
            assert_eq!(
                case.select(&pkg, 1, 11, false, facts, proof),
                Ok(iri(target).as_str()),
                "{stage}"
            );
            assert_eq!(
                Case { now: 119, ..case }.select(&pkg, 1, 11, false, facts, proof),
                Err(Denied::Guard)
            );
            assert_eq!(
                Case {
                    kind: EventKind::Signed,
                    ..case
                }
                .select(&pkg, 1, 11, false, facts, proof),
                Err(Denied::EventKind)
            );
        }
    }

    #[test]
    fn technical_approval_is_disabled_by_contract_in_both_fact_settings() {
        let pkg = Package::parse_turtle(SUCCESSOR).unwrap();
        let case = Case {
            stage: "technical-in-review",
            role: "technical-reviewer",
            event: "approve-technical",
            kind: EventKind::Signed,
            ordinal: 10,
            lease: Some(lease()),
            now: 110,
        };
        for approval_gate_enabled in [false, true] {
            let facts = Facts {
                approval_gate_enabled,
                ..Facts::new(true, true, true)
            };
            assert_eq!(
                case.select(&pkg, 1, 10, false, facts, &[Evidence::TechnicalReview]),
                Ok(iri("ready-to-push").as_str())
            );
        }
        assert!(
            !pkg.transitions()
                .any(|edge| edge.id() == iri("approve-technical-with-gate-transition"))
        );
    }
}
