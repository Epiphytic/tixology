#[cfg(feature = "workflow-role-preview")]
const APPROVAL_ENABLED: &str =
    include_str!("fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl");
const SUCCESSOR: &str =
    include_str!("fixtures/predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_the_held_head_successor() {
    use tixology_workflow::{Package, ValidationError};

    assert_eq!(
        Package::parse_turtle(SUCCESSOR).unwrap_err(),
        ValidationError::Schema,
    );
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::{APPROVAL_ENABLED, SUCCESSOR};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
    use tixology_workflow::{
        AdapterOperation, Denied, EventKind, Evidence, Facts, LeaseWindow, Package, SelectionEvent,
        SelectionState, Transition,
    };

    const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
    const WORKING: &str =
        include_str!("../packages/predetermined-tree-lifecycle-working-preview.ttl");

    struct Witness<'a> {
        role: &'a str,
        event_kind: EventKind,
        facts: Facts,
        revision: u64,
        evidence: &'a [Evidence],
        active_lease: bool,
        duplicate_request: bool,
    }

    impl Default for Witness<'_> {
        fn default() -> Self {
            Self {
                role: "maintainer",
                event_kind: EventKind::Signed,
                facts: Facts {
                    independent_maintainer: true,
                    rework_available: true,
                    ..Facts::default()
                },
                revision: 2,
                evidence: &[Evidence::ObservedIntegrationHeadChange],
                active_lease: false,
                duplicate_request: false,
            }
        }
    }

    fn select<'a>(
        package: &'a Package,
        from: &str,
        witness: Witness<'_>,
    ) -> Result<&'a Transition, Denied> {
        let request_id = "changed-head";
        let accepted_requests = if witness.duplicate_request {
            [request_id.to_owned()].into()
        } else {
            BTreeSet::new()
        };
        let lease = witness.active_lease.then_some(LeaseWindow {
            generation: "active-integrator-generation",
            issued_at: 50,
            expires_at: 150,
        });
        package.evaluate_event(
            SelectionState {
                stage: &format!("{BUILD}{from}"),
                revision: 2,
                now: 100,
                last_event_at: 90,
                last_sequence: 9,
                lease,
                accepted_requests: &accepted_requests,
            },
            SelectionEvent {
                role: &format!("{BUILD}{}", witness.role),
                event: &format!("{BUILD}integration-head-changed"),
                kind: witness.event_kind,
                revision: witness.revision,
                sequence: 10,
                request_id,
                lease_generation: lease.map(|window| window.generation),
            },
            witness.facts,
            &witness.evidence.iter().copied().collect(),
        )
    }

    fn assert_held_rework(from: &str, transition: &str) {
        let successor = Package::parse_turtle(SUCCESSOR).unwrap();
        for integration_authorized in [false, true] {
            let edge = select(
                &successor,
                from,
                Witness {
                    facts: Facts {
                        integration_authorized,
                        ..Witness::default().facts
                    },
                    ..Witness::default()
                },
            )
            .unwrap_or_else(|error| panic!("{from} must support direct rework: {error:?}"));
            assert_eq!(edge.id(), format!("{BUILD}{transition}"));
            assert_eq!(edge.next_state(), format!("{BUILD}rework-enrollment"));
            assert_eq!(
                edge.operation(),
                Some(AdapterOperation::InvalidateIntegrationHead)
            );
            assert_eq!(
                edge.evidence(),
                &BTreeSet::from([Evidence::ObservedIntegrationHeadChange])
            );
        }
        for (witness, denial) in [
            (
                Witness {
                    role: "integrator",
                    ..Witness::default()
                },
                Denied::Unavailable,
            ),
            (
                Witness {
                    event_kind: EventKind::Automatic,
                    ..Witness::default()
                },
                Denied::EventKind,
            ),
            (
                Witness {
                    revision: 1,
                    ..Witness::default()
                },
                Denied::Guard,
            ),
            (
                Witness {
                    evidence: &[],
                    ..Witness::default()
                },
                Denied::Evidence,
            ),
            (
                Witness {
                    active_lease: true,
                    ..Witness::default()
                },
                Denied::Guard,
            ),
            (
                Witness {
                    duplicate_request: true,
                    ..Witness::default()
                },
                Denied::Guard,
            ),
            (
                Witness {
                    facts: Facts {
                        independent_maintainer: false,
                        ..Witness::default().facts
                    },
                    ..Witness::default()
                },
                Denied::Guard,
            ),
            (
                Witness {
                    facts: Facts {
                        rework_available: false,
                        ..Witness::default().facts
                    },
                    ..Witness::default()
                },
                Denied::Guard,
            ),
        ] {
            assert_eq!(
                select(&successor, from, witness).unwrap_err(),
                denial,
                "{from}"
            );
        }
        for old in [APPROVAL_ENABLED, WORKING] {
            let legacy = Package::parse_turtle(old).unwrap();
            assert_eq!(
                select(&legacy, from, Witness::default()).unwrap_err(),
                Denied::Unavailable,
            );
        }
    }

    fn hex_digest(digest: &[u8]) -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn successor_adds_only_the_two_held_invalidation_transitions() {
        let parent = Package::parse_turtle(APPROVAL_ENABLED).unwrap();
        let working = Package::parse_turtle(WORKING).unwrap();
        let successor = Package::parse_turtle(SUCCESSOR).unwrap();
        assert_eq!(successor.id(), parent.id());
        assert_eq!(successor.version(), "0.6.0-approval-enabled-preview");
        assert_ne!(successor.digest(), parent.digest());
        assert_ne!(successor.contract_digest(), parent.contract_digest());

        // Match the complete parent definition before the two appended rules.
        let versioned_parent = APPROVAL_ENABLED.replacen(parent.version(), successor.version(), 1);
        assert!(SUCCESSOR.starts_with(&versioned_parent));
        let parent_ids: BTreeSet<_> = parent.transitions().map(|edge| edge.id()).collect();
        let successor_ids: BTreeSet<_> = successor.transitions().map(|edge| edge.id()).collect();
        assert_eq!(parent_ids.len(), 49);
        assert_eq!(successor_ids.len(), 51);
        assert!(parent_ids.is_subset(&successor_ids));
        assert_eq!(
            successor_ids
                .difference(&parent_ids)
                .copied()
                .collect::<Vec<_>>(),
            [
                "https://tixology.dev/workflows/reviewed-build#invalidate-confirmed-integration-hold-head-transition",
                "https://tixology.dev/workflows/reviewed-build#invalidate-unconfirmed-integration-hold-head-transition",
            ]
        );
        for (source, package, source_digest, semantic_digest) in [
            (
                APPROVAL_ENABLED,
                parent,
                "910f2445b6820f901fda880c4461a2eab65b5b1dc40c8e451bff141cd8230207",
                "03353a92c47e6507251edd4fc3a47919b7951cf00cab5382a1df188a998e077b",
            ),
            (
                WORKING,
                working,
                "16e1240f186c25346a048a4c3c0fa0858da0ec67e1df060d96ca4898873195c2",
                "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91",
            ),
        ] {
            assert_eq!(hex_digest(&Sha256::digest(source)), source_digest);
            assert_eq!(hex_digest(package.digest()), semantic_digest);
        }
        assert_eq!(
            hex_digest(&Sha256::digest(SUCCESSOR)),
            "89abb80caaab5aeed81d8ce21dfb8762d2bf3684d555d9c84635a52127c1381b",
        );
        assert_eq!(
            hex_digest(successor.digest()),
            "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71",
        );
        assert_eq!(
            hex_digest(successor.contract_digest()),
            "f796b8d9c29cfd3065bf06cc4149bd5f6f5245889f6cf70a8b5d7d92896ab00b",
        );
    }

    #[test]
    fn confirmed_hold_can_invalidate_without_usable_approval() {
        assert_held_rework(
            "integrating-hold-confirmed",
            "invalidate-confirmed-integration-hold-head-transition",
        );
    }

    #[test]
    fn unconfirmed_hold_can_invalidate_without_usable_approval() {
        assert_held_rework(
            "integrating-hold-unconfirmed",
            "invalidate-unconfirmed-integration-hold-head-transition",
        );
    }
}
