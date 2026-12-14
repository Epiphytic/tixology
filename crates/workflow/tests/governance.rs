use std::collections::{BTreeMap, BTreeSet};
use tixology_workflow::governance::{
    Error, Field, GateRules, Governors, Layer, Level, Rule, Source, resolve,
};

fn pin(number: u8) -> [u8; 32] {
    [number; 32]
}

fn source(number: u8) -> Source {
    Source {
        revision: pin(number),
        checksum: pin(number + 1),
    }
}

fn base() -> Layer {
    Layer {
        level: Level::Organization,
        source: source(1),
        rules: BTreeMap::from([
            (
                Field::Gates,
                Rule::Gates(GateRules {
                    required: BTreeSet::from([pin(30)]),
                    score_floor: 800,
                }),
            ),
            (
                Field::Governance,
                Rule::Governance(Governors {
                    ordinary: BTreeMap::from([(pin(10), BTreeSet::from([pin(20)]))]),
                    recovery: BTreeMap::from([(pin(11), BTreeSet::from([pin(21)]))]),
                    quorum: 1,
                    recovery_quorum: 1,
                }),
            ),
        ]),
        delegate: BTreeSet::from([Field::Gates]),
        mandatory: GateRules {
            required: BTreeSet::from([pin(30)]),
            score_floor: 700,
        },
    }
}

#[test]
fn child_can_override_only_a_delegated_field_above_inherited_limits() {
    let current = base();
    let mut child = Layer {
        level: Level::Project,
        source: source(4),
        rules: BTreeMap::from([(
            Field::Gates,
            Rule::Gates(GateRules {
                required: BTreeSet::new(),
                score_floor: 0,
            }),
        )]),
        delegate: BTreeSet::new(),
        mandatory: GateRules::default(),
    };
    assert!(matches!(
        resolve(&[current.clone(), child.clone()]),
        Err(Error::MandatoryGate)
    ));
    child.rules.insert(
        Field::Gates,
        Rule::Gates(GateRules {
            required: BTreeSet::from([pin(30)]),
            score_floor: 750,
        }),
    );
    let resolved = resolve(&[current.clone(), child.clone()]).unwrap();
    assert_eq!(
        resolved.source(Field::Gates),
        Some((Level::Project, source(4)))
    );
    assert_eq!(
        resolved.source(Field::Governance),
        Some((Level::Organization, source(1)))
    );
    child.rules.insert(Field::Providers, Rule::Digest(pin(60)));
    assert!(matches!(resolve(&[current, child]), Err(Error::Delegation)));
}

fn target() -> tixology_workflow::governance::Target {
    tixology_workflow::governance::Target {
        project: "governance-fixture".into(),
        ticket: "policy-review".into(),
        revision: 1,
        proposer: pin(41),
        workflow: pin(43),
        artifact_event: pin(44),
        repository: "fixture/policy".into(),
        base: "1".repeat(40),
        head: "2".repeat(40),
        operation: "evaluate-policy-change".into(),
        environment: "offline-fixture".into(),
    }
}

#[test]
fn tix_edit_roundtrips_through_a_git_patch_and_detects_both_conflicts() {
    use std::{
        fs,
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
    };
    use tixology_workflow::governance::{Change, ChangeKind, Proposal, RepoPatch, checksum};

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    let before = b"quality_floor = 800\n";
    let after = b"quality_floor = 850";
    let agreed = Source {
        revision: pin(4),
        checksum: checksum(before),
    };
    let proposed = Source {
        revision: pin(5),
        checksum: checksum(after),
    };
    let patch = RepoPatch::new(
        "policy/settings.toml",
        agreed,
        agreed,
        agreed,
        before,
        proposed,
        after,
    )
    .unwrap();
    assert_eq!(patch.replacement(agreed, before), Ok(after.as_slice()));
    assert_eq!(
        patch.reverse().replacement(proposed, after),
        Ok(before.as_slice())
    );
    assert_eq!(
        patch.replacement(
            Source {
                revision: pin(9),
                ..agreed
            },
            before
        ),
        Err(Error::RevisionConflict)
    );
    assert_eq!(
        patch.replacement(agreed, b"independent repository edit"),
        Err(Error::ChecksumConflict)
    );
    assert_eq!(
        RepoPatch::new(
            "policy/settings.toml",
            agreed,
            agreed,
            Source {
                checksum: pin(9),
                ..agreed
            },
            before,
            proposed,
            after
        ),
        Err(Error::ChecksumConflict)
    );
    let (mut old, mut new) = (base(), base());
    old.source = agreed;
    new.source = proposed;
    if let Rule::Gates(gates) = new.rules.get_mut(&Field::Gates).unwrap() {
        gates.score_floor = 850;
    }
    let active = resolve(&[old]).unwrap();
    let replacement = resolve(&[new]).unwrap();
    let request = Proposal {
        target: target(),
        kind: ChangeKind::Amendment,
        activate_at: 100,
        affected: vec![],
        repository_patch: Some(patch.clone()),
    };
    let change = Change::new(&active, &replacement, request.clone()).unwrap();
    assert_eq!(change.semantic_diff().settings.len(), 1);
    assert_eq!(change.semantic_diff().settings[0].field, Field::Gates);
    let without_patch = Change::new(
        &active,
        &replacement,
        Proposal {
            repository_patch: None,
            ..request
        },
    )
    .unwrap();
    assert_ne!(change.digest(), without_patch.digest());
    let scratch =
        Scratch(std::env::temp_dir().join(format!("tix-policy-patch-test-{}", std::process::id())));
    fs::create_dir(&scratch.0).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&scratch.0)
            .status()
            .unwrap()
            .success()
    );
    fs::create_dir(scratch.0.join("policy")).unwrap();
    fs::write(scratch.0.join("policy/settings.toml"), before).unwrap();
    for (step, expected) in [
        (patch.clone(), after.as_slice()),
        (patch.reverse(), before.as_slice()),
    ] {
        let mut child = Command::new("git")
            .args(["apply", "-"])
            .current_dir(&scratch.0)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(step.unified_diff().as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(
            fs::read(scratch.0.join("policy/settings.toml")).unwrap(),
            expected
        );
    }
}

#[test]
fn all_four_layers_preserve_monotonic_mandatory_limits_and_provenance() {
    let parent = base();
    let project = Layer {
        level: Level::Project,
        source: source(4),
        rules: BTreeMap::new(),
        mandatory: GateRules {
            required: BTreeSet::from([pin(30)]),
            score_floor: 775,
        },
        delegate: BTreeSet::from([Field::Gates]),
    };
    let workflow = Layer {
        level: Level::Workflow,
        source: source(6),
        rules: BTreeMap::from([(
            Field::Gates,
            Rule::Gates(GateRules {
                required: BTreeSet::from([pin(30), pin(31)]),
                score_floor: 790,
            }),
        )]),
        mandatory: GateRules::default(),
        delegate: BTreeSet::new(),
    };
    let mut artifact = Layer {
        level: Level::Artifact,
        source: source(8),
        rules: BTreeMap::new(),
        mandatory: GateRules::default(),
        delegate: BTreeSet::new(),
    };
    let effective = resolve(&[
        parent.clone(),
        project.clone(),
        workflow.clone(),
        artifact.clone(),
    ])
    .unwrap();
    assert_eq!(
        effective.source(Field::Gates),
        Some((Level::Workflow, source(6)))
    );
    assert_eq!(effective.gates().score_floor, 790);
    assert_ne!(
        effective.digest(),
        resolve(&[parent.clone(), project.clone(), workflow.clone()])
            .unwrap()
            .digest()
    );
    artifact.delegate.insert(Field::Gates);
    assert!(matches!(
        resolve(&[parent, project, workflow, artifact]),
        Err(Error::Delegation)
    ));
}

#[test]
fn tightened_rules_and_current_revocation_apply_to_pending_effects() {
    use tixology_workflow::governance::{
        Emergency, Execution, ExecutionGrant, WorkPin, check_execution,
    };

    let mut old = base();
    old.mandatory = GateRules::default();
    old.rules.insert(
        Field::Gates,
        Rule::Gates(GateRules {
            required: BTreeSet::from([pin(30)]),
            score_floor: 0,
        }),
    );
    let mut new = old.clone();
    new.source = source(4);
    new.rules.insert(
        Field::Gates,
        Rule::Gates(GateRules {
            required: BTreeSet::from([pin(31)]),
            score_floor: 0,
        }),
    );
    let pin_policy = resolve(&[old]).unwrap();
    let active = resolve(&[new]).unwrap();
    let mut work = WorkPin {
        ticket: "work".into(),
        revision: 1,
        policy: pin_policy.digest(),
        workflow: pin(43),
        artifact: pin(56),
        head: pin(57),
    };
    let mut grant = ExecutionGrant {
        id: pin(50),
        key: pin(51),
        operation: pin(52),
        work: work.clone(),
        valid_from: 100,
        valid_until: 120,
    };
    let mut emergency = Emergency::default();
    let missing = BTreeSet::from([pin(31)]);
    let passed = BTreeSet::from([pin(30), pin(31)]);
    let check = |policy: &tixology_workflow::governance::ResolvedPolicy,
                 work: &WorkPin,
                 grant: &ExecutionGrant,
                 emergency: &Emergency,
                 gates: &BTreeSet<_>| {
        check_execution(
            policy,
            &active,
            &Execution {
                expected: work,
                observed: work,
                actor_key: grant.key,
                operation: grant.operation,
                grant: Some(grant),
                emergency,
                now: 110,
                passed_gates: gates,
                quality: None,
            },
        )
    };
    assert_eq!(
        check(&pin_policy, &work, &grant, &emergency, &missing),
        Err(Error::MissingGate {
            gate: pin(30),
            policy: pin_policy.digest()
        })
    );
    assert_eq!(
        check(&pin_policy, &work, &grant, &emergency, &passed)
            .unwrap()
            .gates
            .required,
        passed
    );
    emergency.revoked_grants.insert(grant.id);
    assert_eq!(
        check(&pin_policy, &work, &grant, &emergency, &passed),
        Err(Error::Revoked)
    );
    emergency.suspended = true;
    assert_eq!(
        check(&pin_policy, &work, &grant, &emergency, &passed),
        Err(Error::Suspension)
    );
    work.policy = active.digest();
    grant.work = work.clone();
    assert_eq!(
        check(&active, &work, &grant, &Emergency::default(), &missing)
            .unwrap()
            .gates
            .required,
        missing
    );
}

#[test]
fn execution_refuses_a_quality_score_substituted_under_a_reviewed_digest() {
    use tixology_workflow::{
        governance::{Emergency, Execution, ExecutionGrant, WorkPin, check_execution},
        quality::*,
    };
    let active = resolve(&[base()]).unwrap();
    let work = WorkPin {
        ticket: "work".into(),
        revision: 1,
        policy: active.digest(),
        workflow: pin(43),
        artifact: pin(56),
        head: pin(57),
    };
    let grant = ExecutionGrant {
        id: pin(50),
        key: pin(51),
        operation: pin(52),
        work: work.clone(),
        valid_from: 100,
        valid_until: 120,
    };
    let rule = Policy {
        digest: active.digest(),
        mode: Mode::Absolute { target: 0 },
        weights: [100, 0, 0, 0],
        review_quorum: 1,
        floor: 0,
        protected: [None; 5],
        fallbacks: [None; 4],
        required_gates: vec![],
    };
    let quality_case = |value| {
        let snapshot = Snapshot {
            artifact: work.artifact,
            head: work.head,
            base: pin(60),
            scope: pin(61),
            rubric: pin(62),
            provider: pin(63),
            measurement_plan: pin(64),
        };
        Sample {
            expected: snapshot,
            observed: snapshot,
            reviews: vec![Review {
                principal: pin(65),
                signer: pin(66),
                evidence: pin(67),
                independent: true,
                verdict: ReviewVerdict::Approve(value),
            }],
            measurements: [None; 4],
            fallbacks: [None; 4],
        }
    };
    let gates = [GateId::Artifact, GateId::Grants, GateId::Participation].map(|id| EvidenceGate {
        id,
        state: GateState::Passed,
        evidence: Some(pin(70)),
    });
    let assess = |input: &Sample| evaluate(&rule, None, input, Comparison::Conclusive, &gates);
    use tixology_workflow::governance::ReviewedQuality;
    let low = quality_case(700);
    let high = quality_case(900);
    let reviewed = assess(&low).decision_digest.unwrap();
    let valid = assess(&high).decision_digest.unwrap();
    let emergency = Emergency::default();
    let passed_gates = BTreeSet::from([pin(30)]);
    let old_revision = WorkPin {
        revision: 2,
        ..work.clone()
    };
    for (reviewed_work, candidate, digest, expected) in [
        (&work, &high, reviewed, Err(Error::Quality)),
        (
            &work,
            &low,
            reviewed,
            Err(Error::QualityFloor {
                required: 800,
                policy: active.digest(),
            }),
        ),
        (&old_revision, &high, valid, Err(Error::Quality)),
        (&work, &high, valid, Ok(())),
    ] {
        let evidence = ReviewedQuality {
            work: reviewed_work,
            decision_digest: digest,
            policy: &rule,
            baseline: None,
            candidate,
            comparison: Comparison::Conclusive,
            gates: &gates,
        };
        assert_eq!(
            check_execution(
                &active,
                &active,
                &Execution {
                    expected: &work,
                    observed: &work,
                    actor_key: grant.key,
                    operation: grant.operation,
                    grant: Some(&grant),
                    emergency: &emergency,
                    now: 110,
                    passed_gates: &passed_gates,
                    quality: Some(&evidence),
                }
            )
            .map(|_| ()),
            expected
        );
    }

    use tixology_workflow::{
        governance::{RatchetFloorSource, check_execution_with_ratchet},
        ratchet::{Config, Ratchet},
    };
    let mut ratchet = Ratchet::new(Config {
        scope: pin(61),
        approved_minimum: 800,
        target: 960,
        window: 2,
    })
    .unwrap();
    let check_pending = |ratchet: &Ratchet, pending, candidate: &Sample| {
        let evidence = ReviewedQuality {
            work: &work,
            decision_digest: assess(candidate).decision_digest.unwrap(),
            policy: &rule,
            baseline: None,
            candidate,
            comparison: Comparison::Conclusive,
            gates: &gates,
        };
        check_execution_with_ratchet(
            &active,
            &active,
            &Execution {
                expected: &work,
                observed: &work,
                actor_key: grant.key,
                operation: grant.operation,
                grant: Some(&grant),
                emergency: &emergency,
                now: 110,
                passed_gates: &passed_gates,
                quality: Some(&evidence),
            },
            ratchet,
            pending,
        )
    };
    let candidate = quality_case(850);
    let original_pin = ratchet.pin(active.digest());
    assert!(check_pending(&ratchet, original_pin, &candidate).is_ok());
    for (index, score) in [900, 950].into_iter().enumerate() {
        let accepted_work = WorkPin {
            revision: index as u64 + 2,
            ..work.clone()
        };
        let observed_sample = quality_case(score);
        let evidence = ReviewedQuality {
            work: &accepted_work,
            decision_digest: assess(&observed_sample).decision_digest.unwrap(),
            policy: &rule,
            baseline: None,
            candidate: &observed_sample,
            comparison: Comparison::Conclusive,
            gates: &gates,
        };
        ratchet
            .record(index as u64, active.digest(), 110, 110, Some(&evidence))
            .unwrap();
    }
    let latest_pin = ratchet.pin(active.digest());
    assert_eq!(
        check_pending(&ratchet, original_pin, &high),
        Err(Error::StalePolicy)
    );
    assert_eq!(
        check_pending(&ratchet, latest_pin, &candidate),
        Err(Error::QualityFloor {
            required: 900,
            policy: active.digest()
        })
    );
    let passed = check_pending(&ratchet, latest_pin, &high).unwrap();
    assert_eq!(
        passed.ratchet_floor_source,
        Some(RatchetFloorSource {
            scope: pin(61),
            receipt_version: 2
        })
    );
    let mut wrong_scope = high.clone();
    wrong_scope.expected.scope = pin(3);
    wrong_scope.observed.scope = pin(3);
    assert_eq!(
        check_pending(&ratchet, latest_pin, &wrong_scope),
        Err(Error::Quality)
    );
}

#[cfg(all(feature = "governance-signatures", not(target_arch = "wasm32")))]
mod signed {
    use super::*;
    use tixology_identity::{
        evidence::{Decision, DecisionVote, sign_decision},
        public_key,
    };
    use tixology_workflow::governance::{
        Change, ChangeKind, Emergency, Grant, LiveVoting, Proposal, Purpose, ResolvedPolicy, Vote,
        WorkPin, activate, migrate, vote_authority,
    };

    fn key(number: u8) -> [u8; 32] {
        let hex = public_key(&format!("{number:064x}")).unwrap();
        std::array::from_fn(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap())
    }

    fn fixture() -> (Layer, Vec<Grant>) {
        let mut layer = base();
        layer.rules.insert(
            Field::Governance,
            Rule::Governance(Governors {
                ordinary: BTreeMap::from([
                    (pin(10), BTreeSet::from([key(1), key(2)])),
                    (pin(11), BTreeSet::from([key(3)])),
                ]),
                recovery: BTreeMap::from([(pin(12), BTreeSet::from([key(4)]))]),
                quorum: 2,
                recovery_quorum: 1,
            }),
        );
        let grants = [
            (10, 1, Purpose::Governance),
            (10, 2, Purpose::Governance),
            (11, 3, Purpose::Governance),
            (12, 4, Purpose::Recovery),
            (13, 5, Purpose::Governance),
        ]
        .into_iter()
        .map(|(principal, number, purpose)| Grant {
            id: pin(60 + number),
            principal: pin(principal),
            key: key(number),
            purpose,
            project: target().project,
            workflow: target().workflow,
            valid_from: 100,
            valid_until: 130,
        })
        .collect();
        (layer, grants)
    }

    fn proposal(kind: ChangeKind) -> Proposal {
        Proposal {
            target: target(),
            kind,
            activate_at: 110,
            affected: vec![],
            repository_patch: None,
        }
    }

    fn envelope(
        active: &ResolvedPolicy,
        change: &Change,
        live: &LiveVoting<'_>,
        secret: u8,
        decision: Decision,
    ) -> Vec<u8> {
        let authority = vote_authority(active, change, live, pin(60 + secret)).unwrap();
        sign_decision(
            &format!("{secret:064x}"),
            &authority,
            &DecisionVote {
                decision,
                issued_at: 105,
                expires_at: 120,
                receipt: "governance-fixture".into(),
            },
            105,
        )
        .unwrap()
    }

    fn vote(secret: u8, envelope: &[u8]) -> Vote<'_> {
        Vote {
            grant: pin(60 + secret),
            envelope,
        }
    }

    #[test]
    fn replacement_cannot_authorize_itself_and_a_principal_cannot_vote_twice() {
        let (layer, grants) = fixture();
        let mut active = resolve(std::slice::from_ref(&layer)).unwrap();
        let mut replacement = layer;
        replacement.source = source(9);
        replacement.rules.insert(
            Field::Governance,
            Rule::Governance(Governors {
                ordinary: BTreeMap::from([(pin(13), BTreeSet::from([key(5)]))]),
                recovery: BTreeMap::new(),
                quorum: 1,
                recovery_quorum: 0,
            }),
        );
        let replacement = resolve(&[replacement]).unwrap();
        let request = proposal(ChangeKind::Amendment);
        let target = request.target.clone();
        let change = Change::new(&active, &replacement, request).unwrap();
        let emergency = Emergency::default();
        let live = LiveVoting {
            target: &target,
            grants: &grants,
            emergency: &emergency,
            now: 110,
        };
        let previous = active.digest();
        let mut rogue = vote_authority(&active, &change, &live, pin(61)).unwrap();
        rogue.signer = public_key(&format!("{:064x}", 5)).unwrap();
        let forged = sign_decision(
            &format!("{:064x}", 5),
            &rogue,
            &DecisionVote {
                decision: Decision::Approve,
                issued_at: 105,
                expires_at: 120,
                receipt: "rogue-governor".into(),
            },
            105,
        )
        .unwrap();
        assert_eq!(
            vote_authority(&active, &change, &live, pin(65)),
            Err(Error::MissingGrant)
        );
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &live,
                &[vote(1, &forged)]
            ),
            Err(Error::InvalidVote)
        );
        assert_eq!(
            vote_authority(&active, &change, &live, pin(64)),
            Err(Error::MissingGrant)
        );
        let one = envelope(&active, &change, &live, 1, Decision::Approve);
        let rotated = envelope(&active, &change, &live, 2, Decision::Approve);
        let second = envelope(&active, &change, &live, 3, Decision::Approve);
        let dissent = envelope(&active, &change, &live, 3, Decision::Reject);
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &live,
                &[vote(1, &one), vote(2, &rotated)]
            ),
            Err(Error::DuplicatePrincipal)
        );
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &live,
                &[vote(1, &one)]
            ),
            Err(Error::Quorum)
        );
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &live,
                &[vote(1, &one), vote(3, &dissent)]
            ),
            Err(Error::Dissent)
        );
        assert_eq!(active.digest(), previous);
        let suspended = Emergency {
            suspended: true,
            ..Emergency::default()
        };
        let blocked = LiveVoting {
            emergency: &suspended,
            ..live
        };
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &blocked,
                &[vote(1, &one), vote(3, &second)]
            ),
            Err(Error::Suspension)
        );
        let mut wrong_purpose_grants = grants.clone();
        wrong_purpose_grants[0].purpose = Purpose::Recovery;
        let wrong_purpose = LiveVoting {
            grants: &wrong_purpose_grants,
            ..live
        };
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &wrong_purpose,
                &[vote(1, &one), vote(3, &second)]
            ),
            Err(Error::MissingGrant)
        );
        let revoked = Emergency {
            revoked_grants: BTreeSet::from([pin(63)]),
            ..Emergency::default()
        };
        let revocation = LiveVoting {
            emergency: &revoked,
            ..live
        };
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &revocation,
                &[vote(1, &one), vote(3, &second)]
            ),
            Err(Error::Revoked)
        );
        let before = LiveVoting { now: 109, ..live };
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &before,
                &[vote(1, &one), vote(3, &second)]
            ),
            Err(Error::ActivationTime)
        );
        let expired = LiveVoting { now: 120, ..live };
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &expired,
                &[vote(1, &one), vote(3, &second)]
            ),
            Err(Error::InvalidVote)
        );
        let receipt = activate(
            &mut active,
            replacement.clone(),
            &change,
            &live,
            &[vote(3, &second), vote(1, &one)],
        )
        .unwrap();
        assert_eq!(
            receipt
                .verified_votes
                .iter()
                .map(|vote| vote.0)
                .collect::<Vec<_>>(),
            [pin(10), pin(11)]
        );
        assert_eq!(receipt.change, change.digest());
        assert_eq!(receipt.activated_at, 110);
        assert_eq!(active.digest(), replacement.digest());
        assert_eq!(
            activate(
                &mut active,
                replacement,
                &change,
                &live,
                &[vote(1, &one), vote(3, &second)]
            ),
            Err(Error::StalePolicy)
        );
    }

    #[test]
    fn an_active_governor_cannot_supply_an_independent_vote_on_their_own_proposal() {
        let (mut layer, grants) = fixture();
        let active = resolve(std::slice::from_ref(&layer)).unwrap();
        layer.source = source(9);
        layer.rules.insert(Field::Providers, Rule::Digest(pin(96)));
        let replacement = resolve(&[layer]).unwrap();
        let mut proposal = proposal(ChangeKind::Amendment);
        proposal.target.proposer = pin(10);
        let target = proposal.target.clone();
        let change = Change::new(&active, &replacement, proposal).unwrap();
        let live = LiveVoting {
            target: &target,
            grants: &grants,
            emergency: &Emergency::default(),
            now: 110,
        };
        assert_eq!(
            vote_authority(&active, &change, &live, pin(61)),
            Err(Error::MissingGrant)
        );
        assert_eq!(
            vote_authority(&active, &change, &live, pin(62)),
            Err(Error::MissingGrant)
        );
        assert!(vote_authority(&active, &change, &live, pin(63)).is_ok());
    }

    #[test]
    fn recovery_replaces_only_the_revoked_key_with_separate_authority() {
        let (layer, grants) = fixture();
        let mut active = resolve(std::slice::from_ref(&layer)).unwrap();
        let request = proposal(ChangeKind::RecoverKey {
            principal: pin(10),
            revoked_key: key(1),
            replacement_key: key(6),
        });
        let target = request.target.clone();
        let mut replacement = layer;
        replacement.source = source(9);
        if let Rule::Governance(policy) = replacement.rules.get_mut(&Field::Governance).unwrap() {
            policy
                .ordinary
                .insert(pin(10), BTreeSet::from([key(2), key(6)]));
        }
        let mut wider = replacement.clone();
        wider.rules.insert(Field::Providers, Rule::Digest(pin(90)));
        assert_eq!(
            Change::new(&active, &resolve(&[wider]).unwrap(), request.clone()),
            Err(Error::Recovery)
        );
        let replacement = resolve(&[replacement]).unwrap();
        let change = Change::new(&active, &replacement, request).unwrap();
        let emergency = Emergency::default();
        let live = LiveVoting {
            target: &target,
            grants: &grants,
            emergency: &emergency,
            now: 110,
        };
        let recovery = envelope(&active, &change, &live, 4, Decision::Approve);
        assert_eq!(
            vote_authority(&active, &change, &live, pin(62)),
            Err(Error::MissingGrant)
        );
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &live,
                &[vote(4, &recovery)]
            ),
            Err(Error::Recovery)
        );
        let revoked = Emergency {
            revoked_keys: BTreeSet::from([key(1)]),
            ..Emergency::default()
        };
        let with_revocation = LiveVoting {
            emergency: &revoked,
            ..live
        };
        let both_revoked = Emergency {
            revoked_keys: BTreeSet::from([key(1), key(6)]),
            ..Emergency::default()
        };
        assert_eq!(
            activate(
                &mut active,
                replacement.clone(),
                &change,
                &LiveVoting {
                    emergency: &both_revoked,
                    ..live
                },
                &[vote(4, &recovery)]
            ),
            Err(Error::Recovery)
        );
        activate(
            &mut active,
            replacement.clone(),
            &change,
            &with_revocation,
            &[vote(4, &recovery)],
        )
        .unwrap();
        assert_eq!(active, replacement);
    }

    #[test]
    fn migration_changes_only_the_exact_reviewed_pins_without_a_partial_effect() {
        let (layer, grants) = fixture();
        let active = resolve(&[layer]).unwrap();
        let old = pin(89);
        let work = WorkPin {
            ticket: "work-a".into(),
            revision: 6,
            policy: old,
            workflow: pin(43),
            artifact: pin(90),
            head: pin(91),
        };
        let second_work = WorkPin {
            ticket: "work-b".into(),
            ..work.clone()
        };
        let mut request = proposal(ChangeKind::Migrate { from_policy: old });
        request.affected = vec![second_work.clone(), work.clone()];
        let change = Change::new(&active, &active, request.clone()).unwrap();
        request.affected.reverse();
        assert_eq!(
            Change::new(&active, &active, request).unwrap().digest(),
            change.digest()
        );
        let emergency = Emergency::default();
        let target = target();
        let live = LiveVoting {
            target: &target,
            grants: &grants,
            emergency: &emergency,
            now: 110,
        };
        let first = envelope(&active, &change, &live, 1, Decision::Approve);
        let second = envelope(&active, &change, &live, 3, Decision::Approve);
        let votes = [vote(1, &first), vote(3, &second)];
        let mut current = [
            work.clone(),
            WorkPin {
                revision: 7,
                ..second_work.clone()
            },
        ];
        assert_eq!(
            migrate(&active, &mut current, &change, &live, &votes),
            Err(Error::Migration)
        );
        assert_eq!(
            migrate(&active, &mut current[0..1], &change, &live, &votes),
            Err(Error::Migration)
        );
        assert_eq!(current[0].policy, old);
        current[1] = second_work;
        let mut stale = target.clone();
        stale.revision += 1;
        assert_eq!(
            migrate(
                &active,
                &mut current,
                &change,
                &LiveVoting {
                    target: &stale,
                    ..live
                },
                &votes
            ),
            Err(Error::WrongScope)
        );
        assert_eq!(current[0].policy, old);
        migrate(&active, &mut current, &change, &live, &votes).unwrap();
        assert!(current.iter().all(|item| item.policy == active.digest()));
        assert_eq!(
            migrate(&active, &mut current, &change, &live, &votes),
            Err(Error::Migration)
        );
    }
    #[test]
    #[ignore = "explicit local workload timing"]
    fn governance_profile() {
        let started = std::time::Instant::now();
        for (count, affected) in [(2, 1), (64, 128)] {
            let (mut layer, _) = fixture();
            let mut grants = Vec::new();
            let ordinary = (1..=count)
                .map(|number| {
                    let principal = pin(number + 80);
                    let signing_key = key(number);
                    grants.push(Grant {
                        id: pin(60 + number),
                        principal,
                        key: signing_key,
                        purpose: Purpose::Governance,
                        project: target().project,
                        workflow: target().workflow,
                        valid_from: 100,
                        valid_until: 130,
                    });
                    (principal, BTreeSet::from([signing_key]))
                })
                .collect();
            layer.rules.insert(
                Field::Governance,
                Rule::Governance(Governors {
                    ordinary,
                    recovery: BTreeMap::new(),
                    quorum: usize::from(count),
                    recovery_quorum: 0,
                }),
            );
            let active = resolve(std::slice::from_ref(&layer)).unwrap();
            layer.source = source(9);
            layer.rules.insert(Field::Providers, Rule::Digest(pin(96)));
            let replacement = resolve(&[layer]).unwrap();
            let mut proposal = proposal(ChangeKind::Amendment);
            proposal.affected = (0..affected)
                .map(|index| WorkPin {
                    ticket: format!("work-{index:03}"),
                    revision: 1,
                    policy: active.digest(),
                    workflow: pin(43),
                    artifact: pin(90),
                    head: pin(91),
                })
                .collect();
            let emergency = Emergency::default();
            let target = proposal.target.clone();
            let live = LiveVoting {
                target: &target,
                grants: &grants,
                emergency: &emergency,
                now: 110,
            };
            let change = Change::new(&active, &replacement, proposal).unwrap();
            let envelopes: Vec<_> = (1..=count)
                .map(|number| envelope(&active, &change, &live, number, Decision::Approve))
                .collect();
            let votes: Vec<_> = (1..=count)
                .zip(&envelopes)
                .map(|(number, bytes)| vote(number, bytes))
                .collect();
            let measurement = std::time::Instant::now();
            for _ in 0..100 {
                let mut policy = active.clone();
                assert!(activate(&mut policy, replacement.clone(), &change, &live, &votes).is_ok());
            }
            println!(
                "100 activations with {count} votes and {affected} affected work pins: {:?}",
                measurement.elapsed()
            );
        }
        println!("profile including fixture setup: {:?}", started.elapsed());
    }
}

#[test]
fn a_revised_setting_needs_a_new_source_revision_and_checksum() {
    use tixology_workflow::governance::{Change, ChangeKind, Proposal};
    let original = base();
    let active = resolve(std::slice::from_ref(&original)).unwrap();
    let mut replacement = original;
    replacement
        .rules
        .insert(Field::Providers, Rule::Digest(pin(96)));
    let proposal = Proposal {
        target: target(),
        kind: ChangeKind::Amendment,
        activate_at: 100,
        affected: vec![],
        repository_patch: None,
    };
    assert_eq!(
        Change::new(
            &active,
            &resolve(std::slice::from_ref(&replacement)).unwrap(),
            proposal.clone()
        ),
        Err(Error::RevisionConflict)
    );
    replacement.source.revision = pin(97);
    assert_eq!(
        Change::new(
            &active,
            &resolve(std::slice::from_ref(&replacement)).unwrap(),
            proposal.clone()
        ),
        Err(Error::ChecksumConflict)
    );
    replacement.source.checksum = pin(98);
    assert!(Change::new(&active, &resolve(&[replacement]).unwrap(), proposal).is_ok());
}
