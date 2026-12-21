mod common;

use common::{AnchorFailure, Fixture, NOW, accepted, proofs, signed_proof};
use std::{
    collections::BTreeSet,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
};
use tixology_agent_host::placement::{ClaimOutcome, ClaimRequest, LiveView};
use tixology_agent_pool::{Broker, Candidate, Error, IdentityMode, ProofKind};

#[test]
fn pending_custody_is_durable_before_dispatch_and_held_on_reopen() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, "interrupt", IdentityMode::Ephemeral, NOW);
    struct Crash {
        path: PathBuf,
        saw_pending: bool,
    }
    impl Broker for Crash {
        fn live(&mut self, _: &str) -> LiveView {
            LiveView {
                now_ms: NOW,
                connected: true,
                quarantined: false,
            }
        }
        fn claim(&mut self, request: &ClaimRequest) -> ClaimOutcome {
            let bytes = fs::read(&self.path).unwrap();
            let snapshot: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let lease = &snapshot["state"]["slots"][0]["custody"];
            assert_eq!(lease["phase"], "pending");
            assert_eq!(
                lease["binding"]["exact"]["operation_id"],
                request.exact.operation_id
            );
            self.saw_pending = true;
            panic!("fixture interruption after the exact request");
        }
    }
    let mut broker = Crash {
        path: fixture.root.path().join("state.json"),
        saw_pending: false,
    };
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            fixture.pickup_with(&mut pool, &ticket, "interrupt", 1, &mut broker)
        }))
        .is_err()
    );
    assert!(broker.saw_pending);
    drop(pool);

    let mut pool = fixture.open(NOW + 1).unwrap();
    assert_eq!(pool.status(NOW + 1).unwrap().held, 1);
    let binding = pool.custody(ticket.operation_id()).unwrap().clone();
    let replay = pool.held_request(&binding).unwrap();
    assert_eq!(replay.exact.operation_id, ticket.operation_id());
    assert_eq!(replay.exact.grant, "grant-1");
    assert_eq!(pool.available(NOW + 1).unwrap().slots, 7);
    let mut misordered = proofs(&binding, NOW + 1);
    misordered.swap(0, 1);
    assert!(matches!(
        pool.finish(&binding, &misordered, NOW + 1),
        Err(Error::Signature)
    ));
    pool.finish(&binding, &proofs(&binding, NOW + 1), NOW + 1)
        .unwrap();
    assert_eq!(pool.available(NOW + 1).unwrap().slots, 8);
}

#[test]
fn independent_anchor_refuses_a_rolled_back_pool_snapshot() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    let path = fixture.root.path().join("state.json");
    let previous = fs::read(&path).unwrap();
    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, "sealed", IdentityMode::Ephemeral, NOW);
    let pickup = fixture
        .pickup(&mut pool, &ticket, "sealed", 1, NOW, false)
        .unwrap();
    drop(pool);
    let mut current = fixture.open(NOW + 1).unwrap();
    assert_eq!(current.status(NOW + 1).unwrap().held, 1);
    let restored = current.custody(ticket.operation_id()).unwrap();
    let lease = tixology_agent_provider::EnvironmentLease {
        environment: "guest".into(),
        environment_generation: [1; 32],
        assignment: restored.work_id.clone(),
        assignment_generation: [2; 32],
        slot: 0,
    };
    let cleanup = current
        .environment_cleanup_binding(
            restored,
            &lease,
            tixology_agent_provider::EnvironmentUse::Worktree,
        )
        .unwrap();
    assert_eq!(cleanup.claim_id, restored.claim.as_ref().unwrap().id);
    assert_eq!(
        cleanup.claim_generation,
        restored.claim.as_ref().unwrap().generation
    );
    assert_eq!(cleanup.host, restored.host);
    let mut stale = restored.clone();
    stale.host_generation += 1;
    assert!(
        current
            .environment_cleanup_binding(
                &stale,
                &lease,
                tixology_agent_provider::EnvironmentUse::Worktree
            )
            .is_err()
    );
    let fence = pickup.binding.environment_generation().unwrap();
    assert_eq!(restored.environment_generation().unwrap(), fence);
    let mut renewed = restored.clone();
    renewed.claim.as_mut().unwrap().expires_ms += 1;
    assert_eq!(renewed.environment_generation().unwrap(), fence);
    renewed.claim.as_mut().unwrap().generation.push('a');
    assert_ne!(renewed.environment_generation().unwrap(), fence);
    assert_eq!(
        current.custody(ticket.operation_id()).unwrap().claim,
        pickup.binding.claim
    );
    current
        .finish(&pickup.binding, &proofs(&pickup.binding, NOW + 1), NOW + 1)
        .unwrap();
    drop(current);
    fs::write(path, previous).unwrap();
    assert!(matches!(fixture.open(NOW + 2), Err(Error::Integrity)));
}

#[test]
fn model_and_rate_budgets_survive_restart_and_block_only_ineligible_pickups() {
    let mut fixture = Fixture::new();
    fixture.policy.max_starts = 2;
    let model = fixture.policy.models.get_mut("model").unwrap();
    model.max_active = 1;
    model.max_starts = 1;
    let mut pool = fixture.create();
    pool.scale(3, NOW).unwrap();
    let a = fixture.ticket(&mut pool, "first", IdentityMode::Ephemeral, NOW);
    let b = fixture.ticket(&mut pool, "queued", IdentityMode::Ephemeral, NOW);
    let c = pool
        .enqueue(
            Candidate {
                task: "other".into(),
                model: "other".into(),
                identity: IdentityMode::Ephemeral,
                expires_ms: NOW + 30_000,
            },
            NOW,
        )
        .unwrap();
    let a = fixture
        .pickup(&mut pool, &a, "first", 1, NOW, false)
        .unwrap();
    assert!(matches!(
        fixture.pickup(&mut pool, &b, "queued", 2, NOW, false),
        Err(Error::Capacity)
    ));
    let c = fixture
        .pickup(&mut pool, &c, "other", 3, NOW, false)
        .unwrap();
    assert_eq!(pool.status(NOW).unwrap().busy, 2);
    for active in [&a, &c] {
        pool.finish(&active.binding, &proofs(&active.binding, NOW + 1), NOW + 1)
            .unwrap();
    }
    drop(pool);
    let mut pool = fixture.open(NOW + 200).unwrap();
    assert!(matches!(
        fixture.pickup(&mut pool, &b, "queued", 2, NOW + 200, false),
        Err(Error::Capacity)
    ));
    fixture
        .pickup(&mut pool, &b, "queued", 2, NOW + 5_000, false)
        .unwrap();
}

#[test]
fn lost_connectivity_after_acceptance_commit_holds_without_wake() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, "stale-wake", IdentityMode::Pooled, NOW);
    struct Disconnect(u8);
    impl Broker for Disconnect {
        fn live(&mut self, _: &str) -> LiveView {
            self.0 += 1;
            LiveView {
                now_ms: NOW,
                connected: self.0 < 5,
                quarantined: false,
            }
        }
        fn claim(&mut self, request: &ClaimRequest) -> ClaimOutcome {
            use sha2::{Digest, Sha256};
            use tixology_agent_host::placement::{ClaimReceipt, ClaimedTask};
            let token = "a".repeat(64);
            ClaimOutcome::Accepted(ClaimReceipt {
                task: ClaimedTask {
                    id: request.task.clone(),
                    path: request.exact.path.clone(),
                },
                generation: "b".repeat(64),
                claim_id: format!("{:x}", Sha256::digest(token.as_bytes())),
                token,
                claim_grant_id: request.exact.grant.clone(),
                expires_at: NOW / 1000 + 15,
            })
        }
    }
    let mut broker = Disconnect(0);
    assert!(matches!(
        fixture.pickup_with(&mut pool, &ticket, "stale-wake", 1, &mut broker),
        Err(Error::Held)
    ));
    assert_eq!(pool.status(NOW).unwrap().held, 1);
    assert!(pool.custody(ticket.operation_id()).unwrap().claim.is_some());
}

#[test]
fn recovers_the_anchored_snapshot_when_cas_did_not_commit() {
    recovered_cas(AnchorFailure::Before, false);
}

#[test]
fn recovers_the_new_snapshot_when_cas_committed_before_the_reply_was_lost() {
    recovered_cas(AnchorFailure::After, true);
}

fn recovered_cas(failure: AnchorFailure, committed: bool) {
    struct NoDispatch;
    impl Broker for NoDispatch {
        fn live(&mut self, _: &str) -> LiveView {
            LiveView {
                now_ms: NOW,
                connected: true,
                quarantined: false,
            }
        }
        fn claim(&mut self, _: &ClaimRequest) -> ClaimOutcome {
            panic!("claim dispatched after an uncertain anchor CAS");
        }
    }

    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, "cas", IdentityMode::Pooled, NOW);
    fixture.fail_anchor(failure);
    assert!(matches!(
        fixture.pickup_with(&mut pool, &ticket, "cas", 1, &mut NoDispatch),
        Err(Error::Storage)
    ));
    assert!(matches!(pool.status(NOW), Err(Error::Held)));
    drop(pool);

    let mut pool = fixture.open(NOW + 1).unwrap();
    let status = pool.status(NOW + 1).unwrap();
    if committed {
        assert_eq!(status.held, 1);
        assert_eq!(status.waiting, 0);
        assert_eq!(pool.available(NOW + 1).unwrap().slots, 7);
        let binding = pool.custody(ticket.operation_id()).unwrap().clone();
        assert_eq!(
            pool.held_request(&binding).unwrap().exact.operation_id,
            ticket.operation_id()
        );
        pool.finish(&binding, &proofs(&binding, NOW + 1), NOW + 1)
            .unwrap();
    } else {
        assert_eq!(status.held, 0);
        assert_eq!(status.waiting, 1);
        assert_eq!(pool.available(NOW + 1).unwrap().slots, 8);
        fixture
            .pickup(&mut pool, &ticket, "cas", 1, NOW + 1, false)
            .unwrap();
    }
}

#[test]
fn expired_capacity_and_confirmed_never_started_settlement_release_a_held_claim() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, "unlaunched", IdentityMode::Pooled, NOW);
    assert!(matches!(
        fixture.pickup(&mut pool, &ticket, "unlaunched", 1, NOW, true),
        Err(Error::Held)
    ));
    let absent = pool.custody(ticket.operation_id()).unwrap().clone();
    drop(pool);

    let stale = NOW + 60_000;
    let mut pool = fixture.open(stale).unwrap();
    assert!(matches!(pool.available(stale), Err(Error::Registry)));
    assert!(matches!(pool.scale(0, stale), Err(Error::Capacity)));
    let request = pool.held_request(&absent).unwrap();
    let matched = pool
        .reconcile_claim(&absent, accepted(&request, NOW), stale)
        .unwrap();
    assert!(matches!(
        pool.finish(&absent, &proofs(&absent, stale), stale),
        Err(Error::Held)
    ));
    assert!(matches!(
        pool.finish(&matched, &proofs(&absent, stale), stale),
        Err(Error::Signature)
    ));

    let stale_proofs = [
        signed_proof(&matched, ProofKind::Revoked, stale - 2),
        signed_proof(&matched, ProofKind::NeverStartedAndSettled, stale - 1),
        signed_proof(&matched, ProofKind::Cleaned, stale),
    ];
    assert!(matches!(
        pool.finish(&matched, &stale_proofs, stale),
        Err(Error::Signature)
    ));
    let wrong_order = [
        signed_proof(&matched, ProofKind::Revoked, stale + 1),
        signed_proof(&matched, ProofKind::NeverStartedAndSettled, stale),
        signed_proof(&matched, ProofKind::Cleaned, stale + 2),
    ];
    assert!(matches!(
        pool.finish(&matched, &wrong_order, stale + 2),
        Err(Error::Signature)
    ));
    let new_proofs = [
        signed_proof(&matched, ProofKind::Revoked, stale),
        signed_proof(&matched, ProofKind::NeverStartedAndSettled, stale + 1),
        signed_proof(&matched, ProofKind::Cleaned, stale + 2),
    ];
    pool.finish(&matched, &new_proofs, stale + 2).unwrap();
    assert!(matches!(pool.available(stale + 2), Err(Error::Registry)));
    assert!(pool.custody(ticket.operation_id()).is_none());
    pool.scale(0, stale + 2).unwrap();
}

#[test]
fn supervisor_can_cancel_an_unplaceable_predecessor_without_reordering_live_work() {
    struct Offline;
    impl Broker for Offline {
        fn live(&mut self, _: &str) -> LiveView {
            LiveView {
                now_ms: NOW,
                connected: false,
                quarantined: false,
            }
        }
        fn claim(&mut self, _: &ClaimRequest) -> ClaimOutcome {
            panic!("unplaceable candidate dispatched");
        }
    }
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.scale(1, NOW).unwrap();
    let first = fixture.ticket(&mut pool, "unplaceable", IdentityMode::Ephemeral, NOW);
    let second = fixture.ticket(&mut pool, "eligible", IdentityMode::Ephemeral, NOW);
    assert!(matches!(
        fixture.pickup_with(&mut pool, &first, "unplaceable", 1, &mut Offline),
        Err(Error::Placement)
    ));
    assert!(matches!(
        fixture.pickup(&mut pool, &second, "eligible", 2, NOW, false),
        Err(Error::Fairness)
    ));
    pool.cancel(&first, NOW).unwrap();
    fixture
        .pickup(&mut pool, &second, "eligible", 2, NOW, false)
        .unwrap();
}

#[test]
fn delayed_cas_can_select_the_earlier_candidate_after_another_is_staged() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    fixture.fail_anchor(AnchorFailure::Before);
    assert!(matches!(pool.scale(1, NOW + 1), Err(Error::Storage)));
    drop(pool);

    let mut pool = fixture.open(NOW + 2).unwrap();
    assert_eq!(pool.status(NOW + 2).unwrap().installed, 0);
    fixture.fail_anchor(AnchorFailure::DelayedPrevious);
    assert!(matches!(pool.scale(2, NOW + 3), Err(Error::Storage)));
    drop(pool);

    let pool = fixture.open(NOW + 4).unwrap();
    assert_eq!(pool.status(NOW + 4).unwrap().installed, 1);
}

#[test]
fn candidate_pressure_recovers_after_more_failures_than_staging_slots() {
    let fixture = Fixture::new();
    drop(fixture.create());
    let active = fixture.root.path().join("state.json");
    let original = fs::read(&active).unwrap();
    let candidates = fill_mutation_candidates(&fixture);

    fixture.fail_anchor(AnchorFailure::Before);
    assert!(matches!(fixture.open(NOW + 16), Err(Error::Storage)));
    assert_eq!(fs::read(&active).unwrap(), original);
    let staged = candidates_on_disk(&fixture);
    assert_eq!(staged.len(), 16);
    assert!(staged.is_superset(&candidates));

    for offset in 17..=22 {
        fixture.fail_anchor(AnchorFailure::Before);
        assert!(matches!(fixture.open(NOW + offset), Err(Error::Storage)));
        assert_eq!(candidates_on_disk(&fixture), staged);
    }

    fixture.fail_anchor(None);
    let mut pool = fixture.open(NOW + 23).unwrap();
    assert_eq!(pool.status(NOW + 23).unwrap().installed, 0);
    assert!(candidates_on_disk(&fixture).is_empty());
    let mut expected: serde_json::Value = serde_json::from_slice(&original).unwrap();
    expected["state"]["sequence"] = 2.into();
    let committed: serde_json::Value = serde_json::from_slice(&fs::read(&active).unwrap()).unwrap();
    assert_eq!(committed, expected);
    pool.scale(1, NOW + 23).unwrap();
    assert_eq!(pool.status(NOW + 23).unwrap().installed, 1);
}

#[test]
fn candidate_pressure_recovers_the_delayed_winner_when_its_cas_loses() {
    let fixture = Fixture::new();
    drop(fixture.create());
    fill_mutation_candidates(&fixture);
    fixture.fail_anchor(AnchorFailure::DelayedPrevious);

    let pool = fixture.open(NOW + 16).unwrap();
    assert_eq!(pool.status(NOW + 16).unwrap().installed, 1);
    assert!(candidates_on_disk(&fixture).is_empty());
}

fn fill_mutation_candidates(fixture: &Fixture) -> BTreeSet<PathBuf> {
    for offset in 1..=15 {
        let mut pool = fixture.open(NOW + offset).unwrap();
        fixture.fail_anchor(AnchorFailure::Before);
        assert!(matches!(pool.scale(1, NOW + offset), Err(Error::Storage)));
    }
    let candidates = candidates_on_disk(fixture);
    assert_eq!(candidates.len(), 15);
    candidates
}

fn candidates_on_disk(fixture: &Fixture) -> BTreeSet<PathBuf> {
    fs::read_dir(fixture.root.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("pending-")
        })
        .collect()
}

#[test]
fn a_live_pickup_must_enter_hold_before_never_started_settlement() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, "launch-refused", IdentityMode::Ephemeral, NOW);
    let pickup = fixture
        .pickup(&mut pool, &ticket, "launch-refused", 1, NOW, false)
        .unwrap();
    let binding = &pickup.binding;
    let closure = [
        signed_proof(binding, ProofKind::Revoked, NOW + 2),
        signed_proof(binding, ProofKind::NeverStartedAndSettled, NOW + 3),
        signed_proof(binding, ProofKind::Cleaned, NOW + 4),
    ];
    assert!(matches!(
        pool.finish(binding, &closure, NOW + 4),
        Err(Error::Held)
    ));
    assert_eq!(pool.status(NOW + 4).unwrap().busy, 1);
    pool.hold_custody(binding, NOW + 2).unwrap();
    assert_eq!(pool.status(NOW + 2).unwrap().held, 1);
    pool.finish(binding, &closure, NOW + 4).unwrap();
    assert_eq!(pool.available(NOW + 4).unwrap().slots, 8);
}
