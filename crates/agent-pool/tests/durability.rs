mod common;

use common::{Fixture, NOW, proofs};
use std::{
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
};
use tixology_agent_host::placement::{ClaimOutcome, ClaimRequest, LiveView};
use tixology_agent_pool::{Broker, Candidate, Error, IdentityMode};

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
