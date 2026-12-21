#[allow(dead_code)]
mod common;

use common::{Fixture, NOW, proofs};
use std::{
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use tixology_agent_pool::*;

#[test]
fn slot_reuse_requires_all_bound_proofs_and_cooldown() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.scale(1, NOW).unwrap();
    let a = fixture.ticket(&mut pool, "first", IdentityMode::Pooled, NOW);
    let b = fixture.ticket(&mut pool, "second", IdentityMode::Pooled, NOW);
    assert!(matches!(
        fixture.pickup(&mut pool, &b, "second", 2, NOW, false),
        Err(Error::Fairness)
    ));
    let first = fixture
        .pickup(&mut pool, &a, "first", 1, NOW, false)
        .unwrap();
    assert_eq!(pool.status(NOW).unwrap().busy, 1);
    let mut wrong = proofs(&first.binding, NOW + 1);
    wrong[1].value.binding.work_id = "wrong".into();
    assert!(matches!(
        pool.finish(&first.binding, &wrong, NOW + 1),
        Err(Error::Signature)
    ));
    pool.finish(&first.binding, &proofs(&first.binding, NOW + 1), NOW + 1)
        .unwrap();
    assert_eq!(pool.status(NOW + 1).unwrap().cooling, 1);
    assert!(matches!(
        fixture.pickup(&mut pool, &b, "second", 2, NOW + 2, false),
        Err(Error::Capacity)
    ));
    let second = fixture
        .pickup(&mut pool, &b, "second", 2, NOW + 101, false)
        .unwrap();
    assert_eq!(first.binding.identity, second.binding.identity);
    assert_ne!(first.binding.work_id, second.binding.work_id);
    assert_ne!(first.binding.exact.grant, second.binding.exact.grant);
    assert!(
        pool.finish(
            &first.binding,
            &proofs(&first.binding, NOW + 101),
            NOW + 101
        )
        .is_err()
    );
}

#[test]
fn restart_preserves_uncertain_custody_and_named_individuals() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.register_named("worker", NOW).unwrap();
    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, "task", IdentityMode::Named("worker".into()), NOW);
    assert!(matches!(
        fixture.pickup(&mut pool, &ticket, "task", 1, NOW, true),
        Err(Error::Held)
    ));
    assert!(matches!(fixture.open(NOW), Err(Error::Busy)));
    drop(pool);
    let mut pool = fixture.open(NOW + 1).unwrap();
    assert_eq!(pool.status(NOW + 1).unwrap().held, 1);
    assert!(matches!(pool.scale(0, NOW + 1), Err(Error::Capacity)));
    let binding = pool.custody(ticket.operation_id()).unwrap().clone();
    assert_eq!(binding.identity, Identity::Named("worker".into()));
    pool.finish(&binding, &proofs(&binding, NOW + 1), NOW + 1)
        .unwrap();
    pool.scale(0, NOW + 1).unwrap();
    drop(pool);
    let mut reopened = fixture.open(NOW + 200).unwrap();
    let successor = fixture.ticket(
        &mut reopened,
        "successor",
        IdentityMode::Named("worker".into()),
        NOW + 200,
    );
    assert_ne!(successor.operation_id(), ticket.operation_id());
}

#[test]
fn concurrent_pickups_stay_within_host_budget_and_scale_to_zero() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    assert_eq!(pool.status(NOW).unwrap().installed, 0);
    pool.scale(8, NOW).unwrap();
    let tickets: Vec<_> = (0..9)
        .map(|i| {
            let task = format!("task-{i}");
            let ticket = fixture.ticket(&mut pool, &task, IdentityMode::Ephemeral, NOW);
            (task, ticket)
        })
        .collect();
    let pool = Mutex::new(pool);
    let ready = std::sync::Barrier::new(9);
    thread::scope(|scope| {
        for (i, (task, ticket)) in tickets.iter().enumerate() {
            let (pool, fixture, ready) = (&pool, &fixture, &ready);
            scope.spawn(move || {
                ready.wait();
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    let result = fixture.pickup(
                        &mut pool.lock().unwrap(),
                        ticket,
                        task,
                        (i + 1) as u8,
                        NOW,
                        false,
                    );
                    match result {
                        Ok(_) if i < 8 => return,
                        Err(Error::Capacity) if i == 8 => return,
                        Ok(_) | Err(Error::Capacity) => {
                            panic!("unexpected outcome for contender {i}")
                        }
                        Err(Error::Fairness) => thread::sleep(Duration::from_millis(1)),
                        Err(error) => panic!("{error}"),
                    }
                }
                panic!("queued assignment did not settle");
            });
        }
    });
    let mut pool = pool.into_inner().unwrap();
    assert_eq!(pool.status(NOW).unwrap().busy, 8);
    assert_eq!(pool.available(NOW).unwrap().slots, 0);
    for (_, ticket) in &tickets[..8] {
        let binding = pool.custody(ticket.operation_id()).unwrap().clone();
        pool.finish(&binding, &proofs(&binding, NOW + 1), NOW + 1)
            .unwrap();
    }
    pool.scale(0, NOW + 1).unwrap();
    assert_eq!(pool.status(NOW + 1).unwrap().installed, 0);
    assert_eq!(pool.available(NOW + 1).unwrap().slots, 8);
}

#[test]
fn environment_preflight_respects_queue_and_leaves_rejected_ticket_unclaimed() {
    let fixture = Fixture::new();
    let mut pool = fixture.create();
    pool.scale(1, NOW).unwrap();
    let first = fixture.ticket(&mut pool, "first", IdentityMode::Pooled, NOW);
    let second = fixture.ticket(&mut pool, "second", IdentityMode::Pooled, NOW);
    let mut broker = common::FixtureBroker {
        now: NOW,
        uncertain: false,
    };
    assert!(matches!(
        fixture.place(&second, "second", 2, |placement, view| {
            pool.pickup_with_preflight(&second, placement, view, &mut broker, |_, _| {
                panic!("out of order")
            })
        }),
        Err(Error::Fairness)
    ));
    assert!(matches!(
        fixture.place(&first, "first", 1, |placement, view| {
            pool.pickup_with_preflight(&first, placement, view, &mut broker, |_, now| {
                assert_eq!(now, NOW);
                Err(Error::Placement)
            })
        }),
        Err(Error::Placement)
    ));
    let status = pool.status(NOW).unwrap();
    assert_eq!(
        (status.waiting, status.idle, status.busy, status.held),
        (2, 1, 0, 0)
    );
    let picked = fixture
        .pickup(&mut pool, &first, "first", 1, NOW, false)
        .unwrap();
    pool.require_launchable(&picked.binding, NOW).unwrap();
    pool.hold_custody(&picked.binding, NOW).unwrap();
    assert!(matches!(
        pool.require_launchable(&picked.binding, NOW),
        Err(Error::Held)
    ));
}
