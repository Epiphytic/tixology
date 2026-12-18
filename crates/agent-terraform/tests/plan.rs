use sha2::{Digest, Sha256};
use tixology_agent_terraform::*;

#[test]
fn rejects_substituted_binary_plan() {
    let reviewed = b"opaque reviewed Terraform plan";
    let digest = Sha256::digest(reviewed).into();
    assert!(matches_reviewed_plan(reviewed, digest));
    assert!(!matches_reviewed_plan(b"substituted plan", digest));
}

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Instant,
};
use tixology_agent_provider::{
    Action, Allocation, Authorization, Demand, Enrollment, Fence, Grant, Ledger, Permission, Phase,
    Policy,
};
use tixology_identity::{
    managed_authority::{sign_grant, sign_request},
    public_key,
};

#[path = "plan/fixture.rs"]
mod fixture;
use fixture::*;

#[test]
fn signed_ledger_reopens_after_interruption_and_applies_only_separately_reviewed_destroy() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    let mut backend = Sim::new(&fixture.definition);
    backend.lose_reply = true;
    let before = backend.state.clone();
    let reserved = reserve(&fixture, &mut ledger, "first");
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &reserved.fence, Verb::Create))
        .unwrap();
    let create = fixture.auth("first", "create", Action::Create);
    assert!(ledger.provision(&create, NOW, &mut adapter).is_err());
    assert_eq!(
        ledger.allocation("first").unwrap().unwrap().phase,
        Phase::Creating
    );
    let mut backend = adapter.into_backend();
    assert_eq!(backend.applies, 1);
    assert!(!backend.locked);
    drop(ledger);
    let mut ledger = Ledger::open(&fixture.db, &fixture.policy).unwrap();
    backend.lose_reply = false;
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &reserved.fence, Verb::Create))
        .unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("first", "no-repeat", Action::Create),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    let created = ledger
        .reconcile(
            &fixture.auth("first", "recover", Action::Reconcile),
            NOW,
            &mut adapter,
        )
        .unwrap();
    assert_eq!(created.phase, Phase::Created);
    let enrollment = Enrollment {
        fence: created.fence.clone(),
        resource_id: created.resource.unwrap().id,
        capabilities: ["linux".into()].into(),
        expires_at: 5_000,
    };
    let signature = sign_request(&key(4), enrollment.request().unwrap()).unwrap();
    ledger
        .enroll(
            &fixture.auth("first", "enroll", Action::Enroll),
            NOW,
            &enrollment,
            &signature,
        )
        .unwrap();
    assert_eq!(
        ledger
            .lifecycle(&fixture.auth("first", "verify", Action::Verify), NOW)
            .unwrap()
            .phase,
        Phase::InUse
    );
    ledger
        .lifecycle(&fixture.auth("first", "drain", Action::Drain), NOW)
        .unwrap();
    let mut backend = adapter.into_backend();
    backend.drained = true;
    let before_destroy = backend.state.clone();
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    ledger
        .reconcile(
            &fixture.auth("first", "drained", Action::Reconcile),
            NOW,
            &mut adapter,
        )
        .unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("first", "destroy-missing-review", Action::Destroy),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    assert_eq!(
        ledger.allocation("first").unwrap().unwrap().phase,
        Phase::Drained
    );
    adapter
        .approve(fixture.review(&before_destroy, &created.fence, Verb::Delete))
        .unwrap();
    assert_eq!(
        ledger
            .provision(
                &fixture.auth("first", "destroy-reviewed", Action::Destroy),
                NOW,
                &mut adapter
            )
            .unwrap()
            .phase,
        Phase::Absent
    );
    let backend = adapter.into_backend();
    assert_eq!(backend.applies, 2);
    assert_eq!(backend.state.entries, before.entries);
    assert_eq!(backend.state.serial, before.serial + 2);
}

#[test]
fn lock_contention_and_drift_hold_without_replaying_mutations() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    let mut backend = Sim::new(&fixture.definition);
    let before = backend.state.clone();
    let allocation = reserve(&fixture, &mut ledger, "first");
    backend.contended = true;
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    let plan = fixture.review(&before, &allocation.fence, Verb::Create);
    adapter.approve(plan).unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("first", "create-held", Action::Create),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    let mut backend = adapter.into_backend();
    assert_eq!(backend.applies, 0);
    backend.contended = false;
    backend
        .state
        .entries
        .get_mut("keep.resource")
        .unwrap()
        .fingerprint = [9; 32];
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &allocation.fence, Verb::Create))
        .unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("first", "create-again", Action::Create),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    assert!(
        ledger
            .reconcile(
                &fixture.auth("first", "reconcile-held", Action::Reconcile),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    assert_eq!(adapter.into_backend().applies, 0);
    assert_eq!(
        ledger.allocation("first").unwrap().unwrap().phase,
        Phase::Creating
    );

    let mut backend = Sim::new(&fixture.definition);
    backend.state.serial += 1;
    backend
        .state
        .entries
        .get_mut("keep.resource")
        .unwrap()
        .fingerprint = [3; 32];
    let review = fixture.review(&before, &allocation.fence, Verb::Create);
    backend.fenced_review = Some(review.review.digest().unwrap());
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter.approve(review).unwrap();
    assert_eq!(
        ledger
            .reconcile(
                &fixture.auth("first", "fenced-contention", Action::Reconcile),
                NOW,
                &mut adapter
            )
            .unwrap()
            .phase,
        Phase::Absent
    );
    assert_eq!(adapter.into_backend().applies, 0);

    // A separate fixture demonstrates drift between review and the first lock.
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    let mut backend = Sim::new(&fixture.definition);
    let before = backend.state.clone();
    backend.state.serial += 1;
    let allocation = reserve(&fixture, &mut ledger, "first");
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &allocation.fence, Verb::Create))
        .unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("first", "changed-serial", Action::Create),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    assert_eq!(adapter.into_backend().applies, 0);
}

#[test]
fn rejects_modified_plan_unapproved_change_and_substituted_post_state() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    let mut backend = Sim::new(&fixture.definition);
    let before = backend.state.clone();
    let allocation = reserve(&fixture, &mut ledger, "first");
    backend.extra_change = true;
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    let mut invalid = fixture.review(&before, &allocation.fence, Verb::Create);
    invalid.saved_plan.push(0);
    assert!(adapter.approve(invalid).is_err());
    let unapproved = fixture.review(&before, &allocation.fence, Verb::Replace);
    assert!(adapter.approve(unapproved).is_err());
    adapter
        .approve(fixture.review(&before, &allocation.fence, Verb::Create))
        .unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("first", "extra-delete", Action::Create),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    assert_eq!(adapter.into_backend().applies, 0);

    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    let mut backend = Sim::new(&fixture.definition);
    let before = backend.state.clone();
    backend.lose_reply = true;
    let allocation = reserve(&fixture, &mut ledger, "first");
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &allocation.fence, Verb::Create))
        .unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("first", "lost", Action::Create),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    let mut backend = adapter.into_backend();
    backend
        .state
        .entries
        .get_mut("keep.resource")
        .unwrap()
        .fingerprint = [5; 32];
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &allocation.fence, Verb::Create))
        .unwrap();
    assert!(
        ledger
            .reconcile(
                &fixture.auth("first", "changed-post", Action::Reconcile),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    assert_eq!(
        ledger.allocation("first").unwrap().unwrap().phase,
        Phase::Creating
    );
    assert_eq!(adapter.into_backend().applies, 1);
}

#[test]
fn definitive_no_effect_allows_a_new_signed_reservation_without_reapplying_old_plan() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    let mut backend = Sim::new(&fixture.definition);
    backend.no_effect = true;
    let before = backend.state.clone();
    let allocation = reserve(&fixture, &mut ledger, "first");
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &allocation.fence, Verb::Create))
        .unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("first", "interrupted", Action::Create),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    assert!(
        ledger
            .plan(
                &Demand {
                    shortage: "new".into(),
                    ..allocation.demand.clone()
                },
                NOW
            )
            .unwrap()
            .is_empty()
    );
    let mut backend = adapter.into_backend();
    backend.state.serial += 1;
    backend
        .state
        .entries
        .get_mut("keep.resource")
        .unwrap()
        .fingerprint = [7; 32];
    let drifted = backend.state.clone();
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &allocation.fence, Verb::Create))
        .unwrap();
    let settled = ledger
        .reconcile(
            &fixture.auth("first", "no-effect", Action::Reconcile),
            NOW,
            &mut adapter,
        )
        .unwrap();
    assert_eq!(settled.phase, Phase::Absent);
    let mut backend = adapter.into_backend();
    assert_eq!(backend.state, drifted);
    backend.no_effect = false;
    let new = reserve(&fixture, &mut ledger, "new");
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    assert!(
        ledger
            .provision(
                &fixture.auth("new", "must-review", Action::Create),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    adapter
        .approve(fixture.review(&drifted, &new.fence, Verb::Create))
        .unwrap();
    assert_eq!(
        ledger
            .provision(
                &fixture.auth("new", "new-effect", Action::Create),
                NOW,
                &mut adapter
            )
            .unwrap()
            .phase,
        Phase::Created
    );
    let backend = adapter.into_backend();
    assert_eq!(backend.applies, 2);
    assert_eq!(backend.state.serial, drifted.serial + 1);
}

#[path = "plan/profile.rs"]
mod profile;

#[test]
fn untrusted_or_expired_review_and_fresh_loss_of_quiescence_are_refused() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    let backend = Sim::new(&fixture.definition);
    let before = backend.state.clone();
    let reserved = reserve(&fixture, &mut ledger, "first");
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    let mut wrong = fixture.review(&before, &reserved.fence, Verb::Create);
    wrong.approval = sign_request(
        &key(4),
        wrong.review.request(&public_key(&key(4)).unwrap()).unwrap(),
    )
    .unwrap();
    assert!(adapter.approve(wrong).is_err());
    let mut expired = fixture.review(&before, &reserved.fence, Verb::Create);
    expired.review.issued_at_ms = NOW - 1;
    expired.review.expires_at_ms = NOW;
    expired.approval = sign_request(
        &key(3),
        expired
            .review
            .request(&fixture.definition.reviewer)
            .unwrap(),
    )
    .unwrap();
    adapter.approve(expired).unwrap();
    let make = |nonce, action| fixture.auth("first", nonce, action);
    assert!(
        ledger
            .provision(&make("expired", Action::Create), NOW, &mut adapter)
            .is_err()
    );
    assert_eq!(
        ledger.allocation("first").unwrap().unwrap().phase,
        Phase::Reserved
    );
    let backend = adapter.into_backend();
    assert_eq!(backend.applies, 0);
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&before, &reserved.fence, Verb::Create))
        .unwrap();
    ledger
        .provision(&make("create", Action::Create), NOW, &mut adapter)
        .unwrap();
    ledger
        .lifecycle(&make("drain", Action::Drain), NOW)
        .unwrap();
    let mut backend = adapter.into_backend();
    backend.drained = true;
    let current = backend.state.clone();
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    ledger
        .reconcile(&make("drained", Action::Reconcile), NOW, &mut adapter)
        .unwrap();
    let mut backend = adapter.into_backend();
    backend.drained = false;
    let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
    adapter
        .approve(fixture.review(&current, &reserved.fence, Verb::Delete))
        .unwrap();
    assert!(
        ledger
            .provision(
                &make("no-longer-drained", Action::Destroy),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    assert_eq!(adapter.into_backend().applies, 1);
}
