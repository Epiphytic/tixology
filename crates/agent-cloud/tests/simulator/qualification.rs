use super::*;
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::{fs, process::Command};
use tixology_agent_cloud::budget::CostUpdate;
use tixology_identity::evidence::{
    Authority, Decision, DecisionContext, DecisionVote, Scope as ReviewScope, Subject,
    SubjectDigest, sign_decision, verify_decision,
};

fn demand(shortage: &str, capability: &str, host: u64) -> Demand {
    Demand {
        shortage: shortage.into(),
        units: 1,
        capabilities: [capability.into()].into(),
        host_key: public_key(&key(host)).unwrap(),
    }
}

fn provision(
    fixture: &mut Fixture,
    cloud: Cloud<Simulator>,
    demand: Demand,
    host: u64,
) -> (Cloud<Simulator>, Create, Instance) {
    let shortage = demand.shortage.clone();
    let capabilities = demand.capabilities.clone();
    let (auth, create) = fixture.prepare_for(demand);
    let mut cloud = cloud;
    assert_eq!(
        fixture
            .ledger
            .provision(&auth, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Created
    );
    let mut simulator = cloud.into_api();
    let instance = applied(
        simulator
            .lookup(&lookup(&create, LookupMode::Settle), deadline())
            .unwrap()
            .evidence,
    );
    assert!(
        simulator
            .enrolled_instance(&instance.identity, deadline())
            .is_none()
    );
    let enrollment = Enrollment {
        fence: create.owner.clone(),
        resource_id: instance.identity.id.clone(),
        capabilities,
        expires_at: 1500,
    };
    let auth = fixture.sign_for(&shortage, "signed-enroll", Action::Enroll);
    let wrong = sign_request(&key(99), enrollment.request().unwrap());
    assert!(wrong.is_err());
    let proof = sign_request(&key(host), enrollment.request().unwrap()).unwrap();
    fixture
        .ledger
        .enroll_initial(&auth, NOW, &enrollment, &proof)
        .unwrap();
    let verify = fixture.sign_for(&shortage, "verify-enrollment", Action::Verify);
    assert_eq!(
        fixture.ledger.lifecycle(&verify, NOW).unwrap().phase,
        Phase::InUse
    );
    assert_eq!(
        simulator.enrolled_instance(&instance.identity, deadline()),
        Some(instance.clone())
    );
    (fixture.cloud(simulator), create, instance)
}

fn drain_owner(
    fixture: &mut Fixture,
    cloud: Cloud<Simulator>,
    instance: &Instance,
    nonce: &str,
) -> Cloud<Simulator> {
    let shortage = &instance.identity.fence.shortage;
    let drain = fixture.sign_for(shortage, &format!("{nonce}-drain"), Action::Drain);
    fixture.ledger.lifecycle(&drain, NOW).unwrap();
    let mut simulator = cloud.into_api();
    assert!(
        simulator
            .drain(&instance.identity, deadline())
            .unwrap()
            .drained
    );
    let mut cloud = fixture.cloud(simulator);
    let prove = fixture.sign_for(shortage, &format!("{nonce}-drain-proof"), Action::Reconcile);
    assert_eq!(
        fixture
            .ledger
            .reconcile(&prove, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Drained
    );
    cloud
}

fn delete_token(fixture: &Fixture, create: &Create) -> String {
    Connection::open_with_flags(&fixture.store, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row(
            "SELECT delete_token FROM instances WHERE token = ?1",
            [&create.token],
            |row| row.get(0),
        )
        .unwrap()
}

fn instances(fixture: &Fixture) -> u32 {
    Connection::open_with_flags(&fixture.store, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("SELECT count(*) FROM instances", [], |row| row.get(0))
        .unwrap()
}

fn fixture_accepts_review(author: &str, authority: &Authority, evidence: &[u8]) -> bool {
    verify_decision(evidence, authority, 3).is_ok_and(|verified| {
        verified.signer() != author && verified.vote().decision == Decision::Approve
    })
}

fn private_edit_and_review(fixture: &Fixture, instance: &Instance) {
    let workspace = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fixture._directory.path())
        .unwrap();
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 0);
    let status = Command::new("/bin/sh")
        .env("TIXOLOGY_SECRET_KEY", "synthetic-canary")
        .env_clear()
        .current_dir(workspace.path())
        .args([
            "-c",
            "set -eu; test -z \"${TIXOLOGY_SECRET_KEY+x}${AWS_ACCESS_KEY_ID+x}${OPENAI_API_KEY+x}\"; umask 077; printf '%s\\n' 'synthetic agent edit' > candidate.txt",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let output = fs::read(workspace.path().join("candidate.txt")).unwrap();
    assert_eq!(output, b"synthetic agent edit\n");
    assert_eq!(
        fs::metadata(workspace.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(workspace.path().join("candidate.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let digest = format!("{:x}", Sha256::digest(&output));

    let reviewer = public_key(&key(4)).unwrap();
    let author_key = &instance.identity.fence.host_key;
    let authority = Authority {
        subject: Subject {
            name: "candidate.txt".into(),
            digest: SubjectDigest {
                sha256: digest.clone(),
            },
        },
        scope: ReviewScope {
            context: DecisionContext {
                project: fixture.policy.project.clone(),
                workflow_digest: "11".repeat(32),
                policy_digest: "22".repeat(32),
                ticket: instance.identity.fence.shortage.clone(),
                revision: 1,
                artifact_event: "33".repeat(32),
                repository: "private-fixture".into(),
                base: "44".repeat(20),
                head: "55".repeat(20),
                action: "synthetic-review".into(),
                operation_id: instance.identity.create_token.clone(),
                environment: "offline-fixture".into(),
            },
            grant: "independent-reviewer-fixture".into(),
            upstream_receipt_digest: None,
        },
        signer: reviewer,
        provider_version: "fixture-v1".into(),
        valid_from: 1,
        valid_until: 10,
    };
    let vote = DecisionVote {
        decision: Decision::Approve,
        issued_at: 2,
        expires_at: 8,
        receipt: "fixture-review".into(),
    };
    let evidence = sign_decision(&key(4), &authority, &vote, 2).unwrap();
    assert!(fixture_accepts_review(author_key, &authority, &evidence));
    let author = Authority {
        signer: instance.identity.fence.host_key.clone(),
        ..authority.clone()
    };
    let self_review = sign_decision(&key(3), &author, &vote, 2).unwrap();
    assert!(verify_decision(&self_review, &author, 3).is_ok());
    assert!(!fixture_accepts_review(author_key, &author, &self_review));
    let altered = Authority {
        subject: Subject {
            name: authority.subject.name.clone(),
            digest: SubjectDigest {
                sha256: format!("{:x}", Sha256::digest(b"changed after review")),
            },
        },
        ..authority
    };
    assert!(!fixture_accepts_review(author_key, &altered, &evidence));
}

#[test]
fn bounded_burst_survives_restart_and_returns_to_zero() {
    let total = Instant::now();
    let mut fixture = Fixture::with_capacity(2);
    let simul = fixture.setup();
    let cloud = fixture.cloud(simul);
    assert_eq!(fixture.budget.status(NOW).unwrap().active, 0);
    assert_eq!(instances(&fixture), 0);
    let start = Instant::now();
    let (cloud, create_a, first) =
        provision(&mut fixture, cloud, demand("first", "egress-none", 3), 3);
    let cold_a = start.elapsed();
    let start = Instant::now();
    private_edit_and_review(&fixture, &first);
    let edit_review = start.elapsed();
    let cloud = drain_owner(&mut fixture, cloud, &first, "ready");
    let release = fixture.sign_for("first", "release", Action::Release);
    assert_eq!(
        fixture.ledger.lifecycle(&release, NOW).unwrap().phase,
        Phase::Ready
    );
    let borrow = fixture.sign_for(
        "warm",
        "reserve",
        Action::Reserve(demand("warm", "egress-none", 6)),
    );
    let before = fixture.budget.status(NOW).unwrap();
    let simulator_before = fs::read(&fixture.store).unwrap();
    let budget_before = fs::read(&fixture.budget_path).unwrap();
    let owner_before = fixture.ledger.allocation("first").unwrap().unwrap();
    let start = Instant::now();
    let warm = fixture.ledger.reserve(&borrow, NOW).unwrap();
    let warm_reserve = start.elapsed();
    assert_eq!(warm.reused_host.as_deref(), Some("managed:first"));
    assert_eq!(warm.phase, Phase::InUse);
    assert_eq!(
        fixture.ledger.allocation("first").unwrap().unwrap(),
        owner_before
    );
    assert_ne!(warm.fence.host_key, owner_before.fence.host_key);
    assert_eq!(instances(&fixture), 1);
    assert_eq!(fixture.budget.status(NOW).unwrap(), before);
    assert_eq!(fs::read(&fixture.store).unwrap(), simulator_before);
    assert_eq!(fs::read(&fixture.budget_path).unwrap(), budget_before);

    let mut cloud = cloud;
    let drain = fixture.sign_for("warm", "drain", Action::Drain);
    fixture.ledger.lifecycle(&drain, NOW).unwrap();
    let settle = fixture.sign_for("warm", "drain-proof", Action::Reconcile);
    assert_eq!(
        fixture
            .ledger
            .reconcile(&settle, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Drained
    );
    let release = fixture.sign_for("warm", "release", Action::Release);
    assert_eq!(
        fixture.ledger.lifecycle(&release, NOW).unwrap().phase,
        Phase::Absent
    );

    let start = Instant::now();
    let (cloud, create_b, second) = provision(
        &mut fixture,
        cloud,
        demand("second", "isolated-build", 5),
        5,
    );
    let cold_b = start.elapsed();
    assert_ne!(first.identity.id, second.identity.id);
    assert_eq!(instances(&fixture), 2);
    let burst = fixture.budget.status(NOW).unwrap();
    assert_eq!(
        (burst.active, burst.infra_micros, burst.model_micros),
        (2, 2, 6)
    );
    let third = fixture.sign_for(
        "third",
        "reserve",
        Action::Reserve(demand("third", "isolated-build", 7)),
    );
    assert!(matches!(
        fixture.ledger.reserve(&third, NOW),
        Err(Error::Capacity)
    ));
    assert!(fixture.ledger.allocation("third").unwrap().is_none());
    assert_eq!(instances(&fixture), 2);
    assert_eq!(fixture.budget.status(NOW).unwrap(), burst);

    let cloud = drain_owner(&mut fixture, cloud, &first, "delete");
    let mut sim = cloud.into_api();
    sim.arm_fault(Fault::LoseDeleteReply).unwrap();
    let destroy = fixture.sign_for("first", "destroy", Action::Destroy);
    let mut cloud = fixture.cloud(sim);
    assert!(matches!(
        fixture.ledger.provision(&destroy, NOW, &mut cloud),
        Err(Error::Unknown)
    ));
    assert_eq!(fixture.budget.status(NOW).unwrap().active, 2);
    let lost_token = delete_token(&fixture, &create_a);
    assert_eq!(lost_token, destroy.operation_key().unwrap());
    drop(cloud);
    let start = Instant::now();
    fixture.ledger = Ledger::open(&fixture.provider_path, &fixture.policy).unwrap();
    fixture.budget = BudgetLedger::open(&fixture.budget_path, &fixture.budget_policy).unwrap();
    let mut cloud = fixture.cloud(fixture.open());
    let check = fixture.sign_for("first", "deletion-proof", Action::Reconcile);
    assert_eq!(
        fixture
            .ledger
            .reconcile(&check, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Absent
    );
    let restart = start.elapsed();
    assert_eq!(fixture.budget.status(NOW).unwrap(), burst);
    assert_eq!(delete_token(&fixture, &create_a), lost_token);
    assert_eq!(
        fixture.ledger.allocation("second").unwrap().unwrap().phase,
        Phase::InUse
    );
    let mut sim = cloud.into_api();
    assert!(
        sim.enrolled_instance(&second.identity, deadline())
            .is_some()
    );
    sim.advance_to(1500).unwrap();
    assert!(
        sim.enrolled_instance(&second.identity, deadline())
            .is_none()
    );
    let cloud = fixture.cloud(sim);
    let mut cloud = drain_owner(&mut fixture, cloud, &second, "delete");
    let destroy = fixture.sign_for("second", "destroy", Action::Destroy);
    assert_eq!(
        fixture
            .ledger
            .provision(&destroy, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Absent
    );

    let mut sim = cloud.into_api();
    let closed = fixture.budget.sweep(&mut sim, EXPIRES, deadline()).unwrap();
    assert_eq!((closed.closed, closed.held), (2, 0));
    let unsettled = fixture.budget.status(EXPIRES).unwrap();
    assert_eq!((unsettled.active, unsettled.cleanup_pending), (0, 0));
    assert_eq!((unsettled.unknown_infra, unsettled.unknown_model), (2, 2));
    assert_eq!((unsettled.infra_micros, unsettled.model_micros), (2, 6));
    for create in [&create_a, &create_b] {
        fixture
            .budget
            .record_costs(
                &create.token,
                CostUpdate {
                    infra_micros: Some(1),
                    model_micros: Some(0),
                },
                EXPIRES,
            )
            .unwrap();
    }
    let persisted = BudgetLedger::open(&fixture.budget_path, &fixture.budget_policy).unwrap();
    let status = persisted.status(EXPIRES).unwrap();
    assert_eq!(
        (status.active, status.infra_micros, status.model_micros),
        (0, 2, 0)
    );
    assert_eq!(
        (
            status.unknown_infra,
            status.unknown_model,
            status.cleanup_pending
        ),
        (0, 0, 0)
    );
    assert_eq!(instances(&fixture), 2); // Terminal create rows remain as replay tombstones.
    for create in [&create_a, &create_b] {
        assert_eq!(
            sim.lookup(&lookup(create, LookupMode::Current), deadline())
                .unwrap()
                .evidence,
            Evidence::Absent
        );
    }

    let denied = fixture.sign_for(
        "revoked",
        "reserve",
        Action::Reserve(demand("revoked", "egress-none", 8)),
    );
    fixture
        .ledger
        .revoke(denied.grant.grant.digest().unwrap())
        .unwrap();
    assert!(matches!(
        fixture.ledger.reserve(&denied, NOW),
        Err(Error::Authority)
    ));
    assert_eq!(instances(&fixture), 2);
    eprintln!(
        "offline simulator: cold={cold_a:?},{cold_b:?} warm_ledger={warm_reserve:?} synthetic_edit_review={edit_review:?} restart_and_reconcile={restart:?} total={:?}; peak_instances={} modeled_infra_micros={} modeled_model_micros={}",
        total.elapsed(),
        burst.active,
        status.infra_micros,
        status.model_micros
    );
}
