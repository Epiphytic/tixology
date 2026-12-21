#[path = "support/evidence_tests.rs"]
mod evidence_tests;
#[path = "support/hosts.rs"]
mod hosts;
#[path = "support/idle.rs"]
mod idle;
#[path = "support/local.rs"]
mod local;
#[path = "support/model.rs"]
mod model;
#[path = "support/services.rs"]
mod services;
#[path = "support/supervision.rs"]
mod supervision;

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tixology_agent_host::{ControlAction, ObservedState};
use tixology_agent_pool::{Binding, Identity, IdentityMode, Pool};
use tixology_agent_services::{Callback, CallbackClaim};
use tixology_agent_supervisor::{
    CommandState, Dispatch, Event, EventKind, Phase, Supervisor, Tick,
};

use hosts::{BUILD_HOST, ClaimBroker, REVIEW_HOST, enrolled_registries};
use local::*;
use model::Model;
use services::{
    Artifact, EVIDENCE, OperatorEvidence, ReviewDecision, ReviewError, Service, Verdict, callback,
};
use supervision::{FEEDBACK, PROPOSAL, Ports, current};

const CHILD: &str = "TIX_MS05_QUALIFICATION_STAGE";
const STAGES: [&str; 6] = [
    "intake",
    "build",
    "review",
    "finish",
    "idle",
    "idle-restart",
];
const PARENT: &str = "fixture-parent.json";

fn fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(".tix-ms05-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn child(root: &Path, stage: &str) -> std::process::Output {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "multi_role_project_survives_the_initiator_and_supervisor_restarts",
        ])
        .env_clear()
        .env(CHILD, stage)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "qualification stage {stage} timed out: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn invalid_child_stage_leaves_the_directory_untouched() {
    let dir = fixture();
    let output = child(dir.path(), "typo");
    assert_ne!(output.status.code(), Some(42));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn nonprivate_child_directory_is_refused_before_any_writes() {
    let dir = fixture();
    once(&dir.path().join(PARENT), &std::process::id());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let output = child(dir.path(), "intake");
    assert_ne!(output.status.code(), Some(42));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn multi_role_project_survives_the_initiator_and_supervisor_restarts() {
    if let Ok(stage) = std::env::var(CHILD) {
        run_stage(&stage, &std::env::current_dir().unwrap());
        std::process::exit(42);
    }
    let root = fixture();
    once(&root.path().join(PARENT), &std::process::id());
    for stage in STAGES {
        let child = child(root.path(), stage);
        assert_eq!(
            child.status.code(),
            Some(42),
            "{stage}: {}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
    }
    let processes = STAGES
        .iter()
        .map(|stage| load::<u32>(&root.path().join(format!("{stage}.pid"))))
        .collect::<BTreeSet<_>>();
    assert_eq!(processes.len(), STAGES.len());
    let proof: serde_json::Value =
        serde_json::from_slice(&fs::read(root.path().join("qualified.json")).unwrap()).unwrap();
    assert_eq!(proof["pool_claims"], 3);
    assert_eq!(proof["escalation_submissions"], 1);
    assert_eq!(proof["escalation_results"], 1);
    assert_eq!(proof["completion_count"], 1);
    assert_eq!(proof["idle_ticks"], 16);
    assert_eq!(proof["idle_broker_calls"], 0);
    assert_eq!(proof["idle_model_calls"], 0);
    assert_eq!(proof["model_dispatches"], 1);
    assert_eq!(proof["pools_drained"], true);
    assert_eq!(proof["ephemeral_custody"], false);
    eprintln!("MS05 offline evidence {proof}");
}

fn run_stage(stage: &str, root: &Path) {
    assert!(STAGES.contains(&stage), "unrecognized qualification stage");
    assert!(
        root.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(".tix-ms05-")
    );
    let meta = fs::symlink_metadata(root).unwrap();
    // SAFETY: These OS identity queries have no arguments or memory preconditions.
    let (uid, parent) = unsafe { (libc::geteuid(), libc::getppid()) };
    assert!(meta.is_dir() && meta.uid() == uid && meta.mode() & 0o7777 == 0o700);
    assert_eq!(root.canonicalize().unwrap(), root);
    assert_eq!(
        try_load::<u32>(&root.join(PARENT)),
        u32::try_from(parent).ok()
    );
    once(&root.join(format!("{stage}.pid")), &std::process::id());
    match stage {
        "intake" => intake(root),
        "build" => build(root),
        "review" => review(root),
        "finish" => finish(root),
        "idle" => idle::idle(root, NOW + 30_000, false),
        "idle-restart" => idle::idle(root, NOW + 40_000, true),
        _ => panic!("unexpected stage {stage}"),
    }
}

fn intake(root: &Path) {
    directory(&root.join("claims"));
    directory(&root.join("completion"));
    directory(&root.join("model-calls"));
    let (build_registry, review_registry) = enrolled_registries();
    let mut build = BUILD_HOST.create(root, build_registry);
    let review = REVIEW_HOST.create(root, review_registry);
    for agent in ["supervisor", "operator-desk"] {
        BUILD_HOST.control(
            &mut build,
            agent,
            ControlAction::Register {
                desired_revision: 1,
                assignment: None,
            },
            NOW,
        );
    }
    BUILD_HOST.checkpoint(root, &build);
    REVIEW_HOST.checkpoint(root, &review);
    let policy = supervision::policy();
    let authority = supervision::authority(&policy);
    let mut supervisor =
        Supervisor::create(&root.join("supervisor.db"), policy.clone(), NOW).unwrap();
    supervision::route(
        &mut supervisor,
        &policy,
        Event {
            id: PROPOSAL.into(),
            kind: EventKind::Proposal,
            task: "build".into(),
            reference: "deterministic-fixture".into(),
        },
        INITIATOR,
        authority.revocations(),
        NOW,
    );
    assert_eq!(supervisor.pending().unwrap().len(), 1);
}

fn pickup_warm_fixture(
    root: &Path,
    pool: &mut Pool<hosts::Authority>,
    broker: &mut ClaimBroker<'_>,
) -> tixology_agent_pool::Pickup {
    use tixology_agent_environment::{Isolation, pickup_warm};
    use tixology_agent_provider as provider;
    let now = broker.now;
    let policy = provider::Policy {
        project: PROJECT.into(),
        operator: actor(INFRASTRUCTURE),
        generation: 1,
        providers: [(
            "warm".into(),
            provider::Provider {
                kind: provider::Kind::Static,
                definition: [1; 32],
                features: Default::default(),
                capabilities: Default::default(),
                max_concurrency: 2,
                max_cost: 0,
                unit_cost: 0,
            },
        )]
        .into(),
        statics: vec![],
    };
    let mut ledger = provider::Ledger::create(&root.join("placement"), &policy).unwrap();
    ledger
        .configure_placement(
            provider::PlacementLimits {
                min_warm: 0,
                max_warm: 2,
                max_tasks: 10,
                max_age_ms: 60_000,
                max_idle_ms: 20_000,
            },
            now,
        )
        .unwrap();
    let compatibility = provider::EnvironmentCompatibility {
        project: PROJECT.into(),
        trust_domain: "fixture".into(),
        image: [1; 32],
        engine: "codex".into(),
        platform: "linux-x64".into(),
        toolchain: [2; 32],
        policy: [3; 32],
        dependencies: [4; 32],
    };
    let resources = provider::PlacementResources {
        cpu_millis: 2_000,
        memory_mib: 2_048,
        disk_mib: 2_048,
    };
    let env = ledger
        .register_environment(provider::EnvironmentSpec {
            id: "warm-env".into(),
            compatibility: compatibility.clone(),
            slots: 2,
        })
        .unwrap();
    let request = provider::PlacementRequest {
        compatibility,
        mode: provider::EnvironmentUse::Worktree,
        resources,
        assignment: String::new(),
        assignment_generation: [0; 32],
        queued_at_ms: now - 1,
    };
    BUILD_HOST.pickup_using(
        pool,
        broker,
        "build",
        BUILDER,
        IdentityMode::Pooled,
        |pool, ticket, placement, view, broker| {
            assert!(matches!(
                pickup_warm(
                    pool,
                    ticket,
                    placement,
                    view,
                    broker,
                    &ledger,
                    request.clone(),
                    Isolation::Worktree,
                    &[]
                ),
                Err(tixology_agent_pool::Error::Placement)
            ));
            assert!(!root.join("claims/build").exists());
            ledger
                .enroll_placement_environment(
                    &env.id,
                    env.generation,
                    provider::PlacementProfile {
                        host: view.host.into(),
                        mode: request.mode,
                        resources,
                        cost: 0,
                        ready_ms: now,
                        cache_hit: true,
                        expires_at_ms: now + 10_000,
                    },
                    now,
                )
                .unwrap();
            let selected = pickup_warm(
                pool,
                ticket,
                placement,
                view,
                broker,
                &ledger,
                request,
                Isolation::Worktree,
                &[],
            )
            .unwrap();
            assert_eq!(
                load::<String>(&root.join("claims/build")),
                ticket.operation_id()
            );
            assert!(
                matches!(&selected.plan().choice, Some(provider::PlacementChoice::Warm {
                environment, slot: 0, ..
            }) if environment == &env.id)
            );
            let checkpoint = root.join("warm-placement.json");
            once(&checkpoint, selected.placement());
            let recovered = load::<tixology_agent_environment::WarmPlacement>(&checkpoint);
            assert!(recovered.binding() == &selected.pickup.binding);
            assert_eq!(recovered.plan(), selected.plan());
            selected.pickup
        },
    )
}

fn build(root: &Path) {
    let now = NOW + 100;
    let mut ledger = BUILD_HOST.recover(root, now);
    assert_eq!(ledger.epoch(), 2);
    BUILD_HOST.report(&mut ledger, "supervisor", now, ObservedState::Ready);
    let policy = supervision::policy();
    let authority = supervision::authority(&policy);
    let mut supervisor = Supervisor::open(&root.join("supervisor.db"), policy).unwrap();
    let pending = supervisor.pending().unwrap();
    assert_eq!(pending[0].event.id, PROPOSAL);
    assert_eq!(pending[0].publisher, actor(INITIATOR));
    let mut ports = Ports::new(root, now);
    let context = current(&ledger, authority.revocations(), now);
    assert!(matches!(
        supervisor.tick(context, &mut ports).unwrap(),
        Tick::Sleep { .. }
    ));
    assert_eq!(ports.broker_calls, 0);
    supervisor.acknowledge(PROPOSAL, context).unwrap();

    let mut pool = BUILD_HOST.pool(root, now);
    let mut broker = ClaimBroker {
        root,
        now,
        calls: 0,
    };
    let named = BUILD_HOST
        .pickup(
            &mut pool,
            &mut broker,
            "supervise",
            SUPERVISOR,
            IdentityMode::Named("supervisor".into()),
        )
        .binding;
    assert_eq!(named.identity, Identity::Named("supervisor".into()));
    let pickup = pickup_warm_fixture(root, &mut pool, &mut broker);
    let builder = &pickup.binding;
    assert_eq!(builder.identity, Identity::Pooled(builder.slot));
    assert_ne!(builder.slot, named.slot);
    assert_eq!(pool.status(now).unwrap().busy, 2);
    BUILD_HOST.register_claim(&mut ledger, "builder", builder, now);
    BUILD_HOST.checkpoint(root, &ledger);
    once(&root.join("named.json"), &named);
    once(&root.join("builder.json"), builder);
    let mut model = Model::new(root);
    let bytes = model.tick(&pool, Some(&pickup), now).unwrap();
    assert_eq!(model.calls, 1);
    once(
        &root.join("artifact.json"),
        &Artifact::build(builder, bytes),
    );
}

fn review(root: &Path) {
    let now = NOW + 200;
    let builder: Binding = load(&root.join("builder.json"));
    let artifact: Artifact = load(&root.join("artifact.json"));
    artifact.verify(&builder);
    let build_pool = BUILD_HOST.pool(root, now);
    assert_eq!(build_pool.status(now).unwrap().held, 2);
    assert!(build_pool.custody(&builder.work_id).is_some());

    let mut review_ledger = REVIEW_HOST.recover(root, now);
    let mut review_pool = REVIEW_HOST.pool(root, now);
    let mut broker = ClaimBroker {
        root,
        now,
        calls: 0,
    };
    let reviewer = REVIEW_HOST
        .pickup(
            &mut review_pool,
            &mut broker,
            "review",
            REVIEWER,
            IdentityMode::Ephemeral,
        )
        .binding;
    assert_eq!(
        reviewer.identity,
        Identity::Ephemeral(reviewer.work_id.clone())
    );
    assert_ne!(reviewer.host, builder.host);
    assert_ne!(reviewer.exact.signer, builder.exact.signer);
    REVIEW_HOST.register_claim(&mut review_ledger, &reviewer.work_id, &reviewer, now);
    REVIEW_HOST.checkpoint(root, &review_ledger);
    once(&root.join("reviewer.json"), &reviewer);
    directory(&root.join("review-session"));
    once(&root.join("review-session/custody.json"), &reviewer.work_id);
    let review = Service::review(&artifact, &reviewer);
    let self_review = review.sign_review(&artifact, &builder, &reviewer, BUILDER, Verdict::Approve);
    assert_eq!(
        review.verify_review(&artifact, &builder, &reviewer, &self_review, now),
        Err(ReviewError::Workflow(
            tixology_workflow::managed_workflows::WorkflowError::Approval
        ))
    );
    let review_claim = review.claim(root, now);
    let decision = review.sign_review(&artifact, &builder, &reviewer, REVIEWER, Verdict::Approve);
    review
        .verify_review(&artifact, &builder, &reviewer, &decision, now)
        .unwrap();
    let mut forged = decision.clone();
    forged.verdict = Verdict::Reject;
    assert!(matches!(
        review.verify_review(&artifact, &builder, &reviewer, &forged, now),
        Err(ReviewError::Authority(_))
    ));
    let mut wrong_binding = reviewer.clone();
    wrong_binding.admission += 1;
    assert!(matches!(
        review.verify_review(&artifact, &builder, &wrong_binding, &decision, now),
        Err(ReviewError::Authority(_))
    ));
    let mut wrong_artifact = artifact.clone();
    wrong_artifact.digest[0] ^= 1;
    assert!(matches!(
        review.verify_review(&wrong_artifact, &builder, &reviewer, &decision, now),
        Err(ReviewError::Authority(_))
    ));
    let revoked = review.sign_review(&artifact, &builder, &reviewer, REVOKED, Verdict::Approve);
    assert_eq!(
        review.verify_review(&artifact, &builder, &reviewer, &revoked, now),
        Err(ReviewError::Authority(
            tixology_workflow::managed_authority::AuthorityError::Revoked
        ))
    );
    let rejected = review.sign_review(&artifact, &builder, &reviewer, REVIEWER, Verdict::Reject);
    assert_eq!(
        review.verify_review(&artifact, &builder, &reviewer, &rejected, now),
        Err(ReviewError::Binding)
    );
    once(&root.join("review-decision.json"), &decision);
    once(
        &root.join("review-callback.json"),
        &callback(&review_claim, REVIEWER),
    );

    let mut ledger = BUILD_HOST.recover(root, now);
    BUILD_HOST.report(&mut ledger, "supervisor", now, ObservedState::Ready);
    let policy = supervision::policy();
    let authority = supervision::authority(&policy);
    let mut supervisor = Supervisor::open(&root.join("supervisor.db"), policy.clone()).unwrap();
    let event = Event {
        id: FEEDBACK.into(),
        kind: EventKind::ReviewFeedback,
        task: "review".into(),
        reference: hex::encode(artifact.digest),
    };
    supervision::route(
        &mut supervisor,
        &policy,
        event.clone(),
        REVIEWER,
        authority.revocations(),
        now,
    );
    let context = current(&ledger, authority.revocations(), now);
    let operation = supervision::approve(&mut supervisor, &policy, &event, context);
    let mut ports = Ports::new(root, now);
    let Tick::Advanced { action, .. } = supervisor.tick(context, &mut ports).unwrap() else {
        panic!("missing escalation")
    };
    assert_eq!(action.operation, operation);
    assert_eq!(action.phase, Phase::AwaitingReceipt);
    assert_eq!(ports.broker_calls, 1);
    let dispatch: Dispatch = load(&root.join("escalation.json"));
    assert_eq!(dispatch.operation, operation);
    let request = Service::intervention(&dispatch).claim(root, now);
    once(&root.join("operator-challenge.json"), &request);
    BUILD_HOST.checkpoint(root, &ledger);
}

#[derive(Deserialize, Serialize)]
struct Completion {
    artifact: [u8; 32],
    review: [u8; 32],
    intervention: [u8; 32],
    operation: String,
    watermarks: [u64; 2],
}

fn finish(root: &Path) {
    let now = NOW + 500;
    let builder: Binding = load(&root.join("builder.json"));
    let reviewer: Binding = load(&root.join("reviewer.json"));
    let artifact: Artifact = load(&root.join("artifact.json"));
    artifact.verify(&builder);
    let review = Service::review(&artifact, &reviewer);
    let decision: ReviewDecision = load(&root.join("review-decision.json"));
    review
        .verify_review(&artifact, &builder, &reviewer, &decision, now)
        .unwrap();
    let dispatch: Dispatch = load(&root.join("escalation.json"));
    let intervention = Service::intervention(&dispatch);
    let mut review_pool = REVIEW_HOST.pool(root, now);
    assert_eq!(review_pool.status(now).unwrap().held, 1);

    let mut ledger = BUILD_HOST.recover(root, now);
    BUILD_HOST.report(&mut ledger, "supervisor", now, ObservedState::Ready);
    let policy = supervision::policy();
    let authority = supervision::authority(&policy);
    let mut ports = Ports::new(root, now);
    ports.require_operator(&policy, &ledger, &dispatch);
    let challenge: CallbackClaim = load(&root.join("operator-challenge.json"));
    let operator_callback = callback(&challenge, OPERATOR);
    let intervention_message = intervention.accept(root, &challenge, &operator_callback, now);
    let review_callback: Callback = load(&root.join("review-callback.json"));
    let review_message = review.accept(root, &review_callback.claim, &review_callback, now);
    assert_ne!(review_message, intervention_message);
    once(
        &root.join(EVIDENCE),
        &OperatorEvidence {
            message: intervention_message,
            callback: operator_callback,
        },
    );

    let mut supervisor = Supervisor::open(&root.join("supervisor.db"), policy).unwrap();
    let context = current(&ledger, authority.revocations(), now);
    let Tick::Advanced { action, .. } = supervisor.tick(context, &mut ports).unwrap() else {
        panic!("missing intervention result")
    };
    assert_eq!(action.operation, dispatch.operation);
    assert_eq!(
        (action.phase, action.state, action.version),
        (Phase::Finished, Some(CommandState::Succeeded), Some(4))
    );
    assert_eq!(ports.broker_calls, 1);
    supervisor.acknowledge(FEEDBACK, context).unwrap();
    once(
        &root.join("completion/workflow.json"),
        &Completion {
            artifact: artifact.digest,
            review: review_message,
            intervention: intervention_message,
            operation: action.operation,
            watermarks: [
                review.drained(root, review_message),
                intervention.drained(root, intervention_message),
            ],
        },
    );

    let mut review_ledger = REVIEW_HOST.recover(root, now);
    REVIEW_HOST.control(
        &mut review_ledger,
        &reviewer.work_id,
        ControlAction::Retire,
        now,
    );
    REVIEW_HOST.checkpoint(root, &review_ledger);
    fs::remove_file(root.join("review-session/custody.json")).unwrap();
    fs::remove_dir(root.join("review-session")).unwrap();
    REVIEW_HOST.settle(&mut review_pool, &reviewer, now);
    let mut build_pool = BUILD_HOST.pool(root, now);
    BUILD_HOST.settle(&mut build_pool, &builder, now);
    BUILD_HOST.settle(&mut build_pool, &load(&root.join("named.json")), now);
    BUILD_HOST.checkpoint(root, &ledger);
}
