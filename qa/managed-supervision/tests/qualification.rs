#[path = "support/hosts.rs"]
mod hosts;
#[path = "support/local.rs"]
mod local;
#[path = "support/services.rs"]
mod services;
#[path = "support/supervision.rs"]
mod supervision;

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::Command,
};

use serde::{Deserialize, Serialize};
use tixology_agent_host::{ControlAction, DesiredState, ObservedState};
use tixology_agent_pool::{Binding, Identity, IdentityMode};
use tixology_agent_services::{Callback, CallbackClaim};
use tixology_agent_supervisor::{
    CommandState, Dispatch, Event, EventKind, Phase, Supervisor, Tick,
};

use hosts::{BUILD_HOST, ClaimBroker, REVIEW_HOST, enrolled_registries};
use local::*;
use services::{Artifact, Service, callback};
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
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "multi_role_project_survives_the_initiator_and_supervisor_restarts",
        ])
        .env_clear()
        .env(CHILD, stage)
        .current_dir(root)
        .output()
        .unwrap()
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
        "idle" => idle(root, NOW + 30_000, false),
        "idle-restart" => idle(root, NOW + 40_000, true),
        _ => panic!("unexpected stage {stage}"),
    }
}

fn intake(root: &Path) {
    directory(&root.join("claims"));
    directory(&root.join("completion"));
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
    assert_eq!((ports.broker_calls, ports.model_calls), (0, 0));
    supervisor.acknowledge(PROPOSAL, context).unwrap();

    let mut pool = BUILD_HOST.pool(root, now);
    let mut broker = ClaimBroker {
        root,
        now,
        calls: 0,
    };
    let named = BUILD_HOST.pickup(
        &mut pool,
        &mut broker,
        "supervise",
        SUPERVISOR,
        IdentityMode::Named("supervisor".into()),
    );
    assert_eq!(named.identity, Identity::Named("supervisor".into()));
    let builder = BUILD_HOST.pickup(
        &mut pool,
        &mut broker,
        "build",
        BUILDER,
        IdentityMode::Pooled,
    );
    assert_eq!(builder.identity, Identity::Pooled(builder.slot));
    assert_ne!(builder.slot, named.slot);
    assert_eq!(pool.status(now).unwrap().busy, 2);
    BUILD_HOST.register_claim(&mut ledger, "builder", &builder, now);
    BUILD_HOST.checkpoint(root, &ledger);
    once(&root.join("named.json"), &named);
    once(&root.join("builder.json"), &builder);
    once(&root.join("artifact.json"), &Artifact::build(&builder));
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
    let reviewer = REVIEW_HOST.pickup(
        &mut review_pool,
        &mut broker,
        "review",
        REVIEWER,
        IdentityMode::Ephemeral,
    );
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
    let review_claim = review.claim(root, now);
    once(
        &root.join("review-decision.json"),
        &artifact.sign_review(&reviewer),
    );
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
    assert_eq!((ports.broker_calls, ports.model_calls), (1, 0));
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
    artifact.verify_review(&reviewer, &load(&root.join("review-decision.json")));
    let review = Service::review(&artifact, &reviewer);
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
        &root.join("operator-confirmed.json"),
        &supervision::receipt(&dispatch, CommandState::Succeeded, now),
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
    assert_eq!((ports.broker_calls, ports.model_calls), (1, 0));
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

#[derive(Deserialize, Serialize)]
struct Idle {
    ticks: u32,
    broker_calls: u32,
    model_calls: u32,
    epoch: u64,
}

fn idle(root: &Path, now: u64, restarted: bool) {
    let completion: Completion = load(&root.join("completion/workflow.json"));
    let artifact: Artifact = load(&root.join("artifact.json"));
    let reviewer: Binding = load(&root.join("reviewer.json"));
    let dispatch: Dispatch = load(&root.join("escalation.json"));
    assert!(now > dispatch.expires_at && now > reviewer.claim.as_ref().unwrap().expires_ms);
    assert_eq!(completion.artifact, artifact.digest);
    assert_eq!(completion.operation, dispatch.operation);
    let review_pool = REVIEW_HOST.pool(root, now);
    let ephemeral_custody = review_pool.custody(&reviewer.work_id).is_some();
    assert!(!ephemeral_custody);
    assert_eq!(review_pool.available(now).unwrap().slots, REVIEW_HOST.slots);
    assert!(!root.join("review-session").exists());
    let review_ledger = REVIEW_HOST.recover(root, now);
    let retired = review_ledger
        .agent_status(&reviewer.work_id, now)
        .unwrap()
        .unwrap();
    assert_eq!(retired.desired, DesiredState::Retired);
    REVIEW_HOST.checkpoint(root, &review_ledger);

    let policy = supervision::policy();
    let authority = supervision::authority(&policy);
    let mut supervisor = Supervisor::open(&root.join("supervisor.db"), policy.clone()).unwrap();
    let mut ledger = BUILD_HOST.recover(root, now);
    let mut ports = Ports::new(root, now);
    let mut ticks = 0;
    for offset in 0..8 {
        let at = now + offset * policy.reconcile_ms;
        BUILD_HOST.report(&mut ledger, "supervisor", at, ObservedState::Sleeping);
        ports.now = at;
        assert_eq!(
            supervisor
                .tick(current(&ledger, authority.revocations(), at), &mut ports)
                .unwrap(),
            Tick::Sleep {
                until: at + policy.reconcile_ms
            }
        );
        assert!(supervisor.pending().unwrap().is_empty());
        ticks += 1;
    }
    assert_eq!(
        completion.watermarks,
        [
            Service::review(&artifact, &reviewer).drained(root, completion.review),
            Service::intervention(&dispatch).drained(root, completion.intervention)
        ]
    );
    BUILD_HOST.checkpoint(root, &ledger);
    let broker_calls = ports.broker_calls;
    assert_eq!((broker_calls, ports.model_calls), (0, 0));
    let observation = Idle {
        ticks,
        broker_calls,
        model_calls: ports.model_calls,
        epoch: ledger.epoch(),
    };
    if restarted {
        let before: Idle = load(&root.join("idle.json"));
        assert_eq!(observation.epoch, before.epoch + 1);
        let original: String = load(&root.join("escalation-read.json"));
        assert_eq!(original, dispatch.operation);
        once(
            &root.join("qualified.json"),
            &serde_json::json!({
                "pool_claims": fs::read_dir(root.join("claims")).unwrap().count(),
                "escalation_submissions": u8::from(root.join("escalation.json").is_file()),
                "escalation_results": u8::from(root.join("escalation-read.json").is_file()),
                "completion_count": fs::read_dir(root.join("completion")).unwrap().count(),
                "idle_ticks": before.ticks + observation.ticks,
                "idle_broker_calls": before.broker_calls + observation.broker_calls,
                "idle_model_calls": before.model_calls + observation.model_calls,
                "ephemeral_custody": ephemeral_custody,
            }),
        );
    } else {
        once(&root.join("idle.json"), &observation);
    }
}
