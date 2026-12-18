use super::*;

use Effect::{Compensate, Escalate, Retry, ScheduleTimer, StartChild};
use EvidenceKind::*;
use Guard::{IndependentReviewer, Internal};
use Role::{Reviewer, Supervisor, Worker};
use State::*;
use Trigger::{Approved, ChildFailed, ChildSucceeded, Rejected, Signal, Timer};

pub fn demonstration_vectors() -> Result<Vec<ReplayVector>, WorkflowError> {
    let host = host();
    let mut upgrade = host.clone();
    upgrade.name = "upgrade".into();
    upgrade.after_checkpoint = vec![signal(12, Topic::Healthy, Worker, &[Health])];
    let mut new = upgrade.definitions[0].clone();
    new.workflows[0].transitions[1].required = [InfrastructureDiff].into();
    upgrade.definitions.push(new);
    Ok(vec![
        host,
        service(),
        session(),
        deployment(),
        release(),
        infrastructure(),
        upgrade,
    ])
}

fn host() -> ReplayVector {
    vector(
        "host",
        ObjectKind::Host,
        vec![
            transition(
                Pending,
                Signal(Topic::Start),
                Active,
                Guard::Role(Supervisor),
                &[Enrollment],
                Effect::None,
            ),
            transition(
                Active,
                Signal(Topic::Healthy),
                Completed,
                Guard::Role(Worker),
                &[Health],
                Effect::None,
            ),
        ],
        vec![signal(10, Topic::Start, Supervisor, &[Enrollment])],
        vec![
            signal(11, Topic::Healthy, Worker, &[]),
            signal(12, Topic::Healthy, Worker, &[Health]),
        ],
    )
}

fn service() -> ReplayVector {
    vector(
        "service",
        ObjectKind::Service,
        vec![
            transition(
                Pending,
                Signal(Topic::Start),
                Active,
                Guard::Role(Supervisor),
                &[],
                Effect::None,
            ),
            transition(
                Active,
                Signal(Topic::Healthy),
                Completed,
                Guard::Role(Worker),
                &[Health],
                Effect::None,
            ),
            transition(
                Active,
                Signal(Topic::Failed),
                RetryWait,
                Guard::Role(Worker),
                &[],
                ScheduleTimer { delay_ms: 10 },
            ),
            transition(
                RetryWait,
                Timer,
                RetryWait,
                Internal,
                &[],
                Retry {
                    max_attempts: 2,
                    delay_ms: 10,
                    exhausted: Escalated,
                },
            ),
            transition(
                Escalated,
                Signal(Topic::Failed),
                Compensating,
                Guard::Role(Supervisor),
                &[],
                Compensate,
            ),
            transition(
                Compensating,
                Signal(Topic::CompensationFinished),
                Failed,
                Guard::Role(Worker),
                &[CompensationReceipt],
                Effect::None,
            ),
        ],
        vec![
            signal(10, Topic::Start, Supervisor, &[]),
            signal(11, Topic::Failed, Worker, &[]),
        ],
        vec![
            timer(20),
            timer(21),
            timer(31),
            timer(41),
            signal(42, Topic::Failed, Supervisor, &[]),
            signal(
                43,
                Topic::CompensationFinished,
                Worker,
                &[CompensationReceipt],
            ),
        ],
    )
}

fn session() -> ReplayVector {
    vector(
        "session",
        ObjectKind::Session,
        vec![
            transition(
                Pending,
                Signal(Topic::Start),
                Active,
                Guard::Role(Supervisor),
                &[],
                Effect::None,
            ),
            transition(
                Active,
                Signal(Topic::TaskFinished),
                Completed,
                Guard::Role(Worker),
                &[Transcript],
                Effect::None,
            ),
        ],
        vec![signal(10, Topic::Start, Supervisor, &[])],
        vec![signal(11, Topic::TaskFinished, Worker, &[Transcript])],
    )
}

fn deployment() -> ReplayVector {
    let mut parent = vector(
        "deployment",
        ObjectKind::Deployment,
        vec![
            transition(
                Pending,
                Signal(Topic::ChangeReady),
                AwaitingApproval,
                Guard::Role(Supervisor),
                &[DeploymentPlan],
                Effect::None,
            ),
            transition(
                AwaitingApproval,
                Approved,
                WaitingChild,
                IndependentReviewer,
                &[],
                StartChild {
                    workflow: "session".into(),
                },
            ),
            transition(
                AwaitingApproval,
                Rejected,
                Failed,
                IndependentReviewer,
                &[],
                Effect::None,
            ),
            transition(
                WaitingChild,
                ChildSucceeded,
                Completed,
                Internal,
                &[],
                Effect::None,
            ),
            transition(
                WaitingChild,
                ChildFailed,
                Failed,
                Internal,
                &[],
                Effect::None,
            ),
        ],
        vec![
            signal(10, Topic::ChangeReady, Supervisor, &[DeploymentPlan]),
            approval(11, "reviewer"),
            signal(12, Topic::Start, Supervisor, &[]),
        ],
        vec![signal(13, Topic::TaskFinished, Worker, &[Transcript])],
    );
    parent.definitions[0]
        .workflows
        .extend(session().definitions.remove(0).workflows);
    parent
}

fn release() -> ReplayVector {
    vector(
        "release",
        ObjectKind::Release,
        vec![
            transition(
                Pending,
                Signal(Topic::Start),
                AwaitingApproval,
                Guard::Role(Supervisor),
                &[],
                Effect::None,
            ),
            transition(
                AwaitingApproval,
                Approved,
                Active,
                IndependentReviewer,
                &[],
                Effect::None,
            ),
            transition(
                AwaitingApproval,
                Rejected,
                Failed,
                IndependentReviewer,
                &[],
                Effect::None,
            ),
            transition(
                Active,
                Signal(Topic::Healthy),
                Completed,
                Guard::Role(Worker),
                &[ReleaseAttestation],
                Effect::None,
            ),
        ],
        vec![
            signal(10, Topic::Start, Supervisor, &[]),
            approval(11, "supervisor"),
        ],
        vec![
            approval(12, "reviewer"),
            signal(13, Topic::Healthy, Worker, &[ReleaseAttestation]),
        ],
    )
}

fn infrastructure() -> ReplayVector {
    vector(
        "infrastructure",
        ObjectKind::Infrastructure,
        vec![
            transition(
                Pending,
                Signal(Topic::ChangeReady),
                Active,
                Guard::Role(Supervisor),
                &[InfrastructureDiff],
                Effect::None,
            ),
            transition(
                Active,
                Signal(Topic::Failed),
                Escalated,
                Guard::Role(Worker),
                &[],
                Escalate,
            ),
            transition(
                Escalated,
                Signal(Topic::Failed),
                Compensating,
                Guard::Role(Supervisor),
                &[],
                Compensate,
            ),
            transition(
                Compensating,
                Signal(Topic::CompensationFinished),
                Failed,
                Guard::Role(Worker),
                &[CompensationReceipt],
                Effect::None,
            ),
        ],
        vec![
            signal(10, Topic::ChangeReady, Supervisor, &[InfrastructureDiff]),
            signal(11, Topic::Failed, Worker, &[]),
        ],
        vec![
            signal(12, Topic::Failed, Supervisor, &[]),
            signal(
                13,
                Topic::CompensationFinished,
                Worker,
                &[CompensationReceipt],
            ),
        ],
    )
}

fn vector(
    name: &str,
    kind: ObjectKind,
    transitions: Vec<Transition>,
    before_checkpoint: Vec<Input>,
    after_checkpoint: Vec<Input>,
) -> ReplayVector {
    ReplayVector {
        name: name.into(),
        workflow: name.into(),
        initiator: "supervisor".into(),
        started_at: 0,
        definitions: vec![Bundle {
            workflows: vec![Definition {
                name: name.into(),
                kind,
                transitions,
            }],
        }],
        before_checkpoint,
        after_checkpoint,
    }
}

fn transition(
    from: State,
    trigger: Trigger,
    to: State,
    guard: Guard,
    required: &[EvidenceKind],
    effect: Effect,
) -> Transition {
    Transition {
        from,
        trigger,
        to,
        guard,
        required: required.iter().copied().collect(),
        effect,
    }
}

fn signal(at: u64, topic: Topic, role: Role, required: &[EvidenceKind]) -> Input {
    let actor = match role {
        Supervisor => "supervisor",
        Worker => "worker",
        Reviewer => "reviewer",
    };
    Input {
        at,
        event: InputEvent::Signal {
            topic,
            actor: actor.into(),
            role,
        },
        evidence: required.iter().map(|kind| (*kind, [1; 32])).collect(),
    }
}

fn approval(at: u64, actor: &str) -> Input {
    Input {
        at,
        event: InputEvent::Approval {
            accepted: true,
            actor: actor.into(),
            role: Reviewer,
        },
        evidence: Default::default(),
    }
}

fn timer(at: u64) -> Input {
    Input {
        at,
        event: InputEvent::Timer,
        evidence: Default::default(),
    }
}
