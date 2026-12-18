use std::{fs, path::Path};

use serde::{Deserialize, Serialize};
use tixology_agent_host::{DesiredState, ObservedState};
use tixology_agent_pool::Binding;
use tixology_agent_supervisor::{Dispatch, Supervisor, Tick};

use crate::{
    Completion,
    hosts::{BUILD_HOST, REVIEW_HOST},
    local::{load, once},
    model::Model,
    services::{Artifact, Service},
    supervision::{self, Ports, current},
};

#[derive(Deserialize, Serialize)]
struct Idle {
    ticks: u32,
    broker_calls: u32,
    model_calls: u32,
    epoch: u64,
}

pub fn idle(root: &Path, now: u64, restarted: bool) {
    let completion: Completion = load(&root.join("completion/workflow.json"));
    let artifact: Artifact = load(&root.join("artifact.json"));
    let reviewer: Binding = load(&root.join("reviewer.json"));
    let dispatch: Dispatch = load(&root.join("escalation.json"));
    assert!(now > dispatch.expires_at && now > reviewer.claim.as_ref().unwrap().expires_ms);
    assert_eq!(completion.artifact, artifact.digest);
    assert_eq!(completion.operation, dispatch.operation);
    let review_pool = REVIEW_HOST.pool(root, now);
    let build_pool = BUILD_HOST.pool(root, now);
    let pools_drained = [(BUILD_HOST, &build_pool), (REVIEW_HOST, &review_pool)]
        .into_iter()
        .all(|(host, pool)| {
            let status = pool.status(now).unwrap();
            (status.busy, status.held, status.waiting) == (0, 0, 0)
                && status.idle == host.slots
                && pool.available(now).unwrap().slots == host.slots
        });
    assert!(pools_drained);
    for name in ["builder.json", "named.json"] {
        let binding: Binding = load(&root.join(name));
        assert!(build_pool.custody(&binding.work_id).is_none());
    }
    let ephemeral_custody = review_pool.custody(&reviewer.work_id).is_some();
    assert!(!ephemeral_custody);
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
    let mut model = Model::new(root);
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
        assert!(model.tick(&build_pool, None, at).is_none());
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
    assert_eq!((broker_calls, model.calls), (0, 0));
    let observation = Idle {
        ticks,
        broker_calls,
        model_calls: model.calls,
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
                "model_dispatches": fs::read_dir(root.join("model-calls")).unwrap().count(),
                "pools_drained": pools_drained,
                "ephemeral_custody": ephemeral_custody,
            }),
        );
    } else {
        once(&root.join("idle.json"), &observation);
    }
}
