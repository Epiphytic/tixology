use super::*;
use tixology_agent_provider::Fence;
use tixology_agent_terraform::*;

pub(super) fn definition() -> Definition {
    Definition {
        provider: "tf".into(),
        workspace: Workspace {
            backend: "fixture".into(),
            name: "matrix".into(),
            lineage: "lineage".into(),
        },
        address: "fixture.resource".into(),
        reviewer: public_key(&key(3)).unwrap(),
        capabilities: ["tf".into()].into(),
        cost: 1,
        max_cost: 1,
        provision_until_ms: 2_000,
    }
}

fn state(definition: &Definition) -> State {
    State {
        workspace: definition.workspace.clone(),
        serial: 1,
        entries: BTreeMap::new(),
    }
}

pub(super) fn review(definition: &Definition, owner: Fence) -> ApprovedPlan {
    let before = state(definition);
    let projection = Projection {
        workspace: before.workspace.clone(),
        prior_serial: before.serial,
        prior_digest: before.digest().unwrap(),
        changes: vec![Change {
            address: definition.address.clone(),
            verb: Verb::Create,
        }],
    };
    let saved_plan = serde_json::to_vec(&projection).unwrap();
    let review = Review {
        projection,
        untouched_digest: before.untouched_digest(&definition.address).unwrap(),
        plan_sha256: Sha256::digest(&saved_plan).into(),
        owner,
        issued_at_ms: NOW,
        expires_at_ms: NOW + 1000,
    };
    let approval = sign_request(&key(3), review.request(&definition.reviewer).unwrap()).unwrap();
    ApprovedPlan {
        review,
        approval,
        saved_plan,
    }
}

pub(super) struct Transport {
    pub applies: u32,
    state: State,
    completion: Option<Completion>,
}
impl Transport {
    pub(super) fn new(definition: &Definition) -> Self {
        Self {
            applies: 0,
            state: state(definition),
            completion: None,
        }
    }
}

pub(super) struct Lock<'a>(&'a mut Transport);
impl Backend for Transport {
    type Lock<'a> = Lock<'a>;
    fn lock(&mut self, workspace: &Workspace, _: Instant) -> Option<Self::Lock<'_>> {
        assert_eq!(workspace, &self.state.workspace);
        Some(Lock(self))
    }
}
impl LockedWorkspace for Lock<'_> {
    fn workspace(&self) -> &Workspace {
        &self.0.state.workspace
    }
    fn state(&mut self, _: Instant) -> Option<State> {
        Some(self.0.state.clone())
    }
    fn inspect_plan(&mut self, plan: &[u8], _: Instant) -> Option<Projection> {
        serde_json::from_slice(plan).ok()
    }
    fn apply(&mut self, request: &Apply<'_>, _: Instant) -> bool {
        self.0.applies += 1;
        self.0.completion = Some(Completion {
            operation: request.operation.into(),
            review_digest: request.review_digest,
            state_digest: self.0.state.digest().unwrap(),
            outcome: Outcome::NoEffect,
        });
        false
    }
    fn completion(&mut self, operation: &str, _: Instant) -> Option<Completion> {
        self.0
            .completion
            .clone()
            .filter(|proof| proof.operation == operation)
    }
    fn drained(&mut self, _: &Entry, _: Instant) -> bool {
        false
    }
}
