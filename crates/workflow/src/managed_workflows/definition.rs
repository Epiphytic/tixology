use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::WorkflowError;

pub const MAX_BUNDLES: usize = 16;
pub const MAX_WORKFLOWS: usize = 24;
pub const MAX_TRANSITIONS: usize = 48;
pub const MAX_CHILD_DEPTH: usize = 8;
pub const MAX_RETRIES: u8 = 8;
pub const MAX_DELAY_MS: u64 = 86_400_000;

pub type DefinitionPin = [u8; 32];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Host,
    Service,
    Session,
    Deployment,
    Release,
    Infrastructure,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pending,
    Active,
    AwaitingApproval,
    WaitingChild,
    RetryWait,
    Escalated,
    Compensating,
    Completed,
    Failed,
}

impl State {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    Start,
    Healthy,
    TaskFinished,
    ChangeReady,
    Failed,
    CompensationFinished,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Signal(Topic),
    Timer,
    Approved,
    Rejected,
    ChildSucceeded,
    ChildFailed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Supervisor,
    Worker,
    Reviewer,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Enrollment,
    Health,
    Transcript,
    DeploymentPlan,
    ReleaseAttestation,
    InfrastructureDiff,
    CompensationReceipt,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Guard {
    Role(Role),
    IndependentReviewer,
    Internal,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Effect {
    None,
    ScheduleTimer {
        delay_ms: u64,
    },
    Retry {
        max_attempts: u8,
        delay_ms: u64,
        exhausted: State,
    },
    Escalate,
    Compensate,
    StartChild {
        workflow: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub from: State,
    pub trigger: Trigger,
    pub to: State,
    pub guard: Guard,
    pub required: BTreeSet<EvidenceKind>,
    pub effect: Effect,
}

impl Transition {
    fn successor(&self) -> State {
        match self.effect {
            Effect::Retry { exhausted, .. } => exhausted,
            _ => self.to,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub name: String,
    pub kind: ObjectKind,
    pub transitions: Vec<Transition>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub workflows: Vec<Definition>,
}

#[derive(Default)]
pub struct Catalog {
    bundles: BTreeMap<DefinitionPin, Bundle>,
}

impl Catalog {
    pub fn register(&mut self, bundle: Bundle) -> Result<DefinitionPin, WorkflowError> {
        validate(&bundle)?;
        let canonical = serde_json::to_vec(&bundle).map_err(|_| WorkflowError::Definition)?;
        let mut hash = Sha256::new();
        hash.update(b"tixology:managed:workflow-bundle:v1\0");
        hash.update(canonical);
        let pin = hash.finalize().into();
        if !self.bundles.contains_key(&pin) && self.bundles.len() >= MAX_BUNDLES {
            return Err(WorkflowError::Limit);
        }
        self.bundles.insert(pin, bundle);
        Ok(pin)
    }

    pub(super) fn get(
        &self,
        pin: &DefinitionPin,
        name: &str,
    ) -> Result<&Definition, WorkflowError> {
        self.bundles
            .get(pin)
            .and_then(|bundle| {
                bundle
                    .workflows
                    .iter()
                    .find(|definition| definition.name == name)
            })
            .ok_or(WorkflowError::Pin)
    }
}

fn validate(bundle: &Bundle) -> Result<(), WorkflowError> {
    if !(1..=MAX_WORKFLOWS).contains(&bundle.workflows.len()) {
        return Err(WorkflowError::Limit);
    }
    let mut definitions = BTreeMap::new();
    for definition in &bundle.workflows {
        if !valid_id(&definition.name)
            || definitions
                .insert(definition.name.as_str(), definition)
                .is_some()
        {
            return Err(WorkflowError::Definition);
        }
        validate_definition(definition)?;
    }

    let mut memo = BTreeMap::new();
    for name in definitions.keys() {
        child_depth(name, &definitions, &mut BTreeSet::new(), &mut memo)?;
    }
    Ok(())
}

fn validate_definition(definition: &Definition) -> Result<(), WorkflowError> {
    if !(1..=MAX_TRANSITIONS).contains(&definition.transitions.len()) {
        return Err(WorkflowError::Limit);
    }
    let mut keys = BTreeSet::new();
    for transition in &definition.transitions {
        if !keys.insert((transition.from, transition.trigger)) || !valid_transition(transition) {
            return Err(WorkflowError::Definition);
        }
    }
    let mut visited = BTreeSet::new();
    visit_state(
        State::Pending,
        definition,
        &mut BTreeSet::new(),
        &mut visited,
    )?;
    if definition
        .transitions
        .iter()
        .any(|transition| !visited.contains(&transition.from))
    {
        return Err(WorkflowError::Definition);
    }
    for transition in &definition.transitions {
        if matches!(transition.effect, Effect::StartChild { .. })
            && (!keys.contains(&(State::WaitingChild, Trigger::ChildSucceeded))
                || !keys.contains(&(State::WaitingChild, Trigger::ChildFailed)))
        {
            return Err(WorkflowError::Definition);
        }
        if transition.to == State::AwaitingApproval
            && (!keys.contains(&(State::AwaitingApproval, Trigger::Approved))
                || !keys.contains(&(State::AwaitingApproval, Trigger::Rejected)))
        {
            return Err(WorkflowError::Definition);
        }
        if matches!(transition.effect, Effect::ScheduleTimer { .. })
            && !keys.contains(&(transition.to, Trigger::Timer))
        {
            return Err(WorkflowError::Definition);
        }
        if transition.trigger == Trigger::Timer && !timer_reachable(definition, transition.from) {
            return Err(WorkflowError::Definition);
        }
    }
    Ok(())
}

fn timer_reachable(definition: &Definition, state: State) -> bool {
    // A retry's self-edge always rearms the timer. Its exhaustion edge
    // instead enters the escalation state without a deadline.
    let mut incoming = definition
        .transitions
        .iter()
        .filter(|edge| edge.successor() == state)
        .peekable();
    state != State::Pending
        && incoming.peek().is_some()
        && incoming.all(|edge| matches!(edge.effect, Effect::ScheduleTimer { .. }))
}

fn valid_transition(t: &Transition) -> bool {
    if t.from.terminal() {
        return false;
    }
    let trigger_valid = match t.trigger {
        Trigger::Signal(_) => {
            matches!(t.guard, Guard::Role(Role::Worker | Role::Supervisor))
                && !matches!(t.from, State::WaitingChild)
        }
        Trigger::Approved | Trigger::Rejected => {
            t.from == State::AwaitingApproval && t.guard == Guard::IndependentReviewer
        }
        Trigger::ChildSucceeded | Trigger::ChildFailed => {
            t.from == State::WaitingChild && t.guard == Guard::Internal && t.required.is_empty()
        }
        Trigger::Timer => {
            t.guard == Guard::Internal
                && t.required.is_empty()
                && !matches!(t.from, State::WaitingChild | State::AwaitingApproval)
        }
    };
    if !trigger_valid
        || (t.from == State::AwaitingApproval && matches!(t.trigger, Trigger::Signal(_)))
    {
        return false;
    }
    match &t.effect {
        Effect::StartChild { workflow } => t.to == State::WaitingChild && valid_id(workflow),
        Effect::Retry {
            max_attempts,
            delay_ms,
            exhausted,
        } => {
            t.from == State::RetryWait
                && t.from == t.to
                && t.trigger == Trigger::Timer
                && (1..=MAX_RETRIES).contains(max_attempts)
                && valid_delay(*delay_ms)
                && *exhausted == State::Escalated
        }
        Effect::ScheduleTimer { delay_ms } => {
            valid_delay(*delay_ms)
                && !matches!(
                    t.to,
                    State::WaitingChild
                        | State::AwaitingApproval
                        | State::Escalated
                        | State::Compensating
                )
                && !t.to.terminal()
        }
        Effect::Escalate => t.to == State::Escalated,
        Effect::Compensate => t.to == State::Compensating,
        Effect::None => !matches!(
            t.to,
            State::WaitingChild | State::Compensating | State::RetryWait | State::Escalated
        ),
    }
}

fn valid_delay(delay_ms: u64) -> bool {
    (1..=MAX_DELAY_MS).contains(&delay_ms)
}

fn visit_state(
    state: State,
    definition: &Definition,
    visiting: &mut BTreeSet<State>,
    visited: &mut BTreeSet<State>,
) -> Result<(), WorkflowError> {
    if visited.contains(&state) {
        return Ok(());
    }
    if !visiting.insert(state) {
        return Err(WorkflowError::Cycle);
    }
    let mut edges = definition
        .transitions
        .iter()
        .filter(|edge| edge.from == state)
        .peekable();
    if edges.peek().is_none() && !state.terminal() {
        return Err(WorkflowError::Definition);
    }
    for edge in edges {
        visit_state(edge.successor(), definition, visiting, visited)?;
    }
    visiting.remove(&state);
    visited.insert(state);
    Ok(())
}

fn child_depth<'a>(
    name: &'a str,
    definitions: &BTreeMap<&'a str, &'a Definition>,
    visiting: &mut BTreeSet<&'a str>,
    memo: &mut BTreeMap<&'a str, usize>,
) -> Result<usize, WorkflowError> {
    if let Some(depth) = memo.get(name) {
        return Ok(*depth);
    }
    if !visiting.insert(name) {
        return Err(WorkflowError::Cycle);
    }
    let definition = definitions.get(name).ok_or(WorkflowError::Definition)?;
    let mut depth = 1;
    for transition in &definition.transitions {
        if let Effect::StartChild { workflow } = &transition.effect {
            depth = depth.max(1 + child_depth(workflow, definitions, visiting, memo)?);
        }
    }
    if depth > MAX_CHILD_DEPTH {
        return Err(WorkflowError::Limit);
    }
    visiting.remove(name);
    memo.insert(name, depth);
    Ok(depth)
}

pub(super) fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}
