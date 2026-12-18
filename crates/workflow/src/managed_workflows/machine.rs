use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::*;

pub const MAX_PARTICIPANTS: usize = 32;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InputEvent {
    Signal {
        topic: Topic,
        actor: String,
        role: Role,
    },
    Approval {
        accepted: bool,
        actor: String,
        role: Role,
    },
    Timer,
}

impl InputEvent {
    fn trigger(&self) -> Trigger {
        match self {
            Self::Signal { topic, .. } => Trigger::Signal(*topic),
            Self::Approval { accepted: true, .. } => Trigger::Approved,
            Self::Approval {
                accepted: false, ..
            } => Trigger::Rejected,
            Self::Timer => Trigger::Timer,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    /// Monotonic Unix milliseconds per instance.
    pub at: u64,
    pub event: InputEvent,
    pub evidence: BTreeMap<EvidenceKind, [u8; 32]>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Scheduled { due_at: u64 },
    Retry { attempt: u8 },
    Escalate,
    Compensate,
    StartChild { workflow: String },
    FinishChild { workflow: String, state: State },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    workflow: String,
    state: State,
    attempts: u8,
    deadline: Option<u64>,
}

impl Frame {
    fn start(workflow: String) -> Self {
        Self {
            workflow,
            state: State::Pending,
            attempts: 0,
            deadline: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pin: DefinitionPin,
    at: u64,
    participants: BTreeSet<String>,
    reviewers: BTreeSet<String>,
    frames: Vec<Frame>,
}

pub struct Instance(Snapshot);

impl Instance {
    pub fn start(
        catalog: &Catalog,
        pin: DefinitionPin,
        workflow: &str,
        initiator: &str,
        at: u64,
    ) -> Result<Self, WorkflowError> {
        catalog.get(&pin, workflow)?;
        if !valid_id(initiator) {
            return Err(WorkflowError::Input);
        }
        Ok(Self(Snapshot {
            pin,
            at,
            participants: BTreeSet::from([initiator.into()]),
            reviewers: BTreeSet::new(),
            frames: vec![Frame::start(workflow.into())],
        }))
    }

    /// Restore a trusted snapshot, with its exact pinned bundle still loaded.
    pub fn restore(catalog: &Catalog, snapshot: Snapshot) -> Result<Self, WorkflowError> {
        if !(1..=MAX_CHILD_DEPTH).contains(&snapshot.frames.len())
            || snapshot.participants.is_empty()
            || snapshot.participants.len() + snapshot.reviewers.len() > MAX_PARTICIPANTS
            || !snapshot.participants.is_disjoint(&snapshot.reviewers)
            || !snapshot
                .participants
                .iter()
                .chain(&snapshot.reviewers)
                .all(|id| valid_id(id))
        {
            return Err(WorkflowError::Checkpoint);
        }
        for (index, frame) in snapshot.frames.iter().enumerate() {
            let definition = catalog.get(&snapshot.pin, &frame.workflow)?;
            if !valid_frame(frame, definition, snapshot.at) {
                return Err(WorkflowError::Checkpoint);
            }
            match snapshot.frames.get(index + 1) {
                Some(child) if frame.state == State::WaitingChild
                    && definition.transitions.iter().any(|transition| {
                        matches!(&transition.effect, Effect::StartChild { workflow } if workflow == &child.workflow)
                    }) => {}
                None if frame.state != State::WaitingChild => {}
                _ => return Err(WorkflowError::Checkpoint),
            }
        }
        Ok(Self(snapshot))
    }

    pub fn snapshot(&self) -> Snapshot {
        self.0.clone()
    }

    pub fn pin(&self) -> DefinitionPin {
        self.0.pin
    }

    pub fn state(&self) -> State {
        self.active().state
    }

    pub fn workflow(&self) -> &str {
        &self.active().workflow
    }

    pub fn subscriptions(&self, catalog: &Catalog) -> Result<BTreeSet<Topic>, WorkflowError> {
        Ok(catalog
            .get(&self.0.pin, self.workflow())?
            .transitions
            .iter()
            .filter(|edge| edge.from == self.state())
            .filter_map(|edge| match edge.trigger {
                Trigger::Signal(topic) => Some(topic),
                _ => None,
            })
            .collect())
    }

    pub fn deadline(&self) -> Option<u64> {
        self.active().deadline
    }

    /// Atomically evaluate one explicit input, including any immediate child
    /// completions it triggers. Rejected inputs do not change the snapshot.
    pub fn advance(
        &mut self,
        catalog: &Catalog,
        input: &Input,
    ) -> Result<Vec<Action>, WorkflowError> {
        if input.at < self.0.at {
            return Err(WorkflowError::Clock);
        }
        let mut proposed = Self(self.0.clone());
        let mut actions = Vec::new();
        let trigger = input.event.trigger();
        let edge = proposed.transition(catalog, trigger)?;
        proposed.check_input(edge, input)?;
        proposed.0.at = input.at;
        proposed.apply(edge, &mut actions)?;
        while proposed.0.frames.len() > 1 && proposed.state().terminal() {
            let child = proposed.0.frames.pop().ok_or(WorkflowError::Checkpoint)?;
            let result = if child.state == State::Completed {
                Trigger::ChildSucceeded
            } else {
                Trigger::ChildFailed
            };
            actions.push(Action::FinishChild {
                workflow: child.workflow,
                state: child.state,
            });
            let followup = proposed.transition(catalog, result)?;
            proposed.apply(followup, &mut actions)?;
        }
        *self = proposed;
        Ok(actions)
    }

    fn transition<'a>(
        &self,
        catalog: &'a Catalog,
        trigger: Trigger,
    ) -> Result<&'a Transition, WorkflowError> {
        catalog
            .get(&self.0.pin, self.workflow())?
            .transitions
            .iter()
            .find(|edge| edge.from == self.state() && edge.trigger == trigger)
            .ok_or(WorkflowError::Transition)
    }

    fn check_input(&mut self, edge: &Transition, input: &Input) -> Result<(), WorkflowError> {
        match &input.event {
            InputEvent::Signal { actor, role, .. } => {
                if edge.guard != Guard::Role(*role) || self.0.reviewers.contains(actor) {
                    return Err(WorkflowError::Role);
                }
                if !valid_id(actor) {
                    return Err(WorkflowError::Input);
                }
                self.0.participants.insert(actor.clone());
            }
            InputEvent::Approval { actor, role, .. } => {
                if *role != Role::Reviewer
                    || edge.guard != Guard::IndependentReviewer
                    || !valid_id(actor)
                    || self.0.participants.contains(actor)
                {
                    return Err(WorkflowError::Approval);
                }
                self.0.reviewers.insert(actor.clone());
            }
            InputEvent::Timer => {
                let due_at = self.deadline().ok_or(WorkflowError::Transition)?;
                if input.at < due_at {
                    return Err(WorkflowError::TooEarly);
                }
            }
        }
        if self.0.participants.len() + self.0.reviewers.len() > MAX_PARTICIPANTS {
            return Err(WorkflowError::Limit);
        }
        if edge.required.iter().any(|kind| {
            input
                .evidence
                .get(kind)
                .is_none_or(|digest| *digest == [0; 32])
        }) {
            return Err(WorkflowError::Evidence);
        }
        Ok(())
    }

    fn apply(&mut self, edge: &Transition, actions: &mut Vec<Action>) -> Result<(), WorkflowError> {
        let at = self.0.at;
        let frame = self.0.frames.last_mut().ok_or(WorkflowError::Checkpoint)?;
        frame.state = edge.to;
        frame.deadline = None;
        if frame.state != State::RetryWait {
            frame.attempts = 0;
        }
        match &edge.effect {
            Effect::None => {}
            Effect::ScheduleTimer { delay_ms } => schedule(frame, at, *delay_ms, actions)?,
            Effect::Retry {
                max_attempts,
                delay_ms,
                exhausted,
            } => {
                if frame.attempts >= *max_attempts {
                    frame.state = *exhausted;
                    frame.attempts = 0;
                    actions.push(Action::Escalate);
                } else {
                    frame.attempts += 1;
                    actions.push(Action::Retry {
                        attempt: frame.attempts,
                    });
                    schedule(frame, at, *delay_ms, actions)?;
                }
            }
            Effect::Escalate => actions.push(Action::Escalate),
            Effect::Compensate => actions.push(Action::Compensate),
            Effect::StartChild { workflow } => {
                actions.push(Action::StartChild {
                    workflow: workflow.clone(),
                });
                self.0.frames.push(Frame::start(workflow.clone()));
            }
        }
        Ok(())
    }

    fn active(&self) -> &Frame {
        self.0
            .frames
            .last()
            .expect("every instance has a root frame")
    }
}

fn valid_frame(frame: &Frame, definition: &Definition, at: u64) -> bool {
    let known_state = definition.transitions.iter().any(|edge| {
        edge.from == frame.state
            || edge.to == frame.state
            || matches!(edge.effect, Effect::Retry { exhausted, .. } if exhausted == frame.state)
    });
    let retry_limit = definition
        .transitions
        .iter()
        .find_map(|edge| match edge.effect {
            Effect::Retry { max_attempts, .. } if edge.from == frame.state => Some(max_attempts),
            _ => None,
        })
        .unwrap_or(0);
    let has_timer = definition
        .transitions
        .iter()
        .any(|edge| edge.from == frame.state && edge.trigger == Trigger::Timer);
    let deadline_valid = match frame.deadline {
        Some(due) => has_timer && due > at && due - at <= MAX_DELAY_MS,
        None => !has_timer,
    };
    known_state && frame.attempts <= retry_limit && deadline_valid
}

fn schedule(
    frame: &mut Frame,
    at: u64,
    delay: u64,
    actions: &mut Vec<Action>,
) -> Result<(), WorkflowError> {
    let due_at = at.checked_add(delay).ok_or(WorkflowError::Clock)?;
    frame.deadline = Some(due_at);
    actions.push(Action::Scheduled { due_at });
    Ok(())
}
