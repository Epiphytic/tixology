use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

const MAX_NODES: usize = 128;
const MAX_EDGES: usize = 256;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Snapshot {
    version: u8,
    ticket: String,
    pub observed_at_ms: u64,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Node {
    id: String,
    kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    desired: Option<State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed: Option<State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hold_reason: Option<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity: Option<Capacity>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Ticket,
    Assignment,
    Session,
    Command,
    Artifact,
    Reviewer,
    Host,
    Agent,
    Service,
    Template,
    WorkflowStep,
    Approval,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Pending,
    Starting,
    Ready,
    Active,
    Running,
    Working,
    Waiting,
    Draining,
    Sleeping,
    Held,
    Stalled,
    Succeeded,
    Completed,
    Failed,
    Cancelled,
    Retired,
    Approved,
    Rejected,
    Uncertain,
    Maintenance,
    Unknown,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    Capacity,
    Approval,
    Lease,
    StaleHeartbeat,
    TimedOut,
    Dependency,
    UncertainEffect,
    Revoked,
    OperatorHold,
    PendingApproval,
    BlockedDependency,
    Policy,
    Reconciliation,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Capacity {
    used: u16,
    total: u16,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Edge {
    from: String,
    to: String,
    kind: Link,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Link {
    Assigned,
    Session,
    Command,
    Artifact,
    Review,
    Hosts,
    Runs,
    UsesTemplate,
    WorkflowStep,
    Approval,
    DependsOn,
}

impl Link {
    fn endpoints(self, from: Kind, to: Kind) -> bool {
        use Kind::*;
        match self {
            Self::Assigned => matches!((from, to), (Ticket, Assignment)),
            Self::Session => matches!((from, to), (Assignment, Session)),
            Self::Command => matches!((from, to), (Session, Command)),
            Self::Artifact => matches!((from, to), (Command, Artifact)),
            Self::Review => matches!((from, to), (Artifact | Approval | Ticket, Reviewer)),
            Self::Hosts => matches!((from, to), (Host, Agent | Session | Service)),
            Self::Runs => matches!(
                (from, to),
                (Agent | Service, Session | Command | WorkflowStep)
            ),
            Self::UsesTemplate => matches!((from, to), (Agent | Service, Template)),
            Self::WorkflowStep => matches!((from, to), (Ticket | Assignment, WorkflowStep)),
            Self::Approval => matches!((from, to), (WorkflowStep | Command, Approval)),
            Self::DependsOn => matches!((from, to), (WorkflowStep, WorkflowStep)),
        }
    }
}

impl Snapshot {
    pub(super) fn valid(&self, ticket: &str) -> bool {
        if self.version != 1
            || self.ticket != ticket
            || self.observed_at_ms == 0
            || self.nodes.len() > MAX_NODES
            || self.edges.len() > MAX_EDGES
        {
            return false;
        }
        let mut kinds = BTreeMap::new();
        for node in &self.nodes {
            if !public_id(&node.id)
                || kinds.insert(node.id.as_str(), node.kind).is_some()
                || (node.kind == Kind::Ticket && node.id != ticket)
                || (matches!(node.observed, Some(State::Held | State::Stalled))
                    && node.hold_reason.is_none())
                || node.capacity.as_ref().is_some_and(|cap| {
                    node.kind != Kind::Host || cap.total > 1024 || cap.used > cap.total
                })
            {
                return false;
            }
        }
        if kinds.get(ticket) != Some(&Kind::Ticket) {
            return false;
        }
        let mut adjacency = BTreeMap::<&str, Vec<&str>>::new();
        let mut unique = BTreeSet::new();
        for edge in &self.edges {
            let from = edge.from.as_str();
            let to = edge.to.as_str();
            let (Some(&from_kind), Some(&to_kind)) = (kinds.get(from), kinds.get(to)) else {
                return false;
            };
            if from == to
                || !edge.kind.endpoints(from_kind, to_kind)
                || !unique.insert((from, to, edge.kind))
            {
                return false;
            }
            adjacency.entry(from).or_default().push(to);
            adjacency.entry(to).or_default().push(from);
        }
        let mut seen = BTreeSet::new();
        let mut pending = vec![ticket];
        while let Some(id) = pending.pop() {
            if seen.insert(id)
                && let Some(neighbors) = adjacency.get(id)
            {
                pending.extend(neighbors);
            }
        }
        seen.len() == self.nodes.len()
    }
}

fn public_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}
