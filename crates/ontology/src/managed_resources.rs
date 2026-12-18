//! Project-scoped managed resource identities and durable RDF statements.

use std::collections::{BTreeSet, HashMap};

use oxrdf::{Graph, Literal, NamedNode, NamedOrBlankNode, Term, Triple, TripleRef, vocab::rdf};

use crate::render::iri_segment;

mod heartbeats;
pub use heartbeats::{HeartbeatError, Heartbeats};

pub const NAMESPACE: &str = "urn:tixology:managed:";
const RESOURCE_PREFIX: &str = "urn:tixology:managed:resource/";

pub fn vocabulary(local_name: &str) -> NamedNode {
    NamedNode::new(format!("{NAMESPACE}{local_name}")).expect("valid vocabulary local name")
}

macro_rules! resource_kinds {
    ($($kind:ident => $path:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
        pub enum ResourceKind { $($kind),+ }
        impl ResourceKind {
            pub const ALL: &'static [Self] = &[$(Self::$kind),+];

            pub fn class(self) -> NamedNode {
                vocabulary(match self { $(Self::$kind => stringify!($kind)),+ })
            }

            fn path(self) -> &'static str {
                match self { $(Self::$kind => $path),+ }
            }
        }
    };
}

resource_kinds! {
    Provider => "provider",
    Host => "host",
    Environment => "environment",
    Service => "service",
    AgentTemplate => "agent-template",
    Agent => "agent",
    Installation => "installation",
    Assignment => "assignment",
    Session => "session",
    Command => "command",
    Release => "release",
    WorkflowExecution => "workflow-execution",
    Run => "run",
    Artifact => "artifact",
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ResourceId {
    iri: NamedNode,
    project: String,
    kind: ResourceKind,
}

impl ResourceId {
    pub fn new(project: &str, kind: ResourceKind, id: &str) -> Result<Self, ResourceError> {
        if project.is_empty() || id.is_empty() {
            return Err(ResourceError::Identity);
        }
        let project = iri_segment(project);
        let iri = NamedNode::new(format!(
            "{RESOURCE_PREFIX}{project}/{}/{}",
            kind.path(),
            iri_segment(id)
        ))
        .map_err(|_| ResourceError::Identity)?;
        Ok(Self { iri, project, kind })
    }

    pub fn iri(&self) -> &NamedNode {
        &self.iri
    }

    pub fn kind(&self) -> ResourceKind {
        self.kind
    }

    fn from_iri(iri: &NamedNode, kind: ResourceKind) -> Result<Self, ResourceError> {
        let path = iri
            .as_str()
            .strip_prefix(RESOURCE_PREFIX)
            .ok_or(ResourceError::Identity)?;
        let (project, tail) = path.split_once('/').ok_or(ResourceError::Identity)?;
        let (type_path, id) = tail.split_once('/').ok_or(ResourceError::Identity)?;
        if type_path != kind.path() || !canonical_segment(project) || !canonical_segment(id) {
            return Err(ResourceError::Identity);
        }
        Ok(Self {
            iri: iri.clone(),
            project: project.to_owned(),
            kind,
        })
    }
}

fn canonical_segment(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }
    let mut bytes = segment.as_bytes().iter().copied();
    let mut decoded = Vec::with_capacity(segment.len());
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let Some(high) = bytes.next().and_then(|b| char::from(b).to_digit(16)) else {
                return false;
            };
            let Some(low) = bytes.next().and_then(|b| char::from(b).to_digit(16)) else {
                return false;
            };
            decoded.push((high * 16 + low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    std::str::from_utf8(&decoded).is_ok_and(|value| iri_segment(value) == segment)
}

macro_rules! relations {
    ($($relation:ident => $name:literal: ($subject:pat, $object:pat)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Relation { $($relation),+ }
        impl Relation {
            pub const ALL: &'static [Self] = &[$(Self::$relation),+];

            pub fn predicate(self) -> NamedNode {
                vocabulary(match self { $(Self::$relation => $name),+ })
            }

            fn accepts(self, subject: ResourceKind, object: ResourceKind) -> bool {
                use ResourceKind::*;
                match (self, subject, object) {
                    $((Self::$relation, $subject, $object) => true),+,
                    _ => false,
                }
            }
        }
    };
}

relations! {
    OwnedBy => "ownedBy": (Agent | Service, Provider),
    ProvidedBy => "providedBy": (Host | AgentTemplate, Provider),
    InEnvironment => "inEnvironment": (Host, Environment),
    Installs => "installs": (Installation, Agent | Service),
    OnHost => "onHost": (Installation, Host),
    UsesTemplate => "usesTemplate": (Agent, AgentTemplate),
    SupervisedBy => "supervisedBy": (Agent | Service, Agent),
    AssignedInstallation => "assignedInstallation": (Assignment, Installation),
    SessionAssignment => "sessionAssignment": (Session, Assignment),
    PreviousSession => "previousSession": (Session, Session),
    CommandSession => "commandSession": (Command, Session),
    RunCommand => "runCommand": (Run, Command),
    RunWorkflow => "runWorkflow": (Run, WorkflowExecution),
    WorkflowRelease => "workflowRelease": (WorkflowExecution, Release),
    ArtifactRun => "artifactRun": (Artifact, Run),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DesiredState {
    Active,
    Retired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservedState {
    Running,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceError {
    Identity,
    Type,
    Duplicate,
    Dangling,
    CrossProject,
    InvalidRelation,
    InvalidState,
    MissingLineage,
    Cycle,
}

#[derive(Default)]
pub struct ResourceGraph(Graph);

impl ResourceGraph {
    pub fn graph(&self) -> &Graph {
        &self.0
    }

    pub fn declare(&mut self, id: &ResourceId) {
        self.0
            .insert(TripleRef::new(id.iri(), rdf::TYPE, &id.kind.class()));
    }

    pub fn link(
        &mut self,
        subject: &ResourceId,
        relation: Relation,
        object: &ResourceId,
    ) -> Result<(), ResourceError> {
        if subject.project != object.project {
            return Err(ResourceError::CrossProject);
        }
        if !relation.accepts(subject.kind, object.kind) {
            return Err(ResourceError::InvalidRelation);
        }
        let predicate = relation.predicate();
        if let Some(existing) = self
            .0
            .object_for_subject_predicate(subject.iri(), &predicate)
        {
            return if existing == object.iri().as_ref().into() {
                Ok(())
            } else {
                Err(ResourceError::Duplicate)
            };
        }
        if matches!(relation, Relation::PreviousSession | Relation::SupervisedBy) {
            let mut current = object.iri().as_ref();
            loop {
                if current == subject.iri().as_ref() {
                    return Err(ResourceError::Cycle);
                }
                match self.0.object_for_subject_predicate(current, &predicate) {
                    Some(oxrdf::TermRef::NamedNode(next)) => current = next,
                    _ => break,
                }
            }
        }
        self.declare(subject);
        self.declare(object);
        self.0
            .insert(TripleRef::new(subject.iri(), &predicate, object.iri()));
        Ok(())
    }

    pub fn set_desired(
        &mut self,
        id: &ResourceId,
        state: DesiredState,
    ) -> Result<(), ResourceError> {
        self.set_state(
            id,
            "desiredState",
            match state {
                DesiredState::Active => "active",
                DesiredState::Retired => "retired",
            },
        )
    }

    pub fn set_observed(
        &mut self,
        id: &ResourceId,
        state: ObservedState,
    ) -> Result<(), ResourceError> {
        self.set_state(
            id,
            "observedState",
            match state {
                ObservedState::Running => "running",
                ObservedState::Stopped => "stopped",
            },
        )
    }

    fn set_state(
        &mut self,
        id: &ResourceId,
        property: &str,
        state: &str,
    ) -> Result<(), ResourceError> {
        if id.kind != ResourceKind::Installation {
            return Err(ResourceError::InvalidState);
        }
        let predicate = vocabulary(property);
        if let Some(previous) = self.0.object_for_subject_predicate(id.iri(), &predicate) {
            let previous = previous.into_owned();
            self.0
                .remove(TripleRef::new(id.iri(), &predicate, &previous));
        }
        self.declare(id);
        self.0
            .insert(TripleRef::new(id.iri(), &predicate, &Literal::from(state)));
        Ok(())
    }

    /// Read the managed graph as a closed vocabulary. Accept triples before set
    /// conversion so repeated assertions in the input are detected.
    pub fn from_triples(triples: impl IntoIterator<Item = Triple>) -> Result<Self, ResourceError> {
        let mut declared = HashMap::new();
        let mut pending = Graph::new();
        for triple in triples {
            if triple.predicate == rdf::TYPE {
                let subject = named_subject(&triple.subject)?;
                let kind = ResourceKind::ALL.iter().copied()
                    .find(|kind| matches!(&triple.object, Term::NamedNode(node) if *node == kind.class()))
                    .ok_or(ResourceError::Type)?;
                let id = ResourceId::from_iri(subject, kind)?;
                if declared.insert(subject.clone(), id).is_some() {
                    return Err(ResourceError::Duplicate);
                }
            } else if !pending.insert(&triple) {
                return Err(ResourceError::Duplicate);
            }
        }

        let mut graph = Self::default();
        for id in declared.values() {
            graph.declare(id);
        }
        for triple in pending.iter().map(|triple| triple.into_owned()) {
            let subject = declared
                .get(named_subject(&triple.subject)?)
                .ok_or(ResourceError::Dangling)?;
            if let Some(relation) = Relation::ALL
                .iter()
                .copied()
                .find(|relation| relation.predicate() == triple.predicate)
            {
                let Term::NamedNode(object) = triple.object else {
                    return Err(ResourceError::InvalidRelation);
                };
                let object = declared.get(&object).ok_or(ResourceError::Dangling)?;
                graph.link(subject, relation, object)?;
            } else {
                graph.read_state(subject, &triple)?;
            }
        }
        graph.validate_lineage()?;
        Ok(graph)
    }

    fn read_state(&mut self, subject: &ResourceId, triple: &Triple) -> Result<(), ResourceError> {
        if self
            .0
            .object_for_subject_predicate(subject.iri(), &triple.predicate)
            .is_some()
        {
            return Err(ResourceError::Duplicate);
        }
        let (property, accepted) = match triple.predicate.as_str().strip_prefix(NAMESPACE) {
            Some("desiredState") => ("desiredState", ["active", "retired"]),
            Some("observedState") => ("observedState", ["running", "stopped"]),
            _ => return Err(ResourceError::InvalidRelation),
        };
        let value = accepted.into_iter()
            .find(|value| matches!(&triple.object, Term::Literal(literal) if *literal == Literal::from(*value)))
            .ok_or(ResourceError::InvalidState)?;
        self.set_state(subject, property, value)
    }

    /// Check that every artifact reaches a session through a run and command.
    pub fn validate_lineage(&self) -> Result<(), ResourceError> {
        for artifact in self
            .0
            .subjects_for_predicate_object(rdf::TYPE, &ResourceKind::Artifact.class())
        {
            let mut source = match artifact {
                oxrdf::NamedOrBlankNodeRef::NamedNode(node) => node.into_owned(),
                _ => return Err(ResourceError::MissingLineage),
            };
            for relation in [
                Relation::ArtifactRun,
                Relation::RunCommand,
                Relation::CommandSession,
            ] {
                let Some(oxrdf::TermRef::NamedNode(target)) = self
                    .0
                    .object_for_subject_predicate(&source, &relation.predicate())
                else {
                    return Err(ResourceError::MissingLineage);
                };
                source = target.into_owned();
            }
        }
        Ok(())
    }
}

fn named_subject(subject: &NamedOrBlankNode) -> Result<&NamedNode, ResourceError> {
    match subject {
        NamedOrBlankNode::NamedNode(node) => Ok(node),
        _ => Err(ResourceError::Identity),
    }
}

/// Return artifacts of runs from commands in this exact session.
pub fn artifacts_for_session(graph: &Graph, session: &ResourceId) -> BTreeSet<NamedNode> {
    if session.kind != ResourceKind::Session {
        return BTreeSet::new();
    }
    let mut frontier = BTreeSet::from([session.iri.clone()]);
    for relation in [
        Relation::CommandSession,
        Relation::RunCommand,
        Relation::ArtifactRun,
    ] {
        let predicate = relation.predicate();
        frontier = frontier
            .iter()
            .flat_map(|object| {
                graph
                    .subjects_for_predicate_object(&predicate, object)
                    .filter_map(|subject| match subject {
                        oxrdf::NamedOrBlankNodeRef::NamedNode(node) => Some(node.into_owned()),
                        _ => None,
                    })
            })
            .collect();
    }
    frontier
}
