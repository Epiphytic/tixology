use std::{
    collections::{BTreeSet, HashSet},
    time::Instant,
};

use oxrdf::{Literal, Triple, TripleRef, vocab::rdf, vocab::rdfs};
use oxrdfio::{RdfFormat, RdfParser, RdfSerializer};
use tixology_ontology::managed_resources::{
    DesiredState, HeartbeatError, Heartbeats, ObservedState, Relation, ResourceGraph, ResourceId,
    ResourceKind, artifacts_for_session, vocabulary,
};

#[path = "managed_resources/credential_audit.rs"]
mod credential_audit;

use Relation::*;
use ResourceKind::*;

fn resource(kind: ResourceKind, id: &str) -> ResourceId {
    ResourceId::new("fleet", kind, id).unwrap()
}

fn export_fixture(fleet: &ResourceGraph) -> Vec<u8> {
    let mut writer = RdfSerializer::from_format(RdfFormat::NTriples).for_writer(Vec::new());
    for triple in fleet.graph() {
        writer.serialize_triple(triple).unwrap();
    }
    writer.finish().unwrap()
}

#[test]
fn resource_identity_is_canonical_and_scoped() {
    let id = ResourceId::new("project/x", AgentTemplate, "a%/é").unwrap();
    assert_eq!(
        id.iri().as_str(),
        "urn:tixology:managed:resource/project%2Fx/agent-template/a%25%2F%C3%A9"
    );
    assert_ne!(
        id.iri(),
        ResourceId::new("project/x", Agent, "a%/é").unwrap().iri()
    );
    assert_ne!(
        id.iri(),
        ResourceId::new("project%2Fx", AgentTemplate, "a%/é")
            .unwrap()
            .iri()
    );
    assert!(ResourceId::new("", Agent, "a").is_err());
    assert!(ResourceId::new("p", Agent, "").is_err());
}

#[test]
fn fleet_round_trip_preserves_lineage_across_restart_and_retirement() {
    let provider = resource(Provider, "provider");
    let environment = resource(Environment, "production");
    let host_a = resource(Host, "host-a");
    let host_b = resource(Host, "host-b");
    let supervisor = resource(Agent, "supervisor");
    let service = resource(Service, "build-cache");
    let template = resource(AgentTemplate, "builder");
    let agent_a = resource(Agent, "builder-a");
    let agent_b = resource(Agent, "builder-b");
    let supervisor_install = resource(Installation, "supervisor");
    let service_install = resource(Installation, "build-cache");
    let install_a = resource(Installation, "builder-a");
    let install_b = resource(Installation, "builder-b");
    let assignment_a = resource(Assignment, "first");
    let assignment_b = resource(Assignment, "replacement");
    let session_a = resource(Session, "first");
    let session_b = resource(Session, "replacement");
    let command_a = resource(Command, "first");
    let command_b = resource(Command, "replacement");
    let release = resource(Release, "1.2.3");
    let workflow = resource(WorkflowExecution, "build");
    let run_a = resource(Run, "attempt-1");
    let run_b = resource(Run, "attempt-2");
    let artifact_a = resource(Artifact, "logs");
    let artifact_b = resource(Artifact, "output");

    let mut fleet = ResourceGraph::default();
    for (subject, relation, object) in [
        (&host_a, ProvidedBy, &provider),
        (&host_b, ProvidedBy, &provider),
        (&host_a, InEnvironment, &environment),
        (&host_b, InEnvironment, &environment),
        (&supervisor, OwnedBy, &provider),
        (&service, OwnedBy, &provider),
        (&agent_a, OwnedBy, &provider),
        (&agent_b, OwnedBy, &provider),
        (&template, ProvidedBy, &provider),
        (&agent_a, SupervisedBy, &supervisor),
        (&agent_b, SupervisedBy, &supervisor),
        (&service, SupervisedBy, &supervisor),
        (&agent_a, UsesTemplate, &template),
        (&agent_b, UsesTemplate, &template),
        (&supervisor_install, Installs, &supervisor),
        (&supervisor_install, OnHost, &host_a),
        (&service_install, Installs, &service),
        (&service_install, OnHost, &host_b),
        (&install_a, Installs, &agent_a),
        (&install_a, OnHost, &host_a),
        (&install_b, Installs, &agent_b),
        (&install_b, OnHost, &host_b),
        (&assignment_a, AssignedInstallation, &install_a),
        (&assignment_b, AssignedInstallation, &install_b),
        (&session_a, SessionAssignment, &assignment_a),
        (&session_b, SessionAssignment, &assignment_b),
        (&session_b, PreviousSession, &session_a),
        (&command_a, CommandSession, &session_a),
        (&command_b, CommandSession, &session_b),
        (&workflow, WorkflowRelease, &release),
        (&run_a, RunWorkflow, &workflow),
        (&run_b, RunWorkflow, &workflow),
        (&run_a, RunCommand, &command_a),
        (&run_b, RunCommand, &command_b),
        (&artifact_a, ArtifactRun, &run_a),
        (&artifact_b, ArtifactRun, &run_b),
    ] {
        fleet.link(subject, relation, object).unwrap();
    }
    let before = fleet.graph().len();
    assert!(fleet.link(&host_a, OwnedBy, &provider).is_err());
    assert!(fleet.link(&supervisor, SupervisedBy, &service).is_err());
    assert!(
        fleet
            .link(
                &agent_a,
                OwnedBy,
                &ResourceId::new("other", Provider, "provider").unwrap()
            )
            .is_err()
    );
    assert_eq!(fleet.graph().len(), before);

    fleet.set_desired(&install_a, DesiredState::Active).unwrap();
    fleet
        .set_observed(&install_a, ObservedState::Running)
        .unwrap();
    assert!(credential_audit::audit_fleet(
        &export_fixture(&fleet),
        credential_audit::Snapshot::Running
    ));
    fleet
        .set_desired(&install_a, DesiredState::Retired)
        .unwrap();
    assert!(fleet.graph().contains(TripleRef::new(
        install_a.iri(),
        &vocabulary("observedState"),
        &Literal::from("running"),
    )));
    fleet
        .set_observed(&install_a, ObservedState::Stopped)
        .unwrap();

    let bytes = export_fixture(&fleet);
    assert!(credential_audit::audit_fleet(
        &bytes,
        credential_audit::Snapshot::Retired
    ));
    let statements = RdfParser::from_format(RdfFormat::NTriples)
        .for_slice(&bytes)
        .map(|quad| Triple::from(quad.unwrap()));
    let decoded = ResourceGraph::from_triples(statements).unwrap();
    let reloaded = decoded.graph().clone();
    assert_eq!(&reloaded, fleet.graph());
    assert!(reloaded.contains(TripleRef::new(
        service.iri(),
        &SupervisedBy.predicate(),
        supervisor.iri(),
    )));
    assert!(reloaded.contains(TripleRef::new(
        install_a.iri(),
        &vocabulary("desiredState"),
        &Literal::from("retired")
    )));
    assert!(!reloaded.contains(TripleRef::new(
        install_a.iri(),
        &vocabulary("desiredState"),
        &Literal::from("active")
    )));
    assert!(reloaded.contains(TripleRef::new(run_a.iri(), rdf::TYPE, &vocabulary("Run"))));
    assert_eq!(
        artifacts_for_session(&reloaded, &session_a),
        BTreeSet::from([artifact_a.iri().clone()])
    );
    assert_eq!(
        artifacts_for_session(&reloaded, &session_b),
        BTreeSet::from([artifact_b.iri().clone()])
    );
    assert_eq!(artifacts_for_session(&reloaded, &run_a), BTreeSet::new());
}

#[test]
fn rdf_rejects_invalid_graphs() {
    let install = resource(Installation, "a");
    let host = resource(Host, "h");
    let other = ResourceId::new("other", Host, "h").unwrap();
    let artifact = resource(Artifact, "a");
    let typed =
        |id: &ResourceId, class| Triple::new(id.iri().clone(), rdf::TYPE, vocabulary(class));
    let host_link = |id: &ResourceId| {
        Triple::new(
            install.iri().clone(),
            vocabulary("onHost"),
            id.iri().clone(),
        )
    };
    let desired = |state| {
        Triple::new(
            install.iri().clone(),
            vocabulary("desiredState"),
            Literal::from(state),
        )
    };
    for invalid in [
        vec![typed(&install, "Unknown")],
        vec![typed(&install, "Host")],
        vec![
            typed(&install, "Installation"),
            typed(&install, "Installation"),
        ],
        vec![typed(&install, "Installation"), host_link(&host)],
        vec![
            typed(&install, "Installation"),
            typed(&other, "Host"),
            host_link(&other),
        ],
        vec![typed(&install, "Installation"), desired("stopped")],
        vec![
            typed(&install, "Installation"),
            desired("active"),
            desired("retired"),
        ],
        vec![typed(&artifact, "Artifact")],
    ] {
        assert!(ResourceGraph::from_triples(invalid).is_err());
    }
}

#[test]
fn latest_heartbeat_is_fenced_and_bounded() {
    let a = resource(Installation, "a");
    let b = resource(Installation, "b");
    let mut telemetry = Heartbeats::new(1);
    assert_eq!(
        telemetry.observe(&a, 1, 10),
        Err(HeartbeatError::UnknownInstallation)
    );
    let generation = telemetry.activate(&a).unwrap();
    telemetry.observe(&a, generation, 10).unwrap();
    assert_eq!(
        telemetry.observe(&a, generation, 10),
        Err(HeartbeatError::StaleSequence)
    );
    assert_eq!(
        telemetry.observe(&a, generation, 9),
        Err(HeartbeatError::StaleSequence)
    );
    assert_eq!(telemetry.activate(&b), Err(HeartbeatError::Capacity));
    assert_eq!(telemetry.latest(&a), Some(10));
    let next = telemetry.activate(&a).unwrap();
    assert!(next > generation);
    assert_eq!(telemetry.latest(&a), None);
    assert_eq!(
        telemetry.observe(&a, generation, 100),
        Err(HeartbeatError::StaleGeneration)
    );
    assert_eq!(
        telemetry.observe(&a, next + 1, 100),
        Err(HeartbeatError::StaleGeneration)
    );
    telemetry.observe(&a, next, 1).unwrap();
    telemetry.retire(&a, next).unwrap();
    assert_eq!(telemetry.latest(&a), None);
    let current = telemetry.activate(&b).unwrap();
    telemetry.observe(&b, current, 1).unwrap();
    assert_eq!(
        telemetry.retire(&b, next),
        Err(HeartbeatError::StaleGeneration)
    );
    telemetry.retire(&b, current).unwrap();
    assert!(telemetry.activate(&a).unwrap() > current);
    assert_eq!(
        telemetry.observe(&a, next, 100),
        Err(HeartbeatError::StaleGeneration)
    );
}

#[test]
#[ignore = "run explicitly in release mode to profile the projection"]
fn profile_heartbeat_projection_at_capacity() {
    const CAPACITY: usize = 1024;
    const UPDATES: usize = 1_048_576;
    for installation_count in [4, CAPACITY] {
        let mut telemetry = Heartbeats::new(CAPACITY);
        let installs: Vec<_> = (0..installation_count)
            .map(|i| {
                let id = resource(Installation, &format!("install-{i}"));
                let generation = telemetry.activate(&id).unwrap();
                (id, generation)
            })
            .collect();
        let rounds = (UPDATES / installation_count) as u64;
        let start = Instant::now();
        for sequence in 1..=rounds {
            for (id, generation) in &installs {
                telemetry.observe(id, *generation, sequence).unwrap();
            }
        }
        let elapsed = start.elapsed();
        for (id, _) in &installs {
            assert_eq!(telemetry.latest(id), Some(rounds));
        }
        eprintln!(
            "{installation_count}/{CAPACITY} installations, {UPDATES} accepted heartbeats in {elapsed:?}"
        );
    }
}

#[test]
fn vocabulary_declares_the_rust_classes_and_properties() {
    let declarations: HashSet<_> = RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(include_bytes!("../../docs/managed-services/vocabulary.ttl"))
        .map(|quad| Triple::from(quad.unwrap()))
        .filter(|triple| triple.predicate == rdf::TYPE)
        .map(|triple| (triple.subject, triple.object))
        .collect();
    let expected: HashSet<_> = ResourceKind::ALL
        .iter()
        .map(|kind| (kind.class().into(), rdfs::CLASS.into()))
        .chain(
            Relation::ALL
                .iter()
                .map(|relation| (relation.predicate().into(), rdf::PROPERTY.into())),
        )
        .chain(
            ["desiredState", "observedState"]
                .map(|name| (vocabulary(name).into(), rdf::PROPERTY.into())),
        )
        .collect();
    assert_eq!(declarations, expected);
}

#[test]
fn supervision_and_session_predecessors_cannot_cycle() {
    for (kind, relation) in [(Agent, SupervisedBy), (Session, PreviousSession)] {
        let a = resource(kind, "a");
        let b = resource(kind, "b");
        let c = resource(kind, "c");
        let mut graph = ResourceGraph::default();
        assert!(graph.link(&a, relation, &a).is_err());
        graph.link(&a, relation, &b).unwrap();
        graph.link(&b, relation, &c).unwrap();
        assert!(graph.link(&c, relation, &a).is_err());
        let triples = graph
            .graph()
            .iter()
            .map(|triple| triple.into_owned())
            .chain([Triple::new(
                c.iri().clone(),
                relation.predicate(),
                a.iri().clone(),
            )]);
        assert!(ResourceGraph::from_triples(triples).is_err());
    }
}
