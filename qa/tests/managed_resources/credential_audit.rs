use oxrdf::{Literal, NamedNode, Triple, vocab::rdf, vocab::xsd};
use oxrdfio::{RdfFormat, RdfParser, RdfSerializer};
use sha2::{Digest, Sha256};
use tixology_ontology::managed_resources::{
    ResourceError, ResourceGraph, ResourceId, ResourceKind, vocabulary,
};

const CANARY: &str = "synthetic credential/+fixture";
const VOCABULARY: &[u8] = include_bytes!("../../../docs/managed-services/vocabulary.ttl");

fn read(format: RdfFormat, bytes: &[u8]) -> Option<Vec<Triple>> {
    RdfParser::from_format(format)
        .for_slice(bytes)
        .map(|quad| quad.ok().map(Triple::from))
        .collect()
}

/// This allowlist applies to the synthetic fleet only. A production caller
/// must supply public project/resource IDs before it builds or publishes RDF.
/// Percent encoding is reversible and does not remove credential material.
const FLEET: &[u8] = br#"
@prefix m: <urn:tixology:managed:> .
@prefix agent: <urn:tixology:managed:resource/fleet/agent/> .
@prefix art: <urn:tixology:managed:resource/fleet/artifact/> .
@prefix assign: <urn:tixology:managed:resource/fleet/assignment/> .
@prefix cmd: <urn:tixology:managed:resource/fleet/command/> .
@prefix env: <urn:tixology:managed:resource/fleet/environment/> .
@prefix host: <urn:tixology:managed:resource/fleet/host/> .
@prefix ins: <urn:tixology:managed:resource/fleet/installation/> .
@prefix prov: <urn:tixology:managed:resource/fleet/provider/> .
@prefix rel: <urn:tixology:managed:resource/fleet/release/> .
@prefix run: <urn:tixology:managed:resource/fleet/run/> .
@prefix svc: <urn:tixology:managed:resource/fleet/service/> .
@prefix ses: <urn:tixology:managed:resource/fleet/session/> .
@prefix tpl: <urn:tixology:managed:resource/fleet/agent-template/> .
@prefix wf: <urn:tixology:managed:resource/fleet/workflow-execution/> .

prov:provider a m:Provider .
env:production a m:Environment .
host:host-a a m:Host ; m:providedBy prov:provider ; m:inEnvironment env:production .
host:host-b a m:Host ; m:providedBy prov:provider ; m:inEnvironment env:production .
agent:supervisor a m:Agent ; m:ownedBy prov:provider .
svc:build-cache a m:Service ; m:ownedBy prov:provider ; m:supervisedBy agent:supervisor .
tpl:builder a m:AgentTemplate ; m:providedBy prov:provider .
agent:builder-a a m:Agent ; m:ownedBy prov:provider ; m:supervisedBy agent:supervisor ; m:usesTemplate tpl:builder .
agent:builder-b a m:Agent ; m:ownedBy prov:provider ; m:supervisedBy agent:supervisor ; m:usesTemplate tpl:builder .
ins:supervisor a m:Installation ; m:installs agent:supervisor ; m:onHost host:host-a .
ins:build-cache a m:Installation ; m:installs svc:build-cache ; m:onHost host:host-b .
ins:builder-a a m:Installation ; m:installs agent:builder-a ; m:onHost host:host-a .
ins:builder-b a m:Installation ; m:installs agent:builder-b ; m:onHost host:host-b .
assign:first a m:Assignment ; m:assignedInstallation ins:builder-a .
assign:replacement a m:Assignment ; m:assignedInstallation ins:builder-b .
ses:first a m:Session ; m:sessionAssignment assign:first .
ses:replacement a m:Session ; m:sessionAssignment assign:replacement ; m:previousSession ses:first .
cmd:first a m:Command ; m:commandSession ses:first .
cmd:replacement a m:Command ; m:commandSession ses:replacement .
rel:1.2.3 a m:Release .
wf:build a m:WorkflowExecution ; m:workflowRelease rel:1.2.3 .
run:attempt-1 a m:Run ; m:runWorkflow wf:build ; m:runCommand cmd:first .
run:attempt-2 a m:Run ; m:runWorkflow wf:build ; m:runCommand cmd:replacement .
art:logs a m:Artifact ; m:artifactRun run:attempt-1 .
art:output a m:Artifact ; m:artifactRun run:attempt-2 .
"#;

#[derive(Clone, Copy)]
pub(super) enum Snapshot {
    Running,
    Retired,
}

fn approved_fleet(snapshot: Snapshot) -> Vec<u8> {
    let mut triples = read(RdfFormat::Turtle, FLEET).expect("reviewed fixture is valid Turtle");
    let installation =
        NamedNode::new("urn:tixology:managed:resource/fleet/installation/builder-a").unwrap();
    let states = match snapshot {
        Snapshot::Running => ["active", "running"],
        Snapshot::Retired => ["retired", "stopped"],
    };
    for (predicate, state) in ["desiredState", "observedState"].into_iter().zip(states) {
        triples.push(Triple::new(
            installation.as_ref(),
            vocabulary(predicate),
            Literal::from(state),
        ));
    }
    let mut writer = RdfSerializer::from_format(RdfFormat::NTriples).for_writer(Vec::new());
    for triple in &triples {
        writer.serialize_triple(triple).unwrap();
    }
    writer.finish().unwrap()
}

pub(super) fn audit_fleet(bytes: &[u8], snapshot: Snapshot) -> bool {
    fn sorted_lines(bytes: &[u8]) -> Vec<&[u8]> {
        let mut lines: Vec<_> = bytes.split(|byte| *byte == b'\n').collect();
        lines.sort_unstable();
        lines
    }
    // Compare every statement and its wire spelling, independent of output
    // order. Extra text such as an RDF comment also fails the audit.
    sorted_lines(bytes) == sorted_lines(&approved_fleet(snapshot))
}

fn audit_vocabulary(bytes: &[u8]) -> bool {
    // Bind the reviewed publication source, including labels, comments and
    // RDF-ignored text. Review any vocabulary edit before updating this pin.
    let reviewed = "44ffb85874523d1e7a563ed8ff5fe781f7f83b44014b02782024a21783fb42ef";
    format!("{:x}", Sha256::digest(bytes)) == reviewed
}

#[test]
fn fixture_audit_rejects_an_unexpected_id_even_when_the_decoder_accepts_it() {
    let approved = String::from_utf8(approved_fleet(Snapshot::Retired)).unwrap();
    assert!(audit_fleet(approved.as_bytes(), Snapshot::Retired));
    assert!(!audit_fleet(approved.as_bytes(), Snapshot::Running));
    for id in ["unexpected-public-id", CANARY] {
        let provider = ResourceId::new("fleet", ResourceKind::Provider, id).unwrap();
        let mutated = approved.replace(
            "urn:tixology:managed:resource/fleet/provider/provider",
            provider.iri().as_str(),
        );
        if id == CANARY {
            assert!(mutated.contains("synthetic%20credential%2F%2Bfixture"));
            assert!(!mutated.contains(CANARY));
        }
        let parsed = read(RdfFormat::NTriples, mutated.as_bytes()).unwrap();
        assert!(ResourceGraph::from_triples(parsed).is_ok());
        assert!(!audit_fleet(mutated.as_bytes(), Snapshot::Retired));
    }

    let extra = format!("{approved}# {CANARY}\n");
    assert!(!audit_fleet(extra.as_bytes(), Snapshot::Retired));
}

#[test]
fn published_vocabulary_audit_rejects_valid_rdf_with_unreviewed_text() {
    assert!(audit_vocabulary(VOCABULARY));
    let mut changed = VOCABULARY.to_vec();
    changed.extend_from_slice(format!("\nm:Provider rdfs:comment \"{CANARY}\" .\n").as_bytes());
    assert!(!audit_vocabulary(&changed));

    let mut changed = VOCABULARY.to_vec();
    changed.extend_from_slice(format!("\n# {CANARY}\n").as_bytes());
    assert!(!audit_vocabulary(&changed));
}

#[test]
fn decoder_rejects_unrecognized_predicates_and_literal_covert_channels() {
    let install = ResourceId::new("fleet", ResourceKind::Installation, "builder-a").unwrap();
    let host = ResourceId::new("fleet", ResourceKind::Host, "host-a").unwrap();
    let declarations = [
        Triple::new(
            install.iri().as_ref(),
            rdf::TYPE,
            vocabulary("Installation"),
        ),
        Triple::new(host.iri().as_ref(), rdf::TYPE, vocabulary("Host")),
    ];
    let carrier = NamedNode::new("urn:fixture:synthetic-credential%20datatype").unwrap();
    let cases = [
        (
            Triple::new(
                install.iri().as_ref(),
                vocabulary("credential"),
                Literal::from(CANARY),
            ),
            ResourceError::InvalidRelation,
        ),
        (
            Triple::new(
                install.iri().as_ref(),
                vocabulary("onHost"),
                Literal::from(CANARY),
            ),
            ResourceError::InvalidRelation,
        ),
        (
            Triple::new(
                install.iri().as_ref(),
                vocabulary("desiredState"),
                Literal::from(CANARY),
            ),
            ResourceError::InvalidState,
        ),
        (
            Triple::new(
                install.iri().as_ref(),
                vocabulary("observedState"),
                Literal::new_typed_literal(CANARY, xsd::HEX_BINARY),
            ),
            ResourceError::InvalidState,
        ),
        (
            Triple::new(
                install.iri().as_ref(),
                vocabulary("desiredState"),
                Literal::new_typed_literal("active", carrier),
            ),
            ResourceError::InvalidState,
        ),
        (
            Triple::new(
                install.iri().as_ref(),
                vocabulary("desiredState"),
                Literal::new_language_tagged_literal("active", "en-x-fixture").unwrap(),
            ),
            ResourceError::InvalidState,
        ),
    ];
    for (invalid, expected) in cases {
        assert!(matches!(
            ResourceGraph::from_triples(declarations.iter().cloned().chain([invalid])),
            Err(error) if error == expected
        ));
    }
}
