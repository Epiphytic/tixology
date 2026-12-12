//! The selector and SQLite ledger are inspected independently.
//! A matched shape and a named route are static evidence. Signed runtime
//! behavior still requires the host fixtures listed in the inventory.
//! Conditional integration hold shapes require a sealed profile capability.
//! They do not change the historical signed evidence or selector counts.

use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
};
use tixology_workflow::{EventKind, Package};

const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
const MERGE_RECOVERY_DIGEST: &str =
    "5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca";
const PHASED_COORDINATOR_DIGEST: &str =
    "ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d";
const COORDINATOR_ROLE: &str = "https://tixology.dev/workflows/phased-coordinator#coordinator";
const PHASED_COORDINATOR: &str =
    include_str!("../../crates/workflow/packages/phased-coordinator.ttl");
const WORKING: &str =
    include_str!("../../crates/workflow/packages/predetermined-tree-lifecycle-working-preview.ttl");
const ENABLED: &str = include_str!(
    "../../crates/workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    qualified_working_digest: String,
    unqualified_enabled_digest: String,
    signed_evidence: Vec<String>,
    rows: BTreeMap<String, Row>,
    legacy_extra_ledger_rows: Vec<LedgerRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    // from, to, actor role, event, event kind, positive guards, negative
    // guards, evidence, operation; compact order shared with the JSON.
    selector: Value,
    storage: Storage,
    ledger: Option<(Option<String>, String, String)>,
    transport: Option<Transport>,
    explicit_transport: Option<Transport>,
    signed_evidence: Option<SignedEdgeEvidence>,
    explicit_signed_evidence: Option<SignedEdgeEvidence>,
    conditional_integration_hold: Option<ConditionalIntegrationHold>,
    conditional_task_approval: Option<ConditionalTaskApproval>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionalIntegrationHold {
    capability: String,
    ledger: LedgerFields,
    transport: Transport,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionalTaskApproval {
    ledger: LedgerFields,
    transport: Transport,
    signed_evidence: SignedEdgeEvidence,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "kebab-case")]
enum Storage {
    LedgerShape,
    Fenced,
    Missing,
    CompatibilityReceipt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transport {
    kind: String,
    path: String,
    actor: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedEdgeEvidence {
    commit: String,
    fixture: String,
    profile: String,
}

type LedgerFields = (Option<String>, String, String);
type LedgerRow = (String, String, String, Option<String>, String, String);
type SelectorRows = BTreeMap<String, Value>;

#[derive(Deserialize)]
struct Schema {
    ledger: Vec<LedgerRow>,
    profiles: Vec<(String, u64)>,
    active_digests: Vec<String>,
    profile_capabilities: Vec<(String, String)>,
    integration_hold_edges: Vec<(String, LedgerRow)>,
    integration_hold_guards: BTreeMap<String, String>,
    event_guard: String,
    approval_fence: String,
    task_approval_event_guard: String,
    task_approval_claim_guard: String,
    technical_resume_guard: String,
    explicit_review_hold_guard: String,
    explicit_technical_hold_guard: String,
    ontology_resume_guard: String,
    compatibility_receipts: bool,
}

impl Inventory {
    fn read() -> Self {
        serde_json::from_str(include_str!(
            "../fixtures/workflow-transition-coverage.json"
        ))
        .unwrap()
    }

    fn expected_selectors(&self, enabled: bool) -> SelectorRows {
        self.rows
            .iter()
            .filter(|(name, _)| !enabled || name.as_str() != "approve-technical")
            .map(|(name, row)| {
                let mut expected = row.selector.clone();
                if !enabled
                    && matches!(
                        name.as_str(),
                        "approve-technical-with-gate"
                            | "request-approval"
                            | "approve-task"
                            | "reject-task"
                    )
                {
                    let guards = expected[5].as_array_mut().unwrap();
                    guards.push(json!("approvalGateEnabled"));
                    guards.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
                }
                (name.clone(), expected)
            })
            .collect()
    }

    fn expected_ledger(&self) -> Vec<LedgerRow> {
        let successor = HeldSuccessorInventory::read();
        let mut rows: Vec<_> = self
            .rows
            .iter()
            .chain(&successor.added_rows)
            .filter_map(|(name, row)| {
                let fields = row
                    .ledger
                    .as_ref()
                    .or_else(|| {
                        row.conditional_integration_hold
                            .as_ref()
                            .map(|hold| &hold.ledger)
                    })
                    .or_else(|| {
                        row.conditional_task_approval
                            .as_ref()
                            .map(|approval| &approval.ledger)
                    })?;
                Some(ledger_row(name, row, fields))
            })
            .collect();
        rows.extend(self.legacy_extra_ledger_rows.iter().cloned());
        rows.sort();
        rows
    }
}

fn ledger_row(name: &str, row: &Row, fields: &LedgerFields) -> LedgerRow {
    let (lease_role, lease_rule, artifact_rule) = fields;
    (
        name.to_owned(),
        row.selector[0].as_str().unwrap().to_owned(),
        row.selector[1].as_str().unwrap().to_owned(),
        lease_role.clone(),
        lease_rule.clone(),
        artifact_rule.clone(),
    )
}

fn local(iri: &str) -> &str {
    iri.strip_prefix(BUILD).expect("reviewed-build IRI")
}

fn selector_rows(package: &Package) -> SelectorRows {
    let mut rows = BTreeMap::new();
    for (from, actor_role, event, edge) in package.transition_rows() {
        let id = local(edge.id()).strip_suffix("-transition").unwrap();
        let true_guards: BTreeSet<_> = edge
            .required_true()
            .unwrap()
            .into_iter()
            .map(|guard| guard.name())
            .collect();
        let false_guards: BTreeSet<_> = edge
            .required_false()
            .unwrap()
            .into_iter()
            .map(|guard| guard.name())
            .collect();
        let evidence: BTreeSet<_> = edge.evidence().iter().map(|item| item.name()).collect();
        let kind = match edge.event_kind() {
            EventKind::Signed => "signed",
            EventKind::Automatic => "automatic",
        };
        let row = json!([
            local(from),
            local(edge.next_state()),
            if actor_role == COORDINATOR_ROLE {
                actor_role
            } else {
                local(actor_role)
            },
            local(event),
            kind,
            true_guards,
            false_guards,
            evidence,
            edge.operation().map(|operation| operation.name())
        ]);
        assert!(
            rows.insert(id.to_owned(), row).is_none(),
            "duplicate transition {id}"
        );
    }
    rows
}

fn migrated_schema() -> Schema {
    // Use the local Python SQLite already required by the host conformance
    // harness. Apply the registered migrations in their actual runtime order.
    let script = r#"
import json, re, sqlite3
from pathlib import Path

root = Path.cwd()
manifest = (root / 'crates/domain/src/lib.rs').read_text()
numbered = re.findall(r'include_str!\("\.\./\.\./\.\./(migrations/[0-9]{4}_[^"]+\.sql)"\)', manifest)
# Registration uses constants for V1 through V16. V4 combines two files.
early = {}
for path in sorted((root / 'migrations').glob('[0-9][0-9][0-9][0-9]_*.sql')):
    version = int(path.name[:4])
    if 1 <= version <= 16:
        early.setdefault(version, []).append(path.read_text())
assert list(early) == list(range(1, 17))
assert all(len(early[version]) == (2 if version == 4 else 1) for version in early)
db = sqlite3.connect(':memory:')
db.execute('PRAGMA foreign_keys = ON')
db.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 5)
later = [root / filename for filename in numbered if int(Path(filename).name[:4]) > 16]
assert [int(path.name[:4]) for path in later] == list(range(17, 17 + len(later)))
for sql in ['\n'.join(files) for files in early.values()] + [path.read_text() for path in later]:
    db.executescript('BEGIN IMMEDIATE;\n' + sql + '\nCOMMIT;')

def trigger(name):
    return db.execute("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?", (name,)).fetchone()[0]

prefix = 'https://tixology.dev/workflows/reviewed-build#'
rows = db.execute('SELECT transition, from_state, to_state, role, lease_rule, artifact_rule FROM workflow_working_role_transitions')
def local(iri):
    assert iri is None or iri.startswith(prefix), iri
    return None if iri is None else iri[len(prefix):]

def ledger_row(t, f, s, r, l, a):
    return (local(t).removesuffix('-transition'), local(f), local(s), local(r), l, a)

guards = {
    name: trigger('workflow_working_integration_hold_' + name)
    for name in ('proof_scope', 'observation_guard', 'event_guard')
}

print(json.dumps({
    'ledger': [ledger_row(*row) for row in rows],
    'active_digests': [row[0] for row in db.execute('SELECT digest FROM workflow_activations WHERE digest IS NOT NULL')],
    'profiles': db.execute('SELECT digest, approval_gate FROM workflow_working_profiles ORDER BY digest').fetchall(),
    'profile_capabilities': db.execute('SELECT digest, capability FROM workflow_working_profile_capabilities ORDER BY digest, capability').fetchall(),
    'integration_hold_edges': [(action, ledger_row(*row))
        for action, *row in db.execute('SELECT * FROM workflow_working_integration_hold_edges')],
    'integration_hold_guards': guards,
    'event_guard': trigger('workflow_working_event_guard'),
    'approval_fence': trigger('workflow_working_disabled_approval_guard'),
    'task_approval_event_guard': trigger('workflow_working_task_approval_event_guard'),
    'task_approval_claim_guard': trigger('workflow_working_task_approval_claim_guard'),
    'technical_resume_guard': trigger('workflow_working_technical_resume_guard'),
    'explicit_review_hold_guard': trigger('workflow_working_review_hold_guard'),
    'explicit_technical_hold_guard': trigger('workflow_working_technical_review_hold_guard'),
    'ontology_resume_guard': trigger('workflow_working_ontology_resume_guard'),
    'compatibility_receipts': db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='workflow_transition_receipts'").fetchone() is not None,
}))
"#;
    let output = Command::new("python3")
        .args(["-c", script])
        .current_dir(root())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "in-memory migration inspection: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

fn compare_selectors(expected: &SelectorRows, actual: &SelectorRows) -> Result<(), String> {
    for (name, expected) in expected {
        let observed = actual.get(name);
        if observed != Some(expected) {
            return Err(format!(
                "{name}: expected selector {expected}, observed {observed:?}"
            ));
        }
    }
    if let Some(name) = actual.keys().find(|name| !expected.contains_key(*name)) {
        return Err(format!("unreviewed selector transition {name}"));
    }
    Ok(())
}

fn compare_ledger(mut expected: Vec<LedgerRow>, mut actual: Vec<LedgerRow>) -> Result<(), String> {
    expected.sort();
    actual.sort();
    if expected == actual {
        return Ok(());
    }
    // The vectors keep row multiplicity, so a duplicate shape also fails.
    let first_difference = expected
        .iter()
        .zip(&actual)
        .position(|(left, right)| left != right)
        .unwrap_or(expected.len().min(actual.len()));
    Err(format!(
        "ledger mismatch at row {first_difference}: expected {:?}, observed {:?}",
        expected.get(first_difference),
        actual.get(first_difference),
    ))
}

fn compact(text: &str) -> String {
    text.split_whitespace().collect()
}

fn assert_transport(row: &Row, source: &str, guard: &str) {
    let expects_transport = matches!(
        row.storage,
        Storage::LedgerShape | Storage::CompatibilityReceipt
    );
    assert_eq!(row.transport.is_some(), expects_transport);
    assert_eq!(
        row.ledger.is_some(),
        matches!(row.storage, Storage::LedgerShape | Storage::Fenced)
    );
    for transport in row.transport.iter().chain(&row.explicit_transport) {
        assert_named_transport(row, transport, source, guard);
    }
}

fn assert_named_transport(row: &Row, transport: &Transport, source: &str, guard: &str) {
    let mut route: Vec<_> = transport
        .path
        .split('/')
        .map(|part| match part {
            "{attempt}" => "attempt".to_owned(),
            part => format!(r#""{part}""#),
        })
        .collect();
    let action_route = matches!(
        route[0].as_str(),
        r#""working-builder-hold""# | r#""working-review-hold""# | r#""working-integration-hold""#
    );
    let router_pattern = if action_route {
        let action = route.pop().unwrap();
        if route[0] == r#""working-review-hold""# {
            let stage = route.last_mut().unwrap();
            let pattern = r#"stage@("ontology"|"technical")"#;
            assert!(pattern.contains(stage.as_str()), "unrecognized hold stage");
            *stage = pattern.to_owned();
        }
        let prefix = format!(r#""tasks",id,"workflow",{},action@("#, route.join(","));
        let (_, actions) = source.split_once(&prefix).expect("hold route missing");
        let (actions, _) = actions.split_once("),").expect("hold actions missing");
        assert!(
            actions.split('|').any(|candidate| candidate == action),
            "hold action missing: {}",
            transport.path
        );
        prefix
    } else {
        format!(r#"["tasks",id,"workflow",{}"#, route.join(","))
    };
    assert!(
        source.contains(&router_pattern),
        "transport route missing: {}",
        transport.path
    );
    match transport.kind.as_str() {
        "signed-workflow-request" => {
            assert_eq!(row.selector[4], "signed");
            assert_eq!(transport.actor, "authenticated-principal");
        }
        "signed-project-admin-request" | "signed-replacement-builder-claim" => {
            let (path, actor) = if transport.kind == "signed-project-admin-request" {
                ("working-role-expiry", "system:staged-working-role-expiry")
            } else {
                ("leases", "system:staged-builder-expiry")
            };
            assert_eq!(row.selector[4], "automatic");
            assert_eq!(transport.path, path);
            assert_eq!(transport.actor, actor);
            assert!(guard.contains(&format!("NEW.actor='{actor}'")));
        }
        other => panic!("unknown transport {other}"),
    }
}

#[test]
fn reviewed_working_transition_inventory() {
    let inventory = Inventory::read();
    let schema = migrated_schema();
    for (name, source, digest, enabled) in [
        (
            "working",
            WORKING,
            &inventory.qualified_working_digest,
            false,
        ),
        (
            "approval-enabled",
            ENABLED,
            &inventory.unqualified_enabled_digest,
            true,
        ),
    ] {
        let package = Package::parse_turtle(source).unwrap();
        let actual_digest: String = package
            .digest()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(&actual_digest, digest, "{name} package identity");
        let expected = inventory.expected_selectors(enabled);
        compare_selectors(&expected, &selector_rows(&package)).unwrap();
        let mut classifications = BTreeMap::new();
        for id in expected.keys() {
            *classifications
                .entry(inventory.rows[id].storage)
                .or_insert(0) += 1;
        }
        println!("{name} selector: {classifications:?}, digest {digest}");
    }

    compare_ledger(inventory.expected_ledger(), schema.ledger).unwrap();
    assert_eq!(
        schema.profiles,
        HeldSuccessorInventory::read().expected_working_profiles(&inventory)
    );
    assert!(schema.compatibility_receipts);
    let guard = compact(&schema.event_guard);
    assert!(
        guard.contains("EXISTS(SELECT1FROMworkflow_working_profile_intakesWHEREdigest=NEW.digest)")
    );
    assert!(!guard.contains(&inventory.qualified_working_digest));
    assert!(guard.contains("edge.roleISNEW.lease_role"));
    assert!(guard.contains("pin.digest=NEW.digest"));

    let fence = compact(&schema.approval_fence);
    let gated = HeldSuccessorInventory::read();
    let event_guard = compact(&schema.task_approval_event_guard);
    let mut gated_edges = Vec::new();
    let router = compact(&fs::read_to_string(root().join("crates/domain/src/lib.rs")).unwrap());
    for (id, row) in &inventory.rows {
        assert_transport(row, &router, &guard);
        if row.storage == Storage::Fenced {
            assert!(fence.contains(&format!(
                "WHEN(NEW.transition='{BUILD}{id}-transition'ANDNOTEXISTS(SELECT1FROMworkflow_working_profilesWHEREdigest=NEW.digestANDapproval_gate=1))"
            )));
            assert!(fence.contains("RAISE(ABORT,"));
        }
        if let Some(approval) = &row.conditional_task_approval {
            gated_edges.push(id.as_str());
            assert_named_transport(row, &approval.transport, &router, &guard);
            assert_eq!(approval.signed_evidence.profile, gated.package_digest);
            assert_eq!(
                approval.signed_evidence.commit,
                "2a2e459940b464b9197dbdb66dc8154d9987b8a4"
            );
            assert_eq!(
                approval.signed_evidence.fixture,
                "qa/workflow_approval_enabled_lifecycle.py"
            );
            if let Some(legacy) = row.ledger.as_ref() {
                assert_eq!(legacy, &approval.ledger);
            } else {
                assert!(event_guard.contains(&format!("'{BUILD}{id}-transition'")));
            }
        }
    }
    assert_eq!(
        gated_edges,
        [
            "approve-task",
            "approve-technical-with-gate",
            "reject-task",
            "request-approval"
        ]
    );
    assert!(fence.contains(&format!(
        "OR(NEW.transition='{BUILD}approve-technical-transition'ANDEXISTS(SELECT1FROMworkflow_working_profilesWHEREdigest=NEW.digestANDapproval_gate=1))"
    )));
    assert!(event_guard.contains("proof.authority_lineage=NEW.authority_lineage"));
    assert!(event_guard.contains("proof.request_digest=NEW.request_digest"));
    let claim_guard = compact(&schema.task_approval_claim_guard);
    assert!(claim_guard.contains("digest=NEW.digestANDapproval_gate=1"));
    assert!(claim_guard.contains("task_approval.work_revision=NEW.work_revision"));
    assert!(
        claim_guard.contains(
            "json_extract(observation.evidence,'$.pull_request.head')=task_approval.head"
        )
    );
    assert!(claim_guard.contains("pinned.authorization_event_id=authorization.event_id"));
    // An open hold uses its own proof, while an automatic ontology expiry
    // can still resume through the historical expiry receipt.
    let implicit = &inventory.rows["ontology-in-review-hold-resume-unconfirmed"];
    assert_eq!(
        implicit.transport.as_ref().unwrap().path,
        "working-role-resume"
    );
    assert_eq!(
        implicit.explicit_transport.as_ref().unwrap().path,
        "working-review-hold/ontology/resume"
    );
    for (name, row) in inventory
        .rows
        .iter()
        .filter(|(name, _)| name.starts_with("ontology-in-review-hold-"))
    {
        let signed = row
            .signed_evidence
            .as_ref()
            .expect("missing signed ontology hold evidence");
        assert_eq!(
            signed.commit, "10e0357e8b9b3f30f2c9864ec034d5e7369fa704",
            "{name}"
        );
        assert_eq!(signed.profile, "qualified-working", "{name}");
        assert_eq!(signed.fixture, "qa/workflow_review_holds.py", "{name}");
        assert!(root().join(&signed.fixture).is_file());
    }
    let explicit_guard = compact(&schema.explicit_review_hold_guard);
    for required in [
        "workflow_working_review_hold_proofs",
        "lease.role=proof.target_role",
        "proof.artifact_event_id=NEW.artifact_event_id",
        "NEW.actor=lease.holder",
        "NEW.actor<>lease.holder",
        "settled.event_id=proof.resolution_event_id",
        "resolved.sequence=NEW.sequence-1",
        "pending.sequence=NEW.sequence-1",
    ] {
        assert!(
            explicit_guard.contains(required),
            "explicit hold guard missing {required}"
        );
    }
    let ontology_guard = compact(&schema.ontology_resume_guard);
    assert!(ontology_guard.contains("workflow_working_ontology_expiries"));
    assert!(ontology_guard.contains("proof.action='resume'"));

    let technical_resume = &inventory.rows["technical-in-review-hold-resume-unconfirmed"];
    assert_eq!(
        technical_resume.explicit_transport.as_ref().unwrap().path,
        "working-review-hold/technical/resume",
    );
    for (name, row) in inventory
        .rows
        .iter()
        .filter(|(name, _)| name.starts_with("technical-in-review-hold-"))
    {
        let signed = if name.ends_with("-resume-unconfirmed") {
            &row.explicit_signed_evidence
        } else {
            &row.signed_evidence
        }
        .as_ref()
        .expect("missing signed technical hold evidence");
        assert_eq!(
            signed.commit, "283725b451ad124c6d74136f2da9d5d373b940da",
            "{name}"
        );
        assert_eq!(signed.profile, "qualified-working", "{name}");
        assert_eq!(signed.fixture, "qa/workflow_review_holds.py", "{name}");
        assert!(root().join(&signed.fixture).is_file());
    }
    let explicit_technical_guard = compact(&schema.explicit_technical_hold_guard);
    for required in [
        "workflow_working_technical_review_hold_proofs",
        "approved.sequence<claim.sequence",
        "approved.sequence=(SELECTMAX(sequence)",
        "ontology.disposition='approve'",
        "opened.ontology_event_id=proof.ontology_event_id",
        "settled.ontology_event_id=proof.ontology_event_id",
        "retained.ontology_event_id=proof.ontology_event_id",
        "NEW.actorNOTIN(lease.holder,approved.actor,artifact.actor)",
        "settled.actionIN('expire','force')",
    ] {
        assert!(
            explicit_technical_guard.contains(required),
            "explicit technical hold guard missing {required}"
        );
    }
    let signed = technical_resume.signed_evidence.as_ref().unwrap();
    assert_eq!(signed.commit, "bb046b06633969baedf38e8501c71309cab14376");
    assert_eq!(signed.profile, "qualified-working");
    assert!(root().join(&signed.fixture).is_file());
    let resume_guard = compact(&schema.technical_resume_guard);
    for required in [
        "workflow_working_technical_expiries",
        "expiry.sequence=NEW.sequence-1",
        "expiry.artifact_event_id=NEW.artifact_event_id",
        "controller.recipient=NEW.actor",
        "controller.revoked_atISNULL",
        "NEW.actorNOTIN(expiry.holder,expiry.ontology_actor,expiry.artifact_actor)",
        "expiry.lease_generation=(SELECTMAX(generation)",
        "expiry.ontology_sequence=(SELECTMAX(sequence)",
    ] {
        assert!(
            resume_guard.contains(required),
            "technical resume guard missing {required}"
        );
    }
    let expiry = compact(
        &fs::read_to_string(
            root().join("crates/domain/src/workflow_role_preview/staged_working/expiry.rs"),
        )
        .unwrap(),
    );
    assert!(
        expiry
            .contains("self.require_preview_signed_body()?;self.require_project_administrator()?;")
    );
    for evidence in &inventory.signed_evidence {
        assert!(
            root().join(evidence).is_file(),
            "signed evidence fixture absent: {evidence}"
        );
    }
}

#[test]
fn cold_inventory_rejects_missing_selector_evidence() {
    let inventory = Inventory::read();
    let expected = inventory.expected_selectors(true);
    let mutated = ENABLED.replacen("    w:requireEvidence w:phaseReview ;\n", "", 1);
    assert_ne!(mutated, ENABLED);
    let actual = selector_rows(&Package::parse_turtle(&mutated).unwrap());
    let error = compare_selectors(&expected, &actual).unwrap_err();
    assert!(error.contains("accept-phase"), "{error}");
}

#[test]
fn cold_inventory_rejects_wrong_lease_role() {
    let inventory = Inventory::read();
    let mut actual = migrated_schema().ledger;
    actual
        .iter_mut()
        .find(|row| row.0 == "claim-technical-review")
        .unwrap()
        .3 = Some("hold-controller".into());
    let error = compare_ledger(inventory.expected_ledger(), actual).unwrap_err();
    assert!(error.contains("claim-technical-review"), "{error}");
}

#[test]
fn cold_inventory_rejects_extra_sql_rows() {
    let inventory = Inventory::read();
    let mut actual = migrated_schema().ledger;
    actual.push((
        "unreviewed-hop".into(),
        "ready".into(),
        "done".into(),
        None,
        "authority".into(),
        "none".into(),
    ));
    let error = compare_ledger(inventory.expected_ledger(), actual).unwrap_err();
    assert!(error.contains("unreviewed-hop"), "{error}");
}

const WORKING_HELD_SUCCESSOR: &str = include_str!(
    "../../crates/workflow/tests/fixtures/predetermined-tree-lifecycle-working-hold-rework-preview.ttl"
);
const HELD_SUCCESSOR: &str = include_str!(
    "../../crates/workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeldSuccessorInventory {
    package_digest: String,
    contract_digest: String,
    qualified_working_successor_digest: String,
    qualified_working_successor_contract_digest: String,
    qualified_suggestion_successor_digest: String,
    qualified_suggestion_successor_contract_digest: String,
    added_rows: BTreeMap<String, Row>,
}

impl HeldSuccessorInventory {
    fn read() -> Self {
        serde_json::from_str(include_str!(
            "../fixtures/workflow-held-successor-coverage.json"
        ))
        .unwrap()
    }

    fn expected_working_profiles(&self, inventory: &Inventory) -> [(String, u64); 6] {
        [
            (self.qualified_suggestion_successor_digest.clone(), 0),
            (MERGE_RECOVERY_DIGEST.to_owned(), 0),
            (self.qualified_working_successor_digest.clone(), 0),
            (self.package_digest.clone(), 1),
            (inventory.qualified_working_digest.clone(), 0),
            (PHASED_COORDINATOR_DIGEST.to_owned(), 0),
        ]
    }

    fn expected_selectors(&self) -> SelectorRows {
        let inventory = Inventory::read();
        assert_eq!(inventory.expected_selectors(false).len(), 50);
        let mut original = inventory.expected_selectors(true);
        assert_eq!(original.len(), 49);
        for (name, row) in &self.added_rows {
            assert!(
                original
                    .insert(name.to_owned(), row.selector.clone())
                    .is_none()
            );
        }
        original
    }
}

#[test]
fn cold_inventory_covers_exact_held_successor() {
    let inventory = Inventory::read();
    let expected = HeldSuccessorInventory::read();
    let package = Package::parse_turtle(HELD_SUCCESSOR).unwrap();
    let hex =
        |bytes: &[u8; 32]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    assert_eq!(hex(package.digest()), expected.package_digest);
    assert_eq!(hex(package.contract_digest()), expected.contract_digest);
    let rows = expected.expected_selectors();
    compare_selectors(&rows, &selector_rows(&package)).unwrap();
    assert_eq!(rows.len(), 51);

    let working = Package::parse_turtle(WORKING_HELD_SUCCESSOR).unwrap();
    assert_eq!(
        hex(working.digest()),
        expected.qualified_working_successor_digest
    );
    assert_eq!(
        hex(working.contract_digest()),
        expected.qualified_working_successor_contract_digest
    );
    let mut working_rows = inventory.expected_selectors(false);
    for (name, row) in &expected.added_rows {
        assert!(
            working_rows
                .insert(name.to_owned(), row.selector.clone())
                .is_none()
        );
    }
    compare_selectors(&working_rows, &selector_rows(&working)).unwrap();
    assert_eq!(working_rows.len(), 52);

    let phased = Package::parse_turtle(PHASED_COORDINATOR).unwrap();
    assert_eq!(hex(phased.digest()), PHASED_COORDINATOR_DIGEST);
    working_rows.get_mut("dispatch-artifact").unwrap()[2] = json!(COORDINATOR_ROLE);
    compare_selectors(&working_rows, &selector_rows(&phased)).unwrap();

    let suggestion = Package::parse_turtle(include_str!(
        "../../crates/workflow/tests/fixtures/suggestion-pool-lifecycle-working-hold-rework-preview.ttl"
    ))
    .unwrap();
    assert_eq!(
        hex(suggestion.digest()),
        expected.qualified_suggestion_successor_digest
    );
    assert_eq!(
        hex(suggestion.contract_digest()),
        expected.qualified_suggestion_successor_contract_digest
    );

    let schema = migrated_schema();
    assert_eq!(
        schema.profiles,
        expected.expected_working_profiles(&inventory)
    );
    assert_eq!(
        schema.profile_capabilities,
        [
            (
                expected.qualified_suggestion_successor_digest.clone(),
                "explicit-integration-hold".to_owned(),
            ),
            (
                MERGE_RECOVERY_DIGEST.to_owned(),
                "explicit-integration-hold".to_owned(),
            ),
            (
                expected.qualified_working_successor_digest.clone(),
                "explicit-integration-hold".to_owned(),
            ),
            (
                expected.package_digest.clone(),
                "explicit-integration-hold".to_owned(),
            ),
            (
                PHASED_COORDINATOR_DIGEST.to_owned(),
                "explicit-integration-hold".to_owned(),
            ),
        ],
    );
    assert!(
        !schema
            .active_digests
            .iter()
            .any(|digest| digest == PHASED_COORDINATOR_DIGEST)
    );
    assert!(!schema.active_digests.contains(&expected.package_digest));
    assert!(
        !schema
            .active_digests
            .contains(&expected.qualified_working_successor_digest)
    );
    assert!(
        !schema
            .active_digests
            .contains(&expected.qualified_suggestion_successor_digest)
    );
    let router = compact(include_str!("../../crates/domain/src/lib.rs"));
    let invalidation = compact(include_str!(
        "../../crates/domain/src/workflow_role_preview/staged_working/invalidation.rs"
    ));
    let admission = include_str!("../../crates/domain/src/workflow_lifecycle_admission.rs");
    let registry = include_str!("../../crates/domain/src/workflow_registry.rs");
    assert!(!admission.contains(&expected.package_digest));
    assert!(registry.contains(&expected.package_digest));
    assert!(registry.contains(r#"option_env!("TIXOLOGY_LIFECYCLE_TASK_APPROVAL_SUCCESSOR")"#));
    assert!(registry.contains(&expected.qualified_working_successor_digest));

    // The active-lease route is separate from the explicit held route.
    // Explicit hold requires one of the exact capability rows checked above.
    assert!(invalidation.contains("context[\"state\"]!=ACTIVE"));
    assert!(invalidation.contains("?6<lease.active_until"));
    for (name, row) in &expected.added_rows {
        assert_eq!(row.storage, Storage::Missing);
        assert!(row.explicit_transport.is_none());
        assert!(row.signed_evidence.is_none());
        assert_transport(row, &router, &schema.event_guard);
        assert!(!invalidation.contains(name));
    }
    let mut shapes = Vec::new();
    for (name, row) in inventory.rows.iter().chain(&expected.added_rows) {
        let Some(hold) = &row.conditional_integration_hold else {
            continue;
        };
        assert_eq!(hold.capability, "explicit-integration-hold");
        assert_named_transport(row, &hold.transport, &router, &schema.event_guard);
        assert!(row.explicit_signed_evidence.is_none());
        if let Some(legacy) = &row.ledger {
            // The single unconfirmed-resume ledger row has two routes.
            assert_eq!(legacy, &hold.ledger);
            assert_eq!(name, "integrating-hold-resume-unconfirmed");
            assert_eq!(
                row.transport.as_ref().unwrap().path,
                "working-integrator-resume"
            );
        } else {
            assert_eq!(row.storage, Storage::Missing);
            assert!(row.signed_evidence.is_none());
        }
        let action = hold
            .transport
            .path
            .strip_prefix("working-integration-hold/")
            .unwrap();
        shapes.push((action.to_owned(), ledger_row(name, row, &hold.ledger)));
    }
    assert_eq!(shapes.len(), 8);
    shapes.sort();
    let mut observed = schema.integration_hold_edges;
    observed.sort();
    assert_eq!(observed, shapes);
    assert!(router.contains(
        r#"["tasks",id,"workflow","working-integration-hold","observation",]=>operation.observe_explicit_working_integration_hold(id)"#
    ));
    for (guard, terms) in [
        (
            "proof_scope",
            &[
                "approval.artifact_event_id=claim.artifact_event_id",
                "lease.event_id=NEW.lease_event_id",
                "lease.generation=(SELECTMAX(generation)",
            ][..],
        ),
        (
            "observation_guard",
            &[
                "assigned.kind='maintainer'",
                "observer.revoked_atISNULL",
                "NEW.observed_at>=held.recorded_at",
                "NEW.actorNOTIN(held.holder,artifact.actor,ontology.actor,technical.actor)",
            ][..],
        ),
        (
            "event_guard",
            &[
                "NEW.lease_generation=lease.generation",
                "NEW.actor=lease.holderANDNEW.grant_id=lease.grant_id",
                "actor.revoked_atISNULL",
                "FROMworkflow_hold_authoritydesignated",
                "proof.checkpoint_event_idIS",
                "WHEN'ack'THENNEW.event_id",
                "observation.resolution_event_id=held.event_id",
                "workflow_working_pinned_integration_merges",
            ][..],
        ),
    ] {
        let guard = compact(&schema.integration_hold_guards[guard]);
        for term in [
            "JOINworkflow_working_profile_capabilitiescapabilityONcapability.digest=pin.digest",
            "capability.capability='explicit-integration-hold'",
        ]
        .into_iter()
        .chain(terms.iter().copied())
        {
            assert!(guard.contains(term), "explicit hold guard missing {term}");
        }
    }
    println!(
        "held successor selector: {} rows; {} explicit SQL shapes require a sealed capability; {} capability grants",
        rows.len(),
        shapes.len(),
        schema.profile_capabilities.len()
    );
}

#[test]
fn cold_inventory_rejects_a_held_successor_requiring_integration_approval() {
    let expected = HeldSuccessorInventory::read().expected_selectors();
    let edge = "invalidate-unconfirmed-integration-hold-head";
    let marker = format!("build:{edge}-transition a w:Transition");
    let (prefix, edge_source) = HELD_SUCCESSOR.split_once(&marker).unwrap();
    let mutated = edge_source.replacen(
        "w:reworkAvailable, w:freshEvent",
        "w:reworkAvailable, w:freshEvent, w:integrationAuthorized",
        1,
    );
    assert_ne!(mutated, edge_source);
    let actual =
        selector_rows(&Package::parse_turtle(&format!("{prefix}{marker}{mutated}")).unwrap());
    let error = compare_selectors(&expected, &actual).unwrap_err();
    assert!(error.starts_with(edge), "{error}");
}
