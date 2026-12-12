use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use tixology_workflow::Package;

const PACKAGE: &str = r#"
@prefix w: <https://tixology.dev/workflow/v1#> .
@prefix p: <urn:example:flow:> .
p:package a w:Workflow ; w:version "1.0.0" ; w:initial p:ready ; w:terminal p:done .
p:ready a w:State .
p:done a w:State .
p:builder a w:Role .
p:unused a w:Role .
p:submit a w:SignedEvent .
p:unusedEvent a w:AutomaticEvent .
p:publish a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:submit ;
    w:to p:done ; w:requireTrue w:phaseReady ; w:requireEvidence w:artifact ;
    w:operation w:submitArtifact .
"#;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tix-workflow-lean-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn generate(work: &Path, source: &str, name: &str) -> (Output, PathBuf) {
    let checkout = work.join(name);
    fs::create_dir(&checkout).unwrap();
    fs::write(checkout.join("workflow.ttl"), source).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_workflow-lean"))
        .current_dir(&checkout)
        .args(["workflow.ttl", "bundle"])
        .output()
        .unwrap();
    (output, checkout.join("bundle"))
}

fn assert_success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn bundle(work: &Path, source: &str, name: &str) -> (String, String) {
    let (result, dir) = generate(work, source, name);
    assert_success(result);
    (
        fs::read_to_string(dir.join("Generated.lean")).expect("missing generated Lean"),
        fs::read_to_string(dir.join("manifest.json")).expect("missing manifest"),
    )
}

fn value<'a>(manifest: &'a str, key: &str) -> &'a str {
    let key = format!("  \"{key}\": \"");
    manifest
        .lines()
        .find_map(|line| line.strip_prefix(&key))
        .unwrap_or_else(|| panic!("missing {key}"))
        .split('"')
        .next()
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn equivalent_turtle_produces_identical_complete_bundles() {
    let scratch = Scratch::new();
    let equivalent = PACKAGE.replace("p:", "alternate:").replace(
        "alternate:ready a w:State .\nalternate:done a w:State .",
        "alternate:done a w:State .\nalternate:ready a w:State .\nalternate:ready a w:State .",
    );
    let (source, manifest) = bundle(&scratch.0, PACKAGE, "first");
    assert_eq!(
        (source.clone(), manifest.clone()),
        bundle(&scratch.0, &equivalent, "second")
    );
    assert!(source.contains("urn:example:flow:unused"));
    assert!(source.contains("urn:example:flow:unusedEvent"));
    assert!(source.contains(".phaseReady"));
    let package = Package::parse_turtle(PACKAGE).unwrap();
    assert_eq!(value(&manifest, "package_digest"), hex(package.digest()));
    assert_eq!(
        value(&manifest, "contract_digest"),
        hex(package.contract_digest())
    );
    assert_eq!(
        value(&manifest, "generated_lean_sha256"),
        hex(&Sha256::digest(source.as_bytes()))
    );
    assert_eq!(value(&manifest, "grammar"), "workflow-role-preview");
    assert_eq!(
        value(&manifest, "lean_toolchain"),
        "leanprover/lean4:v4.36.0"
    );
}

#[test]
fn version_and_semantic_changes_have_distinct_digest_effects() {
    let scratch = Scratch::new();
    let (_, original) = bundle(&scratch.0, PACKAGE, "first");
    let (_, relabeled) = bundle(&scratch.0, &PACKAGE.replace("1.0.0", "1.0.1"), "second");
    let (_, changed) = bundle(
        &scratch.0,
        &PACKAGE.replace("w:phaseReady", "w:currentRevision"),
        "third",
    );
    for key in ["package_digest", "generated_lean_sha256"] {
        assert_ne!(value(&original, key), value(&relabeled, key), "{key}");
        assert_ne!(value(&original, key), value(&changed, key), "{key}");
    }
    for key in ["contract_digest", "ir_sha256"] {
        assert_eq!(value(&original, key), value(&relabeled, key), "{key}");
        assert_ne!(value(&original, key), value(&changed, key), "{key}");
    }
}

#[test]
fn unknown_guards_fail_before_creating_the_bundle() {
    let scratch = Scratch::new();
    let changed = PACKAGE.replace("w:phaseReady", "w:unavailableFact");
    let (output, dir) = generate(&scratch.0, &changed, "invalid");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("closed schema"));
    assert!(!dir.exists());
}

const APPROVAL: &str = include_str!(
    "../../workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl"
);
const WORKING: &str =
    include_str!("../../workflow/packages/predetermined-tree-lifecycle-working-preview.ttl");
const SEMANTICS: &str = include_str!("../lean/Workflow.lean");
const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
const LEAN_VERSION: &str = "4.36.0";
const LEAN_COMMIT: &str = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9";

fn lean(dir: &Path, arguments: &[&str]) -> Vec<u8> {
    let binary = std::env::var_os("TIX_WORKFLOW_LEAN").unwrap_or("lean".into());
    let output = Command::new(binary)
        .current_dir(dir)
        .env("LEAN_PATH", dir)
        .args(arguments)
        .output()
        .expect("install the pinned Lean toolchain or set TIX_WORKFLOW_LEAN to its binary");
    assert_success(output)
}

fn prepare_semantics(dir: &Path) {
    fs::write(dir.join("Workflow.lean"), SEMANTICS).unwrap();
    fs::write(
        dir.join("lean-toolchain"),
        include_str!("../lean/lean-toolchain"),
    )
    .unwrap();
    assert_eq!(
        lean(dir, &["--short-version"]),
        format!("{LEAN_VERSION}\n").as_bytes()
    );
    assert_eq!(
        lean(dir, &["--githash"]),
        format!("{LEAN_COMMIT}\n").as_bytes()
    );
    lean(dir, &["-t", "0", "-o", "Workflow.olean", "Workflow.lean"]);
}

fn prepared_model(scratch: &Scratch, source: &str, name: &str) -> PathBuf {
    let (result, dir) = generate(&scratch.0, source, name);
    assert_success(result);
    let manifest = fs::read_to_string(dir.join("manifest.json")).unwrap();
    assert_eq!(
        value(&manifest, "semantics_lean_sha256"),
        hex(&Sha256::digest(SEMANTICS.as_bytes()))
    );
    prepare_semantics(&dir);
    lean(
        &dir,
        &["-t", "0", "-o", "Generated.olean", "Generated.lean"],
    );
    dir
}

use std::{collections::BTreeSet, fmt::Write};
use tixology_workflow::{
    Denied, EventKind, Evidence, Facts, LeaseWindow, SelectionEvent, SelectionState, Transition,
};

const LEAN_CASES: &str = r#"import Generated

open Tixology.Workflow

def outcome : Except Denied Transition → String
  | .ok transition => transition.id
  | .error .unavailable => "unavailable"
  | .error .eventKind => "event kind"
  | .error .guard => "guard"
  | .error .evidence => "evidence"

def main : IO Unit := do
"#;

fn result_name(result: Result<&Transition, Denied>) -> &str {
    match result {
        Ok(transition) => transition.id(),
        Err(Denied::Unavailable) => "unavailable",
        Err(Denied::EventKind) => "event kind",
        Err(Denied::Guard) => "guard",
        Err(Denied::Evidence) => "evidence",
    }
}

fn option(value: Option<&str>) -> String {
    value.map_or_else(|| "none".into(), |value| format!("some {value:?}"))
}

#[test]
fn typed_approval_selector_matches_pinned_lean() {
    let scratch = Scratch::new();
    let dir = prepared_model(&scratch, APPROVAL, "approval");
    let package = Package::parse_turtle(APPROVAL).unwrap();
    let stage = format!("{BUILD}technical-in-review");
    let role = format!("{BUILD}technical-reviewer");
    let action = format!("{BUILD}approve-technical");
    let unavailable = format!("{BUILD}not-an-event");
    let accepted_requests = BTreeSet::new();
    let known = BTreeSet::from(["request".to_string()]);
    let present = BTreeSet::from([Evidence::TechnicalReview]);
    let missing = BTreeSet::new();
    let lease = LeaseWindow {
        generation: "lease",
        issued_at: 100,
        expires_at: 110,
    };
    let state = SelectionState {
        stage: &stage,
        revision: 1,
        now: 105,
        last_event_at: 104,
        last_sequence: 9,
        lease: Some(lease),
        accepted_requests: &accepted_requests,
    };
    let event = SelectionEvent {
        role: &role,
        event: &action,
        kind: EventKind::Signed,
        revision: 1,
        sequence: 10,
        request_id: "request",
        lease_generation: Some("lease"),
    };
    let mut facts = Facts::new(false, true, true);
    facts.active_role_lease = true; // The typed selector overrides both fields.
    let mut source = LEAN_CASES.to_owned();
    let mut expected = String::new();
    let cases = [
        ("accepted", state, event, &present),
        ("missing evidence", state, event, &missing),
        (
            "wrong event kind",
            state,
            SelectionEvent {
                kind: EventKind::Automatic,
                ..event
            },
            &present,
        ),
        (
            "issued at",
            SelectionState {
                now: 100,
                last_event_at: 100,
                ..state
            },
            event,
            &present,
        ),
        (
            "expires at",
            SelectionState { now: 110, ..state },
            SelectionEvent {
                lease_generation: None,
                ..event
            },
            &present,
        ),
        (
            "empty generation",
            SelectionState {
                lease: Some(LeaseWindow {
                    generation: "",
                    ..lease
                }),
                ..state
            },
            SelectionEvent {
                lease_generation: Some(""),
                ..event
            },
            &present,
        ),
        (
            "expired generation precedes unavailable",
            SelectionState { now: 110, ..state },
            SelectionEvent {
                event: &unavailable,
                ..event
            },
            &present,
        ),
        (
            "unavailable",
            state,
            SelectionEvent {
                event: &unavailable,
                ..event
            },
            &present,
        ),
        (
            "clock equals last event",
            SelectionState {
                last_event_at: 105,
                ..state
            },
            event,
            &present,
        ),
        (
            "clock regressed",
            SelectionState {
                last_event_at: 106,
                ..state
            },
            event,
            &present,
        ),
        (
            "overflow",
            SelectionState {
                last_sequence: u64::MAX,
                ..state
            },
            SelectionEvent {
                sequence: 0,
                ..event
            },
            &present,
        ),
        (
            "empty request id",
            state,
            SelectionEvent {
                request_id: "",
                ..event
            },
            &present,
        ),
        (
            "duplicate request id",
            SelectionState {
                accepted_requests: &known,
                ..state
            },
            event,
            &present,
        ),
        (
            "typed revision overrides caller fact",
            state,
            SelectionEvent {
                revision: 2,
                ..event
            },
            &present,
        ),
    ];
    for (name, state, event, evidence) in cases {
        let outcome = result_name(package.evaluate_event(state, event, facts, evidence));
        writeln!(expected, "{name}: {outcome}").unwrap();
        let lease = state.lease.map_or_else(
            || "none".to_owned(),
            |lease| {
                format!(
                    "some {{ generation := {:?}, issuedAt := {}, expiresAt := {} }}",
                    lease.generation, lease.issued_at, lease.expires_at
                )
            },
        );
        let accepted: Vec<_> = state.accepted_requests.iter().collect();
        let generation = option(event.lease_generation);
        let evidence: Vec<_> = evidence.iter().map(|entry| entry.name()).collect();
        let kind = match event.kind {
            EventKind::Signed => ".signed",
            EventKind::Automatic => ".automatic",
        };
        writeln!(
            source,
            "  IO.println ({label:?} ++ outcome (evaluateEvent Generated.package\n    \
             {{ stage := {stage:?}, revision := {revision}, now := {now}, lastEventAt := {last_event}, \
             lastSequence := {last_sequence}, lease := {lease}, acceptedRequests := {accepted:?} }}\n    \
             {{ role := {role:?}, event := {action:?}, kind := {kind}, revision := {event_revision}, \
             sequence := {sequence}, requestId := {request:?}, leaseGeneration := {generation} }}\n    \
             {{ currentRevision := true, activeRoleLease := true, independentReviewer := true }} {evidence:?}))",
            label = format!("{name}: "), stage = state.stage, revision = state.revision, now = state.now,
            last_event = state.last_event_at, last_sequence = state.last_sequence, role = event.role,
            action = event.event, event_revision = event.revision, sequence = event.sequence, request = event.request_id,
        ).unwrap();
    }
    fs::write(dir.join("Cases.lean"), source).unwrap();
    assert_eq!(
        lean(&dir, &["-t", "0", "--run", "Cases.lean"]),
        expected.as_bytes()
    );
}

#[test]
fn gate_branches_use_the_same_guard_selection_as_rust() {
    let scratch = Scratch::new();
    let comparison = PACKAGE.replace(
        "w:requireTrue w:phaseReady ;",
        "w:requireTrue w:phaseReady, w:approvalGateEnabled ;",
    ) + r#"
p:publishWithoutGate a w:Transition ; w:from p:ready ; w:role p:builder ; w:event p:submit ;
    w:to p:done ; w:requireTrue w:phaseReady ; w:requireFalse w:approvalGateEnabled ;
    w:requireEvidence w:artifact ; w:operation w:submitArtifact .
"#;
    let dir = prepared_model(&scratch, &comparison, "comparison");
    let package = Package::parse_turtle(&comparison).unwrap();
    let mut source = LEAN_CASES.to_owned();
    let mut expected = String::new();
    for gate in [true, false] {
        let facts = Facts {
            phase_ready: true,
            approval_gate_enabled: gate,
            ..Facts::default()
        };
        let stage = "urn:example:flow:ready";
        let role = "urn:example:flow:builder";
        let action = "urn:example:flow:submit";
        let outcome = result_name(package.evaluate(
            stage,
            role,
            action,
            EventKind::Signed,
            facts,
            &BTreeSet::from([Evidence::Artifact]),
        ));
        writeln!(expected, "{outcome}").unwrap();
        writeln!(
            source,
            "  IO.println (outcome (evaluate Generated.package {stage:?} {role:?} {action:?} .signed \
             {{ phaseReady := true, approvalGateEnabled := {gate} }} [\"artifact\"]))"
        ).unwrap();
    }
    fs::write(dir.join("Cases.lean"), source).unwrap();
    assert_eq!(
        lean(&dir, &["-t", "0", "--run", "Cases.lean"]),
        expected.as_bytes()
    );
}

#[test]
fn working_preview_gate_parity_checks_all_guard_constructors() {
    let scratch = Scratch::new();
    let dir = prepared_model(&scratch, WORKING, "working");
    let package = Package::parse_turtle(WORKING).unwrap();
    let stage = format!("{BUILD}technical-in-review");
    let role = format!("{BUILD}technical-reviewer");
    let action = format!("{BUILD}approve-technical");
    let mut source = LEAN_CASES.to_owned();
    let mut expected = String::new();
    for gate in [true, false] {
        let facts = Facts {
            independent_reviewer: true,
            approval_gate_enabled: gate,
            ..Facts::default()
        };
        let result = package.evaluate_event(
            SelectionState {
                stage: &stage,
                revision: 1,
                now: 10,
                last_event_at: 9,
                last_sequence: 0,
                lease: Some(LeaseWindow {
                    generation: "review",
                    issued_at: 9,
                    expires_at: 11,
                }),
                accepted_requests: &BTreeSet::new(),
            },
            SelectionEvent {
                role: &role,
                event: &action,
                kind: EventKind::Signed,
                revision: 1,
                sequence: 1,
                request_id: "request",
                lease_generation: Some("review"),
            },
            facts,
            &BTreeSet::from([Evidence::TechnicalReview]),
        );
        let want = if gate {
            "approval-request-ready"
        } else {
            "ready-to-push"
        };
        assert_eq!(
            result.as_ref().unwrap().next_state(),
            format!("{BUILD}{want}")
        );
        writeln!(expected, "{}", result_name(result)).unwrap();
        writeln!(
            source,
            "  IO.println (outcome (evaluateEvent Generated.package\n    \
             {{ stage := {stage:?}, revision := 1, now := 10, lastEventAt := 9, lastSequence := 0, \
             lease := some {{ generation := \"review\", issuedAt := 9, expiresAt := 11 }}, acceptedRequests := [] }}\n    \
             {{ role := {role:?}, event := {action:?}, kind := .signed, revision := 1, sequence := 1, \
             requestId := \"request\", leaseGeneration := some \"review\" }}\n    \
             {{ independentReviewer := true, approvalGateEnabled := {gate} }} [\"technicalReview\"]))"
        ).unwrap();
    }
    fs::write(dir.join("Cases.lean"), source).unwrap();
    assert_eq!(
        lean(&dir, &["-t", "0", "--run", "Cases.lean"]),
        expected.as_bytes()
    );
}

#[test]
fn handoff_model_replays_in_the_pinned_lean_kernel() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    prepare_semantics(dir);

    for module in ["Handoff", "HandoffCases"] {
        let source = format!("{module}.lean");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("lean")
                .join(&source),
            dir.join(&source),
        )
        .unwrap();
        let reports = lean(
            dir,
            &[
                "-t",
                "0",
                "-DwarningAsError=true",
                "-o",
                &format!("{module}.olean"),
                &source,
            ],
        );
        if module == "HandoffCases" {
            check_handoff_axioms(&String::from_utf8(reports).unwrap());
        }
    }

    let prefix = String::from_utf8(lean(dir, &["--print-prefix"])).unwrap();
    let root = Path::new(prefix.trim_end());
    let bin = root.join("bin");
    assert_success(
        Command::new(bin.join("leanchecker"))
            .current_dir(dir)
            .env("PATH", &bin)
            .env("LEAN_SYSROOT", root)
            .env("LEAN_PATH", dir)
            .args(["--fresh", "HandoffCases"])
            .output()
            .expect("run leanchecker from the pinned Lean distribution"),
    );
}

fn check_handoff_axioms(reports: &str) {
    const THEOREMS: [&str; 5] = [
        "singleSuccessor",
        "replayOnly",
        "generationFenced",
        "expiredGenerationFenced",
        "occupiedSlotCannotCommit",
    ];
    let mut lines = reports.lines().peekable();
    for theorem in THEOREMS {
        let prefix = format!("'Tixology.Workflow.Handoff.{theorem}' ");
        let report = lines
            .next()
            .and_then(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("missing axiom report for {theorem}"));
        if report == "does not depend on any axioms" {
            continue;
        }
        let mut axioms = report
            .strip_prefix("depends on axioms: [")
            .unwrap_or_else(|| panic!("unexpected axiom report for {theorem}: {report}"))
            .to_owned();
        while !axioms.ends_with(']') {
            let continuation = lines
                .next_if(|line| line.starts_with(' '))
                .unwrap_or_else(|| panic!("incomplete axiom report for {theorem}"));
            axioms.push_str(continuation);
        }
        axioms.pop();
        for axiom in axioms.split(',').map(str::trim) {
            assert!(
                matches!(axiom, "propext" | "Classical.choice" | "Quot.sound"),
                "{theorem} depends on unexpected axiom {axiom}"
            );
        }
    }
    assert!(lines.next().is_none(), "unexpected axiom report: {reports}");
}
