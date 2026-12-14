use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use tixology_workflow::Package;

const FIXTURE: &str = include_str!(
    "../../workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl"
);
const HELD_SUCCESSOR: &str = include_str!(
    "../../workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl"
);
const WORKING: &str =
    include_str!("../../workflow/packages/predetermined-tree-lifecycle-working-preview.ttl");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "tix-workflow-qualification-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn package(&self, name: &str, source: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, source).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn lean_path() -> PathBuf {
    if let Some(binary) = env::var_os("TIX_WORKFLOW_LEAN") {
        return fs::canonicalize(binary).unwrap();
    }
    let output = Command::new("elan")
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("lean"))
        .args(["which", "lean"])
        .output()
        .expect("install the pinned elan toolchain or set TIX_WORKFLOW_LEAN");
    let path = String::from_utf8(success(output)).unwrap();
    fs::canonicalize(path.trim()).unwrap()
}

fn command(mode: &str, package: &Path, dir: &Path, lean: &Path) -> Output {
    // Keep the same binary for this case if a concurrent Cargo build replaces its output.
    let runner = package.parent().unwrap().join("workflow-lean-under-test");
    if !runner.exists() {
        fs::copy(env!("CARGO_BIN_EXE_workflow-lean"), &runner).unwrap();
    }
    Command::new(runner)
        .arg(mode)
        .arg(package)
        .arg(dir)
        .arg("--lean")
        .arg(lean)
        // The qualification process must ignore the caller's paths and profiles.
        .env("LEAN_PATH", "/tix-qualification-test/incorrect-lean-path")
        .env(
            "LEAN_SYSROOT",
            "/tix-qualification-test/incorrect-lean-sysroot",
        )
        .env("ELAN_TOOLCHAIN", "invalid qualification toolchain override")
        .output()
        .unwrap()
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn failure(output: Output, diagnostic: &str) {
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains(diagnostic), "{error}");
}

#[test]
fn approval_fixture_qualifies_and_replays_identical_evidence() {
    let scratch = Scratch::new();
    let input = scratch.package("approval.ttl", FIXTURE);
    let first = scratch.0.join("first");
    let second = scratch.0.join("second");
    let lean = lean_path();
    success(command("qualify", &input, &first, &lean));
    let equivalent = scratch.package("equivalent.ttl", &format!("# formatting only\n{FIXTURE}"));
    std::thread::scope(|scope| {
        let replay =
            scope.spawn(|| success(command("verify-qualification", &input, &first, &lean)));
        let relabel = scope.spawn(|| success(command("qualify", &equivalent, &second, &lean)));
        cross_check_typed_ir(&first, &lean);
        replay.join().unwrap();
        relabel.join().unwrap();
    });
    for name in ["Generated.lean", "manifest.json", "qualification.json"] {
        assert_eq!(
            fs::read(first.join(name)).unwrap(),
            fs::read(second.join(name)).unwrap(),
            "{name}"
        );
    }
    assert_eq!(fs::read_dir(&first).unwrap().count(), 3);
    let receipt = fs::read_to_string(first.join("qualification.json")).unwrap();
    for field in [
        "\"manifest_sha256\"",
        "\"qualification_proof_sha256\"",
        "\"approval_model_sha256\"",
        "\"lean_commit\"",
        "\"lean_compiler_sha256\"",
        "\"leanchecker_sha256\"",
        "\"lean_runtime_libs_sha256\"",
        "\"result\": \"verified\"",
    ] {
        assert!(receipt.contains(field), "{field}");
    }
}

#[test]
fn failed_or_absent_compiler_produces_no_qualification() {
    let scratch = Scratch::new();
    let input = scratch.package("approval.ttl", FIXTURE);
    let dest = scratch.0.join("out");
    failure(
        command("qualify", &input, &dest, &scratch.0.join("missing-lean")),
        "Lean compiler",
    );
    assert!(!dest.exists());
}

fn edit_edge(source: &str, id: &str, edit: impl FnOnce(&str) -> String) -> String {
    let (before, tail) = source
        .split_once(&format!("build:{id} a w:Transition"))
        .unwrap();
    let (edge, after) = tail.split_once("\n\n").unwrap();
    format!("{before}build:{id} a w:Transition{}\n\n{after}", edit(edge))
}

fn add_edge(source: &str, event_kind: &str, guard: &str) -> String {
    format!(
        "{source}\nbuild:bypass a w:{event_kind} .\n\
         build:bypass-transition a w:Transition ;\n\
             w:from build:design-scoped ; w:role build:phase-reviewer ;\n\
             w:event build:bypass ; w:to build:ready-to-push ;\n\
             w:requireTrue w:{guard} .\n"
    )
}

#[test]
fn parser_valid_bypasses_fail_the_proof() {
    let scratch = Scratch::new();
    let lean = lean_path();
    let weaker = edit_edge(FIXTURE, "approve-task-transition", |edge| {
        edge.replace(", w:approvedTaskAuthorization", "")
    });
    let wrong_resume = edit_edge(
        FIXTURE,
        "technical-in-review-hold-resume-confirmed-transition",
        |edge| {
            edge.replace(
                "w:to build:technical-review-ready",
                "w:to build:ready-to-push",
            )
        },
    );
    let approve_without_request = format!(
        "{FIXTURE}{}",
        r#"
build:approve-without-request-transition a w:Transition ;
    w:from build:design-scoped ;
    w:role build:approver ;
    w:event build:approve-task ;
    w:to build:ready-to-push ;
    w:requireEvidence w:taskAuthorizationDecision, w:approvedTaskAuthorization ;
    w:operation w:approveTaskAuthorization ;
    w:requireTrue w:currentRevision, w:independentReviewer, w:freshEvent .
"#
    );
    let early_integration = format!(
        "{FIXTURE}{}",
        r#"
build:record-early-integration-transition a w:Transition ;
    w:from build:technical-in-review ;
    w:role build:integrator ;
    w:event build:integrate ;
    w:to build:closeout-ready ;
    w:requireEvidence w:verifiedTaskSingleParentIntegration ;
    w:operation w:recordTaskIntegration ;
    w:requireTrue w:currentRevision, w:phaseReady, w:activeRoleLease,
                  w:independentIntegrator, w:integrationAuthorized, w:freshEvent .
"#
    );
    let no_integration_guard = edit_edge(FIXTURE, "integrate-transition", |edge| {
        edge.replace(" w:integrationAuthorized,", "")
    });
    let disjoint = edit_edge(FIXTURE, "approve-technical-with-gate-transition", |edge| {
        edge.replace(
            "w:requireTrue w:currentRevision",
            "w:requireTrue w:phaseReady, w:currentRevision",
        )
    }) + r#"
build:approve-tech-bypass-transition a w:Transition ;
    w:from build:technical-in-review ;
    w:role build:technical-reviewer ;
    w:event build:approve-technical ;
    w:to build:ready-to-push ;
    w:requireFalse w:phaseReady .
"#;
    let renamed = FIXTURE.replace(
        "https://tixology.dev/workflows/reviewed-build#",
        "urn:alternate:workflow:",
    );
    for (name, source) in [
        ("working", WORKING.to_owned()),
        ("weaker", weaker),
        ("wrong-resume", wrong_resume),
        (
            "conditional",
            add_edge(FIXTURE, "SignedEvent", "currentRevision"),
        ),
        (
            "automatic",
            add_edge(FIXTURE, "AutomaticEvent", "phaseReady"),
        ),
        ("disjoint", disjoint),
        ("skip-request", approve_without_request),
        ("early-integration", early_integration),
        ("integration-without-guard", no_integration_guard),
        ("renamed", renamed),
    ] {
        Package::parse_turtle(&source)
            .unwrap_or_else(|error| panic!("{name} must reach the proof check: {error}"));
        let input = scratch.package(&format!("{name}.ttl"), &source);
        let dest = scratch.0.join(name);
        failure(
            command("qualify", &input, &dest, &lean),
            "check Generated.package = true\nis false",
        );
        assert!(!dest.exists(), "{name}");
    }
}

#[test]
fn stale_package_modified_qualification_and_missing_result_are_refused() {
    let scratch = Scratch::new();
    let input = scratch.package("approval.ttl", FIXTURE);
    let dest = scratch.0.join("out");
    let lean = lean_path();
    success(command("qualify", &input, &dest, &lean));
    let modified = FIXTURE.replace(
        "0.5.0-approval-enabled-preview",
        "0.5.1-approval-enabled-preview",
    );
    let changed = scratch.package("modified.ttl", &modified);
    assert_eq!(
        Package::parse_turtle(FIXTURE).unwrap().contract_digest(),
        Package::parse_turtle(&modified).unwrap().contract_digest()
    );
    failure(
        command("verify-qualification", &changed, &dest, &lean),
        "stale",
    );
    let manifest = dest.join("manifest.json");
    let original_manifest = fs::read_to_string(&manifest).unwrap();
    let changed_guard_digest = original_manifest.replace(
        "\"semantics_lean_sha256\": \"",
        "\"semantics_lean_sha256\": \"0",
    );
    assert_ne!(changed_guard_digest, original_manifest);
    fs::write(&manifest, changed_guard_digest).unwrap();
    failure(
        command("verify-qualification", &input, &dest, &lean),
        "stale",
    );
    fs::write(manifest, original_manifest).unwrap();
    failure(
        command(
            "verify-qualification",
            &input,
            &dest,
            &scratch.0.join("missing-lean"),
        ),
        "Lean compiler",
    );

    let receipt = dest.join("qualification.json");
    let original = fs::read_to_string(&receipt).unwrap();
    let modified = original.replace("\"result\": \"verified\"", "\"result\": \"failed\"");
    assert_ne!(original, modified);
    fs::write(&receipt, modified).unwrap();
    failure(
        command("verify-qualification", &input, &dest, &lean),
        "stale",
    );
    fs::remove_file(receipt).unwrap();
    failure(
        command("verify-qualification", &input, &dest, &lean),
        "missing qualification",
    );
}

fn cross_check_typed_ir(bundle: &Path, lean: &Path) {
    use std::fmt::Write;
    use tixology_workflow::EventKind;

    let scratch = Scratch::new();
    let run = |args: &[&str]| {
        success(
            Command::new(lean)
                .current_dir(&scratch.0)
                .env("LEAN_PATH", &scratch.0)
                .args(args)
                .output()
                .unwrap(),
        )
    };
    fs::write(
        scratch.0.join("Workflow.lean"),
        include_bytes!("../lean/Workflow.lean"),
    )
    .unwrap();
    fs::copy(
        bundle.join("Generated.lean"),
        scratch.0.join("Generated.lean"),
    )
    .unwrap();
    run(&["-t", "0", "-o", "Workflow.olean", "Workflow.lean"]);
    run(&["-t", "0", "-o", "Generated.olean", "Generated.lean"]);
    fs::write(
        scratch.0.join("CrossCheck.lean"),
        r#"import Generated
open Tixology.Workflow

def main : IO Unit := do
  for edge in Generated.package.transitions do
    IO.println ("\t".intercalate [
      edge.id, edge.fromState, edge.nextState, edge.role, edge.event,
      reprStr edge.eventKind, edge.operation.getD "-",
      ",".intercalate edge.evidence, ",".intercalate (edge.requireTrue.map reprStr),
      ",".intercalate (edge.requireFalse.map reprStr), ",".intercalate edge.boundaryFixtures
    ])
"#,
    )
    .unwrap();
    let package = Package::parse_turtle(FIXTURE).unwrap();
    let mut expected = String::new();
    for (from, role, event, edge) in package.transition_rows() {
        let list = |entries: Vec<&str>| entries.join(",");
        let guards = |entries: Vec<tixology_workflow::Guard>| {
            entries
                .iter()
                .map(|guard| format!("Tixology.Workflow.Guard.{}", guard.name()))
                .collect::<Vec<_>>()
                .join(",")
        };
        let kind = match edge.event_kind() {
            EventKind::Signed => "Tixology.Workflow.EventKind.signed",
            EventKind::Automatic => "Tixology.Workflow.EventKind.automatic",
        };
        writeln!(
            expected,
            "{}\t{from}\t{}\t{role}\t{event}\t{kind}\t{}\t{}\t{}\t{}\t{}",
            edge.id(),
            edge.next_state(),
            edge.operation().map_or("-", |op| op.name()),
            list(
                edge.evidence()
                    .iter()
                    .map(|evidence| evidence.name())
                    .collect()
            ),
            guards(edge.required_true().unwrap()),
            guards(edge.required_false().unwrap()),
            list(
                edge.boundary_fixtures()
                    .iter()
                    .map(|fixture| fixture.name())
                    .collect()
            ),
        )
        .unwrap();
    }
    let actual = run(&["-t", "0", "--run", "CrossCheck.lean"]);
    assert_eq!(String::from_utf8(actual).unwrap(), expected);

    fs::write(
        scratch.0.join("Approval.lean"),
        include_bytes!("../lean/Approval.lean"),
    )
    .unwrap();
    fs::write(
        scratch.0.join("ApprovalCases.lean"),
        include_bytes!("../lean/ApprovalCases.lean"),
    )
    .unwrap();
    run(&[
        "-t",
        "0",
        "-DwarningAsError=true",
        "-o",
        "Approval.olean",
        "Approval.lean",
    ]);
    run(&["-t", "0", "-DwarningAsError=true", "ApprovalCases.lean"]);
}

#[test]
fn held_successor_qualifies_and_replays_exact_evidence() {
    let scratch = Scratch::new();
    let input = scratch.package("held-successor.ttl", HELD_SUCCESSOR);
    let output = scratch.0.join("held-successor");
    let lean = lean_path();
    success(command("qualify", &input, &output, &lean));

    let manifest = fs::read_to_string(output.join("manifest.json")).unwrap();
    for (field, digest) in [
        (
            "package_digest",
            "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71",
        ),
        (
            "contract_digest",
            "f796b8d9c29cfd3065bf06cc4149bd5f6f5245889f6cf70a8b5d7d92896ab00b",
        ),
    ] {
        assert!(
            manifest.contains(&format!(r#""{field}": "{digest}""#)),
            "{manifest}"
        );
    }
    let receipt = fs::read_to_string(output.join("qualification.json")).unwrap();
    let manifest_sha = Sha256::digest(manifest.as_bytes());
    assert!(receipt.contains(&format!(r#""manifest_sha256": "{manifest_sha:x}""#)));
    assert!(receipt.contains(r#""result": "verified""#));
    success(command("verify-qualification", &input, &output, &lean));
    assert_eq!(
        fs::read_to_string(output.join("qualification.json")).unwrap(),
        receipt
    );
    assert_eq!(fs::read_dir(output).unwrap().count(), 3);
}

#[test]
fn quality_rules_match_lean_and_replay_in_the_kernel() {
    let output = Command::new(env!("CARGO_BIN_EXE_workflow-lean"))
        .arg("verify-quality")
        .arg("--lean")
        .arg(lean_path())
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(success(output)).unwrap(),
        "Quality proofs and 336 Rust/Lean vectors verified.\n"
    );
}
