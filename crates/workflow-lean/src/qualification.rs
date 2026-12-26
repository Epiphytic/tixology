use crate::model::Bundle;
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsStr,
    fs::{self, DirBuilder, File},
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

const WORKFLOW: &[u8] = include_bytes!("../lean/Workflow.lean");
const APPROVAL: &[u8] = include_bytes!("../lean/Approval.lean");
const PROOF: &[u8] = include_bytes!("../lean/QualificationProof.lean");
const QUALITY: &[u8] = include_bytes!("../lean/Quality.lean");
const QUALITY_PROOF: &[u8] = include_bytes!("../lean/QualityProof.lean");
const QUALITY_THEOREMS: &[&str] = &[
    "mandatoryGatePrecedes",
    "conflictPrecedesScore",
    "protectedRegressionPrecedes",
    "improvementNeedsComparison",
    "absoluteAlternativeWithoutComparison",
];
const ONTOLOGY_DRIFT: &[u8] = include_bytes!("../lean/OntologyDrift.lean");
const ONTOLOGY_DRIFT_PROOF: &[u8] = include_bytes!("../lean/OntologyDriftProof.lean");
const ONTOLOGY_DRIFT_THEOREMS: &[&str] = &[
    "diagnoseEmptyIffCheckTrue",
    "missingDeclaredSkillFailsGate",
    "enforcedSkillPolicyRejectsMissingSkill",
    "phasedSkillPolicyPermitsUndeclaredSkill",
    "mismatchedConfigFieldFailsGate",
    "unregisteredHookEventFailsGate",
    "unregisteredPluginCapabilityFailsGate",
    "unregisteredLinkedCapabilitySymbolFailsGate",
    "schemaParityMismatchFailsGate",
    "stricterPolicyMonotone",
];
const FLEET_SEPARATION: &[u8] = include_bytes!("../lean/FleetSeparation.lean");
const FLEET_SEPARATION_PROOF: &[u8] = include_bytes!("../lean/FleetSeparationProof.lean");
const FLEET_SEPARATION_THEOREMS: &[&str] = &[
    "disjointSignersImpliesThreePartySeparation",
    "noSelfApproval",
    "noSelfCloseoutByOwner",
    "noSelfCloseoutByReviewer",
    "headChangeBlocksCloseout",
    "invalidateAcceptancePreservesTaskOpenAndRoutesToReviewFix",
    "reviewFixCannotSelfApproveOrCloseout",
    "releaseAgentEnforcesAllowlistAndNoProdDeploy",
    "agentDoctorCannotMutateDelivery",
    "externalOnlySymptomsNeverFileBug",
    "independentHarnessBugStillFilesAlongsideExternal",
];
const ONTOLOGY_DRIFT_CERT_THEOREMS: &[&str] =
    &["repositorySnapshotVerified", "repositoryDiagnosticsEmpty"];
const TOOLCHAIN: &str = include_str!("../lean/lean-toolchain");
const LEAN_VERSION: &str = "4.36.0";
const LEAN_COMMIT: &str = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9";
const THEOREMS: &[&str] = &[
    "packageCertified",
    "readyRequiresRecordedApproval",
    "integrationRequiresCurrentApproval",
    "supersededApprovalCannotAuthorize",
];
const ALLOWED_AXIOMS: &[&str] = &["propext", "Classical.choice", "Quot.sound"];

pub fn run(bundle: &Bundle, output: &Path, lean: &Path, replay: bool) -> io::Result<()> {
    let toolchain = Toolchain::open(lean)?;
    let identity = toolchain.identity()?;
    let receipt = receipt(bundle, &identity);
    if replay {
        check_file(&output.join("Generated.lean"), bundle.lean.as_bytes())?;
        check_file(&output.join("manifest.json"), bundle.manifest.as_bytes())?;
        check_file(&output.join("qualification.json"), receipt.as_bytes())?;
    }

    toolchain.prove(bundle)?;
    if toolchain.identity()? != identity {
        return Err(io::Error::other(
            "Lean toolchain changed during qualification",
        ));
    }
    if !replay {
        crate::write_bundle(bundle, output, Some(&receipt))?;
    }
    Ok(())
}

pub fn verify_quality(lean: &Path) -> io::Result<()> {
    let toolchain = Toolchain::open(lean)?;
    let identity = toolchain.identity()?;
    let dir = PrivateDirectory::create()?;
    let cwd = &dir.0;
    toolchain.check_version(cwd)?;
    let cases = crate::quality_cases::render();
    for (module, source) in [
        ("Quality", QUALITY),
        ("QualityProof", QUALITY_PROOF),
        ("QualityCases", cases.lean.as_bytes()),
    ] {
        check_frozen_source(source)?;
        let stdout = toolchain.compile(cwd, module, source)?;
        if module == "QualityProof" {
            check_axiom_reports(&stdout, "Tixology.Quality", QUALITY_THEOREMS)?;
        }
    }
    toolchain.execute(
        &toolchain.checker,
        cwd,
        &["--fresh", "QualityProof"],
        "quality proof kernel replay",
    )?;
    if toolchain.identity()? != identity {
        return Err(io::Error::other(
            "Lean toolchain changed during qualification",
        ));
    }
    println!(
        "Quality proofs and {} Rust/Lean vectors verified.",
        cases.count
    );
    Ok(())
}

pub fn verify_budget(lean: &Path) -> io::Result<()> {
    let toolchain = Toolchain::open(lean)?;
    let identity = toolchain.identity()?;
    let dir = PrivateDirectory::create()?;
    let cwd = &dir.0;
    toolchain.check_version(cwd)?;
    let model = include_bytes!("../lean/Budget.lean");
    check_frozen_source(model)?;
    let output = toolchain.compile(cwd, "Budget", model)?;
    check_axiom_reports(
        &output,
        "Tixology.Budget",
        &[
            "admissionPreservesCeiling",
            "lastReservationSerializes",
            "unknownConservesCharge",
            "overrunBlocks",
            "repeatWithoutProgressSuspends",
        ],
    )?;
    let cases = crate::budget::render();
    check_frozen_source(cases.as_bytes())?;
    toolchain.compile(cwd, "BudgetCases", cases.as_bytes())?;
    toolchain.execute(
        &toolchain.checker,
        cwd,
        &["--fresh", "Budget"],
        "budget proof kernel replay",
    )?;
    if toolchain.identity()? != identity {
        return Err(io::Error::other(
            "Lean toolchain changed during budget qualification",
        ));
    }
    println!("Budget proofs and Rust/Lean vectors verified.");
    Ok(())
}

pub fn verify_ratchet(lean: &Path) -> io::Result<()> {
    let toolchain = Toolchain::open(lean)?;
    let identity = toolchain.identity()?;
    let dir = PrivateDirectory::create()?;
    let cwd = &dir.0;
    toolchain.check_version(cwd)?;
    let (cases, count) = crate::ratchet::render();
    for (module, source) in [
        ("Ratchet", include_bytes!("../lean/Ratchet.lean").as_slice()),
        (
            "RatchetProof",
            include_bytes!("../lean/RatchetProof.lean").as_slice(),
        ),
        ("RatchetCases", cases.as_bytes()),
    ] {
        check_frozen_source(source)?;
        let stdout = toolchain.compile(cwd, module, source)?;
        if module == "RatchetProof" {
            check_axiom_reports(
                &stdout,
                "Tixology.Ratchet",
                &[
                    "floorMonotone",
                    "floorAtMostTarget",
                    "singleOutlierCannotRaiseFloor",
                    "duplicateCannotAdvance",
                    "changedSeriesClearsWindow",
                ],
            )?;
        }
    }
    toolchain.execute(
        &toolchain.checker,
        cwd,
        &["--fresh", "RatchetProof"],
        "ratchet proof kernel replay",
    )?;
    if toolchain.identity()? != identity {
        return Err(io::Error::other(
            "Lean toolchain changed during ratchet qualification",
        ));
    }
    println!("Ratchet proofs and {count} Rust/Lean observations verified.");
    Ok(())
}

pub fn verify_agent_knowledge(lean: &Path) -> io::Result<()> {
    let toolchain = Toolchain::open(lean)?;
    let identity = toolchain.identity()?;
    let dir = PrivateDirectory::create()?;
    let cwd = &dir.0;
    toolchain.check_version(cwd)?;
    let (cases, count) = crate::agent_knowledge_cases::render()?;
    let proof = include_str!("../lean/AgentKnowledgeProof.lean");
    let theorems: Vec<_> = proof
        .lines()
        .filter_map(|line| line.strip_prefix("theorem "))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    if theorems.is_empty() {
        return Err(io::Error::other("missing agent knowledge theorems"));
    }
    for (module, source) in [
        (
            "AgentKnowledge",
            include_bytes!("../lean/AgentKnowledge.lean").as_slice(),
        ),
        ("AgentKnowledgeProof", proof.as_bytes()),
        ("AgentKnowledgeCases", cases.as_bytes()),
    ] {
        check_frozen_source(source)?;
        let stdout = toolchain.compile(cwd, module, source)?;
        if module == "AgentKnowledgeProof" {
            check_axiom_reports(&stdout, "Tixology.AgentKnowledge", &theorems)?;
        }
        if module == "AgentKnowledgeCases" {
            let names: Vec<_> = (1..=count)
                .map(|number| format!("vector{number}"))
                .collect();
            let names: Vec<_> = names.iter().map(String::as_str).collect();
            check_axiom_reports(&stdout, "Tixology.AgentKnowledge.Cases", &names)?;
        }
    }
    toolchain.execute(
        &toolchain.checker,
        cwd,
        &["--fresh", "AgentKnowledgeCases"],
        "agent knowledge kernel replay",
    )?;
    if toolchain.identity()? != identity {
        return Err(io::Error::other(
            "Lean toolchain changed during agent knowledge qualification",
        ));
    }
    println!("Agent knowledge proofs and {count} shared vectors verified.");
    Ok(())
}

pub fn verify_fleet_separation(lean: &Path) -> io::Result<()> {
    let toolchain = Toolchain::open(lean)?;
    let identity = toolchain.identity()?;
    let dir = PrivateDirectory::create()?;
    let cwd = &dir.0;
    toolchain.check_version(cwd)?;
    let cases = crate::fleet_separation::render();
    let case_names: Vec<_> = (1..=cases.count)
        .map(|number| format!("vector{number}"))
        .collect();
    let case_refs: Vec<_> = case_names.iter().map(String::as_str).collect();
    for (module, source) in [
        ("FleetSeparation", FLEET_SEPARATION),
        ("FleetSeparationProof", FLEET_SEPARATION_PROOF),
        ("FleetSeparationCases", cases.lean.as_bytes()),
    ] {
        check_frozen_source(source)?;
        let stdout = toolchain.compile(cwd, module, source)?;
        if module == "FleetSeparationProof" {
            check_axiom_reports(
                &stdout,
                "Tixology.FleetSeparation",
                FLEET_SEPARATION_THEOREMS,
            )?;
        }
    }
    toolchain.execute(
        &toolchain.checker,
        cwd,
        &["--fresh", "FleetSeparationProof"],
        "fleet separation proof kernel replay",
    )?;
    toolchain.execute(
        &toolchain.checker,
        cwd,
        &["--fresh", "FleetSeparationCases"],
        "fleet separation cases kernel replay",
    )?;
    if toolchain.identity()? != identity {
        return Err(io::Error::other(
            "Lean toolchain changed during fleet separation qualification",
        ));
    }
    println!(
        "Fleet separation proofs ({} theorems) and {} differential vectors verified.",
        FLEET_SEPARATION_THEOREMS.len(),
        case_refs.len(),
    );
    Ok(())
}

pub fn verify_ontology_drift(
    repo_root: &Path,
    policy: crate::ontology_drift::DriftPolicy,
    bundle_dir: Option<&Path>,
    lean: &Path,
) -> io::Result<()> {
    let toolchain = Toolchain::open(lean)?;
    let identity = toolchain.identity()?;
    let dir = PrivateDirectory::create()?;
    let cwd = &dir.0;
    toolchain.check_version(cwd)?;

    for (module, source) in [
        ("OntologyDrift", ONTOLOGY_DRIFT),
        ("OntologyDriftProof", ONTOLOGY_DRIFT_PROOF),
    ] {
        check_frozen_source(source)?;
        let stdout = toolchain.compile(cwd, module, source)?;
        if module == "OntologyDriftProof" {
            check_axiom_reports(&stdout, "Tixology.OntologyDrift", ONTOLOGY_DRIFT_THEOREMS)?;
        }
    }
    toolchain.execute(
        &toolchain.checker,
        cwd,
        &["--fresh", "OntologyDriftProof"],
        "ontology drift proof kernel replay",
    )?;

    let bundle = crate::ontology_drift::render_bundle(repo_root, policy)?;
    if let Some(exported_dir) = bundle_dir {
        crate::ontology_drift::verify_bundle_dir(&bundle, exported_dir)?;
    }
    toolchain.compile(cwd, "GeneratedDrift", bundle.lean.as_bytes())?;

    let certificate = r#"import OntologyDrift
import OntologyDriftProof
import GeneratedDrift

namespace Tixology.OntologyDrift.Certificate

set_option maxRecDepth 8192
set_option maxHeartbeats 1200000

theorem repositorySnapshotVerified :
    checkSnapshot Generated.policy Generated.snapshot = true := by decide

theorem repositoryDiagnosticsEmpty :
    diagnoseSnapshot Generated.policy Generated.snapshot = [] := by
  have hEmpty : (diagnoseSnapshot Generated.policy Generated.snapshot).isEmpty = true := by
    rw [diagnoseEmptyIffCheckTrue, repositorySnapshotVerified]
  exact List.isEmpty_iff.mp hEmpty

#print axioms repositorySnapshotVerified
#print axioms repositoryDiagnosticsEmpty

end Tixology.OntologyDrift.Certificate
"#;

    let cert_result = toolchain
        .compile(cwd, "DriftCertificate", certificate.as_bytes())
        .and_then(|stdout| {
            check_axiom_reports(
                &stdout,
                "Tixology.OntologyDrift.Certificate",
                ONTOLOGY_DRIFT_CERT_THEOREMS,
            )?;
            toolchain.execute(
                &toolchain.checker,
                cwd,
                &["--fresh", "DriftCertificate"],
                "ontology drift certificate kernel replay",
            )
        });

    if toolchain.identity()? != identity {
        return Err(io::Error::other(
            "Lean toolchain changed during ontology drift qualification",
        ));
    }

    if !bundle.diagnostics.is_empty() || cert_result.is_err() {
        let mut msg = String::from("ontology drift verification failed");
        if !bundle.diagnostics.is_empty() {
            msg.push_str("\nRust diagnostics:");
            for d in &bundle.diagnostics {
                msg.push_str(&format!("\n  [{}] {}: {}", d.code, d.subject, d.detail));
            }
        }
        if let Err(err) = cert_result {
            msg.push_str(&format!("\nLean kernel: {err}"));
        }
        return Err(io::Error::other(msg));
    }

    for warning in &bundle.warnings {
        eprintln!("warning: {warning}");
    }
    println!(
        "Ontology drift proofs ({} theorems) and repository snapshot verified ({} capabilities, {} tracked, {} plugins, {} hook events, {} harness mappings, {} agent-turn skills, {} code links).",
        ONTOLOGY_DRIFT_THEOREMS.len(),
        bundle.snapshot.ontology.capability_count,
        bundle.snapshot.capabilities.len(),
        bundle.snapshot.plugins.len(),
        bundle.snapshot.hooks.len(),
        bundle.snapshot.harness_mappings.len(),
        bundle.snapshot.agent_turn_skills.len(),
        bundle.snapshot.code_links.len(),
    );
    Ok(())
}

pub fn verify_graph_safety(lean: &Path) -> io::Result<()> {
    const MODEL: &[u8] = include_bytes!("../lean/GraphSafety.lean");
    const VECTORS: &str = include_str!("../../../qa/fixtures/graph-safety.tsv");
    const THEOREMS: &[&str] = &[
        "sound",
        "preserves",
        "fixed_closed",
        "complete_at_fixpoint",
        "feasible_supported",
        "conditional_supported",
        "infeasible_excludes_upper",
        "infeasible_excludes_subset",
        "entails_monotone",
    ];
    let toolchain = Toolchain::open(lean)?;
    let identity = toolchain.identity()?;
    let directory = PrivateDirectory::create()?;
    let cwd = &directory.0;
    toolchain.check_version(cwd)?;
    check_frozen_source(MODEL)?;
    toolchain.compile(cwd, "GraphSafety", MODEL)?;

    let mut reports = String::from("import GraphSafety\n");
    for theorem in THEOREMS {
        reports.push_str(&format!("#print axioms GraphSafety.{theorem}\n"));
    }
    let report = toolchain.compile(cwd, "GraphSafetyReports", reports.as_bytes())?;
    check_axiom_reports(&report, "GraphSafety", THEOREMS)?;
    toolchain.execute(
        &toolchain.checker,
        cwd,
        &["--fresh", "GraphSafety"],
        "graph safety proof kernel replay",
    )?;

    fs::write(cwd.join("graph-safety.tsv"), VECTORS)?;
    let count = VECTORS
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count();
    let run = toolchain.execute(
        &toolchain.compiler,
        cwd,
        &["--run", "GraphSafety.lean", "graph-safety.tsv"],
        "graph safety vector replay",
    )?;
    if count == 0 || run != format!("{count} graph vectors verified\n") {
        return Err(io::Error::other("incomplete graph safety vector replay"));
    }
    if toolchain.identity()? != identity {
        return Err(io::Error::other(
            "Lean toolchain changed during graph safety qualification",
        ));
    }
    println!("Graph safety proofs and {count} shared vectors verified.");
    Ok(())
}

fn receipt(bundle: &Bundle, identity: &ToolchainIdentity) -> String {
    let hashes = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let manifest = hashes(bundle.manifest.as_bytes());
    let generated = hashes(bundle.lean.as_bytes());
    let workflow = hashes(WORKFLOW);
    let approval = hashes(APPROVAL);
    let proof = hashes(PROOF);
    let mut harness = Sha256::new();
    harness.update(include_bytes!("main.rs"));
    harness.update([0]);
    harness.update(include_bytes!("qualification.rs"));
    let harness = format!("{:x}", harness.finalize());
    let toolchain = TOOLCHAIN.trim_end();
    let ToolchainIdentity {
        compiler,
        checker,
        runtime_libs,
    } = identity;
    format!(
        r#"{{
  "schema_version": 2,
  "manifest_sha256": "{manifest}",
  "generated_lean_sha256": "{generated}",
  "workflow_model_sha256": "{workflow}",
  "approval_model_sha256": "{approval}",
  "qualification_proof_sha256": "{proof}",
  "qualification_harness_sha256": "{harness}",
  "lean_toolchain": "{toolchain}",
  "lean_commit": "{LEAN_COMMIT}",
  "lean_compiler_sha256": "{compiler}",
  "leanchecker_sha256": "{checker}",
  "lean_runtime_libs_sha256": "{runtime_libs}",
  "result": "verified"
}}
"#
    )
}

fn file_sha256(path: &Path) -> io::Result<sha2::digest::Output<Sha256>> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut block = [0; 16 * 1024];
    loop {
        let read = file.read(&mut block)?;
        if read == 0 {
            return Ok(hash.finalize());
        }
        hash.update(&block[..read]);
    }
}

/// Hash all installed runtime files, including native libraries and Lean's
/// compiled imports. Names are relative to the distribution's lib directory.
fn runtime_libs_sha256(root: &Path) -> io::Result<String> {
    if !fs::symlink_metadata(root)?.is_dir() {
        return Err(io::Error::other(
            "Lean runtime lib must be a real directory",
        ));
    }
    let root = fs::canonicalize(root)?;
    let mut hash = Sha256::new();
    hash.update(b"tixology-workflow-lean-runtime-libs-v1\0");
    hash_runtime_directory(&root, &root, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn hash_runtime_directory(root: &Path, directory: &Path, hash: &mut Sha256) -> io::Result<()> {
    let mut entries = fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_unstable_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type()?;
        let marker = if kind.is_dir() {
            b'D'
        } else if kind.is_file() {
            b'F'
        } else if kind.is_symlink() {
            b'L'
        } else {
            return Err(io::Error::other(format!(
                "unsupported Lean runtime file {}",
                path.display()
            )));
        };
        hash.update([marker]);
        hash_runtime_path(root, &path, hash)?;
        match marker {
            b'D' => hash_runtime_directory(root, &path, hash)?,
            b'F' => hash.update(file_sha256(&path)?),
            b'L' => {
                // Hash the link target as well as the contents of that target
                // under its own entry. Do not trust libraries outside this tree.
                let target = fs::canonicalize(path)?;
                hash_runtime_path(root, &target, hash)?;
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn hash_runtime_path(root: &Path, path: &Path, hash: &mut Sha256) -> io::Result<()> {
    let relative = path.strip_prefix(root).map_err(|_| {
        io::Error::other(format!("Lean runtime path escapes lib: {}", path.display()))
    })?;
    let name = relative
        .to_str()
        .ok_or_else(|| io::Error::other("Lean runtime path is not UTF-8"))?;
    hash.update((name.len() as u64).to_le_bytes());
    hash.update(name.as_bytes());
    Ok(())
}

fn check_file(path: &Path, expected: &[u8]) -> io::Result<()> {
    let metadata = fs::metadata(path).map_err(|error| {
        io::Error::other(format!(
            "missing qualification file {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file() || metadata.len() != expected.len() as u64 {
        return Err(io::Error::other(format!(
            "stale qualification file {}",
            path.display()
        )));
    }
    let mut actual = Vec::with_capacity(expected.len());
    File::open(path)?
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut actual)?;
    if actual != expected {
        return Err(io::Error::other(format!(
            "stale qualification file {}",
            path.display()
        )));
    }
    Ok(())
}

#[derive(Eq, PartialEq)]
struct ToolchainIdentity {
    compiler: String,
    checker: String,
    runtime_libs: String,
}

struct Toolchain {
    compiler: PathBuf,
    checker: PathBuf,
    root: PathBuf,
}

impl Toolchain {
    fn open(lean: &Path) -> io::Result<Self> {
        if !lean.is_absolute() {
            return Err(io::Error::other("Lean compiler path must be absolute"));
        }
        let compiler = fs::canonicalize(lean)
            .map_err(|error| io::Error::other(format!("Lean compiler: {error}")))?;
        let bin = compiler
            .parent()
            .filter(|path| path.file_name() == Some(OsStr::new("bin")));
        let Some(bin) = bin.filter(|_| compiler.file_name() == Some(OsStr::new("lean"))) else {
            return Err(io::Error::other(
                "use the Lean compiler in the pinned release's bin directory",
            ));
        };
        let checker = bin.join("leanchecker");
        if !fs::symlink_metadata(&checker).is_ok_and(|metadata| metadata.is_file()) {
            return Err(io::Error::other(
                "missing bundled leanchecker in the pinned toolchain",
            ));
        }
        let root = bin.parent().unwrap().to_owned();
        if !root.join("lib/lean/Init.olean").is_file() {
            return Err(io::Error::other(
                "missing bundled Lean core library in the pinned toolchain",
            ));
        }
        Ok(Self {
            compiler,
            checker,
            root,
        })
    }

    fn identity(&self) -> io::Result<ToolchainIdentity> {
        Ok(ToolchainIdentity {
            compiler: format!("{:x}", file_sha256(&self.compiler)?),
            checker: format!("{:x}", file_sha256(&self.checker)?),
            runtime_libs: runtime_libs_sha256(&self.root.join("lib"))?,
        })
    }

    fn execute(
        &self,
        binary: &Path,
        cwd: &Path,
        arguments: &[&str],
        step: &str,
    ) -> io::Result<String> {
        let result = Command::new(binary)
            .env_clear()
            .env("PATH", self.compiler.parent().unwrap())
            .env("LEAN_PATH", cwd)
            .env("LEAN_SYSROOT", &self.root)
            .env("LC_ALL", "C")
            .current_dir(cwd)
            .stdin(Stdio::null())
            .args(arguments)
            .output()
            .map_err(|error| io::Error::other(format!("{step}: {error}")))?;
        if !result.status.success() || !result.stderr.is_empty() {
            return Err(io::Error::other(format!(
                "{step} failed ({}): {}{}",
                result.status,
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr),
            )));
        }
        String::from_utf8(result.stdout).map_err(io::Error::other)
    }

    fn check_version(&self, cwd: &Path) -> io::Result<()> {
        let version = self.execute(
            &self.compiler,
            cwd,
            &["--short-version"],
            "Lean compiler version",
        )?;
        let commit = self.execute(&self.compiler, cwd, &["--githash"], "Lean compiler commit")?;
        if version.trim() != LEAN_VERSION || commit.trim() != LEAN_COMMIT {
            return Err(io::Error::other(
                "Lean compiler does not match the pinned version and source commit",
            ));
        }
        Ok(())
    }

    fn compile(&self, cwd: &Path, module: &str, source: &[u8]) -> io::Result<String> {
        let source_file = format!("{module}.lean");
        let object_file = format!("{module}.olean");
        fs::write(cwd.join(&source_file), source)?;
        let stdout = self.execute(
            &self.compiler,
            cwd,
            &[
                "-t",
                "0",
                "-DwarningAsError=true",
                "-o",
                &object_file,
                &source_file,
            ],
            &format!("qualification proof ({module})"),
        )?;
        if !cwd.join(object_file).is_file() {
            return Err(io::Error::other(
                "Lean compiler did not produce a proof object",
            ));
        }
        Ok(stdout)
    }

    fn prove(&self, bundle: &Bundle) -> io::Result<()> {
        let dir = PrivateDirectory::create()?;
        let cwd = &dir.0;
        self.check_version(cwd)?;
        for (module, source) in [
            ("Workflow", WORKFLOW),
            ("Generated", bundle.lean.as_bytes()),
            ("Approval", APPROVAL),
            ("QualificationProof", PROOF),
        ] {
            // Only frozen modules contain Lean commands. Generated identifiers are
            // fixed and all RDF-derived strings are escaped as literal data.
            if module != "Generated" {
                check_frozen_source(source)?;
            }
            let stdout = self.compile(cwd, module, source)?;
            if module == "QualificationProof" {
                check_axiom_reports(
                    &stdout,
                    "Tixology.Workflow.Approval.Qualification",
                    THEOREMS,
                )?;
            }
        }
        self.execute(
            &self.checker,
            cwd,
            &["--fresh", "QualificationProof"],
            "qualification proof kernel replay",
        )?;
        Ok(())
    }
}

fn check_frozen_source(source: &[u8]) -> io::Result<()> {
    let source = std::str::from_utf8(source).map_err(io::Error::other)?;
    let forbidden = [
        "sorry",
        "admit",
        "axiom",
        "native_decide",
        "implemented_by",
        "extern",
        "unsafe",
        "elab",
        "elab_rules",
        "macro",
        "macro_rules",
        "run_tac",
        "eval",
    ];
    if let Some(token) = source
        .split(|character: char| !character.is_alphanumeric() && character != '_')
        .find(|token| forbidden.contains(token))
    {
        return Err(io::Error::other(format!(
            "forbidden token in frozen qualification source: {token}"
        )));
    }
    Ok(())
}

fn check_axiom_reports(stdout: &str, namespace: &str, theorems: &[&str]) -> io::Result<()> {
    let mut lines = stdout.lines();
    for theorem in theorems {
        let prefix = format!("'{namespace}.{theorem}' ");
        let Some(report) = lines.next().and_then(|line| line.strip_prefix(&prefix)) else {
            return Err(io::Error::other(format!(
                "missing qualification axiom report for {theorem}"
            )));
        };
        if report == "does not depend on any axioms" {
            continue;
        }
        let Some(start) = report.strip_prefix("depends on axioms: [") else {
            return Err(io::Error::other(format!(
                "invalid qualification axiom report for {theorem}"
            )));
        };
        let mut axioms = start.to_owned();
        while !axioms.ends_with(']') {
            let continuation = lines
                .next()
                .filter(|line| line.starts_with(' '))
                .ok_or_else(|| {
                    io::Error::other(format!("unterminated axiom report for {theorem}"))
                })?;
            axioms.push_str(continuation);
        }
        axioms.pop();
        if !axioms
            .split(',')
            .all(|name| ALLOWED_AXIOMS.contains(&name.trim()))
        {
            return Err(io::Error::other(format!(
                "forbidden qualification axiom for {theorem}: {axioms}"
            )));
        }
    }
    if lines.next().is_some() {
        return Err(io::Error::other(
            "unexpected output in qualification axiom reports",
        ));
    }
    Ok(())
}

struct PrivateDirectory(PathBuf);

impl PrivateDirectory {
    fn create() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = fs::canonicalize(env::temp_dir())?;
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        loop {
            let path = root.join(format!(
                "tix-workflow-qualification-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "cannot remove qualification directory {}: {error}",
                self.0.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(axioms: &str) -> String {
        THEOREMS
            .iter()
            .map(|theorem| {
                format!("'Tixology.Workflow.Approval.Qualification.{theorem}' {axioms}\n")
            })
            .collect()
    }

    #[test]
    fn qualification_receipt_detects_library_changes_with_unchanged_executables() {
        let fixture = PrivateDirectory::create().unwrap();
        let root = &fixture.0;
        let bin = root.join("bin");
        let lib = root.join("lib/lean");
        fs::create_dir(&bin).unwrap();
        fs::create_dir_all(&lib).unwrap();
        fs::write(bin.join("lean"), "unchanged executable").unwrap();
        fs::write(bin.join("leanchecker"), "unchanged checker").unwrap();
        fs::write(lib.join("Init.olean"), "original core").unwrap();
        fs::write(lib.join("libleanshared.dylib"), "original kernel").unwrap();
        let toolchain = Toolchain::open(&bin.join("lean")).unwrap();
        let bundle = Bundle {
            lean: String::new(),
            manifest: String::new(),
        };
        let original = receipt(&bundle, &toolchain.identity().unwrap());
        fs::write(lib.join("libleanshared.dylib"), "modified kernel").unwrap();
        let changed_kernel = receipt(&bundle, &toolchain.identity().unwrap());
        assert!(
            original != changed_kernel,
            "changed kernel must stale the receipt"
        );
        fs::write(lib.join("libleanshared.dylib"), "original kernel").unwrap();
        fs::write(lib.join("Init.olean"), "different core").unwrap();
        let changed_core = receipt(&bundle, &toolchain.identity().unwrap());
        assert!(
            original != changed_core,
            "changed core file must stale the receipt"
        );
    }

    #[test]
    fn axiom_reports_require_every_named_theorem_and_only_kernel_axioms() {
        let check = |stdout: &str| {
            check_axiom_reports(stdout, "Tixology.Workflow.Approval.Qualification", THEOREMS)
        };
        assert!(check(&report("does not depend on any axioms")).is_ok());
        assert!(
            check(&report(
                "depends on axioms: [propext,\n Classical.choice,\n Quot.sound]"
            ))
            .is_ok()
        );
        for forbidden in ["sorryAx", "Lean.ofReduceBool", "Unexpected.custom"] {
            assert!(
                check(&report(&format!(
                    "depends on axioms: [propext, {forbidden}]"
                )))
                .is_err()
            );
        }
        assert!(check("").is_err());
        assert!(
            check(
                &report("does not depend on any axioms")
                    .replace("packageCertified", "aDifferentTheorem")
            )
            .is_err()
        );
    }
}
