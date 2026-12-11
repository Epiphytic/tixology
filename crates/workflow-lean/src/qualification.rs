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
    let ToolchainIdentity { compiler, checker } = identity;
    format!(
        r#"{{
  "schema_version": 1,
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
  "result": "verified"
}}
"#
    )
}

fn file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut block = [0; 16 * 1024];
    loop {
        let read = file.read(&mut block)?;
        if read == 0 {
            return Ok(format!("{:x}", hash.finalize()));
        }
        hash.update(&block[..read]);
    }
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
}

struct Toolchain {
    compiler: PathBuf,
    checker: PathBuf,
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
        if !checker.is_file() {
            return Err(io::Error::other(
                "missing bundled leanchecker in the pinned toolchain",
            ));
        }
        if !bin.parent().unwrap().join("lib/lean/Init.olean").is_file() {
            return Err(io::Error::other(
                "missing bundled Lean core library in the pinned toolchain",
            ));
        }
        Ok(Self { compiler, checker })
    }

    fn identity(&self) -> io::Result<ToolchainIdentity> {
        Ok(ToolchainIdentity {
            compiler: file_sha256(&self.compiler)?,
            checker: file_sha256(&self.checker)?,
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

    fn prove(&self, bundle: &Bundle) -> io::Result<()> {
        let dir = PrivateDirectory::create()?;
        let cwd = &dir.0;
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
            if module == "QualificationProof" {
                check_axiom_reports(&stdout)?;
            }
            if !cwd.join(object_file).is_file() {
                return Err(io::Error::other(
                    "Lean compiler did not produce a proof object",
                ));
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

fn check_axiom_reports(stdout: &str) -> io::Result<()> {
    let mut lines = stdout.lines();
    for theorem in THEOREMS {
        let prefix = format!("'Tixology.Workflow.Approval.Qualification.{theorem}' ");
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
    fn axiom_reports_require_every_named_theorem_and_only_kernel_axioms() {
        assert!(check_axiom_reports(&report("does not depend on any axioms")).is_ok());
        assert!(
            check_axiom_reports(&report(
                "depends on axioms: [propext,\n Classical.choice,\n Quot.sound]"
            ))
            .is_ok()
        );
        for forbidden in ["sorryAx", "Lean.ofReduceBool", "Unexpected.custom"] {
            assert!(
                check_axiom_reports(&report(&format!(
                    "depends on axioms: [propext, {forbidden}]"
                )))
                .is_err()
            );
        }
        assert!(check_axiom_reports("").is_err());
        assert!(
            check_axiom_reports(
                &report("does not depend on any axioms")
                    .replace("packageCertified", "aDifferentTheorem")
            )
            .is_err()
        );
    }
}
