use super::*;
use clap::{Args as ClapArgs, ValueEnum};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    process::{Command as GitCommand, Stdio},
};

const MAX_PATCH_BYTES: usize = 32 * 1024;
const WORKFLOW: &str = "https://tixology.dev/workflows/reviewed-build#";

#[derive(Clone, Copy, ValueEnum)]
enum Stage {
    Ontology,
    Technical,
}

impl Stage {
    fn transition(self) -> (&'static str, &'static str) {
        match self {
            Self::Ontology => ("approve-ontology-transition", "ontology-ready"),
            Self::Technical => ("approve-tix-transition", "tix-ready"),
        }
    }
}

#[derive(ClapArgs)]
pub(super) struct Args {
    task: String,
    stage: Stage,
    /// SHA-256 of the artifact inspected by the reviewer
    #[arg(long)]
    artifact: String,
    /// Stable key for retrying the same signed decision
    #[arg(long)]
    operation_key: String,
    /// Event ID of the ontology approval, required for technical review
    #[arg(long)]
    ontology_event: Option<String>,
    /// Findings from review of the named artifact
    #[arg(long)]
    findings: String,
    /// Trusted local repository containing the declared base and head
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn git(repo: &Path) -> GitCommand {
    let mut git = GitCommand::new("git");
    git.current_dir(repo)
        .env_clear()
        .env("PATH", env::var_os("PATH").unwrap_or_default())
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .args([
            "--no-pager",
            "--no-replace-objects",
            "-c",
            "protocol.allow=never",
            "-c",
            "core.quotePath=true",
            "-c",
            "diff.suppressBlankEmpty=false",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    git
}

fn verify_patch(repo: &Path, base: &str, head: &str, patch: &[u8]) -> Result<()> {
    for commit in [base, head] {
        if !(lower_hex(commit, 40) || lower_hex(commit, 64)) {
            return Err("artifact commit ID must be lowercase full hexadecimal".into());
        }
        let revision = format!("{commit}^{{commit}}");
        let object = git(repo)
            .args(["rev-parse", "--verify", "--end-of-options", &revision])
            .output()?;
        if !object.status.success() || object.stdout.strip_suffix(b"\n") != Some(commit.as_bytes())
        {
            return Err(
                format!("{commit} is not a local Git commit with that exact object ID").into(),
            );
        }
    }

    if diff_matches(repo, base, head, patch, "--full-index")?
        || diff_matches(repo, base, head, patch, "--no-full-index")?
    {
        Ok(())
    } else {
        Err("stored patch does not match the local Git commit diff".into())
    }
}

fn diff_matches(repo: &Path, base: &str, head: &str, patch: &[u8], index: &str) -> Result<bool> {
    let mut diff = git(repo)
        .args([
            "diff",
            "--binary",
            index,
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--diff-algorithm=myers",
            "--indent-heuristic",
            "--find-renames=50%",
            "--no-relative",
            "-U3",
            "--inter-hunk-context=0",
            "-O/dev/null",
            "--submodule=short",
            "--ignore-submodules=none",
            base,
            head,
            "--",
        ])
        .stdout(Stdio::piped())
        .spawn()?;
    let stdout = diff.stdout.take().ok_or("missing Git diff output")?;
    let mut output = Vec::with_capacity(patch.len());
    let read = stdout.take(patch.len() as u64 + 1).read_to_end(&mut output);
    if read.is_err() || output.len() > patch.len() {
        let _ = diff.kill();
    }
    let status = diff.wait()?;
    read?;
    if output.len() > patch.len() {
        return Ok(false);
    }
    if !status.success() {
        return Err("could not compute a diff from the local Git objects".into());
    }
    Ok(output == patch)
}

impl Args {
    pub(super) fn request(
        self,
        fetch: impl FnOnce(Request) -> std::result::Result<Value, CliError>,
    ) -> std::result::Result<Request, CliError> {
        validate_id(&self.task).map_err(input_error)?;
        validate_id(&self.operation_key).map_err(input_error)?;
        if !lower_hex(&self.artifact, 64) {
            return Err(input_error("expected a lowercase artifact SHA-256"));
        }
        if matches!(self.stage, Stage::Technical) != self.ontology_event.is_some() {
            return Err(input_error(
                "only technical review requires --ontology-event",
            ));
        }
        if self.findings.trim().is_empty() || self.findings.len() > 4096 {
            return Err(input_error("review findings must be 1 to 4096 bytes"));
        }

        let route = format!("/tasks/{}/workflow", self.task);
        let artifact = fetch(Request::new(
            Method::GET,
            format!("{route}/artifacts/{}", self.artifact),
            None,
        ))?;
        let patch = artifact["patch"]
            .as_str()
            .ok_or_else(|| failure("missing workflow artifact patch"))?;
        if artifact["task_id"] != self.task
            || artifact["sha256"] != self.artifact
            || artifact["bytes"] != patch.len()
            || patch.is_empty()
            || patch.len() > MAX_PATCH_BYTES
            || format!("{:x}", Sha256::digest(patch.as_bytes())) != self.artifact
        {
            return Err(failure(
                "workflow artifact does not match the requested task or digest",
            ));
        }

        let base = artifact["base"]
            .as_str()
            .ok_or_else(|| failure("missing artifact base"))?;
        let head = artifact["head"]
            .as_str()
            .ok_or_else(|| failure("missing artifact head"))?;
        verify_patch(&self.repo, base, head, patch.as_bytes()).map_err(input_error)?;

        let (transition, state) = self.stage.transition();
        Ok(Request::post(
            format!("{route}/events"),
            json!({
                "idempotency_key": self.operation_key,
                "workflow_digest": artifact["workflow_digest"],
                "transition": format!("{WORKFLOW}{transition}"),
                "expected_state": format!("{WORKFLOW}{state}"),
                "expected_revision": artifact["work_revision"],
                "review": {
                    "artifact_event_id": artifact["event_id"],
                    "ontology_event_id": self.ontology_event,
                    "base": base,
                    "head": head,
                    "sha256": self.artifact,
                    "verification": "localGitDiff",
                    "findings": self.findings,
                },
            }),
        ))
    }
}
