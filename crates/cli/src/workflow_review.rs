use super::*;
#[cfg(feature = "workflow-role-preview")]
use crate::{
    workflow_build::DIGEST as BUILD_DISPATCH_PREVIEW_DIGEST,
    workflow_hold::DIGEST as HOLD_PREVIEW_DIGEST,
    workflow_integration::{
        CHANGED_HEAD_PREVIEW_DIGEST, CLOSEOUT_PREVIEW_DIGEST, INTEGRATION_PREVIEW_DIGEST,
        MERGE_RECOVERY_DIGEST, PHASE_CHILD_PREVIEW_DIGEST, SINGLE_PARENT_PREVIEW_DIGEST,
    },
    workflow_task_authorization::DIGEST as TASK_AUTHORIZATION_DIGEST,
};
use clap::{Args as ClapArgs, ValueEnum};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    process::{Command as GitCommand, Stdio},
};

#[cfg(feature = "workflow-role-preview")]
#[path = "workflow_review_attachment.rs"]
mod attachment;

const MAX_PATCH_BYTES: usize = 32 * 1024;
pub(super) const WORKFLOW: &str = "https://tixology.dev/workflows/reviewed-build#";
#[cfg(feature = "workflow-role-preview")]
const REVIEWED_PREVIEW_DIGEST: &str =
    "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79";
#[cfg(feature = "workflow-role-preview")]
const REWORK_PREVIEW_DIGEST: &str =
    "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";

#[cfg(feature = "workflow-role-preview")]
pub(super) fn uses_preview_review(digest: &str) -> bool {
    digest == REVIEWED_PREVIEW_DIGEST || supports_review_changes(digest)
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn supports_review_changes(digest: &str) -> bool {
    matches!(
        digest,
        REWORK_PREVIEW_DIGEST
            | INTEGRATION_PREVIEW_DIGEST
            | HOLD_PREVIEW_DIGEST
            | TASK_AUTHORIZATION_DIGEST
            | BUILD_DISPATCH_PREVIEW_DIGEST
            | SINGLE_PARENT_PREVIEW_DIGEST
            | CLOSEOUT_PREVIEW_DIGEST
            | CHANGED_HEAD_PREVIEW_DIGEST
            | PHASE_CHILD_PREVIEW_DIGEST
            | MERGE_RECOVERY_DIGEST
    )
}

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

    #[cfg(feature = "workflow-role-preview")]
    fn preview_transition(
        self,
        request_changes: bool,
    ) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Ontology => (
                if request_changes {
                    "request-ontology-changes-transition"
                } else {
                    "approve-ontology-transition"
                },
                "ontology-ready",
                "ontology-reviewer",
            ),
            Self::Technical => (
                if request_changes {
                    "request-technical-changes-transition"
                } else {
                    "approve-technical-transition"
                },
                "technical-review-ready",
                "technical-reviewer",
            ),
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
    #[cfg(feature = "workflow-role-preview")]
    #[command(flatten)]
    preview: PreviewArgs,
}

#[cfg(feature = "workflow-role-preview")]
#[derive(ClapArgs)]
struct PreviewArgs {
    /// Attempt number from the preview review lease
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    attempt: Option<i64>,
    /// Enrollment receipt event ID bound to the review lease
    #[arg(long)]
    enrollment_event: Option<String>,
    /// Exact designated grant used to claim the review lease
    #[arg(long)]
    review_grant: Option<String>,
    /// Generation from a previously claimed review lease
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    lease_generation: Option<i64>,
    /// Exact staged review lease event ID
    #[arg(long, requires = "attempt", requires = "expected_sequence")]
    lease_event: Option<String>,
    /// Expected sequence for the staged review decision
    #[arg(long, requires = "lease_event")]
    expected_sequence: Option<u64>,
    /// Request changes in the selected review stage
    #[arg(long)]
    request_changes: bool,
}

#[cfg(feature = "workflow-role-preview")]
struct PreviewScope<'a> {
    attempt: i64,
    enrollment_event: &'a str,
    review_grant: &'a str,
    lease_generation: i64,
}

#[cfg(feature = "workflow-role-preview")]
impl PreviewArgs {
    fn scope(&self) -> std::result::Result<Option<PreviewScope<'_>>, CliError> {
        match (
            self.attempt,
            self.enrollment_event.as_deref(),
            self.review_grant.as_deref(),
            self.lease_generation,
        ) {
            (None, None, None, None) if !self.request_changes => Ok(None),
            (Some(attempt), Some(enrollment_event), Some(review_grant), Some(lease_generation)) => {
                if !lower_hex(enrollment_event, 64) {
                    return Err(input_error("expected a lowercase enrollment event ID"));
                }
                validate_id(review_grant).map_err(input_error)?;
                Ok(Some(PreviewScope {
                    attempt,
                    enrollment_event,
                    review_grant,
                    lease_generation,
                }))
            }
            _ => Err(input_error(
                "preview review requires --attempt, --enrollment-event, --review-grant and --lease-generation",
            )),
        }
    }
}

#[cfg(feature = "workflow-role-preview")]
#[derive(Serialize)]
struct PreviewReviewRequest<'a> {
    idempotency_key: &'a str,
    workflow_digest: &'static str,
    transition: String,
    expected_state: String,
    role: String,
    expected_revision: i64,
    review_grant_id: &'a str,
    lease_generation: i64,
    enrollment_event_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_event_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_sequence: Option<u64>,
    review: PreviewReviewEvidence<'a>,
}

#[cfg(feature = "workflow-role-preview")]
#[derive(Serialize)]
struct PreviewReviewEvidence<'a> {
    artifact_event_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ontology_event_id: Option<&'a str>,
    base: &'a str,
    head: &'a str,
    sha256: &'a str,
    verification: &'static str,
    findings: &'a str,
}

pub(super) fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn git(repo: &Path) -> GitCommand {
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
        mut fetch: impl FnMut(Request) -> std::result::Result<Value, CliError>,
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
        let download = format!("{route}/artifacts/{}", self.artifact);
        #[cfg(feature = "workflow-role-preview")]
        let preview = self.preview.scope()?;
        #[cfg(feature = "workflow-role-preview")]
        if preview.is_some()
            && self
                .ontology_event
                .as_deref()
                .is_some_and(|id| !lower_hex(id, 64))
        {
            return Err(input_error(
                "expected a lowercase ontology approval event ID",
            ));
        }
        #[cfg(feature = "workflow-role-preview")]
        let download = match &preview {
            Some(scope) => format!(
                "{route}/attempts/{}/artifact/{}",
                scope.attempt, self.artifact
            ),
            None => download,
        };
        let artifact = fetch(Request::new(Method::GET, download.clone(), None))?;
        if artifact["task_id"] != self.task || artifact["sha256"] != self.artifact {
            return Err(failure(
                "workflow artifact does not match the requested task or digest",
            ));
        }
        #[cfg(feature = "workflow-role-preview")]
        let attached = if !artifact["attachment"].is_null() {
            if artifact["workflow_digest"] != MERGE_RECOVERY_DIGEST
                || !preview
                    .as_ref()
                    .is_some_and(|scope| artifact["attempt"] == scope.attempt)
            {
                return Err(failure(
                    "workflow attachment does not match the requested attempt",
                ));
            }
            Some(attachment::download(&artifact, &download, &mut fetch)?)
        } else {
            None
        };
        #[cfg(not(feature = "workflow-role-preview"))]
        let attached: Option<Vec<u8>> = None;
        let patch = if let Some(patch) = attached.as_deref() {
            patch
        } else {
            let patch = artifact["patch"]
                .as_str()
                .ok_or_else(|| failure("missing workflow artifact patch"))?;
            if artifact["bytes"] != patch.len()
                || patch.is_empty()
                || patch.len() > MAX_PATCH_BYTES
                || format!("{:x}", Sha256::digest(patch.as_bytes())) != self.artifact
            {
                return Err(failure(
                    "workflow artifact does not match the requested task or digest",
                ));
            }
            patch.as_bytes()
        };

        let base = artifact["base"]
            .as_str()
            .ok_or_else(|| failure("missing artifact base"))?;
        let head = artifact["head"]
            .as_str()
            .ok_or_else(|| failure("missing artifact head"))?;
        #[cfg(feature = "workflow-role-preview")]
        if let Some(scope) = preview {
            let attempt_matches = artifact["attempt"] == scope.attempt;
            let workflow_digest = match (artifact["workflow_digest"].as_str(), attempt_matches) {
                (Some(MERGE_RECOVERY_DIGEST), true) => MERGE_RECOVERY_DIGEST,
                (Some(PHASE_CHILD_PREVIEW_DIGEST), true) => PHASE_CHILD_PREVIEW_DIGEST,
                (Some(PHASE_CHILD_PREVIEW_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.11 attempt",
                    ));
                }
                (Some(CHANGED_HEAD_PREVIEW_DIGEST), true) => CHANGED_HEAD_PREVIEW_DIGEST,
                (Some(CHANGED_HEAD_PREVIEW_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.10 attempt",
                    ));
                }
                (Some(CLOSEOUT_PREVIEW_DIGEST), true) => CLOSEOUT_PREVIEW_DIGEST,
                (Some(CLOSEOUT_PREVIEW_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.9 attempt",
                    ));
                }
                (Some(SINGLE_PARENT_PREVIEW_DIGEST), true) => SINGLE_PARENT_PREVIEW_DIGEST,
                (Some(SINGLE_PARENT_PREVIEW_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.8 attempt",
                    ));
                }
                (Some(BUILD_DISPATCH_PREVIEW_DIGEST), true) => BUILD_DISPATCH_PREVIEW_DIGEST,
                (Some(BUILD_DISPATCH_PREVIEW_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.7 attempt",
                    ));
                }
                (Some(TASK_AUTHORIZATION_DIGEST), true) => TASK_AUTHORIZATION_DIGEST,
                (Some(TASK_AUTHORIZATION_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.6 attempt",
                    ));
                }
                (Some(HOLD_PREVIEW_DIGEST), true) => HOLD_PREVIEW_DIGEST,
                (Some(HOLD_PREVIEW_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.5 attempt",
                    ));
                }
                (Some(REWORK_PREVIEW_DIGEST), true) => REWORK_PREVIEW_DIGEST,
                (Some(INTEGRATION_PREVIEW_DIGEST), true) => INTEGRATION_PREVIEW_DIGEST,
                (Some(INTEGRATION_PREVIEW_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.4 attempt",
                    ));
                }
                (Some(REVIEWED_PREVIEW_DIGEST), true) => REVIEWED_PREVIEW_DIGEST,
                (Some(REWORK_PREVIEW_DIGEST), false) => {
                    return Err(failure(
                        "workflow artifact does not match the preview.3 attempt",
                    ));
                }
                _ => {
                    return Err(failure(
                        "workflow artifact does not match the preview.2 attempt",
                    ));
                }
            };
            if self.preview.request_changes && !supports_review_changes(workflow_digest) {
                return Err(input_error(
                    "--request-changes requires a workflow that supports review changes",
                ));
            }
            let artifact_event_id = artifact["event_id"]
                .as_str()
                .filter(|event| lower_hex(event, 64))
                .ok_or_else(|| failure("invalid preview artifact event ID"))?;
            let expected_revision = artifact["work_revision"]
                .as_i64()
                .filter(|revision| *revision > 0)
                .ok_or_else(|| failure("invalid preview artifact work revision"))?;
            if matches!(
                workflow_digest,
                INTEGRATION_PREVIEW_DIGEST
                    | SINGLE_PARENT_PREVIEW_DIGEST
                    | CLOSEOUT_PREVIEW_DIGEST
                    | CHANGED_HEAD_PREVIEW_DIGEST
                    | PHASE_CHILD_PREVIEW_DIGEST
                    | MERGE_RECOVERY_DIGEST
            ) {
                crate::workflow_integration::verify_review_base(&self.repo, base, head)
                    .map_err(input_error)?;
            }
            verify_patch(&self.repo, base, head, patch).map_err(input_error)?;

            let (transition, state, role) =
                self.stage.preview_transition(self.preview.request_changes);
            let (lease_event_id, expected_sequence, state) = match (
                workflow_digest == MERGE_RECOVERY_DIGEST,
                self.preview.lease_event.as_deref(),
                self.preview.expected_sequence,
            ) {
                (true, Some(event), Some(sequence)) if lower_hex(event, 64) && sequence >= 3 => {
                    let active = match self.stage {
                        Stage::Ontology => "ontology-in-review",
                        Stage::Technical => "technical-in-review",
                    };
                    (Some(event), Some(sequence), active)
                }
                (false, None, None) => (None, None, state),
                (false, _, _) => {
                    return Err(input_error(
                        "staged review lease flags require the merge recovery workflow",
                    ));
                }
                _ => {
                    return Err(input_error(
                        "merge recovery review requires --lease-event and --expected-sequence",
                    ));
                }
            };
            let body = PreviewReviewRequest {
                idempotency_key: &self.operation_key,
                workflow_digest,
                transition: format!("{WORKFLOW}{transition}"),
                expected_state: format!("{WORKFLOW}{state}"),
                role: format!("{WORKFLOW}{role}"),
                expected_revision,
                review_grant_id: scope.review_grant,
                lease_generation: scope.lease_generation,
                enrollment_event_id: scope.enrollment_event,
                lease_event_id,
                expected_sequence,
                review: PreviewReviewEvidence {
                    artifact_event_id,
                    ontology_event_id: self.ontology_event.as_deref(),
                    base,
                    head,
                    sha256: &self.artifact,
                    verification: "localGitDiff",
                    findings: &self.findings,
                },
            };
            return Ok(Request::new(
                Method::POST,
                format!("{route}/attempts/{}/reviews", scope.attempt),
                Some(serde_json::to_vec(&body).map_err(failure)?),
            ));
        }
        #[cfg(feature = "workflow-role-preview")]
        if artifact["workflow_digest"]
            .as_str()
            .is_some_and(uses_preview_review)
        {
            return Err(input_error(
                "preview review requires explicit attempt and lease input",
            ));
        }
        verify_patch(&self.repo, base, head, patch).map_err(input_error)?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const LEGACY_DIGEST: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
    #[cfg(feature = "workflow-role-preview")]
    const REVIEWED_DIGEST: &str =
        "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79";
    #[cfg(feature = "workflow-role-preview")]
    const REWORK_DIGEST: &str = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";
    const ARTIFACT_EVENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ENROLLMENT_EVENT: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ONTOLOGY_EVENT: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn options(args: &[&str]) -> std::result::Result<Args, clap::Error> {
        let options = Options::try_parse_from(
            ["tix", "workflow", "review"]
                .into_iter()
                .chain(args.iter().copied()),
        )?;
        match options.command {
            Command::Workflow(WorkflowCommand::Review(args)) => Ok(args),
            _ => panic!("expected workflow review"),
        }
    }

    fn repository() -> (tempfile::TempDir, Value) {
        let dir = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            let output = git(dir.path()).args(args).output().unwrap();
            assert!(output.status.success(), "{args:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        run(&["init", "--object-format=sha1", "--template=", "-q"]);
        let commit = |content: &str| {
            fs::write(dir.path().join("record.txt"), content).unwrap();
            run(&["add", "record.txt"]);
            run(&[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.test",
                "commit",
                "--no-gpg-sign",
                "-qm",
                content,
            ]);
            run(&["rev-parse", "HEAD"]).trim().to_owned()
        };
        let base = commit("previous\n");
        let head = commit("reviewed\n");
        let patch = run(&["diff", "--binary", "--full-index", &base, &head, "--"]);
        let sha = format!("{:x}", Sha256::digest(patch.as_bytes()));
        let artifact = json!({
            "task_id": "ticket", "event_id": ARTIFACT_EVENT, "base": base, "head": head,
            "bytes": patch.len(), "patch": patch, "sha256": sha, "work_revision": 7,
            "workflow_digest": LEGACY_DIGEST
        });
        (dir, artifact)
    }

    fn review_args<'a>(stage: &'a str, sha: &'a str, repo: &'a Path) -> Vec<&'a str> {
        let mut args = vec![
            "ticket",
            stage,
            "--artifact",
            sha,
            "--operation-key",
            "approve",
            "--findings",
            "Verified the commit diff.",
            "--repo",
            repo.to_str().unwrap(),
        ];
        if stage == "technical" {
            args.extend(["--ontology-event", ONTOLOGY_EVENT]);
        }
        args
    }

    #[cfg(feature = "workflow-role-preview")]
    fn preview_args<'a>(stage: &'a str, sha: &'a str, repo: &'a Path) -> Vec<&'a str> {
        let mut args = review_args(stage, sha, repo);
        args.extend([
            "--attempt",
            "2",
            "--enrollment-event",
            ENROLLMENT_EVENT,
            "--review-grant",
            "reviewer-grant",
            "--lease-generation",
            "3",
        ]);
        args
    }

    #[test]
    fn legacy_technical_review_keeps_its_artifact_and_event_routes() {
        let (repo, artifact) = repository();
        let sha = artifact["sha256"].as_str().unwrap();
        let req = options(&review_args("technical", sha, repo.path()))
            .unwrap()
            .request(|fetch| {
                assert_eq!(fetch.method, Method::GET);
                assert_eq!(
                    fetch.route,
                    format!("/tasks/ticket/workflow/artifacts/{sha}")
                );
                Ok(artifact.clone())
            })
            .unwrap();
        assert_eq!(req.method, Method::POST);
        assert_eq!(req.route, "/tasks/ticket/workflow/events");
        let body: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
        assert_eq!(
            body,
            json!({
                "idempotency_key":"approve", "workflow_digest":LEGACY_DIGEST,
                "transition":format!("{WORKFLOW}approve-tix-transition"),
                "expected_state":format!("{WORKFLOW}tix-ready"), "expected_revision":7,
                "review": {"artifact_event_id":ARTIFACT_EVENT, "ontology_event_id":ONTOLOGY_EVENT,
                    "base":artifact["base"], "head":artifact["head"], "sha256":sha,
                    "verification":"localGitDiff", "findings":"Verified the commit diff."}
            })
        );
    }

    #[cfg(not(feature = "workflow-role-preview"))]
    #[test]
    fn default_review_cli_rejects_each_preview_flag() {
        for (flag, value) in [
            ("--attempt", "1"),
            ("--enrollment-event", ENROLLMENT_EVENT),
            ("--review-grant", "reviewer-grant"),
            ("--lease-generation", "1"),
        ] {
            let mut args = review_args("ontology", ARTIFACT_EVENT, Path::new("."));
            args.extend([flag, value]);
            assert_eq!(
                options(&args).err().unwrap().kind(),
                clap::error::ErrorKind::UnknownArgument
            );
        }
        let mut args = review_args("ontology", ARTIFACT_EVENT, Path::new("."));
        args.push("--request-changes");
        assert_eq!(
            options(&args).err().unwrap().kind(),
            clap::error::ErrorKind::UnknownArgument
        );
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview_review_binds_the_exact_attempt_artifact_lease_and_explicit_stage_outcome() {
        let (repo, mut artifact) = repository();
        artifact["attempt"] = json!(2);
        // Current server state is deliberately irrelevant when retrying a stage.
        artifact["state"] = json!(format!("{WORKFLOW}integration-ready"));
        let sha = artifact["sha256"].as_str().unwrap().to_owned();
        for (stage, role, state, approval, changes) in [
            (
                "ontology",
                "ontology-reviewer",
                "ontology-ready",
                "approve-ontology-transition",
                "request-ontology-changes-transition",
            ),
            (
                "technical",
                "technical-reviewer",
                "technical-review-ready",
                "approve-technical-transition",
                "request-technical-changes-transition",
            ),
        ] {
            for (digest, extra_flags, transition) in [
                (REVIEWED_DIGEST, &[][..], approval),
                (REWORK_DIGEST, &[][..], approval),
                (REWORK_DIGEST, &["--request-changes"][..], changes),
                (PHASE_CHILD_PREVIEW_DIGEST, &[][..], approval),
                (
                    PHASE_CHILD_PREVIEW_DIGEST,
                    &["--request-changes"][..],
                    changes,
                ),
                (CHANGED_HEAD_PREVIEW_DIGEST, &[][..], approval),
                (
                    CHANGED_HEAD_PREVIEW_DIGEST,
                    &["--request-changes"][..],
                    changes,
                ),
                (CLOSEOUT_PREVIEW_DIGEST, &[][..], approval),
                (CLOSEOUT_PREVIEW_DIGEST, &["--request-changes"][..], changes),
                (SINGLE_PARENT_PREVIEW_DIGEST, &[][..], approval),
                (
                    SINGLE_PARENT_PREVIEW_DIGEST,
                    &["--request-changes"][..],
                    changes,
                ),
                (BUILD_DISPATCH_PREVIEW_DIGEST, &[][..], approval),
                (
                    BUILD_DISPATCH_PREVIEW_DIGEST,
                    &["--request-changes"][..],
                    changes,
                ),
                (TASK_AUTHORIZATION_DIGEST, &[][..], approval),
                (
                    TASK_AUTHORIZATION_DIGEST,
                    &["--request-changes"][..],
                    changes,
                ),
                (HOLD_PREVIEW_DIGEST, &[][..], approval),
                (HOLD_PREVIEW_DIGEST, &["--request-changes"][..], changes),
                (INTEGRATION_PREVIEW_DIGEST, &[][..], approval),
                (
                    INTEGRATION_PREVIEW_DIGEST,
                    &["--request-changes"][..],
                    changes,
                ),
            ] {
                artifact["workflow_digest"] = json!(digest);
                let mut args = preview_args(stage, &sha, repo.path());
                args.extend_from_slice(extra_flags);
                let req = options(&args)
                    .unwrap()
                    .request(|fetch| {
                        assert_eq!(fetch.method, Method::GET);
                        assert_eq!(
                            fetch.route,
                            format!("/tasks/ticket/workflow/attempts/2/artifact/{sha}")
                        );
                        Ok(artifact.clone())
                    })
                    .unwrap();
                assert_eq!(req.method, Method::POST);
                assert_eq!(req.route, "/tasks/ticket/workflow/attempts/2/reviews");
                let body: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let mut expected = json!({
                    "idempotency_key":"approve", "workflow_digest":digest,
                    "transition":format!("{WORKFLOW}{transition}"), "role":format!("{WORKFLOW}{role}"),
                    "expected_state":format!("{WORKFLOW}{state}"), "expected_revision":7,
                    "enrollment_event_id":ENROLLMENT_EVENT,"review_grant_id":"reviewer-grant",
                    "lease_generation":3,
                    "review":{"artifact_event_id":ARTIFACT_EVENT, "base":artifact["base"],
                        "head":artifact["head"], "sha256":sha, "verification":"localGitDiff",
                        "findings":"Verified the commit diff."}
                });
                if stage == "technical" {
                    expected["review"]["ontology_event_id"] = json!(ONTOLOGY_EVENT);
                }
                assert_eq!(body, expected);
            }
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview_review_requires_complete_explicit_lease_input_before_artifact_fetch() {
        for missing in [
            "--attempt",
            "--enrollment-event",
            "--review-grant",
            "--lease-generation",
        ] {
            let mut args = preview_args("ontology", ARTIFACT_EVENT, Path::new("."));
            let index = args.iter().position(|flag| *flag == missing).unwrap();
            args.drain(index..index + 2);
            let error = options(&args)
                .unwrap()
                .request(|_| panic!("unexpected artifact fetch without {missing}"))
                .err()
                .expect("missing preview flag must fail");
            assert_eq!(error.0, 2);
            assert!(error.1.to_string().contains("preview review requires"));
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview_review_rejects_malformed_ids_before_artifact_fetch() {
        for (stage, flag, value, message) in [
            (
                "ontology",
                "--enrollment-event",
                "bad",
                "enrollment event ID",
            ),
            ("ontology", "--review-grant", "bad/id", "id must"),
            (
                "technical",
                "--ontology-event",
                "bad",
                "ontology approval event ID",
            ),
        ] {
            let mut args = preview_args(stage, ARTIFACT_EVENT, Path::new("."));
            let index = args.iter().position(|arg| *arg == flag).unwrap();
            args[index + 1] = value;
            let error = options(&args)
                .unwrap()
                .request(|_| panic!("unexpected artifact fetch with invalid {flag}"))
                .err()
                .expect("invalid ID must fail");
            assert_eq!(error.0, 2);
            assert!(error.1.to_string().contains(message), "{flag}: {}", error.1);
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview_review_refuses_legacy_event_route_for_preview_artifacts() {
        let (repo, mut artifact) = repository();
        for digest in [
            REVIEWED_DIGEST,
            REWORK_DIGEST,
            INTEGRATION_PREVIEW_DIGEST,
            HOLD_PREVIEW_DIGEST,
            TASK_AUTHORIZATION_DIGEST,
            BUILD_DISPATCH_PREVIEW_DIGEST,
            SINGLE_PARENT_PREVIEW_DIGEST,
            CLOSEOUT_PREVIEW_DIGEST,
            CHANGED_HEAD_PREVIEW_DIGEST,
            PHASE_CHILD_PREVIEW_DIGEST,
        ] {
            artifact["workflow_digest"] = json!(digest);
            let sha = artifact["sha256"].as_str().unwrap();
            let review = options(&review_args("ontology", sha, repo.path())).unwrap();
            match review.request(|_| Ok(artifact.clone())) {
                Ok(request) => panic!("preview artifact would be signed for {}", request.route),
                Err(error) => {
                    assert_eq!(error.0, 2);
                    assert!(error.1.to_string().contains("preview review requires"));
                }
            }
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview3_request_changes_rejects_invalid_artifact_bindings() {
        let (repo, mut artifact) = repository();
        artifact["attempt"] = json!(2);
        artifact["workflow_digest"] = json!(REWORK_DIGEST);
        let sha = artifact["sha256"].as_str().unwrap().to_owned();
        let mut args = preview_args("ontology", &sha, repo.path());
        args.push("--request-changes");
        for (field, wrong, code, message) in [
            (
                "workflow_digest",
                json!(REVIEWED_DIGEST),
                2,
                "requires a workflow that supports review changes",
            ),
            ("workflow_digest", json!(LEGACY_DIGEST), 1, "does not match"),
            ("attempt", json!(1), 1, "does not match"),
            (
                "head",
                json!("0".repeat(40)),
                2,
                "is not a local Git commit",
            ),
            (
                "base",
                artifact["head"].clone(),
                2,
                "does not match the local Git commit diff",
            ),
        ] {
            let mut changed = artifact.clone();
            changed[field] = wrong;
            let error = options(&args)
                .unwrap()
                .request(|_| Ok(changed.clone()))
                .err()
                .expect(field);
            assert_eq!(error.0, code, "{field}: {}", error.1);
            assert!(
                error.1.to_string().contains(message),
                "{field}: {}",
                error.1
            );
        }

        artifact["attempt"] = json!(1);
        for (digest, version) in [
            (HOLD_PREVIEW_DIGEST, "preview.5"),
            (TASK_AUTHORIZATION_DIGEST, "preview.6"),
            (BUILD_DISPATCH_PREVIEW_DIGEST, "preview.7"),
            (SINGLE_PARENT_PREVIEW_DIGEST, "preview.8"),
            (CLOSEOUT_PREVIEW_DIGEST, "preview.9"),
            (CHANGED_HEAD_PREVIEW_DIGEST, "preview.10"),
            (PHASE_CHILD_PREVIEW_DIGEST, "preview.11"),
        ] {
            artifact["workflow_digest"] = json!(digest);
            let error = options(&args)
                .unwrap()
                .request(|_| Ok(artifact.clone()))
                .err()
                .expect("review must match the requested attempt");
            assert_eq!(error.0, 1);
            assert!(
                error
                    .1
                    .to_string()
                    .contains(&format!("does not match the {version} attempt"))
            );
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview3_request_changes_requires_lease_and_technical_ontology_event() {
        let mut no_lease = review_args("ontology", ARTIFACT_EVENT, Path::new("."));
        no_lease.push("--request-changes");
        let mut no_ontology = preview_args("technical", ARTIFACT_EVENT, Path::new("."));
        let index = no_ontology
            .iter()
            .position(|arg| *arg == "--ontology-event")
            .unwrap();
        no_ontology.drain(index..index + 2);
        no_ontology.push("--request-changes");
        for (args, message) in [
            (no_lease, "preview review requires"),
            (no_ontology, "--ontology-event"),
        ] {
            let error = options(&args)
                .unwrap()
                .request(|_| panic!("unexpected artifact fetch"))
                .err()
                .unwrap();
            assert_eq!(error.0, 2);
            assert!(error.1.to_string().contains(message), "{}", error.1);
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview_review_rejects_wrong_binding_and_commit_proof() {
        let (repo, mut artifact) = repository();
        artifact["attempt"] = json!(2);
        artifact["workflow_digest"] = json!(REVIEWED_DIGEST);
        for (field, wrong, code, message) in [
            (
                "attempt",
                Some(json!(1)),
                1,
                "does not match the preview.2 attempt",
            ),
            (
                "attempt",
                Some(json!("2")),
                1,
                "does not match the preview.2 attempt",
            ),
            ("attempt", None, 1, "does not match the preview.2 attempt"),
            (
                "workflow_digest",
                Some(json!(LEGACY_DIGEST)),
                1,
                "does not match the preview.2 attempt",
            ),
            (
                "event_id",
                Some(json!("bad")),
                1,
                "invalid preview artifact event ID",
            ),
            (
                "work_revision",
                Some(json!(0)),
                1,
                "invalid preview artifact work revision",
            ),
            (
                "work_revision",
                None,
                1,
                "invalid preview artifact work revision",
            ),
            (
                "head",
                Some(json!("0".repeat(40))),
                2,
                "is not a local Git commit",
            ),
            (
                "base",
                Some(artifact["head"].clone()),
                2,
                "does not match the local Git commit diff",
            ),
        ] {
            let sha = artifact["sha256"].as_str().unwrap();
            let mut changed = artifact.clone();
            if let Some(wrong) = wrong {
                changed[field] = wrong;
            } else {
                changed.as_object_mut().unwrap().remove(field);
            }
            let args = options(&preview_args("ontology", sha, repo.path())).unwrap();
            let error = args
                .request(|_| Ok(changed.clone()))
                .err()
                .expect("invalid artifact must fail");
            assert_eq!(error.0, code, "{field}: {}", error.1);
            assert!(
                error.1.to_string().contains(message),
                "{field}: {}",
                error.1
            );
        }
    }
}
