use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::{
    CliError, Credentials, Request, check_principal,
    execution_trace::hex_id,
    failure, input_error,
    scoped_operation::{Reply, get, once, print},
    unknown_outcome, validate_id,
};

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Read the current detached review or one exact operation receipt
    Inspect {
        id: String,
        /// Read the receipt from this operation using its original signer
        #[arg(long)]
        operation_id: Option<String>,
    },
    /// Complete an independently accepted detached handoff
    Closeout(CloseoutArgs),
    /// Release a held detached review and requeue the ticket
    ///
    /// Inspect the hold with tix review inspect ID. The designated next_owner
    /// submits the hold's handoff_operation_id and a new operation ID. This
    /// requeues the ticket for a new claim. If next_owner no longer has read and
    /// write access to the ticket, use a signer with reassignment authority.
    Resume(ResumeArgs),
    /// Invalidate an accepted detached review and requeue for fresh review (keeps task open)
    InvalidateAcceptance(InvalidateAcceptanceArgs),
    /// Independently authorize retirement with a completed ticket or exact Git replacement
    RetireAuthorize {
        #[command(flatten)]
        args: DispositionArgs,
        /// Public key of the distinct coordinator who may commit this disposition
        #[arg(long)]
        coordinator: String,
    },
    /// Retire an accepted handoff using its independent replacement authorization
    Retire {
        #[command(flatten)]
        args: DispositionArgs,
        /// Operation ID from the independent retirement authorization
        #[arg(long)]
        authorization_operation_id: String,
    },
}

#[derive(Args)]
pub(crate) struct ResumeArgs {
    id: String,
    /// The hold's handoff_operation_id from tix review inspect ID
    #[arg(long)]
    handoff_operation_id: String,
    /// New operation ID to keep for signed receipt readback
    #[arg(long)]
    operation_id: String,
    /// Evidence that the hold can be released
    #[arg(long)]
    evidence: String,
}

impl ResumeArgs {
    fn resume(
        &self,
        actor: &str,
        mut send: impl FnMut(Request) -> Result<Reply, CliError>,
    ) -> Result<Value, CliError> {
        for id in [&self.id, &self.handoff_operation_id, &self.operation_id] {
            validate_id(id).map_err(input_error)?;
        }
        if self.handoff_operation_id == self.operation_id
            || self.evidence.trim().is_empty()
            || self.evidence.len() > 16_384
        {
            return Err(input_error(
                "resume requires a distinct operation ID and 1 to 16384 bytes of evidence",
            ));
        }
        submit_and_read_receipt(
            &self.id,
            &self.operation_id,
            "resume",
            json!({
                "handoff_operation_id": self.handoff_operation_id,
                "operation_id": self.operation_id,
                "evidence": self.evidence,
            }),
            |receipt| {
                receipt["task_id"] == self.id
                    && receipt["handoff_operation_id"] == self.handoff_operation_id
                    && receipt["state"] == "requeued"
                    && receipt["resume_actor"] == actor
                    && receipt["resume_evidence"] == self.evidence
            },
            &mut send,
        )
    }
}

#[derive(Args)]
pub(crate) struct InvalidateAcceptanceArgs {
    id: String,
    /// Exact accepted handoff operation ID from tix review inspect ID
    #[arg(long)]
    handoff_operation_id: String,
    /// Distinct operation ID retained for signed receipt readback
    #[arg(long)]
    operation_id: String,
    /// Exact previously accepted artifact commit
    #[arg(long, value_parser = commit)]
    artifact_head: String,
    /// Evidence explaining why acceptance was invalidated (e.g. post-accepted rebase)
    #[arg(long)]
    evidence: String,
    /// Optional new PR head commit that superseded the accepted artifact head
    #[arg(long, value_parser = commit)]
    observed_head: Option<String>,
}

impl InvalidateAcceptanceArgs {
    fn invalidate(
        &self,
        actor: &str,
        mut send: impl FnMut(Request) -> Result<Reply, CliError>,
    ) -> Result<Value, CliError> {
        for id in [&self.id, &self.handoff_operation_id, &self.operation_id] {
            validate_id(id).map_err(input_error)?;
        }
        if self.handoff_operation_id == self.operation_id
            || self.evidence.trim().is_empty()
            || self.evidence.len() > 16_384
        {
            return Err(input_error(
                "invalidate-acceptance requires a distinct operation ID and 1 to 16384 bytes of evidence",
            ));
        }
        if let Some(obs) = &self.observed_head
            && obs == &self.artifact_head
        {
            return Err(input_error(
                "observed head must differ from the accepted artifact head",
            ));
        }
        let base = format!("/tasks/{}/detached-review", self.id);
        let current = send(get(base))?.ok()?;
        let owner = current["owner"]
            .as_str()
            .filter(|value| check_principal(value).is_ok());
        let reviewer = current["reviewer"]
            .as_str()
            .filter(|value| check_principal(value).is_ok());
        if owner.is_none()
            || reviewer.is_none()
            || owner == reviewer
            || owner == Some(actor)
            || reviewer == Some(actor)
        {
            return Err(input_error(
                "invalidate-acceptance requires a signer independent of both the builder and the accepting reviewer",
            ));
        }
        if current["state"] != "accepted" && current["requeue_reason"] != "acceptance_invalidated" {
            return Err(input_error(
                "expected an accepted detached review handoff; run tix review inspect",
            ));
        }
        let mut body = json!({
            "handoff_operation_id": self.handoff_operation_id,
            "operation_id": self.operation_id,
            "artifact_head": self.artifact_head,
            "evidence": self.evidence,
        });
        if let Some(obs) = &self.observed_head {
            body["observed_head"] = json!(obs);
        }
        submit_and_read_receipt(
            &self.id,
            &self.operation_id,
            "invalidate-acceptance",
            body,
            |receipt| {
                receipt["task_id"] == self.id
                    && receipt["handoff_operation_id"] == self.handoff_operation_id
                    && receipt["state"] == "requeued"
                    && receipt["requeue_reason"] == "acceptance_invalidated"
                    && receipt["reviewer"].is_string()
                    && receipt["invalidation_actor"] == actor
                    && receipt["invalidation_evidence"] == self.evidence
                    && self
                        .observed_head
                        .as_deref()
                        .is_none_or(|obs| receipt["observed_head"] == obs)
            },
            &mut send,
        )
    }
}

#[derive(Args)]
pub(crate) struct DispositionArgs {
    id: String,
    /// JSON file binding the retained handoff and its exact replacement
    #[arg(
        long,
        value_name = "FILE",
        long_help = r#"JSON file with the retained handoff from tix review inspect:
  handoff_operation_id, revision, generation, review_generation, artifact_head
Also include reason (a string) and evidence (an array of strings).

Choose exactly one replacement:
  Completed ticket: replacement_id, replacement_revision, replacement_generation
  Exact Git commit and tree: replacement_commit, replacement_tree

For a Git replacement, run both commands from the repository containing the
commit. The CLI verifies its exact tree and ancestry against --trusted-main.
Use the same binding for retire-authorize and retire.

Dependency effects apply when the coordinator commits retirement. A completed
ticket replacement satisfies ordinary task prerequisites while its exact bound
completion remains authoritative. A Git-only replacement leaves task dependencies unsatisfied.
Retirement can be refused if it makes a dependent newly infeasible."#
    )]
    binding: std::path::PathBuf,
    /// Distinct operation ID retained for signed receipt readback
    #[arg(long)]
    operation_id: String,
    /// Local ref trusted as main for verification of a Git replacement
    #[arg(long, value_name = "REF", default_value = "origin/main")]
    trusted_main: String,
}

enum DispositionTarget {
    Authorize(String),
    Retire(String),
}

impl DispositionArgs {
    fn read_binding(&self) -> Result<Value, CliError> {
        use std::io::Read;
        let file = std::fs::File::open(&self.binding).map_err(input_error)?;
        let mut bytes = Vec::new();
        file.take(65_537)
            .read_to_end(&mut bytes)
            .map_err(input_error)?;
        if bytes.len() > 65_536 {
            return Err(input_error("retirement binding is larger than 65536 bytes"));
        }
        serde_json::from_slice(&bytes).map_err(input_error)
    }

    fn disposition(
        &self,
        actor: &str,
        binding: Value,
        target: DispositionTarget,
        mut send: impl FnMut(Request) -> Result<Reply, CliError>,
    ) -> Result<Value, CliError> {
        validate_id(&self.id).map_err(input_error)?;
        validate_id(&self.operation_id).map_err(input_error)?;
        let shared = [
            "handoff_operation_id",
            "revision",
            "generation",
            "review_generation",
            "artifact_head",
            "reason",
            "evidence",
        ];
        let ticket = [
            "replacement_id",
            "replacement_revision",
            "replacement_generation",
        ];
        let git = ["replacement_commit", "replacement_tree"];
        let exact_fields = |replacement: &[&str]| {
            binding.as_object().is_some_and(|fields| {
                fields.len() == shared.len() + replacement.len()
                    && shared
                        .iter()
                        .chain(replacement)
                        .all(|field| fields.contains_key(*field))
            })
        };
        if exact_fields(&git) {
            let invalid = || input_error("Git replacement requires a full commit and tree");
            verify_git_replacement(
                std::path::Path::new("."),
                &self.trusted_main,
                binding["replacement_commit"].as_str().ok_or_else(invalid)?,
                binding["replacement_tree"].as_str().ok_or_else(invalid)?,
            )?;
        } else if !exact_fields(&ticket) {
            return Err(input_error(
                "binding JSON requires the exact retained handoff, reason and evidence plus either replacement_id, replacement_revision and replacement_generation or replacement_commit and replacement_tree",
            ));
        }
        let mut body = binding.clone();
        body["operation_id"] = json!(self.operation_id);
        let action = match &target {
            DispositionTarget::Authorize(coordinator) => {
                check_principal(coordinator).map_err(input_error)?;
                if coordinator == actor {
                    return Err(input_error(
                        "retirement authorization requires a distinct coordinator",
                    ));
                }
                body["coordinator"] = json!(coordinator);
                "retire-authorization"
            }
            DispositionTarget::Retire(approval) => {
                validate_id(approval).map_err(input_error)?;
                if approval == &self.operation_id {
                    return Err(input_error(
                        "retirement needs an operation ID distinct from its authorization",
                    ));
                }
                body["authorization_operation_id"] = json!(approval);
                "retire"
            }
        };
        submit_and_read_receipt(
            &self.id,
            &self.operation_id,
            action,
            body,
            |receipt| {
                receipt["task_id"] == self.id
                    && receipt["operation_id"] == self.operation_id
                    && match target {
                        DispositionTarget::Authorize(coordinator) => {
                            receipt["approver"] == actor
                                && receipt["coordinator"] == coordinator
                                && receipt["binding"] == binding
                        }
                        DispositionTarget::Retire(approval) => {
                            receipt["coordinator"] == actor
                                && receipt["state"] == "retired"
                                && receipt.get("merge_commit").is_some_and(Value::is_null)
                                && receipt["retirement_binding"] == binding
                                && receipt["authorization"]["operation_id"] == approval
                        }
                    }
            },
            &mut send,
        )
    }
}

fn submit_and_read_receipt(
    id: &str,
    operation: &str,
    action: &str,
    body: Value,
    verify: impl FnOnce(&Value) -> bool,
    send: &mut impl FnMut(Request) -> Result<Reply, CliError>,
) -> Result<Value, CliError> {
    let base = format!("/tasks/{id}/detached-review");
    let recover = || {
        unknown_outcome(format!(
            "inspect the exact {action} receipt with tix review inspect {id} --operation-id {operation} using the same signer before retrying"
        ))
    };
    let posted = match send(Request::post(format!("{base}/{action}"), body)) {
        Ok(reply) if (200..300).contains(&reply.status) => reply.body,
        Ok(reply) if (400..500).contains(&reply.status) && !matches!(reply.status, 408 | 429) => {
            let detail = reply
                .body
                .as_ref()
                .and_then(|body| body["error"].as_str())
                .unwrap_or("inspect the current detached review and verify scoped authority");
            return Err(failure(format!(
                "HTTP {}: {action} rejected: {detail}",
                reply.status
            )));
        }
        _ => None,
    };
    let receipt = send(get(format!("{base}/receipts/{operation}")))
        .and_then(Reply::ok)
        .map_err(|_| recover())?;
    if !verify(&receipt) || posted.is_some_and(|post| post != receipt) {
        return Err(recover());
    }
    Ok(receipt)
}

#[derive(Args)]
pub(crate) struct CloseoutArgs {
    id: String,
    /// Verify the reviewed commit is an ancestor of this local Git ref or has its exact tree.
    /// Choose a trusted integration ref (e.g. origin/main). Retry with the same commit.
    #[arg(long, value_name = "REF")]
    landed: Option<String>,
    /// Exact accepted handoff operation ID from review inspect
    #[arg(required_unless_present = "landed", conflicts_with = "landed", long)]
    handoff_operation_id: Option<String>,
    /// Distinct operation ID retained for signed receipt readback
    #[arg(required_unless_present = "landed", conflicts_with = "landed", long)]
    operation_id: Option<String>,
    /// Exact accepted and effective work revision
    #[arg(required_unless_present = "landed", conflicts_with = "landed", long, value_parser = clap::value_parser!(i64).range(1..=9_007_199_254_740_991))]
    revision: Option<i64>,
    /// Exact reviewed artifact commit
    #[arg(required_unless_present = "landed", conflicts_with = "landed", long, value_parser = commit)]
    artifact_head: Option<String>,
    /// Commit containing the reviewed work
    #[arg(required_unless_present = "landed", conflicts_with = "landed", long, value_parser = commit)]
    merge_commit: Option<String>,
    /// Evidence that the accepted work landed
    #[arg(required_unless_present = "landed", conflicts_with = "landed", long)]
    evidence: Option<String>,
}

struct Closeout {
    id: String,
    handoff_operation_id: String,
    operation_id: String,
    revision: i64,
    artifact_head: String,
    merge_commit: String,
    evidence: String,
}

fn commit(value: &str) -> Result<String, &'static str> {
    hex_id::<40>(value)
        .or_else(|_| hex_id::<64>(value))
        .map_err(|_| "expected a full 40- or 64-digit lowercase hexadecimal commit")
}

fn local_git(repo: &std::path::Path, args: &[&str]) -> Result<std::process::Output, CliError> {
    std::process::Command::new("git")
        .current_dir(repo)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_GRAFT_FILE", "/dev/null")
        .args(["-c", "advice.graftFileDeprecated=false"])
        .args(args)
        .output()
        .map_err(|_| input_error("cannot run local Git for landing verification"))
}

fn resolve_git_object(repo: &std::path::Path, spec: &str) -> Result<String, CliError> {
    let out = local_git(repo, &["rev-parse", "--verify", "--end-of-options", spec])?;
    if !out.status.success() || !out.stderr.is_empty() {
        return Err(input_error(
            "fetch the reviewed commit and specify an unambiguous local landing ref",
        ));
    }
    commit(String::from_utf8_lossy(&out.stdout).trim()).map_err(input_error)
}

fn verify_git_replacement(
    repo: &std::path::Path,
    trusted_main: &str,
    replacement: &str,
    tree: &str,
) -> Result<(), CliError> {
    commit(replacement).map_err(input_error)?;
    commit(tree).map_err(input_error)?;
    let main = resolve_git_object(repo, &format!("{trusted_main}^{{commit}}"))?;
    if resolve_git_object(repo, &format!("{replacement}^{{commit}}"))? != replacement
        || resolve_git_object(repo, &format!("{replacement}^{{tree}}"))? != tree
        || !local_git(repo, &["merge-base", "--is-ancestor", replacement, &main])?
            .status
            .success()
    {
        return Err(input_error(
            "Git replacement must have the exact bound tree and be an ancestor of the trusted main ref",
        ));
    }
    Ok(())
}

impl Command {
    pub(crate) fn run(
        self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
    ) -> Result<(), CliError> {
        let send = |request| once(request, origin, project, credentials);
        let value = match self {
            Self::Inspect { id, operation_id } => {
                validate_id(&id).map_err(input_error)?;
                let base = format!("/tasks/{id}/detached-review");
                let route = if let Some(operation) = operation_id {
                    validate_id(&operation).map_err(input_error)?;
                    format!("{base}/receipts/{operation}")
                } else {
                    base
                };
                let value = send(get(route))?.ok()?;
                if value["task_id"] != id {
                    return Err(failure(
                        "detached review response does not match the requested tix",
                    ));
                }
                value
            }
            Self::RetireAuthorize { args, coordinator } => {
                let actor = credentials
                    .working_principal(project)
                    .map_err(input_error)?;
                args.disposition(
                    &actor,
                    args.read_binding()?,
                    DispositionTarget::Authorize(coordinator),
                    send,
                )?
            }
            Self::Retire {
                args,
                authorization_operation_id,
            } => {
                let actor = credentials
                    .working_principal(project)
                    .map_err(input_error)?;
                args.disposition(
                    &actor,
                    args.read_binding()?,
                    DispositionTarget::Retire(authorization_operation_id),
                    send,
                )?
            }
            Self::Resume(args) => {
                let actor = credentials
                    .working_principal(project)
                    .map_err(input_error)?;
                args.resume(&actor, send)?
            }
            Self::InvalidateAcceptance(args) => {
                let actor = credentials
                    .working_principal(project)
                    .map_err(input_error)?;
                args.invalidate(&actor, send)?
            }
            Self::Closeout(args) => {
                let actor = credentials
                    .working_principal(project)
                    .map_err(input_error)?;
                validate_id(&args.id).map_err(input_error)?;
                let missing = || input_error("specify --landed REF or all manual closeout flags");
                if let Some(reference) = args.landed {
                    let current = send(get(format!("/tasks/{}/detached-review", args.id)))?.ok()?;
                    let resolved = Closeout::landed(
                        &args.id,
                        &reference,
                        &current,
                        std::path::Path::new("."),
                    )?;
                    resolved.validate()?;
                    resolved.close_current(&actor, current, send)?
                } else {
                    Closeout {
                        id: args.id,
                        handoff_operation_id: args.handoff_operation_id.ok_or_else(missing)?,
                        operation_id: args.operation_id.ok_or_else(missing)?,
                        revision: args.revision.ok_or_else(missing)?,
                        artifact_head: args.artifact_head.ok_or_else(missing)?,
                        merge_commit: args.merge_commit.ok_or_else(missing)?,
                        evidence: args.evidence.ok_or_else(missing)?,
                    }
                    .close(&actor, send)?
                }
            }
        };
        print(&value)
    }
}

impl Closeout {
    fn landed(
        id: &str,
        reference: &str,
        review: &Value,
        repo: &std::path::Path,
    ) -> Result<Self, CliError> {
        use sha2::{Digest, Sha256};
        let invalid = || {
            input_error(
                "inspect the accepted handoff and its exact revision with tix review inspect",
            )
        };
        let revision = review["revision"]
            .as_i64()
            .filter(|r| (1..=9_007_199_254_740_991).contains(r))
            .ok_or_else(invalid)?;
        let handoff = review["handoff_operation_id"]
            .as_str()
            .ok_or_else(invalid)?;
        let artifact =
            commit(review["artifact_head"].as_str().ok_or_else(invalid)?).map_err(input_error)?;
        let git = |args: &[&str]| local_git(repo, args);
        let resolve = |spec: &str| resolve_git_object(repo, spec);
        if reference.trim().is_empty() || resolve(&format!("{artifact}^{{commit}}"))? != artifact {
            return Err(invalid());
        }
        let landing = resolve(&format!("{reference}^{{commit}}"))?;
        // Prefer the tree proof so deepening a shallow checkout cannot change retry evidence.
        let relation = if resolve(&format!("{artifact}^{{tree}}"))?
            == resolve(&format!("{landing}^{{tree}}"))?
        {
            "identical tree"
        } else if git(&["merge-base", "--is-ancestor", &artifact, &landing])?
            .status
            .success()
        {
            "ancestor"
        } else {
            return Err(input_error(
                "cannot verify landing by ancestry or exact tree equality; if independently verified replacement work completed, inspect the retained handoff before using tix review retire-authorize",
            ));
        };
        let digest = Sha256::digest(
            json!([
                "landed-v1",
                id,
                handoff,
                revision,
                artifact,
                landing,
                relation
            ])
            .to_string(),
        );
        Ok(Self {
            id: id.into(),
            handoff_operation_id: handoff.into(),
            revision,
            operation_id: hex::encode(digest),
            evidence: format!("Local Git verified {artifact} at {landing} ({relation})"),
            artifact_head: artifact,
            merge_commit: landing,
        })
    }

    fn validate(&self) -> Result<(), CliError> {
        for id in [&self.id, &self.handoff_operation_id, &self.operation_id] {
            validate_id(id).map_err(input_error)?;
        }
        if self.handoff_operation_id == self.operation_id {
            return Err(input_error(
                "closeout needs an operation ID distinct from the handoff",
            ));
        }
        if self.evidence.trim().is_empty() || self.evidence.len() > 16_384 {
            return Err(input_error(
                "closeout evidence must contain 1 to 16384 bytes",
            ));
        }
        Ok(())
    }

    fn matches_artifact(&self, value: &Value) -> bool {
        value["task_id"] == self.id
            && value["handoff_operation_id"] == self.handoff_operation_id
            && value["revision"] == self.revision
            && value["artifact_head"] == self.artifact_head
    }

    fn verify_receipt(&self, receipt: &Value, current: &Value) -> bool {
        self.matches_artifact(receipt)
            && receipt["state"] == "completed"
            && receipt["merge_commit"] == self.merge_commit
            && receipt["closeout_evidence"] == self.evidence
            && ["owner", "reviewer", "generation", "review_generation"]
                .iter()
                .all(|field| receipt[*field] == current[*field])
    }

    fn close(
        &self,
        actor: &str,
        mut send: impl FnMut(Request) -> Result<Reply, CliError>,
    ) -> Result<Value, CliError> {
        self.validate()?;
        let base = format!("/tasks/{}/detached-review", self.id);
        let current = send(get(base))?.ok()?;
        self.close_current(actor, current, send)
    }

    fn close_current(
        &self,
        actor: &str,
        current: Value,
        mut send: impl FnMut(Request) -> Result<Reply, CliError>,
    ) -> Result<Value, CliError> {
        let base = format!("/tasks/{}/detached-review", self.id);
        let recover = || {
            unknown_outcome(format!(
                "inspect the exact closeout receipt with tix review inspect {} --operation-id {} using the same signer before retrying",
                self.id, self.operation_id
            ))
        };

        if current["protocol"] != "detached-review-v1"
            || current["supported"] != true
            || !self.matches_artifact(&current)
            || ["generation", "review_generation"].iter().any(|field| {
                current[*field]
                    .as_str()
                    .is_none_or(|value| hex_id::<64>(value).is_err())
            })
            || !matches!(current["state"].as_str(), Some("accepted" | "completed"))
        {
            return Err(input_error(
                "expected the exact independently accepted detached handoff, revision, and artifact head; run tix review inspect",
            ));
        }
        let owner = current["owner"]
            .as_str()
            .filter(|value| check_principal(value).is_ok());
        let reviewer = current["reviewer"]
            .as_str()
            .filter(|value| check_principal(value).is_ok());
        if owner.is_none()
            || reviewer.is_none()
            || owner == reviewer
            || owner == Some(actor)
            || reviewer == Some(actor)
        {
            return Err(input_error(
                "closeout requires a signer independent of both the builder and the accepting reviewer",
            ));
        }
        let receipt_route = format!("{base}/receipts/{}", self.operation_id);
        if current["state"] == "completed" {
            let receipt = send(get(receipt_route))
                .and_then(Reply::ok)
                .map_err(|_| recover())?;
            return self
                .verify_receipt(&receipt, &current)
                .then_some(receipt)
                .ok_or_else(recover);
        }

        let effective = send(get(format!("/tasks/{}/revision/effective", self.id)))?.ok()?;
        if effective["revision"] != self.revision
            || effective["task"]["id"] != self.id
            || effective
                .get("completion")
                .is_none_or(|completion| !completion.is_null())
        {
            return Err(input_error(
                "the effective work revision changed or already completed; inspect the handoff again",
            ));
        }
        let request = Request::post(
            format!("{base}/closeout"),
            json!({
                "operation_id":self.operation_id, "handoff_operation_id":self.handoff_operation_id,
                "artifact_head":self.artifact_head, "merge_commit":self.merge_commit, "evidence":self.evidence,
            }),
        );
        let posted = match send(request) {
            Ok(reply) if (200..300).contains(&reply.status) => reply.body,
            Ok(reply)
                if (400..500).contains(&reply.status) && !matches!(reply.status, 408 | 429) =>
            {
                return Err(failure(format!(
                    "HTTP {}: closeout rejected; inspect the current detached review and verify scoped write authority",
                    reply.status
                )));
            }
            _ => None,
        };
        let receipt = send(get(receipt_route))
            .and_then(Reply::ok)
            .map_err(|_| recover())?;
        if !self.verify_receipt(&receipt, &current) || posted.is_some_and(|post| post != receipt) {
            return Err(recover());
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod landed_tests;
