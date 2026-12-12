use super::{
    CHANGED_HEAD_PREVIEW_DIGEST, Context, GitHub, INVALIDATION_RECEIPT_MISSING,
    PHASE_CHILD_PREVIEW_DIGEST,
    github::{AuthorizedPull, Decimal, PullObservation},
};
use crate::workflow_hold::WORKING_DIGEST;
use crate::{
    CliError, Method, Request, execution_trace::hex_id, failure, input_error, json, validate_id,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;

type Output<T> = std::result::Result<T, CliError>;

const MERGE_RECOVERY_DIGEST: &str =
    "5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca";

#[derive(Clone, Copy, clap::ValueEnum)]
enum ReplayMethod {
    TwoParent,
    Squash,
    Rebase,
}

pub(crate) fn supports_observation(digest: &str) -> bool {
    matches!(
        digest,
        CHANGED_HEAD_PREVIEW_DIGEST
            | PHASE_CHILD_PREVIEW_DIGEST
            | WORKING_DIGEST
            | MERGE_RECOVERY_DIGEST
    )
}

#[derive(Args)]
pub(crate) struct Scope {
    task: String,
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    attempt: i64,
    /// Current designated grant for this action
    #[arg(long)]
    grant: String,
    /// Display number on the pinned GitHub repository
    #[arg(long, value_parser = Decimal::parse)]
    pr: Decimal,
    /// Event ID of the stored maintainer authorization
    #[arg(long, value_parser = hex_id::<64>)]
    authorization_event: String,
}

#[derive(Args)]
pub(crate) struct Inspect {
    #[command(flatten)]
    scope: Scope,
    /// Verify the observed merge using exact commit objects in this local repository
    #[arg(long)]
    repo: Option<std::path::PathBuf>,
    /// Replay an explicit merge method for the qualified merge-recovery package
    #[arg(long, value_enum, requires = "repo")]
    replay_method: Option<ReplayMethod>,
}

impl Scope {
    fn route(&self) -> Output<String> {
        validate_id(&self.task).map_err(input_error)?;
        validate_id(&self.grant).map_err(input_error)?;
        Ok(format!(
            "/tasks/{}/workflow/attempts/{}",
            self.task, self.attempt
        ))
    }

    fn observe(
        &self,
        route: &str,
        kind: &str,
        with_tip: bool,
        query: &impl Fn(Request) -> Output<Value>,
    ) -> Output<(Context, PullObservation, Option<String>)> {
        let context = Context::read(route, kind, &self.grant, query)?;
        if !supports_observation(&context.workflow_digest) {
            return Err(failure(
                "changed-head observation requires a supported workflow digest",
            ));
        }
        context.validate_scope(self.attempt).map_err(failure)?;
        let target = &context.integration_target;
        let authorization = context
            .authorization(&self.authorization_event, &self.pr)
            .map_err(failure)?;
        let github = GitHub::from_environment().map_err(input_error)?;
        let (pull, tip) = github
            .observe(target, &self.pr, with_tip)
            .map_err(failure)?;
        let observation = pull
            .inspect(
                target,
                &authorization.pull_request,
                authorization.recorded_at,
            )
            .map_err(failure)?;
        Ok((context, observation, tip))
    }
}

impl Inspect {
    pub(super) fn inspect(self, query: impl Fn(Request) -> Output<Value>) -> Output<Value> {
        let scope = self.scope;
        let route = scope.route()?;
        let (context, observation, tip) =
            scope.observe(&route, "integrator", self.repo.is_some(), &query)?;
        let recovery = context.workflow_digest == MERGE_RECOVERY_DIGEST;
        if self.replay_method.is_some() && !recovery {
            return Err(input_error(
                "explicit replay requires the merge-recovery workflow pin",
            ));
        }
        let mut report = json!({
            "task": scope.task,
            "attempt": scope.attempt,
            "workflow_digest": context.workflow_digest,
            "work_revision": context.work_revision,
            "authorization_event_id": scope.authorization_event,
            "pull_request_number": scope.pr,
            "expected_head": context.head,
        });
        match observation {
            PullObservation::Open(pull) => {
                report["status"] = json!(if pull.head == context.head {
                    "open_unchanged"
                } else {
                    "open_changed"
                });
                report["observed_head"] = json!(pull.head);
            }
            PullObservation::Merged(pull) => {
                report["status"] = json!("merged_record_required");
                report["observed_head"] = json!(context.head);
                report["merge_commit"] = json!(pull.merge_commit);
                if let Some(repo) = self.repo {
                    let tip = tip.ok_or_else(|| failure("missing observed GitHub target tip"))?;
                    match super::git::LocalGit::open(&repo).and_then(|git| {
                        if matches!(self.replay_method, Some(ReplayMethod::Rebase)) {
                            let proof = git.verify_rebase(
                                &context.base,
                                &context.head,
                                &pull.merge_commit,
                                &tip,
                            )?;
                            return Ok((
                                proof.merge,
                                Some(json!({
                                    "method": "rebase", "reviewed_base": context.base,
                                    "reviewed_commits": proof.reviewed_commits,
                                    "rewritten_commits": proof.rewritten_commits,
                                })),
                            ));
                        }
                        let proof = git.verify_reconciliation(
                            &context.base,
                            &context.head,
                            &pull.merge_commit,
                            &tip,
                        )?;
                        let method = match self.replay_method {
                            Some(ReplayMethod::TwoParent) if proof.second_parent.is_some() => {
                                Some("two_parent")
                            }
                            Some(ReplayMethod::Squash) if proof.second_parent.is_none() => {
                                Some("squash")
                            }
                            Some(_) => {
                                return Err(
                                    "observed commit does not match the explicit replay method"
                                        .into(),
                                );
                            }
                            None => None,
                        };
                        Ok((
                            proof,
                            method.map(|method| {
                                json!({
                                    "method": method, "reviewed_base": context.base,
                                })
                            }),
                        ))
                    }) {
                        Ok((proof, replay)) => {
                            report["verification"] = json!({
                                "repository_id": context.integration_target.repository_id,
                                "target_ref": context.integration_target.target_ref,
                                "reviewed_base": context.base,
                                "reviewed_head": context.head,
                                "first_parent": proof.first_parent,
                                "second_parent": proof.second_parent,
                                "merged_tree": proof.merge_tree,
                                "reviewed_head_tree": proof.reviewed_head_tree,
                                "target_tip": tip,
                            });
                            if let Some(replay) = replay {
                                let mut signed_proof = json!({
                                    "pull_request_id": pull.id, "pull_request_number": scope.pr,
                                    "base_repository_id": context.integration_target.repository_id,
                                    "head_repository_id": context.integration_target.repository_id,
                                    "target_ref": context.integration_target.target_ref,
                                    "head": context.head, "merge_commit": pull.merge_commit,
                                    "first_parent": proof.first_parent,
                                    "merge_parent_count": 1 + u8::from(proof.second_parent.is_some()),
                                    "merge_tree": proof.merge_tree, "reviewed_head_tree": proof.reviewed_head_tree,
                                    "target_tip": tip, "target_contains_merge": true,
                                    "reported_merged_at": pull.reported_merged_at,
                                    "verification": "githubReviewedReplayAttestation", "replay": replay,
                                });
                                if let Some(second) = proof.second_parent {
                                    signed_proof["second_parent"] = json!(second);
                                }
                                report["proof"] = signed_proof;
                            } else if recovery {
                                report["status"] = json!("replay_method_required");
                            } else if proof.second_parent.is_some() {
                                report["status"] = json!("investigate_incompatible_merge_method");
                            }
                        }
                        Err(error) => {
                            report["status"] = json!("investigate_unverified_merge");
                            report["verification_error"] = json!(error.to_string());
                        }
                    }
                }
            }
        }
        Ok(report)
    }
}

#[derive(Args)]
pub(crate) struct Invalidation {
    #[command(flatten)]
    scope: Scope,
    /// Exact distinct PR head to invalidate
    #[arg(long, value_parser = hex_id::<40>)]
    observed_head: String,
    /// Reuse this key with identical arguments to recover the original receipt
    #[arg(long)]
    operation_key: String,
}

#[derive(Deserialize)]
pub(super) struct StagedWitness {
    grant_id: String,
    authorization_event_id: String,
    approval_digest: String,
    lease_event_id: String,
    lease_generation: i64,
    expected_sequence: u64,
}

#[derive(Serialize)]
struct OpenObservation {
    #[serde(flatten)]
    pull: AuthorizedPull,
    merged: bool,
    draft: bool,
}

impl Invalidation {
    pub(super) fn run(
        self,
        receipt_lookup: impl FnOnce(Request, &'static str) -> Output<Option<Value>>,
        query: impl Fn(Request) -> Output<Value>,
    ) -> Output<Value> {
        let route = self.scope.route()?;
        validate_id(&self.operation_key).map_err(input_error)?;
        let lookup = format!(
            "{route}/integration-invalidation-receipts/{}/{}",
            self.scope.grant, self.operation_key
        );
        if let Some(receipt) = receipt_lookup(
            Request::new(Method::GET, lookup, None),
            INVALIDATION_RECEIPT_MISSING,
        )? {
            if receipt["task"] != self.scope.task
                || !receipt["workflow_digest"]
                    .as_str()
                    .is_some_and(supports_observation)
                || receipt["attempt"] != self.scope.attempt
                || receipt["grant_id"] != self.scope.grant
                || receipt["idempotency_key"] != self.operation_key
                || receipt["pull_request_number"] != self.scope.pr.as_str()
                || receipt["authorization_event_id"] != self.scope.authorization_event
                || receipt["observed_head"] != self.observed_head
            {
                return Err(failure(
                    "stored invalidation receipt does not match the explicit attempt and input",
                ));
            }
            return Ok(receipt);
        }

        let (context, observation, _) = self.scope.observe(&route, "maintainer", false, &query)?;
        let PullObservation::Open(pull) = observation else {
            return Err(failure("invalidation requires an open pull request"));
        };
        if pull.head == context.head || pull.head != self.observed_head {
            return Err(failure(
                "invalidation requires the exact distinct observed pull request head",
            ));
        }
        let mut body = json!({
            "workflow_digest": context.workflow_digest,
            "expected_revision": context.work_revision,
            "grant_id": self.scope.grant,
            "authorization_event_id": self.scope.authorization_event,
            "idempotency_key": self.operation_key,
            "pull_request": OpenObservation { pull, merged: false, draft: false },
        });
        if context.workflow_digest == WORKING_DIGEST {
            let witness = context.invalidation.ok_or_else(|| failure(
                "staged invalidation requires the exact approving maintainer and active integration lease",
            ))?;
            if witness.grant_id != self.scope.grant
                || witness.authorization_event_id != self.scope.authorization_event
                || witness.lease_generation < 1
                || witness.expected_sequence < 3
            {
                return Err(failure(
                    "staged invalidation context differs from the explicit approval",
                ));
            }
            body["approval_digest"] =
                json!(hex_id::<64>(&witness.approval_digest).map_err(failure)?);
            body["lease_event_id"] = json!(hex_id::<64>(&witness.lease_event_id).map_err(failure)?);
            body["lease_generation"] = json!(witness.lease_generation);
            body["expected_sequence"] = json!(witness.expected_sequence);
        }
        query(Request::new(
            Method::POST,
            format!("{route}/integration-invalidations"),
            Some(serde_json::to_vec(&body).map_err(failure)?),
        ))
    }
}
