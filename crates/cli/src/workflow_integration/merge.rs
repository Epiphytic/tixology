use super::{
    Action, Context, Decimal, GitHub, INTEGRATION_RECEIPT_MISSING, IntegrationBody,
    IntegrationMethod, Proof, Scope, SignedScope, Target, checked_oid, git,
    github::{MergeReply, PullObservation},
};
use crate::{
    CliError, Credentials, Method, Request, execution_trace::hex_id, failure, input_error, json,
    validate_id,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

mod ci_gate;
mod journal;

type Output<T> = std::result::Result<T, CliError>;

const READY: &str = "https://tixology.dev/workflows/reviewed-build#integration-ready";

#[derive(Args)]
pub(crate) struct Command {
    #[command(flatten)]
    scope: Scope,
    #[arg(long, value_parser = hex_id::<64>)]
    authorization_event: String,
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    lease_generation: i64,
    /// Read exact readiness and protection evidence without starting an intent
    #[arg(long, conflicts_with = "protection_sha256")]
    check: bool,
    /// Exact protection digest from a reviewed preflight
    #[arg(long, required_unless_present = "check", value_parser = hex_id::<64>)]
    protection_sha256: Option<String>,
    /// Start a fresh reviewed operation after the named definite rejection
    #[arg(long, conflicts_with = "check")]
    retry_rejected: Option<String>,
    /// Trusted Git checkout containing the reviewed base and head
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Private operator trust metadata for required CI and PR review receipts
    #[arg(long)]
    ci_trust: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Lease {
    #[serde(flatten)]
    identity: LeaseIdentity,
    expires_at: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct LeaseIdentity {
    task: String,
    attempt: i64,
    workflow_digest: String,
    work_revision: i64,
    authorization_event_id: String,
    event_id: String,
    actor: String,
    grant_id: String,
    generation: i64,
    recorded_at: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    origin: String,
    project: String,
    task: String,
    operation_key: String,
    pr: Decimal,
    pr_id: Decimal,
    target: Target,
    lease: LeaseIdentity,
    artifact_event_id: String,
    artifact_sha256: String,
    ontology_event_id: String,
    technical_event_id: String,
    authorization_at: i64,
    base: String,
    head: String,
    tree: String,
    protection_sha256: String,
}

impl Command {
    pub(super) fn run(
        self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
        receipt_lookup: impl FnOnce(Request, &'static str) -> Output<Option<Value>>,
        query: impl Fn(Request) -> Output<Value>,
    ) -> Output<Value> {
        for value in [
            &self.scope.task,
            &self.scope.grant,
            &self.scope.operation_key,
        ] {
            validate_id(value).map_err(input_error)?;
        }
        if let Some(previous) = &self.retry_rejected {
            validate_id(previous).map_err(input_error)?;
            if previous == &self.scope.operation_key {
                return Err(input_error(
                    "a reviewed retry requires a fresh operation key",
                ));
            }
        }
        let actor = credentials.public_key().map_err(failure)?;
        let route = format!(
            "/tasks/{}/workflow/attempts/{}",
            self.scope.task, self.scope.attempt
        );
        if !self.check {
            let lookup = Request::new(
                Method::GET,
                format!(
                    "{route}/integration-receipts/integrator/{}/{}",
                    self.scope.grant, self.scope.operation_key
                ),
                None,
            );
            if let Some(receipt) = receipt_lookup(lookup, INTEGRATION_RECEIPT_MISSING)? {
                self.check_receipt(&receipt, None)?;
                return Ok(receipt);
            }
        }
        let context = Context::read(&route, "integrator", &self.scope.grant, &query)?;
        let method = context
            .validate_attempt(self.scope.attempt)
            .map_err(failure)?;
        let authorization = context
            .authorization(&self.authorization_event, &self.scope.pr)
            .map_err(failure)?;
        let lease = self.lease(&context, &actor)?;
        let target = &context.integration_target;
        let tree = git::LocalGit::open(&self.repo)
            .and_then(|repository| repository.reviewed_head_tree(&context.base, &context.head))
            .map_err(input_error)?;
        let github = GitHub::from_environment().map_err(input_error)?;
        if self.check {
            self.require_ready(&context, &query)?;
            let protection = self.check_provider(&github, &context)?;
            let gate = ci_gate::verify(
                &query,
                project,
                &self.scope.task,
                &self.scope.pr,
                &context,
                &tree,
                &self.repo,
                self.ci_trust.as_deref(),
            )?;
            if gate.profiled() && self.check_provider(&github, &context)? != protection {
                return Err(failure(
                    "GitHub branch protection changed during CI verification",
                ));
            }
            gate.recheck(&query)?;
            return Ok(json!({
                "status": "merge_preflight", "task": self.scope.task, "repository_id": target.repository_id,
                "pull_request_id": authorization.pull_request.id, "pull_request_number": self.scope.pr,
                "target_ref": target.target_ref, "base": context.base, "head": context.head,
                "reviewed_tree": tree, "protection_sha256": protection,
                "merge_method": method.merge_method(),
            }));
        }

        let pin = self.protection_sha256.as_ref().ok_or_else(|| {
            input_error("conditional merge requires the reviewed protection digest")
        })?;
        let intent = Intent {
            origin: origin.to_owned(),
            project: project.to_owned(),
            task: self.scope.task.clone(),
            operation_key: self.scope.operation_key.clone(),
            pr: self.scope.pr.clone(),
            pr_id: authorization.pull_request.id.clone(),
            target: target.clone(),
            lease: lease.identity.clone(),
            artifact_event_id: context.artifact_event_id.clone(),
            artifact_sha256: context.sha256.clone(),
            ontology_event_id: context.ontology_event_id.clone(),
            technical_event_id: context.technical_event_id.clone(),
            authorization_at: authorization.recorded_at,
            base: context.base.clone(),
            head: context.head.clone(),
            tree,
            protection_sha256: pin.clone(),
        };
        let journal =
            journal::Journal::open(target.repository_id.as_str(), self.scope.pr.as_str())?;
        let mut saved = match journal.read()? {
            Some(saved) if saved.intent == intent => saved,
            previous => {
                let retry = previous
                    .as_ref()
                    .map(|saved| saved.review_retry(&intent, self.retry_rejected.as_deref()))
                    .transpose()?;
                if previous.is_none() && self.retry_rejected.is_some() {
                    return Err(failure("no matching definite rejection in the PR journal"));
                }
                let protection = self.check_provider(&github, &context)?;
                if &protection != pin {
                    return Err(failure(
                        "GitHub branch protection changed since the reviewed preflight",
                    ));
                }
                self.require_ready(&context, &query)?;
                let current = Context::read(&route, "integrator", &self.scope.grant, &query)?;
                self.require_same_intent(&current, &actor, &intent)?;
                let gate = ci_gate::verify(
                    &query,
                    project,
                    &self.scope.task,
                    &self.scope.pr,
                    &current,
                    &intent.tree,
                    &self.repo,
                    self.ci_trust.as_deref(),
                )?;
                let final_context = if gate.profiled() {
                    self.require_ready(&current, &query)?;
                    if &self.check_provider(&github, &current)? != pin {
                        return Err(failure(
                            "GitHub branch protection changed during CI verification",
                        ));
                    }
                    Context::read(&route, "integrator", &self.scope.grant, &query)?
                } else {
                    current
                };
                let current_lease = self.require_same_intent(&final_context, &actor, &intent)?;
                gate.recheck(&query)?;
                let started_second = self.require_live(current_lease, authorization.recorded_at)?;
                let mut saved =
                    journal::State::new(intent, started_second, retry.unwrap_or_default());
                journal.write(&saved, previous.is_none())?;
                // An ambiguous attempt remains fenced even if interrupted before the PUT.
                match github.conditional_merge(
                    target,
                    &self.scope.pr,
                    &context.head,
                    method.merge_method(),
                ) {
                    MergeReply::Acknowledged(sha) => {
                        saved.acknowledged_sha = Some(sha);
                        journal.write(&saved, false)?;
                    }
                    MergeReply::Rejected(rejection) => {
                        saved.rejection = Some(rejection);
                        journal.write(&saved, false)?;
                    }
                    MergeReply::Unknown => {}
                }
                saved
            }
        };
        if let Some(rejection) = saved.rejection {
            return Err(failure(format!(
                "GitHub rejected conditional merge ({}) and the PR journal recorded the rejection; a reviewed retry requires a fresh operation key",
                rejection.status()
            )));
        }
        let proof = self.reconcile(&github, &context, &saved, method)?;
        let merge_sha = proof.merge_commit.clone();
        let body = match &saved.verified_body {
            Some(body) => {
                let prior: Value = serde_json::from_str(body).map_err(failure)?;
                if prior["proof"]["merge_commit"] != merge_sha
                    || prior["proof"]["merge_tree"] != saved.intent.tree
                {
                    return Err(failure(
                        "observed GitHub result conflicts with the recorded verification",
                    ));
                }
                body.clone()
            }
            None => {
                let body = IntegrationBody {
                    scope: SignedScope {
                        workflow_digest: method.digest(),
                        expected_revision: context.work_revision,
                        grant_id: &self.scope.grant,
                        idempotency_key: &self.scope.operation_key,
                    },
                    authorization_event_id: &self.authorization_event,
                    lease_generation: self.lease_generation,
                    proof,
                };
                let body = serde_json::to_string(&body).map_err(failure)?;
                saved.verified_body = Some(body.clone());
                journal.write(&saved, false)?;
                body
            }
        };
        let receipt = query(Request::new(
            Method::POST,
            format!("{route}/integrations"),
            Some(body.into_bytes()),
        ))?;
        self.check_receipt(&receipt, Some(&merge_sha))?;
        Ok(receipt)
    }

    fn require_same_intent<'a>(
        &self,
        current: &'a Context,
        actor: &str,
        intent: &Intent,
    ) -> Output<&'a Lease> {
        let authorization = current
            .authorization(&self.authorization_event, &self.scope.pr)
            .map_err(failure)?;
        let lease = self.lease(current, actor)?;
        if lease.identity != intent.lease
            || current.integration_target != intent.target
            || current.base != intent.base
            || current.head != intent.head
            || current.artifact_event_id != intent.artifact_event_id
            || current.sha256 != intent.artifact_sha256
            || current.ontology_event_id != intent.ontology_event_id
            || current.technical_event_id != intent.technical_event_id
            || authorization.recorded_at != intent.authorization_at
            || authorization.pull_request.id != intent.pr_id
        {
            return Err(failure(
                "integrator authority or reviewed candidate changed before merge",
            ));
        }
        Ok(lease)
    }

    fn check_receipt(&self, receipt: &Value, commit: Option<&str>) -> Output<()> {
        Action::Record {
            authorization_event: self.authorization_event.clone(),
            lease_generation: self.lease_generation,
            repo: self.repo.clone(),
        }
        .check_replay(&self.scope, receipt)?;
        if commit.is_some_and(|sha| receipt["proof"]["merge_commit"] != sha) {
            return Err(failure("Tix receipt refers to a different verified merge"));
        }
        Ok(())
    }

    fn lease<'a>(&self, context: &'a Context, actor: &str) -> Output<&'a Lease> {
        context
            .lease
            .as_ref()
            .filter(|lease| {
                let identity = &lease.identity;
                identity.task == self.scope.task
                    && identity.attempt == self.scope.attempt
                    && identity.workflow_digest == context.workflow_digest
                    && identity.work_revision == context.work_revision
                    && identity.authorization_event_id == self.authorization_event
                    && identity.actor == actor
                    && identity.grant_id == self.scope.grant
                    && identity.generation == self.lease_generation
                    && crate::workflow_review::lower_hex(&identity.event_id, 64)
            })
            .ok_or_else(|| failure("conditional merge requires the exact scoped integrator lease"))
    }

    fn require_live(&self, lease: &Lease, approved: i64) -> Output<i64> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(failure)?;
        let now = i64::try_from(elapsed.as_micros()).map_err(failure)?;
        let second = i64::try_from(elapsed.as_secs()).map_err(failure)?;
        if lease.identity.recorded_at <= 0
            || lease.identity.recorded_at > now
            || lease.expires_at <= now
            || approved >= second * 1_000_000
        {
            return Err(failure(
                "conditional merge requires a live lease and a prior authorization second",
            ));
        }
        Ok(second)
    }

    fn require_ready(
        &self,
        context: &Context,
        query: &impl Fn(Request) -> Output<Value>,
    ) -> Output<()> {
        let workflow = query(Request::new(
            Method::GET,
            format!("/tasks/{}/workflow", self.scope.task),
            None,
        ))?;
        if workflow["workflow"]["state"] != READY
            || workflow["workflow"]["digest"] != context.workflow_digest
            || workflow["work_revision"] != context.work_revision
        {
            return Err(failure(
                "conditional merge requires the current integration-ready work revision",
            ));
        }
        Ok(())
    }

    fn check_provider(&self, github: &GitHub, context: &Context) -> Output<String> {
        let authorization = context
            .authorization(&self.authorization_event, &self.scope.pr)
            .map_err(failure)?;
        let target = &context.integration_target;
        self.require_live(
            context
                .lease
                .as_ref()
                .ok_or_else(|| failure("missing integration lease"))?,
            authorization.recorded_at,
        )?;
        let first = github.branch_protection(target).map_err(failure)?;
        let (pull, tip) = github
            .observe(target, &self.scope.pr, true)
            .map_err(failure)?;
        if tip.as_deref() != Some(&context.base) {
            return Err(failure("GitHub target base changed from the reviewed base"));
        }
        pull.mergeable_open(target, &authorization.pull_request)
            .map_err(failure)?;
        let second = github.branch_protection(target).map_err(failure)?;
        if first != second {
            return Err(failure(
                "GitHub branch protections changed during preflight",
            ));
        }
        Ok(second)
    }

    fn reconcile<'a>(
        &'a self,
        github: &GitHub,
        context: &'a Context,
        saved: &journal::State,
        method: IntegrationMethod,
    ) -> Output<Proof<'a>> {
        let authorization = context
            .authorization(&self.authorization_event, &self.scope.pr)
            .map_err(failure)?;
        let target = &context.integration_target;
        let held = |error| {
            failure(format!(
                "conditional merge held for reconciliation: {error}"
            ))
        };
        let (pull, tip) = github.observe(target, &self.scope.pr, true).map_err(held)?;
        let tip = tip.ok_or_else(|| failure("missing observed GitHub target tip"))?;
        let PullObservation::Merged(merged) = pull
            .inspect(
                target,
                &authorization.pull_request,
                authorization.recorded_at,
            )
            .map_err(held)?
        else {
            return Err(failure(
                "conditional merge held for reconciliation: GitHub has no verified merged effect for this intent",
            ));
        };
        let merge_time = merged.reported_merged_at;
        if merge_time < saved.started_second
            || merge_time.saturating_mul(1_000_000)
                >= context.lease.as_ref().map_or(0, |lease| lease.expires_at)
            || saved
                .acknowledged_sha
                .as_ref()
                .is_some_and(|sha| sha != &merged.merge_commit)
        {
            return Err(failure(
                "conditional merge held for reconciliation: observed GitHub merge conflicts with the intent or acknowledgment",
            ));
        }
        let commit = github.commit(target, &merged.merge_commit).map_err(held)?;
        let parents: Vec<_> = commit
            .parents
            .iter()
            .map(|parent| parent.sha.as_str())
            .collect();
        let expected = match method {
            IntegrationMethod::Classic => vec![&context.base, &context.head],
            IntegrationMethod::SingleParent(_) => vec![&context.base],
        };
        if parents != expected
            || commit.tree.sha != saved.intent.tree
            || checked_oid(&commit.tree.sha).is_err()
        {
            return Err(failure(
                "conditional merge held for reconciliation: result has a conflicting base, parent list or reviewed tree",
            ));
        }
        github
            .require_ancestor(target, &merged.merge_commit, &tip)
            .map_err(held)?;
        Ok(Proof {
            pull_request_id: merged.id,
            pull_request_number: &self.scope.pr,
            base_repository_id: &target.repository_id,
            head_repository_id: &target.repository_id,
            target_ref: &target.target_ref,
            head: &context.head,
            merge_commit: merged.merge_commit,
            first_parent: context.base.clone(),
            second_parent: matches!(method, IntegrationMethod::Classic)
                .then(|| context.head.clone()),
            merge_parent_count: parents.len() as u8,
            merge_tree: commit.tree.sha,
            reviewed_head_tree: saved.intent.tree.clone(),
            target_tip: tip,
            target_contains_merge: true,
            reported_merged_at: merge_time,
            verification: method.verification(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditional_merge_lease_identity_excludes_expiration() {
        let mut payload = json!({
            "task": "task", "attempt": 1, "workflow_digest": "digest",
            "work_revision": 2, "authorization_event_id": "authorization",
            "event_id": "lease", "actor": "integrator", "grant_id": "grant",
            "generation": 1, "recorded_at": 1, "expires_at": 15,
        });
        let original: Lease = serde_json::from_value(payload.clone()).unwrap();
        payload["expires_at"] = json!(20);
        let updated: Lease = serde_json::from_value(payload.clone()).unwrap();
        assert_eq!(original.identity, updated.identity);
        assert_ne!(original.expires_at, updated.expires_at);
        payload["generation"] = json!(2);
        let replaced: Lease = serde_json::from_value(payload).unwrap();
        assert_ne!(original.identity, replaced.identity);
    }
}
