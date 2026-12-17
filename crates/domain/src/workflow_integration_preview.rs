use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::{APPROVE, Grant, READ},
    forest::{StoredNode, not_found, tree},
    validate_id,
    workflow_integration_target::decimal_id,
    workflow_registry::{
        INTEGRATION_PREVIEW_DIGEST, PHASE_CHILD_PREVIEW_DIGEST, integration_preview_digest,
        single_parent_integration_preview_digest,
    },
    workflow_role_preview::attempt_number,
};

mod changed_head;
mod closeout;

pub(super) use changed_head::{INVALIDATE_HEAD, OpenPullObservation};
pub(super) use closeout::CLOSEOUT;

const INTEGRATOR: &str = "https://tixology.dev/workflows/reviewed-build#integrator";
pub(super) const INTEGRATE: &str =
    "https://tixology.dev/workflows/reviewed-build#integrate-transition";
const INTEGRATION_READY: &str = "https://tixology.dev/workflows/reviewed-build#integration-ready";
const READY_TO_PUSH: &str = "https://tixology.dev/workflows/reviewed-build#ready-to-push";
const CLOSEOUT_READY: &str = "https://tixology.dev/workflows/reviewed-build#closeout-ready";
const MICROS: i64 = 1_000_000;
const CLASSIC_VERIFICATION: &str = "githubMergeCommitAttestation";
const SINGLE_PARENT_VERIFICATION: &str = "githubSingleParentReviewedTreeAttestation";

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntegrationShape {
    Classic,
    SingleParent,
}

impl IntegrationShape {
    fn for_digest(digest: &str) -> Result<Self, Failure> {
        match digest {
            INTEGRATION_PREVIEW_DIGEST => Ok(Self::Classic),
            _ if single_parent_integration_preview_digest(digest) => Ok(Self::SingleParent),
            _ => Err(stale()),
        }
    }

    fn result_table(self) -> &'static str {
        match self {
            Self::Classic => "workflow_attempt_integration_receipts",
            Self::SingleParent => "workflow_attempt_single_parent_integration_receipts",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Maintainer,
    Integrator,
}

impl Kind {
    fn path(value: &str) -> Result<Self, Failure> {
        match value {
            "maintainer" => Ok(Self::Maintainer),
            "integrator" => Ok(Self::Integrator),
            _ => Err(not_found()),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Maintainer => "maintainer",
            Self::Integrator => "integrator",
        }
    }

    fn receipt_table(self, shape: IntegrationShape) -> &'static str {
        match self {
            Self::Maintainer => "workflow_attempt_integration_authorizations",
            Self::Integrator => shape.result_table(),
        }
    }

    fn wire_receipt(self, row: Value) -> Result<Value, Failure> {
        let mut receipt = json!({
            "task": row["task_id"],
            "attempt": row["attempt"],
            "workflow_digest": row["digest"],
            "work_revision": row["work_revision"],
            "actor": row["actor"],
            "grant_id": row["grant_id"],
            "idempotency_key": row["idempotency_key"],
            "event_id": row["event_id"],
            "recorded_at": row["recorded_at"],
            "evidence_digest": row["evidence_digest"],
            "artifact_event_id": row["artifact_event"],
            "ontology_event_id": row["ontology_event"],
            "technical_event_id": row["technical_event"],
        });
        match self {
            Self::Maintainer => {
                receipt["pull_request"] = json!({
                    "id": row["pull_request_id"],
                    "number": row["pull_request_number"],
                    "base_repository_id": row["base_repository_id"],
                    "head_repository_id": row["head_repository_id"],
                    "target_ref": row["target_ref"],
                    "base": row["base"],
                    "head": row["head"],
                    "state": row["pull_state"],
                });
            }
            Self::Integrator => {
                let merged = row["report_merged_at"]
                    .as_i64()
                    .ok_or_else(Failure::internal)?;
                receipt["authorization_event_id"] = row["authorization_event"].clone();
                receipt["lease_generation"] = row["generation"].clone();
                receipt["from_state"] = row["from_state"].clone();
                receipt["to_state"] = row["to_state"].clone();
                receipt["proof"] = json!({
                    "pull_request_id": row["pull_request_id"],
                    "pull_request_number": row["pull_request_number"],
                    "base_repository_id": row["base_repository_id"],
                    "head_repository_id": row["head_repository_id"],
                    "target_ref": row["target_ref"],
                    "head": row["pull_head"],
                    "merge_commit": row["merge_commit"],
                    "first_parent": row["first_parent"],
                    "merge_parent_count": row["merge_parent_count"],
                    "merge_tree": row["merge_tree"],
                    "reviewed_head_tree": row["reviewed_head_tree"],
                    "target_tip": row["target_tip"],
                    "target_contains_merge": row["target_contains_merge"] == 1,
                    "reported_merged_at": merged / MICROS,
                    "verification": row["verification_method"],
                });
                if let Some(parent) = row.get("second_parent") {
                    receipt["proof"]["second_parent"] = parent.clone();
                }
            }
        }
        Ok(receipt)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Designation {
    task: String,
    grant: String,
    kind: Kind,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PullRequest {
    pub(crate) id: String,
    pub(crate) number: String,
    pub(crate) base_repository_id: String,
    pub(crate) head_repository_id: String,
    pub(crate) target_ref: String,
    pub(crate) base: String,
    pub(crate) head: String,
    pub(crate) state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizeIntegration {
    workflow_digest: String,
    expected_revision: i64,
    grant_id: String,
    idempotency_key: String,
    artifact_event_id: String,
    ontology_event_id: String,
    technical_event_id: String,
    pull_request: PullRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimIntegration {
    worker_selection: Option<tixology::execution_capabilities::WorkerSelection>,
    workflow_digest: String,
    expected_revision: i64,
    grant_id: String,
    idempotency_key: String,
    authorization_event_id: String,
    expected_generation: i64,
    lease_seconds: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IntegrationProof {
    pub(crate) pull_request_id: String,
    pub(crate) pull_request_number: String,
    pub(crate) base_repository_id: String,
    pub(crate) head_repository_id: String,
    pub(crate) target_ref: String,
    pub(crate) head: String,
    merge_commit: String,
    pub(crate) first_parent: String,
    #[serde(
        default,
        deserialize_with = "deserialize_parent",
        skip_serializing_if = "Option::is_none"
    )]
    second_parent: Option<String>,
    merge_parent_count: u8,
    merge_tree: String,
    reviewed_head_tree: String,
    target_tip: String,
    target_contains_merge: bool,
    pub(crate) reported_merged_at: i64,
    verification: String,
    #[serde(
        default,
        deserialize_with = "nonnull_replay",
        skip_serializing_if = "Option::is_none"
    )]
    replay: Option<ReviewedReplay>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum ReviewedReplay {
    TwoParent {
        reviewed_base: String,
    },
    Squash {
        reviewed_base: String,
    },
    Rebase {
        reviewed_base: String,
        reviewed_commits: Vec<String>,
        rewritten_commits: Vec<String>,
    },
}

fn nonnull_replay<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<ReviewedReplay>, D::Error> {
    ReviewedReplay::deserialize(value).map(Some)
}

impl IntegrationProof {
    pub(crate) fn validate_single_parent(&self) -> Result<(), Failure> {
        self.validate_shape(IntegrationShape::SingleParent)
            .map(|_| ())
    }

    pub(crate) fn validate_replayed(&self) -> Result<&str, Failure> {
        let invalid = || Failure::bad_request("invalid reviewed GitHub replay attestation");
        let replay = self.replay.as_ref().ok_or_else(invalid)?;
        let (base, shape) = match replay {
            ReviewedReplay::TwoParent { reviewed_base } => (
                reviewed_base,
                self.merge_parent_count == 2
                    && self.second_parent.as_deref() == Some(self.head.as_str()),
            ),
            ReviewedReplay::Squash { reviewed_base } => (
                reviewed_base,
                self.merge_parent_count == 1
                    && self.second_parent.is_none()
                    && self.first_parent == *reviewed_base
                    && self.merge_tree == self.reviewed_head_tree,
            ),
            ReviewedReplay::Rebase {
                reviewed_base,
                reviewed_commits,
                rewritten_commits,
            } => (
                reviewed_base,
                self.merge_parent_count == 1
                    && self.second_parent.is_none()
                    && reviewed_commits.len() == rewritten_commits.len()
                    && reviewed_commits.last() == Some(&self.head)
                    && rewritten_commits.last() == Some(&self.merge_commit)
                    && valid_replay_chain(reviewed_commits, reviewed_base)
                    && valid_replay_chain(rewritten_commits, &self.first_parent)
                    && rewritten_commits
                        .iter()
                        .all(|commit| !reviewed_commits.contains(commit)),
            ),
        };
        if !shape
            || self.verification != "githubReviewedReplayAttestation"
            || !self.target_contains_merge
            || [
                base,
                &self.head,
                &self.merge_commit,
                &self.first_parent,
                &self.merge_tree,
                &self.reviewed_head_tree,
                &self.target_tip,
            ]
            .into_iter()
            .any(|id| !nonzero_git_id(id))
            || self.head == *base
            || self.head == self.first_parent
            || self.merge_commit == *base
            || self.merge_commit == self.head
            || self.merge_commit == self.first_parent
        {
            return Err(invalid());
        }
        Ok(base)
    }

    fn validate_shape(
        &self,
        shape: IntegrationShape,
    ) -> Result<tixology_workflow::Evidence, Failure> {
        use tixology_workflow::Evidence;
        let (verification, evidence, valid_shape) = match shape {
            IntegrationShape::Classic => (
                CLASSIC_VERIFICATION,
                Evidence::VerifiedTaskIntegration,
                self.merge_parent_count == 2
                    && self.second_parent.as_deref().is_some_and(|parent| {
                        github_commit_id(parent) && parent != self.merge_commit
                    }),
            ),
            IntegrationShape::SingleParent => (
                SINGLE_PARENT_VERIFICATION,
                Evidence::VerifiedTaskSingleParentIntegration,
                self.merge_parent_count == 1
                    && self.second_parent.is_none()
                    && self.merge_commit != self.head,
            ),
        };
        if !valid_shape
            || self.replay.is_some()
            || self.verification != verification
            || !self.target_contains_merge
            || self.merge_tree != self.reviewed_head_tree
            || [
                &self.head,
                &self.merge_commit,
                &self.first_parent,
                &self.merge_tree,
                &self.reviewed_head_tree,
                &self.target_tip,
            ]
            .into_iter()
            .any(|value| !github_commit_id(value))
            || self.merge_commit == self.first_parent
        {
            return Err(Failure::bad_request(match shape {
                IntegrationShape::Classic => "invalid classic GitHub merge attestation",
                IntegrationShape::SingleParent => {
                    "invalid single-parent GitHub integration attestation"
                }
            }));
        }
        Ok(evidence)
    }
}

fn nonzero_git_id(id: &str) -> bool {
    github_commit_id(id) && id.bytes().any(|byte| byte != b'0')
}

fn valid_replay_chain(commits: &[String], base: &str) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    !commits.is_empty()
        && commits.len() <= 64
        && commits
            .iter()
            .all(|id| nonzero_git_id(id) && id != base && seen.insert(id))
}

fn deserialize_parent<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(value).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordIntegration {
    workflow_digest: String,
    expected_revision: i64,
    grant_id: String,
    idempotency_key: String,
    authorization_event_id: String,
    lease_generation: i64,
    proof: IntegrationProof,
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn stale() -> Failure {
    conflict("workflow integration attempt, state or revision is stale")
}

fn key_conflict() -> Failure {
    conflict("workflow operation key was used for different input")
}

fn query_text<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}

fn query_i64(row: &Value, key: &str) -> Result<i64, Failure> {
    row[key].as_i64().ok_or_else(Failure::internal)
}

fn exact_input(digest: &str, revision: i64, grant: &str, key: &str) -> Result<(), Failure> {
    validate_id(grant)?;
    validate_id(key)?;
    if !integration_preview_digest(digest) || revision <= 0 {
        return Err(stale());
    }
    Ok(())
}

pub(super) fn github_commit_id(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hash(domain: &[u8], value: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(value);
    format!("{:x}", digest.finalize())
}

pub(super) fn exact_approval_leaf(grant: &Grant, path: &str) -> bool {
    grant.tree == "task"
        && grant.branch == path
        && grant.actions & APPROVE != 0
        && grant.actions & !(APPROVE | READ) == 0
        && grant.delegable == 0
        && grant.parent_id.is_some()
}

// Common root grants and their direct issuance allow independent project roles.
// Project actors are still forbidden from directly holding two of these roles.
pub(super) fn lineage_mentions(lineage: &Value, principal: &str) -> Result<bool, Failure> {
    let entries = lineage.as_array().ok_or_else(Failure::internal)?;
    let root = entries.last().ok_or_else(Failure::internal)?;
    Ok(entries.iter().any(|entry| {
        !entry["parent_id"].is_null()
            && (entry["recipient"] == principal
                || (entry["issuer"] == principal
                    && !(entry["parent_id"] == root["id"] && root["recipient"] == principal)))
    }))
}

pub(super) fn stored_lineage(row: &Value, key: &str) -> Result<Value, Failure> {
    serde_json::from_str(query_text(row, key)?).map_err(|_| Failure::internal())
}

pub(super) fn independent_of(
    actor: &str,
    lineage: &Value,
    prior_actor: &str,
    prior_lineage: Option<Value>,
) -> Result<(), Failure> {
    if actor == prior_actor
        || lineage_mentions(lineage, prior_actor)?
        || prior_lineage
            .as_ref()
            .map(|prior| lineage_mentions(prior, actor))
            .transpose()?
            .unwrap_or(false)
    {
        return Err(Failure::forbidden());
    }
    Ok(())
}

pub(crate) fn check_independence(
    actor: &str,
    lineage: &Value,
    context: &Value,
    authorization: Option<&Value>,
) -> Result<(), Failure> {
    for (prior_actor, stored) in [
        ("builder", Some("builder_lineage")),
        ("enrollment_issuer", None),
        ("acceptance_actor", None),
        ("intake_actor", Some("intake_lineage")),
        ("ontology_actor", Some("ontology_lineage")),
        ("technical_actor", Some("technical_lineage")),
    ] {
        independent_of(
            actor,
            lineage,
            query_text(context, prior_actor)?,
            stored.map(|key| stored_lineage(context, key)).transpose()?,
        )?;
    }
    if let Some(dispatcher) = context["dispatcher"].as_str() {
        independent_of(
            actor,
            lineage,
            dispatcher,
            Some(stored_lineage(context, "dispatch_lineage")?),
        )?;
    }
    if let Some(prior) = authorization {
        independent_of(
            actor,
            lineage,
            query_text(prior, "actor")?,
            Some(stored_lineage(prior, "authority_lineage")?),
        )?;
    }
    Ok(())
}

impl Operation<'_> {
    fn integration_node(
        &self,
        task: &str,
        expected_digest: Option<&str>,
    ) -> Result<(StoredNode, String), Failure> {
        let node = self.load_node(task)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let pin = self.workflow_pin(task)?.ok_or_else(stale)?;
        let digest = query_text(&pin, "digest")?;
        if !(integration_preview_digest(digest) || self.working_integration_enabled(digest)?)
            || expected_digest.is_some_and(|expected| expected != digest)
        {
            return Err(stale());
        }
        self.pinned_workflow_package(digest)?;
        Ok((node, digest.to_owned()))
    }

    pub(crate) fn integration_grant(
        &self,
        node: &StoredNode,
        kind: Kind,
        grant_id: &str,
        actor: &str,
    ) -> Result<Grant, Failure> {
        validate_id(grant_id)?;
        let authority = self.integration_authority_table(&node.id)?;
        let designated = self.query(
            &format!(
                "SELECT 1 AS designated FROM {authority}
             WHERE grant_id = ?1 AND task_id = ?2 AND kind = ?3"
            ),
            &[json!(grant_id), json!(node.id), json!(kind.name())],
        )?;
        if designated.is_empty() {
            return Err(Failure::forbidden());
        }
        let grant = self.live_grant(grant_id)?.ok_or_else(Failure::forbidden)?;
        if grant.recipient != actor || !exact_approval_leaf(&grant, &node.path) {
            return Err(Failure::forbidden());
        }
        Ok(grant)
    }

    fn integration_authority_table(&self, task: &str) -> Result<&'static str, Failure> {
        if self.working_integration_pin(task)?.is_some() {
            Ok("workflow_working_integration_authority")
        } else {
            Ok("workflow_integration_authority")
        }
    }

    pub(super) fn designate_integration_authority(&self) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        if !self.has_workflow_root()? {
            return Err(Failure::forbidden());
        }
        self.require_preview_signed_body()?;
        let input: Designation = self.parse()?;
        let (node, _) = self.integration_node(&input.task, None)?;
        let authority = self.integration_authority_table(&input.task)?;
        validate_id(&input.grant)?;
        self.reject_authorization_designated_grant(&input.grant)?;
        self.reject_coverage_designated_grant(&input.grant)?;
        self.reject_working_task_approval_designated_grant(&input.grant)?;
        let grant = self.live_grant(&input.grant)?.ok_or_else(not_found)?;
        if !exact_approval_leaf(&grant, &node.path) {
            return Err(Failure::bad_request(
                "integration designation requires an exact task approve leaf",
            ));
        }
        if let Some(row) = self.query(
            &format!("SELECT task_id AS task, grant_id AS grant, kind, designated_by, event_id, recorded_at
             FROM {authority} WHERE grant_id = ?1"),
            &[json!(input.grant)],
        )?.pop() {
            if row["task"] != input.task || row["kind"] != input.kind.name() {
                return Err(conflict("grant is already designated for a different integration role"));
            }
            return Ok(row);
        }
        if !self
            .query(
                "SELECT 1 AS designated FROM workflow_review_authority WHERE grant_id = ?1",
                &[json!(input.grant)],
            )?
            .is_empty()
        {
            return Err(conflict("grant is already designated for a review role"));
        }
        if authority == "workflow_working_integration_authority" {
            let pin = self.workflow_pin(&input.task)?.ok_or_else(stale)?;
            if pin["state"] != READY_TO_PUSH
                && !(pin["state"] == CLOSEOUT_READY
                    && matches!(input.kind, Kind::Integrator)
                    && self.working_closeout_designation_available(
                        &node.id,
                        query_text(&pin, "digest")?,
                        &grant.recipient,
                    )?)
            {
                return Err(stale());
            }
            if !self
                .query(
                    "SELECT 1 FROM workflow_hold_authority WHERE grant_id = ?1
                 UNION ALL SELECT 1 FROM workflow_integration_authority WHERE grant_id = ?1
                 UNION ALL SELECT 1 FROM workflow_phase_authority WHERE grant_id = ?1",
                    &[json!(input.grant)],
                )?
                .is_empty()
            {
                return Err(conflict(
                    "grant is already designated for another workflow role",
                ));
            }
        } else if self.working_integration_authority_used(&input.grant)? {
            return Err(conflict(
                "grant is already designated for a working integration role",
            ));
        }
        self.query(
            &format!("INSERT INTO {authority}
             (grant_id, task_id, kind, designated_by, event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             RETURNING task_id AS task, grant_id AS grant, kind, designated_by, event_id, recorded_at"),
            &[
                json!(input.grant), json!(input.task), json!(input.kind.name()),
                json!(self.req.principal), json!(self.req.event_id), json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)
    }

    fn phase_child_forward_blocked(&self, task: &str, digest: &str) -> Result<bool, Failure> {
        if digest != PHASE_CHILD_PREVIEW_DIGEST {
            return Ok(false);
        }
        Ok(!self
            .query(
                "SELECT 1 AS blocked FROM workflow_phase_child_integration_blockers
             WHERE task_id = ?1 AND digest = ?2 LIMIT 1",
                &[json!(task), json!(digest)],
            )?
            .is_empty())
    }

    fn require_phase_child_forward(&self, task: &str, digest: &str) -> Result<(), Failure> {
        if self.phase_child_forward_blocked(task, digest)? {
            return Err(conflict("workflow phase or task prerequisite is blocked"));
        }
        Ok(())
    }

    fn fresh_integration_context(&self, task: &str, attempt: i64) -> Result<Value, Failure> {
        self.query(
            "SELECT * FROM workflow_current_integration_context WHERE task_id = ?1 AND attempt = ?2",
            &[json!(task), json!(attempt)],
        )?.pop().ok_or_else(stale)
    }

    fn fresh_forward_integration_context(
        &self,
        task: &str,
        attempt: i64,
        digest: &str,
    ) -> Result<Value, Failure> {
        if digest != PHASE_CHILD_PREVIEW_DIGEST {
            return self.fresh_integration_context(task, attempt);
        }
        let context = self.query(
            "SELECT * FROM workflow_current_forward_integration_context WHERE task_id = ?1 AND attempt = ?2",
            &[json!(task), json!(attempt)],
        )?.pop();
        if let Some(context) = context {
            return Ok(context);
        }
        self.require_phase_child_forward(task, digest)?;
        Err(stale())
    }

    fn integration_authorization(
        &self,
        task: &str,
        attempt: i64,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT * FROM workflow_attempt_integration_authorizations
             WHERE task_id = ?1 AND attempt = ?2",
                &[json!(task), json!(attempt)],
            )?
            .pop())
    }

    fn latest_integration_lease(&self, task: &str, attempt: i64) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT * FROM workflow_attempt_integration_claims
             WHERE task_id = ?1 AND attempt = ?2 AND role = ?3 ORDER BY generation DESC LIMIT 1",
                &[json!(task), json!(attempt), json!(INTEGRATOR)],
            )?
            .pop())
    }

    fn prior_integration_operation(
        &self,
        table: &'static str,
        node: &StoredNode,
        attempt: i64,
        grant: &Grant,
        key: &str,
    ) -> Result<Option<Value>, Failure> {
        validate_id(key)?;
        let args = &[json!(node.id), json!(self.req.principal), json!(key)];
        if let Some(row) = self.query(
            &format!("SELECT * FROM {table} WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3"),
            args,
        )?.pop() {
            if row["attempt"] != attempt || row["grant_id"] != grant.id {
                return Err(key_conflict());
            }
            return Ok(Some(row));
        }
        if !self
            .query(
                "SELECT 1 AS used FROM workflow_attempt_operation_keys
             WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3",
                args,
            )?
            .is_empty()
        {
            return Err(key_conflict());
        }
        Ok(None)
    }

    pub(super) fn read_integration_receipt(
        &self,
        task: &str,
        attempt: &str,
        kind: &str,
        grant: &str,
        key: &str,
    ) -> Result<Value, Failure> {
        let attempt = attempt_number(attempt)?;
        let kind = Kind::path(kind)?;
        let (node, digest) = self.integration_node(task, None)?;
        if self.working_integration_enabled(&digest)? {
            return self.read_working_integration_receipt(&node, attempt, kind, grant, key);
        }
        let grant = self.integration_grant(&node, kind, grant, &self.req.principal)?;
        let row = self
            .prior_integration_operation(
                kind.receipt_table(IntegrationShape::for_digest(&digest)?),
                &node,
                attempt,
                &grant,
                key,
            )?
            .ok_or_else(|| Failure::new(404, "integration receipt does not exist"))?;
        match kind {
            Kind::Maintainer => {
                self.check_live_authorization(&node, &row)?;
                kind.wire_receipt(row)
            }
            Kind::Integrator => self.result_receipt(row),
        }
    }

    pub(super) fn integration_readiness(
        &self,
        task: &str,
    ) -> Result<Option<&'static str>, Failure> {
        let context = self
            .query(
                "SELECT attempt, digest FROM workflow_current_integration_context WHERE task_id = ?1",
                &[json!(task)],
            )?
            .pop();
        let Some(context) = context else {
            return Ok(Some("integration_attempt_not_current"));
        };
        if single_parent_integration_preview_digest(query_text(&context, "digest")?)
            && !self.workflow_phase_ready(task)?
        {
            return Ok(Some("prerequisite_blocked"));
        }
        let attempt = query_i64(&context, "attempt")?;
        let Some(authorization) = self.integration_authorization(task, attempt)? else {
            return Ok(Some("integration_authorization_required"));
        };
        let node = self.load_node(task)?;
        if let Err(failure) = self.check_live_authorization(&node, &authorization) {
            if failure.status == 403 {
                return Ok(Some("integration_authorization_no_longer_live"));
            }
            return Err(failure);
        }
        Ok(Some("scoped_integration_attestation_required"))
    }

    pub(super) fn read_integration_context(
        &self,
        task: &str,
        attempt: &str,
        kind: &str,
        grant: &str,
    ) -> Result<Value, Failure> {
        let attempt = attempt_number(attempt)?;
        let kind = Kind::path(kind)?;
        let (node, digest) = self.integration_node(task, None)?;
        if self.working_integration_enabled(&digest)? {
            return self.read_working_integration_context(&node, digest, attempt, kind, grant);
        }
        let grant = self.integration_grant(&node, kind, grant, &self.req.principal)?;
        let context = self.fresh_integration_context(task, attempt)?;
        let authorization = self.integration_authorization(task, attempt)?;
        let lineage = self.claim_lineage(&grant.id)?;
        let prior = match kind {
            Kind::Maintainer => None,
            Kind::Integrator => authorization.as_ref(),
        };
        check_independence(&self.req.principal, &lineage, &context, prior).map_err(|failure| {
            if failure.status == 403 {
                Failure::new(
                    403,
                    "integration scope is not independent of prior handoff roles",
                )
            } else {
                failure
            }
        })?;
        if let (Kind::Integrator, Some(authorization)) = (kind, &authorization) {
            self.check_live_authorization(&node, authorization)
                .map_err(|failure| {
                    if failure.status == 403 {
                        Failure::new(403, "integration authorization is no longer live")
                    } else {
                        failure
                    }
                })?;
        }
        let latest = self.latest_integration_lease(task, attempt)?;
        let lease = latest.clone().filter(|lease| {
            matches!(kind, Kind::Integrator)
                && lease["actor"] == self.req.principal
                && lease["grant_id"] == grant.id
        });
        let mut result = json!({
            "task": task,
            "attempt": attempt,
            "workflow_digest": digest,
            "work_revision": context["work_revision"],
            "integration_target": self.integration_target(task)?.ok_or_else(Failure::internal)?,
            "artifact_event_id": context["artifact_event"],
            "base": context["base"],
            "head": context["head"],
            "sha256": context["sha256"],
            "ontology_event_id": context["ontology_event"],
            "technical_event_id": context["technical_event"],
            "authorization": authorization.map(|row| Kind::Maintainer.wire_receipt(row)).transpose()?,
            "latest_generation": latest.map(|row| row["generation"].clone()),
            "lease": lease.map(lease_receipt),
        });
        if single_parent_integration_preview_digest(&digest) {
            result["dispatch_event_id"] = context["dispatch_event"].clone();
        }
        Ok(result)
    }
}

fn lease_receipt(row: Value) -> Value {
    json!({
        "task": row["task_id"],
        "attempt": row["attempt"],
        "workflow_digest": row["digest"],
        "work_revision": row["work_revision"],
        "authorization_event_id": row["authorization_event"],
        "event_id": row["event_id"],
        "actor": row["actor"],
        "grant_id": row["grant_id"],
        "idempotency_key": row["idempotency_key"],
        "generation": row["generation"],
        "recorded_at": row["recorded_at"],
        "expires_at": row["expires_at"],
    })
}

impl Operation<'_> {
    pub(super) fn integration_request_hash(&self, domain: &[u8]) -> String {
        hash(domain, &self.req.body)
    }

    fn required_authorization(
        &self,
        node: &StoredNode,
        attempt: i64,
        event: &str,
    ) -> Result<Value, Failure> {
        let authorization = self
            .integration_authorization(&node.id, attempt)?
            .filter(|row| row["event_id"] == event)
            .ok_or_else(|| conflict("exact integration authorization is required"))?;
        self.check_live_authorization(node, &authorization)?;
        Ok(authorization)
    }

    pub(crate) fn check_live_authorization(
        &self,
        node: &StoredNode,
        authorization: &Value,
    ) -> Result<(), Failure> {
        let actor = query_text(authorization, "actor")?;
        let grant = self.integration_grant(
            node,
            Kind::Maintainer,
            query_text(authorization, "grant_id")?,
            actor,
        )?;
        if !crate::authority::permitted_for(self.db, self.req.now, actor, "task", &node.path, READ)?
            || self.claim_lineage(&grant.id)? != stored_lineage(authorization, "authority_lineage")?
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    fn result_receipt(&self, mut row: Value) -> Result<Value, Failure> {
        let prior = self
            .integration_authorization(query_text(&row, "task_id")?, query_i64(&row, "attempt")?)?
            .filter(|prior| prior["event_id"] == row["authorization_event"])
            .ok_or_else(Failure::internal)?;
        for key in ["artifact_event", "ontology_event", "technical_event"] {
            row[key] = prior[key].clone();
        }
        let mut receipt = Kind::Integrator.wire_receipt(row)?;
        for key in ["repository_id", "base", "head", "sha256"] {
            receipt[key] = prior[key].clone();
        }
        Ok(receipt)
    }

    pub(super) fn authorize_integration(
        &self,
        task: &str,
        attempt: &str,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let attempt = attempt_number(attempt)?;
        if let Some(digest) = self.working_integration_pin(task)? {
            let (node, _) = self.integration_node(task, Some(&digest))?;
            return self.authorize_working_integration(&node, attempt);
        }
        let input: AuthorizeIntegration = self.parse()?;
        exact_input(
            &input.workflow_digest,
            input.expected_revision,
            &input.grant_id,
            &input.idempotency_key,
        )?;
        let (node, digest) = self.integration_node(task, Some(&input.workflow_digest))?;
        let grant = self.integration_grant(
            &node,
            Kind::Maintainer,
            &input.grant_id,
            &self.req.principal,
        )?;
        let request_digest =
            self.integration_request_hash(b"workflow-task-integration-authorization-request/v1\0");
        let table = Kind::Maintainer.receipt_table(IntegrationShape::for_digest(&digest)?);
        if let Some(row) =
            self.prior_integration_operation(table, &node, attempt, &grant, &input.idempotency_key)?
        {
            if row["request_digest"] != request_digest {
                return Err(key_conflict());
            }
            self.check_live_authorization(&node, &row)?;
            return Kind::Maintainer.wire_receipt(row);
        }
        if self.integration_authorization(task, attempt)?.is_some() {
            return Err(conflict(
                "workflow attempt already has an integration authorization",
            ));
        }
        let context = self.fresh_forward_integration_context(task, attempt, &digest)?;
        let pr = input.pull_request;
        if pr.state != "open" || !decimal_id(&pr.id) || !decimal_id(&pr.number) {
            return Err(Failure::bad_request(
                "integration authorization requires an open GitHub pull request",
            ));
        }
        if context["work_revision"] != input.expected_revision
            || context["artifact_event"] != input.artifact_event_id
            || context["ontology_event"] != input.ontology_event_id
            || context["technical_event"] != input.technical_event_id
            || context["repository_id"] != pr.base_repository_id
            || context["repository_id"] != pr.head_repository_id
            || context["target_ref"] != pr.target_ref
            || context["base"] != pr.base
            || context["head"] != pr.head
        {
            return Err(conflict(
                "GitHub pull request differs from the frozen target or reviewed attempt",
            ));
        }
        let lineage = self.claim_lineage(&grant.id)?;
        check_independence(&self.req.principal, &lineage, &context, None)?;
        let evidence = json!({
            "target": self.integration_target(task)?.ok_or_else(Failure::internal)?,
            "pull_request": pr,
            "artifact_event_id": input.artifact_event_id,
            "sha256": context["sha256"],
            "ontology_event_id": input.ontology_event_id,
            "technical_event_id": input.technical_event_id,
        });
        let evidence_digest = hash(
            b"workflow-task-integration-authorization-evidence/v1\0",
            evidence.to_string().as_bytes(),
        );
        let mut row = self.query(
            "INSERT INTO workflow_attempt_integration_authorizations
             (task_id, attempt, digest, work_revision, artifact_event, base, head, sha256,
              ontology_event, technical_event, repository_id, target_ref, base_repository_id,
              head_repository_id, pull_request_id, pull_request_number, pull_state, pull_merged,
              actor, grant_id, authority_lineage, event_id, idempotency_key, request_digest,
              evidence_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     'open', 0, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24) RETURNING *",
            &[
                json!(task),
                json!(attempt),
                json!(input.workflow_digest),
                json!(input.expected_revision),
                json!(input.artifact_event_id),
                json!(pr.base),
                json!(pr.head),
                context["sha256"].clone(),
                json!(input.ontology_event_id),
                json!(input.technical_event_id),
                context["repository_id"].clone(),
                json!(pr.target_ref),
                json!(pr.base_repository_id),
                json!(pr.head_repository_id),
                json!(pr.id),
                json!(pr.number),
                json!(self.req.principal),
                json!(grant.id),
                json!(lineage.to_string()),
                json!(self.req.event_id),
                json!(input.idempotency_key),
                json!(request_digest),
                json!(evidence_digest),
                json!(self.now_micros),
            ],
        )?;
        Kind::Maintainer.wire_receipt(row.pop().ok_or_else(Failure::internal)?)
    }

    pub(super) fn claim_integration(&self, task: &str, attempt: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let attempt = attempt_number(attempt)?;
        if let Some(digest) = self.working_integration_pin(task)? {
            let (node, _) = self.integration_node(task, Some(&digest))?;
            return self.claim_working_integration(&node, attempt);
        }
        let input: ClaimIntegration = self.parse()?;
        exact_input(
            &input.workflow_digest,
            input.expected_revision,
            &input.grant_id,
            &input.idempotency_key,
        )?;
        if !(1..=300).contains(&input.lease_seconds) || input.expected_generation < 0 {
            return Err(Failure::bad_request(
                "invalid integration lease duration or generation",
            ));
        }
        let (node, _) = self.integration_node(task, Some(&input.workflow_digest))?;
        self.require_unbudgeted_adapter(&node.path)?;
        let grant = self.integration_grant(
            &node,
            Kind::Integrator,
            &input.grant_id,
            &self.req.principal,
        )?;
        let request_digest =
            self.integration_request_hash(b"workflow-task-integration-lease-request/v1\0");
        if let Some(row) = self.prior_integration_operation(
            "workflow_attempt_integration_claims",
            &node,
            attempt,
            &grant,
            &input.idempotency_key,
        )? {
            if row["request_digest"] != request_digest {
                return Err(key_conflict());
            }
            return Ok(lease_receipt(row));
        }
        self.require_task_not_deferred(task)?;
        self.require_worker_selection(&node, input.worker_selection.clone())?;
        let context =
            self.fresh_forward_integration_context(task, attempt, &input.workflow_digest)?;
        if context["work_revision"] != input.expected_revision {
            return Err(stale());
        }
        let authorization =
            self.required_authorization(&node, attempt, &input.authorization_event_id)?;
        let lineage = self.claim_lineage(&grant.id)?;
        check_independence(
            &self.req.principal,
            &lineage,
            &context,
            Some(&authorization),
        )?;
        let previous = self.latest_integration_lease(task, attempt)?;
        let expected = match previous {
            Some(row) => {
                if query_i64(&row, "expires_at")? > self.now_micros {
                    return Err(conflict("workflow integration lease is still active"));
                }
                query_i64(&row, "generation")?
            }
            None => 0,
        };
        if input.expected_generation != expected {
            return Err(conflict("workflow integration lease generation is stale"));
        }
        let generation = expected
            .checked_add(1)
            .ok_or_else(|| conflict("lease generation is exhausted"))?;
        let lineage = lineage.to_string();
        let cap = self
            .query(
                "SELECT min(g.expires_at) AS cap FROM json_each(?1) l
             JOIN grants g ON g.id = json_extract(l.value, '$.id')",
                &[json!(lineage)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?["cap"]
            .as_i64();
        let requested = self
            .now_micros
            .checked_add(input.lease_seconds * MICROS)
            .ok_or_else(Failure::internal)?;
        let expires = cap.map_or(requested, |cap| requested.min(cap.saturating_mul(MICROS)));
        if expires <= self.now_micros {
            return Err(Failure::forbidden());
        }
        let row = self
            .query(
                "INSERT INTO workflow_attempt_integration_claims
             (task_id, attempt, role, generation, digest, work_revision, state, authorization_event,
              actor, grant_id, authority_lineage, authority_expires_at, expires_at, event_id,
              idempotency_key, request_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             RETURNING *",
                &[
                    json!(task),
                    json!(attempt),
                    json!(INTEGRATOR),
                    json!(generation),
                    json!(input.workflow_digest),
                    json!(input.expected_revision),
                    json!(INTEGRATION_READY),
                    json!(input.authorization_event_id),
                    json!(self.req.principal),
                    json!(grant.id),
                    json!(lineage),
                    json!(cap),
                    json!(expires),
                    json!(self.req.event_id),
                    json!(input.idempotency_key),
                    json!(request_digest),
                    json!(self.now_micros),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        Ok(lease_receipt(row))
    }

    pub(super) fn record_integration(&self, task: &str, attempt: &str) -> Result<Value, Failure> {
        use tixology_workflow::{AdapterOperation, EventKind, Facts};

        self.require_preview_signed_body()?;
        let attempt = attempt_number(attempt)?;
        if let Some(digest) = self.working_integration_pin(task)? {
            let (node, _) = self.integration_node(task, Some(&digest))?;
            return self.record_working_integration(&node, attempt);
        }
        let input: RecordIntegration = self.parse()?;
        exact_input(
            &input.workflow_digest,
            input.expected_revision,
            &input.grant_id,
            &input.idempotency_key,
        )?;
        let (node, digest) = self.integration_node(task, Some(&input.workflow_digest))?;
        let grant = self.integration_grant(
            &node,
            Kind::Integrator,
            &input.grant_id,
            &self.req.principal,
        )?;
        let shape = IntegrationShape::for_digest(&digest)?;
        let request_digest =
            self.integration_request_hash(b"workflow-task-integration-result-request/v1\0");
        if let Some(row) = self.prior_integration_operation(
            Kind::Integrator.receipt_table(shape),
            &node,
            attempt,
            &grant,
            &input.idempotency_key,
        )? {
            if row["request_digest"] != request_digest {
                return Err(key_conflict());
            }
            return self.result_receipt(row);
        }
        let context = self.fresh_integration_context(task, attempt)?;
        if context["work_revision"] != input.expected_revision {
            return Err(stale());
        }
        let authorization =
            self.required_authorization(&node, attempt, &input.authorization_event_id)?;
        let lineage = self.claim_lineage(&grant.id)?;
        check_independence(
            &self.req.principal,
            &lineage,
            &context,
            Some(&authorization),
        )?;
        let lineage = lineage.to_string();
        let lease = self
            .latest_integration_lease(task, attempt)?
            .filter(|lease| {
                lease["generation"] == input.lease_generation
                    && lease["authorization_event"] == input.authorization_event_id
                    && lease["actor"] == self.req.principal
                    && lease["grant_id"] == grant.id
                    && lease["authority_lineage"] == lineage
                    && lease["recorded_at"]
                        .as_i64()
                        .is_some_and(|recorded| recorded <= self.now_micros)
                    && lease["expires_at"]
                        .as_i64()
                        .is_some_and(|expires| expires > self.now_micros)
            })
            .ok_or_else(|| conflict("workflow integration lease is stale or expired"))?;
        let proof = input.proof;
        let evidence_kind = proof.validate_shape(shape)?;
        if authorization["pull_request_id"] != proof.pull_request_id
            || authorization["pull_request_number"] != proof.pull_request_number
            || authorization["base_repository_id"] != proof.base_repository_id
            || authorization["head_repository_id"] != proof.head_repository_id
            || authorization["target_ref"] != proof.target_ref
            || authorization["base"] != proof.first_parent
            || authorization["head"] != proof.head
            || (shape == IntegrationShape::Classic
                && proof.second_parent.as_deref() != Some(proof.head.as_str()))
        {
            return Err(conflict(
                "GitHub proof differs from the authorized reviewed change",
            ));
        }
        let merged = proof
            .reported_merged_at
            .checked_mul(MICROS)
            .filter(|merged| *merged > 0 && *merged <= self.now_micros)
            .ok_or_else(|| Failure::bad_request("invalid GitHub merge timestamp"))?;
        if merged <= query_i64(&authorization, "recorded_at")? {
            return Err(conflict(
                "GitHub merge time must be strictly after workflow authorization",
            ));
        }
        let phase_ready = shape == IntegrationShape::Classic || self.workflow_phase_ready(task)?;
        if !phase_ready {
            return Err(conflict("workflow phase or task prerequisite is blocked"));
        }
        let package = self.pinned_workflow_package(&digest)?;
        let edge = package
            .evaluate(
                INTEGRATION_READY,
                INTEGRATOR,
                "https://tixology.dev/workflows/reviewed-build#integrate",
                EventKind::Signed,
                Facts {
                    current_revision: true,
                    phase_ready,
                    active_role_lease: true,
                    independent_integrator: true,
                    integration_authorized: true,
                    ..Facts::default()
                },
                &[evidence_kind].into(),
            )
            .map_err(|_| stale())?;
        if edge.id() != INTEGRATE
            || edge.next_state() != CLOSEOUT_READY
            || edge.operation() != Some(AdapterOperation::RecordTaskIntegration)
        {
            return Err(Failure::internal());
        }
        let evidence = json!({
            "proof": proof,
            "authorization_event_id": authorization["event_id"],
            "authorization_evidence_digest": authorization["evidence_digest"],
            "lease_event_id": lease["event_id"],
        });
        let evidence_digest = hash(
            b"workflow-task-integration-result-evidence/v1\0",
            evidence.to_string().as_bytes(),
        );
        let mut values = vec![
            json!(task),
            json!(attempt),
            json!(INTEGRATE),
            json!(digest),
            json!(input.expected_revision),
            json!(INTEGRATION_READY),
            json!(CLOSEOUT_READY),
            json!(INTEGRATOR),
            json!(input.lease_generation),
            json!(input.authorization_event_id),
            json!(self.req.principal),
            json!(grant.id),
            json!(lineage),
            context["repository_id"].clone(),
            json!(proof.target_ref),
            json!(proof.base_repository_id),
            json!(proof.head_repository_id),
            json!(proof.pull_request_id),
            json!(proof.pull_request_number),
            json!(proof.head),
            json!("closed"),
            json!(1),
            json!(proof.merge_commit),
            json!(proof.first_parent),
        ];
        let second_parent_column = match proof.second_parent {
            Some(parent) => {
                values.push(json!(parent));
                "second_parent,"
            }
            None => "",
        };
        values.extend([
            json!(proof.merge_parent_count),
            json!(proof.merge_tree),
            json!(proof.reviewed_head_tree),
            json!(proof.target_tip),
            json!(1),
            json!(merged),
            json!(proof.verification),
            json!(self.req.event_id),
            json!(input.idempotency_key),
            json!(request_digest),
            json!(evidence_digest),
            json!(self.now_micros),
        ]);
        let table = shape.result_table();
        let placeholders = vec!["?"; values.len()].join(",");
        let row = self.query(
            &format!("INSERT INTO {table}
             (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,
              generation,authorization_event,actor,grant_id,authority_lineage,repository_id,
              target_ref,base_repository_id,head_repository_id,pull_request_id,pull_request_number,
              pull_head,pull_state,pull_merged,merge_commit,first_parent,{second_parent_column}
              merge_parent_count,merge_tree,reviewed_head_tree,target_tip,target_contains_merge,
              report_merged_at,verification_method,event_id,idempotency_key,request_digest,evidence_digest,recorded_at)
             VALUES ({placeholders}) RETURNING *"),
            &values,
        )?.pop().ok_or_else(Failure::internal)?;
        self.result_receipt(row)
    }
}
