use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{APPROVE, CLAIM, Grant},
    forest::{StoredNode, not_found},
    phase_acceptance::validate_revision,
    validate_id,
    workflow_artifacts::valid_sha256,
    workflow_events::{SUBMIT_TRANSITION, WorkflowAdapter},
};

pub(super) const ONTOLOGY_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-ontology-transition";
pub(super) const TECHNICAL_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-tix-transition";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    artifact_event_id: String,
    ontology_event_id: Option<String>,
    base: String,
    head: String,
    sha256: String,
    verification: Verification,
    findings: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Verification {
    LocalGitDiff,
}

pub(super) fn valid_event_id(id: &str) -> bool {
    let hash = id.split_once(':').map_or(id, |(_, hash)| hash);
    id.len() <= 80 && valid_sha256(hash)
}

impl Review {
    pub(super) fn validate(&self, adapter: WorkflowAdapter) -> Result<(), Failure> {
        validate_revision(&self.base)?;
        validate_revision(&self.head)?;
        if !valid_sha256(&self.sha256)
            || !valid_event_id(&self.artifact_event_id)
            || self
                .ontology_event_id
                .as_deref()
                .is_some_and(|id| !valid_event_id(id))
        {
            return Err(Failure::bad_request(
                "invalid artifact review digest or event ID",
            ));
        }
        if matches!(adapter, WorkflowAdapter::TechnicalReview) != self.ontology_event_id.is_some() {
            return Err(Failure::bad_request(
                "only technical review requires an ontology event ID",
            ));
        }
        if self.findings.trim().is_empty() || self.findings.len() > 4096 {
            return Err(Failure::bad_request(
                "review findings must be 1 to 4096 bytes",
            ));
        }
        Ok(())
    }

    pub(super) fn attestation(&self) -> Value {
        let mut evidence = json!({
            "artifact_event_id": self.artifact_event_id,
            "base": self.base,
            "head": self.head,
            "sha256": self.sha256,
            "verification": match self.verification {
                Verification::LocalGitDiff => "localGitDiff",
            },
            "findings": self.findings,
        });
        if let Some(ontology_event) = &self.ontology_event_id {
            evidence["ontology_event_id"] = json!(ontology_event);
        }
        evidence
    }

    pub(super) fn evidence(
        &self,
        adapter: WorkflowAdapter,
        artifact: &Value,
        authority: &ReviewAuthority,
    ) -> Result<Value, Failure> {
        let mut evidence = self.attestation();
        if evidence["artifact_event_id"] != artifact["event_id"]
            || evidence["base"] != artifact["base"]
            || evidence["head"] != artifact["head"]
            || evidence["sha256"] != artifact["sha256"]
            || self.ontology_event_id != authority.ontology_event_id
        {
            return Err(Failure::new(
                409,
                "review attests to a different workflow artifact",
            ));
        }
        evidence["kind"] = json!(match adapter {
            WorkflowAdapter::OntologyReview => "ontologyReview",
            WorkflowAdapter::TechnicalReview => "technicalReview",
            _ => return Err(Failure::internal()),
        });
        Ok(evidence)
    }
}

pub(super) struct ReviewAuthority {
    pub(super) grant: String,
    pub(super) lineage: Value,
    pub(super) builder: String,
    ontology_event_id: Option<String>,
}

fn lineage_includes(lineage: &Value, principal: &str) -> Result<bool, Failure> {
    Ok(lineage
        .as_array()
        .ok_or_else(Failure::internal)?
        .iter()
        .any(|entry| {
            entry["recipient"] == principal
                || (!entry["parent_id"].is_null() && entry["issuer"] == principal)
        }))
}

fn parse_lineage(receipt: &Value) -> Result<Value, Failure> {
    serde_json::from_str(
        receipt["authority_lineage"]
            .as_str()
            .ok_or_else(Failure::internal)?,
    )
    .map_err(|_| Failure::internal())
}

/// The immutable evidence required by both independent review adapters.
struct ReviewIndependence<'a> {
    builder: &'a str,
    issuer: &'a str,
    acceptor: &'a str,
    builder_lineage: Value,
}

impl<'a> ReviewIndependence<'a> {
    fn from_artifact(artifact: &'a Value) -> Result<Self, Failure> {
        Ok(Self {
            builder: artifact["actor"].as_str().ok_or_else(Failure::internal)?,
            issuer: artifact["enrollment_issuer"]
                .as_str()
                .ok_or_else(Failure::internal)?,
            acceptor: artifact["acceptance_actor"]
                .as_str()
                .ok_or_else(Failure::internal)?,
            builder_lineage: parse_lineage(artifact)?,
        })
    }

    fn excludes_builder_reviewer(&self, principal: &str) -> Result<bool, Failure> {
        Ok(
            [self.builder, self.issuer, self.acceptor].contains(&principal)
                || lineage_includes(&self.builder_lineage, principal)?,
        )
    }

    fn excludes_ontology_reviewer(principal: &str, receipt: &Value) -> Result<bool, Failure> {
        Ok(receipt["actor"] == principal || lineage_includes(&parse_lineage(receipt)?, principal)?)
    }

    fn excludes_review_lineage(
        &self,
        lineage: &Value,
        prior_ontology: Option<&Value>,
    ) -> Result<bool, Failure> {
        if lineage_includes(lineage, self.builder)? || lineage_includes(lineage, self.issuer)? {
            return Ok(true);
        }
        if let Some(receipt) = prior_ontology {
            let reviewer = receipt["actor"].as_str().ok_or_else(Failure::internal)?;
            return lineage_includes(lineage, reviewer);
        }
        Ok(false)
    }

    #[cfg(feature = "workflow-role-preview")]
    fn excludes_preview_lineage(&self, lineage: &Value) -> Result<bool, Failure> {
        let entries = lineage.as_array().ok_or_else(Failure::internal)?;
        let root = entries.last().ok_or_else(Failure::internal)?;
        // An accepting actor may also hold the project root. The root grant and
        // its issuance of a top-level grant are common to independent reviewers.
        Ok(entries.iter().any(|entry| {
            !entry["parent_id"].is_null()
                && (entry["recipient"] == self.acceptor
                    || (entry["issuer"] == self.acceptor
                        && !(entry["parent_id"] == root["id"]
                            && root["recipient"] == self.acceptor)))
        }))
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Ontology,
    Technical,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Self::Ontology => "ontology",
            Self::Technical => "technical",
        }
    }
}

impl Operation<'_> {
    pub(super) fn designate_workflow_reviewer(&self) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Designation {
            grant: String,
            stage: Stage,
        }
        let Designation { grant, stage } = self.parse()?;
        if !self.has_workflow_root()? {
            return Err(Failure::forbidden());
        }
        validate_id(&grant)?;
        let live = self.live_grant(&grant)?.ok_or_else(not_found)?;
        self.reject_authorization_designated_grant(&grant)?;
        self.reject_coverage_designated_grant(&grant)?;
        if live.tree != "task" || live.actions & APPROVE == 0 {
            return Err(Failure::bad_request(
                "a review designation requires a task approve grant",
            ));
        }
        if self.working_integration_authority_used(&grant)? {
            return Err(Failure::new(
                409,
                "grant is already designated for an integration role",
            ));
        }
        if !self
            .query(
                "SELECT 1 AS designated FROM workflow_integration_authority WHERE grant_id = ?1",
                &[json!(grant)],
            )?
            .is_empty()
        {
            return Err(Failure::new(
                409,
                "grant is already designated for an integration role",
            ));
        }
        if !self
            .query(
                "SELECT 1 AS designated FROM workflow_hold_authority WHERE grant_id = ?1",
                &[json!(grant)],
            )?
            .is_empty()
        {
            return Err(Failure::new(
                409,
                "grant is already designated for a hold role",
            ));
        }
        self.query(
            "INSERT INTO workflow_review_authority VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT DO NOTHING",
            &[
                json!(grant),
                json!(stage.name()),
                json!(self.req.principal),
                json!(self.now_micros),
            ],
        )?;
        let existing = self
            .query(
                "SELECT stage FROM workflow_review_authority WHERE grant_id = ?1",
                &[json!(grant)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if existing["stage"] != stage.name() {
            return Err(Failure::new(
                409,
                "grant is already designated for a different review stage",
            ));
        }
        Ok(json!({"grant": grant, "stage": stage.name()}))
    }

    pub(super) fn workflow_review_grants(
        &self,
        path: &str,
        adapter: WorkflowAdapter,
    ) -> Result<Vec<Grant>, Failure> {
        let stage = match adapter {
            WorkflowAdapter::OntologyReview => Stage::Ontology,
            WorkflowAdapter::TechnicalReview => Stage::Technical,
            _ => return Err(Failure::internal()),
        };
        self.designated_review_grants(path, stage, None)
    }

    fn designated_review_grants(
        &self,
        path: &str,
        stage: Stage,
        exact: Option<&str>,
    ) -> Result<Vec<Grant>, Failure> {
        let candidates = self.query(
            "SELECT g.id FROM workflow_review_authority a JOIN grants g ON g.id = a.grant_id
             WHERE g.recipient = ?1 AND g.tree = 'task' AND (g.actions & ?2) != 0
               AND substr(?3, 1, length(g.branch)) = g.branch AND a.stage = ?4
               AND (?5 IS NULL OR g.id = ?5)
             ORDER BY g.id",
            &[
                json!(self.req.principal),
                json!(APPROVE),
                json!(path),
                json!(stage.name()),
                json!(exact),
            ],
        )?;
        let mut grants = Vec::new();
        for candidate in candidates {
            let id = candidate["id"].as_str().ok_or_else(Failure::internal)?;
            if let Some(grant) = self.live_grant(id)? {
                grants.push(grant);
            }
        }
        Ok(grants)
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn scoped_preview_review_grants(
        &self,
        path: &str,
        technical: bool,
        exact: Option<&str>,
    ) -> Result<Vec<Grant>, Failure> {
        let stage = if technical {
            Stage::Technical
        } else {
            Stage::Ontology
        };
        self.designated_review_grants(path, stage, exact)
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn preview_reviewer_lineage(
        &self,
        node: &StoredNode,
        artifact: &Value,
        previous: Option<&Value>,
        grant: &Grant,
    ) -> Result<Value, Failure> {
        let policy = ReviewIndependence::from_artifact(artifact)?;
        let principal = &self.req.principal;
        let lineage = self.claim_lineage(&grant.id)?;
        if policy.excludes_builder_reviewer(principal)?
            || policy.excludes_review_lineage(&lineage, previous)?
            || policy.excludes_preview_lineage(&lineage)?
            || self.reviewer_conferred_action(policy.builder, &node.path, CLAIM)?
            || self.reviewer_conferred_action(policy.issuer, &node.path, CLAIM)?
            || self.has_live_review_delegation(
                policy.acceptor,
                &node.path,
                crate::authority::WRITE,
            )?
        {
            return Err(Failure::forbidden());
        }
        if let Some(prior) = previous {
            let reviewer = prior["actor"].as_str().ok_or_else(Failure::internal)?;
            if ReviewIndependence::excludes_ontology_reviewer(principal, prior)?
                || self.has_live_review_delegation(reviewer, &node.path, APPROVE)?
            {
                return Err(Failure::forbidden());
            }
        }
        Ok(lineage)
    }

    #[cfg(feature = "workflow-role-preview")]
    fn has_live_review_delegation(
        &self,
        recipient: &str,
        path: &str,
        action: u8,
    ) -> Result<bool, Failure> {
        for row in self.query(
            "SELECT id FROM grants WHERE recipient = ?1 AND tree = 'task'
               AND (actions & ?2) = ?2 AND substr(?3, 1, length(branch)) = branch",
            &[json!(recipient), json!(action), json!(path)],
        )? {
            let id = row["id"].as_str().ok_or_else(Failure::internal)?;
            if self.live_grant(id)?.is_some()
                && lineage_includes(&self.claim_lineage(id)?, &self.req.principal)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn review_artifact(
        &self,
        id: &str,
        digest: &str,
        revision: i64,
    ) -> Result<Value, Failure> {
        self.query(
            "SELECT r.actor, r.authority_lineage, r.acceptance_actor, r.event_id,
                    r.digest, r.work_revision, a.base, a.head, a.sha256, pin.enrollment_issuer
             FROM workflow_artifacts a JOIN workflow_transition_receipts r USING(task_id, transition)
             JOIN task_workflow_pins pin ON pin.task_id = r.task_id
             WHERE r.task_id = ?1 AND r.transition = ?2 AND r.digest = ?3 AND r.work_revision = ?4",
            &[json!(id), json!(SUBMIT_TRANSITION), json!(digest), json!(revision)],
        )?
        .pop()
        .ok_or_else(|| Failure::new(409, "review requires a current workflow artifact"))
    }

    pub(super) fn artifact_review_authority(
        &self,
        node: &StoredNode,
        adapter: WorkflowAdapter,
        artifact: &Value,
        grants: &[Grant],
    ) -> Result<ReviewAuthority, Failure> {
        let independence = ReviewIndependence::from_artifact(artifact)?;
        let principal = self.req.principal.as_str();
        if independence.excludes_builder_reviewer(principal)?
            || self.reviewer_conferred_action(independence.builder, &node.path, CLAIM)?
        {
            return Err(Failure::forbidden());
        }
        let previous =
            if matches!(adapter, WorkflowAdapter::TechnicalReview) {
                let receipt = self.query(
                "SELECT actor, authority_lineage, event_id FROM workflow_transition_receipts
                 WHERE task_id = ?1 AND transition = ?2 AND digest = ?3 AND work_revision = ?4
                   AND json_extract(evidence, '$.artifact_event_id') = ?5",
                &[
                    json!(node.id),
                    json!(ONTOLOGY_APPROVE),
                    artifact["digest"].clone(),
                    artifact["work_revision"].clone(),
                    artifact["event_id"].clone(),
                ],
            )?
            .pop()
            .ok_or_else(|| Failure::new(409, "technical review requires current ontology review"))?;
                if ReviewIndependence::excludes_ontology_reviewer(principal, &receipt)? {
                    return Err(Failure::forbidden());
                }
                Some(receipt)
            } else {
                None
            };
        for grant in grants {
            let lineage = self.claim_lineage(&grant.id)?;
            if independence.excludes_review_lineage(&lineage, previous.as_ref())? {
                continue;
            }
            return Ok(ReviewAuthority {
                grant: grant.id.clone(),
                lineage,
                builder: independence.builder.to_owned(),
                ontology_event_id: previous
                    .as_ref()
                    .and_then(|receipt| receipt["event_id"].as_str())
                    .map(str::to_owned),
            });
        }
        Err(Failure::forbidden())
    }

    pub(super) fn artifact_review_blocker(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
        adapter: WorkflowAdapter,
    ) -> Result<Option<&'static str>, Failure> {
        let grants = self.workflow_review_grants(&node.path, adapter)?;
        if grants.is_empty() {
            return Ok(Some("permission_denied"));
        }
        if self
            .work_state(&node.id)?
            .is_some_and(|work| work.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        let artifact = match self.review_artifact(&node.id, digest, revision) {
            Ok(artifact) => artifact,
            Err(error) if error.status == 409 => return Ok(Some("revision_stale")),
            Err(error) => return Err(error),
        };
        if !self.workflow_phase_ready(&node.id)? {
            return Ok(Some("prerequisite_blocked"));
        }
        match self.artifact_review_authority(node, adapter, &artifact, &grants) {
            Ok(_) => Ok(Some("review_evidence_required")),
            Err(error) if error.status == 403 => Ok(Some("not_independent")),
            Err(error) if error.status == 409 => Ok(Some("revision_stale")),
            Err(error) => Err(error),
        }
    }

    pub(super) fn workflow_artifact_reviews(&self, id: &str) -> Result<Vec<Value>, Failure> {
        self.query(
            "SELECT transition, actor, event_id, work_revision, evidence, evidence_digest
             FROM workflow_transition_receipts
             WHERE task_id = ?1 AND transition IN (?2, ?3)
             ORDER BY transition",
            &[json!(id), json!(ONTOLOGY_APPROVE), json!(TECHNICAL_APPROVE)],
        )?
        .into_iter()
        .map(|mut receipt| {
            receipt["evidence"] =
                serde_json::from_str(receipt["evidence"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            Ok(receipt)
        })
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independence_uses_the_same_historical_principals_for_both_receipt_shapes() {
        let history = json!([
            {"parent_id": "delegator", "issuer": "delegator", "recipient": "builder"},
            {"parent_id": null, "issuer": "operator", "recipient": "delegator"}
        ]);
        let legacy = json!({
            "actor": "builder", "enrollment_issuer": "sponsor", "acceptance_actor": "acceptor",
            "authority_lineage": history.to_string(),
        });
        let attempt = json!({
            "actor": "builder", "enrollment_issuer": "sponsor", "acceptance_actor": "acceptor",
            "authority_lineage": history.to_string(), "attempt": 1, "event_id": "artifact",
        });
        let ontology = json!({
            "actor": "ontology",
            "authority_lineage": json!([
                {"parent_id": "root", "issuer": "ontology-sponsor", "recipient": "ontology"},
                {"parent_id": null, "issuer": "operator", "recipient": "root"}
            ]).to_string(),
        });
        for proof in [&legacy, &attempt] {
            let policy = ReviewIndependence::from_artifact(proof).unwrap();
            for principal in ["builder", "sponsor", "acceptor", "delegator"] {
                assert!(
                    policy.excludes_builder_reviewer(principal).unwrap(),
                    "{principal}"
                );
            }
            assert!(!policy.excludes_builder_reviewer("operator").unwrap());
            for principal in ["ontology", "ontology-sponsor"] {
                assert!(
                    ReviewIndependence::excludes_ontology_reviewer(principal, &ontology).unwrap()
                );
            }
            for principal in ["builder", "sponsor", "ontology", "independent"] {
                let lineage =
                    json!([{"parent_id": "root", "issuer": principal, "recipient": "reviewer"}]);
                assert_eq!(
                    policy
                        .excludes_review_lineage(&lineage, Some(&ontology))
                        .unwrap(),
                    principal != "independent"
                );
            }
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview_distinguishes_common_root_issuance_from_acceptor_delegation() {
        let artifact = json!({
            "actor": "builder", "enrollment_issuer": "sponsor", "acceptance_actor": "acceptor",
            "authority_lineage": "[]",
        });
        let policy = ReviewIndependence::from_artifact(&artifact).unwrap();
        let direct = json!([
            {"id": "review", "parent_id": "root", "issuer": "acceptor", "recipient": "reviewer"},
            {"id": "root", "parent_id": null, "issuer": "operator", "recipient": "acceptor"}
        ]);
        assert!(!policy.excludes_preview_lineage(&direct).unwrap());
        let delegated = json!([
            {"id": "review", "parent_id": "acceptance", "issuer": "acceptor", "recipient": "reviewer"},
            {"id": "acceptance", "parent_id": "root", "issuer": "other", "recipient": "acceptor"},
            {"id": "root", "parent_id": null, "issuer": "operator", "recipient": "other"}
        ]);
        assert!(policy.excludes_preview_lineage(&delegated).unwrap());
        assert!(!policy.excludes_review_lineage(&delegated, None).unwrap());
    }
}
