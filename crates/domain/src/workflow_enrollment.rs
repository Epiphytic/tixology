use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{CLAIM, Grant, READ},
    forest::{StoredNode, not_found, tree},
    validate_id,
    workflow_events::ENROLLMENT,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrollmentBinding {
    pub(super) task: String,
    pub(super) digest: String,
    pub(super) revision: i64,
}

pub(super) struct EnrollmentEvidence {
    pub(super) grant: String,
    pub(super) lineage: Value,
    pub(super) evidence: Value,
}

fn lineage_entries(lineage: &Value) -> Result<&[Value], Failure> {
    lineage
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(Failure::internal)
}

pub(super) fn lineage_includes(lineage: &[Value], principal: &str) -> bool {
    lineage.iter().any(|entry| {
        entry["recipient"] == principal
            || (!entry["parent_id"].is_null() && entry["issuer"] == principal)
    })
}

fn stale() -> Failure {
    Failure::new(
        409,
        "workflow enrollment state, digest or revision is stale",
    )
}

impl Operation<'_> {
    pub(super) fn enrollment_review(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        builder: &str,
    ) -> Result<(Value, Value), Failure> {
        let pin = self.workflow_pin(&node.id)?.ok_or_else(stale)?;
        if pin["digest"] != binding.digest {
            return Err(stale());
        }
        let intake = self.load_workflow_intake(&node.id)?;
        if intake
            .assignee
            .as_deref()
            .is_some_and(|assignee| assignee != builder)
        {
            return Err(Failure::forbidden());
        }
        let work = self.work_state(&node.id)?;
        if binding.revision
            != work
                .as_ref()
                .map_or(node.version, |work| work.effective_revision)
            || work.is_some_and(|work| work.pending_revision.is_some())
        {
            return Err(stale());
        }
        let package = self.pinned_workflow_package(&binding.digest)?;
        let review = self
            .workflow_intake_receipt(&node.id, &binding.digest, binding.revision, &package)?
            .ok_or_else(stale)?;
        if !self.workflow_phase_ready(&node.id)? {
            return Err(Failure::new(
                409,
                "workflow phase or task prerequisite is blocked",
            ));
        }
        Ok((pin, review))
    }

    pub(super) fn check_enrollment_independence(
        &self,
        review: &Value,
        issuer: &str,
        builder: &str,
    ) -> Result<(), Failure> {
        let reviewer = review["actor"].as_str().ok_or_else(Failure::internal)?;
        let lineage: Value = serde_json::from_str(
            review["authority_lineage"]
                .as_str()
                .ok_or_else(Failure::internal)?,
        )
        .map_err(|_| Failure::internal())?;
        let lineage = lineage_entries(&lineage)?;
        // The designation supplies issuance authority; it cannot replace an independent
        // intake review. The same delegated principal cannot act as issuer and builder.
        if issuer == builder
            || reviewer == issuer
            || reviewer == builder
            || lineage_includes(lineage, issuer)
            || lineage_includes(lineage, builder)
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn enrollment_issuer_node(
        &self,
        binding: &EnrollmentBinding,
    ) -> Result<StoredNode, Failure> {
        validate_id(&binding.task)?;
        let node = self.load_node(&binding.task)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let pin = self.workflow_pin(&node.id)?.ok_or_else(stale)?;
        if pin["enrollment_issuer"] != self.req.principal {
            return Err(Failure::forbidden());
        }
        Ok(node)
    }

    pub(super) fn authorize_enrollment_issuance(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        builder: &str,
    ) -> Result<String, Failure> {
        let (pin, review) = self.enrollment_review(binding, node, builder)?;
        if pin["state"] != ENROLLMENT {
            return Err(Failure::new(
                409,
                "task is no longer awaiting workflow enrollment",
            ));
        }
        self.check_enrollment_independence(&review, &self.req.principal, builder)?;
        let reviewer = review["actor"].as_str().ok_or_else(Failure::internal)?;
        let latest = self
            .query(
                "SELECT scoped_grants FROM workflow_enrollment_grants
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3
             ORDER BY rowid DESC LIMIT 1",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                ],
            )?
            .pop();
        // A replacement is allowed only after the entire previous scope is
        // inactive. Older scopes were already inactive when this one was issued.
        if let Some(previous) = latest {
            let grants: Vec<String> = serde_json::from_str(
                previous["scoped_grants"]
                    .as_str()
                    .ok_or_else(Failure::internal)?,
            )
            .map_err(|_| Failure::internal())?;
            for grant_id in grants {
                if self.live_grant(&grant_id)?.is_some() {
                    return Err(Failure::new(409, "an enrollment provision is already live"));
                }
            }
        }
        Ok(reviewer.to_owned())
    }

    pub(super) fn require_independent_enrollment_parent(
        &self,
        parent: &str,
        reviewer: &str,
        builder: &str,
    ) -> Result<(), Failure> {
        let lineage = self.claim_lineage(parent)?;
        let lineage = lineage_entries(&lineage)?;
        if lineage_includes(lineage, reviewer) || lineage_includes(lineage, builder) {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn enrollment_grant(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        grant_id: &str,
    ) -> Result<Grant, Failure> {
        let grant = self.exact_enrollment_leaf(node, grant_id)?;
        let bound = self
            .query(
                "SELECT digest, work_revision FROM workflow_enrollment_grants
             WHERE grant_id = ?1 AND task_id = ?2",
                &[json!(grant_id), json!(binding.task)],
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        if bound["digest"] != binding.digest || bound["work_revision"] != binding.revision {
            return Err(stale());
        }
        let pin = self.workflow_pin(&node.id)?.ok_or_else(stale)?;
        if pin["enrollment_issuer"] != grant.issuer {
            return Err(Failure::forbidden());
        }
        Ok(grant)
    }

    pub(super) fn exact_enrollment_leaf(
        &self,
        node: &StoredNode,
        grant_id: &str,
    ) -> Result<Grant, Failure> {
        self.live_grant(grant_id)?
            .filter(|grant| {
                grant.recipient == self.req.principal
                    && grant.tree == "task"
                    && grant.branch == node.path
                    && grant.actions == CLAIM
                    && grant.delegable == 0
            })
            .ok_or_else(Failure::forbidden)
    }

    pub(super) fn enrollment_lineage(
        &self,
        review: &Value,
        grant: &Grant,
    ) -> Result<Value, Failure> {
        self.check_enrollment_independence(review, &grant.issuer, &grant.recipient)?;
        let reviewer = review["actor"].as_str().ok_or_else(Failure::internal)?;
        let lineage = self.claim_lineage(&grant.id)?;
        let entries = lineage_entries(&lineage)?;
        let issuer_lineage = entries.get(1..).ok_or_else(Failure::internal)?;
        if lineage_includes(entries, reviewer) || lineage_includes(issuer_lineage, &grant.recipient)
        {
            return Err(Failure::forbidden());
        }
        Ok(lineage)
    }

    pub(super) fn enrollment_evidence(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        grant: Grant,
    ) -> Result<EnrollmentEvidence, Failure> {
        let (_, review) = self.enrollment_review(binding, node, &self.req.principal)?;
        let lineage = self.enrollment_lineage(&review, &grant)?;
        let mut evidence = json!({
            "kind": "worktreeEnrollment",
            "source": "workflowBoundCredentialProvision",
            "issuer": grant.issuer,
            "intake_event_id": review["event_id"],
        });
        if review["digest"] != binding.digest {
            evidence["workflow_pin_migration"] = json!({
                "generation": review["migration_generation"],
                "event_id": review["migration_event_id"],
                "source_event_id": review["event_id"],
                "source_workflow_digest": review["digest"],
                "source_evidence_digest": review["evidence_digest"],
            });
        }
        Ok(EnrollmentEvidence {
            grant: grant.id,
            lineage,
            evidence,
        })
    }

    pub(super) fn enrollment_blocker(
        &self,
        id: &str,
        path: &str,
        pin: &Value,
    ) -> Result<Option<&'static str>, Failure> {
        if pin["enrollment_issuer"].is_null() {
            return Ok(Some("enrollment_issuer_required"));
        }
        if !self.permitted("task", path, CLAIM)? {
            return Ok(Some("permission_denied"));
        }
        if self
            .work_state(id)?
            .is_some_and(|work| work.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        if !self.workflow_phase_ready(id)? {
            return Ok(Some("prerequisite_blocked"));
        }
        Ok(Some("enrollment_evidence_required"))
    }
}
