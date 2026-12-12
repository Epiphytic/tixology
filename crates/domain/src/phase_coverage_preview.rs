use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{Grant, READ},
    forest::not_found,
    validate_id,
    workflow_artifacts::valid_sha256,
    workflow_events::digest_json,
    workflow_integration_preview::{
        exact_approval_leaf, independent_of, lineage_mentions, stored_lineage,
    },
};

const MAX_CHILDREN: usize = 32;
const RECEIPT_COLUMNS: &str = "phase_id AS phase, phase_revision, epoch AS phase_epoch,
    actor, grant_id, event_id, idempotency_key, evidence_digest, recorded_at";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Designation {
    grant_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Child {
    task_id: String,
    attempt: i64,
    work_revision: i64,
    integration_event_id: String,
    closeout_event_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    phase_revision: String,
    phase_epoch: i64,
    grant_id: String,
    idempotency_key: String,
    children: Vec<Child>,
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn text<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}

impl Operation<'_> {
    fn phase_coverage_scope(&self, phase: &str) -> Result<Value, Failure> {
        validate_id(phase)?;
        let row = self
            .query(
                "SELECT * FROM workflow_current_phase_coverage_scope WHERE phase_id = ?1",
                &[json!(phase)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        if !self.permitted("task", text(&row, "path")?, READ)? {
            return Err(not_found());
        }
        Ok(row)
    }

    pub(super) fn read_phase_coverage_scope(&self, phase: &str) -> Result<Value, Failure> {
        let row = self.phase_coverage_scope(phase)?;
        Ok(json!({
            "phase": phase,
            "path": row["path"],
            "accepted_at": row["accepted_at"],
            "phase_epoch": row["epoch"],
            "phase_revision": row["phase_revision"],
            "stage": row["stage"],
            "max_children": MAX_CHILDREN,
        }))
    }

    pub(super) fn designate_phase_coverage(&self, phase: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        let scope = self.phase_coverage_scope(phase)?;
        let path = text(&scope, "path")?;
        self.require_workflow_approval(path)?;
        let input: Designation = self.parse()?;
        validate_id(&input.grant_id)?;
        self.reject_working_task_approval_designated_grant(&input.grant_id)?;
        let grant = self
            .live_grant(&input.grant_id)?
            .filter(|grant| exact_approval_leaf(grant, path))
            .ok_or_else(Failure::forbidden)?;
        if let Some(row) = self.query(
            "SELECT phase_id AS phase, phase_path AS path, grant_id, designated_by, event_id, recorded_at
             FROM workflow_phase_coverage_authority WHERE grant_id = ?1",
            &[json!(grant.id)],
        )?.pop() {
            if row["phase"] != phase || row["path"] != path {
                return Err(conflict("grant already designates a different phase coverage scope"));
            }
            return Ok(row);
        }
        if self.working_integration_authority_used(&grant.id)? {
            return Err(conflict(
                "grant is already designated for a working integration role",
            ));
        }
        if !self
            .query(
                "SELECT 1 AS used FROM workflow_phase_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_review_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_integration_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_hold_authority WHERE grant_id = ?1",
                &[json!(grant.id)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "grant already designates another workflow authority",
            ));
        }
        self.query(
            "INSERT INTO workflow_phase_coverage_authority
                  (grant_id, phase_id, phase_path, designated_by, event_id, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6)
             RETURNING phase_id AS phase, phase_path AS path, grant_id, designated_by, event_id, recorded_at",
            &[json!(grant.id), json!(phase), json!(path), json!(self.req.principal),
              json!(self.req.event_id), json!(self.now_micros)],
        )?.pop().ok_or_else(Failure::internal)
    }

    fn coverage_grant(&self, scope: &Value, id: &str) -> Result<Grant, Failure> {
        validate_id(id)?;
        let path = text(scope, "path")?;
        let grant = self
            .live_grant(id)?
            .filter(|grant| {
                exact_approval_leaf(grant, path) && grant.recipient == self.req.principal
            })
            .ok_or_else(Failure::forbidden)?;
        if self.query(
            "SELECT 1 AS eligible FROM workflow_phase_coverage_designated_grants
             WHERE grant_id = ?1 AND phase_id = ?2 AND path = ?3 AND actor = ?4 AND recorded_at <= ?5",
            &[json!(id), scope["phase_id"].clone(), json!(path), json!(self.req.principal), json!(self.now_micros)],
        )?.is_empty() {
            return Err(Failure::forbidden());
        }
        Ok(grant)
    }

    fn phase_coverage_prior(&self, phase: &str, key: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                &format!(
                    "SELECT {RECEIPT_COLUMNS}, request_digest FROM workflow_phase_coverage_receipts
                     WHERE phase_id = ?1 AND actor = ?2 AND idempotency_key = ?3"
                ),
                &[json!(phase), json!(self.req.principal), json!(key)],
            )?
            .pop())
    }

    fn coverage_response(&self, mut header: Value) -> Result<Value, Failure> {
        let mut children = self.query(
            "SELECT child.task_id, child.attempt, child.digest AS workflow_digest, child.work_revision,
                    child.integration_event AS integration_event_id, child.closeout_event AS closeout_event_id,
                    child.repository_id, child.target_ref, child.merge_commit, node.path
             FROM workflow_phase_coverage_all_children child JOIN nodes node ON node.id = child.task_id
             WHERE child.phase_id = ?1 AND child.receipt_event = ?2 ORDER BY child.position",
            &[header["phase"].clone(), header["event_id"].clone()],
        )?;
        if children.is_empty() {
            return Err(Failure::internal());
        }
        for child in &mut children {
            if !self.permitted("task", text(child, "path")?, READ)? {
                return Err(not_found());
            }
            child
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("path");
        }
        let object = header.as_object_mut().ok_or_else(Failure::internal)?;
        object.remove("request_digest");
        object.insert("children".into(), json!(children));
        Ok(header)
    }

    pub(super) fn read_phase_coverage_receipt(
        &self,
        phase: &str,
        grant: &str,
        key: &str,
    ) -> Result<Value, Failure> {
        validate_id(key)?;
        let scope = self.phase_coverage_scope(phase)?;
        let grant = self.coverage_grant(&scope, grant)?;
        let prior = self
            .phase_coverage_prior(phase, key)?
            .filter(|row| row["grant_id"] == grant.id)
            .ok_or_else(not_found)?;
        self.coverage_response(prior)
    }

    fn phase_coverage_independent(&self, phase: &str, lineage: &Value) -> Result<(), Failure> {
        for row in self.query(
            "SELECT DISTINCT actor FROM workflow_phase_coverage_phase_participants WHERE phase_id = ?1",
            &[json!(phase)],
        )? {
            let actor = text(&row, "actor")?;
            if actor == self.req.principal || lineage_mentions(lineage, actor)? {
                return Err(Failure::forbidden());
            }
        }
        Ok(())
    }

    fn verify_covered_child(
        &self,
        phase: &str,
        child: &Child,
        lineage: &Value,
    ) -> Result<Value, Failure> {
        let nodes = self.query(
            "SELECT node.path, 0 AS staged FROM nodes node
             JOIN workflow_task_integration_targets target ON target.task_id = node.id
             JOIN workflow_phase_child_integration_ownership ownership USING (task_id, digest)
             WHERE node.id = ?1 AND target.owning_phase_id = ?2
             UNION ALL
             SELECT node.path, 1 AS staged FROM nodes node
             JOIN workflow_staged_phase_coverage_owners ownership ON ownership.task_id = node.id
             WHERE node.id = ?1 AND ownership.phase_id = ?2",
            &[json!(child.task_id), json!(phase)],
        )?;
        let [node] = nodes.as_slice() else {
            return Err(not_found());
        };
        if !self.permitted("task", text(node, "path")?, READ)? {
            return Err(not_found());
        }
        let staged = node["staged"] == 1;
        let table = if staged {
            "workflow_staged_phase_coverage_terminal_children"
        } else {
            "workflow_phase_coverage_terminal_chain"
        };
        let mut proof = self
            .query(
                &format!(
                    "SELECT * FROM {table}
             WHERE phase_id = ?1 AND task_id = ?2 AND attempt = ?3 AND work_revision = ?4
               AND integration_event = ?5 AND closeout_event = ?6 AND closeout_recorded_at <= ?7"
                ),
                &[
                    json!(phase),
                    json!(child.task_id),
                    json!(child.attempt),
                    json!(child.work_revision),
                    json!(child.integration_event_id),
                    json!(child.closeout_event_id),
                    json!(self.now_micros),
                ],
            )?
            .pop()
            .ok_or_else(|| {
                conflict("child integration and closeout evidence is missing or stale")
            })?;

        if staged {
            self.verify_staged_child_independence(&child.task_id, lineage)?;
        } else {
            self.verify_legacy_child_independence(child, lineage, &proof)?;
        }

        let evidence = proof.as_object_mut().ok_or_else(Failure::internal)?;
        evidence.retain(|key, _| {
            matches!(
                key.as_str(),
                "task_id"
                    | "attempt"
                    | "digest"
                    | "work_revision"
                    | "integration_event"
                    | "closeout_event"
                    | "repository_id"
                    | "target_ref"
                    | "merge_commit"
                    | "closeout_recorded_at"
            )
        });
        Ok(proof)
    }

    fn verify_staged_child_independence(&self, task: &str, lineage: &Value) -> Result<(), Failure> {
        for prior in self.query(
            "SELECT DISTINCT actor, authority_lineage, grant_id
             FROM workflow_staged_phase_coverage_participants WHERE task_id = ?1",
            &[json!(task)],
        )? {
            let historical = if !prior["authority_lineage"].is_null() {
                Some(stored_lineage(&prior, "authority_lineage")?)
            } else if let Some(grant) = prior["grant_id"].as_str() {
                Some(self.claim_lineage(grant)?)
            } else {
                None
            };
            independent_of(
                &self.req.principal,
                lineage,
                text(&prior, "actor")?,
                historical,
            )?;
        }
        Ok(())
    }

    fn verify_legacy_child_independence(
        &self,
        child: &Child,
        lineage: &Value,
        proof: &Value,
    ) -> Result<(), Failure> {
        for (actor, prior_lineage) in [
            ("acceptance_actor", None),
            ("enrollment_issuer", None),
            ("enrollee", Some("enrollment_lineage")),
            ("intake_actor", Some("intake_lineage")),
            ("builder", Some("builder_lineage")),
            ("builder", Some("build_start_lineage")),
            ("dispatcher", Some("dispatch_lineage")),
            ("ontology_actor", Some("ontology_lineage")),
            ("technical_actor", Some("technical_lineage")),
            ("maintainer", Some("maintainer_lineage")),
            ("claimant", Some("claim_lineage")),
            ("integrator", Some("integration_lineage")),
            ("closer", Some("closeout_lineage")),
        ] {
            self.coverage_child_independence(lineage, proof, actor, prior_lineage)?;
        }
        for prior in self.query(
            "SELECT DISTINCT actor, authority_lineage
             FROM workflow_changed_head_prior_participants
             WHERE task_id = ?1 AND invalidated_attempt < ?2",
            &[json!(child.task_id), json!(child.attempt)],
        )? {
            self.coverage_child_independence(lineage, &prior, "actor", Some("authority_lineage"))?;
        }

        Ok(())
    }

    fn coverage_child_independence(
        &self,
        lineage: &Value,
        evidence: &Value,
        actor: &str,
        lineage_column: Option<&str>,
    ) -> Result<(), Failure> {
        let prior_lineage = lineage_column
            .map(|column| stored_lineage(evidence, column))
            .transpose()?
            .filter(|value| !value.as_array().is_some_and(Vec::is_empty));
        independent_of(
            &self.req.principal,
            lineage,
            text(evidence, actor)?,
            prior_lineage,
        )
    }

    pub(super) fn attest_phase_coverage(&self, phase: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let scope = self.phase_coverage_scope(phase)?;
        let mut input: Coverage = self.parse()?;
        validate_id(&input.idempotency_key)?;
        let grant = self.coverage_grant(&scope, &input.grant_id)?;
        let request = self.integration_request_hash(b"workflow-phase-coverage-request/v1\0");
        if let Some(prior) = self.phase_coverage_prior(phase, &input.idempotency_key)? {
            if prior["grant_id"] != grant.id || prior["request_digest"] != request {
                return Err(conflict(
                    "workflow operation key was used for different input",
                ));
            }
            return self.coverage_response(prior);
        }

        if input.phase_epoch <= 0
            || input.children.is_empty()
            || input.children.len() > MAX_CHILDREN
            || !matches!(input.phase_revision.len(), 40 | 64)
            || !input
                .phase_revision
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Failure::bad_request(
                "invalid phase coverage revision, epoch or child count",
            ));
        }
        input
            .children
            .sort_unstable_by(|left, right| left.task_id.cmp(&right.task_id));
        if input
            .children
            .windows(2)
            .any(|pair| pair[0].task_id == pair[1].task_id)
        {
            return Err(Failure::bad_request(
                "phase coverage names a child more than once",
            ));
        }
        for child in &input.children {
            validate_id(&child.task_id)?;
            if !(1..=8).contains(&child.attempt)
                || child.work_revision <= 0
                || !valid_sha256(&child.integration_event_id)
                || !valid_sha256(&child.closeout_event_id)
            {
                return Err(Failure::bad_request(
                    "invalid phase coverage child evidence",
                ));
            }
        }
        if scope["phase_revision"] != input.phase_revision
            || scope["epoch"] != input.phase_epoch
            || scope["stage"] != "review_approved"
            || scope["accepted_at"]
                .as_i64()
                .is_none_or(|at| at > self.now_micros)
        {
            return Err(conflict("phase review revision or epoch is not current"));
        }

        let lineage = self.claim_lineage(&grant.id)?;
        self.phase_coverage_independent(phase, &lineage)?;
        let children: Vec<_> = input
            .children
            .iter()
            .map(|child| {
                json!({
                    "attempt": child.attempt, "closeout_event": child.closeout_event_id,
                    "integration_event": child.integration_event_id, "task_id": child.task_id,
                    "work_revision": child.work_revision,
                })
            })
            .collect();
        let children = json!(children);
        let manifest = children.to_string();
        let proofs = input
            .children
            .iter()
            .map(|child| self.verify_covered_child(phase, child, &lineage))
            .collect::<Result<Vec<_>, _>>()?;
        if !self
            .query(
                "SELECT 1 AS existing FROM workflow_phase_coverage_receipts
             WHERE phase_id = ?1 AND epoch = ?2 AND children_json = ?3",
                &[json!(phase), json!(input.phase_epoch), json!(manifest)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "this declared child set already has a receipt for the phase epoch",
            ));
        }

        let child_set_digest = digest_json(b"workflow-phase-coverage-child-set/v1\0", &children);
        let evidence_digest = digest_json(
            b"workflow-phase-coverage-evidence/v1\0",
            &json!({
                "phase": phase, "phase_epoch": input.phase_epoch, "phase_revision": input.phase_revision,
                "grant": grant.id, "actor": self.req.principal, "children": proofs,
                "authority_lineage": lineage,
            }),
        );
        let header = self
            .query(
                &format!(
                    "INSERT INTO workflow_phase_coverage_receipts
                (phase_id,phase_path,phase_accepted_by,phase_revision,epoch,actor,grant_id,
                 authority_lineage,event_id,idempotency_key,request_digest,evidence_digest,
                 child_set_digest,children_json,recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
             RETURNING {RECEIPT_COLUMNS}"
                ),
                &[
                    json!(phase),
                    scope["path"].clone(),
                    scope["accepted_by"].clone(),
                    json!(input.phase_revision),
                    json!(input.phase_epoch),
                    json!(self.req.principal),
                    json!(grant.id),
                    json!(lineage.to_string()),
                    json!(self.req.event_id),
                    json!(input.idempotency_key),
                    json!(request),
                    json!(evidence_digest),
                    json!(child_set_digest),
                    json!(manifest),
                    json!(self.now_micros),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        self.coverage_response(header)
    }
}
