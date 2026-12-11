use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    forest::StoredNode,
    workflow_enrollment::EnrollmentBinding,
    workflow_rework_preview::{ReworkBasis, ReworkBinding, ReworkKind},
    workflow_role_preview::STAGED_INVALIDATING_ROLE,
};

const REWORK_STATE: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";

pub(super) struct WorkingReworkIssuance<'a> {
    binding: &'a EnrollmentBinding,
    basis: ReworkBasis<'a>,
    rejection: Value,
    generation: i64,
    pub(super) reviewers: BTreeSet<String>,
}

fn stale() -> Failure {
    Failure::new(
        409,
        "workflow rework state, revision, rejection or binding is stale",
    )
}

impl Operation<'_> {
    pub(super) fn require_working_rework_package(
        &self,
        binding: &EnrollmentBinding,
    ) -> Result<(), Failure> {
        if self.qualified_staged_profile(&binding.digest)?.is_none()
            || self
                .workflow_pin(&binding.task)?
                .is_none_or(|pin| pin["digest"] != binding.digest)
        {
            return Err(stale());
        }
        Ok(())
    }

    pub(super) fn authorize_working_rework_issuance<'a>(
        &self,
        input: &'a ReworkBinding,
        binding: &'a EnrollmentBinding,
        node: &StoredNode,
        builder: &str,
    ) -> Result<WorkingReworkIssuance<'a>, Failure> {
        let basis = input.basis()?;
        let (pin, phase) = self.enrollment_review(binding, node, builder)?;
        if pin["state"] != REWORK_STATE || phase["digest"] != binding.digest {
            return Err(stale());
        }
        let rejection = self
            .query(
                "SELECT rejection.artifact_event_id, rejection.role, rejection.actor, node.accepted_by
                   FROM workflow_working_rework_rounds rejection
                   JOIN nodes node ON node.id = rejection.task_id
                  WHERE rejection.task_id = ?1 AND rejection.round = ?2 AND rejection.event_id = ?3
                    AND rejection.digest = ?4 AND rejection.work_revision = ?5
                    AND rejection.recorded_at <= ?6
                    AND rejection.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
                        WHERE task_id = rejection.task_id)",
                &[
                    json!(binding.task),
                    json!(basis.prior_attempt),
                    json!(basis.event),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(self.now_micros),
                ],
            )?
            .pop()
            .ok_or_else(stale)?;
        if (rejection["role"] == STAGED_INVALIDATING_ROLE)
            != (basis.kind == ReworkKind::ChangedHead)
        {
            return Err(stale());
        }
        if basis.kind == ReworkKind::ChangedHead
            && (rejection["actor"] == builder
                || !self.query(
                    "SELECT 1 FROM workflow_working_role_leases WHERE task_id = ?1 AND holder = ?2
                       AND role = 'https://tixology.dev/workflows/reviewed-build#integrator'",
                    &[json!(node.id), json!(builder)],
                )?.is_empty())
        {
            return Err(Failure::forbidden());
        }
        if rejection["accepted_by"] == builder {
            return Err(Failure::forbidden());
        }

        self.check_enrollment_independence(&phase, &self.req.principal, builder)?;
        let phase_reviewer = phase["actor"].as_str().ok_or_else(Failure::internal)?;
        let mut reviewers = BTreeSet::from([phase_reviewer.to_owned()]);
        let reviews = self.query(
            "SELECT DISTINCT event.actor,
                    COALESCE(review.authority_lineage, event.authority_lineage) AS authority_lineage
               FROM workflow_working_role_events event
               LEFT JOIN workflow_working_reviews review ON review.task_id = event.task_id
                   AND review.event_id = event.event_id
              WHERE event.task_id = ?1 AND event.lease_role IN (
                  'https://tixology.dev/workflows/reviewed-build#ontology-reviewer',
                  'https://tixology.dev/workflows/reviewed-build#technical-reviewer')",
            &[json!(binding.task)],
        )?;
        for review in reviews {
            let reviewer = review["actor"].as_str().ok_or_else(Failure::internal)?;
            if reviewer == builder || reviewer == self.req.principal {
                return Err(Failure::forbidden());
            }
            if !review["authority_lineage"].is_null() {
                self.check_enrollment_independence(&review, &self.req.principal, builder)?;
            }
            reviewers.insert(reviewer.to_owned());
        }

        let previous = self
            .query(
                "SELECT binding.generation, binding.recorded_at, scope.scoped_grants
               FROM workflow_working_rework_bindings binding
               JOIN workflow_enrollment_grants scope ON scope.grant_id = binding.grant_id
              WHERE binding.task_id = ?1 AND binding.round = ?2
              ORDER BY binding.generation DESC LIMIT 1",
                &[json!(binding.task), json!(basis.prior_attempt)],
            )?
            .pop();
        let generation = if let Some(prior) = previous {
            if prior["generation"] != input.expected_binding_generation
                || prior["recorded_at"]
                    .as_i64()
                    .is_none_or(|at| at > self.now_micros)
            {
                return Err(stale());
            }
            for grant in scoped_grants(&prior)? {
                if self.live_grant(&grant)?.is_some() {
                    return Err(Failure::new(
                        409,
                        "a replacement enrollment provision is already live",
                    ));
                }
            }
            input
                .expected_binding_generation
                .checked_add(1)
                .ok_or_else(stale)?
        } else if input.expected_binding_generation == 0 {
            1
        } else {
            return Err(stale());
        };
        Ok(WorkingReworkIssuance {
            binding,
            basis,
            rejection,
            generation,
            reviewers,
        })
    }

    pub(super) fn require_bound_working_rework_provision(
        &self,
        input: &ReworkBinding,
        key: &str,
        builder: &str,
        response: &Value,
    ) -> Result<(), Failure> {
        let basis = input.basis()?;
        let generation = input
            .expected_binding_generation
            .checked_add(1)
            .ok_or_else(stale)?;
        let bound = self.query(
            "SELECT binding.grant_id, scope.scoped_grants
               FROM workflow_working_rework_bindings binding
               JOIN workflow_enrollment_grants scope ON scope.grant_id = binding.grant_id
              WHERE binding.task_id = ?1 AND binding.round = ?2 AND binding.generation = ?3
                AND binding.rejection_event_id = ?4 AND binding.digest = ?5
                AND binding.work_revision = ?6 AND binding.issuer = ?7 AND binding.provision_key = ?8
                AND binding.builder = ?9 AND (binding.origin_role = ?10) = ?11",
            &[
                json!(input.task), json!(basis.prior_attempt), json!(generation), json!(basis.event),
                json!(input.digest), json!(input.revision), json!(self.req.principal), json!(key),
                json!(builder), json!(STAGED_INVALIDATING_ROLE), json!(i64::from(basis.kind == ReworkKind::ChangedHead)),
            ],
        )?.pop().ok_or_else(Failure::forbidden)?;
        let grants = response["grants"]
            .as_array()
            .ok_or_else(Failure::internal)?;
        if !scoped_grants(&bound)?
            .iter()
            .map(|id| Some(id.as_str()))
            .eq(grants.iter().map(|grant| grant["id"].as_str()))
            || !grants.iter().any(|grant| {
                grant["id"] == bound["grant_id"] && grant["actions"] == json!(["claim"])
            })
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn record_working_rework_provision(
        &self,
        issuance: &WorkingReworkIssuance<'_>,
        key: &str,
        builder: &str,
        response: &Value,
    ) -> Result<(), Failure> {
        let grant = response["grants"]
            .as_array()
            .and_then(|grants| {
                grants
                    .iter()
                    .find(|grant| grant["actions"] == json!(["claim"]))
            })
            .ok_or_else(Failure::internal)?;
        let binding = issuance.binding;
        self.query(
            "INSERT INTO workflow_working_rework_bindings
             (task_id, round, generation, rejection_event_id, artifact_event_id, origin_role,
              digest, work_revision, issuer, builder, grant_id, provision_key, provision_event_id, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            &[
                json!(binding.task), json!(issuance.basis.prior_attempt), json!(issuance.generation),
                json!(issuance.basis.event), issuance.rejection["artifact_event_id"].clone(),
                issuance.rejection["role"].clone(), json!(binding.digest), json!(binding.revision),
                json!(self.req.principal), json!(builder), grant["id"].clone(), json!(key),
                json!(self.req.event_id), json!(self.now_micros),
            ],
        )?;
        Ok(())
    }
}

fn scoped_grants(row: &Value) -> Result<Vec<String>, Failure> {
    serde_json::from_str(
        row["scoped_grants"]
            .as_str()
            .ok_or_else(Failure::internal)?,
    )
    .map_err(|_| Failure::internal())
}
