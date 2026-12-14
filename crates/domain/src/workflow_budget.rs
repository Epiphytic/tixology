use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::budget::{MAX_ATTEMPTS, MAX_CHILDREN, MAX_DEPTH, MAX_USAGE, Usage, fits};

use crate::{Failure, Operation, workflow_artifacts::valid_sha256, workflow_events::digest_json};

mod incident;
mod stops;

const MICROS: i64 = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Measure {
    tokens: u64,
    cost_micros: u64,
    seconds: u64,
}

impl Measure {
    fn amounts(self) -> Usage {
        [self.tokens, self.cost_micros, self.seconds]
    }

    fn bounded(self) -> bool {
        self.amounts().into_iter().all(|value| value <= MAX_USAGE)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    build_attempts: u64,
    review_attempts: u64,
    integration_attempts: u64,
    retries: u64,
    children: u64,
    depth: u64,
    total: Measure,
    per_claim: Measure,
}

impl Policy {
    fn valid(&self) -> bool {
        [
            self.build_attempts,
            self.review_attempts,
            self.integration_attempts,
            self.retries,
        ]
        .into_iter()
        .all(|value| value <= MAX_ATTEMPTS)
            && self.children <= MAX_CHILDREN
            && self.depth <= MAX_DEPTH
            && self.total.bounded()
            && self.per_claim.bounded()
            && (1..=86_400).contains(&self.per_claim.seconds)
            && fits(self.total.amounts(), [0; 3], self.per_claim.amounts())
    }
}

#[derive(Clone, Copy)]
enum Stage {
    Build,
    Review,
    Integration,
}

impl Stage {
    fn from_role(role: &str) -> Result<Self, Failure> {
        match role.rsplit_once('#').map(|(_, role)| role) {
            Some("builder") => Ok(Self::Build),
            Some("ontology-reviewer" | "technical-reviewer") => Ok(Self::Review),
            Some("integrator") => Ok(Self::Integration),
            _ => Err(Failure::internal()),
        }
    }

    fn dispatch(self) -> crate::watch::DispatchStage {
        match self {
            Self::Build => crate::watch::DispatchStage::Build,
            Self::Review => crate::watch::DispatchStage::Review,
            Self::Integration => crate::watch::DispatchStage::Integration,
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Review => "review",
            Self::Integration => "integration",
        }
    }

    fn limit(self, policy: &Policy) -> u64 {
        match self {
            Self::Build => policy.build_attempts,
            Self::Review => policy.review_attempts,
            Self::Integration => policy.integration_attempts,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settlement {
    operation_key: String,
    lease_event_id: String,
    generation: u64,
    usage: Option<Measure>,
    evidence: String,
}

struct Root {
    id: String,
    path: String,
    policy: Policy,
}

fn label(row: &Value, key: &str) -> Result<String, Failure> {
    row[key]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(Failure::internal)
}

fn integer(row: &Value, key: &str) -> Result<u64, Failure> {
    row[key].as_u64().ok_or_else(Failure::internal)
}

fn conflict(message: &'static str) -> Failure {
    Failure::new(409, message)
}

fn digest_field(value: &str) -> Result<(), Failure> {
    if !valid_sha256(value) {
        return Err(Failure::bad_request(
            "budget evidence must be a SHA-256 digest",
        ));
    }
    Ok(())
}

impl Operation<'_> {
    fn budget_fingerprint(&self) -> String {
        crate::workflow_registry::hex_digest(&Sha256::digest(&self.req.body).into())
    }

    fn budget_admin(&self) -> Result<(), Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()
    }

    fn budget_steward(&self, path: &str) -> Result<(), Failure> {
        self.require_preview_signed_body()?;
        self.require_mutation(path)
    }

    pub(super) fn require_unbudgeted_adapter(&self, path: &str) -> Result<(), Failure> {
        if self.root_budget(path)?.is_some() {
            return Err(conflict(
                "workflow root budget requires a working-role lease",
            ));
        }
        Ok(())
    }

    fn root_budget(&self, path: &str) -> Result<Option<Root>, Failure> {
        self.query(
            "SELECT cfg.root_id, n.path, cfg.policy FROM workflow_root_budgets cfg
             CROSS JOIN nodes n ON n.id = cfg.root_id WHERE substr(?1, 1, length(n.path)) = n.path",
            &[json!(path)],
        )?
        .pop()
        .map(|row| {
            let policy =
                serde_json::from_str(&label(&row, "policy")?).map_err(|_| Failure::internal())?;
            Ok(Root {
                id: label(&row, "root_id")?,
                path: label(&row, "path")?,
                policy,
            })
        })
        .transpose()
    }

    pub(super) fn configure_root_budget(&self, id: &str) -> Result<Value, Failure> {
        self.budget_admin()?;
        let node = self.preview_read_node(id)?;
        let policy: Policy = self.parse()?;
        if !policy.valid() {
            return Err(Failure::bad_request("invalid workflow root budget limits"));
        }
        if let Some(root) = self.root_budget(&node.path)? {
            if root.id == id && root.policy == policy {
                return self.read_root_budget(id);
            }
            return Err(conflict(
                "workflow root budget overlaps or changes a recorded budget",
            ));
        }
        let overlap = self.query(
            "SELECT 1 FROM workflow_root_budgets cfg JOIN nodes n ON n.id = cfg.root_id
             WHERE substr(n.path,1,length(?1)) = ?1 LIMIT 1",
            &[json!(node.path)],
        )?;
        if !overlap.is_empty() {
            return Err(conflict(
                "workflow root budget overlaps or changes a recorded budget",
            ));
        }
        let active = self.query(
            "SELECT 1 FROM workflow_working_lease_fences lease JOIN nodes n ON n.id = lease.task_id
             WHERE substr(n.path,1,length(?1)) = ?1 AND lease.active_until > ?2
             UNION ALL SELECT 1 FROM task_leases lease JOIN nodes n ON n.id = lease.task_id
             WHERE substr(n.path,1,length(?1)) = ?1 AND lease.expires_at > ?3
 LIMIT 1",
            &[
                json!(node.path),
                json!(self.now_micros),
                json!(self.req.now),
            ],
        )?;
        if !active.is_empty() {
            return Err(conflict(
                "cannot opt in a root with unaccounted live workflow leases",
            ));
        }
        // Earlier lease adapters do not use the working-role ledger.
        for table in [
            "workflow_role_lease_claims",
            "workflow_staged_builder_leases",
            "workflow_attempt_review_claims",
            "workflow_attempt_integration_claims",
        ] {
            let query = format!(
                "SELECT 1 FROM {table} lease JOIN nodes n ON n.id=lease.task_id
                 WHERE substr(n.path,1,length(?1))=?1 AND lease.expires_at>?2 LIMIT 1"
            );
            if !self
                .query(&query, &[json!(node.path), json!(self.now_micros)])?
                .is_empty()
            {
                return Err(conflict(
                    "cannot opt in a root with unaccounted live workflow leases",
                ));
            }
        }
        let encoded = serde_json::to_string(&policy).map_err(|_| Failure::internal())?;
        self.query(
            "INSERT INTO workflow_root_budgets VALUES (?1,?2,?3)",
            &[json!(id), json!(encoded), json!(self.now_micros)],
        )?;
        self.wake_root_budget(&node.path)?;
        self.read_root_budget(id)
    }

    fn wake_root_budget(&self, path: &str) -> Result<(), Failure> {
        self.query(
            "INSERT INTO workflow_dispatch_dirty (task_id)
             SELECT n.id FROM nodes n JOIN task_workflow_pins pin ON pin.task_id = n.id
             WHERE substr(n.path,1,length(?1)) = ?1 ON CONFLICT DO NOTHING",
            &[json!(path)],
        )?;
        Ok(())
    }

    fn budget_totals(&self, root: &str) -> Result<Value, Failure> {
        self.query(
            "SELECT count(*) AS reservations, COALESCE(sum(stage = 'build'),0) AS build,
                    (SELECT count(*) FROM (
                      SELECT lease.task_id, lease.work_revision
                      FROM workflow_budget_reservations review JOIN workflow_working_role_leases lease
                      ON lease.event_id = review.lease_event_id WHERE review.root_id = ?1 AND review.stage = 'review'
                      GROUP BY lease.task_id, lease.work_revision
                    )) AS review, COALESCE(sum(stage = 'integration'),0) AS integration,
                    COALESCE(sum(retry),0) AS retries, COALESCE(sum(actual_tokens IS NULL),0) AS unsettled,
                    COALESCE(sum(COALESCE(actual_tokens,tokens)),0) AS tokens,
                    COALESCE(sum(COALESCE(actual_cost_micros,cost_micros)),0) AS cost_micros,
                    COALESCE(sum(COALESCE(actual_seconds,seconds)),0) AS seconds
             FROM workflow_budget_reservations WHERE root_id = ?1", &[json!(root)],
        )?.pop().ok_or_else(Failure::internal)
    }

    pub(super) fn read_root_budget(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let node = self.preview_read_node(id)?;
        let root = self
            .root_budget(&node.path)?
            .ok_or_else(|| Failure::new(404, "workflow root budget not found"))?;
        // Root readers can see totals for all descendants. A child-scoped
        // claim does not confer access to any sibling's usage.
        self.preview_read_node(&root.id)?;
        let totals = self.budget_totals(&root.id)?;
        Ok(
            json!({"root": root.id, "policy": root.policy, "reservations": totals["reservations"],
            "unsettled": totals["unsettled"], "retries": totals["retries"],
            "charged": {"tokens":totals["tokens"],"cost_micros":totals["cost_micros"],"seconds":totals["seconds"]},
            "attempts": {"build":totals["build"],"review":totals["review"],"integration":totals["integration"]}}),
        )
    }

    fn available_budget(
        &self,
        task: &str,
        path: &str,
        role: &str,
        revision: u64,
        seconds: u64,
    ) -> Result<Option<(Root, Stage, bool)>, Failure> {
        let Some(root) = self.root_budget(path)? else {
            return Ok(None);
        };
        let stage = Stage::from_role(role)?;
        if !self
            .query(
                "SELECT 1 FROM workflow_budget_stalls WHERE task_id = ?1 AND work_revision = ?2 AND role = ?3",
                &[json!(task), json!(revision), json!(role)],
            )?
            .is_empty()
        {
            return Err(conflict("workflow budget suspended this work revision"));
        }
        let retry = !self
            .query(
                "SELECT 1 FROM workflow_working_role_leases WHERE task_id = ?1 AND role = ?2
             AND work_revision = ?3 AND event_id <> ?4 LIMIT 1",
                &[
                    json!(task),
                    json!(role),
                    json!(revision),
                    json!(self.req.event_id),
                ],
            )?
            .is_empty();
        let continuing_review = matches!(stage, Stage::Review) && !self.query(
            "SELECT 1 FROM workflow_budget_reservations reserve
             JOIN workflow_working_role_leases lease ON lease.event_id=reserve.lease_event_id
             WHERE reserve.root_id=?1 AND reserve.stage='review' AND lease.task_id=?2 AND lease.work_revision=?3 LIMIT 1",
            &[json!(root.id), json!(task), json!(revision)],
        )?.is_empty();
        let totals = self.budget_totals(&root.id)?;
        let charged = [
            integer(&totals, "tokens")?,
            integer(&totals, "cost_micros")?,
            integer(&totals, "seconds")?,
        ];
        if seconds > root.policy.per_claim.seconds
            || (!continuing_review && integer(&totals, stage.key())? >= stage.limit(&root.policy))
            || (retry && integer(&totals, "retries")? >= root.policy.retries)
            || !fits(
                root.policy.total.amounts(),
                charged,
                root.policy.per_claim.amounts(),
            )
        {
            return Err(conflict("workflow root budget capacity is occupied"));
        }
        Ok(Some((root, stage, retry)))
    }

    pub(super) fn dispatch_budget_available(
        &self,
        task: &str,
        path: &str,
        role: &str,
        revision: u64,
        seconds: u64,
    ) -> Result<bool, Failure> {
        match self.available_budget(task, path, role, revision, seconds) {
            Ok(_) => Ok(true),
            Err(error) if error.status == 409 => Ok(false),
            Err(error) => Err(error),
        }
    }

    // The host calls this after inserting the role lease in the same write
    // transaction as the signed claim. A denial rolls the lease back.
    pub(super) fn reserve_working_budget(
        &self,
        task: &str,
        path: &str,
        role: &str,
        revision: i64,
        seconds: i64,
    ) -> Result<(), Failure> {
        let Some((root, stage, retry)) = self.available_budget(
            task,
            path,
            role,
            revision.try_into().map_err(|_| Failure::internal())?,
            seconds.try_into().map_err(|_| Failure::internal())?,
        )?
        else {
            return Ok(());
        };
        let usage = root.policy.per_claim;
        self.query(
            "INSERT INTO workflow_budget_reservations
             (lease_event_id, root_id, stage, retry, tokens, cost_micros, seconds)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            &[
                json!(self.req.event_id),
                json!(root.id),
                json!(stage.key()),
                json!(i64::from(retry)),
                json!(usage.tokens),
                json!(usage.cost_micros),
                json!(usage.seconds),
            ],
        )?;
        self.wake_root_budget(&root.path)
    }

    pub(super) fn bound_budget_renewal(&self, lease: &str, deadline: i64) -> Result<(), Failure> {
        if let Some(row) = self
            .query(
                "SELECT lease.recorded_at, reserve.seconds, lease.active_until
             FROM workflow_budget_reservations reserve JOIN workflow_working_lease_fences lease
             ON lease.event_id = reserve.lease_event_id WHERE lease.event_id = ?1",
                &[json!(lease)],
            )?
            .pop()
        {
            let started = row["recorded_at"].as_i64().ok_or_else(Failure::internal)?;
            let seconds = row["seconds"].as_i64().ok_or_else(Failure::internal)?;
            let active = row["active_until"].as_i64().ok_or_else(Failure::internal)?;
            if active <= self.now_micros || deadline > started.saturating_add(seconds * MICROS) {
                return Err(conflict(
                    "workflow renewal exceeds the live budget reservation",
                ));
            }
        }
        Ok(())
    }

    fn budget_lease(&self, task: &str, event: &str, generation: u64) -> Result<Value, Failure> {
        self.query(
            "SELECT lease.task_id, lease.role, lease.generation, lease.work_revision, lease.holder, lease.grant_id,
                    lease.recorded_at, lease.active_until, reserve.root_id, reserve.actual_tokens
             FROM workflow_budget_reservations reserve JOIN workflow_working_lease_fences lease
             ON lease.event_id = reserve.lease_event_id
             WHERE lease.task_id = ?1 AND lease.event_id = ?2 AND lease.generation = ?3",
            &[json!(task), json!(event), json!(generation)],
        )?.pop().ok_or_else(|| conflict("workflow budget lease witness is stale or absent"))
    }

    pub(super) fn settle_working_budget(&self, task: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.preview_read_node(task)?;
        let input: Settlement = self.parse()?;
        crate::validate_id(&input.operation_key)?;
        digest_field(&input.evidence)?;
        if input.usage.is_some_and(|usage| !usage.bounded()) {
            return Err(Failure::bad_request("invalid workflow budget usage"));
        }
        let lease = self.budget_lease(task, &input.lease_event_id, input.generation)?;
        let root = self.load_node(&label(&lease, "root_id")?)?;
        self.budget_steward(&root.path)?;
        let key = [json!(self.req.principal), json!(input.operation_key)];
        let fingerprint = self.budget_fingerprint();
        if let Some(prior) = self.query(
            "SELECT fingerprint, receipt FROM workflow_budget_usage_receipts WHERE actor = ?1 AND operation_key = ?2",
            &key,
        )?.pop() {
            if prior["fingerprint"] != fingerprint {
                return Err(conflict("workflow budget settlement operation was already used"));
            }
            return serde_json::from_str(&label(&prior, "receipt")?).map_err(|_| Failure::internal());
        }
        if !lease["actual_tokens"].is_null() {
            return Err(conflict("workflow budget usage is already settled"));
        }
        // An unknown receipt can be reconciled, but repeated new keys cannot
        // grow the report ledger indefinitely.
        let unknown_recorded = !self
            .query(
                "SELECT 1 FROM workflow_budget_usage_receipts WHERE lease_event_id=?1 LIMIT 1",
                &[json!(input.lease_event_id)],
            )?
            .is_empty();
        if input.usage.is_none() && unknown_recorded {
            return Err(conflict("workflow budget unknown usage already recorded"));
        }
        if let Some(usage) = input.usage {
            if integer(&lease, "active_until")? > (self.now_micros as u64) {
                return Err(conflict(
                    "workflow budget lease must retire before settlement",
                ));
            }
            self.query("UPDATE workflow_budget_reservations SET actual_tokens = ?2, actual_cost_micros = ?3,
                 actual_seconds = ?4 WHERE lease_event_id = ?1 AND actual_tokens IS NULL",
                &[json!(input.lease_event_id),json!(usage.tokens),json!(usage.cost_micros),json!(usage.seconds)])?;
            self.wake_root_budget(&root.path)?;
        }
        let receipt = json!({"task_id": task, "lease_event_id": input.lease_event_id, "generation": input.generation,
            "usage": input.usage, "evidence": input.evidence, "event_id": self.req.event_id});
        self.query(
            "INSERT INTO workflow_budget_usage_receipts VALUES (?1,?2,?3,?4,?5)",
            &[
                key[0].clone(),
                key[1].clone(),
                json!(input.lease_event_id),
                json!(fingerprint),
                json!(receipt.to_string()),
            ],
        )?;
        Ok(receipt)
    }
}
