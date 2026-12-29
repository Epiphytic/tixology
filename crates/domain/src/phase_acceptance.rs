use serde::Deserialize;
use serde_json::{Value, json};
use tixology::Node;

use crate::{
    Db, Failure, Operation, Request,
    authority::{APPROVE, Grant, READ},
    forest::{not_found, tree, validated},
    tasks::claim_id,
    validate_id,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcceptTask {
    pub(super) expected_policy: Option<String>,
    pub(super) workflow_digest: Option<String>,
    pub(super) enrollment_issuer: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::workflow_integration_target::deserialize_target"
    )]
    pub(super) integration_target: Option<crate::workflow_integration_target::IntegrationTarget>,
    #[serde(
        default,
        deserialize_with = "crate::workflow_integration_target::deserialize_owning_phase"
    )]
    pub(super) owning_phase_id: Option<String>,
}

/// Whether all inherited phase prerequisites are clear. The candidate node is n.
macro_rules! phase_dependency_gate {
    () => {
        "NOT EXISTS (
            SELECT 1 FROM workflow_phase_members member
            JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
            WHERE member.task_id = n.id
        )"
    };
}
pub(super) use phase_dependency_gate;

/// Additional eligibility conditions for any new lease. The caller aliases
/// its candidate node as n.
macro_rules! accepted_phase_gate {
    () => {
        concat!(
            crate::ticket_fields::planning::executable!("n.document"),
            " AND n.accepted_at IS NOT NULL AND ",
            crate::phase_acceptance::phase_dependency_gate!()
        )
    };
}
pub(super) use accepted_phase_gate;

const MAX_BATCH: usize = 100;

fn is_workflow_root(grant: &Grant) -> bool {
    grant.branch == "/task/"
        && grant.parent_id.is_none()
        && grant.deployment_depth.unwrap_or(grant.depth) == 1
        && grant.actions & APPROVE != 0
}

// A phase depends on its members, and each member depends on all the
// producers for every phase enclosing it. Visit child phases and member
// tasks in one recursive arm to stay within workerd's five-term limit.
const WORKFLOW_REACHABLE: &str = "
WITH RECURSIVE member_kinds(is_phase) AS (VALUES (0), (1)),
reachable(id, is_phase) AS (
    SELECT ?2, ?3
    UNION
    SELECT target.id, 0 FROM reachable r JOIN nodes target ON target.id IN (
        SELECT edge.to_id FROM edges edge WHERE edge.from_id = r.id AND edge.kind = 'depends_on'
        UNION ALL
        SELECT (
            SELECT coverage.covering_task_id FROM workflow_task_coverage_graph coverage
            WHERE coverage.covered_task_id = saved.covered_task_id
        ) FROM workflow_task_coverage_latest saved
        WHERE saved.covered_task_id = r.id AND saved.decision = 'approve'
    )
    WHERE r.is_phase = 0
    UNION
    SELECT coalesce(member.task_id, child.id), kind.is_phase FROM reachable r
    JOIN workflow_phases phase ON phase.id = r.id
    CROSS JOIN member_kinds kind
    LEFT JOIN workflow_phase_members member
      ON kind.is_phase = 0 AND member.phase_id = phase.id
    LEFT JOIN workflow_phases child
      ON kind.is_phase = 1 AND child.path > phase.path
     AND child.path < substr(phase.path, 1, length(phase.path) - 1) || '0'
    WHERE r.is_phase = 1 AND coalesce(member.task_id, child.id) IS NOT NULL
    UNION
    SELECT edge.producer_id, 1 FROM reachable r
    JOIN workflow_phases phase ON phase.id = r.id
    JOIN workflow_phases enclosing ON substr(phase.path, 1, length(enclosing.path)) = enclosing.path
    JOIN workflow_phase_prerequisites edge ON edge.consumer_id = enclosing.id
    WHERE r.is_phase = 1
    UNION
    SELECT edge.producer_id, 1 FROM reachable r
    JOIN workflow_phase_members m ON m.task_id = r.id
    JOIN workflow_phase_prerequisites edge ON edge.consumer_id = m.phase_id
    WHERE r.is_phase = 0
)";

pub(super) fn check_workflow_task_cycle(
    operation: &Operation<'_>,
    from: &str,
    to: &str,
) -> Result<(), Failure> {
    if !operation.query(
        &format!("{WORKFLOW_REACHABLE} SELECT id FROM reachable WHERE is_phase = 0 AND id = ?1 LIMIT 1"),
        &[json!(from), json!(to), json!(0)],
    )?.is_empty() {
        return Err(conflict("task dependency would form a cycle"));
    }
    Ok(())
}
/// Merge evidence verified by the caller against the target branch.
pub struct VerifiedPhaseIntegration<'a> {
    pub phase_id: &'a str,
    pub revision: &'a str,
    pub merge_commit: &'a str,
}

/// Apply integration evidence in the caller's write transaction. The caller
/// authenticates the operation and verifies the exact merge against its
/// target branch before invoking this adapter.
pub fn record_verified_phase_integration(
    db: &dyn Db,
    req: &Request,
    now_micros: i64,
    proof: VerifiedPhaseIntegration<'_>,
) -> Result<Value, Failure> {
    let operation = Operation::new(db, req, "", now_micros);
    crate::graph_check::guard::guard_verified_integration(&operation, || {
        apply_verified_phase_integration(&operation, proof)
    })
}

fn apply_verified_phase_integration(
    operation: &Operation<'_>,
    proof: VerifiedPhaseIntegration<'_>,
) -> Result<Value, Failure> {
    validate_revision(proof.revision)?;
    validate_revision(proof.merge_commit)?;
    let phase = operation.workflow_phase(proof.phase_id)?;
    operation.ensure_phase_not_retired(proof.phase_id)?;
    if phase.revision.as_deref() != Some(proof.revision) {
        return Err(conflict("integration proof is for a stale phase revision"));
    }
    if phase.stage == Some(Stage::VerifiedIntegration) {
        if phase.merge_commit.as_deref() != Some(proof.merge_commit) {
            return Err(conflict("phase already has different integration evidence"));
        }
        return Ok(json!({
            "id":proof.phase_id,
            "revision":proof.revision,
            "stage":Stage::VerifiedIntegration.name(),
        }));
    }
    if phase.stage != Some(Stage::ReviewApproved) {
        return Err(conflict(
            "integration requires review approval for the phase revision",
        ));
    }
    if !operation
        .query(
            "SELECT 1 AS incomplete FROM workflow_phase_members m
         JOIN nodes n ON n.id = m.task_id
         WHERE m.phase_id = ?1 AND n.accepted_at IS NOT NULL
           AND (n.task_open = 1 OR EXISTS (
               SELECT 1 FROM task_resolution_current resolution
               WHERE resolution.task_id = n.id AND resolution.outcome <> 'fixed'
           )) LIMIT 1",
            &[json!(proof.phase_id)],
        )?
        .is_empty()
    {
        return Err(conflict(
            "integration requires completed accepted phase work",
        ));
    }
    let result = operation
        .query(
            "UPDATE workflow_phases SET stage = 'verified_integration', merge_commit = ?2
         WHERE id = ?1 RETURNING id, revision, stage",
            &[json!(proof.phase_id), json!(proof.merge_commit)],
        )?
        .pop()
        .ok_or_else(Failure::internal)?;
    operation.audit_phase(
        proof.phase_id,
        "verified_integration",
        json!({
            "revision":proof.revision, "merge_commit":proof.merge_commit,
        }),
    )?;
    operation.query(
        "INSERT INTO task_queue_dirty (task_id)
         SELECT member.task_id FROM workflow_phase_prerequisites edge
         JOIN workflow_phase_members member ON member.phase_id = edge.consumer_id
         WHERE edge.producer_id = ?1 ON CONFLICT DO NOTHING",
        &[json!(proof.phase_id)],
    )?;
    Ok(result)
}

#[derive(Deserialize, serde::Serialize)]
pub(super) struct Phase {
    pub(super) path: String,
    pub(super) revision: Option<String>,
    merge_commit: Option<String>,
    stage: Option<Stage>,
}

#[derive(Clone, Copy, Deserialize, serde::Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Building,
    ReviewApproved,
    Suspended,
    VerifiedIntegration,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Self::Building => "building",
            Self::ReviewApproved => "review_approved",
            Self::Suspended => "suspended",
            Self::VerifiedIntegration => "verified_integration",
        }
    }
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

pub(super) fn validate_revision(revision: &str) -> Result<(), Failure> {
    if matches!(revision.len(), 40 | 64)
        && revision
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Ok(());
    }
    Err(Failure::bad_request(
        "revision must be a lowercase commit hash",
    ))
}

fn validate_evidence(value: &str) -> Result<(), Failure> {
    if value.trim().is_empty() || value.len() > 4096 {
        return Err(Failure::bad_request(
            "evidence must contain 1 to 4096 bytes",
        ));
    }
    Ok(())
}

impl Operation<'_> {
    pub(super) fn list_workflow_phases(&self) -> Result<Value, Failure> {
        if !self.req.body.is_empty() {
            return Err(Failure::bad_request("phase listing takes no request body"));
        }
        let after = match self.req.route.split_once('?') {
            None => "",
            Some((_, query)) => {
                let id = query
                    .strip_prefix("after=")
                    .ok_or_else(|| Failure::bad_request("expected one phase cursor ?after=ID"))?;
                validate_id(id)?;
                id
            }
        };
        // Filter direct and pooled read scopes before the lookahead so a hidden
        // registration never changes the cursor or takes a place on the page.
        let mut branches = self.read_branches()?;
        branches.retain(|branch| branch.starts_with("/task/"));
        let mut items = self.query(
            "SELECT p.id, p.path FROM workflow_phases p
             WHERE p.id > ?1 AND EXISTS (
                 SELECT 1 FROM json_each(?2) b
                 WHERE substr(p.path, 1, length(b.value)) = b.value
             ) ORDER BY p.id LIMIT ?3",
            &[
                json!(after),
                json!(json!(branches).to_string()),
                json!(MAX_BATCH + 1),
            ],
        )?;
        let next_after = (items.len() > MAX_BATCH).then(|| items[MAX_BATCH - 1]["id"].clone());
        items.truncate(MAX_BATCH);
        Ok(json!({"items":items,"next_after":next_after}))
    }

    pub(super) fn read_workflow_phase(&self, id: &str) -> Result<Value, Failure> {
        let phase = self.require_readable_phase(id)?;
        Ok(
            json!({"id":id,"kind":"phase","path":phase.path,"revision":phase.revision,
            "commit":phase.merge_commit,"status":phase.stage.map(Stage::name),
            "retirement":self.phase_retirement(id)?}),
        )
    }

    pub(super) fn phase_retirement(&self, id: &str) -> Result<Option<Value>, Failure> {
        let Some(mut retirement) = self.query(
            "SELECT phase_id, superseded_by_phase_id, actor, reason, evidence, event_id, recorded_at
             FROM workflow_phase_retirements WHERE phase_id = ?1",
            &[json!(id)],
        )?.pop() else {
            return Ok(None);
        };
        retirement["evidence"] = serde_json::from_str(
            retirement["evidence"]
                .as_str()
                .ok_or_else(Failure::internal)?,
        )
        .map_err(|_| Failure::internal())?;
        Ok(Some(retirement))
    }

    fn ensure_phase_not_retired(&self, id: &str) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 FROM workflow_phase_retirements WHERE phase_id = ?1",
                &[json!(id)],
            )?
            .is_empty()
        {
            return Err(conflict("phase is retired"));
        }
        Ok(())
    }

    pub(super) fn phase_retirement_blocker(&self, id: &str) -> Result<Option<String>, Failure> {
        let row = self
            .query(
                "SELECT CASE
                WHEN EXISTS (
                    SELECT 1 FROM workflow_phase_prerequisites edge
                    JOIN workflow_phases consumer ON consumer.id = edge.consumer_id
                    WHERE edge.producer_id = ?1 AND consumer.stage IS NOT 'verified_integration'
                      AND NOT EXISTS (
                          SELECT 1 FROM workflow_phase_retirements retired
                          WHERE retired.phase_id = consumer.id
                      )
                ) THEN 'phase has an active downstream consumer'
                WHEN EXISTS (
                    SELECT 1 FROM workflow_phase_members member
                    JOIN task_leases lease ON lease.task_id = member.task_id
                    WHERE member.phase_id = ?1 AND lease.expires_at > ?2
                ) THEN 'phase has a member with an active lease'
                WHEN EXISTS (
                    SELECT 1 FROM workflow_phase_members member
                    JOIN task_detached_review review ON review.task_id = member.task_id
                    WHERE member.phase_id = ?1 AND review.state IN
                          ('awaiting_review', 'reviewing', 'held', 'accepted')
                ) THEN 'phase has a member with an active detached review'
             END AS blocker",
                &[json!(id), json!(self.req.now)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        Ok(row["blocker"].as_str().map(str::to_owned))
    }

    pub(super) fn retire_workflow_phase(&self, id: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RetirePhase {
            superseded_by_phase_id: Option<String>,
            reason: String,
            evidence: Vec<String>,
        }

        let phase = self.workflow_phase(id)?;
        self.require_workflow_approval(&phase.path)?;
        let RetirePhase {
            superseded_by_phase_id,
            reason,
            evidence,
        } = self.parse()?;
        let reason = reason.trim();
        validate_evidence(reason)?;
        if !(1..=16).contains(&evidence.len()) {
            return Err(Failure::bad_request("provide 1 to 16 evidence entries"));
        }
        let evidence: Vec<_> = evidence.iter().map(|entry| entry.trim()).collect();
        for entry in &evidence {
            validate_evidence(entry)?;
        }
        if let Some(replacement) = &superseded_by_phase_id {
            validate_id(replacement)?;
            if replacement == id {
                return Err(Failure::bad_request("phase cannot supersede itself"));
            }
            self.require_readable_phase(replacement)?;
        }
        if phase.stage == Some(Stage::VerifiedIntegration) {
            return Err(conflict("verified integration prevents phase retirement"));
        }
        self.ensure_phase_not_retired(id)?;
        if let Some(blocker) = self.phase_retirement_blocker(id)? {
            return Err(conflict(&blocker));
        }

        self.query(
            "INSERT INTO workflow_phase_retirements
             (phase_id, superseded_by_phase_id, actor, reason, evidence, event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            &[
                json!(id),
                json!(superseded_by_phase_id),
                json!(self.req.principal),
                json!(reason),
                json!(json!(evidence).to_string()),
                json!(self.req.event_id),
                json!(self.now_micros),
            ],
        )?;
        self.audit_phase(
            id,
            "retired",
            json!({
                "superseded_by_phase_id":superseded_by_phase_id,"reason":reason,"evidence":evidence
            }),
        )?;
        self.publish_phase_eligibility(id)?;
        let retirement = self.phase_retirement(id)?.ok_or_else(Failure::internal)?;
        Ok(json!({"id":id,"path":phase.path,"retired":true,"retirement":retirement}))
    }

    fn workflow_phase(&self, id: &str) -> Result<Phase, Failure> {
        validate_id(id)?;
        let row = self
            .query(
                "SELECT path, revision, merge_commit, stage FROM workflow_phases WHERE id = ?1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    pub(super) fn workflow_root(&self) -> Result<Option<Grant>, Failure> {
        Ok(self
            .effective_grants()?
            .into_iter()
            .filter(is_workflow_root)
            .min_by(|left, right| left.id.cmp(&right.id)))
    }

    pub(super) fn has_workflow_root(&self) -> Result<bool, Failure> {
        Ok(self.workflow_root()?.is_some())
    }

    pub(super) fn workflow_approval_grants(&self, path: &str) -> Result<Vec<Grant>, Failure> {
        if let Some(root) = self.workflow_root()? {
            return Ok(vec![root]);
        }
        let candidates = self.query(
            "SELECT g.id FROM workflow_phase_authority a JOIN grants g ON g.id = a.grant_id
             WHERE g.recipient = ?1 AND g.tree = 'task' AND (g.actions & ?2) != 0
               AND substr(?3, 1, length(g.branch)) = g.branch
             ORDER BY g.id",
            &[json!(self.req.principal), json!(APPROVE), json!(path)],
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
    pub(super) fn scoped_workflow_approval_grant(
        &self,
        id: &str,
        path: &str,
    ) -> Result<Grant, Failure> {
        let grant = self
            .live_grant(id)?
            .filter(|grant| {
                grant.recipient == self.req.principal
                    && grant.tree == "task"
                    && grant.actions & APPROVE != 0
                    && path.starts_with(&grant.branch)
            })
            .ok_or_else(Failure::forbidden)?;
        if !is_workflow_root(&grant)
            && self
                .query(
                    "SELECT 1 AS designated FROM workflow_phase_authority WHERE grant_id = ?1",
                    &[json!(id)],
                )?
                .is_empty()
        {
            return Err(Failure::forbidden());
        }
        Ok(grant)
    }

    pub(super) fn require_workflow_approval(&self, path: &str) -> Result<(), Failure> {
        if self.workflow_approval_grants(path)?.is_empty() {
            return Err(self.denied_node_mutation(path)?);
        }
        Ok(())
    }

    pub(super) fn reject_authorization_designated_grant(&self, grant: &str) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 AS used FROM workflow_task_authorization_authority WHERE grant_id = ?1",
                &[json!(grant)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "grant is already designated for task authorization",
            ));
        }
        Ok(())
    }

    pub(super) fn reject_coverage_designated_grant(&self, grant: &str) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 AS used FROM workflow_phase_coverage_authority WHERE grant_id = ?1",
                &[json!(grant)],
            )?
            .is_empty()
        {
            return Err(conflict("grant is already designated for phase coverage"));
        }
        Ok(())
    }

    pub(super) fn working_integration_authority_used(&self, grant: &str) -> Result<bool, Failure> {
        if self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_integration_authority'",
            &[],
        )?.is_empty() {
            return Ok(false);
        }
        Ok(!self
            .query(
                "SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = ?1",
                &[json!(grant)],
            )?
            .is_empty())
    }

    pub(super) fn designate_phase_authority(&self) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Designation {
            grant: String,
        }
        let Designation { grant } = self.parse()?;
        if !self.has_workflow_root()? {
            return Err(Failure::forbidden());
        }
        validate_id(&grant)?;
        let live = self.live_grant(&grant)?.ok_or_else(not_found)?;
        self.reject_authorization_designated_grant(&grant)?;
        self.reject_coverage_designated_grant(&grant)?;
        #[cfg(feature = "workflow-role-preview")]
        self.reject_working_task_approval_designated_grant(&grant)?;
        if self.working_integration_authority_used(&grant)? {
            return Err(conflict(
                "grant is already designated for a working integration role",
            ));
        }
        if live.tree != "task" || live.actions & APPROVE == 0 {
            return Err(Failure::bad_request(
                "a workflow designation requires a task approve grant",
            ));
        }
        self.query(
            "INSERT INTO workflow_phase_authority VALUES (?1, ?2, ?3)
             ON CONFLICT DO NOTHING",
            &[
                json!(grant),
                json!(self.req.principal),
                json!(self.now_micros),
            ],
        )?;
        Ok(json!({"grant":grant}))
    }

    pub(super) fn audit_phase(&self, id: &str, action: &str, detail: Value) -> Result<(), Failure> {
        self.query(
            "INSERT INTO workflow_phase_audit VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                json!(self.req.event_id),
                json!(id),
                json!(self.req.principal),
                json!(self.now_micros),
                json!(action),
                json!(detail.to_string()),
            ],
        )?;
        Ok(())
    }

    pub(super) fn create_workflow_phase(&self) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct CreatePhase {
            id: String,
            path: String,
        }
        let CreatePhase { id, path } = self.parse()?;
        self.create_workflow_phase_at(&id, &path)
    }

    pub(super) fn create_workflow_phase_at(&self, id: &str, path: &str) -> Result<Value, Failure> {
        validated(&Node {
            id: id.to_owned(),
            path: path.to_owned(),
            title: id.to_owned(),
        })?;
        if tree(path) != "task" || path == "/task/" {
            return Err(Failure::bad_request(
                "a phase requires a non-root task path",
            ));
        }
        self.require_workflow_approval(path)?;
        if !self.query(
            "SELECT 1 AS exists_already FROM workflow_phases WHERE id = ?1 OR path = ?2 LIMIT 1",
            &[json!(id), json!(path)],
        )?.is_empty() {
            return Err(conflict("phase ID or path already exists"));
        }
        let upper = format!("{}0", path.strip_suffix('/').ok_or_else(Failure::internal)?);
        if !self
            .query(
                "SELECT 1 AS reviewed FROM nodes n
             WHERE n.path >= ?1 AND n.path < ?2 AND n.task_open = 1
               AND EXISTS (SELECT 1 FROM workflow_transition_receipts r WHERE r.task_id = n.id)
             LIMIT 1",
                &[json!(path), json!(upper)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "phase cannot change a reviewed task's containing phases",
            ));
        }
        if !self
            .query(
                "SELECT 1 AS bound FROM workflow_integration_target_paths
             WHERE path >= ?1 AND path < ?2 LIMIT 1",
                &[json!(path), json!(upper)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "phase cannot change the containing phases of a task with a frozen target",
            ));
        }
        let row = self
            .query(
                "INSERT INTO workflow_phases (id, path) VALUES (?1, ?2)
                 ON CONFLICT DO NOTHING RETURNING id, path",
                &[json!(id), json!(path)],
            )?
            .pop()
            .ok_or_else(|| conflict("phase ID or path already exists"))?;
        self.query(
            "INSERT INTO workflow_phase_members (phase_id, task_id)
             SELECT ?1, id FROM nodes WHERE path >= ?2 AND path < ?3",
            &[json!(id), json!(path), json!(upper)],
        )?;
        self.query(
            "UPDATE nodes
             SET accepted_at = NULL, accepted_by = NULL, accepted_implicitly = 0
             WHERE task_open = 1 AND accepted_implicitly = 1
               AND id IN (SELECT task_id FROM workflow_phase_members WHERE phase_id = ?1)
               AND NOT EXISTS (
                   SELECT 1 FROM task_leases WHERE task_id = nodes.id AND expires_at > ?2
               )",
            &[json!(id), json!(self.req.now)],
        )?;
        self.audit_phase(id, "create", json!({"path":path}))?;
        Ok(row)
    }

    pub(super) fn accept_standalone_task(&self, id: &str) -> Result<(), Failure> {
        if !self.lifecycle_admission_findings(id)?.is_empty() {
            return Ok(());
        }
        let accepted = self.query(
            "UPDATE nodes
             SET accepted_at = ?2, accepted_by = ?3, accepted_implicitly = 1
             WHERE id = ?1 AND task_open = 1 AND accepted_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM workflow_phase_members WHERE task_id = ?1) RETURNING id",
            &[json!(id), json!(self.now_micros), json!(self.req.principal)],
        )?;
        if !accepted.is_empty() {
            self.pin_lifecycle_admission(id, None)?;
        }
        Ok(())
    }

    fn accept_task_node(&self, id: &str) -> Result<Value, Failure> {
        let rows = self.query(
            "UPDATE nodes SET accepted_at = ?2, accepted_by = ?3
             WHERE id = ?1 AND task_open = 1 AND accepted_at IS NULL RETURNING id",
            &[json!(id), json!(self.now_micros), json!(self.req.principal)],
        )?;
        if !rows.is_empty() {
            self.query(
                "INSERT INTO task_queue_dirty (task_id) VALUES (?1) ON CONFLICT DO NOTHING",
                &[json!(id)],
            )?;
        }
        self.query(
            "SELECT id, accepted_at, accepted_by FROM nodes WHERE id = ?1 AND accepted_at IS NOT NULL",
            &[json!(id)],
        )?
        .pop()
        .ok_or_else(|| conflict("task cannot be accepted"))
    }

    pub(super) fn accept_workflow_task(&self, id: &str) -> Result<Value, Failure> {
        self.accept_workflow_task_with(id, self.parse()?, true)
    }

    pub(super) fn accept_workflow_task_with(
        &self,
        id: &str,
        input: AcceptTask,
        enforce_admission: bool,
    ) -> Result<Value, Failure> {
        let AcceptTask {
            expected_policy,
            workflow_digest,
            enrollment_issuer,
            integration_target,
            owning_phase_id,
        } = input;
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" {
            return Err(not_found());
        }
        self.require_workflow_approval(&node.path)?;
        let (previous_policy, policy) = if enforce_admission {
            (
                self.lifecycle_pin(id)?,
                self.pin_lifecycle_admission(id, expected_policy.as_deref())?,
            )
        } else {
            (None, None)
        };
        if workflow_digest.is_none()
            && enrollment_issuer.is_none()
            && integration_target.is_none()
            && owning_phase_id.is_none()
            && (previous_policy != policy || expected_policy.is_some())
        {
            let mut accepted = self.accept_task_node(id)?;
            accepted["admitted_policy"] = json!(policy);
            if let Some(pin) = self.workflow_pin(id)? {
                accepted["workflow"] = pin;
            }
            return Ok(accepted);
        }
        if let Some(digest) = workflow_digest {
            if let Some(issuer) = enrollment_issuer.as_deref() {
                crate::authority::validate_principal(issuer)?;
                if self.key_revoked(issuer)? {
                    return Err(Failure::forbidden());
                }
            }
            #[cfg(not(feature = "workflow-role-preview"))]
            if integration_target.is_some() {
                return self.replay_archived_integration_acceptance(id, &digest);
            }
            #[cfg(feature = "workflow-role-preview")]
            if crate::workflow_registry::integration_preview_digest(&digest) {
                let target = integration_target.ok_or_else(|| {
                    Failure::bad_request("integration preview requires an integration target")
                })?;
                let mut accepted = self.accept_preview_integration(
                    id,
                    &digest,
                    enrollment_issuer.as_deref(),
                    target,
                    owning_phase_id.as_deref(),
                )?;
                if let Some(policy) = policy {
                    accepted["admitted_policy"] = json!(policy);
                }
                return Ok(accepted);
            }
            if integration_target.is_some() || owning_phase_id.is_some() {
                return Err(Failure::bad_request(
                    "integration target or owning phase requires the exact integration preview",
                ));
            }
            self.pin_new_workflow(id, &digest, enrollment_issuer.as_deref())?;
        } else if enrollment_issuer.is_some() {
            return Err(Failure::bad_request(
                "an enrollment issuer requires a workflow digest",
            ));
        }
        #[cfg(not(feature = "workflow-role-preview"))]
        if integration_target.is_some()
            || owning_phase_id.is_some()
            || (self
                .workflow_pin(id)?
                .is_some_and(|pin| crate::workflow_packages::parked_preview(&pin, "id"))
                && self.integration_target(id)?.is_some())
        {
            return Err(Failure::bad_request(
                "integration acceptance requires the exact digest and target",
            ));
        }
        #[cfg(feature = "workflow-role-preview")]
        if integration_target.is_some()
            || owning_phase_id.is_some()
            || self.workflow_pin(id)?.is_some_and(|pin| {
                pin["digest"]
                    .as_str()
                    .is_some_and(crate::workflow_registry::integration_preview_digest)
            })
        {
            return Err(Failure::bad_request(
                "integration acceptance requires the exact digest and target",
            ));
        }
        let mut accepted = self.accept_task_node(id)?;
        if let Some(policy) = policy {
            accepted["admitted_policy"] = json!(policy);
        }
        if let Some(pin) = self.workflow_pin(id)? {
            accepted["workflow"] = pin;
        }
        Ok(accepted)
    }

    pub(super) fn accept_workflow_phase(&self, id: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct AcceptPhase {
            tasks: Vec<String>,
        }
        let AcceptPhase { tasks } = self.parse()?;
        if tasks.len() > MAX_BATCH {
            return Err(Failure::bad_request(
                "phase acceptance accepts at most 100 tasks",
            ));
        }
        let phase = self.workflow_phase(id)?;
        self.require_workflow_approval(&phase.path)?;
        self.ensure_phase_not_retired(id)?;

        let changed = self.query(
            "UPDATE workflow_phases SET accepted_at = ?2, accepted_by = ?3
             WHERE id = ?1 AND accepted_at IS NULL RETURNING id",
            &[json!(id), json!(self.now_micros), json!(self.req.principal)],
        )?;
        if !changed.is_empty() {
            self.audit_phase(id, "accept", json!({"tasks":tasks}))?;
        }
        let mut accepted = Vec::with_capacity(tasks.len());
        for task in tasks {
            validate_id(&task)?;
            if self.query(
                "SELECT task_id FROM workflow_phase_members WHERE phase_id = ?1 AND task_id = ?2",
                &[json!(id), json!(task)],
            )?.is_empty() {
                return Err(conflict("acceptance batch includes a task outside this phase"));
            }
            let policy = self.pin_lifecycle_admission(&task, None)?;
            let mut admission = self.accept_task_node(&task)?;
            if let Some(policy) = policy {
                admission["admitted_policy"] = json!(policy);
            }
            accepted.push(admission);
        }
        let mut phase = self
            .query(
                "SELECT id, accepted_at, accepted_by FROM workflow_phases WHERE id = ?1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        phase["tasks"] = json!(accepted);
        Ok(phase)
    }

    pub(super) fn add_phase_prerequisite(&self, consumer: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Prerequisite {
            phase: String,
        }
        let Prerequisite { phase: producer } = self.parse()?;
        let edge = self.add_phase_prerequisite_edge(consumer, &producer)?;
        self.audit_phase(consumer, "prerequisite", json!({"producer":producer}))?;
        Ok(edge)
    }

    pub(super) fn add_phase_prerequisite_edge(
        &self,
        consumer: &str,
        producer: &str,
    ) -> Result<Value, Failure> {
        let consumer_phase = self.workflow_phase(consumer)?;
        self.require_workflow_approval(&consumer_phase.path)?;
        let producer_phase = self.require_readable_phase(producer)?;
        self.ensure_phase_not_retired(consumer)?;
        self.ensure_phase_not_retired(producer)?;
        if !self
            .query(
                "SELECT 1 AS reviewed FROM workflow_phase_members m
             JOIN nodes n ON n.id = m.task_id
             JOIN workflow_transition_receipts r ON r.task_id = n.id
             WHERE m.phase_id = ?1 AND n.task_open = 1 LIMIT 1",
                &[json!(consumer)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "phase prerequisites cannot change after member review",
            ));
        }
        if consumer_phase.path.starts_with(&producer_phase.path)
            || producer_phase.path.starts_with(&consumer_phase.path)
        {
            return Err(conflict(
                "phase prerequisite would form a containment cycle",
            ));
        }
        let cycle = self.query(
            &format!(
                "{WORKFLOW_REACHABLE}
                 SELECT r.id FROM reachable r WHERE (r.is_phase = 1 AND EXISTS (
                       SELECT 1 FROM workflow_phases
                       WHERE id = r.id AND substr(path, 1, length(?4)) = ?4
                   )) OR (r.is_phase = 0 AND EXISTS (
                       SELECT 1 FROM workflow_phase_members
                       WHERE phase_id = ?1 AND task_id = r.id
                   )) LIMIT 1",
            ),
            &[
                json!(consumer),
                json!(producer),
                json!(1),
                json!(consumer_phase.path),
            ],
        )?;
        if !cycle.is_empty() {
            return Err(conflict("phase prerequisite would form a cycle"));
        }
        if producer_phase.stage != Some(Stage::VerifiedIntegration)
            && !self
                .query(
                    "SELECT 1 AS in_progress FROM workflow_phase_members m
                 JOIN nodes n ON n.id = m.task_id
                 LEFT JOIN task_leases l ON l.task_id = n.id AND l.expires_at > ?2
                 WHERE m.phase_id = ?1 AND (n.task_open = 0 OR l.task_id IS NOT NULL) LIMIT 1",
                    &[json!(consumer), json!(self.req.now)],
                )?
                .is_empty()
        {
            return Err(conflict(
                "leased and completed work require integrated phase prerequisites",
            ));
        }
        let edge = self
            .query(
                "INSERT INTO workflow_phase_prerequisites (consumer_id, producer_id)
             VALUES (?1, ?2) ON CONFLICT DO NOTHING RETURNING consumer_id, producer_id",
                &[json!(consumer), json!(producer)],
            )?
            .pop()
            .ok_or_else(|| conflict("phase prerequisite already exists"))?;
        Ok(edge)
    }

    pub(super) fn require_readable_phase(&self, id: &str) -> Result<Phase, Failure> {
        let phase = self.workflow_phase(id)?;
        if !self.permitted("task", &phase.path, READ)? {
            return Err(not_found());
        }
        Ok(phase)
    }

    fn publish_phase_eligibility(&self, consumer: &str) -> Result<(), Failure> {
        self.query(
            "INSERT INTO task_queue_dirty (task_id)
             SELECT task_id FROM workflow_phase_members WHERE phase_id = ?1
             ON CONFLICT DO NOTHING",
            &[json!(consumer)],
        )?;
        Ok(())
    }

    pub(super) fn override_phase_prerequisite(
        &self,
        consumer: &str,
        producer: &str,
    ) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Override {
            revision: String,
            reason: String,
        }
        let Override { revision, reason } = self.parse()?;
        validate_revision(&revision)?;
        validate_evidence(&reason)?;
        let consumer_phase = self.workflow_phase(consumer)?;
        self.require_workflow_approval(&consumer_phase.path)?;
        let producer_phase = self.require_readable_phase(producer)?;
        self.ensure_phase_not_retired(consumer)?;
        self.ensure_phase_not_retired(producer)?;
        if producer_phase.stage != Some(Stage::ReviewApproved)
            || producer_phase.revision.as_deref() != Some(revision.as_str())
        {
            return Err(conflict(
                "producer does not have review approval for that revision",
            ));
        }
        let edge = self
            .query(
                "UPDATE workflow_phase_prerequisites SET override_revision = ?3
             WHERE consumer_id = ?1 AND producer_id = ?2
             RETURNING consumer_id, producer_id, override_revision",
                &[json!(consumer), json!(producer), json!(revision)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        self.audit_phase(
            consumer,
            "review_override",
            json!({
                "producer":producer, "revision":revision, "reason":reason,
            }),
        )?;
        self.publish_phase_eligibility(consumer)?;
        Ok(edge)
    }

    pub(super) fn record_phase_progress(&self, id: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Progress {
            expected_revision: Option<String>,
            revision: String,
            stage: Stage,
            evidence: String,
        }
        let Progress {
            expected_revision,
            revision,
            stage,
            evidence,
        } = self.parse()?;
        validate_revision(&revision)?;
        validate_evidence(&evidence)?;
        let phase = self.workflow_phase(id)?;
        self.require_workflow_approval(&phase.path)?;
        self.ensure_phase_not_retired(id)?;
        if phase.revision != expected_revision {
            return Err(conflict("phase revision changed"));
        }
        if stage == Stage::VerifiedIntegration {
            return Err(Failure::forbidden());
        }
        let revision_changed = phase.revision.as_deref() != Some(revision.as_str());
        if !revision_changed
            && (phase.stage == Some(Stage::VerifiedIntegration)
                || phase.stage == Some(Stage::ReviewApproved) && stage == Stage::Building)
        {
            return Err(conflict(
                "phase progress cannot go backwards on the same revision",
            ));
        }
        if revision_changed || stage == Stage::Suspended {
            if matches!(
                phase.stage,
                Some(Stage::ReviewApproved | Stage::VerifiedIntegration)
            ) {
                self.notify_stale_phase_claimants(id, &phase)?;
            }
            self.query(
                "UPDATE workflow_phase_prerequisites SET override_revision = NULL
                 WHERE producer_id = ?1 AND override_revision IS NOT NULL",
                &[json!(id)],
            )?;
        }
        let result = self.store_phase_progress(id, &revision, stage)?;
        self.audit_phase(
            id,
            "progress",
            json!({
                "previous_revision":expected_revision, "revision":revision,
                "stage":stage.name(), "evidence":evidence,
            }),
        )?;
        Ok(result)
    }

    fn store_phase_progress(
        &self,
        id: &str,
        revision: &str,
        stage: Stage,
    ) -> Result<Value, Failure> {
        self.query(
            "UPDATE workflow_phases SET revision = ?2, stage = ?3, merge_commit = NULL
             WHERE id = ?1 RETURNING id, revision, stage",
            &[json!(id), json!(revision), json!(stage.name())],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    fn notify_stale_phase_claimants(&self, producer: &str, phase: &Phase) -> Result<(), Failure> {
        let claimants = self.query(
            "SELECT DISTINCT lease.task_id, lease.token
             FROM workflow_phase_prerequisites edge
             JOIN workflow_phase_members member ON member.phase_id = edge.consumer_id
             JOIN task_leases lease ON lease.task_id = member.task_id
             WHERE edge.producer_id = ?1 AND (edge.override_revision = ?2 OR ?3 = 1)
               AND lease.expires_at > ?4",
            &[
                json!(producer),
                json!(phase.revision),
                json!(u8::from(phase.stage == Some(Stage::VerifiedIntegration))),
                json!(self.req.now),
            ],
        )?;
        for claimant in claimants {
            let token = claimant["token"].as_str().ok_or_else(Failure::internal)?;
            self.query(
                "INSERT INTO task_turn_updates
                 (task_id, owner, claim_id, turn_id, request_digest, comment, recorded_at, kind)
                 VALUES (?1, ?2, ?3, ?4, '',
                    'Phase prerequisite approval became stale. Revalidate the producer revision.',
                    ?5, 'comment')",
                &[
                    claimant["task_id"].clone(),
                    json!(self.req.principal),
                    json!(claim_id(token)),
                    json!(self.req.event_id),
                    json!(self.req.now),
                ],
            )?;
        }
        Ok(())
    }
}
