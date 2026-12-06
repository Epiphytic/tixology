use std::fmt::Write;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts, Package};

use crate::{
    Failure, Operation,
    authority::{CLAIM, Grant, READ, SUGGEST},
    forest::{not_found, tree},
    phase_acceptance::accepted_phase_gate,
    validate_id,
};

const PHASE_PACKAGE: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
const PHASE_INTAKE: &str = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
const SUGGESTION_PACKAGE: &str = "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36";
const SUGGESTION_INTAKE: &str =
    "https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition";
const SNAPSHOT_LIMIT: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedStep {
    idempotency_key: String,
    workflow_digest: String,
    transition: String,
    expected_state: String,
    expected_revision: i64,
    proposal_id: Option<String>,
}

#[derive(Deserialize)]
struct Intake {
    accepted_by: String,
    assignee: Option<String>,
}

const PUBLIC_RECEIPT: &str = "task_id, transition, digest AS workflow_digest,
    from_state, to_state, actor, event_id, work_revision, recorded_at";

fn digest_json(domain: &[u8], value: &Value) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(value.to_string().as_bytes());
    let mut result = String::with_capacity(64);
    for byte in hash.finalize() {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

#[derive(Clone, Copy)]
pub(super) enum IntakeAdapter {
    Phase,
    Suggestion,
}

pub(super) fn workflow_adapter(digest: &str, transition: &str) -> Option<IntakeAdapter> {
    match (digest, transition) {
        (PHASE_PACKAGE, PHASE_INTAKE) => Some(IntakeAdapter::Phase),
        (SUGGESTION_PACKAGE, SUGGESTION_INTAKE) => Some(IntakeAdapter::Suggestion),
        _ => None,
    }
}

impl Operation<'_> {
    pub(super) fn workflow_receipts(&self, id: &str) -> Result<Vec<Value>, Failure> {
        self.query(
            &format!(
                "SELECT {PUBLIC_RECEIPT} FROM workflow_transition_receipts
                      WHERE task_id = ?1 ORDER BY recorded_at, transition"
            ),
            &[json!(id)],
        )
    }

    pub(super) fn apply_workflow_event(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let grants = self.workflow_approval_grants(&node.path)?;
        if grants.is_empty() {
            return Err(Failure::forbidden());
        }

        let step: SignedStep = self.parse()?;
        validate_id(&step.idempotency_key)?;
        let adapter = workflow_adapter(&step.workflow_digest, &step.transition)
            .ok_or_else(|| Failure::new(409, "workflow transition has no installed adapter"))?;
        match (adapter, &step.proposal_id) {
            (IntakeAdapter::Phase, None) => {}
            (IntakeAdapter::Suggestion, Some(_)) => {}
            (IntakeAdapter::Phase, Some(_)) => {
                return Err(Failure::bad_request(
                    "phase review does not accept a proposal ID",
                ));
            }
            (IntakeAdapter::Suggestion, None) => {
                return Err(Failure::bad_request(
                    "suggestion review requires a proposal ID",
                ));
            }
        }
        let mut fingerprint_fields = vec![
            json!(id),
            json!(self.req.principal),
            json!(step.workflow_digest),
            json!(step.transition),
            json!(step.expected_state),
            json!(step.expected_revision),
        ];
        if let Some(proposal_id) = &step.proposal_id {
            fingerprint_fields.push(json!(proposal_id));
        }
        let fingerprint = digest_json(
            b"tixology-workflow-request-v1\0",
            &json!(fingerprint_fields),
        );
        if let Some(previous) = self
            .query(
                &format!(
                    "SELECT {PUBLIC_RECEIPT}, request_digest FROM workflow_transition_receipts
                 WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3"
                ),
                &[
                    json!(id),
                    json!(self.req.principal),
                    json!(step.idempotency_key),
                ],
            )?
            .pop()
        {
            if previous["request_digest"] != fingerprint {
                return Err(Failure::new(
                    409,
                    "workflow operation key was used for different input",
                ));
            }
            let mut receipt = previous;
            receipt
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("request_digest");
            return Ok(receipt);
        }

        let pin = self
            .workflow_pin(id)?
            .ok_or_else(|| Failure::new(409, "task has no workflow pin"))?;
        if pin["digest"] != step.workflow_digest || pin["state"] != step.expected_state {
            return Err(Failure::new(409, "workflow state or digest is stale"));
        }
        let intake = self.load_workflow_intake(id)?;
        let work = self.work_state(id)?;
        let revision = work
            .as_ref()
            .map_or(node.version, |work| work.effective_revision);
        if revision != step.expected_revision
            || work.is_some_and(|work| work.pending_revision.is_some())
        {
            return Err(Failure::new(
                409,
                "workflow work revision is stale or pending",
            ));
        }
        let proposal = step
            .proposal_id
            .as_deref()
            .map(|id_ref| self.approved_suggestion(id_ref, id, revision))
            .transpose()?;
        let excluded = match &proposal {
            Some(proof) => proof["proposer"].as_str(),
            None => Some(intake.accepted_by.as_str()),
        };
        let (grant, lineage) = self
            .independent_intake_grant(&intake, &node.path, grants, excluded, proposal.is_some())?
            .ok_or_else(Failure::forbidden)?;
        let gates = self.workflow_phase_evidence(id)?;
        let evidence = match proposal {
            Some(proposal) => json!({"kind":"tixReview", "proposal":proposal, "gates":gates}),
            None => gates,
        };
        let evidence_domain: &[u8] = match adapter {
            IntakeAdapter::Phase => b"tixology-workflow-phase-evidence-v1\0",
            IntakeAdapter::Suggestion => b"tixology-workflow-suggestion-evidence-v1\0",
        };
        let evidence_digest = digest_json(evidence_domain, &evidence);
        let package = self.pinned_workflow_package(&step.workflow_digest)?;
        let next = self.evaluate_intake(&package, &step, adapter)?;

        self.ensure_work_revision(&node)?;
        let moved = self.query(
            "UPDATE task_workflow_pins SET state = ?4
             WHERE task_id = ?1 AND digest = ?2 AND state = ?3 RETURNING state",
            &[
                json!(id),
                json!(step.workflow_digest),
                json!(step.expected_state),
                json!(next),
            ],
        )?;
        if moved.is_empty() {
            return Err(Failure::new(409, "workflow state or digest is stale"));
        }
        self.query(
            &format!("INSERT INTO workflow_transition_receipts
                (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,request_digest,
                 work_revision,acceptance_actor,builder,authority_grant,authority_lineage,evidence,evidence_digest,recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
             RETURNING {PUBLIC_RECEIPT}"),
            &[
                json!(id), json!(step.transition), json!(step.workflow_digest), json!(step.expected_state),
                json!(next), json!(self.req.principal), json!(self.req.event_id), json!(step.idempotency_key),
                json!(fingerprint), json!(revision), json!(intake.accepted_by), json!(intake.assignee),
                json!(grant), json!(lineage.to_string()), json!(evidence.to_string()),
                json!(evidence_digest), json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)
    }

    fn load_workflow_intake(&self, id: &str) -> Result<Intake, Failure> {
        let row = self
            .query(
                "SELECT n.accepted_by, task.assignee
             FROM nodes n LEFT JOIN task_state task ON task.task_id = n.id
             WHERE n.id = ?1 AND n.task_open = 1 AND n.accepted_by IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM task_leases l WHERE l.task_id = n.id)
               AND NOT EXISTS (SELECT 1 FROM task_claim_acquisitions a WHERE a.task_id = n.id)",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(|| Failure::new(409, "workflow intake requires an unclaimed open task"))?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    fn independent_intake_grant(
        &self,
        intake: &Intake,
        path: &str,
        grants: Vec<Grant>,
        excluded: Option<&str>,
        exclude_from_lineage: bool,
    ) -> Result<Option<(String, Value)>, Failure> {
        if excluded == Some(&self.req.principal)
            || intake.assignee.as_deref() == Some(&self.req.principal)
        {
            return Ok(None);
        }
        if let Some(builder) = intake.assignee.as_deref()
            && self.reviewer_conferred_action(builder, path, CLAIM)?
        {
            return Ok(None);
        }
        for grant in grants {
            let lineage = self.claim_lineage(&grant.id)?;
            let entries = lineage.as_array().ok_or_else(Failure::internal)?;
            if entries.iter().any(|entry| {
                let includes = |principal: &str| {
                    entry["recipient"] == principal
                        || (!entry["parent_id"].is_null() && entry["issuer"] == principal)
                };
                intake.assignee.as_deref().is_some_and(includes)
                    || (exclude_from_lineage && excluded.is_some_and(includes))
            }) {
                continue;
            }
            return Ok(Some((grant.id, lineage)));
        }
        Ok(None)
    }

    fn reviewer_conferred_action(
        &self,
        subject: &str,
        path: &str,
        action: u8,
    ) -> Result<bool, Failure> {
        let candidates = self.query(
            "SELECT id FROM grants
             WHERE recipient = ?1 AND tree = 'task' AND (actions & ?2) != 0
               AND substr(?3, 1, length(branch)) = branch",
            &[json!(subject), json!(action), json!(path)],
        )?;
        for candidate in candidates {
            let id = candidate["id"].as_str().ok_or_else(Failure::internal)?;
            // An approved proposal keeps its historical provenance after revocation.
            // For a future builder claim only live authority can affect the intake.
            if action == CLAIM && self.live_grant(id)?.is_none() {
                continue;
            }
            let lineage = self.claim_lineage(id)?;
            if lineage
                .as_array()
                .ok_or_else(Failure::internal)?
                .iter()
                .any(|entry| {
                    entry["recipient"] == self.req.principal
                        || (!entry["parent_id"].is_null() && entry["issuer"] == self.req.principal)
                })
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn intake_blocker(
        &self,
        id: &str,
        path: &str,
        adapter: IntakeAdapter,
    ) -> Result<Option<&'static str>, Failure> {
        let grants = self.workflow_approval_grants(path)?;
        if grants.is_empty() {
            return Ok(Some("permission_denied"));
        }
        let intake = match self.load_workflow_intake(id) {
            Ok(intake) => intake,
            Err(failure) if failure.status == 409 => return Ok(Some("not_eligible")),
            Err(failure) => return Err(failure),
        };
        let excluded = match adapter {
            IntakeAdapter::Phase => Some(intake.accepted_by.as_str()),
            IntakeAdapter::Suggestion => None,
        };
        if self
            .independent_intake_grant(&intake, path, grants, excluded, false)?
            .is_none()
        {
            return Ok(Some("not_independent"));
        }
        if self
            .work_state(id)?
            .is_some_and(|state| state.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        match self.workflow_phase_evidence(id) {
            Ok(_) => Ok(match adapter {
                IntakeAdapter::Phase => None,
                IntakeAdapter::Suggestion => Some("proposal_evidence_required"),
            }),
            Err(failure) if failure.status == 409 => Ok(Some("prerequisite_blocked")),
            Err(failure) if failure.status == 413 => Ok(Some("evidence_too_large")),
            Err(failure) => Err(failure),
        }
    }

    fn approved_suggestion(
        &self,
        proposal_id: &str,
        task: &str,
        revision: i64,
    ) -> Result<Value, Failure> {
        let proposal = self.inspect_proposal(proposal_id)?;
        if proposal["reviewer"] != self.req.principal || proposal["proposer"] == self.req.principal
        {
            return Err(Failure::forbidden());
        }
        if proposal["outcome"] != "approved"
            || proposal["change"]["kind"] != "follow_up"
            || proposal["change"]["id"] != task
            || proposal["resulting_revisions"] != json!([{"id":task,"version":revision}])
        {
            return Err(Failure::new(
                409,
                "proposal does not approve this task revision",
            ));
        }
        let proposer = proposal["proposer"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let parent_id = proposal["change"]["parent_id"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let parent = self.load_node(parent_id)?;
        if self.reviewer_conferred_action(proposer, &parent.path, SUGGEST)? {
            return Err(Failure::forbidden());
        }
        Ok(json!({
            "id":proposal["id"],
            "reviewed_at":proposal["reviewed_at"],
            "proposer":proposal["proposer"],
            "reviewer":proposal["reviewer"],
            "revision":revision,
        }))
    }

    fn evaluate_intake<'a>(
        &self,
        package: &'a Package,
        step: &SignedStep,
        adapter: IntakeAdapter,
    ) -> Result<&'a str, Failure> {
        let (operation, evidence) = match adapter {
            IntakeAdapter::Phase => (
                AdapterOperation::ReviewPhaseDependencies,
                Evidence::PhaseReview,
            ),
            IntakeAdapter::Suggestion => (AdapterOperation::ReviewTix, Evidence::TixReview),
        };
        let (role, event, _) = package
            .steps_at(&step.expected_state)
            .find(|(_, _, rule)| {
                rule.id() == step.transition && rule.operation() == Some(operation)
            })
            .ok_or_else(|| Failure::new(409, "workflow transition is unavailable in this state"))?;
        let facts = Facts {
            phase_ready: true,
            current_revision: true,
            independent_reviewer: true,
        };
        let transition = package
            .evaluate(
                &step.expected_state,
                role,
                event,
                EventKind::Signed,
                facts,
                &[evidence].into_iter().collect(),
            )
            .map_err(|_| Failure::new(409, "workflow intake guard did not match"))?;
        if transition.id() != step.transition {
            return Err(Failure::new(
                409,
                "requested workflow transition was not selected",
            ));
        }
        Ok(transition.next_state())
    }

    fn workflow_phase_ready(&self, id: &str) -> Result<bool, Failure> {
        let eligible = self.query(
            concat!("SELECT n.id FROM nodes n WHERE n.id = ?1 AND ",
                accepted_phase_gate!(),
                " AND NOT EXISTS (
                    SELECT 1 FROM edges e LEFT JOIN task_state dependency ON dependency.task_id = e.to_id
                    WHERE e.from_id = n.id AND e.kind = 'depends_on' AND dependency.completed_at IS NULL
                 )"),
            &[json!(id)],
        )?;
        Ok(!eligible.is_empty())
    }

    fn workflow_phase_evidence(&self, id: &str) -> Result<Value, Failure> {
        if !self.workflow_phase_ready(id)? {
            return Err(Failure::new(
                409,
                "workflow phase or task prerequisite is blocked",
            ));
        }
        let tasks = self.query(
            "SELECT n.id, n.version, d.completed_at FROM edges e
             JOIN nodes n ON n.id = e.to_id JOIN task_state d ON d.task_id = n.id
             WHERE e.from_id = ?1 AND e.kind = 'depends_on' ORDER BY n.id LIMIT ?2",
            &[json!(id), json!(SNAPSHOT_LIMIT + 1)],
        )?;
        let phases = self.query(
            "SELECT e.consumer_id, e.producer_id, e.override_revision, p.revision, p.stage, p.merge_commit
             FROM workflow_phase_members m JOIN workflow_phase_prerequisites e ON e.consumer_id = m.phase_id
             JOIN workflow_phases p ON p.id = e.producer_id
             WHERE m.task_id = ?1 ORDER BY e.consumer_id, e.producer_id LIMIT ?2",
            &[json!(id), json!(SNAPSHOT_LIMIT+1)],
        )?;
        if tasks.len() + phases.len() > SNAPSHOT_LIMIT {
            return Err(Failure::new(
                413,
                "workflow dependency evidence exceeds the snapshot limit",
            ));
        }
        Ok(json!({"kind": "phaseReview", "tasks": tasks, "phases": phases}))
    }
}
