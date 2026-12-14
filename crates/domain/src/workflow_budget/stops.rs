use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::budget::{StopAction, stop};

use super::{Failure, Operation, conflict, digest_field, integer, label};

const MAX_STOPS: u64 = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    lease_event_id: String,
    generation: u64,
    turn: String,
    evidence: String,
    verified_progress: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cleanup {
    lease_event_id: String,
    generation: u64,
    resource: String,
    owner: String,
    evidence: String,
    reason: String,
}

impl Operation<'_> {
    pub(crate) fn record_budget_stop(&self, task: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let node = self.preview_read_node(task)?;
        let input: Stop = self.parse()?;
        crate::validate_id(&input.turn)?;
        digest_field(&input.evidence)?;
        let lease = self.budget_lease(task, &input.lease_event_id, input.generation)?;
        let root = self.load_node(&label(&lease, "root_id")?)?;
        let admin = self.permitted("task", &root.path, crate::authority::WRITE)?;
        if !admin {
            let role = label(&lease, "role")?;
            if lease["holder"] != self.req.principal
                || !self.dispatch_role_grant_live(
                    super::Stage::from_role(&role)?.dispatch(),
                    &node.path,
                    &label(&lease, "grant_id")?,
                )?
                || input.verified_progress.is_some()
            {
                return Err(Failure::forbidden());
            }
        }
        if let Some(progress) = &input.verified_progress {
            digest_field(progress)?;
        }
        let fingerprint = self.budget_fingerprint();
        if let Some(prior) = self.query(
            "SELECT event_id, action, fingerprint FROM workflow_budget_stop_receipts WHERE lease_event_id=?1 AND turn=?2",
            &[json!(input.lease_event_id), json!(input.turn)],
        )?.pop() {
            if prior["fingerprint"] != fingerprint {
                return Err(conflict("workflow budget Stop turn was already used"));
            }
            return Ok(stop_receipt(task, &input, &prior["action"], &prior["event_id"]));
        }
        if integer(&lease, "active_until")? <= self.now_micros as u64 {
            return Err(conflict(
                "workflow budget Stop belongs to an inactive lease",
            ));
        }
        let revision = integer(&lease, "work_revision")?;
        let role = label(&lease, "role")?;
        let claim_action = match super::Stage::from_role(&role)? {
            super::Stage::Build => crate::authority::CLAIM,
            super::Stage::Review | super::Stage::Integration => crate::authority::APPROVE,
        };
        if !self
            .live_grant(&label(&lease, "grant_id")?)?
            .is_some_and(|grant| {
                lease["holder"] == grant.recipient
                    && grant.tree == "task"
                    && node.path.starts_with(&grant.branch)
                    && grant.actions & claim_action != 0
            })
        {
            return Err(Failure::forbidden());
        }
        let current = self.query(
            "SELECT 1 FROM task_work_state work JOIN task_workflow_pins pin USING(task_id)
             JOIN nodes n ON n.id=work.task_id AND n.task_open=1
             JOIN workflow_working_role_leases lease ON lease.task_id=work.task_id
             WHERE work.task_id=?1 AND work.effective_revision=?2 AND work.pending_revision IS NULL
               AND lease.event_id=?3 AND lease.digest=pin.digest
               AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases newer
                  WHERE newer.task_id=lease.task_id AND newer.role=lease.role AND newer.generation>lease.generation)",
            &[json!(task),json!(revision),json!(input.lease_event_id)],
        )?;
        if current.is_empty() {
            return Err(conflict(
                "workflow budget Stop belongs to a retired generation",
            ));
        }
        let history = self.query(
            "SELECT report.action, report.progress FROM workflow_budget_stop_receipts report
             JOIN workflow_working_role_leases lease ON lease.event_id=report.lease_event_id
             WHERE lease.task_id=?1 AND lease.work_revision=?2 AND lease.role=?3 ORDER BY report.sequence DESC LIMIT 65",
            &[json!(task),json!(revision),json!(role)],
        )?;
        let stalled = !self
            .query(
                "SELECT 1 FROM workflow_budget_stalls WHERE task_id=?1 AND work_revision=?2 AND role=?3",
                &[json!(task), json!(revision), json!(role)],
            )?
            .is_empty();
        if history.len() >= MAX_STOPS as usize {
            return Err(Failure::new(
                413,
                "workflow budget Stop evidence limit reached",
            ));
        }
        let progress = input
            .verified_progress
            .as_ref()
            .filter(|value| !history.iter().any(|row| row["progress"] == **value));
        let had_diagnostic = history
            .first()
            .is_some_and(|prior| prior["action"] == "diagnose");
        let action = if stalled || history.len() + 1 == MAX_STOPS as usize {
            StopAction::Suspend
        } else {
            stop(had_diagnostic, progress.is_some())
        };
        let action_name = match action {
            StopAction::Continue => "continue",
            StopAction::Diagnose => "diagnose",
            StopAction::Suspend => "suspend",
        };
        self.query("INSERT INTO workflow_budget_stop_receipts
             (lease_event_id,turn,evidence,progress,action,event_id,fingerprint) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            &[json!(input.lease_event_id),json!(input.turn),json!(input.evidence),json!(progress),
              json!(action_name),json!(self.req.event_id),json!(fingerprint)])?;
        if action == StopAction::Suspend && !stalled {
            self.query(
                "INSERT INTO workflow_budget_stalls VALUES (?1,?2,?3,?4,?5,?6)",
                &[
                    json!(task),
                    json!(revision),
                    json!(role),
                    json!(input.lease_event_id),
                    json!(self.req.event_id),
                    json!(self.now_micros),
                ],
            )?;
        }
        Ok(stop_receipt(
            task,
            &input,
            &json!(action_name),
            &json!(self.req.event_id),
        ))
    }

    pub(crate) fn record_budget_retention(&self, task: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.preview_read_node(task)?;
        let input: Cleanup = self.parse()?;
        crate::validate_id(&input.resource)?;
        crate::validate_id(&input.owner)?;
        digest_field(&input.evidence)?;
        let lease = self.budget_lease(task, &input.lease_event_id, input.generation)?;
        let root = self.load_node(&label(&lease, "root_id")?)?;
        self.budget_steward(&root.path)?;
        if input.reason.trim().is_empty()
            || input.reason.len() > 256
            || input.reason.chars().any(char::is_control)
        {
            return Err(Failure::bad_request(
                "invalid workflow retained resource reason",
            ));
        }
        if self
            .query(
                "SELECT 1 FROM workflow_budget_stalls WHERE lease_event_id=?1",
                &[json!(input.lease_event_id)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "workflow budget retention requires a suspended attempt",
            ));
        }
        self.query(
            "INSERT INTO workflow_budget_cleanup VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
            &[
                json!(input.lease_event_id),
                json!(input.resource),
                json!(input.owner),
                json!(input.evidence),
                json!(input.reason),
                json!(self.req.event_id),
            ],
        )?;
        let receipt = self.query("SELECT resource,owner,evidence,reason,event_id FROM workflow_budget_cleanup WHERE lease_event_id=?1 AND resource=?2",
            &[json!(input.lease_event_id),json!(input.resource)])?.pop().ok_or_else(Failure::internal)?;
        if receipt["owner"] != input.owner
            || receipt["evidence"] != input.evidence
            || receipt["reason"] != input.reason
        {
            return Err(conflict(
                "workflow budget retained resource was already recorded",
            ));
        }
        Ok(receipt)
    }

    pub(crate) fn read_budget_stops(&self, task: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.preview_read_node(task)?;
        let stops = self.query("SELECT report.lease_event_id, report.turn, report.evidence, report.progress, report.action, report.event_id
             FROM workflow_budget_stop_receipts report JOIN workflow_working_role_leases lease ON lease.event_id=report.lease_event_id
             WHERE lease.task_id=?1 ORDER BY report.sequence DESC LIMIT 64", &[json!(task)])?;
        let stalls = self.query("SELECT work_revision,role,lease_event_id,stop_event_id,recorded_at FROM workflow_budget_stalls
             WHERE task_id=?1 ORDER BY work_revision DESC LIMIT 64", &[json!(task)])?;
        let retained = self.query("SELECT proof.lease_event_id,proof.resource,proof.owner,proof.evidence,proof.reason,proof.event_id
             FROM workflow_budget_cleanup proof JOIN workflow_budget_stalls stall USING(lease_event_id)
             WHERE stall.task_id=?1 ORDER BY proof.lease_event_id,proof.resource LIMIT 64", &[json!(task)])?;
        Ok(json!({"stops":stops,"stalls":stalls,"retained":retained}))
    }
}

fn stop_receipt(task: &str, input: &Stop, action: &Value, event: &Value) -> Value {
    json!({"task_id":task,"generation":input.generation,"lease_event_id":input.lease_event_id,"turn":input.turn,
           "evidence":input.evidence,"action":action,"event_id":event})
}
