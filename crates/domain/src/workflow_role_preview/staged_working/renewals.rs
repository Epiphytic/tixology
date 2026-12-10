use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Failure, Operation, workflow_events::digest_json};

use super::{BUILDER, MICROS_PER_SECOND, NS, conflict, key_conflict, stale};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Renewal {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    role: String,
    grant_id: String,
    lease_generation: i64,
    lease_event_id: String,
    expected_expires_at: i64,
    lease_seconds: i64,
    idempotency_key: String,
}

const RECEIPT: &str = "renewal.event_id, renewal.generation, renewal.expires_at,
    renewal.recorded_at, renewal.role, lease.event_id AS lease_event";

impl Operation<'_> {
    pub(crate) fn renew_working_role_lease(&self, id: &str) -> Result<Value, Failure> {
        let node = self.preview_read_node(id)?;
        let input: Renewal = self.parse()?;
        let state = match input.role.strip_prefix(NS) {
            Some("builder") => "in-progress",
            Some("ontology-reviewer") => "ontology-in-review",
            Some("technical-reviewer") => "technical-in-review",
            _ => return Err(Failure::bad_request("unsupported working role renewal")),
        };
        if input.expected_state != format!("{NS}{state}")
            || input.lease_generation < 1
            || input.expected_expires_at < 1
            || !(1..=300).contains(&input.lease_seconds)
        {
            return Err(Failure::bad_request("invalid working role renewal witness"));
        }
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant = if input.role == BUILDER {
            self.enrollment_grant(&binding, &node, &input.grant_id)?
        } else {
            self.scoped_preview_review_grants(
                &node.path,
                state == "technical-in-review",
                Some(&input.grant_id),
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?
        };
        let fingerprint = digest_json(
            b"tixology-working-role-renewal-v1\0",
            &json!(self.body_fingerprint()),
        );
        let key = [
            json!(id),
            json!(self.req.principal),
            json!(input.idempotency_key),
        ];
        if let Some(mut prior) = self.query(&format!(
            "SELECT {RECEIPT}, renewal.request_digest, lease.grant_id, lease.work_revision
             FROM workflow_working_role_renewals renewal JOIN workflow_working_role_leases lease
               ON lease.task_id = renewal.task_id AND lease.role = renewal.role AND lease.generation = renewal.generation
             WHERE renewal.task_id = ?1 AND renewal.actor = ?2 AND renewal.request_id = ?3"
        ), &key)?.pop() {
            if prior["request_digest"] != fingerprint || prior["grant_id"] != grant.id
                || prior["work_revision"] != binding.revision { return Err(key_conflict()); }
            let receipt = prior.as_object_mut().ok_or_else(Failure::internal)?;
            receipt.remove("request_digest");
            receipt.remove("grant_id");
            receipt.remove("work_revision");
            return Ok(prior);
        }
        if !self.query(
            "SELECT request_id FROM workflow_working_request_keys WHERE task_id = ?1 AND actor = ?2 AND request_id = ?3
             UNION ALL SELECT idempotency_key FROM workflow_transition_receipts
               WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3", &key,
        )?.is_empty() { return Err(key_conflict()); }
        let active = self.query(
            "SELECT lease.effective_expires_at FROM workflow_working_effective_leases lease
             JOIN task_workflow_pins pin ON pin.task_id = lease.task_id AND pin.digest = lease.digest
             JOIN task_work_state work ON work.task_id = lease.task_id AND work.effective_revision = lease.work_revision
             JOIN workflow_working_role_events latest ON latest.task_id = lease.task_id
                AND latest.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = lease.task_id)
             WHERE lease.task_id = ?1 AND lease.role = ?2 AND lease.generation = ?3
               AND lease.event_id = ?4 AND lease.holder = ?5 AND lease.grant_id = ?6
               AND lease.work_revision = ?7 AND pin.state = ?8 AND lease.effective_expires_at = ?9
               AND lease.recorded_at <= ?10 AND latest.recorded_at <= ?10 AND ?10 < lease.effective_expires_at
               AND work.pending_revision IS NULL AND latest.lease_role = lease.role AND latest.lease_generation = lease.generation",
            &[json!(id), json!(input.role), json!(input.lease_generation), json!(input.lease_event_id),
              json!(self.req.principal), json!(grant.id), json!(binding.revision), json!(input.expected_state),
              json!(input.expected_expires_at), json!(self.now_micros)],
        )?.pop().ok_or_else(stale)?;
        if !self.workflow_phase_ready(id)? {
            return Err(stale());
        }
        let deadline = self
            .now_micros
            .checked_add(input.lease_seconds * MICROS_PER_SECOND)
            .ok_or_else(Failure::internal)?;
        let previous = active["effective_expires_at"]
            .as_i64()
            .ok_or_else(Failure::internal)?;
        if deadline <= previous
            || grant
                .expires_at
                .is_some_and(|limit| (deadline - 1) / MICROS_PER_SECOND >= limit)
        {
            return Err(conflict(
                "working role renewal does not extend the live lease within its grant",
            ));
        }
        self.query(
            "INSERT INTO workflow_working_role_renewals
             (task_id, role, generation, event_id, actor, request_id, request_digest, recorded_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            &[json!(id), json!(input.role), json!(input.lease_generation), json!(self.req.event_id),
              json!(self.req.principal), json!(input.idempotency_key), json!(fingerprint), json!(self.now_micros), json!(deadline)],
        )?;
        self.query(
            &format!(
                "SELECT {RECEIPT} FROM workflow_working_role_renewals renewal
             JOIN workflow_working_role_leases lease ON lease.task_id = renewal.task_id
                AND lease.role = renewal.role AND lease.generation = renewal.generation
             WHERE renewal.event_id = ?1"
            ),
            &[json!(self.req.event_id)],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }
}
