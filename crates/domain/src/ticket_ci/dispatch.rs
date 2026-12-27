use std::collections::{BTreeMap, BTreeSet};

use bech32::{Bech32, primitives::decode::CheckedHrpstring};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_identity::managed_authority::{Permission, Request, SignedRequest};

use super::{RunState, Transition, canonical_json, conflict, digest, document, hex, identifier};
use crate::{Failure, Operation, Value, json};

const MAX_ATTEMPTS: i64 = 3;
const PROJECT_CAPACITY: i64 = 32;
const LEASE_MS: i64 = 15 * 60 * 1000;
const LISTENER_FRESHNESS_MS: i64 = 60_000;
const MAX_RETENTION: i64 = 365 * 24 * 60 * 60;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    id: String,
    npub: String,
    principal: String,
    issuer_npub: String,
    issuer_principal: String,
    audience: String,
    generation: i64,
    capacity: i64,
    lease_seconds: i64,
    archive_retention_seconds: i64,
    bindings: Vec<Binding>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    project: String,
    policy_sha256: String,
    check: String,
    platform: String,
    image: String,
}

// Field order is part of the CI-06 signing format.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Assignment {
    listener: String,
    actor: String,
    audience: String,
    generation: i64,
    sequence: i64,
    run: String,
    binding: Binding,
    request_sha256: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    listener: String,
    generation: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    assignment: Assignment,
    issuer: SignedRequest,
    listener: SignedRequest,
}

fn token(id: &str) -> bool {
    id.len() <= 64 && identifier(id) && !id.contains('/')
}

fn npub_principal(value: &str) -> Option<String> {
    if value.len() != 63
        || !value.starts_with("npub1")
        || value.bytes().any(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    let decoded = CheckedHrpstring::new::<Bech32>(value).ok()?;
    Some(
        decoded
            .byte_iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    run_id: String,
    state: RunState,
    generation: i64,
}

impl Assignment {
    fn verify(&self, signed: &SignedRequest, principal: &str) -> Result<(), Failure> {
        let mut hash = Sha256::new();
        hash.update(b"tixology/agentd/ci-assignment/v1\0");
        hash.update(serde_json::to_vec(self).map_err(|_| Failure::internal())?);
        let request = Request {
            actor: principal.to_owned(),
            permission: Permission::Execute,
            grant_digest: Sha256::digest(self.binding.project.as_bytes()).into(),
            envelope_digest: hash.finalize().into(),
        };
        if signed.request != request || signed.verify().is_err() {
            return Err(Failure::forbidden());
        }
        Ok(())
    }
}

const LATEST_RUN: &str = "
LEFT JOIN ticket_ci_runs r ON r.sequence=(
    SELECT sequence FROM ticket_ci_runs WHERE request_id=d.request_id AND check_id=d.check_id
    ORDER BY attempt DESC LIMIT 1
)
LEFT JOIN ticket_ci_run_transitions s ON s.run_id=r.run_id
    AND s.step=(SELECT max(step) FROM ticket_ci_run_transitions WHERE run_id=r.run_id)
LEFT JOIN ticket_ci_assignments a ON a.run_id=r.run_id
LEFT JOIN ticket_ci_receipts receipt ON receipt.run_id=a.run_id AND receipt.verified_outcome IS NOT NULL";

impl Operation<'_> {
    pub(super) fn enqueue_ci_checks(&self, request: &str, plan: &Value) -> Result<(), Failure> {
        self.query(
            "INSERT INTO ticket_ci_dispatch(request_id,ordinal,check_id,operation_id,required)
             SELECT r.request_id,c.key,json_extract(c.value,'$.check_id'),r.request_id || '.' || c.key,
                 NOT EXISTS (SELECT 1 FROM json_each(?2,'$.optional_checks') o
                     WHERE o.value=json_extract(c.value,'$.check_id'))
             FROM ticket_ci_requests r, json_each(r.document,'$.checks') c WHERE r.request_id=?1",
            &[json!(request), json!(plan.to_string())],
        )?;
        Ok(())
    }

    pub(crate) fn pending_ci_assignment_for_listener(
        &self,
        listener_pk: &str,
        route: &str,
    ) -> Result<Value, Failure> {
        let canonical_pk = if listener_pk.starts_with("npub1") {
            npub_principal(listener_pk)
                .ok_or_else(|| Failure::bad_request("invalid listener principal"))?
        } else if hex(listener_pk, 64) {
            listener_pk.to_owned()
        } else {
            return Err(Failure::bad_request("invalid listener principal"));
        };
        let row = self
            .query(
                "SELECT document,generation FROM ticket_ci_listeners
                 WHERE principal=?1 ORDER BY generation DESC LIMIT 1",
                &[json!(canonical_pk)],
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        let listener: Enrollment =
            serde_json::from_value(document(&row)?).map_err(|_| Failure::internal())?;
        // Restrict strictly to the listener itself, its enrolled issuer, or the operator.
        if self.req.principal != listener.principal
            && self.req.principal != listener.issuer_principal
            && self.req.principal != self.req.operator
        {
            return Err(Failure::forbidden());
        }
        let mut run_filter: Option<&str> = None;
        if let Some((_, query)) = route.split_once('?') {
            for item in query.split('&') {
                let (key, value) = item
                    .split_once('=')
                    .ok_or_else(|| Failure::bad_request("invalid pending assignment query"))?;
                if key == "run" && run_filter.is_none() && hex(value, 64) {
                    run_filter = Some(value);
                } else {
                    return Err(Failure::bad_request("invalid pending assignment query"));
                }
            }
        }
        let now_ms = self.now_micros / 1000;
        let Some((candidate, assignment)) = self.next_ci_assignment(&listener, now_ms)? else {
            return Ok(json!({ "assignment": null }));
        };
        if let Some(expected_run) = run_filter
            && assignment.run != expected_run
        {
            return Ok(json!({ "assignment": null }));
        }
        Ok(json!({
            "assignment": assignment,
            "check_kind": candidate["check_kind"],
        }))
    }

    pub(crate) fn ci_dispatch_action(&self, action: &str) -> Result<Value, Failure> {
        match action {
            "listeners" => self.enroll_ci_listener(),
            "ready" => self.ready_ci_listener(),
            "claim" => self.claim_ci_listener(),
            "update" => self.update_ci_listener(),
            _ => Err(Failure::internal()),
        }
    }

    fn enroll_ci_listener(&self) -> Result<Value, Failure> {
        self.require_ci_supervisor()?;
        let input: Enrollment = self.parse()?;
        if !token(&input.id)
            || !token(&input.audience)
            || npub_principal(&input.npub).as_deref() != Some(input.principal.as_str())
            || npub_principal(&input.issuer_npub).as_deref()
                != Some(input.issuer_principal.as_str())
            || input.npub == input.issuer_npub
            || !hex(&input.principal, 64)
            || !hex(&input.issuer_principal, 64)
            || input.principal == input.issuer_principal
            || !(1..=i64::from(i32::MAX)).contains(&input.generation)
            || !(1..=PROJECT_CAPACITY).contains(&input.capacity)
            || !(1..=LEASE_MS / 1000).contains(&input.lease_seconds)
            || !(1..=MAX_RETENTION).contains(&input.archive_retention_seconds)
            || !(1..=64).contains(&input.bindings.len())
            || !input.bindings.iter().all(|binding| {
                binding.project == self.project
                    && hex(&binding.policy_sha256, 64)
                    && identifier(&binding.check)
                    && identifier(&binding.platform)
                    && binding
                        .image
                        .strip_prefix("sha256:")
                        .is_some_and(|h| hex(h, 64))
            })
        {
            return Err(Failure::bad_request("invalid CI listener enrollment"));
        }
        let value = serde_json::to_value(&input).map_err(|_| Failure::internal())?;
        let encoded = canonical_json(&value)?;
        if let Some(previous) = self
            .query(
                "SELECT principal,generation,document FROM ticket_ci_listeners WHERE id=?1",
                &[json!(input.id)],
            )?
            .pop()
        {
            if previous["document"] == encoded {
                return Ok(value);
            }
            if previous["principal"] != input.principal
                || previous["generation"]
                    .as_i64()
                    .ok_or_else(Failure::internal)?
                    >= input.generation
            {
                return Err(conflict());
            }
        }
        self.consume_event()?;
        if self.query(
            "INSERT INTO ticket_ci_listeners(id,principal,generation,document) VALUES (?1,?2,?3,?4)
             ON CONFLICT DO UPDATE SET generation=excluded.generation,document=excluded.document,last_poll_at=NULL
             WHERE id=excluded.id AND principal=excluded.principal RETURNING id",
            &[json!(input.id), json!(input.principal), json!(input.generation), json!(encoded)],
        )?.is_empty() {
            return Err(conflict());
        }
        Ok(value)
    }

    fn ci_listener(&self, id: &str, generation: i64) -> Result<Enrollment, Failure> {
        let row = self
            .query(
                "SELECT document,generation FROM ticket_ci_listeners WHERE id=?1 AND principal=?2",
                &[json!(id), json!(self.req.principal)],
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        if row["generation"] != generation {
            return Err(conflict());
        }
        serde_json::from_value(document(&row)?).map_err(|_| Failure::internal())
    }

    fn next_ci_assignment(
        &self,
        listener: &Enrollment,
        issued_at: i64,
    ) -> Result<Option<(Value, Assignment)>, Failure> {
        let candidate = self.query(
            &format!("SELECT q.request_id,q.task_id,q.document,d.operation_id,d.check_id,
                    coalesce(r.attempt,0)+1 AS attempt,a.run_id AS previous_run,s.generation AS previous_generation,
                    b.value AS binding,json_extract(p.document,'$.execution') AS execution,
                    json_extract(p.document,'$.execution_sha256') AS execution_sha256,
                    json_extract(q.document,'$.checks[' || d.ordinal || '].kind') AS check_kind,
                    EXISTS (SELECT 1 FROM json_each(p.document,'$.review_accounts') map
                        WHERE map.key=d.check_id) AS independent_reviewer
                FROM ticket_ci_dispatch d JOIN ticket_ci_requests q USING(request_id)
                JOIN ticket_ci_plans p ON p.digest=q.plan_digest
                JOIN nodes n ON n.id=q.task_id AND n.task_open=1
                LEFT JOIN task_work_state w ON w.task_id=n.id
                JOIN json_each(?1) b ON json_extract(b.value,'$.check')=d.check_id
                    AND json_extract(b.value,'$.policy_sha256')=json_extract(q.document,'$.policy_sha256')
                    AND json_extract(b.value,'$.image')=json_extract(p.document,'$.execution.image')
                    AND json_extract(b.value,'$.platform')=json_extract(p.document,'$.execution.devcontainer.platform')
                {LATEST_RUN}
                WHERE q.revision=coalesce(w.effective_revision,n.version)
                    AND NOT EXISTS (SELECT 1 FROM ticket_ci_supersessions tombstone
                        WHERE tombstone.request_id=q.request_id)
                    AND NOT EXISTS (SELECT 1 FROM ticket_ci_requests newer
                        WHERE newer.task_id=q.task_id AND newer.sequence>q.sequence)
                    AND coalesce(r.attempt,0)<?2
                    AND (receipt.run_id IS NULL OR receipt.verified_outcome IN ('timeout','infrastructure_error')
                         OR EXISTS (SELECT 1 FROM ticket_ci_reruns retry WHERE retry.run_id=receipt.run_id))
                    AND (json_extract(q.document,'$.checks[' || d.ordinal || '].reviewer') IS NULL
                         OR (json_extract(q.document,'$.checks[' || d.ordinal || '].reviewer')=?7
                             AND EXISTS (SELECT 1 FROM json_each(p.document,'$.review_accounts') map
                                 WHERE map.key=d.check_id)))
                    AND (r.run_id IS NULL OR s.state IN ('timeout','infrastructure_error')
                         OR receipt.verified_outcome IN ('timeout','infrastructure_error')
                         OR EXISTS (SELECT 1 FROM ticket_ci_reruns retry WHERE retry.run_id=receipt.run_id)
                         OR (s.state IN ('leased','running') AND a.expires_at<=?3))
                    AND (SELECT count(*) FROM ticket_ci_assignments active WHERE active.expires_at>?3
                        AND active.cancellation_confirmed_at IS NULL
                        AND active.listener_id=?4
                        AND NOT EXISTS (SELECT 1 FROM ticket_ci_run_transitions t
                            WHERE t.run_id=active.run_id AND t.state IN ('timeout','infrastructure_error'))
                        AND NOT EXISTS (SELECT 1 FROM ticket_ci_receipts c WHERE c.run_id=active.run_id))<?5
                    AND (SELECT count(*) FROM ticket_ci_assignments active WHERE active.expires_at>?3
                        AND active.cancellation_confirmed_at IS NULL
                        AND NOT EXISTS (SELECT 1 FROM ticket_ci_run_transitions t
                            WHERE t.run_id=active.run_id AND t.state IN ('timeout','infrastructure_error'))
                        AND NOT EXISTS (SELECT 1 FROM ticket_ci_receipts c WHERE c.run_id=active.run_id))<?6
                ORDER BY q.sequence,d.ordinal,b.key LIMIT 1"),
            &[json!(serde_json::to_string(&listener.bindings).map_err(|_| Failure::internal())?),
                json!(MAX_ATTEMPTS), json!(self.now_micros / 1000), json!(listener.id),
                json!(listener.capacity), json!(PROJECT_CAPACITY), json!(listener.npub)],
        )?.pop();

        let Some(candidate) = candidate else {
            return Ok(None);
        };
        let sequence = self.query(
            "SELECT coalesce(max(sequence),0)+1 AS next FROM ticket_ci_assignments WHERE listener_id=?1 AND generation=?2",
            &[json!(listener.id), json!(listener.generation)],
        )?.pop().and_then(|row| row["next"].as_i64()).ok_or_else(Failure::internal)?;
        let assignment = Assignment {
            listener: listener.id.clone(),
            actor: listener.npub.clone(),
            audience: listener.audience.clone(),
            generation: listener.generation,
            sequence,
            run: digest(&format!(
                "ci-run:{}:{}",
                candidate["operation_id"], candidate["attempt"]
            )),
            binding: serde_json::from_str(
                candidate["binding"]
                    .as_str()
                    .ok_or_else(Failure::internal)?,
            )
            .map_err(|_| Failure::internal())?,
            request_sha256: digest(
                candidate["document"]
                    .as_str()
                    .ok_or_else(Failure::internal)?,
            ),
            issued_at,
            expires_at: issued_at + listener.lease_seconds * 1000,
        };
        Ok(Some((candidate, assignment)))
    }

    fn ready_ci_listener(&self) -> Result<Value, Failure> {
        let input: Ready = self.parse()?;
        let listener = self.ci_listener(&input.listener, input.generation)?;
        self.consume_event()?;
        self.query(
            "UPDATE ticket_ci_listeners SET last_poll_at=?2 WHERE id=?1",
            &[json!(listener.id), json!(self.now_micros / 1000)],
        )?;
        let Some((candidate, assignment)) =
            self.next_ci_assignment(&listener, self.now_micros / 1000)?
        else {
            return Ok(
                json!({"assignment": null, "reason": "no compatible ready work or capacity"}),
            );
        };
        Ok(
            json!({"assignment": assignment, "request": document(&candidate)?,
            "operation_id": candidate["operation_id"], "attempt": candidate["attempt"],
            "execution_sha256": candidate["execution_sha256"],
            "execution": serde_json::from_str::<Value>(candidate["execution"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?}),
        )
    }

    fn claim_ci_listener(&self) -> Result<Value, Failure> {
        let input: Claim = self.parse()?;
        let assignment = &input.assignment;
        let listener = self.ci_listener(&assignment.listener, assignment.generation)?;
        let now = self.now_micros / 1000;
        if assignment.issued_at < now - LEASE_MS
            || assignment.issued_at > now
            || assignment.expires_at != assignment.issued_at + listener.lease_seconds * 1000
            || assignment.expires_at <= now
        {
            return Err(conflict());
        }
        assignment.verify(&input.issuer, &listener.issuer_principal)?;
        assignment.verify(&input.listener, &listener.principal)?;
        let signed_record = json!({"signed": input,
            "issuer_npub": listener.issuer_npub, "listener_npub": listener.npub,
            "issuer_principal": listener.issuer_principal, "listener_principal": listener.principal});
        if let Some(row) = self
            .query(
                "SELECT a.document,q.task_id,q.request_id,
                    EXISTS (SELECT 1 FROM ticket_ci_receipts WHERE run_id=a.run_id) AS has_receipt
                FROM ticket_ci_assignments a
             JOIN ticket_ci_runs r USING(run_id) JOIN ticket_ci_requests q USING(request_id)
             WHERE a.run_id=?1",
                &[json!(assignment.run)],
            )?
            .pop()
        {
            self.require_current_ci(
                row["task_id"].as_str().ok_or_else(Failure::internal)?,
                row["request_id"].as_str().ok_or_else(Failure::internal)?,
            )?;
            let run = self.ci_attempt(
                row["request_id"].as_str().ok_or_else(Failure::internal)?,
                &assignment.run,
                None,
            )?;
            let stored = document(&row)?;
            if !signed_record
                .as_object()
                .ok_or_else(Failure::internal)?
                .iter()
                .all(|(key, value)| stored[key] == *value)
                || row["has_receipt"] == 1
                || run.is_none_or(|run| super::terminal(&run["state"]))
            {
                return Err(conflict());
            }
            return Ok(json!({"assignment": assignment}));
        }
        let (candidate, expected) = self
            .next_ci_assignment(&listener, assignment.issued_at)?
            .ok_or_else(conflict)?;
        if expected != *assignment {
            return Err(conflict());
        }
        let execution: Value = serde_json::from_str(
            candidate["execution"]
                .as_str()
                .ok_or_else(Failure::internal)?,
        )
        .map_err(|_| Failure::internal())?;
        let mut record = signed_record;
        record["execution_sha256"] = candidate["execution_sha256"].clone();
        record["bundle_approval"] = execution["approval"].clone();
        record["devcontainer"] = execution["devcontainer"].clone();
        record["error_tail_limit"] = execution["error_tail_limit"].clone();
        record["independent_reviewer"] = json!(candidate["independent_reviewer"] == 1);
        let record = canonical_json(&record)?;
        self.consume_event()?;
        if let Some(run) = candidate["previous_run"].as_str() {
            let generation = candidate["previous_generation"]
                .as_i64()
                .ok_or_else(Failure::internal)?;
            // Explicit failures have already terminated the old attempt.
            self.query(
                "INSERT INTO ticket_ci_run_transitions(run_id,step,state,generation,recorded_at)
                 SELECT run_id,step+1,'timeout',?2,?3 FROM ticket_ci_run_transitions
                 WHERE run_id=?1 AND step=(SELECT max(step) FROM ticket_ci_run_transitions WHERE run_id=?1)
                     AND state IN ('leased','running')
                     AND NOT EXISTS (SELECT 1 FROM ticket_ci_receipts WHERE run_id=?1)",
                &[json!(run), json!(generation), json!(self.now_micros)],
            )?;
        }
        self.query(
            "INSERT INTO ticket_ci_runs(run_id,request_id,check_id,attempt) VALUES (?1,?2,?3,?4)",
            &[
                json!(assignment.run),
                candidate["request_id"].clone(),
                candidate["check_id"].clone(),
                candidate["attempt"].clone(),
            ],
        )?;
        self.append_ci_transition(&assignment.run, "queued", 0)?;
        self.append_ci_transition(&assignment.run, "leased", assignment.generation)?;
        self.query(
            "INSERT INTO ticket_ci_assignments(run_id,listener_id,generation,sequence,expires_at,archive_retention_seconds,document)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            &[json!(assignment.run), json!(assignment.listener), json!(assignment.generation), json!(assignment.sequence),
                json!(assignment.expires_at), json!(listener.archive_retention_seconds), json!(record)],
        )?;
        Ok(json!({"assignment": assignment}))
    }

    fn update_ci_listener(&self) -> Result<Value, Failure> {
        let update: Update = self.parse()?;
        if !hex(&update.run_id, 64)
            || !(1..=i64::from(i32::MAX)).contains(&update.generation)
            || matches!(update.state, RunState::Leased)
        {
            return Err(Failure::bad_request("invalid CI listener update"));
        }
        let assignment = self.query(
            "SELECT a.generation,a.expires_at,a.cancellation_confirmed_at,
                 l.generation AS current_generation,q.task_id,q.request_id,
                 (SELECT state FROM ticket_ci_run_transitions WHERE run_id=r.run_id ORDER BY step DESC LIMIT 1) AS state,
                 EXISTS (SELECT 1 FROM ticket_ci_runs newer WHERE newer.request_id=r.request_id
                   AND newer.check_id=r.check_id AND newer.attempt>r.attempt) AS superseded
             FROM ticket_ci_assignments a JOIN ticket_ci_listeners l ON l.id=a.listener_id
             JOIN ticket_ci_runs r USING(run_id) JOIN ticket_ci_requests q USING(request_id)
             WHERE a.run_id=?1 AND l.principal=?2",
            &[json!(update.run_id), json!(self.req.principal)],
        )?.pop().ok_or_else(Failure::forbidden)?;
        if assignment["superseded"] == 1
            || (super::terminal(&assignment["state"])
                && assignment["state"] != update.state.as_str())
            || assignment["generation"] != update.generation
            || assignment["current_generation"] != update.generation
            || (!(matches!(update.state, RunState::Cancelled)
                && assignment["state"] == "cancelled")
                && assignment["expires_at"]
                    .as_i64()
                    .ok_or_else(Failure::internal)?
                    <= self.now_micros / 1000)
        {
            return Err(conflict());
        }
        let task = assignment["task_id"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let request = assignment["request_id"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        if matches!(update.state, RunState::Running) {
            self.require_current_ci(task, request)?;
        }
        let result = self.record_ci_transition(
            task,
            request,
            &update.run_id,
            Transition {
                generation: update.generation,
                state: update.state,
            },
        )?;
        if matches!(update.state, RunState::Cancelled)
            && assignment["cancellation_confirmed_at"].is_null()
        {
            // An operator may have recorded the transition before the guest stopped.
            if assignment["state"] == "cancelled" {
                self.consume_event()?;
            }
            self.query(
                "UPDATE ticket_ci_assignments SET cancellation_confirmed_at=?2 WHERE run_id=?1",
                &[json!(update.run_id), json!(self.now_micros)],
            )?;
        }
        Ok(result)
    }

    pub(super) fn authorize_ci_rerun(&self, task: &str, request: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Rerun {
            run_id: String,
        }

        let input: Rerun = self.parse()?;
        if !hex(&input.run_id, 64) {
            return Err(Failure::bad_request("invalid CI run ID"));
        }
        self.ci_request(task, request)?;
        self.require_current_ci(task, request)?;
        let row = self
            .query(
                "SELECT r.check_id,r.attempt,retry.run_id AS approved
             FROM ticket_ci_runs r JOIN ticket_ci_assignments a USING(run_id)
             JOIN ticket_ci_receipts c USING(run_id)
             LEFT JOIN ticket_ci_reruns retry USING(run_id)
             WHERE r.request_id=?1 AND r.run_id=?2 AND r.attempt<?3
                 AND c.verified_outcome='failed'
                 AND NOT EXISTS (
                     SELECT 1 FROM ticket_ci_runs newer WHERE newer.request_id=r.request_id
                         AND newer.check_id=r.check_id AND newer.attempt>r.attempt
                 )",
                &[json!(request), json!(input.run_id), json!(MAX_ATTEMPTS)],
            )?
            .pop()
            .ok_or_else(conflict)?;
        if row["approved"].is_null() {
            self.consume_event()?;
            self.query(
                "INSERT INTO ticket_ci_reruns(run_id,authorized_by,authorized_at) VALUES (?1,?2,?3)",
                &[json!(input.run_id), json!(self.req.principal), json!(self.now_micros)],
            )?;
        }
        Ok(json!({"run_id":input.run_id,"check_id":row["check_id"],"attempt":row["attempt"]}))
    }

    pub(super) fn reject_superseded_ci(&self, request: &str) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 FROM ticket_ci_supersessions WHERE request_id=?1",
                &[json!(request)],
            )?
            .is_empty()
        {
            return Err(conflict());
        }
        Ok(())
    }

    pub(super) fn supersede_ci_request(&self, task: &str, request: &str) -> Result<Value, Failure> {
        if self.parse::<Value>()? != json!({}) {
            return Err(Failure::bad_request(
                "CI supersession requires an empty object",
            ));
        }
        self.ci_request(task, request)?;
        let row = self
            .query(
                "SELECT s.superseded_at,json_type(p.document,'$.execution')='object' AS profiled,
                NOT EXISTS (SELECT 1 FROM ticket_ci_requests newer
                    WHERE newer.task_id=q.task_id AND newer.sequence>q.sequence) AS latest
             FROM ticket_ci_requests q JOIN ticket_ci_plans p ON p.digest=q.plan_digest
             LEFT JOIN ticket_ci_supersessions s USING(request_id)
             WHERE q.request_id=?1",
                &[json!(request)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let timestamp = if let Some(timestamp) = row["superseded_at"].as_i64() {
            timestamp
        } else {
            if row["profiled"] != 1 || row["latest"] != 1 {
                return Err(conflict());
            }
            let timestamp = self.now_micros.max(1);
            self.consume_event()?;
            self.query(
                "INSERT INTO ticket_ci_supersessions(request_id,superseded_at) VALUES (?1,?2)",
                &[json!(request), json!(timestamp)],
            )?;
            timestamp
        };
        Ok(json!({"request_id":request,"state":"superseded","superseded_at":timestamp}))
    }

    pub(super) fn ci_dispatch_status(&self, task: &str, request: &str) -> Result<Value, Failure> {
        self.ci_request(task, request)?;
        let request_status = self
            .query(
                "SELECT s.superseded_at,
                (n.task_open=1 AND q.revision=coalesce(w.effective_revision,n.version)
                  AND NOT EXISTS (SELECT 1 FROM ticket_ci_requests newer
                    WHERE newer.task_id=q.task_id AND newer.sequence>q.sequence)) AS current
             FROM ticket_ci_requests q JOIN nodes n ON n.id=q.task_id
             LEFT JOIN task_work_state w ON w.task_id=n.id
             LEFT JOIN ticket_ci_supersessions s USING(request_id)
             WHERE q.request_id=?1",
                &[json!(request)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let mut checks = self.query(
            &format!(
                "SELECT d.check_id,d.operation_id,d.required,r.run_id,r.attempt,
                EXISTS(SELECT 1 FROM ticket_ci_reruns retry WHERE retry.run_id=r.run_id) AS retry_authorized,

                CASE WHEN receipt.verified_outcome IS NOT NULL THEN receipt.verified_outcome
                    WHEN a.expires_at<=?2 AND s.state IN ('leased','running') THEN 'expired'
                    ELSE coalesce(s.state,'queued') END AS state
                FROM ticket_ci_dispatch d {LATEST_RUN} WHERE d.request_id=?1 ORDER BY d.ordinal"
            ),
            &[json!(request), json!(self.now_micros / 1000)],
        )?;
        for check in &mut checks {
            check["retry_exhausted"] = json!(
                check["attempt"]
                    .as_i64()
                    .is_some_and(|attempt| attempt >= MAX_ATTEMPTS)
                    && matches!(
                        check["state"].as_str(),
                        Some("timeout" | "infrastructure_error" | "expired")
                    )
            );
        }
        let all_compatible = self.query(
            "SELECT 1 FROM ticket_ci_dispatch d JOIN ticket_ci_requests q USING(request_id)
             JOIN ticket_ci_plans p ON p.digest=q.plan_digest
             WHERE d.request_id=?1 AND d.required=1 AND NOT EXISTS (
                 SELECT 1 FROM ticket_ci_listeners l, json_each(l.document,'$.bindings') b
                 WHERE l.last_poll_at>?2 AND json_extract(b.value,'$.check')=d.check_id
                   AND json_extract(b.value,'$.policy_sha256')=json_extract(q.document,'$.policy_sha256')
                   AND json_extract(b.value,'$.image')=json_extract(p.document,'$.execution.image')
                   AND json_extract(b.value,'$.platform')=json_extract(p.document,'$.execution.devcontainer.platform')
                   AND (json_extract(q.document,'$.checks[' || d.ordinal || '].reviewer') IS NULL
                        OR (json_extract(q.document,'$.checks[' || d.ordinal || '].reviewer')=json_extract(l.document,'$.npub')
                            AND EXISTS (SELECT 1 FROM json_each(p.document,'$.review_accounts') map
                                WHERE map.key=d.check_id)))
             ) LIMIT 1",
            &[json!(request), json!(self.now_micros / 1000 - LISTENER_FRESHNESS_MS)],
        )?.is_empty();
        let passing = !self
            .query(
                "SELECT 1 FROM ticket_ci_passing_requests WHERE task_id=?1 AND request_id=?2",
                &[json!(task), json!(request)],
            )?
            .is_empty();
        let (state, reason) = if !request_status["superseded_at"].is_null() {
            ("superseded", "the operator superseded this request")
        } else if request_status["current"] != 1 {
            (
                "superseded",
                "request no longer matches the current open ticket",
            )
        } else if passing {
            ("passed", "every required check has a verified pass")
        } else if !all_compatible {
            (
                "waiting_for_listener",
                "check that an enrolled listener is polling for the required check, policy and execution profile",
            )
        } else {
            ("blocked", "current required checks need verified results")
        };
        let mut status = json!({"state":state,"reason":reason,"checks": checks});
        if let Some(timestamp) = request_status["superseded_at"].as_i64() {
            status["superseded_at"] = json!(timestamp);
        }
        Ok(status)
    }

    pub(crate) fn ci_queue_telemetry(&self) -> Result<Value, Failure> {
        self.require_ci_supervisor()?;
        let now_ms = self.now_micros / 1000;
        let fresh_cutoff_ms = now_ms - LISTENER_FRESHNESS_MS;

        #[derive(Default)]
        struct PlatformStats {
            queued_checks: i64,
            active_leases: i64,
            leased_checks: i64,
            running_checks: i64,
            cancellation_pending: i64,
            enrolled_listeners: i64,
            fresh_listeners: i64,
            enrolled_capacity: i64,
            fresh_capacity: i64,
            oldest_queued_at_ms: Option<i64>,
            unknown_queued_wait_checks: i64,
        }

        struct ListenerStats {
            id: String,
            generation: i64,
            capacity: i64,
            lease_seconds: i64,
            fresh: bool,
            last_poll_at_ms: Option<i64>,
            active_leases: i64,
            cancellation_pending: i64,
            platforms: Vec<String>,
        }

        let mut platforms: BTreeMap<String, PlatformStats> = BTreeMap::new();
        let mut listeners: BTreeMap<String, ListenerStats> = BTreeMap::new();

        for row in self.query(
            "SELECT id,generation,last_poll_at,document FROM ticket_ci_listeners ORDER BY id",
            &[],
        )? {
            let enrollment: Enrollment =
                serde_json::from_value(document(&row)?).map_err(|_| Failure::internal())?;
            let id = row["id"].as_str().ok_or_else(Failure::internal)?.to_owned();
            let generation = row["generation"].as_i64().ok_or_else(Failure::internal)?;
            let last_poll_at_ms = row["last_poll_at"].as_i64();
            let fresh = last_poll_at_ms.is_some_and(|ts| ts > fresh_cutoff_ms);
            let unique_platforms: BTreeSet<String> = enrollment
                .bindings
                .into_iter()
                .map(|binding| binding.platform)
                .collect();
            for platform in &unique_platforms {
                let entry = platforms.entry(platform.clone()).or_default();
                entry.enrolled_listeners += 1;
                entry.enrolled_capacity += enrollment.capacity;
                if fresh {
                    entry.fresh_listeners += 1;
                    entry.fresh_capacity += enrollment.capacity;
                }
            }
            listeners.insert(
                id.clone(),
                ListenerStats {
                    id,
                    generation,
                    capacity: enrollment.capacity,
                    lease_seconds: enrollment.lease_seconds,
                    fresh,
                    last_poll_at_ms,
                    active_leases: 0,
                    cancellation_pending: 0,
                    platforms: unique_platforms.into_iter().collect(),
                },
            );
        }

        let mut active_leases = 0i64;
        let mut leased_checks = 0i64;
        let mut running_checks = 0i64;
        let mut cancellation_pending = 0i64;
        for row in self.query(
            "SELECT a.listener_id,
                    json_extract(a.document,'$.signed.assignment.binding.platform') AS platform,
                    (SELECT state FROM ticket_ci_run_transitions
                     WHERE run_id=a.run_id ORDER BY step DESC LIMIT 1) AS state
             FROM ticket_ci_assignments a
             WHERE a.expires_at>?1
               AND a.cancellation_confirmed_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM ticket_ci_run_transitions t
                   WHERE t.run_id=a.run_id AND t.state IN ('timeout','infrastructure_error'))
               AND NOT EXISTS (SELECT 1 FROM ticket_ci_receipts c WHERE c.run_id=a.run_id)",
            &[json!(now_ms)],
        )? {
            let state = row["state"].as_str().unwrap_or_default();
            let is_leased = state == "leased";
            let is_running = state == "running";
            let is_cancelling = state == "cancelled";
            active_leases += 1;
            leased_checks += i64::from(is_leased);
            running_checks += i64::from(is_running);
            cancellation_pending += i64::from(is_cancelling);
            if let Some(listener_id) = row["listener_id"].as_str()
                && let Some(listener) = listeners.get_mut(listener_id)
            {
                listener.active_leases += 1;
                listener.cancellation_pending += i64::from(is_cancelling);
            }
            if let Some(platform) = row["platform"].as_str().filter(|s| !s.is_empty()) {
                let entry = platforms.entry(platform.to_owned()).or_default();
                entry.active_leases += 1;
                entry.leased_checks += i64::from(is_leased);
                entry.running_checks += i64::from(is_running);
                entry.cancellation_pending += i64::from(is_cancelling);
            }
        }

        let mut queued_checks = 0i64;
        let mut oldest_queued_at_ms: Option<i64> = None;
        let mut unknown_queued_wait_checks = 0i64;
        for row in self.query(
            &format!(
                "SELECT json_extract(p.document,'$.execution.devcontainer.platform') AS platform,
                    CASE
                        WHEN r.run_id IS NULL THEN
                            CASE WHEN q.recorded_at IS NOT NULL THEN q.recorded_at / 1000 ELSE NULL END
                        WHEN EXISTS (SELECT 1 FROM ticket_ci_reruns retry WHERE retry.run_id=receipt.run_id) THEN
                            (SELECT retry.authorized_at / 1000 FROM ticket_ci_reruns retry WHERE retry.run_id=receipt.run_id)
                        WHEN receipt.run_id IS NOT NULL THEN NULL
                        WHEN s.state IN ('timeout','infrastructure_error') THEN s.recorded_at / 1000
                        WHEN s.state IN ('leased','running') AND a.expires_at<=?1 THEN a.expires_at
                        ELSE NULL
                    END AS eligible_at_ms
                 FROM ticket_ci_dispatch d
                 JOIN ticket_ci_requests q USING(request_id)
                 JOIN ticket_ci_plans p ON p.digest=q.plan_digest
                 JOIN nodes n ON n.id=q.task_id AND n.task_open=1
                 LEFT JOIN task_work_state w ON w.task_id=n.id
                 {LATEST_RUN}
                 WHERE json_type(p.document,'$.execution')='object'
                   AND q.revision=coalesce(w.effective_revision,n.version)
                   AND NOT EXISTS (SELECT 1 FROM ticket_ci_supersessions tombstone
                       WHERE tombstone.request_id=q.request_id)
                   AND NOT EXISTS (SELECT 1 FROM ticket_ci_requests newer
                       WHERE newer.task_id=q.task_id AND newer.sequence>q.sequence)
                   AND coalesce(r.attempt,0)<?2
                   AND (receipt.run_id IS NULL
                        OR receipt.verified_outcome IN ('timeout','infrastructure_error')
                        OR EXISTS (SELECT 1 FROM ticket_ci_reruns retry WHERE retry.run_id=receipt.run_id))
                   AND (json_extract(q.document,'$.checks[' || d.ordinal || '].reviewer') IS NULL
                        OR EXISTS (SELECT 1 FROM json_each(p.document,'$.review_accounts') map
                            WHERE map.key=d.check_id))
                   AND (r.run_id IS NULL
                        OR s.state IN ('timeout','infrastructure_error')
                        OR receipt.verified_outcome IN ('timeout','infrastructure_error')
                        OR EXISTS (SELECT 1 FROM ticket_ci_reruns retry WHERE retry.run_id=receipt.run_id)
                        OR (s.state IN ('leased','running') AND a.expires_at<=?1))"
            ),
            &[json!(now_ms), json!(MAX_ATTEMPTS)],
        )? {
            queued_checks += 1;
            let eligible_at_ms = row["eligible_at_ms"].as_i64();
            match eligible_at_ms {
                Some(ts) => {
                    oldest_queued_at_ms = Some(oldest_queued_at_ms.map_or(ts, |old| old.min(ts)));
                }
                None => unknown_queued_wait_checks += 1,
            }
            if let Some(platform) = row["platform"].as_str().filter(|s| !s.is_empty()) {
                let entry = platforms.entry(platform.to_owned()).or_default();
                entry.queued_checks += 1;
                match eligible_at_ms {
                    Some(ts) => {
                        entry.oldest_queued_at_ms =
                            Some(entry.oldest_queued_at_ms.map_or(ts, |old| old.min(ts)));
                    }
                    None => entry.unknown_queued_wait_checks += 1,
                }
            }
        }

        let listener_rows: Vec<Value> = listeners
            .into_values()
            .map(|l| {
                json!({
                    "id": l.id,
                    "generation": l.generation,
                    "capacity": l.capacity,
                    "lease_seconds": l.lease_seconds,
                    "fresh": l.fresh,
                    "last_poll_at_ms": l.last_poll_at_ms,
                    "active_leases": l.active_leases,
                    "cancellation_pending": l.cancellation_pending,
                    "available_capacity": (l.capacity - l.active_leases).max(0),
                    "platforms": l.platforms,
                })
            })
            .collect();
        let platform_rows: Vec<Value> = platforms
            .into_iter()
            .map(|(platform, p)| {
                let wait_ms = p.oldest_queued_at_ms.map(|ts| (now_ms - ts).max(0));
                json!({
                    "platform": platform,
                    "queued_checks": p.queued_checks,
                    "active_leases": p.active_leases,
                    "leased_checks": p.leased_checks,
                    "running_checks": p.running_checks,
                    "cancellation_pending": p.cancellation_pending,
                    "enrolled_listeners": p.enrolled_listeners,
                    "fresh_listeners": p.fresh_listeners,
                    "enrolled_capacity": p.enrolled_capacity,
                    "fresh_capacity": p.fresh_capacity,
                    "oldest_queued_at_ms": p.oldest_queued_at_ms,
                    "oldest_queued_wait_ms": wait_ms,
                    "unknown_queued_wait_checks": p.unknown_queued_wait_checks,
                })
            })
            .collect();

        Ok(json!({
            "observed_at_ms": now_ms,
            "listener_freshness_ms": LISTENER_FRESHNESS_MS,
            "project_capacity": PROJECT_CAPACITY,
            "active_leases": active_leases,
            "leased_checks": leased_checks,
            "running_checks": running_checks,
            "cancellation_pending": cancellation_pending,
            "available_capacity": (PROJECT_CAPACITY - active_leases).max(0),
            "queued_checks": queued_checks,
            "oldest_queued_at_ms": oldest_queued_at_ms,
            "oldest_queued_wait_ms": oldest_queued_at_ms.map(|ts| (now_ms - ts).max(0)),
            "unknown_queued_wait_checks": unknown_queued_wait_checks,
            "listeners": listener_rows,
            "platforms": platform_rows,
        }))
    }
}
