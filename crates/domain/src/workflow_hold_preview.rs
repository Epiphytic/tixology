use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts};

use crate::{
    Failure, Operation,
    authority::{APPROVE, Grant, READ},
    forest::{StoredNode, not_found, tree},
    validate_id,
    workflow_artifacts::Artifact,
    workflow_integration_preview::{independent_of, stored_lineage},
    workflow_registry::HOLD_PREVIEW_DIGEST,
    workflow_role_preview::attempt_number,
};

const ARTIFACT_READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const CONTROLLER: &str = "https://tixology.dev/workflows/reviewed-build#hold-controller";
pub(super) const REQUEST_HOLD: &str =
    "https://tixology.dev/workflows/reviewed-build#request-builder-hold-transition";
pub(super) const ACKNOWLEDGE_HOLD: &str =
    "https://tixology.dev/workflows/reviewed-build#acknowledge-builder-hold-transition";
pub(super) const RESUME_HOLD: &str =
    "https://tixology.dev/workflows/reviewed-build#resume-builder-hold-transition";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Designation {
    task: String,
    grant: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenHold {
    workflow_digest: String,
    expected_revision: i64,
    hold_grant_id: String,
    idempotency_key: String,
    expected_generation: i64,
    expected_active: bool,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgeHold {
    workflow_digest: String,
    expected_revision: i64,
    enrollment_grant_id: String,
    idempotency_key: String,
    lease_generation: i64,
    checkpoint: Option<Artifact>,
    #[serde(default)]
    no_progress: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeHold {
    workflow_digest: String,
    expected_revision: i64,
    hold_grant_id: String,
    idempotency_key: String,
}

pub(super) fn hold_control_transition(transition: &str) -> bool {
    matches!(transition, REQUEST_HOLD | ACKNOWLEDGE_HOLD | RESUME_HOLD)
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn stale() -> Failure {
    conflict("builder hold state, digest or revision is stale")
}

fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}

fn number(row: &Value, key: &str) -> Result<i64, Failure> {
    row[key].as_i64().ok_or_else(Failure::internal)
}

fn exact_binding(digest: &str, revision: i64, grant: &str, key: &str) -> Result<(), Failure> {
    validate_id(grant)?;
    validate_id(key)?;
    if digest != HOLD_PREVIEW_DIGEST || revision <= 0 {
        return Err(stale());
    }
    Ok(())
}

fn supported_attempt(segment: &str) -> Result<i64, Failure> {
    let attempt = attempt_number(segment)?;
    if attempt != 1 {
        return Err(conflict(
            "builder hold only supports the first workflow attempt",
        ));
    }
    Ok(attempt)
}

fn exact_leaf(grant: &Grant, node: &StoredNode) -> bool {
    grant.tree == "task"
        && grant.branch == node.path
        && grant.actions & APPROVE != 0
        && grant.actions & !(APPROVE | READ) == 0
        && grant.delegable == 0
        && grant.parent_id.is_some()
}

fn hash(domain: &[u8], bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    format!("{:x}", digest.finalize())
}

#[derive(Clone, Copy)]
enum Action {
    Open,
    Acknowledge,
    Resume,
}

impl Action {
    fn table(self) -> &'static str {
        match self {
            Self::Open => "workflow_attempt_holds",
            Self::Acknowledge => "workflow_attempt_hold_checkpoints",
            Self::Resume => "workflow_attempt_hold_resumes",
        }
    }

    fn domain(self) -> &'static [u8] {
        match self {
            Self::Open => b"workflow-builder-hold-open/v1\0",
            Self::Acknowledge => b"workflow-builder-hold-ack/v1\0",
            Self::Resume => b"workflow-builder-hold-resume/v1\0",
        }
    }

    fn rule(
        self,
    ) -> (
        &'static str,
        &'static str,
        &'static str,
        AdapterOperation,
        Evidence,
    ) {
        match self {
            Self::Open => (
                REQUEST_HOLD,
                CONTROLLER,
                "https://tixology.dev/workflows/reviewed-build#request-builder-hold",
                AdapterOperation::RequestBuilderHold,
                Evidence::HoldRequest,
            ),
            Self::Acknowledge => (
                ACKNOWLEDGE_HOLD,
                BUILDER,
                "https://tixology.dev/workflows/reviewed-build#acknowledge-builder-hold",
                AdapterOperation::AcknowledgeBuilderHold,
                Evidence::HoldCheckpoint,
            ),
            Self::Resume => (
                RESUME_HOLD,
                CONTROLLER,
                "https://tixology.dev/workflows/reviewed-build#resume-builder-hold",
                AdapterOperation::ResumeBuilderHold,
                Evidence::ResolvedHold,
            ),
        }
    }

    fn receipt(self, row: &Value) -> Value {
        let mut receipt = json!({
            "task": row["task_id"], "attempt": row["attempt"], "sequence": row["hold_sequence"],
            "workflow_digest": row["digest"], "work_revision": row["work_revision"],
            "actor": row["actor"], "grant_id": row["grant_id"],
            "event_id": row["event_id"], "recorded_at": row["recorded_at"],
        });
        match self {
            Self::Open => {
                let idle = row["active_generation"].is_null();
                receipt["status"] = json!(if idle { "held" } else { "pending" });
                receipt["resolution"] = if idle { json!("idle") } else { Value::Null };
                receipt["expected_generation"] = row["observed_generation"].clone();
                receipt["deadline_micros"] = row["deadline_micros"].clone();
                receipt["reason"] = row["reason"].clone();
            }
            Self::Acknowledge => {
                receipt["status"] = json!("held");
                receipt["resolution"] = json!("acknowledged");
                receipt["fenced_generation"] = row["lease_generation"].clone();
                receipt["checkpoint_digest"] = row["checkpoint_digest"].clone();
                receipt["checkpoint"] = checkpoint_metadata(row);
            }
            Self::Resume => {
                receipt["status"] = json!("resumed");
                receipt["resolution_event_id"] = row["resolution_event"].clone();
                receipt["last_verified_checkpoint_sequence"] =
                    row["last_verified_checkpoint_sequence"].clone();
            }
        }
        receipt
    }
}

fn checkpoint_metadata(row: &Value) -> Value {
    if row["kind"] == "patch" {
        json!({
            "base": row["base"], "head": row["head"],
            "bytes": row["bytes"], "sha256": row["sha256"],
        })
    } else {
        Value::Null
    }
}

fn controller_independence(actor: &str, lineage: &Value, context: &Value) -> Result<(), Failure> {
    for (prior, snapshot) in [
        ("builder", Some("builder_lineage")),
        ("enrollment_issuer", None),
        ("acceptance_actor", None),
        ("intake_actor", Some("intake_lineage")),
    ] {
        independent_of(
            actor,
            lineage,
            field(context, prior)?,
            snapshot
                .map(|key| stored_lineage(context, key))
                .transpose()?,
        )?;
    }
    Ok(())
}

impl Operation<'_> {
    fn hold_node(&self, task: &str) -> Result<StoredNode, Failure> {
        let node = self.load_node(task)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        if !self
            .workflow_pin(task)?
            .is_some_and(|pin| pin["digest"] == HOLD_PREVIEW_DIGEST)
        {
            return Err(conflict("builder hold requires the exact hold preview pin"));
        }
        self.pinned_workflow_package(HOLD_PREVIEW_DIGEST)?;
        Ok(node)
    }

    pub(super) fn hold_controller(
        &self,
        node: &StoredNode,
        grant_id: &str,
    ) -> Result<Grant, Failure> {
        let designated = self.query(
            "SELECT 1 AS designated FROM workflow_hold_authority WHERE task_id = ?1 AND grant_id = ?2",
            &[json!(node.id), json!(grant_id)],
        )?;
        if designated.is_empty() {
            return Err(Failure::forbidden());
        }
        self.live_grant(grant_id)?
            .filter(|grant| grant.recipient == self.req.principal && exact_leaf(grant, node))
            .ok_or_else(Failure::forbidden)
    }

    pub(super) fn designate_hold_authority(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        if !self.has_workflow_root()? {
            return Err(Failure::forbidden());
        }
        let input: Designation = self.parse()?;
        let node = self.preview_read_node(&input.task)?;
        if self
            .workflow_pin(&node.id)?
            .is_some_and(|pin| pin["digest"] == crate::workflow_registry::LIFECYCLE_WORKING_DIGEST)
            && self.working_ontology_resume_schema()?
        {
            self.pinned_workflow_package(crate::workflow_registry::LIFECYCLE_WORKING_DIGEST)?;
        } else {
            self.hold_node(&input.task)?;
        }
        validate_id(&input.grant)?;
        self.reject_authorization_designated_grant(&input.grant)?;
        self.reject_coverage_designated_grant(&input.grant)?;
        let grant = self.live_grant(&input.grant)?.ok_or_else(not_found)?;
        if !exact_leaf(&grant, &node) {
            return Err(Failure::bad_request(
                "hold nomination requires an exact task approval leaf",
            ));
        }
        let args = &[json!(input.grant)];
        if let Some(row) = self
            .query(
                "SELECT task_id AS task, grant_id AS grant, designated_by, event_id, recorded_at
             FROM workflow_hold_authority WHERE grant_id = ?1",
                args,
            )?
            .pop()
        {
            if row["task"] != input.task {
                return Err(conflict("grant is already designated on another task"));
            }
            return Ok(row);
        }
        if self.working_integration_authority_used(&input.grant)? {
            return Err(conflict(
                "grant is already designated for a working integration role",
            ));
        }
        if !self
            .query(
                "SELECT 1 AS used FROM workflow_review_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_integration_authority WHERE grant_id = ?1",
                args,
            )?
            .is_empty()
        {
            return Err(conflict(
                "grant is already designated for another workflow role",
            ));
        }
        self.query(
            "INSERT INTO workflow_hold_authority (grant_id, task_id, designated_by, event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             RETURNING task_id AS task, grant_id AS grant, designated_by, event_id, recorded_at",
            &[
                json!(input.grant), json!(input.task), json!(self.req.principal),
                json!(self.req.event_id), json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)
    }

    fn hold_context(&self, task: &str, revision: i64) -> Result<Value, Failure> {
        self.query(
            "SELECT * FROM workflow_hold_builder_context
             WHERE task_id = ?1 AND work_revision = ?2 AND digest = ?3",
            &[json!(task), json!(revision), json!(HOLD_PREVIEW_DIGEST)],
        )?
        .pop()
        .ok_or_else(stale)
    }

    pub(super) fn current_builder_hold(&self, task: &str) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT current.*, hold.observed_generation, hold.active_generation,
                    hold.reason, hold.digest, hold.work_revision, hold.event_id,
                    resolution.event_id AS resolution_event,
                    CASE WHEN hold.active_generation IS NULL THEN 'idle' ELSE resolution.kind END AS resolution
             FROM workflow_attempt_hold_current current
             JOIN workflow_attempt_holds hold USING(task_id, attempt, hold_sequence)
             LEFT JOIN workflow_attempt_hold_resolutions resolution USING(task_id, attempt, hold_sequence)
             WHERE current.task_id = ?1 AND current.attempt = 1",
            &[json!(task)],
        )?.pop())
    }

    pub(super) fn preview_hold_blocker(
        &self,
        node: &StoredNode,
        transition: &str,
    ) -> Result<Option<&'static str>, Failure> {
        if !self.query(
            "SELECT 1 AS later FROM workflow_attempts WHERE task_id = ?1 AND attempt > 1 LIMIT 1",
            &[json!(node.id)],
        )?.is_empty() {
            return Ok(Some("hold_unsupported_attempt"));
        }
        let current = self.current_builder_hold(&node.id)?;
        let status = current.as_ref().and_then(|row| row["status"].as_str());
        let reason = match (transition, status) {
            (REQUEST_HOLD, Some("pending" | "held")) => "hold_already_open",
            (ACKNOWLEDGE_HOLD, Some("pending")) => "hold_checkpoint_required",
            (RESUME_HOLD, Some("held")) => "scoped_hold_resume_required",
            (RESUME_HOLD, Some("pending")) => "hold_checkpoint_or_expiry_required",
            (REQUEST_HOLD, _) => "scoped_hold_authority_required",
            _ => "hold_not_available",
        };
        Ok(Some(reason))
    }

    pub(super) fn hold_blocks_builder(
        &self,
        task: &str,
        attempt: i64,
        digest: &str,
    ) -> Result<Option<&'static str>, Failure> {
        if digest != HOLD_PREVIEW_DIGEST || attempt != 1 {
            return Ok(None);
        }
        let row = self.current_builder_hold(task)?;
        Ok(match row.as_ref().and_then(|row| row["status"].as_str()) {
            Some("pending") => Some("workflow_hold_pending"),
            Some("held") => Some("workflow_on_hold"),
            _ => None,
        })
    }

    pub(super) fn builder_hold_fenced(
        &self,
        task: &str,
        attempt: i64,
        generation: i64,
        digest: &str,
    ) -> Result<bool, Failure> {
        if digest != HOLD_PREVIEW_DIGEST || attempt != 1 {
            return Ok(false);
        }
        Ok(!self
            .query(
                "SELECT 1 AS fenced FROM workflow_attempt_hold_resolutions
             WHERE task_id = ?1 AND attempt = ?2 AND role = ?3 AND fenced_generation = ?4 LIMIT 1",
                &[
                    json!(task),
                    json!(attempt),
                    json!(BUILDER),
                    json!(generation),
                ],
            )?
            .is_empty())
    }

    fn hold_builder_lease(&self, task: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT generation, holder, grant_id, expires_at, event_id, digest, work_revision
             FROM workflow_role_lease_claims
             WHERE task_id = ?1 AND attempt = 1 AND role = ?2 ORDER BY generation DESC LIMIT 1",
                &[json!(task), json!(BUILDER)],
            )?
            .pop())
    }

    fn hold_lease_active(&self, task: &str, lease: &Value) -> Result<bool, Failure> {
        Ok(number(lease, "expires_at")? > self.now_micros
            && !self.builder_hold_fenced(
                task,
                1,
                number(lease, "generation")?,
                HOLD_PREVIEW_DIGEST,
            )?)
    }

    fn replay_hold(
        &self,
        action: Action,
        task: &str,
        sequence: Option<i64>,
        grantee: &str,
        key: &str,
        request: &str,
    ) -> Result<Option<Value>, Failure> {
        let args = &[json!(task), json!(self.req.principal), json!(key)];
        let table = action.table();
        if let Some(row) = self.query(
            &format!("SELECT * FROM {table} WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3"),
            args,
        )?.pop() {
            if row["request_digest"] != request || row["grant_id"] != grantee
                || sequence.is_some_and(|sequence| row["hold_sequence"] != sequence)
            {
                return Err(conflict("workflow operation key was used for different input"));
            }
            return Ok(Some(action.receipt(&row)));
        }
        self.require_unused_preview_key(args)?;
        Ok(None)
    }

    fn evaluate_hold(&self, action: Action, active_lease: bool) -> Result<(), Failure> {
        let package = self.pinned_workflow_package(HOLD_PREVIEW_DIGEST)?;
        let (id, role, event, operation, evidence) = action.rule();
        let rule = package
            .evaluate(
                ARTIFACT_READY,
                role,
                event,
                EventKind::Signed,
                Facts {
                    current_revision: true,
                    phase_ready: matches!(action, Action::Resume),
                    active_role_lease: active_lease,
                    independent_hold_controller: !matches!(action, Action::Acknowledge),
                    ..Facts::default()
                },
                &[evidence].into(),
            )
            .map_err(|_| stale())?;
        if rule.id() != id
            || rule.next_state() != ARTIFACT_READY
            || rule.operation() != Some(operation)
        {
            return Err(Failure::internal());
        }
        Ok(())
    }
}

impl Operation<'_> {
    pub(super) fn open_builder_hold(&self, task: &str, attempt: &str) -> Result<Value, Failure> {
        let attempt = supported_attempt(attempt)?;
        self.require_preview_signed_body()?;
        let input: OpenHold = self.parse()?;
        exact_binding(
            &input.workflow_digest,
            input.expected_revision,
            &input.hold_grant_id,
            &input.idempotency_key,
        )?;
        if input.expected_generation < 0
            || input.reason.trim().is_empty()
            || input.reason.len() > 1024
        {
            return Err(Failure::bad_request(
                "invalid builder hold generation or reason",
            ));
        }
        let node = self.hold_node(task)?;
        let grant = self.hold_controller(&node, &input.hold_grant_id)?;
        let action = Action::Open;
        let request_digest = hash(action.domain(), &self.req.body);
        if let Some(receipt) = self.replay_hold(
            action,
            task,
            None,
            &grant.id,
            &input.idempotency_key,
            &request_digest,
        )? {
            return Ok(receipt);
        }
        let context = self.hold_context(task, input.expected_revision)?;
        let lineage = self.claim_lineage(&grant.id)?;
        controller_independence(&self.req.principal, &lineage, &context)?;
        let current = self.current_builder_hold(task)?;
        let sequence = match current {
            Some(row) if row["status"] == "resumed" => number(&row, "hold_sequence")?
                .checked_add(1)
                .ok_or_else(|| conflict("workflow hold sequence is exhausted"))?,
            Some(_) => return Err(conflict("workflow already has an unresolved builder hold")),
            None => 1,
        };
        let lease = self.hold_builder_lease(task)?;
        let generation = lease
            .as_ref()
            .map(|row| number(row, "generation"))
            .transpose()?
            .unwrap_or(0);
        let deadline = match lease {
            Some(row) if self.hold_lease_active(task, &row)? => {
                if row["digest"] != input.workflow_digest
                    || row["work_revision"] != input.expected_revision
                    || row["holder"] != context["builder"]
                    || row["grant_id"] != context["builder_grant_id"]
                {
                    return Err(stale());
                }
                Some(number(&row, "expires_at")?)
            }
            _ => None,
        };
        if input.expected_generation != generation || input.expected_active != deadline.is_some() {
            return Err(conflict("workflow hold lease observation is stale"));
        }
        self.evaluate_hold(action, deadline.is_some())?;
        let row = self.query(
            "INSERT INTO workflow_attempt_holds
             (task_id, attempt, hold_sequence, digest, work_revision, enrollment_event, role,
              observed_generation, active_generation, deadline_micros, reason, actor, grant_id,
              authority_lineage, event_id, idempotency_key, request_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
             RETURNING *",
            &[
                json!(task), json!(attempt), json!(sequence), json!(input.workflow_digest),
                json!(input.expected_revision), context["enrollment_event"].clone(), json!(BUILDER),
                json!(generation), json!(deadline.map(|_| generation)), json!(deadline), json!(input.reason),
                json!(self.req.principal), json!(grant.id), json!(lineage.to_string()),
                json!(self.req.event_id), json!(input.idempotency_key), json!(request_digest), json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)?;
        Ok(action.receipt(&row))
    }

    pub(super) fn acknowledge_builder_hold(
        &self,
        task: &str,
        attempt: &str,
        sequence: &str,
    ) -> Result<Value, Failure> {
        let attempt = supported_attempt(attempt)?;
        let sequence = attempt_number(sequence)?;
        self.require_preview_signed_body()?;
        let input: AcknowledgeHold = self.parse()?;
        exact_binding(
            &input.workflow_digest,
            input.expected_revision,
            &input.enrollment_grant_id,
            &input.idempotency_key,
        )?;
        if input.lease_generation <= 0 || input.checkpoint.is_some() == input.no_progress {
            return Err(Failure::bad_request(
                "choose a checkpoint or explicit no progress",
            ));
        }
        if let Some(ref artifact) = input.checkpoint {
            artifact.validate()?;
        }
        let node = self.hold_node(task)?;
        let grant = self.hold_builder_authority(
            &node,
            input.expected_revision,
            &input.enrollment_grant_id,
            &self.req.principal,
        )?;
        let action = Action::Acknowledge;
        let request_digest = hash(action.domain(), &self.req.body);
        if let Some(receipt) = self.replay_hold(
            action,
            task,
            Some(sequence),
            &grant.id,
            &input.idempotency_key,
            &request_digest,
        )? {
            return Ok(receipt);
        }
        let context = self.hold_context(task, input.expected_revision)?;
        let hold = self
            .current_builder_hold(task)?
            .filter(|row| {
                row["hold_sequence"] == sequence
                    && row["status"] == "pending"
                    && row["work_revision"] == input.expected_revision
                    && row["active_generation"] == input.lease_generation
            })
            .ok_or_else(stale)?;
        let lease = self
            .hold_builder_lease(task)?
            .filter(|row| {
                row["generation"] == input.lease_generation
                    && row["grant_id"] == grant.id
                    && row["holder"] == self.req.principal
                    && row["expires_at"] == hold["deadline_micros"]
            })
            .ok_or_else(stale)?;
        if !self.hold_lease_active(task, &lease)? {
            return Err(conflict(
                "workflow hold acknowledgement requires the still-live original lease",
            ));
        }
        self.evaluate_hold(action, true)?;
        let checkpoint = input.checkpoint;
        let attestation = checkpoint.as_ref().map(Artifact::evidence);
        let evidence_digest = hash(
            b"workflow-builder-hold-checkpoint-evidence/v1\0",
            json!([
                task,
                attempt,
                sequence,
                HOLD_PREVIEW_DIGEST,
                input.expected_revision,
                input.lease_generation,
                lease["event_id"],
                self.req.principal,
                attestation,
                input.no_progress
            ])
            .to_string()
            .as_bytes(),
        );
        let (kind, base, head, sha256, bytes, patch) = match checkpoint {
            Some(artifact) => (
                "patch",
                json!(artifact.base),
                json!(artifact.head),
                json!(artifact.sha256),
                json!(artifact.patch.len()),
                json!(artifact.patch),
            ),
            None => (
                "no_progress",
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
            ),
        };
        let row = self.query(
            "INSERT INTO workflow_attempt_hold_checkpoints
             (task_id, attempt, hold_sequence, role, lease_generation, digest, work_revision, actor,
              grant_id, authority_lineage, kind, base, head, sha256, bytes, patch, checkpoint_digest,
              event_id, idempotency_key, request_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                     ?16, ?17, ?18, ?19, ?20, ?21) RETURNING *",
            &[
                json!(task), json!(attempt), json!(sequence), json!(BUILDER), json!(input.lease_generation),
                json!(input.workflow_digest), json!(input.expected_revision), json!(self.req.principal),
                json!(grant.id), context["builder_lineage"].clone(), json!(kind), base, head, sha256, bytes,
                patch, json!(evidence_digest), json!(self.req.event_id), json!(input.idempotency_key),
                json!(request_digest), json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)?;
        Ok(action.receipt(&row))
    }

    pub(super) fn resume_builder_hold(
        &self,
        task: &str,
        attempt: &str,
        sequence: &str,
    ) -> Result<Value, Failure> {
        let attempt = supported_attempt(attempt)?;
        let sequence = attempt_number(sequence)?;
        self.require_preview_signed_body()?;
        let input: ResumeHold = self.parse()?;
        exact_binding(
            &input.workflow_digest,
            input.expected_revision,
            &input.hold_grant_id,
            &input.idempotency_key,
        )?;
        let node = self.hold_node(task)?;
        let grant = self.hold_controller(&node, &input.hold_grant_id)?;
        let action = Action::Resume;
        let request_digest = hash(action.domain(), &self.req.body);
        if let Some(receipt) = self.replay_hold(
            action,
            task,
            Some(sequence),
            &grant.id,
            &input.idempotency_key,
            &request_digest,
        )? {
            return Ok(receipt);
        }
        let context = self.hold_context(task, input.expected_revision)?;
        if self
            .work_state(task)?
            .is_some_and(|work| work.pending_revision.is_some())
        {
            return Err(conflict(
                "workflow builder hold cannot resume with a pending revision",
            ));
        }
        if !self.workflow_phase_ready(task)? {
            return Err(conflict("workflow phase or task prerequisite is blocked"));
        }
        let lineage = self.claim_lineage(&grant.id)?;
        controller_independence(&self.req.principal, &lineage, &context)?;
        let builder = field(&context, "builder")?;
        self.hold_builder_authority(
            &node,
            input.expected_revision,
            field(&context, "builder_grant_id")?,
            builder,
        )
        .map_err(|failure| {
            if failure.status == 403 {
                Failure::new(403, "workflow hold builder authority is no longer live")
            } else {
                failure
            }
        })?;
        if !crate::authority::permitted_for(
            self.db,
            self.req.now,
            builder,
            "task",
            &node.path,
            READ,
        )? {
            return Err(Failure::forbidden());
        }
        let mut hold = self
            .current_builder_hold(task)?
            .filter(|row| {
                row["hold_sequence"] == sequence && row["work_revision"] == input.expected_revision
            })
            .ok_or_else(stale)?;
        if hold["status"] == "pending" {
            if number(&hold, "deadline_micros")? > self.now_micros {
                return Err(conflict(
                    "workflow hold is pending its checkpoint or lease expiry",
                ));
            }
            materialize_expiration(self.db, task, sequence, self.now_micros)?;
            hold = self
                .current_builder_hold(task)?
                .ok_or_else(Failure::internal)?;
        }
        if hold["status"] != "held" || hold["hold_sequence"] != sequence {
            return Err(stale());
        }
        if let Some(lease) = self.hold_builder_lease(task)?
            && self.hold_lease_active(task, &lease)?
        {
            return Err(conflict(
                "workflow hold cannot resume while the original lease remains active",
            ));
        }
        self.evaluate_hold(action, false)?;
        let row = self
            .query(
                "INSERT INTO workflow_attempt_hold_resumes
             (task_id, attempt, hold_sequence, digest, work_revision, role, resolution_event,
              last_verified_checkpoint_sequence, actor, grant_id, authority_lineage, event_id,
              idempotency_key, request_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             RETURNING *",
                &[
                    json!(task),
                    json!(attempt),
                    json!(sequence),
                    json!(input.workflow_digest),
                    json!(input.expected_revision),
                    json!(BUILDER),
                    hold["resolution_event"].clone(),
                    hold["last_verified_checkpoint_sequence"].clone(),
                    json!(self.req.principal),
                    json!(grant.id),
                    json!(lineage.to_string()),
                    json!(self.req.event_id),
                    json!(input.idempotency_key),
                    json!(request_digest),
                    json!(self.now_micros),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        Ok(action.receipt(&row))
    }

    pub(super) fn read_builder_hold_checkpoint(
        &self,
        task: &str,
        attempt: &str,
        sequence: &str,
    ) -> Result<Value, Failure> {
        let attempt = supported_attempt(attempt)?;
        let sequence = attempt_number(sequence)?;
        self.hold_node(task)?;
        let row = self.query(
            "SELECT checkpoint.*
             FROM workflow_attempt_holds hold
             LEFT JOIN workflow_attempt_hold_resolutions resolution USING(task_id, attempt, hold_sequence)
             JOIN workflow_attempt_hold_checkpoints checkpoint
               ON checkpoint.task_id = hold.task_id AND checkpoint.attempt = hold.attempt
              AND checkpoint.hold_sequence = COALESCE(resolution.last_verified_checkpoint_sequence,
                 CASE WHEN hold.active_generation IS NULL THEN (
                   SELECT MAX(previous.hold_sequence)
                   FROM workflow_attempt_hold_checkpoints previous
                   WHERE previous.task_id = hold.task_id AND previous.attempt = hold.attempt
                     AND previous.hold_sequence < hold.hold_sequence AND previous.kind = 'patch'
                 ) END)
             WHERE hold.task_id = ?1 AND hold.attempt = ?2 AND hold.hold_sequence = ?3
               AND checkpoint.kind = 'patch'",
            &[json!(task), json!(attempt), json!(sequence)],
        )?.pop().ok_or_else(not_found)?;
        Ok(json!({
            "task": task, "attempt": attempt, "sequence": sequence, "source_sequence": row["hold_sequence"],
            "workflow_digest": row["digest"], "work_revision": row["work_revision"],
            "event_id": row["event_id"], "checkpoint_digest": row["checkpoint_digest"],
            "checkpoint": {"base": row["base"], "head": row["head"], "patch": row["patch"], "sha256": row["sha256"]},
        }))
    }
}

fn materialize_expiration(
    db: &dyn crate::Db,
    task: &str,
    sequence: i64,
    now: i64,
) -> Result<(), Failure> {
    db.query(
        "INSERT INTO workflow_attempt_hold_resolutions
         (task_id, attempt, hold_sequence, role, fenced_generation, kind, checkpoint_event,
          last_verified_checkpoint_sequence, event_id, deadline_micros, recorded_at)
         SELECT hold.task_id, hold.attempt, hold.hold_sequence, hold.role, hold.active_generation,
                'expired_unconfirmed', NULL, current.last_verified_checkpoint_sequence,
                'system-hold-expiry:' || json_array(hold.task_id, hold.attempt, hold.hold_sequence,
                                                   hold.active_generation, hold.deadline_micros),
                hold.deadline_micros, ?3
         FROM workflow_attempt_hold_current current
         JOIN workflow_attempt_holds hold USING(task_id, attempt, hold_sequence)
         WHERE current.task_id = ?1 AND current.attempt = 1 AND current.hold_sequence = ?2
           AND current.status = 'pending' AND current.deadline_micros <= ?3",
        &[json!(task), json!(sequence), json!(now)],
    )
    .map_err(|_| Failure::internal())?;
    Ok(())
}

pub const HOLD_SCHEMA_VERSION: u32 = 30;
const MICROS_PER_SECOND: i64 = 1_000_000;
const HOLD_EXPIRY_BATCH: i64 = 128;

/// Return the next pending hold deadline, rounded up to the hosts' alarm unit.
pub fn next_builder_hold_deadline(db: &dyn crate::Db) -> Result<Option<i64>, Failure> {
    let row = db
        .query(
            "SELECT deadline_micros FROM workflow_attempt_hold_current
         WHERE status = 'pending' ORDER BY deadline_micros, task_id, attempt LIMIT 1",
            &[],
        )
        .map_err(|_| Failure::internal())?
        .pop();
    row.map(|row| {
        let micros = number(&row, "deadline_micros")?;
        // Deadlines are positive Unix microseconds.
        Ok((micros - 1) / MICROS_PER_SECOND + 1)
    })
    .transpose()
}

/// Materialize one bounded batch inside the caller's project transaction.
pub fn expire_due_builder_holds(db: &dyn crate::Db, now_micros: i64) -> Result<(), Failure> {
    let due = db
        .query(
            "SELECT task_id, hold_sequence FROM workflow_attempt_hold_current
         WHERE status = 'pending' AND deadline_micros <= ?1
         ORDER BY deadline_micros, task_id, attempt LIMIT ?2",
            &[json!(now_micros), json!(HOLD_EXPIRY_BATCH)],
        )
        .map_err(|_| Failure::internal())?;
    for hold in due {
        materialize_expiration(
            db,
            field(&hold, "task_id")?,
            number(&hold, "hold_sequence")?,
            now_micros,
        )?;
    }
    Ok(())
}
