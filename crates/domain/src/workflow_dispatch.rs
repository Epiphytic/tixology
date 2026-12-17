use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::execution_capabilities::WorkerSelection;

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{StoredNode, not_found, tree},
    watch::{DispatchScope, DispatchStage, task_readable},
    worker_selection::{Filter, query_selection},
    workflow_registry::{StagedProfile, hex_digest},
    workflow_schedule::ScheduleStage,
};

const REPLAY_WINDOW: i64 = 2_048;
const PAGE_SIZE: i64 = 64;
const STATE_BASE: &str = "https://tixology.dev/workflows/reviewed-build#";

fn dispatch_query(query: &str) -> Result<(String, Option<WorkerSelection>), Failure> {
    let mut parameters = Vec::new();
    let mut selection = None;
    for parameter in query.split('&') {
        if let Some(value) = parameter.strip_prefix("worker_selection=") {
            if selection.is_some() {
                return Err(Failure::bad_request("duplicate worker selection query"));
            }
            selection = Some(query_selection(value)?);
        } else {
            parameters.push(parameter);
        }
    }
    Ok((parameters.join("&"), selection))
}

struct CursorScope([u8; 32]);

impl CursorScope {
    fn new(project: &str, actor: &str, scope: &DispatchScope) -> Self {
        Self::with_selection(project, actor, scope, None, None)
    }

    fn with_selection(
        project: &str,
        actor: &str,
        scope: &DispatchScope,
        selection: Option<&WorkerSelection>,
        revision: Option<u64>,
    ) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"tixology-workflow-dispatch-v1\0");
        for part in [
            project,
            actor,
            &scope.phase,
            scope.stage.name(),
            scope.task.as_deref().unwrap_or(""),
        ] {
            hash.update(part.as_bytes());
            hash.update(b"\0");
        }
        if let Some(selection) = selection {
            hash.update(json!([selection, revision]).to_string());
        }
        Self(hash.finalize().into())
    }

    fn cursor(&self, sequence: i64) -> String {
        format!("v1.{sequence}.{}", hex_digest(&self.0))
    }

    fn sequence(&self, cursor: &str) -> Result<i64, Failure> {
        let invalid = || Failure::bad_request("invalid workflow dispatch cursor for this scope");
        let mut fields = cursor.split('.');
        let (Some("v1"), Some(raw), Some(key), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(invalid());
        };
        if key != hex_digest(&self.0) {
            return Err(invalid());
        }
        let sequence = raw.parse::<i64>().map_err(|_| invalid())?;
        if sequence < 0 || sequence.to_string() != raw {
            return Err(invalid());
        }
        Ok(sequence)
    }
}

fn state_matches(stage: DispatchStage, state: &str) -> bool {
    let Some(state) = state.strip_prefix(STATE_BASE) else {
        return false;
    };
    match stage {
        DispatchStage::Build => matches!(
            state,
            "enrollment"
                | "ready"
                | "claimed"
                | "in-progress"
                | "committed"
                | "rework-enrollment"
                | "hold-requested"
                | "builder-hold-unconfirmed"
                | "on-hold"
        ),
        DispatchStage::Review => {
            matches!(
                state,
                "ontology-ready"
                    | "ontology-in-review"
                    | "technical-review-ready"
                    | "technical-in-review"
                    | "approval-request-ready"
                    | "waiting-for-approval"
            ) || state.starts_with("ontology-in-review-hold")
                || state.starts_with("technical-in-review-hold")
        }
        DispatchStage::Integration => {
            matches!(state, "ready-to-push" | "integrating" | "closeout-ready")
                || state.starts_with("integrating-hold-")
        }
    }
}

pub(super) fn phase_status_stage(state: &str) -> Option<&'static str> {
    [
        DispatchStage::Build,
        DispatchStage::Review,
        DispatchStage::Integration,
    ]
    .into_iter()
    .find(|stage| state_matches(*stage, state))
    .map(DispatchStage::name)
}

impl Operation<'_> {
    pub(super) fn phase_status_dispatch_ready(
        &self,
        phase: &str,
    ) -> Result<std::collections::BTreeSet<(String, &'static str)>, Failure> {
        let mut ready = std::collections::BTreeSet::new();
        for stage in [
            DispatchStage::Build,
            DispatchStage::Review,
            DispatchStage::Integration,
        ] {
            let scope = DispatchScope {
                phase: phase.into(),
                stage,
                task: None,
            };
            for row in self.dispatch_snapshot(&scope, &Filter::new(self, None)?)?.0 {
                let id = row["task_id"].as_str().ok_or_else(Failure::internal)?;
                ready.insert((id.into(), stage.name()));
            }
        }
        Ok(ready)
    }

    pub(super) fn read_workflow_dispatch(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let query = self
            .req
            .route
            .split_once('?')
            .ok_or_else(|| Failure::bad_request("workflow dispatch requires phase and stage"))?
            .1;
        let (query, selection) = dispatch_query(query)?;
        let (scope, cursor) = DispatchScope::parse(&query, true)?;
        let phase_path =
            scope.authorize(self.db, &self.req.principal, self.req.now, self.evidence)?;
        let filter = Filter::new(self, selection.clone())?;
        let binding = if selection.is_some() {
            CursorScope::with_selection(
                self.project,
                &self.req.principal,
                &scope,
                selection.as_ref(),
                filter.policy_revision(self),
            )
        } else {
            CursorScope::new(self.project, &self.req.principal, &scope)
        };
        let current = self
            .query(
                "SELECT COALESCE(MAX(sequence),0) AS sequence FROM workflow_handoff_notifications",
                &[],
            )?
            .pop()
            .and_then(|row| row["sequence"].as_i64())
            .ok_or_else(Failure::internal)?;
        let previous = cursor.map(|cursor| binding.sequence(cursor)).transpose()?;

        if let Some(previous) = previous
            && previous <= current
            && current - previous <= REPLAY_WINDOW
        {
            let mut events = Vec::new();
            let mut position = previous;
            let rows = self.query(
                "SELECT event.sequence, event.task_id, event.workflow_digest, event.work_revision,
                        event.transition, event.from_state, event.to_state, event.event_id,
                        event.recorded_at, n.path,
                        EXISTS (SELECT 1 FROM workflow_phase_members member
                                WHERE member.task_id = n.id AND member.phase_id = ?4) AS phase_member
                   FROM workflow_handoff_notifications event JOIN nodes n ON n.id = event.task_id
                  WHERE event.sequence > ?1 AND event.sequence <= ?2
                  ORDER BY event.sequence LIMIT ?3",
                &[json!(previous), json!(current), json!(PAGE_SIZE), json!(scope.phase)],
            )?;
            let more = rows.len() == PAGE_SIZE as usize;
            for mut row in rows {
                position = row["sequence"].as_i64().ok_or_else(Failure::internal)?;
                let path = row["path"].as_str().ok_or_else(Failure::internal)?;
                if row["phase_member"] != 1
                    || !path.starts_with(&phase_path)
                    || scope.task.as_ref().is_some_and(|id| row["task_id"] != *id)
                    || !["from_state", "to_state"].iter().any(|key| {
                        row[key]
                            .as_str()
                            .is_some_and(|state| state_matches(scope.stage, state))
                    })
                    || !task_readable(
                        self.db,
                        &self.req.principal,
                        path,
                        self.req.now,
                        self.evidence,
                    )?
                {
                    continue;
                }
                let fields = row.as_object_mut().ok_or_else(Failure::internal)?;
                fields.remove("path");
                fields.remove("phase_member");
                fields.remove("sequence");
                events.push(row);
            }
            let position = if more { position } else { current };
            return Ok(json!({
                "type": "replay", "cursor": binding.cursor(position), "events": events, "more": position < current,
            }));
        }

        let (tasks, expiry_alerts) = self.dispatch_snapshot(&scope, &filter)?;
        let live = self.dispatch_live(&scope)?;
        Ok(json!({
            "type": if previous.is_none() { "snapshot" } else { "resync_required" },
            "cursor": binding.cursor(current), "tasks": tasks, "live": live,
            "expiry_alerts": expiry_alerts,
        }))
    }

    pub(super) fn explain_workflow_dispatch(&self, view: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let query = self
            .req
            .route
            .split_once('?')
            .ok_or_else(|| Failure::bad_request("workflow dispatch requires phase and stage"))?
            .1;
        let (query, selection) = dispatch_query(query)?;
        let (scope, _) = DispatchScope::parse(&query, false)?;
        if view == "why" && scope.task.is_none() {
            return Err(Failure::bad_request("workflow why requires a task"));
        }
        let phase_path =
            match scope.authorize(self.db, &self.req.principal, self.req.now, self.evidence) {
                Err(failure) if view == "why" && failure.status == 403 => return Err(not_found()),
                result => result?,
            };
        let filter = Filter::new(self, selection)?;
        let (ready, expiries) = self.dispatch_snapshot(&scope, &filter)?;
        let live = self.dispatch_live(&scope)?;
        if view == "explain" {
            let mut tasks = Vec::with_capacity(ready.len());
            for candidate in &ready {
                let id = candidate["task_id"]
                    .as_str()
                    .ok_or_else(Failure::internal)?;
                tasks.push(json!({"task":candidate,"explanation":
                    self.explain_dispatch_task(&scope,id,Some(candidate),None,false,&filter)?}));
            }
            let mut resumable = Vec::with_capacity(live.len());
            for lease in &live {
                let id = lease["task_id"].as_str().ok_or_else(Failure::internal)?;
                resumable.push(json!({"task":lease,"explanation":
                    self.explain_dispatch_task(&scope,id,None,Some(lease),false,&filter)?}));
            }
            return Ok(json!({"tasks":tasks,"live":resumable,"expiry_alerts":expiries}));
        }
        if let Some(task) = scope.task.as_deref() {
            let explanation = self.explain_dispatch_task(
                &scope,
                task,
                ready.iter().find(|row| row["task_id"] == task),
                live.iter().find(|row| row["task_id"] == task),
                expiries.iter().any(|row| row["task_id"] == task),
                &filter,
            )?;
            return if view == "why" {
                Ok(explanation)
            } else if explanation["eligible"] == true || explanation["resumable"] == true {
                Ok(json!({"tasks":[],"truncated":false}))
            } else {
                Ok(json!({"tasks":[explanation],"truncated":false}))
            };
        }

        let branches = self.read_branches()?;
        let mut tasks = Vec::new();
        let mut truncated = false;
        let rows = self.query(
            "SELECT n.id,pin.state FROM workflow_phase_members member JOIN nodes n ON n.id=member.task_id
             JOIN task_workflow_pins pin ON pin.task_id=n.id
             WHERE member.phase_id=?1 AND n.task_open=1
               AND substr(n.path,1,length(?4))=?4 AND EXISTS (
               SELECT 1 FROM json_each(?2) branch WHERE substr(n.path,1,length(branch.value))=branch.value
             ) ORDER BY n.path LIMIT ?3",
            &[json!(scope.phase),json!(json!(branches).to_string()),json!(PAGE_SIZE+1),json!(phase_path)],
        )?;
        for (index, row) in rows.into_iter().enumerate() {
            if index == PAGE_SIZE as usize {
                truncated = true;
                break;
            }
            let task = row["id"].as_str().ok_or_else(Failure::internal)?;
            let state = row["state"].as_str().ok_or_else(Failure::internal)?;
            if !state_matches(scope.stage, state)
                || ready.iter().any(|candidate| candidate["task_id"] == task)
                || live.iter().any(|lease| lease["task_id"] == task)
            {
                continue;
            }
            tasks.push(self.explain_dispatch_task(
                &scope,
                task,
                None,
                None,
                expiries.iter().any(|row| row["task_id"] == task),
                &filter,
            )?);
        }
        Ok(json!({"tasks":tasks,"truncated":truncated}))
    }

    fn explain_dispatch_task(
        &self,
        scope: &DispatchScope,
        id: &str,
        ready: Option<&Value>,
        live: Option<&Value>,
        expired: bool,
        filter: &Filter,
    ) -> Result<Value, Failure> {
        use crate::dispatch_explanation::blocker;
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let pin = self.workflow_pin(id)?;
        let state = pin.as_ref().and_then(|pin| pin["state"].as_str());
        let stage_active = state.is_some_and(|state| state_matches(scope.stage, state));
        let work_revision = self.effective_work_revision(id)?.unwrap_or(node.version);
        let pending = ready.is_none() && live.is_none();
        let schedule_stage = match scope.stage {
            DispatchStage::Build => ScheduleStage::Build,
            DispatchStage::Review => ScheduleStage::Review,
            DispatchStage::Integration => ScheduleStage::Integration,
        };
        let projection = if pending && stage_active {
            Some(self.read_workflow(id)?)
        } else {
            None
        };
        let step = projection
            .as_ref()
            .and_then(|workflow| workflow["steps"].as_array())
            .into_iter()
            .flatten()
            .find(|step| ScheduleStage::from_step(step) == Some(schedule_stage));
        let stage_roles = stage_roles(scope.stage);
        let inferred_role = if stage_active
            && matches!(scope.stage, DispatchStage::Review)
            && state.is_some_and(|state| {
                state.strip_prefix(STATE_BASE).is_some_and(|state| {
                    state.starts_with("technical-")
                        || state == "waiting-for-approval"
                        || state == "approval-request-ready"
                })
            }) {
            stage_roles[1]
        } else {
            stage_roles[0]
        };
        let role = ready
            .and_then(|row| row["claim_role"].as_str())
            .or_else(|| live.and_then(|row| row["role"].as_str()))
            .or_else(|| {
                step.and_then(|step| step["role"].as_str())
                    .filter(|role| stage_roles.contains(role))
            })
            .unwrap_or(inferred_role);
        let mut lease =
            live.map(|row| json!({"expires_at_micros":row["expires_at"],"held_by_caller":true}));
        let mut reasons = Vec::new();
        if pending {
            reasons.extend(filter.reason(self, &node.document));
            reasons.extend(self.dispatch_deferral_blocker(id)?);
            if matches!(scope.stage, DispatchStage::Build) {
                reasons.extend(self.dispatch_policy_blocker(id)?);
            }
            if !self.workflow_phase_ready(id)? {
                reasons.push(blocker(
                    "prerequisite",
                    "inspect_task_and_phase_prerequisites",
                ));
            }
            if expired {
                reasons.push(blocker("expired_role_lease", "recover_workflow_lease"));
            }
            if !stage_active {
                reasons.push(blocker("workflow_stage_inactive", "inspect_workflow"));
            } else if let Some(pin) = &pin {
                lease = self.query(
                    "SELECT effective_expires_at AS expires_at_micros, holder = ?6 AS own
                     FROM workflow_working_lease_fences
                     WHERE task_id=?1 AND role=?2 AND digest=?3 AND work_revision=?4 AND active_until>?5
                     ORDER BY generation DESC LIMIT 1",
                    &[json!(id),json!(role),pin["digest"].clone(),json!(work_revision),
                      json!(self.now_micros),json!(self.req.principal)],
                )?.pop().map(|row| json!({
                    "expires_at_micros":row["expires_at_micros"],"held_by_caller": row["own"] == 1,
                }));
                if lease.is_some() {
                    reasons.push(blocker("active_role_lease", "wait_for_lease_release"));
                }
            }
            if reasons.is_empty()
                && let Some(step) = step
            {
                if let Some(code) = step["unavailable"].as_str() {
                    let mut reason = blocker("workflow_step_unavailable", "inspect_workflow");
                    reason["step_reason"] = json!(code);
                    reasons.push(reason);
                } else if let Some(grant) = step["grant_id"].as_str() {
                    if !self.dispatch_role_grant_live(scope.stage, &node.path, grant)? {
                        reasons.push(blocker("role_authority", "request_role_grant"));
                    } else if !self.schedule_has_capacity(id, schedule_stage, false)? {
                        reasons.push(blocker("schedule_capacity", "wait_for_capacity"));
                    } else if !self.dispatch_budget_available(
                        id,
                        &node.path,
                        role,
                        u64::try_from(work_revision).map_err(|_| Failure::internal())?,
                        1,
                    )? {
                        reasons.push(blocker("dispatch_budget", "check_workflow_budget"));
                    }
                }
            }
            if reasons.is_empty() {
                reasons.push(blocker("dispatch_unavailable", "inspect_workflow"));
            }
        }
        let action = if live.is_some() {
            "resume_dispatch"
        } else if ready.is_some_and(|row| row["requires_provider_observation"] == true) {
            "provide_integration_observation"
        } else if ready.is_some() {
            "dispatch"
        } else {
            reasons[0]["next_action"]
                .as_str()
                .ok_or_else(Failure::internal)?
        };
        Ok(json!({
            "id":id,"path":node.path,"stage":scope.stage.name(),"phase":scope.phase,"role":role,
            "workflow_state":pin.as_ref().map(|value| &value["state"]),
            "observed_at":self.req.now,"node_version":node.version,
            "work_revision":work_revision,
            "lease":lease,
            "eligible":ready.is_some(),"resumable":live.is_some(),"next_action":action,"blockers":reasons,
        }))
    }

    fn dispatch_snapshot(
        &self,
        scope: &DispatchScope,
        filter: &Filter,
    ) -> Result<(Vec<Value>, Vec<Value>), Failure> {
        self.require_preview_signed_body()?;
        let (candidates, alerts) =
            self.dispatch_candidates(scope, &[scope.stage], true, Some(filter))?;
        let mut ready = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if !self.yield_dispatch_slot(scope.stage, &candidate)? {
                ready.push(candidate);
            }
        }
        Ok((ready, alerts))
    }

    fn dispatch_candidates(
        &self,
        scope: &DispatchScope,
        stages: &[DispatchStage],
        require_capacity: bool,
        filter: Option<&Filter>,
    ) -> Result<(Vec<Value>, Vec<Value>), Failure> {
        let mut schedule = self.scoped_phase_candidates(
            &scope.phase,
            scope.task.as_deref(),
            require_capacity,
            filter,
        )?;
        let scoped = |snapshot: &mut Value, key: &str| -> Result<Vec<Value>, Failure> {
            let rows = snapshot
                .get_mut(key)
                .and_then(Value::as_array_mut)
                .ok_or_else(Failure::internal)?;
            Ok(std::mem::take(rows)
                .into_iter()
                .filter(|row| {
                    stages.iter().any(|stage| row["stage"] == stage.name())
                        && scope.task.as_ref().is_none_or(|id| row["task_id"] == *id)
                })
                .collect())
        };
        let mut tasks = Vec::new();
        for mut row in scoped(&mut schedule, "ready")? {
            let stage = selected_stage(&row, stages)?;
            let task = row["task_id"].as_str().ok_or_else(Failure::internal)?;
            let grant = row["step"]["grant_id"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            let node = self.load_node(task)?;
            if !self.dispatch_role_grant_live(stage, &node.path, grant)?
                || (matches!(stage, DispatchStage::Build)
                    && !self.lifecycle_claim_eligible(task)?)
            {
                continue;
            }
            if !self.dispatch_budget_available(
                task,
                &node.path,
                row["claim_role"].as_str().ok_or_else(Failure::internal)?,
                row["work_revision"]
                    .as_u64()
                    .ok_or_else(Failure::internal)?,
                1,
            )? {
                continue;
            }
            if matches!(stage, DispatchStage::Integration)
                && row["workflow_digest"]
                    .as_str()
                    .and_then(StagedProfile::recognize)
                    .and_then(StagedProfile::working_approval_gate)
                    == Some(true)
            {
                row["requires_provider_observation"] = json!(true);
            }
            tasks.push(row);
        }
        Ok((tasks, scoped(&mut schedule, "expiry_alerts")?))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRequest {
    phase: String,
    stage: Option<DispatchStage>,
    stages: Option<Vec<DispatchStage>>,
    task: Option<String>,
    lease_seconds: i64,
    operation_key: String,
    provider_observation: Option<Value>,
    worker_selection: Option<WorkerSelection>,
}

impl ClaimRequest {
    fn accepted_stages(&self) -> Result<Vec<DispatchStage>, Failure> {
        let requested = match (self.stage, self.stages.as_deref()) {
            (Some(stage), None) => return Ok(vec![stage]),
            (None, Some(stages)) if !stages.is_empty() => stages,
            _ => {
                return Err(Failure::bad_request(
                    "workflow dispatch requires exactly one stage selector",
                ));
            }
        };
        let stages: Vec<_> = [
            DispatchStage::Integration,
            DispatchStage::Review,
            DispatchStage::Build,
        ]
        .into_iter()
        .filter(|stage| requested.contains(stage))
        .collect();
        if stages.len() != requested.len() {
            return Err(Failure::bad_request(
                "workflow dispatch stages must be distinct",
            ));
        }
        Ok(stages)
    }
}

fn claim_payload(row: &Value, input: &ClaimRequest, stage: DispatchStage) -> Value {
    let step = &row["step"];
    let key = hex_digest(
        &Sha256::digest(format!(
            "tixology-workflow-dispatch-claim-v1\0{}",
            input.operation_key
        ))
        .into(),
    );
    let mut body = json!({
        "workflow_digest": row["workflow_digest"],
        "expected_revision": row["work_revision"],
        "expected_sequence": step["expected_sequence"],
        "expected_generation": step["expected_generation"],
        "lease_seconds": input.lease_seconds,
        "idempotency_key": key,
    });
    match stage {
        DispatchStage::Build => {
            body["attempt"] = json!(1);
            body["role"] = row["claim_role"].clone();
            body["expected_state"] = row["expected_state"].clone();
            body["enrollment_grant_id"] = step["grant_id"].clone();
        }
        DispatchStage::Review => {
            body["attempt"] = json!(1);
            body["role"] = row["claim_role"].clone();
            body["expected_state"] = row["expected_state"].clone();
            body["review_grant_id"] = step["grant_id"].clone();
            for field in [
                "enrollment_event_id",
                "artifact_event_id",
                "ontology_event_id",
            ] {
                if let Some(value) = step.get(field) {
                    body[field] = value.clone();
                }
            }
        }
        DispatchStage::Integration => {
            for field in ["grant_id", "authorization_event_id", "approval_digest"] {
                body[field] = step[field].clone();
            }
            if let Some(observation) = &input.provider_observation {
                body["provider_observation"] = observation.clone();
            }
        }
    }
    body
}

fn selected_stage(row: &Value, stages: &[DispatchStage]) -> Result<DispatchStage, Failure> {
    stages
        .iter()
        .copied()
        .find(|stage| row["stage"] == stage.name())
        .ok_or_else(Failure::internal)
}

fn stage_roles(stage: DispatchStage) -> [&'static str; 2] {
    const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
    const INTEGRATOR: &str = "https://tixology.dev/workflows/reviewed-build#integrator";
    match stage {
        DispatchStage::Build => [BUILDER, BUILDER],
        DispatchStage::Review => [
            "https://tixology.dev/workflows/reviewed-build#ontology-reviewer",
            "https://tixology.dev/workflows/reviewed-build#technical-reviewer",
        ],
        DispatchStage::Integration => [INTEGRATOR, INTEGRATOR],
    }
}

fn role_stage(role: &str) -> Option<DispatchStage> {
    [
        DispatchStage::Build,
        DispatchStage::Review,
        DispatchStage::Integration,
    ]
    .into_iter()
    .find(|stage| stage_roles(*stage).contains(&role))
}

impl Operation<'_> {
    pub(super) fn active_brief_role_lease(&self, node: &StoredNode) -> Result<Value, Failure> {
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let mut rows = self.query(
            "SELECT lease.role, lease.digest, lease.work_revision, lease.generation, lease.event_id,
                    lease.grant_id, lease.effective_expires_at AS expires_at, pin.state
               FROM workflow_working_role_leases entry
               JOIN workflow_working_lease_fences lease ON lease.event_id = entry.event_id
               JOIN task_workflow_pins pin ON pin.task_id = lease.task_id AND pin.digest = lease.digest
               JOIN task_work_state work ON work.task_id = pin.task_id
                    AND work.effective_revision = lease.work_revision
               JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1
              WHERE entry.task_id = ?1 AND entry.holder = ?2
                AND entry.recorded_at <= ?3 AND lease.active_until > ?3
                AND NOT EXISTS (
                    SELECT 1 FROM workflow_working_role_leases newer
                     WHERE newer.task_id = entry.task_id AND newer.role = entry.role
                       AND newer.generation > entry.generation
                )
              LIMIT 2",
            &[json!(node.id), json!(self.req.principal), json!(self.now_micros)],
        )?;
        let lease = rows
            .pop()
            .filter(|_| rows.is_empty())
            .ok_or_else(not_found)?;
        let role = lease["role"].as_str().ok_or_else(Failure::internal)?;
        let stage = role_stage(role).ok_or_else(not_found)?;
        let state = lease["state"].as_str().ok_or_else(Failure::internal)?;
        let grant = lease["grant_id"].as_str().ok_or_else(Failure::internal)?;
        let digest = lease["digest"].as_str().ok_or_else(Failure::internal)?;
        if !state_matches(stage, state)
            || !self.dispatch_role_grant_live(stage, &node.path, grant)?
            || !self
                .qualified_staged_profile(digest)?
                .is_some_and(StagedProfile::supports_working_roles)
        {
            return Err(not_found());
        }
        self.require_preview_signed_body()?;
        Ok(lease)
    }

    pub(super) fn dispatch_role_grant_live(
        &self,
        stage: DispatchStage,
        path: &str,
        grant_id: &str,
    ) -> Result<bool, Failure> {
        let action = match stage {
            DispatchStage::Build => crate::authority::CLAIM,
            _ => crate::authority::APPROVE,
        };
        Ok(self.live_grant(grant_id)?.is_some_and(|grant| {
            grant.recipient == self.req.principal
                && grant.tree == "task"
                && path.starts_with(&grant.branch)
                && grant.actions & action != 0
        }))
    }

    fn dispatch_live(&self, scope: &DispatchScope) -> Result<Vec<Value>, Failure> {
        let [first, second] = stage_roles(scope.stage);
        let rows = self.query(
            "SELECT lease.task_id, lease.role, lease.digest AS workflow_digest,
                    lease.work_revision, lease.generation, lease.event_id, lease.grant_id,
                    lease.effective_expires_at AS expires_at, pin.state, n.path
               FROM workflow_working_role_leases entry
               JOIN workflow_working_lease_fences lease ON lease.event_id = entry.event_id
               JOIN task_workflow_pins pin ON pin.task_id = lease.task_id AND pin.digest = lease.digest
               JOIN task_work_state work ON work.task_id = pin.task_id
                    AND work.effective_revision = lease.work_revision
               JOIN workflow_phase_members member ON member.task_id = pin.task_id
               JOIN nodes n ON n.id = pin.task_id
              WHERE entry.holder = ?1 AND entry.role IN (?2, ?3) AND member.phase_id = ?4
                AND lease.active_until > ?5 AND n.task_open = 1
                AND (?6 IS NULL OR n.id = ?6)
              ORDER BY lease.task_id, lease.role LIMIT 65",
            &[
                json!(self.req.principal), json!(first), json!(second), json!(scope.phase),
                json!(self.now_micros), json!(scope.task),
            ],
        )?;
        if rows.len() > 64 {
            return Err(Failure::new(
                413,
                "workflow dispatch live lease bound exceeded",
            ));
        }
        let mut live = Vec::new();
        for mut row in rows {
            let path = row["path"].as_str().ok_or_else(Failure::internal)?;
            let grant_id = row["grant_id"].as_str().ok_or_else(Failure::internal)?;
            let task = row["task_id"].as_str().ok_or_else(Failure::internal)?;
            if !self.permitted("task", path, crate::authority::READ)?
                || !self.dispatch_role_grant_live(scope.stage, path, grant_id)?
                || (matches!(scope.stage, DispatchStage::Build)
                    && !self.lifecycle_claim_eligible(task)?)
            {
                continue;
            }
            row.as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("path");
            row["stage"] = json!(scope.stage.name());
            live.push(row);
        }
        Ok(live)
    }

    pub(super) fn claim_workflow_dispatch(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let input: ClaimRequest = self.parse()?;
        crate::validate_id(&input.phase)?;
        crate::validate_id(&input.operation_key)?;
        if let Some(task) = &input.task {
            crate::validate_id(task)?;
        }
        if !(1..=300).contains(&input.lease_seconds) {
            return Err(Failure::bad_request(
                "workflow dispatch requires a lease of 1 to 300 seconds",
            ));
        }
        let stages = input.accepted_stages()?;
        if input.provider_observation.is_some()
            && (stages != [DispatchStage::Integration] || input.task.is_none())
        {
            return Err(Failure::bad_request(
                "provider observation requires a specific integration task",
            ));
        }
        let scope = DispatchScope {
            phase: input.phase.clone(),
            task: input.task.clone(),
            stage: stages[0],
        };
        scope.authorize(self.db, &self.req.principal, self.req.now, self.evidence)?;
        let digest = hex_digest(&Sha256::digest(&self.req.body).into());
        if let Some(entry) = self
            .query(
                "SELECT request_digest, task_id, role, stage, adapter_body, resumed_receipt FROM workflow_dispatch_claims
               WHERE actor = ?1 AND operation_key = ?2",
                &[json!(self.req.principal), json!(input.operation_key)],
            )?
            .pop()
        {
            if entry["request_digest"] != digest {
                return Err(Failure::new(
                    409,
                    "workflow dispatch operation key already used",
                ));
            }
            let stage = selected_stage(&entry, &stages)?;
            let mut exact_scope = scope.clone();
            exact_scope.stage = stage;
            exact_scope.task = Some(
                entry["task_id"]
                    .as_str()
                    .ok_or_else(Failure::internal)?
                    .to_owned(),
            );
            exact_scope.authorize(self.db, &self.req.principal, self.req.now, self.evidence)?;
            if let Some(saved) = entry["resumed_receipt"].as_str() {
                let receipt: Value = serde_json::from_str(saved).map_err(|_| Failure::internal())?;
                let task = exact_scope.task.as_deref().ok_or_else(Failure::internal)?;
                let node = self.load_node(task)?;
                let grant = receipt["lease"]["grant_id"].as_str().ok_or_else(Failure::internal)?;
                if !self.dispatch_role_grant_live(stage, &node.path, grant)? {
                    return Err(Failure::forbidden());
                }
                return Ok(receipt);
            }
            let body = entry["adapter_body"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            return self.apply_dispatch_claim(&entry, stage, body.as_bytes(), None);
        }

        if stages.len() > 1 {
            self.clear_dispatch_waiter(&scope, true)?;
        }
        for &stage in &stages {
            let live_scope = DispatchScope {
                stage,
                ..scope.clone()
            };
            if let Some(live) = self.dispatch_live(&live_scope)?.into_iter().next() {
                let receipt = json!({
                    "task_id": live["task_id"], "stage": stage.name(), "role": live["role"],
                    "workflow_digest": live["workflow_digest"], "work_revision": live["work_revision"],
                    "lease": live, "resumed": true,
                });
                let bytes = serde_json::to_string(&receipt).map_err(|_| Failure::internal())?;
                self.record_dispatch_claim(&input, &digest, &receipt, stage, None, Some(&bytes))?;
                return Ok(receipt);
            }
        }
        let filter = Filter::new(self, input.worker_selection.clone())?;
        let (candidates, _) = self.dispatch_candidates(&scope, &stages, true, Some(&filter))?;
        let mut tasks = Vec::new();
        for candidate in candidates {
            let task = candidate["task_id"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            let node = self.load_node(task)?;
            if !self.dispatch_budget_available(
                task,
                &node.path,
                candidate["claim_role"]
                    .as_str()
                    .ok_or_else(Failure::internal)?,
                candidate["work_revision"]
                    .as_u64()
                    .ok_or_else(Failure::internal)?,
                input.lease_seconds as u64,
            )? {
                continue;
            }
            if !self.yield_dispatch_slot(selected_stage(&candidate, &stages)?, &candidate)? {
                tasks.push(candidate);
            }
        }
        let mut requires_provider = false;
        let candidate = tasks.into_iter().find(|row| {
            if row["requires_provider_observation"] == true && input.provider_observation.is_none()
            {
                requires_provider = true;
                return false;
            }
            true
        });
        let Some(row) = candidate else {
            if requires_provider && input.task.is_some() {
                return Err(Failure::new(
                    409,
                    "the selected integration task requires fresh provider observation",
                ));
            }
            self.record_dispatch_waiter(&scope, &stages, input.lease_seconds as u64, &filter)?;
            return Ok(json!({"task_id": null, "lease": null}));
        };
        let stage = selected_stage(&row, &stages)?;
        let body = claim_payload(&row, &input, stage);
        let bytes = serde_json::to_string(&body).map_err(|_| Failure::internal())?;
        let entry = json!({"task_id": row["task_id"], "role": row["claim_role"]});
        let response = self.apply_dispatch_claim(&entry, stage, bytes.as_bytes(), Some(&filter))?;
        self.record_dispatch_claim(&input, &digest, &entry, stage, Some(&bytes), None)?;
        Ok(response)
    }

    /// A capacity-blocked signed poll demonstrates current demand. An idle
    /// heartbeat or a read-only watch alone cannot hold back another worker.
    fn record_dispatch_waiter(
        &self,
        scope: &DispatchScope,
        stages: &[DispatchStage],
        lease_seconds: u64,
        filter: &Filter,
    ) -> Result<(), Failure> {
        if stages.len() == 1 {
            self.clear_dispatch_waiter(scope, false)?;
        }
        let (candidates, _) = self.dispatch_candidates(scope, stages, false, Some(filter))?;
        // One signed poll represents demand for one role. Provider evidence
        // cannot establish demand before the claim adapter validates it.
        let mut row = None;
        for candidate in candidates
            .iter()
            .filter(|row| row["requires_provider_observation"] != true)
        {
            let task = candidate["task_id"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            let node = self.load_node(task)?;
            if self.dispatch_budget_available(
                task,
                &node.path,
                candidate["claim_role"]
                    .as_str()
                    .ok_or_else(Failure::internal)?,
                candidate["work_revision"]
                    .as_u64()
                    .ok_or_else(Failure::internal)?,
                lease_seconds,
            )? {
                row = Some(candidate);
                break;
            }
        }
        let Some(row) = row else { return Ok(()) };
        let expires_at = self.now_micros.saturating_add(60_000_000).min(
            self.credential_expires_at
                .unwrap_or(self.req.valid_until)
                .saturating_mul(1_000_000),
        );
        self.query(
            "INSERT INTO workflow_dispatch_waiters
                (actor, phase_id, stage, task_id, grant_id, expected_sequence, queued_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[json!(self.req.principal), json!(scope.phase), row["stage"].clone(),
              row["task_id"].clone(), row["step"]["grant_id"].clone(),
              row["step"]["expected_sequence"].clone(), row["queued_at"].clone(), json!(expires_at)],
        )?;
        if let Some(revision) = filter.policy_revision(self) {
            self.query(
                "INSERT INTO workflow_dispatch_waiter_eligibility
                   (actor, phase_id, stage, eligibility_revision, work_revision)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    json!(self.req.principal),
                    json!(scope.phase),
                    row["stage"].clone(),
                    json!(revision),
                    row["work_revision"].clone(),
                ],
            )?;
        }
        Ok(())
    }

    fn clear_dispatch_waiter(
        &self,
        scope: &DispatchScope,
        all_stages: bool,
    ) -> Result<(), Failure> {
        self.query(
            "DELETE FROM workflow_dispatch_waiters
             WHERE expires_at <= ?1 OR (actor = ?2 AND phase_id = ?3 AND (?4 OR stage = ?5))",
            &[
                json!(self.now_micros),
                json!(self.req.principal),
                json!(scope.phase),
                json!(u8::from(all_stages)),
                json!(scope.stage.name()),
            ],
        )?;
        Ok(())
    }

    fn yield_dispatch_slot(&self, stage: DispatchStage, row: &Value) -> Result<bool, Failure> {
        let waiters = self.query(
            "SELECT DISTINCT waiter.actor, waiter.phase_id, waiter.stage, waiter.task_id,
                             waiter.grant_id, waiter.expected_sequence, waiter.queued_at,
                             eligibility.eligibility_revision, eligibility.work_revision
               FROM workflow_phase_members member
               JOIN workflow_phase_schedule_policy policy USING (phase_id)
               JOIN workflow_phase_members peer ON peer.phase_id = policy.phase_id
               JOIN workflow_dispatch_waiters waiter ON waiter.task_id = peer.task_id
               LEFT JOIN workflow_dispatch_waiter_eligibility eligibility
                   ON (eligibility.actor, eligibility.phase_id, eligibility.stage) =
                      (waiter.actor, waiter.phase_id, waiter.stage)
              WHERE member.task_id = ?1 AND waiter.stage <> ?2 AND waiter.actor <> ?3
                AND waiter.expires_at > ?4 AND waiter.queued_at < ?5
                AND waiter.queued_at <= ?4 - policy.aging_seconds * 1000000
                AND policy.parallelism = 1 + (
                    SELECT count(*) FROM workflow_schedule_phase_leases lease
                    WHERE lease.phase_id = policy.phase_id AND lease.expires_at > ?4
                )
                AND NOT EXISTS (
                    SELECT 1 FROM workflow_schedule_phase_leases lease
                    WHERE lease.phase_id = policy.phase_id AND lease.expires_at > ?4
                      AND lease.actor = waiter.actor
                )
              ORDER BY waiter.queued_at, waiter.task_id LIMIT 64",
            &[
                row["task_id"].clone(),
                json!(stage.name()),
                json!(self.req.principal),
                json!(self.now_micros),
                row["queued_at"].clone(),
            ],
        )?;
        for waiter in waiters {
            if self.dispatch_waiter_can_claim(&waiter)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn dispatch_waiter_can_claim(&self, waiter: &Value) -> Result<bool, Failure> {
        let actor = waiter["actor"].as_str().ok_or_else(Failure::internal)?;
        if self.key_revoked(actor)? {
            return Ok(false);
        }
        let request = crate::Request {
            method: "GET".to_owned(),
            route: String::new(),
            body: Vec::new(),
            principal: actor.to_owned(),
            event_id: String::new(),
            valid_until: self.req.now,
            now: self.req.now,
            operator: self.req.operator.clone(),
        };
        // Recheck the saved actor's current local grants, never the incoming
        // caller's identity or authority evidence. This read cannot acquire a lease.
        let operation = Operation::new(self.db, &request, self.project, self.now_micros);
        let stage =
            serde_json::from_value(waiter["stage"].clone()).map_err(|_| Failure::internal())?;
        let scope = DispatchScope {
            phase: waiter["phase_id"]
                .as_str()
                .ok_or_else(Failure::internal)?
                .to_owned(),
            task: Some(
                waiter["task_id"]
                    .as_str()
                    .ok_or_else(Failure::internal)?
                    .to_owned(),
            ),
            stage,
        };
        match scope.authorize(self.db, actor, self.req.now, None) {
            Ok(_) => {}
            Err(err) if matches!(err.status, 403 | 404) => return Ok(false),
            Err(err) => return Err(err),
        }
        let filter = Filter::new(&operation, None)?;
        let pinned = waiter["eligibility_revision"].as_u64();
        if pinned.is_some() && pinned != filter.policy_revision(&operation) {
            return Ok(false);
        }
        let (candidates, _) = operation.dispatch_candidates(
            &scope,
            &[scope.stage],
            true,
            pinned.is_none().then_some(&filter),
        )?;
        Ok(candidates.iter().any(|candidate| {
            (pinned.is_none() || candidate["work_revision"] == waiter["work_revision"])
                && candidate["requires_provider_observation"] != true
                && candidate["step"]["grant_id"] == waiter["grant_id"]
                && candidate["step"]["expected_sequence"] == waiter["expected_sequence"]
                && candidate["queued_at"] == waiter["queued_at"]
        }))
    }

    fn record_dispatch_claim(
        &self,
        input: &ClaimRequest,
        digest: &str,
        claim: &Value,
        stage: DispatchStage,
        adapter_body: Option<&str>,
        resumed_receipt: Option<&str>,
    ) -> Result<(), Failure> {
        self.query(
            "INSERT INTO workflow_dispatch_claims
                 (actor, operation_key, request_digest, task_id, role, stage, adapter_body, resumed_receipt)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[json!(self.req.principal), json!(input.operation_key), json!(digest), claim["task_id"].clone(),
              claim["role"].clone(), json!(stage.name()), json!(adapter_body), json!(resumed_receipt)],
        )?;
        Ok(())
    }

    // The host has authenticated the dispatch request and opened its write
    // transaction. Derive only the exact adapter body selected in that same
    // transaction and keep the original credential and consumed event.
    fn apply_dispatch_claim(
        &self,
        entry: &Value,
        stage: DispatchStage,
        bytes: &[u8],
        filter: Option<&Filter>,
    ) -> Result<Value, Failure> {
        let task = entry["task_id"].as_str().ok_or_else(Failure::internal)?;
        let suffix = match stage {
            DispatchStage::Build => "leases",
            DispatchStage::Review => "review-leases",
            DispatchStage::Integration => "attempts/1/integration-leases",
        };
        let request = crate::Request {
            method: self.req.method.clone(),
            route: format!("/tasks/{task}/workflow/{suffix}"),
            body: bytes.to_vec(),
            principal: self.req.principal.clone(),
            event_id: self.req.event_id.clone(),
            valid_until: self.req.valid_until,
            now: self.req.now,
            operator: self.req.operator.clone(),
        };
        let mut operation = Operation::new(self.db, &request, self.project, self.now_micros);
        operation.evidence = self.evidence;
        operation.mechanism = self.mechanism;
        operation.credential_expires_at = self.credential_expires_at;
        // Keep worker labels in this authenticated operation only. The adapter
        // body is recorded and replayed exactly, independent of these labels.
        operation.dispatch_selection = filter;
        let lease = match stage {
            DispatchStage::Build => operation.claim_preview_lease(task)?,
            DispatchStage::Review => operation.claim_preview_review_lease(task)?,
            DispatchStage::Integration => operation.claim_integration(task, "1")?,
        };
        let body: Value = serde_json::from_slice(bytes).map_err(|_| Failure::internal())?;
        Ok(json!({
            "task_id": task, "stage": stage.name(), "role": entry["role"],
            "workflow_digest": body["workflow_digest"], "work_revision": body["expected_revision"],
            "lease": lease, "resumed": false,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_selector_rejects_missing_conflicting_empty_and_duplicate_choices() {
        for selectors in [
            json!({}),
            json!({"stage": "build", "stages": ["review"]}),
            json!({"stages": []}),
            json!({"stages": ["review", "review"]}),
        ] {
            let mut claim =
                json!({"phase": "release", "lease_seconds": 60, "operation_key": "key"});
            claim
                .as_object_mut()
                .unwrap()
                .extend(selectors.as_object().unwrap().clone());
            assert!(
                serde_json::from_value::<ClaimRequest>(claim)
                    .unwrap()
                    .accepted_stages()
                    .is_err()
            );
        }
    }

    #[test]
    fn a_worker_can_request_multiple_role_stages_in_one_operation() {
        let claim = serde_json::from_value::<ClaimRequest>(json!({
            "phase": "release", "stages": ["build", "review", "integration"],
            "lease_seconds": 60, "operation_key": "multi-role-work"
        }));
        assert!(
            claim.is_ok(),
            "the atomic claim should accept the worker's supported stages"
        );
    }

    #[test]
    fn dispatch_cursor_is_canonical_and_bound_to_project_actor_and_selector() {
        let (scope, _) =
            DispatchScope::parse("phase=release&stage=build&task=parser", false).unwrap();
        let binding = CursorScope::new("release-tools", "actor-one", &scope);
        let cursor = binding.cursor(49);
        assert_eq!(binding.sequence(&cursor).unwrap(), 49);
        for (project, actor) in [("different", "actor-one"), ("release-tools", "actor-two")] {
            assert!(
                CursorScope::new(project, actor, &scope)
                    .sequence(&cursor)
                    .is_err()
            );
        }
        let (other, _) =
            DispatchScope::parse("phase=release&stage=review&task=parser", false).unwrap();
        assert!(
            CursorScope::new("release-tools", "actor-one", &other)
                .sequence(&cursor)
                .is_err()
        );
        assert!(binding.sequence(&cursor.replace(".49.", ".049.")).is_err());
        assert!(binding.sequence(&cursor.replace(".49.", ".-49.")).is_err());
    }

    #[test]
    fn gated_integration_dispatch_preserves_provider_witness_as_an_exact_adapter_field() {
        let witness = json!({"observed_at": 123, "observation": {"kind": "open"}});
        let scope = ClaimRequest {
            phase: "release".into(),
            stage: Some(DispatchStage::Integration),
            stages: None,
            task: Some("parser".into()),
            lease_seconds: 30,
            operation_key: "fixture".into(),
            provider_observation: Some(witness.clone()),
            worker_selection: None,
        };
        let row = json!({
            "workflow_digest": "incoming-digest", "work_revision": 42,
            "step": {"expected_sequence": 12, "expected_generation": 3, "grant_id": "scoped-integrator",
                     "authorization_event_id": "verified-authorization", "approval_digest": "approval-digest",
                     "route": "/ignored-route"},
        });
        let body = claim_payload(&row, &scope, DispatchStage::Integration);
        assert_eq!(body["provider_observation"], witness);
        assert_eq!(body["approval_digest"], "approval-digest");
        assert_eq!(body["expected_revision"], 42);
        assert!(body.get("route").is_none());
        assert!(body.get("task").is_none());
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum RepairReason {
    WorkerExited,
    ArtifactDeliveryFailed,
    StaleWorkflowStep,
    ExpiryLimit,
    Expired,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RepairRequest {
    reason: RepairReason,
    workflow_digest: String,
    work_revision: i64,
    role: String,
    lease_event_id: String,
    lease_generation: i64,
    operation_key: String,
}

const REPAIR_SELECT: &str =
    "SELECT repair.task_id, repair.actor, repair.reason, repair.event_id,
            repair.recorded_at, repair.lease_event_id, lease.role, lease.generation AS lease_generation,
            lease.digest AS workflow_digest, lease.work_revision, lease.grant_id
       FROM workflow_dispatch_repairs repair
       JOIN workflow_working_role_leases lease ON lease.event_id = repair.lease_event_id";

impl Operation<'_> {
    fn dispatch_repair_path(&self, id: &str) -> Result<String, Failure> {
        let node = self.load_node(id)?;
        if crate::forest::tree(&node.path) != "task"
            || !self.permitted("task", &node.path, crate::authority::READ)?
        {
            return Err(crate::forest::not_found());
        }
        Ok(node.path)
    }

    pub(super) fn read_dispatch_repairs(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.dispatch_repair_path(id)?;
        let mut rows = self.query(
            &format!("{REPAIR_SELECT} WHERE repair.task_id = ?1 ORDER BY repair.recorded_at DESC, repair.event_id DESC LIMIT 65"),
            &[json!(id)],
        )?;
        let truncated = rows.len() > 64;
        rows.truncate(64);
        Ok(json!({"repairs": rows, "truncated": truncated}))
    }

    pub(super) fn record_dispatch_repair(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let input: RepairRequest = self.parse()?;
        crate::validate_id(&input.operation_key)?;
        let path = self.dispatch_repair_path(id)?;
        let stage = role_stage(&input.role)
            .ok_or_else(|| Failure::bad_request("invalid workflow dispatch repair role"))?;
        let denied = || {
            Failure::new(
                403,
                "workflow dispatch repair requires the exact current role lease",
            )
        };
        // Include the task in the idempotency binding even though the signed
        // body only carries the lease witness.
        let mut digest = Sha256::new();
        digest.update(id.as_bytes());
        digest.update(b"\0");
        digest.update(&self.req.body);
        let digest = hex_digest(&digest.finalize().into());
        let receipt = || {
            self.query(
                &format!("{REPAIR_SELECT} WHERE repair.actor = ?1 AND repair.operation_key = ?2"),
                &[json!(self.req.principal), json!(input.operation_key)],
            )?
            .pop()
            .ok_or_else(Failure::internal)
        };
        if let Some(prior) = self.query(
            "SELECT request_digest FROM workflow_dispatch_repairs WHERE actor = ?1 AND operation_key = ?2",
            &[json!(self.req.principal), json!(input.operation_key)],
        )?.pop() {
            if prior["request_digest"] != digest {
                return Err(Failure::new(409, "workflow dispatch repair operation key already used"));
            }
            let saved = receipt()?;
            let grant = saved["grant_id"].as_str().ok_or_else(Failure::internal)?;
            if !self.dispatch_role_grant_live(stage, &path, grant)? {
                return Err(denied());
            }
            return Ok(saved);
        }

        let row = self.query(
            "SELECT lease.grant_id, lease.effective_expires_at, lease.retired_at
               FROM workflow_working_lease_fences lease
               JOIN task_workflow_pins pin ON pin.task_id = lease.task_id AND pin.digest = lease.digest
               JOIN task_work_state work ON work.task_id = lease.task_id AND work.effective_revision = lease.work_revision
               JOIN nodes n ON n.id = lease.task_id
              WHERE lease.task_id = ?1 AND lease.role = ?2 AND lease.holder = ?3
                AND lease.digest = ?4 AND lease.work_revision = ?5 AND lease.event_id = ?6
                AND lease.generation = ?7 AND n.task_open = 1
                AND NOT EXISTS (
                    SELECT 1 FROM workflow_working_role_leases newer
                     WHERE newer.task_id = lease.task_id AND newer.role = lease.role
                       AND newer.generation > lease.generation
                )",
            &[json!(id), json!(input.role), json!(self.req.principal), json!(input.workflow_digest),
              json!(input.work_revision), json!(input.lease_event_id), json!(input.lease_generation)],
        )?.pop().ok_or_else(denied)?;
        let grant_id = row["grant_id"].as_str().ok_or_else(Failure::internal)?;
        if !self.dispatch_role_grant_live(stage, &path, grant_id)? {
            return Err(denied());
        }

        let expires_at = row["effective_expires_at"]
            .as_i64()
            .ok_or_else(Failure::internal)?;
        if !row["retired_at"].is_null() {
            return Err(denied());
        }
        match input.reason {
            RepairReason::ExpiryLimit if expires_at <= self.now_micros => {
                if self.schedule_expiry_alert(id, &input.role)?.is_none() {
                    return Err(Failure::new(
                        409,
                        "workflow dispatch expiry retry limit not reached",
                    ));
                }
            }
            RepairReason::Expired if expires_at <= self.now_micros => {}
            RepairReason::Expired | RepairReason::ExpiryLimit => {
                return Err(Failure::new(409, "workflow dispatch lease has not expired"));
            }
            _ if expires_at > self.now_micros => {}
            _ => return Err(denied()),
        }
        let inserted = self.query(
            "INSERT INTO workflow_dispatch_repairs
                (actor, operation_key, request_digest, task_id, event_id, lease_event_id, reason, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (lease_event_id, reason) DO NOTHING RETURNING event_id",
            &[json!(self.req.principal), json!(input.operation_key), json!(digest), json!(id),
              json!(self.req.event_id), json!(input.lease_event_id), json!(input.reason), json!(self.now_micros)],
        )?;
        if inserted.is_empty() {
            return Err(Failure::new(
                409,
                "workflow dispatch repair already recorded for this lease and reason",
            ));
        }
        receipt()
    }
}
