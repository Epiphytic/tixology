use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::{Node, ticket_lint};

use crate::{
    Failure, Operation, Reply,
    authority::READ,
    forest::{DEFAULT_TASK_PRIORITY, EdgeKind, not_found, tree, validate_task_priority, validated},
    graph_check::guard::guard_planned_graph,
    phase_acceptance::AcceptTask,
    validate_id,
};

const MAX_TASKS: usize = 64;
const MAX_RELATIONSHIPS: usize = 256;
const MAX_MILESTONES: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    operation_key: String,
    expected_digest: Option<String>,
    #[serde(flatten)]
    plan: Plan,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u8,
    phase: Destination,
    tasks: Vec<Task>,
    #[serde(default)]
    relationships: Vec<Relationship>,
    #[serde(default)]
    milestones: Vec<Milestone>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    id: String,
    path: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Task {
    local_id: String,
    title: String,
    #[serde(default = "default_document")]
    document: Value,
    priority: Option<u8>,
    workflow_digest: Option<String>,
    enrollment_issuer: Option<String>,
}

fn default_document() -> Value {
    json!({"ticket_schema_version":1,"issue_type":"task"})
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Relationship {
    from: String,
    kind: RelationKind,
    to: Target,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum RelationKind {
    DependsOn,
    References,
}

impl From<RelationKind> for EdgeKind {
    fn from(kind: RelationKind) -> Self {
        match kind {
            RelationKind::DependsOn => Self::DependsOn,
            RelationKind::References => Self::References,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Target {
    Local(Local),
    Existing(Existing),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Local {
    local: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Existing {
    ticket: String,
    expected_version: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Milestone {
    local_id: String,
    producer_phase: String,
    expected_revision: Option<String>,
}

fn digest(value: &impl Serialize) -> Result<String, Failure> {
    let bytes = serde_json::to_vec(value).map_err(|_| Failure::internal())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn problem(value: Option<&Value>, format: ticket_lint::Format) -> Option<&'static str> {
    match value {
        None => Some("missing"),
        Some(Value::String(text)) => text.trim().is_empty().then_some("empty"),
        Some(Value::Array(items)) if matches!(format, ticket_lint::Format::TextOrItems) => {
            if items.iter().any(|item| !item.is_string()) {
                Some("malformed")
            } else if items.is_empty()
                || items
                    .iter()
                    .any(|item| item.as_str().is_some_and(|text| text.trim().is_empty()))
            {
                Some("empty")
            } else {
                None
            }
        }
        Some(_) => Some("malformed"),
    }
}

fn lint(task: &Task) -> Result<(), Failure> {
    let document = &task.document;
    if !document.is_object()
        || document
            .get("draft")
            .is_some_and(|draft| draft.as_bool() != Some(false))
        || document
            .get("ticket_schema_version")
            .is_some_and(|version| version.as_u64() != Some(1))
    {
        return Err(Failure::new(
            422,
            format!(
                "{} requires a version 1, non-draft ticket document",
                task.local_id
            ),
        ));
    }
    let kind = document
        .get("issue_type")
        .map_or(Some("task"), Value::as_str);
    let Some(kind) = kind.filter(|kind| ticket_lint::TYPES.contains(kind)) else {
        return Err(Failure::new(
            422,
            format!("{} has an invalid issue_type", task.local_id),
        ));
    };
    let mut findings = Vec::new();
    for (_, rules) in ticket_lint::built_in_rules()
        .iter()
        .filter(|(name, _)| *name == kind)
    {
        for (field, format, fix) in *rules {
            if let Some(code) = problem(document.get(field), *format) {
                findings
                    .push(json!({"local_id":task.local_id,"field":field,"code":code,"fix":fix}));
            }
        }
    }
    if findings.is_empty() {
        Ok(())
    } else {
        Err(Failure {
            status: 422,
            body: json!({"error":"phase plan ticket lint failed","findings":findings}),
        })
    }
}

impl Plan {
    fn validate(&self) -> Result<BTreeMap<String, Node>, Failure> {
        if self.version != 1 {
            return Err(Failure::bad_request("unsupported phase plan version"));
        }
        if self.tasks.is_empty() {
            return Err(Failure::bad_request(
                "phase plan requires at least one task",
            ));
        }
        if self.tasks.len() > MAX_TASKS
            || self.relationships.len() > MAX_RELATIONSHIPS
            || self.milestones.len() > MAX_MILESTONES
        {
            return Err(Failure::new(
                413,
                "phase plan exceeds the task, relationship or milestone limit",
            ));
        }
        validated(&Node {
            id: self.phase.id.clone(),
            path: self.phase.path.clone(),
            title: self.phase.id.clone(),
        })?;
        if self.phase.path == "/task/" || tree(&self.phase.path) != "task" {
            return Err(Failure::bad_request(
                "a phase requires a non-root task path",
            ));
        }
        let mut nodes = BTreeMap::new();
        for task in &self.tasks {
            validate_id(&task.local_id)?;
            let path = format!("{}{}/", self.phase.path, task.local_id);
            let id = format!("plan-{}", digest(&(&self.phase.id, &path))?);
            let node = Node {
                id,
                path,
                title: task.title.clone(),
            };
            validated(&node)?;
            validate_task_priority(&node.path, task.priority)?;
            if nodes.insert(task.local_id.clone(), node).is_some() {
                return Err(Failure::bad_request("duplicate phase plan task local ID"));
            }
        }
        let mut relationships = BTreeSet::new();
        for edge in &self.relationships {
            if !nodes.contains_key(&edge.from) {
                return Err(Failure::bad_request(
                    "relationship source is not a plan task",
                ));
            }
            match &edge.to {
                Target::Local(target) if !nodes.contains_key(&target.local) => {
                    return Err(Failure::bad_request(
                        "relationship target is not a plan task",
                    ));
                }
                Target::Existing(target) => {
                    validate_id(&target.ticket)?;
                    if target.expected_version < 1 {
                        return Err(Failure::bad_request(
                            "external relationship requires a positive expected version",
                        ));
                    }
                }
                _ => {}
            }
            let target_id = self.target_id(&nodes, &edge.to)?;
            if !relationships.insert((&edge.from, target_id, digest(&edge.kind)?)) {
                return Err(Failure::bad_request("duplicate phase plan relationship"));
            }
        }
        let mut names = BTreeSet::new();
        let mut producers = BTreeSet::new();
        for milestone in &self.milestones {
            validate_id(&milestone.local_id)?;
            validate_id(&milestone.producer_phase)?;
            if !names.insert(&milestone.local_id) || !producers.insert(&milestone.producer_phase) {
                return Err(Failure::bad_request(
                    "duplicate phase plan milestone or producer phase",
                ));
            }
        }
        Ok(nodes)
    }

    fn target_id<'a>(
        &self,
        nodes: &'a BTreeMap<String, Node>,
        target: &'a Target,
    ) -> Result<&'a str, Failure> {
        match target {
            Target::Local(target) => {
                Ok(&nodes.get(&target.local).ok_or_else(Failure::internal)?.id)
            }
            Target::Existing(target) => Ok(&target.ticket),
        }
    }
}

impl Operation<'_> {
    pub(super) fn run_phase_plan(&self, preview: bool) -> Result<Reply, Failure> {
        let Request {
            operation_key,
            expected_digest,
            plan,
        } = self.parse()?;
        validate_id(&operation_key)?;
        let nodes = plan.validate()?;
        self.require_plan_read(&plan.phase.path)?;
        self.require_workflow_approval(&plan.phase.path)?;
        for node in nodes.values() {
            self.require_plan_read(&node.path)?;
            self.require_mutation(&node.path)?;
            self.require_workflow_approval(&node.path)?;
        }
        let input_digest = digest(&plan)?;
        let receipt = self
            .query(
                "SELECT input_digest, response FROM phase_plan_receipts
             WHERE principal = ?1 AND operation_key = ?2",
                &[json!(self.req.principal), json!(operation_key)],
            )?
            .pop();
        if let Some(receipt) = receipt {
            if receipt["input_digest"] != input_digest {
                return Err(conflict(
                    "operation key was used for a different phase plan",
                ));
            }
            // Replay the original receipt without writing or re-admitting work.
            // Access to its references must still hold under current grants.
            self.phase_plan_context(&plan, false)?;
            let response: Value =
                serde_json::from_str(receipt["response"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            check_digest(expected_digest.as_deref(), &response["digest"], preview)?;
            for node in nodes.values() {
                let stored = self.load_node(&node.id)?;
                if stored.path != node.path {
                    return Err(not_found());
                }
            }
            return Ok(Reply {
                status: if preview { 200 } else { 201 },
                body: response,
            });
        }
        if !preview && expected_digest.is_none() {
            return Err(Failure::bad_request(
                "commit requires the digest returned by phase plan preview",
            ));
        }
        for task in &plan.tasks {
            lint(task)?;
            crate::ticket_fields::planning::validate(&task.document, None).map_err(|_| {
                Failure::new(422, format!("{} has invalid planning", task.local_id))
            })?;
            crate::ticket_fields::human_work::validate(&task.document, None).map_err(|_| {
                Failure::new(422, format!("{} has invalid human_work", task.local_id))
            })?;
            self.validate_task_eligibility(&task.document)
                .map_err(|error| {
                    if error.status == 400 {
                        Failure::new(
                            422,
                            format!("{} has invalid execution_requirements", task.local_id),
                        )
                    } else {
                        error
                    }
                })?;
        }
        let context = self.phase_plan_context(&plan, true)?;
        let body = guard_planned_graph(
            self,
            || {
                if !preview {
                    self.consume_event()?;
                }
                self.apply_phase_plan(&plan, &nodes)
            },
            |mut result, is_solvable| {
                for (local, node) in &nodes {
                    let policy = self
                        .pin_lifecycle_admission_with(&node.id, None, || Ok(is_solvable(&node.id)))
                        .map_err(|mut error| {
                            if error.body.get("policy_findings").is_some() {
                                error.body["local_id"] = json!(local);
                            }
                            error
                        })?;
                    result["admissions"][local]["policy"] = json!(policy);
                }
                if let Some(revision) = context.get("eligibility_policy_revision") {
                    result["eligibility_policy_revision"] = revision.clone();
                }
                let observed = digest(&(input_digest.as_str(), context, &result))?;
                result["digest"] = json!(observed);
                check_digest(expected_digest.as_deref(), &result["digest"], preview)?;
                if !preview {
                    self.query(
                    "INSERT INTO phase_plan_receipts (principal, operation_key, input_digest, response)
                     VALUES (?1, ?2, ?3, ?4)",
                    &[json!(self.req.principal), json!(operation_key), json!(input_digest), json!(result.to_string())],
                )?;
                }
                Ok(result)
            },
        )?;
        if preview {
            // Both hosts roll back the transaction for a domain Failure and
            // serialize its status and body verbatim. Run the same mutation and
            // final solver, then roll back even though the preview succeeded.
            return Err(Failure { status: 200, body });
        }
        Ok(Reply { status: 201, body })
    }

    fn require_plan_read(&self, path: &str) -> Result<(), Failure> {
        if self.permitted(tree(path), path, READ)? {
            Ok(())
        } else {
            Err(not_found())
        }
    }

    fn phase_plan_context(&self, plan: &Plan, check_versions: bool) -> Result<Value, Failure> {
        let mut external = BTreeMap::new();
        for edge in &plan.relationships {
            if let Target::Existing(target) = &edge.to {
                let node = self.load_node(&target.ticket)?;
                self.require_plan_read(&node.path)?;
                if check_versions && node.version != target.expected_version {
                    return Err(conflict("external ticket version changed"));
                }
                let state = self
                    .query(
                        "SELECT n.version, n.path, n.task_open, s.completed_at, r.outcome
                     FROM nodes n LEFT JOIN task_state s ON s.task_id = n.id
                     LEFT JOIN task_resolution_current r ON r.task_id = n.id WHERE n.id = ?1",
                        &[json!(node.id)],
                    )?
                    .pop()
                    .ok_or_else(Failure::internal)?;
                external.insert(target.ticket.as_str(), state);
            }
        }
        let mut milestones = BTreeMap::new();
        for milestone in &plan.milestones {
            let producer = self.require_readable_phase(&milestone.producer_phase)?;
            if check_versions && producer.revision != milestone.expected_revision {
                return Err(conflict("milestone producer phase revision changed"));
            }
            milestones.insert(milestone.local_id.as_str(), producer);
        }
        let ancestors = self.query(
            "SELECT id, path, revision, stage, merge_commit FROM workflow_phases
             WHERE path <> ?1 AND substr(?1, 1, length(path)) = path ORDER BY path",
            &[json!(plan.phase.path)],
        )?;
        for ancestor in &ancestors {
            let path = ancestor["path"].as_str().ok_or_else(Failure::internal)?;
            self.require_plan_read(path)?;
            self.require_workflow_approval(path)?;
        }
        let mut context =
            json!({"external":external,"milestones":milestones,"ancestors":ancestors});
        if check_versions
            && plan.tasks.iter().any(|task| {
                task.document
                    .get(tixology::execution_capabilities::REQUIREMENTS_FIELD)
                    .is_some()
            })
        {
            let revision = self.eligibility_policy()?.revision;
            if revision > 0 {
                context["eligibility_policy_revision"] = json!(revision);
            }
        }
        Ok(context)
    }

    fn apply_phase_plan(
        &self,
        plan: &Plan,
        nodes: &BTreeMap<String, Node>,
    ) -> Result<Value, Failure> {
        let path = &plan.phase.path;
        let upper = format!("{}0", path.strip_suffix('/').ok_or_else(Failure::internal)?);
        if !self
            .query(
                "SELECT 1 AS occupied
             WHERE EXISTS (SELECT 1 FROM nodes WHERE path >= ?1 AND path < ?2)
                OR EXISTS (SELECT 1 FROM workflow_phases WHERE path >= ?1 AND path < ?2)",
                &[json!(path), json!(upper)],
            )?
            .is_empty()
        {
            return Err(conflict("phase plan destination is unavailable"));
        }
        let phase = self.create_workflow_phase_at(&plan.phase.id, path)?;
        let mut secret_references = BTreeMap::new();
        for task in &plan.tasks {
            let inserted = self.insert_phase_plan_task(
                task.document.clone(),
                nodes[&task.local_id].clone(),
                task.priority.unwrap_or(DEFAULT_TASK_PRIORITY),
            )?;
            if let Some(references) = inserted["document"].get(crate::secret_authoring::FIELD) {
                secret_references.insert(&task.local_id, references.clone());
            }
        }
        let mut relationships = Vec::new();
        for edge in &plan.relationships {
            relationships.push(self.create_phase_plan_edge(
                nodes[&edge.from].id.clone(),
                plan.target_id(nodes, &edge.to)?.to_owned(),
                edge.kind.into(),
            )?);
        }
        let mut milestones = BTreeMap::new();
        for milestone in &plan.milestones {
            let edge =
                self.add_phase_prerequisite_edge(&plan.phase.id, &milestone.producer_phase)?;
            milestones.insert(&milestone.local_id, edge);
        }
        if !milestones.is_empty() {
            self.audit_phase(&plan.phase.id, "phase-plan-milestones", json!(milestones))?;
        }
        let mut admissions = BTreeMap::new();
        for task in &plan.tasks {
            let accepted = self.accept_workflow_task_with(
                &nodes[&task.local_id].id,
                AcceptTask {
                    expected_policy: None,
                    workflow_digest: task.workflow_digest.clone(),
                    enrollment_issuer: task.enrollment_issuer.clone(),
                    integration_target: None,
                    owning_phase_id: None,
                },
                false,
            )?;
            admissions.insert(&task.local_id, json!({"workflow":accepted["workflow"]}));
        }
        let task_ids: BTreeMap<_, _> = nodes
            .iter()
            .map(|(local, node)| (local, &node.id))
            .collect();
        let mut response = json!({"version":1,"phase":phase,"task_ids":task_ids,"relationships":relationships,
            "milestones":milestones,"admissions":admissions});
        if !secret_references.is_empty() {
            response[crate::secret_authoring::FIELD] = json!(secret_references);
        }
        Ok(response)
    }
}

fn check_digest(expected: Option<&str>, observed: &Value, preview: bool) -> Result<(), Failure> {
    if expected.is_none() && preview || expected.is_some() && expected == observed.as_str() {
        Ok(())
    } else {
        Err(conflict(
            "phase plan digest changed; preview the plan again",
        ))
    }
}
