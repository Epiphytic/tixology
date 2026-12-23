use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use tixology::{Node, execution_capabilities::REQUIREMENTS_FIELD};

use crate::{
    Failure, Operation,
    authority::{APPEND, READ, WRITE},
    external_references::validate_document,
    validate_id,
};

pub(super) const DEFAULT_TASK_PRIORITY: u8 = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateNode {
    pub(super) id: String,
    pub(super) path: String,
    pub(super) title: String,
    #[serde(default)]
    pub(super) document: Value,
    #[serde(default, deserialize_with = "present_priority")]
    pub(super) priority: Option<u8>,
    pub(super) task_id: Option<String>,
    pub(super) lease_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostNode {
    id: String,
    path: String,
    title: String,
    #[serde(default)]
    document: Value,
    #[serde(default, deserialize_with = "present_priority")]
    priority: Option<u8>,
    task_id: Option<String>,
    lease_token: Option<String>,
    #[serde(default)]
    depends_on: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateNode {
    #[serde(default)]
    pub(super) expected_version: i64,
    pub(super) revision: Option<i64>,
    pub(super) title: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub(super) document: Option<Value>,
    #[serde(default, deserialize_with = "present_priority")]
    pub(super) priority: Option<u8>,
    pub(super) task_id: Option<String>,
    pub(super) lease_token: Option<String>,
}

impl UpdateNode {
    fn only_priority(&self) -> bool {
        self.priority.is_some()
            && self.title.is_none()
            && self.document.is_none()
            && self.revision.is_none()
    }
}

fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

fn present_priority<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u8>, D::Error> {
    u8::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum EdgeKind {
    DependsOn,
    References,
    Records,
}

impl EdgeKind {
    fn name(&self) -> &'static str {
        match self {
            Self::DependsOn => "depends_on",
            Self::References => "references",
            Self::Records => "records",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateEdge {
    from_id: String,
    to_id: String,
    kind: EdgeKind,
    revision: Option<i64>,
    token: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct StoredNode {
    pub(super) id: String,
    pub(super) path: String,
    pub(super) title: String,
    pub(super) document: String,
    pub(super) version: i64,
    pub(super) priority: u8,
}

impl StoredNode {
    pub(super) fn response(&self) -> Result<Value, Failure> {
        let document: Value =
            serde_json::from_str(&self.document).map_err(|_| Failure::internal())?;
        let mut response = json!({
            "id": self.id, "path": self.path, "title": self.title,
            "tree": tree(&self.path), "document": document, "version": self.version,
        });
        if tree(&self.path) == "task" {
            response["priority"] = json!(self.priority);
        }
        Ok(response)
    }
}

pub(super) fn tree(path: &str) -> &str {
    path.split('/').nth(1).unwrap_or_default()
}

pub(super) fn validated(node: &Node) -> Result<(), Failure> {
    node.validate()
        .map_err(|error| Failure::bad_request(error.to_string()))
}

pub(super) fn validate_task_priority(path: &str, priority: Option<u8>) -> Result<(), Failure> {
    if priority.is_some() && tree(path) != "task" {
        return Err(Failure::bad_request(
            "priority is only supported for task nodes",
        ));
    }
    Ok(())
}

pub(super) fn not_found() -> Failure {
    Failure::new(404, "node not found")
}

enum NewTaskAcceptance {
    Standalone,
    PhaseAppend(Vec<String>),
    Session,
    #[cfg(feature = "workflow-role-preview")]
    Explicit,
    Plan,
}

impl Operation<'_> {
    pub(super) fn load_node(&self, id: &str) -> Result<StoredNode, Failure> {
        validate_id(id)?;
        let row = self
            .query(
                "SELECT id, path, title, document, version, priority FROM nodes WHERE id = ?1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    pub(super) fn get_node(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if !self.permitted(tree(&node.path), &node.path, READ)? {
            return Err(not_found());
        }
        self.visible_task_node(&node)
    }

    pub(super) fn create_node(&self) -> Result<Value, Failure> {
        let input: PostNode = self.parse()?;
        let acceptance = if input.depends_on.is_empty() {
            NewTaskAcceptance::Standalone
        } else {
            if input.depends_on.len() > 100 {
                return Err(Failure::bad_request(
                    "append supports at most 100 dependencies",
                ));
            }
            let mut unique = std::collections::HashSet::new();
            for id in &input.depends_on {
                validate_id(id)?;
                if id == &input.id || !unique.insert(id) {
                    return Err(Failure::bad_request(
                        "dependencies must be distinct and exclude the appended task",
                    ));
                }
            }
            NewTaskAcceptance::PhaseAppend(input.depends_on)
        };
        self.insert_node_with_acceptance(
            CreateNode {
                id: input.id,
                path: input.path,
                title: input.title,
                document: input.document,
                priority: input.priority,
                task_id: input.task_id,
                lease_token: input.lease_token,
            },
            acceptance,
        )
    }

    pub(super) fn insert_node(&self, input: CreateNode) -> Result<Value, Failure> {
        self.insert_node_with_acceptance(input, NewTaskAcceptance::Standalone)
    }

    fn insert_node_with_acceptance(
        &self,
        input: CreateNode,
        acceptance: NewTaskAcceptance,
    ) -> Result<Value, Failure> {
        let node = Node {
            id: input.id,
            path: input.path,
            title: input.title,
        };
        validated(&node)?;
        self.require_mutation(&node.path)?;
        validate_task_priority(&node.path, input.priority)?;
        self.insert_validated_node_with_acceptance(
            input.document,
            node,
            input.priority.unwrap_or(DEFAULT_TASK_PRIORITY),
            input.task_id,
            input.lease_token,
            acceptance,
        )
    }

    pub(super) fn insert_validated_node(
        &self,
        document: Value,
        node: Node,
        priority: u8,
        task_id: Option<String>,
        lease_token: Option<String>,
    ) -> Result<Value, Failure> {
        self.insert_validated_node_with_acceptance(
            document,
            node,
            priority,
            task_id,
            lease_token,
            NewTaskAcceptance::Standalone,
        )
    }

    pub(super) fn insert_session_node(&self, node: Node) -> Result<Value, Failure> {
        validated(&node)?;
        self.require_mutation(&node.path)?;
        self.insert_validated_node_with_acceptance(
            json!({}),
            node,
            DEFAULT_TASK_PRIORITY,
            None,
            None,
            NewTaskAcceptance::Session,
        )
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn insert_unaccepted_follow_up(
        &self,
        document: Value,
        node: Node,
        priority: u8,
    ) -> Result<Value, Failure> {
        self.insert_validated_node_with_acceptance(
            document,
            node,
            priority,
            None,
            None,
            NewTaskAcceptance::Explicit,
        )
    }

    pub(super) fn insert_phase_plan_task(
        &self,
        document: Value,
        node: Node,
        priority: u8,
    ) -> Result<Value, Failure> {
        self.insert_validated_node_with_acceptance(
            document,
            node,
            priority,
            None,
            None,
            NewTaskAcceptance::Plan,
        )
    }

    fn insert_validated_node_with_acceptance(
        &self,
        mut document: Value,
        node: Node,
        priority: u8,
        task_id: Option<String>,
        lease_token: Option<String>,
        acceptance: NewTaskAcceptance,
    ) -> Result<Value, Failure> {
        validate_document(&document)?;
        if tree(&node.path) == "task" {
            crate::ticket_fields::human_work::validate(&document, None)?;
            crate::ticket_fields::planning::validate(&document, None)?;
            self.validate_task_eligibility(&document)?;
        }
        self.author_secret_references(&node.path, &mut document, None)?;
        let attribution = self.check_attribution(task_id.as_deref(), lease_token.as_deref())?;
        let duplicates = if tree(&node.path) != "task" {
            None
        } else if matches!(acceptance, NewTaskAcceptance::Session) {
            // The general duplicate scan reads all the human's branches.
            // Preserve signed duplicate policy without exposing any candidates
            // or basing a worker-visible outcome on an inaccessible match.
            if self.duplicate_submission_blocked_by_policy(&node, &document)? {
                return Err(Failure::new(
                    409,
                    "project policy requires human review before submission",
                ));
            }
            None
        } else {
            self.check_proposed_duplicates(&node, &document, false)?
        };

        let rows = self.query(
            "INSERT INTO nodes (id, path, title, document, priority) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT DO NOTHING RETURNING id, path, title, document, version, priority",
            &[
                json!(node.id),
                json!(node.path),
                json!(node.title),
                json!(document.to_string()),
                json!(priority),
            ],
        )?;
        let row = rows
            .into_iter()
            .next()
            .ok_or_else(|| Failure::new(409, "node ID or path already exists"))?;
        let stored: StoredNode = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        if let NewTaskAcceptance::PhaseAppend(dependencies) = &acceptance {
            if tree(&stored.path) != "task"
                || self
                    .query(
                        "SELECT 1 FROM workflow_phase_members WHERE task_id=?1 LIMIT 1",
                        &[json!(stored.id)],
                    )?
                    .is_empty()
            {
                return Err(Failure::bad_request(
                    "atomic dependencies require a registered phase task",
                ));
            }
            for id in dependencies {
                self.create_phase_plan_edge(stored.id.clone(), id.clone(), EdgeKind::DependsOn)?;
            }
        }
        if matches!(acceptance, NewTaskAcceptance::Standalone) && tree(&stored.path) == "task" {
            self.accept_standalone_task(&stored.id)?;
        }
        self.record_attribution(attribution, &stored.id, stored.version)?;
        let mut response = stored.response()?;
        if let Some(report) = duplicates {
            response["duplicates"] = report;
        }
        if tree(&stored.path) == "task" && !matches!(acceptance, NewTaskAcceptance::Plan) {
            let warnings = self.lifecycle_admission_findings(&stored.id)?;
            if !warnings.is_empty() {
                response["policy_warnings"] = json!(warnings);
                response["policy_admission"] = json!("pending");
            }
        }
        Ok(response)
    }

    pub(super) fn update_node(&self, id: &str) -> Result<Value, Failure> {
        let input: UpdateNode = self.parse()?;
        if (input.expected_version < 1 && input.revision.is_none())
            || (input.title.is_none() && input.document.is_none() && input.priority.is_none())
        {
            return Err(Failure::bad_request(
                "update requires a positive expected version and content",
            ));
        }
        let current = self.load_node(id)?;
        if tree(&current.path) == "history"
            || !self.permitted(tree(&current.path), &current.path, WRITE)?
        {
            return Err(self.denied_node_mutation(&current.path)?);
        }
        validate_task_priority(&current.path, input.priority)?;
        if tree(&current.path) == "task"
            && !input.only_priority()
            && (input.revision.is_some() || self.active_work_lease(id)?.is_some())
        {
            if input.priority.is_some() {
                return Err(Failure::new(
                    409,
                    "task priority cannot change through a work revision",
                ));
            }
            if input.task_id.is_some() {
                return Err(Failure::bad_request(
                    "ticket revisions infer their attribution from the lease",
                ));
            }
            return self.revise_claimed_content(
                &current,
                input.revision,
                input.lease_token.as_deref(),
                |content| {
                    if let Some(title) = input.title {
                        validated(&Node {
                            id: id.to_owned(),
                            path: current.path.clone(),
                            title: title.clone(),
                        })?;
                        content["title"] = json!(title);
                    }
                    if let Some(mut document) = input.document {
                        let previous = &content["document"];
                        crate::ticket_fields::human_work::validate(&document, Some(previous))?;
                        self.validate_planning_change(id, previous, &document)?;
                        if document.get("externalReferences")
                            != content["document"].get("externalReferences")
                        {
                            validate_document(&document)?;
                        }
                        if document.get(REQUIREMENTS_FIELD)
                            != content["document"].get(REQUIREMENTS_FIELD)
                        {
                            self.validate_task_eligibility(&document)?;
                        }
                        self.strip_task_dependency_fields(id, &current.path, &mut document)?;
                        self.author_secret_references(
                            &current.path,
                            &mut document,
                            Some(previous),
                        )?;
                        content["document"] = document;
                    }
                    Ok(())
                },
            );
        }
        self.write_validated_node(id, input, current)
    }

    pub(super) fn write_validated_node(
        &self,
        id: &str,
        input: UpdateNode,
        current: StoredNode,
    ) -> Result<Value, Failure> {
        if input.only_priority() {
            if self
                .work_state(id)?
                .is_some_and(|state| state.pending_revision.is_some())
            {
                return Err(Failure::new(
                    409,
                    "acknowledge or withdraw the pending revision before changing priority",
                ));
            }
        } else {
            self.reject_claimed_mutation(&current)?;
        }
        let attribution =
            self.check_attribution(input.task_id.as_deref(), input.lease_token.as_deref())?;
        let title_changed = input
            .title
            .as_ref()
            .is_some_and(|title| title != &current.title);
        let node = Node {
            id: current.id,
            path: current.path,
            title: input.title.unwrap_or(current.title),
        };
        validated(&node)?;

        let document = if let Some(mut document) = input.document {
            let previous: Value =
                serde_json::from_str(&current.document).map_err(|_| Failure::internal())?;
            if let Some(references) = document.get("externalReferences")
                && previous.get("externalReferences") != Some(references)
            {
                validate_document(&document)?;
            }
            if tree(&node.path) == "task"
                && document.get(REQUIREMENTS_FIELD) != previous.get(REQUIREMENTS_FIELD)
            {
                self.validate_task_eligibility(&document)?;
            }
            if tree(&node.path) == "task" {
                crate::ticket_fields::human_work::validate(&document, Some(&previous))?;
                self.validate_planning_change(id, &previous, &document)?;
                self.notify_planning_promotion(id, &previous, &document)?;
                self.preserve_claim_requirements(id, &previous, &document)?;
            }

            self.strip_task_dependency_fields(id, &node.path, &mut document)?;
            self.author_secret_references(&node.path, &mut document, Some(&previous))?;
            document.to_string()
        } else {
            current.document.clone()
        };
        let rows = self.query(
            "UPDATE nodes SET title = ?2, document = ?3, priority = coalesce(?5, priority), version = version + 1
             WHERE id = ?1 AND version = ?4 AND version < 9007199254740991
             RETURNING id, path, title, document, version, priority",
            &[
                json!(id),
                json!(node.title),
                json!(document),
                json!(input.expected_version),
                json!(input.priority),
            ],
        )?;
        let row = rows
            .into_iter()
            .next()
            .ok_or_else(|| Failure::new(409, "node version conflict"))?;
        let stored: StoredNode = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        self.record_attribution(attribution, &stored.id, stored.version)?;
        if tree(&stored.path) == "task" {
            self.record_local_document_revision(id, title_changed, &current.document, &document)?;
        }
        if self.permitted(tree(&stored.path), &stored.path, READ)? {
            self.visible_task_node(&stored)
        } else {
            Ok(json!({"id": stored.id, "version": stored.version}))
        }
    }

    pub(super) fn create_edge(&self) -> Result<Value, Failure> {
        let input: CreateEdge = self.parse()?;
        self.write_edge(input)
    }

    pub(super) fn create_phase_plan_edge(
        &self,
        from_id: String,
        to_id: String,
        kind: EdgeKind,
    ) -> Result<Value, Failure> {
        self.write_edge(CreateEdge {
            from_id,
            to_id,
            kind,
            revision: None,
            token: None,
        })
    }

    fn write_edge(&self, input: CreateEdge) -> Result<Value, Failure> {
        let from = self.load_node(&input.from_id)?;
        let from_tree = tree(&from.path);
        if !self.permitted(from_tree, &from.path, mutation_action(from_tree))? {
            return Err(self.denied_node_mutation(&from.path)?);
        }
        if from_tree == "history"
            && matches!(input.kind, EdgeKind::Records)
            && self.is_structured_history(&from.id)?
        {
            return Err(self.denied_node_mutation(&from.path)?);
        }
        let to = self.load_node(&input.to_id)?;
        let to_tree = tree(&to.path);
        if !self.permitted(to_tree, &to.path, READ)? {
            return Err(not_found());
        }

        let revises = from_tree == "task"
            && (input.revision.is_some() || self.active_work_lease(&from.id)?.is_some());
        match input.kind {
            EdgeKind::DependsOn if from_tree != "task" || to_tree != "task" || from.id == to.id => {
                return Err(Failure::bad_request(
                    "dependencies require distinct task nodes",
                ));
            }
            EdgeKind::DependsOn if revises && input.revision.is_some() => {
                self.check_dependency_cycle(&from.id, &to.id)?
            }
            EdgeKind::DependsOn => self.check_dependency(&from.id, &to.id)?,
            EdgeKind::Records if from_tree != "history" => {
                return Err(Failure::bad_request(
                    "record edges require a history source",
                ));
            }
            _ => {}
        }
        let kind = input.kind.name();
        if from_tree == "task"
            && (input.revision.is_some() || self.active_work_lease(&from.id)?.is_some())
        {
            return self.revise_claimed_content(
                &from,
                input.revision,
                input.token.as_deref(),
                |content| {
                    let edges = content["edges"]
                        .as_array_mut()
                        .ok_or_else(Failure::internal)?;
                    if edges
                        .iter()
                        .any(|edge| edge["kind"] == kind && edge["to_id"] == to.id)
                    {
                        return Err(Failure::new(409, "edge already exists"));
                    }
                    edges.push(json!({"kind":kind,"to_id":to.id,"path":to.path}));
                    Ok(())
                },
            );
        }
        self.reject_claimed_mutation(&from)?;
        let inserted = self.query(
            "INSERT INTO edges (from_id, to_id, kind) VALUES (?1, ?2, ?3)
             ON CONFLICT(from_id, to_id, kind) DO UPDATE SET native = 1
             WHERE edges.native = 0
             RETURNING from_id, to_id, kind",
            &[json!(from.id), json!(to.id), json!(kind)],
        )?;
        inserted
            .into_iter()
            .next()
            .ok_or_else(|| Failure::new(409, "edge already exists"))
    }

    pub(super) fn check_dependency(&self, from: &str, to: &str) -> Result<(), Failure> {
        let args = [json!(from), json!(to), json!(self.req.now)];
        let blocked = self.query(
            "SELECT 1 AS blocked
             WHERE NOT EXISTS (
                 SELECT 1 FROM task_state WHERE task_id = ?2 AND completed_at IS NOT NULL
             ) AND (
                 EXISTS (SELECT 1 FROM task_state WHERE task_id = ?1 AND completed_at IS NOT NULL)
                 OR EXISTS (SELECT 1 FROM task_leases WHERE task_id = ?1 AND expires_at > ?3)
             )",
            &args,
        )?;
        if !blocked.is_empty() {
            return Err(Failure::new(
                409,
                "leased or completed tasks require completed dependencies",
            ));
        }

        self.check_dependency_cycle(from, to)
    }

    pub(super) fn check_dependency_cycle(&self, from: &str, to: &str) -> Result<(), Failure> {
        crate::phase_acceptance::check_workflow_task_cycle(self, from, to)
    }

    pub(super) fn require_mutation(&self, path: &str) -> Result<(), Failure> {
        let tree = tree(path);
        if self.permitted(tree, path, mutation_action(tree))? {
            return Ok(());
        }
        Err(Failure::forbidden())
    }

    pub(super) fn denied_node_mutation(&self, path: &str) -> Result<Failure, Failure> {
        if self.permitted(tree(path), path, READ)? {
            return Ok(Failure::forbidden());
        }
        Ok(not_found())
    }
}

fn mutation_action(tree: &str) -> u8 {
    if tree == "history" { APPEND } else { WRITE }
}

#[cfg(test)]
mod append_tests {
    use super::*;

    #[test]
    fn appended_dependencies_are_only_part_of_post_node_input() {
        let body = json!({"id":"child","path":"/task/phase/child/","title":"Child","depends_on":["prereq"]});
        let request: PostNode = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(request.depends_on, ["prereq"]);
        assert!(serde_json::from_value::<CreateNode>(body.clone()).is_err());
        let mut unknown = body;
        unknown["unexpected"] = json!(true);
        assert!(serde_json::from_value::<PostNode>(unknown).is_err());
    }
}
