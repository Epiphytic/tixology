use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};

use super::{Counts, Import, Outcome, conflict, decide, import_id, parse_time};
use crate::{
    Failure, Operation,
    authority::READ,
    forest::{DEFAULT_TASK_PRIORITY, StoredNode, not_found, tree},
};

const MAX_ISSUES: usize = 512;
const MAX_DEPENDENCIES: usize = 2048;

struct Issue {
    id: String,
    title: String,
    document: Value,
    source_time: Option<i64>,
    completed_at: Option<i64>,
    dependencies: Option<Vec<InputDependency>>,
}

struct InputDependency {
    external: String,
    kind: String,
    metadata: Value,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
struct Dependency {
    target: String,
    kind: String,
    metadata: Value,
}

#[derive(Deserialize)]
struct Current {
    task_id: String,
    path: String,
    title: String,
    document: String,
    source_time: Option<i64>,
    local_time: Option<i64>,
    completed_at: Option<i64>,
    native_completed: i64,
    resolution_outcome: Option<String>,
    dependencies: Option<String>,
    lease_deadline: Option<i64>,
}

struct Candidate {
    issue: Issue,
    id: String,
    path: String,
    current: Option<Current>,
    before: Option<Vec<Dependency>>,
    after: Option<Vec<Dependency>>,
}

fn required<'a>(value: &'a Value, key: &str) -> Result<&'a str, Failure> {
    value[key]
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| Failure::bad_request(format!("Beads issue requires a nonempty {key}")))
}

fn external_id<'a>(value: &'a Value, key: &str) -> Result<&'a str, Failure> {
    let id = required(value, key)?;
    if id.len() > 256 || id.chars().any(char::is_control) {
        return Err(Failure::bad_request("invalid Beads identifier"));
    }
    Ok(id)
}

fn optional_time(value: &Value, key: &str) -> Result<Option<i64>, Failure> {
    match &value[key] {
        Value::Null => Ok(None),
        Value::String(time) => parse_time(time).map(Some),
        _ => Err(Failure::bad_request(format!("invalid Beads {key}"))),
    }
}

// Reject ambiguous keys before untyped JSON can collapse them into a single value.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonVisitor;

        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = UniqueJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON without duplicate object keys")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
                let mut object = Map::new();
                while let Some((key, UniqueJson(value))) = input.next_entry()? {
                    if object.insert(key, value).is_some() {
                        return Err(A::Error::custom("duplicate JSON object key"));
                    }
                }
                Ok(UniqueJson(Value::Object(object)))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
                let mut array = Vec::new();
                while let Some(UniqueJson(value)) = input.next_element()? {
                    array.push(value);
                }
                Ok(UniqueJson(Value::Array(array)))
            }

            fn visit_bool<E: Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }

            fn visit_i64<E: Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }

            fn visit_u64<E: Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }

            fn visit_f64<E: Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }

            fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }
        }

        deserializer.deserialize_any(JsonVisitor)
    }
}

fn decode_issues(content: &str) -> Result<Vec<Issue>, Failure> {
    let invalid = |_| Failure::bad_request("invalid Beads JSON");
    if content.trim().is_empty() {
        return Err(Failure::bad_request("Beads content is empty"));
    }
    let values = match serde_json::from_str::<UniqueJson>(content) {
        Ok(UniqueJson(Value::Array(values))) => values,
        Ok(UniqueJson(value)) => vec![value],
        Err(_) => content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str(line)
                    .map(|UniqueJson(value)| value)
                    .map_err(invalid)
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    if values.len() > MAX_ISSUES {
        return Err(Failure::new(413, "too many Beads issues"));
    }
    let mut seen = BTreeSet::new();
    let mut dependency_count = 0;
    values
        .into_iter()
        .map(|mut document| {
            let id = external_id(&document, "id")?.to_owned();
            if !seen.insert(id.clone()) {
                return Err(Failure::bad_request("duplicate Beads issue identifier"));
            }
            if document.get("_type").is_some_and(|kind| kind != "issue") {
                return Err(Failure::bad_request("unsupported Beads record type"));
            }
            let title = required(&document, "title")?.to_owned();
            let status = required(&document, "status")?;
            let source_time = optional_time(&document, "updated_at")?;
            let closed_time = optional_time(&document, "closed_at")?;
            let completed_at =
                if status == "closed" {
                    Some(closed_time.ok_or_else(|| {
                        Failure::bad_request("closed Beads issue requires closed_at")
                    })?)
                } else {
                    None
                };
            let dependencies = document
                .as_object_mut()
                .ok_or_else(|| Failure::bad_request("expected a Beads issue object"))?
                .remove("dependencies")
                .map(|dependencies| {
                    let Value::Array(dependencies) = dependencies else {
                        return Err(Failure::bad_request("Beads dependencies must be an array"));
                    };
                    dependency_count += dependencies.len();
                    if dependency_count > MAX_DEPENDENCIES {
                        return Err(Failure::new(413, "too many Beads dependencies"));
                    }
                    dependencies
                        .into_iter()
                        .map(|metadata| {
                            if metadata
                                .get("issue_id")
                                .is_some_and(|source| source.as_str() != Some(&id))
                            {
                                return Err(Failure::bad_request(
                                    "Beads dependency belongs to another issue",
                                ));
                            }
                            Ok(InputDependency {
                                external: external_id(&metadata, "depends_on_id")?.to_owned(),
                                kind: required(&metadata, "type")?.to_owned(),
                                metadata,
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?;
            Ok(Issue {
                id,
                title,
                document,
                source_time,
                completed_at,
                dependencies,
            })
        })
        .collect()
}

fn projection(mut document: Value) -> Value {
    if let Some(fields) = document.as_object_mut() {
        fields.remove("title");
        fields.remove("updated_at");
        fields.remove(crate::secret_authoring::FIELD);
        if let Some(Value::String(timestamp)) = fields.get_mut("closed_at")
            && let Ok(instant) = parse_time(timestamp)
        {
            fields.insert("closed_at".into(), json!(instant));
        }
    }
    document
}

fn dependency_projection(
    dependencies: &Option<Vec<Dependency>>,
) -> Option<BTreeMap<(&str, &str), &Value>> {
    dependencies.as_ref().map(|dependencies| {
        dependencies
            .iter()
            .map(|dependency| {
                (
                    (dependency.target.as_str(), dependency.kind.as_str()),
                    &dependency.metadata,
                )
            })
            .collect()
    })
}

impl Candidate {
    fn has_native_completion(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|current| current.native_completed != 0)
    }

    fn same(&self) -> Result<bool, Failure> {
        let Some(current) = &self.current else {
            return Ok(false);
        };
        let current_document =
            serde_json::from_str(&current.document).map_err(|_| Failure::internal())?;
        let same_completion = if self.has_native_completion() {
            current.completed_at.is_some() == self.issue.completed_at.is_some()
        } else {
            current.completed_at == self.issue.completed_at.map(completion_seconds)
        };
        Ok(current.title == self.issue.title
            && same_completion
            && projection(current_document) == projection(self.issue.document.clone())
            && dependency_projection(&self.before) == dependency_projection(&self.after))
    }
}

fn completion_seconds(micros: i64) -> i64 {
    micros.div_euclid(1_000_000)
}

fn blocking(dependencies: &Option<Vec<Dependency>>) -> BTreeSet<&str> {
    dependencies
        .iter()
        .flatten()
        .filter(|dependency| dependency.kind == "blocks")
        .map(|dependency| dependency.target.as_str())
        .collect()
}

impl Operation<'_> {
    pub(super) fn import_beads(&self, input: Import) -> Result<Value, Failure> {
        let issues = decode_issues(&input.content)?;
        let mut batch = BTreeMap::new();
        let mut candidates = Vec::with_capacity(issues.len());
        for mut issue in issues {
            if issue.document.get(crate::secret_authoring::FIELD).is_some() {
                return Err(Failure::bad_request(
                    "Beads documents cannot set Tix secret references",
                ));
            }
            let current = self.imported_task(&input, &issue.id)?;
            let id = import_id(self.project, &input.destination, &input.source, &issue.id);
            let path = format!("{}{id}/", input.destination);
            self.require_mutation(&path)?;
            let field = tixology::execution_capabilities::REQUIREMENTS_FIELD;
            let previous = current
                .as_ref()
                .map(|task| {
                    serde_json::from_str::<Value>(&task.document).map_err(|_| Failure::internal())
                })
                .transpose()?;
            crate::ticket_fields::human_work::validate(&issue.document, previous.as_ref())?;
            let planning = crate::ticket_fields::planning::FIELD;
            if let Some(old) = &previous {
                // Source refreshes without planning metadata retain the native decision.
                if issue.document.get(planning).is_none()
                    && let Some(plan) = old.get(planning)
                {
                    issue.document[planning] = plan.clone();
                }
                self.validate_planning_change(&id, old, &issue.document)?;
            } else {
                crate::ticket_fields::planning::validate(&issue.document, None)?;
            }
            if let Some(requirements) = issue.document.get(field)
                && previous.as_ref().and_then(|document| document.get(field)) != Some(requirements)
            {
                self.validate_task_eligibility(&issue.document)?;
            }
            tixology::Node {
                id: id.clone(),
                path: path.clone(),
                title: issue.title.clone(),
            }
            .validate()
            .map_err(|error| Failure::bad_request(error.to_string()))?;
            let before = current
                .as_ref()
                .and_then(|current| current.dependencies.as_deref())
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| Failure::internal())?;
            batch.insert(
                issue.id.clone(),
                (id.clone(), path.clone(), current.is_some()),
            );
            candidates.push(Candidate {
                issue,
                id,
                path,
                current,
                before,
                after: None,
            });
        }

        // Resolve every reference before exposing any conflict or policy result.
        let mut resolved = BTreeMap::new();
        for candidate in &mut candidates {
            for dependency in candidate.before.iter().flatten() {
                self.read_task_dependency(&dependency.target)?;
            }
            let Some(dependencies) = &candidate.issue.dependencies else {
                candidate.after.clone_from(&candidate.before);
                continue;
            };
            let mut after = Vec::with_capacity(dependencies.len());
            let mut seen = BTreeSet::new();
            for dependency in dependencies {
                let target = if let Some(target) = resolved.get(&dependency.external) {
                    String::clone(target)
                } else {
                    let target =
                        self.resolve_beads_dependency(&input, &batch, &dependency.external)?;
                    resolved.insert(dependency.external.clone(), target.clone());
                    target
                };
                if target == candidate.id && dependency.kind == "blocks" {
                    return Err(Failure::bad_request(
                        "dependencies require distinct task nodes",
                    ));
                }
                if !seen.insert((target.clone(), dependency.kind.as_str())) {
                    return Err(Failure::bad_request("duplicate Beads dependency"));
                }
                after.push(Dependency {
                    target,
                    kind: dependency.kind.clone(),
                    metadata: dependency.metadata.clone(),
                });
            }
            candidate.after = Some(after);
        }

        let mut counts = Counts::default();
        let mut writes = Vec::new();
        for candidate in candidates {
            self.check_import_identity(&candidate)?;
            let outcome = decide(
                input.policy,
                candidate.same()?,
                candidate.current.is_some(),
                candidate.issue.source_time,
                candidate
                    .current
                    .as_ref()
                    .and_then(|current| current.local_time.or(current.source_time)),
            )
            .map_err(|reason| conflict(&candidate.issue.id, reason))?;
            counts.add(outcome);
            if !matches!(outcome, Outcome::Skipped) {
                if candidate.has_native_completion() && candidate.issue.completed_at.is_none() {
                    return Err(conflict(
                        &candidate.issue.id,
                        "native completion is immutable",
                    ));
                }
                if candidate
                    .current
                    .as_ref()
                    .and_then(|current| current.lease_deadline)
                    .is_some_and(|deadline| deadline > self.req.now)
                {
                    return Err(conflict(&candidate.issue.id, "task has an active lease"));
                }
                if candidate.current.is_some() {
                    self.reject_claimed_mutation(&self.load_node(&candidate.id)?)?;
                }
                writes.push(candidate);
            }
        }

        // Materialize all endpoints and final lifecycle values before changing edges.
        for candidate in &writes {
            self.write_beads_task(&input, candidate)?;
        }
        for candidate in &writes {
            self.write_beads_edges(candidate)?;
        }
        for candidate in &writes {
            self.validate_imported_task(candidate)?;
        }
        Ok(counts.response())
    }

    fn imported_task(&self, input: &Import, external: &str) -> Result<Option<Current>, Failure> {
        self.query(
            "SELECT i.task_id, n.path, n.title, n.document, i.source_time, i.local_time,
                    s.completed_at, i.native_completed, resolution.outcome AS resolution_outcome,
                    i.dependencies, l.expires_at AS lease_deadline
             FROM import_tasks i JOIN nodes n ON n.id = i.task_id
             LEFT JOIN task_state s ON s.task_id = n.id
             LEFT JOIN task_leases l ON l.task_id = n.id
             LEFT JOIN task_resolution_current resolution ON resolution.task_id = n.id
             WHERE i.destination = ?1 AND i.source = ?2 AND i.external_id = ?3",
            &[
                json!(input.destination),
                json!(input.source),
                json!(external),
            ],
        )?
        .pop()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .transpose()
    }

    fn read_task_dependency(&self, id: &str) -> Result<(), Failure> {
        if tixology::validate_id(id).is_err() {
            return Err(not_found());
        }
        let target = self.load_node(id)?;
        if tree(&target.path) != "task" || !self.permitted("task", &target.path, READ)? {
            return Err(not_found());
        }
        Ok(())
    }

    fn resolve_beads_dependency(
        &self,
        input: &Import,
        batch: &BTreeMap<String, (String, String, bool)>,
        external: &str,
    ) -> Result<String, Failure> {
        if let Some((id, path, exists)) = batch.get(external) {
            if *exists && !self.permitted("task", path, READ)? {
                return Err(not_found());
            }
            return Ok(id.clone());
        }
        let target = self.query(
            "SELECT task_id FROM import_tasks WHERE destination = ?1 AND source = ?2 AND external_id = ?3",
            &[json!(input.destination), json!(input.source), json!(external)],
        )?;
        let id = target
            .first()
            .and_then(|row| row["task_id"].as_str())
            .unwrap_or(external);
        self.read_task_dependency(id)?;
        Ok(id.to_owned())
    }

    fn check_import_identity(&self, candidate: &Candidate) -> Result<(), Failure> {
        let matches_existing = candidate.current.as_ref().is_some_and(|current| {
            current.task_id == candidate.id && current.path == candidate.path
        });
        if matches_existing {
            return Ok(());
        }
        let occupied = self.query(
            "SELECT 1 AS occupied FROM nodes WHERE id = ?1 OR path = ?2",
            &[json!(candidate.id), json!(candidate.path)],
        )?;
        if candidate.current.is_some() || !occupied.is_empty() {
            return Err(conflict(&candidate.issue.id, "task identity collision"));
        }
        Ok(())
    }

    fn write_beads_task(&self, input: &Import, candidate: &Candidate) -> Result<(), Failure> {
        let issue = &candidate.issue;
        let completion = issue.completed_at.map(completion_seconds);
        if let Some(outcome) = candidate
            .current
            .as_ref()
            .and_then(|current| current.resolution_outcome.as_deref())
            && (outcome != "fixed" || completion.is_none())
        {
            return Err(conflict(
                &issue.id,
                "the explicit task resolution controls imported status",
            ));
        }
        if completion.is_some()
            && !candidate.has_native_completion()
            && self.workflow_pin(&candidate.id)?.is_some()
        {
            return Err(conflict(
                &issue.id,
                "pinned workflow controls task completion",
            ));
        }
        let previous = candidate
            .current
            .as_ref()
            .map(|current| serde_json::from_str(&current.document).map_err(|_| Failure::internal()))
            .transpose()?;
        let mut document = issue.document.clone();
        if let Some(previous) = &previous {
            self.preserve_claim_requirements(&candidate.id, previous, &document)?;
            self.notify_planning_promotion(&candidate.id, previous, &document)?;
        }
        self.author_secret_references(&candidate.path, &mut document, previous.as_ref())?;
        let rows = self.query(
            "INSERT INTO nodes (id, path, title, document, task_open, priority) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET title = excluded.title, document = excluded.document,
                task_open = excluded.task_open, version = nodes.version + 1
             WHERE nodes.version < 9007199254740991 RETURNING id",
            &[
                json!(candidate.id),
                json!(candidate.path),
                json!(issue.title),
                json!(document.to_string()),
                json!(u8::from(completion.is_none())),
                json!(DEFAULT_TASK_PRIORITY),
            ],
        )?;
        if rows.is_empty() {
            return Err(conflict(&issue.id, "node version exhausted"));
        }
        if completion.is_none() {
            self.accept_standalone_task(&candidate.id)?;
        }
        if completion.is_some() && !candidate.has_native_completion() {
            self.enforce_lifecycle_outcome(&candidate.id, "fixed")?;
            self.require_lifecycle_review(&candidate.id, Value::Null)?;
        }
        // A source closure still has its own timestamp in the document. The
        // scheduler keeps the timestamp recorded by the native completion operation.
        if !candidate.has_native_completion()
            && (completion.is_some()
                || candidate
                    .current
                    .as_ref()
                    .is_some_and(|current| current.completed_at.is_some()))
        {
            self.query(
                "INSERT INTO task_state (task_id, completed_at) VALUES (?1, ?2)
                 ON CONFLICT(task_id) DO UPDATE SET completed_at = excluded.completed_at",
                &[json!(candidate.id), json!(completion)],
            )?;
        }
        // Expired leases are no longer active and must not mask a newly imported lifecycle.
        if candidate
            .current
            .as_ref()
            .and_then(|current| current.lease_deadline)
            .is_some()
        {
            self.query(
                "DELETE FROM task_leases WHERE task_id = ?1 AND expires_at <= ?2",
                &[json!(candidate.id), json!(self.req.now)],
            )?;
        }
        let baseline = json!({
            "title": issue.title,
            "document": &issue.document,
            "completed_at": issue.completed_at,
            "dependencies": &candidate.after,
        });
        self.query(
            "INSERT INTO import_tasks (destination, source, external_id, task_id, source_time, baseline, dependencies)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(destination, source, external_id) DO UPDATE SET
                 source_time = excluded.source_time, local_time = NULL,
                 baseline = excluded.baseline, dependencies = excluded.dependencies",
            &[json!(input.destination), json!(input.source), json!(issue.id), json!(candidate.id),
              json!(issue.source_time), json!(baseline.to_string()),
              json!(candidate.after.as_ref().map(|dependencies| json!(dependencies).to_string()))],
        )?;
        Ok(())
    }

    fn write_beads_edges(&self, candidate: &Candidate) -> Result<(), Failure> {
        let before = blocking(&candidate.before);
        let after = blocking(&candidate.after);
        for target in before.difference(&after) {
            self.query(
                "DELETE FROM edges WHERE from_id = ?1 AND to_id = ?2 AND kind = 'depends_on' AND native = 0",
                &[json!(candidate.id), json!(target)],
            )?;
        }
        for target in after.difference(&before) {
            self.query(
                "INSERT INTO edges (from_id, to_id, kind, native) VALUES (?1, ?2, 'depends_on', 0)
                 ON CONFLICT DO NOTHING",
                &[json!(candidate.id), json!(target)],
            )?;
        }
        Ok(())
    }

    fn validate_imported_task(&self, candidate: &Candidate) -> Result<(), Failure> {
        let adds_blocker = blocking(&candidate.after)
            .difference(&blocking(&candidate.before))
            .next()
            .is_some();
        let changes_existing_lifecycle = candidate.current.as_ref().is_some_and(|current| {
            current.completed_at.is_some() != candidate.issue.completed_at.is_some()
        });
        if !adds_blocker && !changes_existing_lifecycle {
            return Ok(());
        }

        let id = json!(candidate.id);
        if adds_blocker {
            let cycle = self.query(
                "WITH RECURSIVE reachable(id) AS (
                     SELECT to_id FROM edges WHERE from_id = ?1 AND kind = 'depends_on'
                     UNION
                     SELECT e.to_id FROM reachable r JOIN edges e ON e.from_id = r.id
                     WHERE e.kind = 'depends_on'
                 )
                 SELECT 1 AS cycle FROM reachable WHERE id = ?1 LIMIT 1",
                std::slice::from_ref(&id),
            )?;
            if !cycle.is_empty() {
                return Err(conflict(
                    &candidate.issue.id,
                    "task dependency would form a cycle",
                ));
            }
        }
        let blocked = self.query(
            "WITH affected AS (
                 SELECT from_id, to_id FROM edges WHERE from_id = ?1 AND kind = 'depends_on'
                 UNION
                 SELECT from_id, to_id FROM edges WHERE to_id = ?1 AND kind = 'depends_on'
             )
             SELECT 1 AS blocked FROM affected a
             LEFT JOIN task_state target ON target.task_id = a.to_id
             WHERE target.completed_at IS NULL
                 AND (EXISTS (SELECT 1 FROM task_state WHERE task_id = a.from_id AND completed_at IS NOT NULL)
                   OR EXISTS (SELECT 1 FROM task_leases WHERE task_id = a.from_id AND expires_at > ?2))
             LIMIT 1",
            &[id, json!(self.req.now)],
        )?;
        if !blocked.is_empty() {
            return Err(conflict(
                &candidate.issue.id,
                "leased or completed tasks require completed dependencies",
            ));
        }
        Ok(())
    }

    pub(crate) fn record_local_document_revision(
        &self,
        id: &str,
        title_changed: bool,
        before: &str,
        after: &str,
    ) -> Result<(), Failure> {
        let parse = |document| {
            serde_json::from_str(document)
                .map(projection)
                .map_err(|_| Failure::internal())
        };
        if title_changed || (before != after && parse(before)? != parse(after)?) {
            self.record_local_import_revision(id, false)?;
        }
        Ok(())
    }

    pub(crate) fn record_local_import_revision(
        &self,
        id: &str,
        completed: bool,
    ) -> Result<(), Failure> {
        self.query(
            "UPDATE import_tasks SET local_time = ?2, native_completed = max(native_completed, ?3)
             WHERE task_id = ?1",
            &[
                json!(id),
                json!(self.now_micros),
                json!(u8::from(completed)),
            ],
        )?;
        Ok(())
    }

    pub(crate) fn strip_task_dependency_fields(
        &self,
        id: &str,
        path: &str,
        document: &mut Value,
    ) -> Result<(), Failure> {
        if tree(path) == "task"
            && let Some(fields) = document.as_object_mut()
            && fields.contains_key("dependencies")
            && !self
                .query(
                    "SELECT 1 AS imported FROM import_tasks WHERE task_id = ?1",
                    &[json!(id)],
                )?
                .is_empty()
        {
            fields.remove("dependencies");
        }
        Ok(())
    }

    pub(crate) fn visible_task_node(&self, node: &StoredNode) -> Result<Value, Failure> {
        let mut response = node.response()?;
        if tree(&node.path) != "task" || !response["document"].is_object() {
            return Ok(response);
        }
        let details = self.query(
            "SELECT dependencies FROM import_tasks WHERE task_id = ?1 AND dependencies IS NOT NULL",
            &[json!(node.id)],
        )?;
        let Some(raw) = details.first().and_then(|row| row["dependencies"].as_str()) else {
            return Ok(response);
        };
        let dependencies: Vec<Dependency> =
            serde_json::from_str(raw).map_err(|_| Failure::internal())?;
        let dependency_count = dependencies.len();
        let mut visible = Vec::with_capacity(dependency_count);
        for dependency in dependencies {
            match self.read_task_dependency(&dependency.target) {
                Ok(()) => visible.push(dependency.metadata),
                Err(error) if error.status == 404 => {}
                Err(error) => return Err(error),
            }
        }
        if visible.len() < dependency_count
            && response["document"].get("dependency_count").is_some()
        {
            response["document"]["dependency_count"] = json!(visible.len());
        }
        response["document"]["dependencies"] = json!(visible);
        Ok(response)
    }
}
