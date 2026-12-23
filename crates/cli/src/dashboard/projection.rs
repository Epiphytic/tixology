use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Serialize;
use serde_json::{Value, json};

use super::super::{
    Method, Request, action_commands::ActionCommand, claim_commands::TicketCommand, validate_id,
    validate_path, workflow_review::lower_hex,
};

type ReadResult = Result<Value, u16>;
const PAGE_BUDGET: usize = 4;
const PHASE_LIMIT: usize = 128;
const RETAINED_ACTIONS: usize = 128;
const RETAINED_COMMENTS: usize = 64;
const RUN_PATH_LIMIT: usize = 24;
const COMMAND_PAGE_LIMIT: usize = 20;

pub(super) fn task_target(target: &str) -> Option<(&str, Option<&str>)> {
    let tail = target.strip_prefix("task/")?;
    let (id, after) = tail
        .split_once('/')
        .map_or((tail, None), |(id, after)| (id, Some(after)));
    (validate_id(id).is_ok() && after.is_none_or(|after| lower_hex(after, 32)))
        .then_some((id, after))
}

pub(super) fn agents_target(target: &str) -> Option<&str> {
    let id = target.strip_prefix("agents/")?;
    validate_id(id).is_ok().then_some(id)
}

pub(super) struct Projection {
    project: String,
    root: String,
    root_path: Option<String>,
    active: Option<Timeline>,
    pub(super) managed_graph: Option<super::managed_graph::Config>,
}

struct Node<'a> {
    id: &'a str,
    path: &'a str,
    title: &'a str,
}

impl<'a> Node<'a> {
    fn read(raw: &'a Value) -> Option<Self> {
        let id = raw["id"].as_str()?;
        let path = raw["path"].as_str()?;
        let title = raw["title"].as_str()?;
        if raw["tree"] != "task"
            || validate_id(id).is_err()
            || validate_path(path).is_err()
            || !path.starts_with("/task/")
        {
            return None;
        }
        Some(Self { id, path, title })
    }
    fn exported(raw: &'a Value) -> Option<Self> {
        let node = tixology_ontology::navigation::TaskNode::from_json_ld(raw)?;
        Some(Self {
            id: node.id,
            path: node.path,
            title: node.title,
        })
    }
}

#[derive(Default)]
struct Timeline {
    task: String,
    comment_cursor: u64,
    action_cursor: Option<String>,
    comments: VecDeque<Value>,
    actions: VecDeque<Value>,
    command_actions: VecDeque<Value>,
}

impl Projection {
    pub(super) fn new(project: &str, root: &str) -> Self {
        Self {
            project: project.into(),
            root: root.into(),
            root_path: None,
            active: None,
            managed_graph: None,
        }
    }

    pub(super) fn authorize_ci_task(
        &self,
        id: &str,
        mut read: impl FnMut(Request) -> ReadResult,
    ) -> Result<(), u16> {
        let raw_root = read_node(&mut read, &self.root)?;
        let root = Node::read(&raw_root)
            .filter(|root| root.id == self.root && self.root_path.as_deref() == Some(root.path))
            .ok_or(404u16)?;
        let raw_task = read_node(&mut read, id)?;
        Node::read(&raw_task)
            .filter(|node| node.id == id && node.path.starts_with(root.path))
            .map(|_| ())
            .ok_or(404u16)
    }

    pub(super) fn pin_root(&mut self, path: &str) {
        self.root_path = Some(path.into());
    }

    pub(super) fn clear(&mut self) {
        self.active = None;
    }

    #[cfg(test)]
    pub(super) fn view(
        &mut self,
        target: &str,
        read: impl FnMut(Request) -> ReadResult,
    ) -> ReadResult {
        self.view_with_pending(target, read, |_| None)
    }

    pub(super) fn view_with_pending(
        &mut self,
        target: &str,
        mut read: impl FnMut(Request) -> ReadResult,
        mut pending: impl FnMut(&Run<'_>) -> Option<Pending>,
    ) -> ReadResult {
        let active = self.active.take();
        let task = if target == "phase" {
            None
        } else if let Some(id) = agents_target(target) {
            Some((id, None, false))
        } else {
            let (id, after) = task_target(target).ok_or(404u16)?;
            Some((id, after, true))
        };
        let raw_root = read_node(&mut read, &self.root)?;
        let root = Node::read(&raw_root)
            .filter(|node| {
                node.id == self.root
                    && self
                        .root_path
                        .as_deref()
                        .is_none_or(|path| path == node.path)
            })
            .ok_or(404u16)?;
        let Some((task, after, include_commands)) = task else {
            return phase(&mut read, &self.project, root, self.managed_graph.as_ref());
        };
        if self
            .managed_graph
            .as_ref()
            .is_some_and(|graph| graph.contains(task))
        {
            return Err(404);
        }
        let raw_node = read_node(&mut read, task)?;
        let node = Node::read(&raw_node)
            .filter(|node| node.id == task && node.path.starts_with(root.path))
            .ok_or(404u16)?;
        let mut timeline = active
            .filter(|active| active.task == task)
            .unwrap_or_else(|| Timeline {
                task: task.to_owned(),
                ..Timeline::default()
            });

        status(&mut read, &node, "")?;
        let more_comments = timeline.comments(&mut read)?;
        let more_actions = timeline.actions(&self.project, &mut read)?;
        let command_history =
            include_commands.then(|| command_history(&mut read, &self.project, task, after));
        let mut current = status(&mut read, &node, "")?;
        let mut claimant = verified_claim(&current);
        let mut runs = timeline.runs(&claimant);
        let mut queried_local = false;
        for run in runs.iter_mut().filter(|run| run.current_claim).take(4) {
            queried_local = true;
            run.pending =
                pending(run).map(|value| json!({"reports":value.reports,"delivery":"pending"}));
        }
        if queried_local {
            current = status(&mut read, &node, "")?;
            let now_claim = verified_claim(&current);
            if now_claim != claimant {
                claimant = now_claim;
                runs = timeline.runs(&claimant);
            }
        }
        let managed_graph = if include_commands {
            self.managed_graph
                .as_mut()
                .map(|graph| graph.read(&mut read, root.path, task))
                .unwrap_or_default()
        } else {
            super::managed_graph::Read::default()
        };
        if managed_graph.graph.is_some() {
            status(&mut read, &node, "")?;
        }
        let fresh_root = read_node(&mut read, &self.root)?;
        if Node::read(&fresh_root)
            .is_none_or(|fresh| fresh.id != root.id || fresh.path != root.path)
        {
            return Err(404);
        }
        let has_more = more_actions || more_comments || managed_graph.catching_up;
        let last_activity = [
            timeline.comments.back(),
            timeline.actions.back(),
            timeline.command_actions.back(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|row| row["received_at"].as_i64())
        .max();
        let mut result = json!({
            "task": { "id": node.id, "path": node.path, "title": node.title, "status": current["status"] },
            "claim": claimant,
            "latest_comment": if more_comments { None } else { timeline.comments.back() },
            "command_history": command_history,
            "last_activity": last_activity,
            "comments": timeline.comments,
            "actions": timeline.actions.iter().map(|action| &action["event"]).collect::<Vec<_>>(),
            "runs": runs,
            "catching_up": has_more,
            "recent_only": timeline.actions.len() == RETAINED_ACTIONS || timeline.comments.len() == RETAINED_COMMENTS,
            "instrumentation": if timeline.actions.is_empty() && timeline.command_actions.is_empty() { "unavailable" } else { "reported" },
        });
        if let Some(graph) = managed_graph.graph {
            result["managedGraph"] = graph;
        }
        self.active = Some(timeline);
        Ok(result)
    }
}

fn phase(
    read: &mut impl FnMut(Request) -> ReadResult,
    project: &str,
    root: Node<'_>,
    managed_graph: Option<&super::managed_graph::Config>,
) -> ReadResult {
    let graph = read(Request::post(
        "/exports/jsonld",
        json!({"mode":"subtree","id":root.id}),
    ))?;
    let graph = rows(&graph, "@graph")?;
    let mut nodes = graph
        .iter()
        .filter_map(|row| {
            let node = Node::exported(row)?;
            if managed_graph.is_some_and(|graph| graph.contains(node.id)) {
                return None;
            }
            node.path.starts_with(root.path).then_some((node, row))
        })
        .collect::<Vec<_>>();
    nodes.sort_unstable_by(|(a, _), (b, _)| a.path.cmp(b.path));
    let limited = nodes.len() > PHASE_LIMIT;
    let mut visible = BTreeMap::new();
    let mut entries = Vec::new();
    let mut counts = BTreeMap::from([
        ("total", 0usize),
        ("open", 0),
        ("claimed", 0),
        ("completed", 0),
    ]);
    for (node, row) in nodes.iter().take(PHASE_LIMIT) {
        let (raw, command) = match phase_status(read, project, node) {
            Ok(value) => value,
            Err(404) if node.id != root.id => continue,
            Err(error) => return Err(error),
        };
        let state = raw["status"].as_str().ok_or(503u16)?;
        let iri = row["@id"].as_str().ok_or(503u16)?;
        visible.insert(iri, (node.id, state.to_owned()));
        *counts.get_mut("total").unwrap() += 1;
        if let Some(count) = counts.get_mut(state).filter(|_| state != "total") {
            *count += 1;
        }
        entries.push(json!({
            "id":node.id,"title":node.title,"path":node.path,"status":state,
            "latest_command_unavailable":command.is_err(),
            "latest_command":command.ok().flatten(),
        }));
    }
    if !visible.values().any(|(id, _)| *id == root.id) {
        return Err(404);
    }
    let mut edges = Vec::new();
    for (_, row) in nodes.iter().take(PHASE_LIMIT) {
        let Some((from, _)) = row["@id"].as_str().and_then(|iri| visible.get(iri)) else {
            continue;
        };
        for target in tixology_ontology::navigation::dependencies(row) {
            if let Some((to, state)) = visible.get(target) {
                edges.push(json!({"task":from,"prerequisite":to,"unmet":state != "completed"}));
            }
        }
    }
    // The selection may have changed while status requests were in flight.
    let fresh = read_node(read, root.id)?;
    if Node::read(&fresh).is_none_or(|fresh| fresh.id != root.id || fresh.path != root.path) {
        return Err(404);
    }
    Ok(
        json!({"root":root.id,"root_path":root.path,"nodes":entries,"dependencies":edges,"counts":counts,"limited":limited}),
    )
}

fn phase_status(
    read: &mut impl FnMut(Request) -> ReadResult,
    project: &str,
    node: &Node<'_>,
) -> Result<(Value, Result<Option<Value>, u16>), u16> {
    let raw = status(read, node, tixology::TASK_STATUS_LATEST_COMMAND_QUERY)?;
    let Some(enrichment) = raw.get("latest_command_execution") else {
        let command = read_commands(read, project, node.id, "/latest", 1)
            .map(|(mut entries, _)| entries.pop());
        return match command {
            // A 404 can mean the route is absent or this tix is no longer readable.
            Err(404) => Ok((status(read, node, "")?, command)),
            Err(401) => Err(401),
            Err(403) => Err(404),
            _ => Ok((raw, command)),
        };
    };
    let command = match enrichment.get("entry") {
        Some(Value::Null) => Ok(None),
        Some(entry) => {
            let record_prefix = format!("urn:tixology:command-executions:{project}:{}:", node.id);
            command_entry(entry, &record_prefix).map(Some)
        }
        None => Err(503),
    };
    Ok((raw, command))
}

fn command_history(
    read: &mut impl FnMut(Request) -> ReadResult,
    project: &str,
    task: &str,
    after: Option<&str>,
) -> Value {
    let query = match after {
        Some(cursor) => format!("?after={cursor}&limit={COMMAND_PAGE_LIMIT}"),
        None => format!("?limit={COMMAND_PAGE_LIMIT}"),
    };
    match read_commands(read, project, task, &query, COMMAND_PAGE_LIMIT) {
        Ok((entries, next_cursor)) => {
            json!({"state":"ready","entries":entries,"next_cursor":next_cursor})
        }
        Err(410) if after.is_some() => json!({"state":"expired"}),
        Err(_) => json!({"state":"unavailable"}),
    }
}

fn read_commands(
    read: &mut impl FnMut(Request) -> ReadResult,
    project: &str,
    task: &str,
    suffix: &str,
    limit: usize,
) -> Result<(Vec<Value>, Option<String>), u16> {
    let page = read(Request::new(
        Method::GET,
        format!("/tasks/{task}/command-executions{suffix}"),
        None,
    ))?;
    let graph = &page["graph"];
    let graph_id = format!("urn:tixology:command-executions:{project}:{task}");
    let records = rows(graph, "@graph")?;
    if graph["@id"] != graph_id || records.len() > limit {
        return Err(503);
    }
    let cursor = match page.get("next_cursor") {
        Some(Value::Null) => None,
        Some(Value::String(cursor))
            if limit > 1
                && !records.is_empty()
                && lower_hex(cursor, 32)
                && !suffix
                    .strip_prefix("?after=")
                    .is_some_and(|query| query.starts_with(cursor)) =>
        {
            Some(cursor.clone())
        }
        _ => return Err(503),
    };
    let record_prefix = format!("{graph_id}:");
    let entries = records
        .iter()
        .map(|record| command_entry(record, &record_prefix))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((entries, cursor))
}

fn command_entry(record: &Value, record_prefix: &str) -> ReadResult {
    if record["@type"] != "CommandExecution"
        || record["@id"]
            .as_str()
            .is_none_or(|id| !id.starts_with(record_prefix))
        || record["command"].as_str().is_none()
        || record["completed_at_ms"].as_u64().is_none()
        || record
            .get("duration_ms")
            .is_some_and(|value| value.as_u64().is_none())
        || !matches!(
            (record["exit_code"].as_u64(), record["signal"].as_u64()),
            (Some(_), None) | (None, Some(1..))
        )
    {
        return Err(503);
    }
    Ok(fields(
        record,
        &[
            "command",
            "completed_at_ms",
            "duration_ms",
            "exit_code",
            "signal",
        ],
    ))
}

fn read_node(read: &mut impl FnMut(Request) -> ReadResult, id: &str) -> ReadResult {
    read(Request::new(Method::GET, format!("/nodes/{id}"), None))
}

fn status(
    read: &mut impl FnMut(Request) -> ReadResult,
    node: &Node<'_>,
    query: &str,
) -> ReadResult {
    let status = read(Request::new(
        Method::GET,
        format!("/tasks/{}/status{query}", node.id),
        None,
    ))?;
    if status["id"] != node.id || status["path"] != node.path {
        return Err(404);
    }
    if !matches!(
        status["status"].as_str(),
        Some("open" | "claimed" | "completed")
    ) {
        return Err(503);
    }
    Ok(status)
}

fn verified_claim(status: &Value) -> Value {
    if status["status"] == "claimed"
        && let (Some(claimant), Some(generation)) =
            (status["claimant"].as_str(), status["generation"].as_str())
    {
        return json!({"claimant":claimant,"generation":generation,"expires_at":status["expires_at"].as_i64()});
    }
    Value::Null
}

fn rows<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], u16> {
    value[key].as_array().map(Vec::as_slice).ok_or(503)
}

fn append(queue: &mut VecDeque<Value>, row: Value, limit: usize) {
    if queue.len() == limit {
        queue.pop_front();
    }
    queue.push_back(row);
}

impl Timeline {
    fn comments(&mut self, read: &mut impl FnMut(Request) -> ReadResult) -> Result<bool, u16> {
        for _ in 0..PAGE_BUDGET {
            let request = TicketCommand::Comments {
                id: self.task.clone(),
                after: self.comment_cursor,
            }
            .request("", "")
            .map_err(|_| 503u16)?;
            let page = read(request)?;
            let cursor = page["cursor"]
                .as_u64()
                .filter(|cursor| *cursor >= self.comment_cursor)
                .ok_or(503u16)?;
            for row in rows(&page, "updates")? {
                if row["kind"] == "comment"
                    && row["task_id"] == self.task
                    && let (Some(text), Some(author), Some(received_at)) = (
                        row["comment"].as_str(),
                        row["owner"].as_str(),
                        row["recorded_at"].as_i64(),
                    )
                {
                    append(
                        &mut self.comments,
                        json!({
                            "text":text, "author":author, "received_at":received_at, "delivery":"accepted"
                        }),
                        RETAINED_COMMENTS,
                    );
                }
            }
            if page["next_cursor"].is_null() {
                self.comment_cursor = cursor;
                return Ok(false);
            }
            if cursor == self.comment_cursor || page["next_cursor"] != cursor {
                return Err(503);
            }
            self.comment_cursor = cursor;
        }
        Ok(true)
    }

    fn actions(
        &mut self,
        project: &str,
        read: &mut impl FnMut(Request) -> ReadResult,
    ) -> Result<bool, u16> {
        let request = |after, limit| {
            ActionCommand::List {
                task: self.task.clone(),
                after,
                limit: Some(limit),
                run_id: None,
            }
            .request()
            .map_err(|_| 503u16)
        };

        // A retained row must still have a server-recognized cursor.
        let oldest = [self.actions.front(), self.command_actions.front()]
            .into_iter()
            .flatten()
            .min_by_key(|row| row["received_at"].as_i64());
        if let Some(first) = oldest.and_then(|row| row["cursor"].as_str()) {
            match read(request(Some(first.to_owned()), 1)?) {
                Ok(_) => {}
                Err(410) => {
                    self.actions.clear();
                    self.command_actions.clear();
                    self.action_cursor = None;
                }
                Err(error) => return Err(error),
            }
        }
        for _ in 0..PAGE_BUDGET {
            let page = match read(request(self.action_cursor.clone(), 100)?) {
                Ok(page) => page,
                Err(410) if self.action_cursor.is_some() => {
                    self.actions.clear();
                    self.command_actions.clear();
                    self.action_cursor = None;
                    continue;
                }
                Err(error) => return Err(error),
            };
            for row in rows(&page, "actions")? {
                if let Some(action) = action(row, project, &self.task) {
                    // Keep run attribution without using a slot in the timeline.
                    let retained = if action["event"]["type"] == "command_execution" {
                        &mut self.command_actions
                    } else {
                        &mut self.actions
                    };
                    append(retained, action, RETAINED_ACTIONS);
                }
            }
            let has_more = page["has_more"].as_bool().ok_or(503u16)?;
            let cursor = page["next_cursor"].as_str().map(str::to_owned);
            if has_more && (cursor.is_none() || cursor == self.action_cursor) {
                return Err(503);
            }
            self.action_cursor = cursor;
            if !has_more {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn runs(&self, claim: &Value) -> Vec<Run<'_>> {
        let mut runs = BTreeMap::new();
        for action in self.actions.iter().chain(&self.command_actions) {
            let binding = &action["binding"];
            let run_id = binding["run_id"].as_str().unwrap();
            let run = runs.entry(run_id).or_insert_with(|| Run {
                run_id,
                task: &self.task,
                host: binding["host"].as_str().unwrap(),
                reporter: binding["reporter"].as_str().unwrap(),
                generation: binding["generation"].as_str().unwrap(),
                worktree_id: binding["worktree_id"].as_str().unwrap(),
                current_claim: !claim.is_null()
                    && claim["claimant"] == binding["reporter"]
                    && claim["generation"] == binding["generation"],
                branch_state: "unknown",
                branch: None,
                head: None,
                paths: BTreeSet::new(),
                commits: BTreeSet::new(),
                last_received: 0,
                pending: None,
            });
            let event = &action["event"];
            let payload = &event["payload"];
            if let Some(received_at) = event["received_at"].as_i64() {
                run.last_received = run.last_received.max(received_at);
            }
            match event["type"].as_str() {
                Some("git_command") => {
                    if let Some(head) = payload["head"].as_str() {
                        run.head = Some(head);
                        run.update_branch(payload["ref"].as_str().or(Some("HEAD")));
                        if payload["operation"] == "commit" && payload["outcome"] == "success" {
                            run.commits.insert(head);
                        }
                    }
                }
                Some("git_ref_update") => {
                    if payload["scope"] == "worktree" {
                        run.update_branch(
                            payload["new_target"].as_str().or(payload["ref"].as_str()),
                        );
                        if let Some(head) = payload["head"].as_str().or(payload["new"].as_str()) {
                            run.head = Some(head);
                        }
                    }
                }
                Some("file_batch") => {
                    for change in payload["changes"].as_array().into_iter().flatten() {
                        for path in [change["path"].as_str(), change["destination"].as_str()]
                            .into_iter()
                            .flatten()
                        {
                            if run.paths.len() < RUN_PATH_LIMIT {
                                run.paths.insert(path);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        runs.into_values().collect()
    }
}

pub(super) struct Pending {
    pub(super) reports: u64,
}

#[derive(Serialize)]
pub(super) struct Run<'a> {
    pub(super) run_id: &'a str,
    pub(super) task: &'a str,
    host: &'a str,
    pub(super) reporter: &'a str,
    pub(super) generation: &'a str,
    pub(super) worktree_id: &'a str,
    current_claim: bool,
    branch_state: &'static str,
    branch: Option<&'a str>,
    head: Option<&'a str>,
    paths: BTreeSet<&'a str>,
    commits: BTreeSet<&'a str>,
    last_received: i64,
    pending: Option<Value>,
}

impl<'a> Run<'a> {
    fn update_branch(&mut self, reference: Option<&'a str>) {
        if reference == Some("HEAD") {
            self.branch_state = "detached";
            self.branch = None;
        } else if let Some(branch) = reference.and_then(|value| value.strip_prefix("refs/heads/")) {
            self.branch_state = "attached";
            self.branch = Some(branch);
        }
    }
}

fn action(row: &Value, project: &str, task: &str) -> Option<Value> {
    let kind = row["type"].as_str()?;
    let b = &row["binding"];
    if b["project"] != project || b["task"] != task {
        return None;
    }
    let binding = json!({
        "run_id": b["run_id"].as_str()?,
        "generation": b["generation"].as_str()?,
        "reporter": b["reporter"].as_str()?,
        "host": b["host"].as_str()?,
        "worktree_id": b["worktree_id"].as_str()?
    });
    let raw = &row["payload"];
    let (kind, payload) = match (kind, row["version"].as_u64(), row["unknown"].as_bool()) {
        ("run_start" | "command_execution", Some(1), None | Some(false)) => (kind, json!({})),
        ("run_end", Some(1), None | Some(false)) => (kind, fields(raw, &["outcome"])),
        ("coverage_gap", Some(1), None | Some(false)) => {
            (kind, fields(raw, &["reason", "count", "from", "to"]))
        }
        ("git_ref_update", Some(1), None | Some(false)) => (
            kind,
            fields(
                raw,
                &[
                    "ref",
                    "scope",
                    "old",
                    "new",
                    "head",
                    "old_target",
                    "new_target",
                    "commit_time",
                    "author_time",
                ],
            ),
        ),
        ("git_command", Some(1), None | Some(false)) => (
            kind,
            fields(raw, &["operation", "outcome", "elapsed_ms", "ref", "head"]),
        ),
        ("file_batch", Some(1), None | Some(false)) => (
            kind,
            json!({
                "changes":raw["changes"].as_array()?.iter().map(|row| fields(row, &["operation","path","destination"])).collect::<Vec<_>>()
            }),
        ),
        _ => ("unknown", Value::Null),
    };
    let received_at = row["received_at"].as_i64()?;
    Some(json!({
        "cursor":row["cursor"].as_str()?, "received_at":received_at, "binding":binding,
        "event": {
            "type":kind, "payload":payload, "run_id":binding["run_id"], "delivery":"accepted",
            "observed_at":row["observed_at"].as_i64()?, "received_at":received_at,
            "future_clock":row["future_clock"].as_bool().unwrap_or(false)
        }
    }))
}

fn fields(raw: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|key| {
                let value = raw.get(key)?;
                (value.is_string() || value.is_i64() || value.is_u64())
                    .then(|| ((*key).to_owned(), value.clone()))
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests;
