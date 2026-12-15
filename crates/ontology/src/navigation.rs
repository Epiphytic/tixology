//! Local navigation of an already authorized JSON-LD task projection.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

pub const MAX_NODES: usize = 100;
pub const MAX_EDGES: usize = 200;
pub const MAX_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
pub struct TaskNode<'a> {
    pub id: &'a str,
    pub path: &'a str,
    pub title: &'a str,
}

impl<'a> TaskNode<'a> {
    pub fn from_json_ld(row: &'a Value) -> Option<Self> {
        let text = |key: &str| {
            let term = row[key].as_array()?.first()?;
            term.as_str().or_else(|| term["@value"].as_str())
        };
        let id = text("urn:tixology:vocab:id")?;
        let path = text("urn:tixology:vocab:path")?;
        let title = text("urn:tixology:vocab:title")?;
        if text("urn:tixology:vocab:tree")? != "task"
            || !path.starts_with("/task/")
            || tixology::validate_id(id).is_err()
            || tixology::validate_path(path).is_err()
        {
            return None;
        }
        Some(Self { id, path, title })
    }
}

pub fn dependencies(row: &Value) -> impl Iterator<Item = &str> {
    row["urn:tixology:relation:depends_on"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|target| target.as_str().or_else(|| target["@id"].as_str()))
}

#[derive(Serialize)]
pub struct Edge<'a> {
    task: &'a str,
    prerequisite: &'a str,
}

#[derive(Serialize)]
pub struct Graph<'a> {
    nodes: Vec<TaskNode<'a>>,
    edges: Vec<Edge<'a>>,
}

/// Filter to the pinned task root and omit edges with endpoints outside the
/// authorized page. Bounds fail explicitly instead of exposing hidden counts.
pub fn phase_graph<'a>(
    value: &'a Value,
    root: &str,
    branch: &str,
) -> Result<Graph<'a>, &'static str> {
    if !branch.starts_with("/task/") || tixology::validate_path(branch).is_err() {
        return Err("invalid graph scope");
    }
    let rows = value["@graph"].as_array().ok_or("invalid JSON-LD graph")?;
    let mut visible = BTreeMap::new();
    let mut identities = BTreeSet::new();
    for row in rows {
        let Some(node) = TaskNode::from_json_ld(row).filter(|node| node.path.starts_with(branch))
        else {
            continue;
        };
        let iri = row["@id"].as_str().ok_or("invalid graph identity")?;
        if !identities.insert(node.id) || visible.insert(iri, (node, row)).is_some() {
            return Err("duplicate graph identity");
        }
        if visible.len() > MAX_NODES {
            return Err("visible graph node limit exceeded");
        }
    }
    if !visible
        .values()
        .any(|(node, _)| node.id == root && node.path == branch)
    {
        return Err("graph root unavailable");
    }

    let mut edges = BTreeSet::new();
    for (node, row) in visible.values() {
        for target in dependencies(row).filter_map(|iri| visible.get(iri)) {
            edges.insert((node.id, target.0.id));
            if edges.len() > MAX_EDGES {
                return Err("visible graph edge limit exceeded");
            }
        }
    }
    let edges = edges
        .into_iter()
        .map(|(task, prerequisite)| Edge { task, prerequisite })
        .collect();
    let mut nodes: Vec<_> = visible.into_values().map(|(node, _)| node).collect();
    nodes.sort_unstable_by_key(|node| (node.path, node.id));
    Ok(Graph { nodes, edges })
}

pub fn phase_graph_json(input: &str, root: &str, branch: &str) -> Result<String, &'static str> {
    if input.len() > MAX_BYTES {
        return Err("graph response exceeds 64 KiB");
    }
    let value = serde_json::from_str(input).map_err(|_| "invalid JSON-LD graph")?;
    let graph = phase_graph(&value, root, branch)?;
    serde_json::to_string(&graph).map_err(|_| "could not encode graph view")
}
