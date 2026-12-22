use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    forest::{StoredNode, not_found},
    validate_id,
};

const MAX_ROOTS: usize = 64;
const MAX_DEPTH: usize = 32;
const MAX_HISTORY_LIMIT: u32 = 100;
const BATCH_SIZE: usize = 128;

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Export {
    Import {
        destination: String,
        source: String,
    },
    Forest {
        history_limit: Option<u32>,
    },
    Subtree {
        id: String,
        history_limit: Option<u32>,
    },
    Neighborhood {
        roots: Vec<Root>,
        history_limit: Option<u32>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Root {
    id: String,
    depth: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layer: Option<Layer>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Layer {
    Project,
    Task,
    Role,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Edge {
    from_id: String,
    to_id: String,
    kind: String,
}

impl Edge {
    fn contains(from_id: &str, to_id: &str) -> Self {
        Self {
            from_id: from_id.into(),
            to_id: to_id.into(),
            kind: "contains".into(),
        }
    }
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Boundary {
    id: String,
    from_id: String,
    kind: String,
    direction: Direction,
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Deserialize)]
struct NodePath {
    id: String,
    path: String,
}

#[derive(Deserialize)]
struct Neighbor {
    neighbor: String,
    path: String,
    #[serde(flatten)]
    edge: Edge,
}

const OUTGOING: &str = "
    SELECT e.from_id, e.to_id, e.kind
    FROM json_each(?1) AS selected
    CROSS JOIN edges e ON e.from_id = selected.value";

const HISTORY_EDGES: &str = "
    SELECT e.from_id, e.to_id, e.kind
    FROM json_each(?1) AS history
    CROSS JOIN edges e ON e.from_id = history.value
    UNION ALL
    SELECT e.from_id, e.to_id, e.kind
    FROM json_each(?1) AS history
    CROSS JOIN edges e ON e.to_id = history.value";

// Resolve incident typed edges in both directions and canonical parent/child
// relationships by unique path. Only paths and IDs are needed until a node
// has passed the read filter and has been selected for the result. Child
// discovery seeks past each immediate child's subtree in the path index.
// When the first path in a segment belongs to a deeper node, there is no
// stored immediate child for that segment.
const NEIGHBORS: &str = "
    WITH RECURSIVE frontier AS (
        SELECT json_extract(value, '$[0]') AS id,
               json_extract(value, '$[1]') AS path,
               json_extract(value, '$[2]') AS parent,
               json_extract(value, '$[3]') AS upper
        FROM json_each(?1)
    ),
    child_paths(id, parent, upper, candidate) AS (
        SELECT f.id, f.path, f.upper,
               (SELECT path FROM nodes WHERE path > f.path AND path < f.upper ORDER BY path LIMIT 1)
        FROM frontier f
        UNION ALL
        SELECT c.id, c.parent, c.upper,
               (SELECT path FROM nodes
                WHERE path >= substr(c.candidate, 1, length(c.parent)
                      + instr(substr(c.candidate, length(c.parent) + 1), '/') - 1) || '0'
                  AND path < c.upper
                ORDER BY path LIMIT 1)
        FROM child_paths c
        WHERE c.candidate IS NOT NULL
    )
    SELECT n.id AS neighbor, n.path, e.from_id, e.to_id, e.kind
    FROM frontier f
    CROSS JOIN edges e ON e.from_id = f.id
    CROSS JOIN nodes n ON n.id = e.to_id
    WHERE ?2 = 0 OR substr(n.path, 1, 9) != '/history/'
    UNION ALL
    SELECT n.id AS neighbor, n.path, e.from_id, e.to_id, e.kind
    FROM frontier f
    CROSS JOIN edges e ON e.to_id = f.id
    CROSS JOIN nodes n ON n.id = e.from_id
    WHERE ?2 = 0 OR substr(n.path, 1, 9) != '/history/'
    UNION ALL
    SELECT n.id AS neighbor, n.path,
           n.id AS from_id, f.id AS to_id, 'contains' AS kind
    FROM frontier f
    CROSS JOIN nodes n ON n.path = f.parent
    UNION ALL
    SELECT n.id AS neighbor, n.path,
           c.id AS from_id, n.id AS to_id, 'contains' AS kind
    FROM child_paths c
    CROSS JOIN nodes n ON n.path = c.candidate
    WHERE instr(substr(c.candidate, length(c.parent) + 1), '/') = length(c.candidate) - length(c.parent)";

// Each target contributes at most K readable records in timeline order.
// A record outside that target's top K cannot be in the global top K.
const LATEST_HISTORY: &str = "
    WITH explicit_history AS MATERIALIZED (SELECT value AS id FROM json_each(?4))
    SELECT DISTINCT json_extract(item.value, '$[0]') AS history_id,
           json_extract(item.value, '$[1]') AS recorded_at
    FROM json_each(?1) AS target
    CROSS JOIN json_each((
        SELECT json_group_array(json_array(from_id, history_recorded_at))
        FROM (
            SELECT e.from_id, e.history_recorded_at
            FROM edges e
            CROSS JOIN nodes n ON n.id = e.from_id
            WHERE e.to_id = target.value
              AND e.kind = 'records' AND e.history_recorded_at IS NOT NULL
              AND e.from_id NOT IN (SELECT id FROM explicit_history)
              AND EXISTS (SELECT 1 FROM json_each(?2) AS branch
                          WHERE instr(n.path, branch.value) = 1)
            ORDER BY e.history_recorded_at DESC, e.from_id DESC
            LIMIT ?3
        )
    )) AS item
    ORDER BY recorded_at DESC, history_id DESC
    LIMIT ?3";

fn is_history(path: &str) -> bool {
    path.starts_with("/history/")
}

struct Scope(Vec<String>);

impl Scope {
    fn new(mut branches: Vec<String>) -> Self {
        branches.sort_unstable();
        let mut scopes: Vec<String> = Vec::new();
        for branch in branches {
            if !scopes.last().is_some_and(|scope| branch.starts_with(scope)) {
                scopes.push(branch);
            }
        }
        Self(scopes)
    }

    fn reads(&self, path: &str) -> bool {
        let end = self.0.partition_point(|scope| scope.as_str() <= path);
        end != 0 && path.starts_with(&self.0[end - 1])
    }
}

// Canonical paths end in ASCII '/'. Replacing it with ASCII '0' gives
// the exclusive upper bound of the subtree in the binary path index.
fn path_upper(path: &str) -> String {
    let mut upper = path[..path.len() - 1].to_owned();
    upper.push('0');
    upper
}

fn parent_path(path: &str) -> Option<&str> {
    let slash = path[..path.len() - 1].rfind('/')?;
    (slash != 0).then_some(&path[..=slash])
}

fn decode<T: DeserializeOwned>(row: Value) -> Result<T, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

type Nodes = BTreeMap<String, StoredNode>;

// Check the sidecar in the same indexed read as the exact document. The
// branch and ID loaders only receive selections already scoped for export.
const NODE_COLUMNS: &str = "n.id, n.path, n.title, n.document, n.version, n.priority,
    CASE WHEN substr(n.path, 1, 6) = '/task/' THEN EXISTS (
        SELECT 1 FROM ticket_archive_documents cold WHERE cold.task_id = n.id
    ) ELSE 0 END AS archived";

fn decode_node(row: Value) -> Result<StoredNode, Failure> {
    match row["archived"].as_i64() {
        Some(0) => decode(row),
        Some(1) => Err(crate::archive_consumers::original_unavailable()),
        _ => Err(Failure::internal()),
    }
}

pub(super) fn selected_nodes_query() -> String {
    format!(
        "SELECT {NODE_COLUMNS}
         FROM json_each(?1) AS selected CROSS JOIN nodes n ON n.id = selected.value"
    )
}

fn graph(
    operation: &Operation<'_>,
    nodes: Nodes,
    edges: BTreeSet<Edge>,
    boundaries: BTreeSet<Boundary>,
) -> Result<Value, Failure> {
    let nodes = nodes
        .into_values()
        .map(|node| operation.visible_task_node(&node))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"nodes": nodes, "edges": edges, "boundaries": boundaries}))
}

fn partition_facts(
    facts: BTreeSet<Edge>,
    selected: impl Fn(&str) -> bool,
) -> (BTreeSet<Edge>, BTreeSet<Boundary>) {
    let mut edges = BTreeSet::new();
    let mut boundaries = BTreeSet::new();
    for edge in facts {
        let (id, from_id, direction) = match (selected(&edge.from_id), selected(&edge.to_id)) {
            (true, true) => {
                edges.insert(edge);
                continue;
            }
            (true, false) => (edge.to_id, edge.from_id, Direction::Outgoing),
            (false, true) => (edge.from_id, edge.to_id, Direction::Incoming),
            (false, false) => continue,
        };
        boundaries.insert(Boundary {
            id,
            from_id,
            kind: edge.kind,
            direction,
        });
    }
    (edges, boundaries)
}

impl Operation<'_> {
    pub(super) fn export(&self) -> Result<Value, Failure> {
        let input: Export = self.parse()?;
        if let Export::Import {
            destination,
            source,
        } = &input
        {
            return self.export_import(destination, source);
        }
        let history_limit = match &input {
            Export::Import { .. } => unreachable!("import graph handled before native export"),
            Export::Forest { history_limit } => *history_limit,
            Export::Subtree { id, history_limit } => {
                validate_id(id)?;
                *history_limit
            }
            Export::Neighborhood {
                roots,
                history_limit,
            } => {
                if roots.is_empty() || roots.len() > MAX_ROOTS {
                    return Err(Failure::bad_request(format!(
                        "neighborhood requires 1 to {MAX_ROOTS} roots"
                    )));
                }
                for root in roots {
                    validate_id(&root.id)?;
                    if root.depth > MAX_DEPTH {
                        return Err(Failure::bad_request(format!(
                            "depth must be between 0 and {MAX_DEPTH}"
                        )));
                    }
                }
                *history_limit
            }
        };
        if history_limit.is_some_and(|limit| limit > MAX_HISTORY_LIMIT) {
            return Err(Failure::bad_request(format!(
                "history_limit must be between 0 and {MAX_HISTORY_LIMIT}"
            )));
        }
        let scope = Scope::new(self.read_branches()?);
        match input {
            Export::Import { .. } => unreachable!("import graph handled before native export"),
            Export::Forest { history_limit } => self.export_forest(&scope, history_limit),
            Export::Subtree { id, history_limit } => {
                let root = self.load_node(&id)?;
                if !scope.reads(&root.path) {
                    return Err(not_found());
                }
                self.export_subtree(root, &scope, history_limit)
            }
            Export::Neighborhood {
                roots,
                history_limit,
            } => self.export_neighborhood(roots, &scope, history_limit),
        }
    }

    fn nodes_in_branches(&self, branches: &[String]) -> Result<Nodes, Failure> {
        let mut nodes = Nodes::new();
        let sql = format!("SELECT {NODE_COLUMNS} FROM nodes n WHERE n.path >= ?1 AND n.path < ?2");
        for branch in branches {
            for row in self.query(&sql, &[json!(branch), json!(path_upper(branch))])? {
                let node = decode_node(row)?;
                nodes.insert(node.id.clone(), node);
            }
        }
        Ok(nodes)
    }

    fn export_forest(&self, scope: &Scope, history_limit: Option<u32>) -> Result<Value, Failure> {
        let branches: Vec<_> = scope
            .0
            .iter()
            .filter(|branch| history_limit.is_none() || !is_history(branch))
            .cloned()
            .collect();
        let mut nodes = self.nodes_in_branches(&branches)?;
        let by_path: BTreeMap<_, _> = nodes
            .values()
            .map(|node| (node.path.as_str(), node.id.as_str()))
            .collect();
        let mut edges: BTreeSet<_> = nodes
            .values()
            .filter_map(|node| {
                let parent = parent_path(&node.path)?;
                Some(Edge::contains(by_path.get(parent)?, &node.id))
            })
            .collect();

        let ids: Vec<_> = nodes.keys().collect();
        for batch in ids.chunks(BATCH_SIZE) {
            for row in self.query(OUTGOING, &[json!(batch).to_string().into()])? {
                let edge: Edge = decode(row)?;
                if nodes.contains_key(&edge.to_id) {
                    edges.insert(edge);
                }
            }
        }
        if let Some(limit) = history_limit {
            self.add_history(&mut nodes, &mut edges, scope, limit)?;
        }
        graph(self, nodes, edges, BTreeSet::new())
    }

    fn export_subtree(
        &self,
        root: StoredNode,
        scope: &Scope,
        history_limit: Option<u32>,
    ) -> Result<Value, Failure> {
        if let Some(limit) = history_limit
            && is_history(&root.path)
        {
            let mut nodes = Nodes::from([(root.id.clone(), root)]);
            let mut edges = BTreeSet::new();
            self.add_history(&mut nodes, &mut edges, scope, limit)?;
            return graph(self, nodes, edges, BTreeSet::new());
        }
        let mut nodes = self.nodes_in_branches(&[root.path])?;
        let selected: Vec<_> = nodes.values().collect();
        let mut facts = BTreeSet::new();
        for batch in selected.chunks(BATCH_SIZE) {
            for neighbor in self.neighbors(
                batch
                    .iter()
                    .map(|node| (node.id.as_str(), node.path.as_str())),
                history_limit.is_some(),
            )? {
                if scope.reads(&neighbor.path) {
                    facts.insert(neighbor.edge);
                }
            }
        }
        let (mut edges, boundaries) = partition_facts(facts, |id| nodes.contains_key(id));
        if let Some(limit) = history_limit {
            self.add_history(&mut nodes, &mut edges, scope, limit)?;
        }
        graph(self, nodes, edges, boundaries)
    }

    fn neighbors<'a>(
        &self,
        nodes: impl Iterator<Item = (&'a str, &'a str)>,
        capped: bool,
    ) -> Result<Vec<Neighbor>, Failure> {
        let args: Vec<_> = nodes
            .map(|(id, path)| json!([id, path, parent_path(path), path_upper(path)]))
            .collect();
        self.query(
            NEIGHBORS,
            &[json!(args).to_string().into(), json!(u8::from(capped))],
        )?
        .into_iter()
        .map(decode)
        .collect()
    }

    fn export_neighborhood(
        &self,
        roots: Vec<Root>,
        scope: &Scope,
        history_limit: Option<u32>,
    ) -> Result<Value, Failure> {
        let mut levels = vec![BTreeMap::new(); MAX_DEPTH + 1];
        let root_ids: Vec<_> = roots.iter().map(|root| &root.id).collect();
        let mut root_paths = BTreeMap::new();
        for row in self.query(
            "SELECT n.id, n.path FROM json_each(?1) AS roots CROSS JOIN nodes n ON n.id = roots.value",
            &[json!(root_ids).to_string().into()],
        )? {
            let node: NodePath = decode(row)?;
            if !scope.reads(&node.path) {
                return Err(not_found());
            }
            root_paths.insert(node.id, node.path);
        }
        for root in &roots {
            let path = root_paths.get(&root.id).ok_or_else(not_found)?.clone();
            levels[root.depth].insert(root.id.clone(), path);
        }

        let mut selected = BTreeSet::new();
        let mut facts = BTreeSet::new();
        // Process decreasing remaining depth so the first visit has the
        // greatest budget available from any root or path.
        for depth in (0..=MAX_DEPTH).rev() {
            let frontier: Vec<_> = std::mem::take(&mut levels[depth])
                .into_iter()
                .filter_map(|(id, path)| {
                    let first_visit = selected.insert(id.clone());
                    let structural = history_limit.is_none() || !is_history(&path);
                    (first_visit && structural).then_some(NodePath { id, path })
                })
                .collect();
            for batch in frontier.chunks(BATCH_SIZE) {
                for candidate in self.neighbors(
                    batch
                        .iter()
                        .map(|node| (node.id.as_str(), node.path.as_str())),
                    history_limit.is_some(),
                )? {
                    if !scope.reads(&candidate.path) {
                        continue;
                    }
                    if depth > 0 && !selected.contains(&candidate.neighbor) {
                        levels[depth - 1].insert(candidate.neighbor, candidate.path);
                    }
                    facts.insert(candidate.edge);
                }
            }
        }

        let (mut edges, boundaries) = partition_facts(facts, |id| selected.contains(id));
        let ids: Vec<_> = selected.iter().map(String::as_str).collect();
        let mut nodes = self.nodes_by_id(&ids)?;
        if let Some(limit) = history_limit {
            self.add_history(&mut nodes, &mut edges, scope, limit)?;
        }
        let mut result = graph(self, nodes, edges, boundaries)?;
        result["roots"] = json!(roots);
        Ok(result)
    }

    fn nodes_by_id(&self, ids: &[&str]) -> Result<Nodes, Failure> {
        let mut nodes = Nodes::new();
        let sql = selected_nodes_query();
        for batch in ids.chunks(BATCH_SIZE) {
            for row in self.query(&sql, &[json!(batch).to_string().into()])? {
                let node = decode_node(row)?;
                nodes.insert(node.id.clone(), node);
            }
        }
        Ok(nodes)
    }

    fn add_history(
        &self,
        nodes: &mut Nodes,
        edges: &mut BTreeSet<Edge>,
        scope: &Scope,
        limit: u32,
    ) -> Result<(), Failure> {
        let (mut history, targets): (Vec<_>, Vec<_>) =
            nodes.values().partition(|node| is_history(&node.path));
        let target_ids: BTreeSet<_> = targets.iter().map(|node| node.id.as_str()).collect();
        let explicit_ids: Vec<_> = history.iter().map(|node| node.id.as_str()).collect();
        let mut attached = Nodes::new();
        if limit > 0 && !targets.is_empty() {
            #[derive(Deserialize)]
            struct HistoryId {
                history_id: String,
            }
            let rows = self.query(
                LATEST_HISTORY,
                &[
                    json!(target_ids).to_string().into(),
                    json!(scope.0).to_string().into(),
                    json!(limit),
                    json!(explicit_ids).to_string().into(),
                ],
            )?;
            let ids = rows
                .into_iter()
                .map(decode::<HistoryId>)
                .collect::<Result<Vec<_>, _>>()?;
            let ids: Vec<_> = ids.iter().map(|row| row.history_id.as_str()).collect();
            attached = self.nodes_by_id(&ids)?;
            history.extend(attached.values());
        }
        let by_path: BTreeMap<_, _> = history
            .iter()
            .map(|node| (node.path.as_str(), node.id.as_str()))
            .collect();
        edges.extend(by_path.iter().filter_map(|(path, id)| {
            let parent = parent_path(path)?;
            Some(Edge::contains(by_path.get(parent)?, id))
        }));
        let history_ids: Vec<_> = by_path.into_values().collect();
        let selected = |id: &str| nodes.contains_key(id) || attached.contains_key(id);
        for batch in history_ids.chunks(BATCH_SIZE) {
            for row in self.query(HISTORY_EDGES, &[json!(batch).to_string().into()])? {
                let edge: Edge = decode(row)?;
                if selected(&edge.from_id) && selected(&edge.to_id) {
                    edges.insert(edge);
                }
            }
        }
        nodes.append(&mut attached);
        Ok(())
    }
}
