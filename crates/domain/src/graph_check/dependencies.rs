use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Failure, Operation, forest::not_found, validate_id};

mod query;

const MAX_DEPTH: usize = 8;
const MAX_ROWS: usize = 512;
const MAX_PAGE: usize = 100;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Phase,
    Task,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Vertex {
    kind: Kind,
    id: String,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    #[default]
    Upstream,
    Downstream,
    Both,
}

#[derive(Clone, Copy)]
enum Walk {
    Upstream,
    Downstream,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Input {
    task: Option<String>,
    phase: Option<String>,
    direction: Direction,
    depth: usize,
    limit: usize,
    include_completed: bool,
    cursor: Option<String>,
}

impl Default for Input {
    fn default() -> Self {
        Self {
            task: None,
            phase: None,
            direction: Direction::Upstream,
            depth: 2,
            limit: 25,
            include_completed: false,
            cursor: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
enum Relation {
    #[serde(rename = "depends_on")]
    DependsOn,
    #[serde(rename = "inherited_phase_gate")]
    InheritedPhaseGate,
    #[serde(rename = "phase_member")]
    PhaseMember,
    #[serde(rename = "phase_prerequisite")]
    PhasePrerequisite,
    #[serde(rename = "shared_prerequisite")]
    SharedPrerequisite,
}

impl Relation {
    fn name(&self) -> &'static str {
        match self {
            Self::DependsOn => "depends_on",
            Self::InheritedPhaseGate => "inherited_phase_gate",
            Self::PhaseMember => "phase_member",
            Self::PhasePrerequisite => "phase_prerequisite",
            Self::SharedPrerequisite => "shared_prerequisite",
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Edge {
    relation: Relation,
    consumer: Vertex,
    producer: Vertex,
    via: Option<Vertex>,
}

struct Row {
    edge: Edge,
    consumer_completed: Option<bool>,
    producer_completed: Option<bool>,
    blocking: bool,
    phase_stage: Option<String>,
    phase_revision: Option<String>,
    merge_commit: Option<String>,
    override_revision: Option<String>,
}

impl Row {
    fn project(&self, depth: usize) -> Value {
        let mut consumer = json!(self.edge.consumer);
        let mut producer = json!(self.edge.producer);
        if let Some(completed) = self.consumer_completed {
            consumer["completed"] = json!(completed);
        }
        if let Some(completed) = self.producer_completed {
            producer["completed"] = json!(completed);
        }
        let milestone = matches!(
            self.edge.relation,
            Relation::InheritedPhaseGate | Relation::PhasePrerequisite
        )
        .then(|| {
            let review_override = !self.blocking
                && self.phase_stage.as_deref() == Some("review_approved")
                && self.override_revision.is_some();
            json!({
                "required":if review_override {"review_approved"} else {"verified_integration"},
                "status":if self.blocking {"pending"} else {"satisfied"},
                "stage":self.phase_stage,
                "revision":self.phase_revision,
                "merge_commit":self.merge_commit,
            })
        });
        json!({
            "depth":depth, "kind":self.edge.relation.name(),
            "consumer":consumer, "producer":producer, "via":self.edge.via,
            "blocking":self.blocking, "milestone":milestone,
        })
    }
}

#[derive(Default)]
struct Traversal {
    rows: BTreeMap<Edge, (usize, Row)>,
    truncated: bool,
}

fn traverse(
    root: &Vertex,
    depth: usize,
    direction: Walk,
    history: bool,
    mut neighbors: impl FnMut(&BTreeSet<Vertex>, Walk) -> Result<Vec<Row>, Failure>,
) -> Result<Traversal, Failure> {
    let mut found = Traversal::default();
    let mut visited = BTreeSet::from([root.clone()]);
    let mut frontier = visited.clone();
    for level in 1..=depth {
        if frontier.is_empty() {
            break;
        }
        let rows = neighbors(&frontier, direction)?;
        found.truncated |= rows.len() > MAX_ROWS;
        let mut next = BTreeSet::new();
        for row in rows.into_iter().take(MAX_ROWS) {
            if found.rows.contains_key(&row.edge) {
                continue;
            }
            if found.rows.len() == MAX_ROWS {
                found.truncated = true;
                break;
            }
            let satisfied_gate = !row.blocking
                && matches!(
                    row.edge.relation,
                    Relation::PhasePrerequisite | Relation::InheritedPhaseGate
                );
            if row.edge.relation != Relation::SharedPrerequisite && (history || !satisfied_gate) {
                let other = match direction {
                    Walk::Upstream => &row.edge.producer,
                    Walk::Downstream => &row.edge.consumer,
                };
                if visited.insert(other.clone()) {
                    next.insert(other.clone());
                }
            }
            found.rows.insert(row.edge.clone(), (level, row));
        }
        if found.truncated {
            break;
        }
        frontier = next;
    }
    Ok(found)
}

fn cursor_offset(cursor: Option<&str>, digest: &str, count: usize) -> Result<usize, Failure> {
    let Some(cursor) = cursor else { return Ok(0) };
    let invalid = || Failure::bad_request("invalid dependency cursor");
    let (offset, expected) = cursor.split_once('.').ok_or_else(invalid)?;
    let offset = offset
        .parse::<usize>()
        .ok()
        .filter(|offset| *offset > 0 && *offset <= MAX_ROWS)
        .ok_or_else(invalid)?;
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid());
    }
    if expected != digest || offset >= count {
        return Err(Failure::new(
            409,
            "dependency view changed or cursor has a different scope",
        ));
    }
    Ok(offset)
}

impl Operation<'_> {
    pub(crate) fn dependency_view(&self) -> Result<Value, Failure> {
        let input: Input = self.parse()?;
        if !(1..=MAX_DEPTH).contains(&input.depth) || !(1..=MAX_PAGE).contains(&input.limit) {
            return Err(Failure::bad_request(
                "dependency depth must be 1 to 8 and limit must be 1 to 100",
            ));
        }
        let root = match (&input.task, &input.phase) {
            (Some(id), None) => Vertex {
                kind: Kind::Task,
                id: id.clone(),
            },
            (None, Some(id)) => Vertex {
                kind: Kind::Phase,
                id: id.clone(),
            },
            _ => return Err(Failure::bad_request("select one task or one phase")),
        };
        validate_id(&root.id)?;
        let branches = self.read_branches()?;
        let target =
            query::root(self, &root, input.include_completed, &branches)?.ok_or_else(not_found)?;
        let visibility = if branches.iter().any(|branch| branch == "/task/") {
            "complete"
        } else {
            "scoped"
        };
        let walks: &[_] = match input.direction {
            Direction::Upstream => &[Walk::Upstream],
            Direction::Downstream => &[Walk::Downstream],
            Direction::Both => &[Walk::Upstream, Walk::Downstream],
        };
        let mut view = Traversal::default();
        let scopes = json!(branches).to_string();
        for &walk in walks {
            let result = traverse(
                &root,
                input.depth,
                walk,
                input.include_completed,
                |frontier, walk| {
                    query::neighbors(self, frontier, walk, input.include_completed, &scopes)
                },
            )?;
            view.truncated |= result.truncated;
            for (edge, (depth, row)) in result.rows {
                match view.rows.entry(edge) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert((depth, row));
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry)
                        if depth < entry.get().0 =>
                    {
                        entry.insert((depth, row));
                    }
                    _ => {}
                }
            }
        }
        let mut rows: Vec<_> = view.rows.into_values().collect();
        rows.sort_unstable_by(|a, b| (a.0, &a.1.edge).cmp(&(b.0, &b.1.edge)));
        view.truncated |= rows.len() > MAX_ROWS;
        let rows: Vec<_> = rows
            .into_iter()
            .take(MAX_ROWS)
            .map(|(depth, row)| row.project(depth))
            .collect();
        let scope = json!({
            "target":target,"visibility":visibility,"direction":input.direction,
            "depth":input.depth,"include_completed":input.include_completed,"truncated":view.truncated
        });
        let fingerprint = format!(
            "{:x}",
            Sha256::digest(json!([self.project, self.req.principal, scope, rows]).to_string())
        );
        let offset = cursor_offset(input.cursor.as_deref(), &fingerprint, rows.len())?;
        let end = (offset + input.limit).min(rows.len());
        let mut result = scope;
        result["version"] = json!(1);
        result["rows"] = json!(&rows[offset..end]);
        result["next_cursor"] = json!((end < rows.len()).then(|| format!("{end}.{fingerprint}")));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(id: &str) -> Vertex {
        Vertex {
            kind: Kind::Task,
            id: id.into(),
        }
    }

    fn dependency(from: &str, to: &str) -> Row {
        Row {
            edge: Edge {
                relation: Relation::DependsOn,
                consumer: task(from),
                producer: task(to),
                via: None,
            },
            consumer_completed: Some(false),
            producer_completed: Some(false),
            blocking: true,
            phase_stage: None,
            phase_revision: None,
            merge_commit: None,
            override_revision: None,
        }
    }

    #[test]
    fn a_cycle_retains_its_edges_and_expands_each_vertex_once() {
        let mut expanded = BTreeSet::new();
        let result = traverse(
            &task("start"),
            MAX_DEPTH,
            Walk::Upstream,
            false,
            |frontier, _| {
                let node = frontier.first().unwrap();
                assert!(expanded.insert(node.clone()));
                Ok(vec![match node.id.as_str() {
                    "start" => dependency("start", "other"),
                    "other" => dependency("other", "start"),
                    _ => unreachable!(),
                }])
            },
        )
        .unwrap();
        assert_eq!(expanded.len(), 2);
        assert_eq!(result.rows.len(), 2);
        assert!(!result.truncated);
    }

    #[test]
    fn high_fanout_returns_a_bounded_prefix() {
        let started = std::time::Instant::now();
        let result = traverse(&task("start"), MAX_DEPTH, Walk::Upstream, false, |_, _| {
            Ok((0..=MAX_ROWS)
                .map(|i| dependency("start", &format!("task-{i:04}")))
                .collect())
        })
        .unwrap();
        assert_eq!(result.rows.len(), MAX_ROWS);
        assert!(result.truncated);
        println!(
            "{} candidate relationships took {:?}",
            MAX_ROWS + 1,
            started.elapsed()
        );
    }
}
