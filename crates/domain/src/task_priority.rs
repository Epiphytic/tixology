use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
};

use serde::Deserialize;
use serde_json::json;

use crate::{Failure, Operation};

const MAX_VISIBLE_EDGES: usize = 10_000;
const MAX_EDGE_VISITS: usize = 200_000;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct TaskPriorityScore {
    pub(super) effective_priority: u64,
    pub(super) downstream_count: u64,
}

#[derive(Deserialize)]
struct Dependent {
    id: String,
    priority: u8,
}

impl TaskPriorityScore {
    /// Descending key. Explicit maximum priority takes precedence, with
    /// its tie broken by the caller's regular ordering rule.
    pub(super) fn order_key(&self, assigned_priority: u8) -> (bool, u64) {
        if assigned_priority == u8::MAX {
            (true, 0)
        } else {
            (false, self.effective_priority)
        }
    }
}

/// Request-local snapshot. Each endpoint must be readable before we load an edge.
#[derive(Default)]
pub(super) struct TaskPriorityGraph {
    downstream: BTreeMap<String, Vec<Dependent>>,
    edge_visits: Cell<usize>,
}

impl TaskPriorityGraph {
    pub(super) fn prerequisites(&self) -> impl Iterator<Item = &str> {
        self.downstream.keys().map(String::as_str)
    }

    pub(super) fn score(
        &self,
        task_id: &str,
        assigned_priority: u8,
    ) -> Result<TaskPriorityScore, Failure> {
        if !self.downstream.contains_key(task_id) {
            return Ok(TaskPriorityScore {
                effective_priority: u64::from(assigned_priority),
                downstream_count: 0,
            });
        }
        let mut seen = BTreeSet::from([task_id]);
        let mut pending = vec![task_id];
        let mut combined = 0_u64;
        let mut edge_visits = self.edge_visits.get();
        let mut downstream_count = 0_u64;

        while let Some(id) = pending.pop() {
            let Some(dependents) = self.downstream.get(id) else {
                continue;
            };
            edge_visits = edge_visits
                .checked_add(dependents.len())
                .filter(|&total| total <= MAX_EDGE_VISITS)
                .ok_or_else(priority_limit)?;
            for dependent in dependents {
                if seen.insert(dependent.id.as_str()) {
                    pending.push(dependent.id.as_str());
                    downstream_count += 1;
                    combined = combined
                        .checked_add(u64::from(dependent.priority))
                        .ok_or_else(priority_limit)?;
                }
            }
        }
        self.edge_visits.set(edge_visits);
        Ok(TaskPriorityScore {
            effective_priority: u64::from(assigned_priority).max(combined),
            downstream_count,
        })
    }
}

impl Operation<'_> {
    pub(super) fn task_priority_graph(&self) -> Result<TaskPriorityGraph, Failure> {
        let mut branches = self.read_branches()?;
        branches.retain(|branch| branch.starts_with("/task/"));
        branches.sort_unstable();

        // Avoid duplicate and nested grants in the SQL authorization predicates.
        let mut disjoint: Vec<&str> = Vec::new();
        for branch in &branches {
            if !disjoint.last().is_some_and(|root| branch.starts_with(root)) {
                disjoint.push(branch);
            }
        }
        self.task_priority_graph_for_branches(&disjoint)
    }

    fn task_priority_graph_for_branches(
        &self,
        branches: &[&str],
    ) -> Result<TaskPriorityGraph, Failure> {
        let mut graph = TaskPriorityGraph::default();
        if branches.is_empty() {
            return Ok(graph);
        }

        // Begin at native hard edges so a graph without dependencies needs no
        // scan of the nodes table. Neither hidden edges nor unrelated edge
        // kinds consume the returned-row budget.
        let rows = self.query(
            "WITH branches(path) AS (SELECT value FROM json_each(?1))
             SELECT target.id AS prerequisite, dependent.id, dependent.priority
             FROM edges edge
             CROSS JOIN nodes target ON target.id = edge.to_id
             CROSS JOIN nodes dependent ON dependent.id = edge.from_id
             LEFT JOIN task_state target_state ON target_state.task_id = target.id
             LEFT JOIN task_state dependent_state ON dependent_state.task_id = dependent.id
             WHERE edge.kind = 'depends_on'
               AND target.task_open = 1 AND dependent.task_open = 1
               AND target_state.completed_at IS NULL AND dependent_state.completed_at IS NULL
               AND EXISTS (SELECT 1 FROM branches WHERE substr(target.path, 1, length(path)) = path)
               AND EXISTS (SELECT 1 FROM branches WHERE substr(dependent.path, 1, length(path)) = path)
             LIMIT ?2",
            &[json!(json!(branches).to_string()), json!(MAX_VISIBLE_EDGES + 1)],
        )?;
        if rows.len() > MAX_VISIBLE_EDGES {
            return Err(priority_limit());
        }
        for row in rows {
            let prerequisite = row["prerequisite"]
                .as_str()
                .ok_or_else(Failure::internal)?
                .to_owned();
            let dependent = serde_json::from_value(row).map_err(|_| Failure::internal())?;
            graph
                .downstream
                .entry(prerequisite)
                .or_default()
                .push(dependent);
        }
        Ok(graph)
    }
}

fn priority_limit() -> Failure {
    Failure::new(
        503,
        "task priority exceeds the visible graph evaluation limit",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MIGRATIONS, Request, authority::rdf_validation_tests::Sqlite};
    use rusqlite::{Connection, params};

    fn fixture() -> Sqlite {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        for migration in MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        for (id, scope, priority) in [
            ("a", "team", 10),
            ("b", "team", 60),
            ("c", "team", 70),
            ("d", "team", 100),
            ("e", "team", 250),
            ("hidden", "private", 255),
            ("through_hidden", "team", 255),
        ] {
            db.0.execute(
                "INSERT INTO nodes (id,path,title,priority) VALUES (?1,?2,?1,?3)",
                params![id, format!("/task/{scope}/{id}/"), priority],
            )
            .unwrap();
        }
        db.0.execute_batch(
            "INSERT INTO edges (from_id,to_id,kind) VALUES
             ('b','a','depends_on'), ('c','a','depends_on'),
             ('d','b','depends_on'), ('d','c','depends_on'),
             ('hidden','a','depends_on'), ('through_hidden','hidden','depends_on'),
             ('e','a','references');",
        )
        .unwrap();
        db
    }

    #[test]
    fn task_priority_scores_visible_distinct_unfinished_dependents() {
        let db = fixture();
        let request = Request {
            method: "GET".into(),
            route: "/tasks/ready".into(),
            body: Vec::new(),
            principal: String::new(),
            event_id: String::new(),
            valid_until: 60,
            now: 0,
            operator: String::new(),
        };
        let operation = Operation::new(&db, &request, "test", 0);
        let graph = || {
            operation
                .task_priority_graph_for_branches(&["/task/team/"])
                .unwrap()
        };
        let check = |effective_priority, downstream_count| TaskPriorityScore {
            effective_priority,
            downstream_count,
        };
        let first = graph();
        assert_eq!(first.prerequisites().collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(first.score("a", 10).unwrap(), check(230, 3));
        assert_eq!(first.score("a", 250).unwrap(), check(250, 3));
        assert_eq!(first.score("e", 250).unwrap(), check(250, 0));
        db.0.execute_batch(
            "UPDATE nodes SET priority=150 WHERE id='c';
                            INSERT INTO edges (from_id,to_id,kind) VALUES ('a','d','depends_on');",
        )
        .unwrap();
        assert_eq!(graph().score("a", 10).unwrap(), check(310, 3));
        db.0.execute_batch(
            "UPDATE nodes SET task_open=0 WHERE id='b';
                            DELETE FROM edges WHERE from_id='d' AND to_id='c';",
        )
        .unwrap();
        assert_eq!(graph().score("a", 10).unwrap(), check(150, 1));
        db.0.execute_batch("INSERT INTO task_state (task_id, completed_at) VALUES ('c', 10);")
            .unwrap();
        assert_eq!(graph().score("a", 10).unwrap(), check(10, 0));
    }
    #[test]
    fn task_priority_bounds_total_edge_visits() {
        let graph = TaskPriorityGraph {
            downstream: BTreeMap::from([(
                "a".to_owned(),
                vec![Dependent {
                    id: "b".to_owned(),
                    priority: 20,
                }],
            )]),
            edge_visits: Cell::new(MAX_EDGE_VISITS - 1),
        };
        assert_eq!(graph.score("a", 10).unwrap().effective_priority, 20);
        assert_eq!(graph.score("a", 10).unwrap_err().status, 503);
        assert_eq!(graph.score("b", 20).unwrap().effective_priority, 20);
    }
    #[test]
    fn assigned_max_has_precedence_over_any_derived_score() {
        let key = |assigned, effective_priority| {
            TaskPriorityScore {
                downstream_count: 100,
                effective_priority,
            }
            .order_key(assigned)
        };

        assert!(key(255, 255) > key(254, 1200));
        assert_eq!(key(255, 255), key(255, 1200));
        assert!(key(254, 1200) > key(254, 255));
        assert!(key(254, 255) > key(254, 254));
    }
}
