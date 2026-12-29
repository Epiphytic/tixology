use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    graph_solvability::{Graph, Rule},
};

use super::{Change, Edges, Kind};

const MAX_TASKS: usize = 500;
const MAX_PHASES: usize = 100;
const MAX_RELATIONSHIPS: usize = 4_000;

#[derive(Deserialize, serde::Serialize)]
struct Task {
    id: String,
    open: i64,
    unsuccessful_resolution: i64,
    accepted_at: Option<i64>,
    opaque: i64,
    covering_task_id: Option<String>,
    defer_until: Option<String>,
    scheduled_deferral: Option<i64>,
}

#[derive(Deserialize, serde::Serialize)]
struct Phase {
    id: String,
    stage: Option<String>,
    revision: Option<String>,
}

#[derive(Deserialize)]
struct Membership {
    phase_id: String,
    task_id: String,
}

#[derive(Deserialize)]
struct Edge {
    consumer: String,
    producer: String,
    revision: Option<String>,
}

pub(super) struct Snapshot {
    tasks: BTreeMap<String, Task>,
    named_endpoints: BTreeMap<String, bool>,
    phases: BTreeMap<String, Phase>,
    members: Vec<Membership>,
    pub(super) edges: Edges,
}

pub(super) struct Projection {
    pub(super) graph: Graph,
    pub(super) assumptions: BTreeMap<String, &'static str>,
}

impl Projection {
    fn assumption(&mut self, fact: String, kind: &'static str, known: bool) -> String {
        self.assumptions.insert(fact.clone(), kind);
        if known {
            self.graph.external.push(fact.clone());
        } else {
            self.graph.unknown.push(fact.clone());
        }
        fact
    }

    fn rule(&mut self, produces: String, requires: Vec<String>) {
        self.graph.rules.push(Rule {
            produces,
            requires,
            opaque: false,
        });
    }
}

fn read<T: DeserializeOwned>(
    operation: &Operation<'_>,
    sql: &str,
    limit: usize,
    selection: Option<&Value>,
) -> Result<Option<Vec<T>>, Failure> {
    let mut parameters = vec![Value::from(limit + 1)];
    parameters.extend(selection.cloned());
    let rows = operation.query(sql, &parameters)?;
    if rows.len() > limit {
        return Ok(None);
    }
    rows.into_iter()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

#[derive(Clone, Copy)]
pub(super) struct Limits {
    tasks: usize,
    phases: usize,
    relationships: usize,
    include_verified_phases: bool,
}

pub(super) const DIAGNOSTIC_LIMITS: Limits = Limits {
    tasks: MAX_TASKS,
    phases: MAX_PHASES,
    relationships: MAX_RELATIONSHIPS,
    include_verified_phases: true,
};
pub(super) const WRITE_LIMITS: Limits = Limits {
    tasks: 4_096,
    phases: 512,
    relationships: 32_768,
    include_verified_phases: false,
};

pub(super) fn load(
    operation: &Operation<'_>,
    changes: &[Change],
    limits: Limits,
) -> Result<Option<Snapshot>, Failure> {
    let Some(tasks) = read::<Task>(
        operation,
        concat!(
            "WITH covering AS MATERIALIZED (
                SELECT covered_task_id, covering_task_id FROM workflow_task_coverage_active
            )
            SELECT n.id, n.task_open AS open, n.accepted_at,
                EXISTS (SELECT 1 FROM task_resolution_current resolution
                        WHERE resolution.task_id = n.id AND resolution.outcome <> 'fixed')
                    AS unsuccessful_resolution,
                (NOT (",
            crate::workflow_packages::legacy_workflow_gate!(),
            " AND ",
            crate::workflow_packages::unbudgeted_workflow_gate!(),
            ") OR EXISTS (SELECT 1 FROM workflow_task_coverage_latest
                             WHERE covered_task_id = n.id AND decision = 'approve')) AS opaque,
                covering.covering_task_id,
                (SELECT deferred_until FROM task_deferrals WHERE task_id = n.id) AS scheduled_deferral,
                CASE WHEN EXISTS (SELECT 1 FROM task_deferral_events WHERE task_id = n.id) THEN NULL
                     WHEN json_type(n.document, '$.defer_until') IS NULL THEN NULL
                     WHEN json_type(n.document, '$.defer_until') = 'text'
                        AND length(json_extract(n.document, '$.defer_until')) <= 80
                     THEN json_extract(n.document, '$.defer_until') ELSE '' END AS defer_until
         FROM nodes n LEFT JOIN task_state state ON state.task_id = n.id
         LEFT JOIN covering ON covering.covered_task_id = n.id
         WHERE n.path >= '/task/' AND n.path < '/task0' AND state.completed_at IS NULL
           AND (n.task_open = 1 OR (n.accepted_at IS NOT NULL AND EXISTS (
                    SELECT 1 FROM workflow_phase_members member
                    JOIN task_resolution_current resolution ON resolution.task_id = member.task_id
                    WHERE member.task_id = n.id AND resolution.outcome <> 'fixed'
                      AND NOT EXISTS (
                          SELECT 1 FROM workflow_phase_retirements retired
                          WHERE retired.phase_id = member.phase_id
                      )
                ))) LIMIT ?1"
        ),
        limits.tasks,
        None,
    )?
    else {
        return Ok(None);
    };
    let include_verified = json!(i64::from(limits.include_verified_phases));
    let Some(phases) = read::<Phase>(
        operation,
        "SELECT id, stage, revision FROM workflow_phases
         WHERE path >= '/task/' AND path < '/task0'
           AND (?2 = 1 OR stage IS NOT 'verified_integration')
           AND NOT EXISTS (
               SELECT 1 FROM workflow_phase_retirements retired WHERE retired.phase_id = workflow_phases.id
           ) LIMIT ?1",
        limits.phases,
        Some(&include_verified),
    )?
    else {
        return Ok(None);
    };
    let unfinished = json!(
        tasks
            .iter()
            .map(|task| task.id.as_str())
            .collect::<Vec<_>>()
    )
    .to_string()
    .into();
    let Some(members) = read::<Membership>(
        operation,
        "SELECT phase_id, task_id FROM workflow_phase_members
         WHERE task_id IN (SELECT value FROM json_each(?2))
           AND NOT EXISTS (
               SELECT 1 FROM workflow_phase_retirements retired WHERE retired.phase_id = workflow_phase_members.phase_id
           ) LIMIT ?1",
        limits.relationships,
        Some(&unfinished),
    )?
    else {
        return Ok(None);
    };
    let Some(tasks_edges) = read::<Edge>(
        operation,
        "SELECT from_id AS consumer, to_id AS producer, NULL AS revision
         FROM edges
         WHERE kind = 'depends_on' AND from_id IN (SELECT value FROM json_each(?2))
           AND NOT EXISTS (
                SELECT 1 FROM task_state WHERE task_id = to_id AND completed_at IS NOT NULL
           ) AND NOT EXISTS (
                SELECT 1 FROM task_retained_review_satisfied disposition WHERE disposition.task_id = to_id
           ) LIMIT ?1",
        limits.relationships,
        Some(&unfinished),
    )?
    else {
        return Ok(None);
    };
    let Some(phase_edges) = read::<Edge>(
        operation,
        "SELECT edge.consumer_id AS consumer, edge.producer_id AS producer,
                edge.override_revision AS revision
         FROM workflow_phase_prerequisites edge
         LEFT JOIN workflow_phases producer ON producer.id = edge.producer_id
         WHERE (?2 = 1 OR producer.stage IS NOT 'verified_integration')
           AND NOT EXISTS (
               SELECT 1 FROM workflow_phase_retirements retired
               WHERE retired.phase_id IN (edge.consumer_id, edge.producer_id)
           ) LIMIT ?1",
        limits.relationships,
        Some(&include_verified),
    )?
    else {
        return Ok(None);
    };
    let edges = [
        (Kind::DependsOn, tasks_edges),
        (Kind::PhasePrerequisite, phase_edges),
    ]
    .into_iter()
    .flat_map(|(kind, edges)| {
        edges
            .into_iter()
            .map(move |edge| ((kind, edge.consumer, edge.producer), edge.revision))
    })
    .collect();
    let named_tasks: BTreeSet<_> = changes
        .iter()
        .filter(|change| change.kind == Kind::DependsOn)
        .flat_map(|change| [change.from.as_str(), change.to.as_str()])
        .collect();
    let named_endpoints = if named_tasks.is_empty() {
        BTreeMap::new()
    } else {
        operation
            .query(
                "SELECT n.id, state.completed_at IS NOT NULL OR EXISTS
                  (SELECT 1 FROM task_retained_review_satisfied disposition WHERE disposition.task_id = n.id)
                  AS completed
             FROM nodes n LEFT JOIN task_state state ON state.task_id = n.id
             WHERE n.path >= '/task/' AND n.path < '/task0'
               AND n.id IN (SELECT value FROM json_each(?1))",
                &[Value::from(json!(named_tasks).to_string())],
            )?
            .into_iter()
            .map(|row| {
                let id = row["id"].as_str().ok_or_else(Failure::internal)?;
                Ok((id.to_owned(), row["completed"].as_i64() == Some(1)))
            })
            .collect::<Result<_, Failure>>()?
    };
    Ok(Some(Snapshot {
        named_endpoints,
        tasks: tasks
            .into_iter()
            .map(|task| (task.id.clone(), task))
            .collect(),
        phases: phases
            .into_iter()
            .map(|phase| (phase.id.clone(), phase))
            .collect(),
        members,
        edges,
    }))
}

pub(super) fn task_goal(id: &str) -> String {
    format!("task/{id}/completed")
}

fn phase_goal(id: &str) -> String {
    format!("phase/{id}/verified")
}

fn defer_time(raw: &str) -> Option<i64> {
    if raw.len() == 10 {
        let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()?;
        if date.format("%Y-%m-%d").to_string() != raw {
            return None;
        }
        return Some(date.and_hms_opt(0, 0, 0)?.and_utc().timestamp());
    }
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|date| date.timestamp())
}

impl Snapshot {
    pub(super) fn has_endpoint(&self, kind: Kind, id: &str) -> bool {
        match kind {
            Kind::DependsOn => self.tasks.contains_key(id) || self.named_endpoints.contains_key(id),
            Kind::PhasePrerequisite => self.phases.contains_key(id),
        }
    }

    pub(super) fn project(&self, edges: &Edges, now: i64, limits: Limits) -> Option<Projection> {
        let mut projection = Projection {
            graph: Graph::default(),
            assumptions: BTreeMap::new(),
        };
        let mut task_requires: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let mut phase_members: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for member in &self.members {
            phase_members
                .entry(&member.phase_id)
                .or_default()
                .push(&member.task_id);
        }
        let mut inherited_edges = 0;
        for ((kind, from, to), revision) in edges {
            match kind {
                Kind::DependsOn => {
                    if self.named_endpoints.get(to) != Some(&true) {
                        task_requires.entry(from).or_default().push(task_goal(to));
                    }
                }
                Kind::PhasePrerequisite => {
                    let released = self.phases.get(to).is_some_and(|phase| {
                        phase.stage.as_deref() == Some("review_approved")
                            && revision.is_some()
                            && &phase.revision == revision
                    });
                    if released {
                        continue;
                    }
                    for member in phase_members.get(from.as_str()).into_iter().flatten() {
                        inherited_edges += 1;
                        if inherited_edges > limits.relationships {
                            return None;
                        }
                        task_requires
                            .entry(member)
                            .or_default()
                            .push(phase_goal(to));
                    }
                }
            }
        }
        for task in self.tasks.values() {
            let goal = task_goal(&task.id);
            if task.open == 0 {
                continue;
            }
            projection.graph.goals.push(goal.clone());
            let mut requires = task_requires.remove(task.id.as_str()).unwrap_or_default();
            if task.opaque != 0 {
                // The snapshot does not prove what gates an arbitrary managed or covered route needs.
                let unknown = projection.assumption(
                    format!("workflow/{}", task.id),
                    "workflow_evidence",
                    false,
                );
                requires.push(unknown);
            }
            if let Some(covering) = &task.covering_task_id {
                requires.push(task_goal(covering));
            }
            if task.accepted_at.is_none() {
                requires.push(projection.assumption(
                    format!("review/task/{}", task.id),
                    "review",
                    true,
                ));
            }
            let wait = if task
                .scheduled_deferral
                .is_some_and(|timestamp| timestamp > now)
            {
                Some(("deferred", true))
            } else {
                task.defer_until
                    .as_deref()
                    .and_then(|raw| match defer_time(raw) {
                        Some(timestamp) if timestamp <= now => None,
                        Some(_) => Some(("deferred", true)),
                        None => Some(("deferral_evidence", false)),
                    })
            };
            if let Some((kind, known)) = wait {
                requires.push(projection.assumption(format!("date/task/{}", task.id), kind, known));
            }
            requires.sort_unstable();
            requires.dedup();
            projection.rule(goal, requires);
        }
        for phase in self.phases.values() {
            let goal = phase_goal(&phase.id);
            if phase.stage.as_deref() == Some("verified_integration") {
                projection.graph.initial.push(goal);
                continue;
            }
            projection.graph.goals.push(goal.clone());
            let mut requires: Vec<_> = phase_members
                .get(phase.id.as_str())
                .into_iter()
                .flatten()
                .filter(|id| {
                    self.tasks.get(**id).is_some_and(|task| {
                        task.accepted_at.is_some()
                            && (task.open != 0 || task.unsuccessful_resolution != 0)
                    })
                })
                .map(|id| task_goal(id))
                .collect();
            if phase.stage.as_deref() != Some("review_approved") {
                let known = phase.stage.as_deref() != Some("suspended");
                let kind = if known { "review" } else { "phase_evidence" };
                requires.push(projection.assumption(
                    format!("review/phase/{}", phase.id),
                    kind,
                    known,
                ));
            }
            requires.push(projection.assumption(
                format!("integration/phase/{}", phase.id),
                "external",
                true,
            ));
            requires.sort_unstable();
            projection.rule(goal, requires);
        }
        Some(projection)
    }
}

impl Snapshot {
    pub(super) fn revision_material(&self, now: i64) -> Result<Vec<u8>, Failure> {
        let mut members = self
            .members
            .iter()
            .map(|member| (&member.phase_id, &member.task_id))
            .collect::<Vec<_>>();
        members.sort_unstable();
        // Include effective waits, since time alone can change a finding.
        let waits = self
            .tasks
            .values()
            .map(|task| {
                (
                    task.scheduled_deferral.is_some_and(|at| at > now),
                    task.defer_until
                        .as_deref()
                        .and_then(defer_time)
                        .is_some_and(|at| at > now),
                )
            })
            .collect::<Vec<_>>();
        serde_json::to_vec(&(
            waits,
            &self.named_endpoints,
            &self.tasks,
            &self.phases,
            members,
            self.edges.iter().collect::<Vec<_>>(),
        ))
        .map_err(|_| Failure::internal())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_solvability::{Outcome, classify};

    #[test]
    fn opaque_route_retains_review_deferral_and_required_dependencies() {
        let snapshot = Snapshot {
            tasks: [(
                "covered".into(),
                Task {
                    id: "covered".into(),
                    open: 1,
                    accepted_at: None,
                    unsuccessful_resolution: 0,
                    opaque: 1,
                    covering_task_id: Some("covering".into()),
                    defer_until: Some("2099-01-01".into()),
                    scheduled_deferral: None,
                },
            )]
            .into(),
            named_endpoints: BTreeMap::new(),
            phases: BTreeMap::new(),
            members: vec![Membership {
                phase_id: "consumer".into(),
                task_id: "covered".into(),
            }],
            edges: [
                ((Kind::DependsOn, "covered".into(), "explicit".into()), None),
                (
                    (
                        Kind::PhasePrerequisite,
                        "consumer".into(),
                        "producer".into(),
                    ),
                    None,
                ),
            ]
            .into(),
        };
        let projection = snapshot.project(&snapshot.edges, 0, WRITE_LIMITS).unwrap();
        assert_eq!(
            projection.graph.rules[0].requires,
            [
                "date/task/covered",
                "phase/producer/verified",
                "review/task/covered",
                "task/covering/completed",
                "task/explicit/completed",
                "workflow/covered"
            ]
        );
        assert_eq!(
            classify(&projection.graph)["task/covered/completed"],
            Outcome::Infeasible
        );
        assert!(
            projection
                .graph
                .external
                .contains(&"review/task/covered".into())
        );
        assert!(
            projection
                .graph
                .external
                .contains(&"date/task/covered".into())
        );
        assert!(
            projection
                .graph
                .unknown
                .contains(&"workflow/covered".into())
        );
    }
    #[test]
    #[ignore = "measure deep and wide projection and solver work at configured write limits"]
    fn profile_graph_safety_write_limits() {
        use std::time::Instant;

        let ids: Vec<_> = (0..WRITE_LIMITS.tasks)
            .map(|index| format!("task-{index:04}"))
            .collect();
        let mut snapshot = Snapshot {
            tasks: ids
                .iter()
                .enumerate()
                .map(|(index, id)| {
                    (
                        id.clone(),
                        Task {
                            id: id.clone(),
                            open: 1,
                            unsuccessful_resolution: 0,
                            accepted_at: Some(1),
                            opaque: 0,
                            covering_task_id: None,
                            defer_until: (index == 0).then(|| "2099-01-01".into()),
                            scheduled_deferral: None,
                        },
                    )
                })
                .collect(),
            phases: BTreeMap::new(),
            members: Vec::new(),
            edges: BTreeMap::new(),
            named_endpoints: BTreeMap::new(),
        };
        let dependency =
            |from: usize, to: usize| ((Kind::DependsOn, ids[from].clone(), ids[to].clone()), None);
        for width in [false, true] {
            let shape = if width { "wide" } else { "deep" };
            snapshot.edges = if width {
                (1..8)
                    .map(|task| dependency(task, 0))
                    .chain(
                        (8..ids.len())
                            .flat_map(|task| (0..8).map(move |gate| dependency(task, gate))),
                    )
                    .collect()
            } else {
                (1..ids.len())
                    .map(|task| dependency(task, task - 1))
                    .collect()
            };
            if width {
                let remaining = WRITE_LIMITS.relationships - snapshot.edges.len();
                snapshot
                    .edges
                    .extend((9..9 + remaining).map(|task| dependency(task, 8)));
                assert_eq!(snapshot.edges.len(), WRITE_LIMITS.relationships);
            }
            let mut samples = Vec::new();
            for _ in 0..11 {
                let start = Instant::now();
                let projection = snapshot.project(&snapshot.edges, 0, WRITE_LIMITS).unwrap();
                let outcomes = classify(&projection.graph);
                samples.push(start.elapsed().as_micros());
                assert_eq!(outcomes.len(), WRITE_LIMITS.tasks);
                assert!(
                    outcomes
                        .values()
                        .all(|outcome| *outcome == Outcome::Conditional)
                );
            }
            samples.sort_unstable();
            println!(
                "{shape}: {} tasks, {} relationships, projection and classify median={} us, max={} us",
                ids.len(),
                snapshot.edges.len(),
                samples[samples.len() / 2],
                samples[samples.len() - 1]
            );
        }
    }
}
