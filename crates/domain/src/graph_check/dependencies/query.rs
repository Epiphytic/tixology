use super::*;

pub(super) fn root(
    operation: &Operation<'_>,
    vertex: &Vertex,
    history: bool,
    branches: &[String],
) -> Result<Option<Value>, Failure> {
    let statement = match vertex.kind {
        Kind::Task => {
            "SELECT n.path, state.completed_at IS NOT NULL AS completed
            FROM nodes n LEFT JOIN task_state state ON state.task_id=n.id
            WHERE n.id=?1 AND substr(n.path,1,6)='/task/'"
        }
        Kind::Phase => {
            "SELECT path, stage, revision, merge_commit FROM workflow_phases WHERE id=?1"
        }
    };
    let Some(row) = operation.query(statement, &[json!(vertex.id)])?.pop() else {
        return Ok(None);
    };
    let path = row["path"].as_str().ok_or_else(Failure::internal)?;
    if !branches.iter().any(|branch| path.starts_with(branch))
        || (!history && row["completed"] == 1)
    {
        return Ok(None);
    }
    Ok(Some(match vertex.kind {
        Kind::Task => json!({"kind":vertex.kind,"id":vertex.id,"completed":row["completed"]==1}),
        Kind::Phase => json!({"kind":vertex.kind,"id":vertex.id,"stage":row["stage"],
            "milestone":{"required":"verified_integration","revision":row["revision"],"merge_commit":row["merge_commit"]}}),
    }))
}

#[derive(Deserialize)]
struct RawRow {
    relation: Relation,
    consumer_kind: Kind,
    consumer_id: String,
    producer_kind: Kind,
    producer_id: String,
    via_kind: Option<Kind>,
    via_id: Option<String>,
    consumer_done: Option<i64>,
    producer_done: Option<i64>,
    blocking: i64,
    stage: Option<String>,
    revision: Option<String>,
    merge_commit: Option<String>,
    override_revision: Option<String>,
}

impl From<RawRow> for Row {
    fn from(raw: RawRow) -> Self {
        Self {
            edge: Edge {
                relation: raw.relation,
                consumer: Vertex {
                    kind: raw.consumer_kind,
                    id: raw.consumer_id,
                },
                producer: Vertex {
                    kind: raw.producer_kind,
                    id: raw.producer_id,
                },
                via: raw
                    .via_kind
                    .zip(raw.via_id)
                    .map(|(kind, id)| Vertex { kind, id }),
            },
            consumer_completed: raw.consumer_done.map(|value| value == 1),
            producer_completed: raw.producer_done.map(|value| value == 1),
            blocking: raw.blocking == 1,
            phase_stage: raw.stage,
            phase_revision: raw.revision,
            merge_commit: raw.merge_commit,
            override_revision: raw.override_revision,
        }
    }
}

pub(super) fn neighbors(
    operation: &Operation<'_>,
    frontier: &BTreeSet<Vertex>,
    direction: Walk,
    history: bool,
    scopes: &str,
) -> Result<Vec<Row>, Failure> {
    // Both SQL variants start with the indexed endpoint for their direction.
    let directed = match direction {
        Walk::Upstream => UPSTREAM,
        Walk::Downstream => DOWNSTREAM,
    };
    let sql = format!("{HEAD}{directed}{SHARED}{TAIL}");
    operation
        .query(
            &sql,
            &[
                json!(json!(frontier).to_string()),
                json!(scopes),
                json!(history),
                json!(MAX_ROWS + 1),
            ],
        )?
        .into_iter()
        .map(|row| {
            serde_json::from_value::<RawRow>(row)
                .map(Row::from)
                .map_err(|_| Failure::internal())
        })
        .collect()
}

const HEAD: &str = "
WITH frontier AS (
    SELECT value ->> '$.kind' AS kind, value ->> '$.id' AS id FROM json_each(?1)
), edges_to_show(relation, consumer_kind, consumer_id, producer_kind, producer_id,
                 via_kind, via_id, gate_consumer, override_revision) AS (
";

const UPSTREAM: &str = "
    SELECT 'depends_on', 'task', e.from_id, 'task', e.to_id, NULL, NULL, NULL, NULL
    FROM frontier f JOIN edges e ON e.from_id=f.id AND e.kind='depends_on'
    WHERE f.kind='task'
    UNION ALL
    SELECT 'phase_prerequisite', 'phase', e.consumer_id, 'phase', e.producer_id, NULL, NULL, e.consumer_id, e.override_revision
    FROM frontier f JOIN workflow_phase_prerequisites e ON e.consumer_id=f.id
    WHERE f.kind='phase'
    UNION ALL
    SELECT 'inherited_phase_gate', 'task', m.task_id, 'phase', e.producer_id, 'phase', m.phase_id, e.consumer_id, e.override_revision
    FROM frontier f JOIN workflow_phase_members m ON m.task_id=f.id
    JOIN workflow_phase_prerequisites e ON e.consumer_id=m.phase_id
    WHERE f.kind='task'
    UNION ALL
    SELECT 'inherited_phase_gate', 'phase', child.id, 'phase', e.producer_id, 'phase', parent.id, e.consumer_id, e.override_revision
    FROM frontier f JOIN workflow_phases child ON child.id=f.id
    JOIN workflow_phases parent ON parent.id<>child.id AND substr(child.path,1,length(parent.path))=parent.path
    JOIN workflow_phase_prerequisites e ON e.consumer_id=parent.id
    WHERE f.kind='phase'
    UNION ALL
    SELECT 'phase_member', 'phase', m.phase_id, 'task', m.task_id, NULL, NULL, NULL, NULL
    FROM frontier f JOIN workflow_phase_members m ON m.phase_id=f.id
    WHERE f.kind='phase'
";

const DOWNSTREAM: &str = "
    SELECT 'depends_on', 'task', e.from_id, 'task', e.to_id, NULL, NULL, NULL, NULL
    FROM frontier f JOIN edges e ON e.to_id=f.id AND e.kind='depends_on'
    WHERE f.kind='task'
    UNION ALL
    SELECT 'phase_prerequisite', 'phase', e.consumer_id, 'phase', e.producer_id, NULL, NULL, e.consumer_id, e.override_revision
    FROM frontier f JOIN workflow_phase_prerequisites e ON e.producer_id=f.id
    WHERE f.kind='phase'
    UNION ALL
    SELECT 'inherited_phase_gate', 'task', m.task_id, 'phase', e.producer_id, 'phase', m.phase_id, e.consumer_id, e.override_revision
    FROM frontier f JOIN workflow_phase_prerequisites e ON e.producer_id=f.id
    JOIN workflow_phase_members m ON m.phase_id=e.consumer_id
    WHERE f.kind='phase'
    UNION ALL
    SELECT 'inherited_phase_gate', 'phase', child.id, 'phase', e.producer_id, 'phase', parent.id, e.consumer_id, e.override_revision
    FROM frontier f JOIN workflow_phase_prerequisites e ON e.producer_id=f.id
    JOIN workflow_phases parent ON parent.id=e.consumer_id
    JOIN workflow_phases child ON child.path>parent.path
      AND child.path<substr(parent.path,1,length(parent.path)-1)||'0'
    WHERE f.kind='phase'
    UNION ALL
    SELECT 'phase_member', 'phase', m.phase_id, 'task', m.task_id, NULL, NULL, NULL, NULL
    FROM frontier f JOIN workflow_phase_members m ON m.task_id=f.id
    WHERE f.kind='task'
";

// Keep a separate compound query for the Worker SQLite term limit.
const SHARED: &str = "
), advisory(relation, consumer_kind, consumer_id, producer_kind, producer_id,
            via_kind, via_id, gate_consumer, override_revision) AS (
    SELECT 'shared_prerequisite', 'task', first.from_id, 'task', peer.from_id, 'task', first.to_id, NULL, NULL
    FROM frontier f JOIN edges first ON first.from_id=f.id AND first.kind='depends_on'
    JOIN edges peer ON peer.to_id=first.to_id AND peer.kind='depends_on' AND peer.from_id<>first.from_id
    WHERE f.kind='task' AND NOT EXISTS (
        SELECT 1 FROM task_state done WHERE done.task_id=first.to_id AND done.completed_at IS NOT NULL
    ) AND NOT EXISTS (SELECT 1 FROM task_retained_review_satisfied s WHERE s.task_id=first.to_id)
), all_edges AS (
    SELECT * FROM edges_to_show
    UNION ALL
    SELECT * FROM advisory
)
";

const TAIL: &str = "
SELECT e.relation, e.consumer_kind, e.consumer_id, e.producer_kind, e.producer_id, e.via_kind, e.via_id,
       CASE WHEN ct.id IS NOT NULL THEN cdone.completed_at IS NOT NULL END AS consumer_done,
       CASE WHEN pt.id IS NOT NULL THEN pdone.completed_at IS NOT NULL END AS producer_done,
       CASE WHEN e.relation='depends_on' THEN pdone.completed_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM task_retained_review_satisfied s WHERE s.task_id=pt.id)
            WHEN e.gate_consumer IS NOT NULL THEN EXISTS (
                SELECT 1 FROM workflow_blocked_phase_edges blocked
                WHERE blocked.consumer_id=e.gate_consumer AND blocked.producer_id=e.producer_id
            )
            ELSE 0 END AS blocking,
       pp.stage, pp.revision, pp.merge_commit, e.override_revision
FROM all_edges e
LEFT JOIN nodes ct ON e.consumer_kind='task' AND ct.id=e.consumer_id AND substr(ct.path,1,6)='/task/'
LEFT JOIN nodes pt ON e.producer_kind='task' AND pt.id=e.producer_id AND substr(pt.path,1,6)='/task/'
LEFT JOIN workflow_phases cp ON e.consumer_kind='phase' AND cp.id=e.consumer_id
LEFT JOIN workflow_phases pp ON e.producer_kind='phase' AND pp.id=e.producer_id
LEFT JOIN task_state cdone ON cdone.task_id=ct.id
LEFT JOIN task_state pdone ON pdone.task_id=pt.id
LEFT JOIN workflow_phases vp ON e.via_kind='phase' AND vp.id=e.via_id
LEFT JOIN nodes vt ON e.via_kind='task' AND vt.id=e.via_id AND substr(vt.path,1,6)='/task/'
WHERE (?3 OR (cdone.completed_at IS NULL AND pdone.completed_at IS NULL))
  AND EXISTS (SELECT 1 FROM json_each(?2) b WHERE substr(coalesce(ct.path,cp.path),1,length(b.value))=b.value)
  AND EXISTS (SELECT 1 FROM json_each(?2) b WHERE substr(coalesce(pt.path,pp.path),1,length(b.value))=b.value)
  AND (e.via_id IS NULL OR EXISTS (
      SELECT 1 FROM json_each(?2) b WHERE substr(coalesce(vt.path,vp.path),1,length(b.value))=b.value
  ))
ORDER BY e.relation,e.consumer_kind,e.consumer_id,e.producer_kind,e.producer_id,e.via_kind,e.via_id
LIMIT ?4
";
