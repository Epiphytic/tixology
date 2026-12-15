use super::*;

const ANCHOR: &str = "
SELECT n.id,n.path,n.title,
       CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
            WHEN n.task_open = 0 THEN 'resolved'
            ELSE 'active' END AS status
FROM nodes n LEFT JOIN task_state s ON s.task_id=n.id
WHERE ?1='ticket' AND n.id=?2 AND substr(n.path,1,6)='/task/'
UNION ALL
SELECT p.id,p.path,p.id AS title,p.stage AS status
FROM workflow_phases p WHERE ?1='phase' AND p.id=?2";

const PHASE_TASKS: &str = "
SELECT n.id,n.path,n.title,
       CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
            WHEN n.task_open = 0 THEN 'resolved'
            ELSE 'active' END AS status
FROM workflow_phase_members m CROSS JOIN nodes n ON n.id=m.task_id
LEFT JOIN task_state s ON s.task_id=n.id
WHERE m.phase_id=?1 AND EXISTS (
    SELECT 1 FROM json_each(?2) b WHERE substr(n.path,1,length(b.value))=b.value
)
ORDER BY n.id LIMIT ?3";

const RELATED_HISTORY: &str = "
WITH linked AS (
    SELECT DISTINCT e.from_id AS id
    FROM json_each(?1) picked CROSS JOIN edges e ON e.to_id=picked.value
    WHERE e.kind='records' AND e.history_recorded_at IS NOT NULL
)
SELECT h.id,n.path,n.title,h.kind,h.commit_hash
FROM linked l CROSS JOIN history_entries h ON h.id=l.id CROSS JOIN nodes n ON n.id=h.id
WHERE EXISTS (
    SELECT 1 FROM json_each(?2) b WHERE substr(n.path,1,length(b.value))=b.value
)
ORDER BY h.id LIMIT ?3";

const RELATED_COMMENTS: &str = "
SELECT t.task_id,t.turn_id,t.rowid AS sequence,substr(t.comment,1,240) AS summary,
       t.revision,COALESCE(w.effective_revision,n.version) AS current_revision
FROM json_each(?1) picked CROSS JOIN task_turn_updates t ON t.task_id=picked.value
CROSS JOIN nodes n ON n.id=t.task_id
LEFT JOIN task_work_state w ON w.task_id=n.id
WHERE EXISTS (
    SELECT 1 FROM knowledge_search_documents s WHERE s.kind='comment'
      AND s.id=json_array(t.task_id,t.owner,t.claim_id,t.turn_id)
) AND EXISTS (
    SELECT 1 FROM json_each(?2) b WHERE substr(n.path,1,length(b.value))=b.value
)
ORDER BY t.task_id,t.rowid LIMIT ?3";

const MEMORY_CANDIDATES: &str = "
SELECT m.id
FROM knowledge_memory m
WHERE m.disposition='published' AND m.ended_at IS NULL AND (m.expires_at IS NULL OR m.expires_at>?1)
  AND m.scope ->> '$.project'=?2
  AND (
      EXISTS (SELECT 1 FROM json_each(m.scope,'$.files') s JOIN json_each(?4,'$.files') q ON s.value=q.key)
      OR EXISTS (SELECT 1 FROM json_each(m.scope,'$.components') s JOIN json_each(?4,'$.components') q ON s.value=q.key)
      OR EXISTS (SELECT 1 FROM json_each(m.scope,'$.capabilities') s JOIN json_each(?4,'$.capabilities') q ON s.value=q.key)
      OR EXISTS (SELECT 1 FROM json_each(m.scope,'$.tickets') s JOIN json_each(?4,'$.tickets') q ON s.value=q.key)
      OR EXISTS (SELECT 1 FROM json_each(m.scope,'$.phases') s JOIN json_each(?4,'$.phases') q ON s.value=q.key)
      OR EXISTS (SELECT 1 FROM json_each(m.scope,'$.symbols') s JOIN json_each(?4,'$.symbol_files') q
                 ON s.value ->> '$.file'=q.key WHERE s.value ->> '$.name'=?5)
  )
  AND (coalesce(json_array_length(m.scope,'$.tickets'),0)+coalesce(json_array_length(m.scope,'$.phases'),0)>0
       OR EXISTS (SELECT 1 FROM json_each(?3) b WHERE b.value='/task/'))
  AND NOT EXISTS (
      SELECT 1 FROM json_each(m.scope,'$.tickets') ticket
      LEFT JOIN nodes n ON n.id=ticket.value AND substr(n.path,1,6)='/task/'
      WHERE NOT EXISTS (SELECT 1 FROM json_each(?3) b WHERE substr(n.path,1,length(b.value))=b.value)
  )
  AND NOT EXISTS (
      SELECT 1 FROM json_each(m.scope,'$.phases') phase
      LEFT JOIN workflow_phases p ON p.id=phase.value
      WHERE NOT EXISTS (SELECT 1 FROM json_each(?3) b WHERE substr(p.path,1,length(b.value))=b.value)
  )
ORDER BY m.id LIMIT ?6";

#[derive(Default, Serialize)]
pub(super) struct RecordScope {
    files: BTreeMap<String, u8>,
    components: BTreeMap<String, u8>,
    capabilities: BTreeMap<String, u8>,
    tickets: BTreeMap<String, u8>,
    phases: BTreeMap<String, u8>,
    symbol_files: BTreeMap<String, u8>,
}

impl RecordScope {
    pub(super) fn new(selector: &Selector) -> Self {
        let mut scope = Self::default();
        let direct = match selector.kind {
            SelectorKind::File => &mut scope.files,
            SelectorKind::Component => &mut scope.components,
            SelectorKind::Capability => &mut scope.capabilities,
            SelectorKind::Ticket => &mut scope.tickets,
            SelectorKind::Phase => &mut scope.phases,
            SelectorKind::Symbol | SelectorKind::ErrorSignature => return scope,
        };
        direct.insert(selector.value.clone(), 0);
        scope
    }

    pub(super) fn set_symbol_files(&mut self, files: &BTreeSet<String>) {
        self.symbol_files
            .extend(files.iter().map(|file| (file.clone(), 0)));
    }

    pub(super) fn add_entity(&mut self, id: &str, entity: &Entity, distance: u8) {
        // Breadth-first traversal encounters the minimum distance first.
        for file in &entity.files {
            self.files.entry(file.clone()).or_insert(distance);
        }
        for component in &entity.components {
            self.components.entry(component.clone()).or_insert(distance);
        }
        if entity
            .types
            .iter()
            .any(|kind| kind.strip_prefix(REPO) == Some("Capability"))
            && let Some(iri) = named(id)
        {
            self.capabilities.entry(iri.to_owned()).or_insert(distance);
        }
    }

    fn memory_distance(&self, scope: &Value, symbol: Option<&str>) -> Option<u8> {
        let fields = [
            ("files", &self.files),
            ("components", &self.components),
            ("capabilities", &self.capabilities),
            ("tickets", &self.tickets),
            ("phases", &self.phases),
        ];
        let direct = fields.into_iter().flat_map(|(field, distances)| {
            scope[field]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|value| distances.get(value.as_str()?))
        });
        let symbols = scope["symbols"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| symbol.is_some_and(|name| entry["name"] == name))
            .filter_map(|entry| self.symbol_files.get(entry["file"].as_str()?));
        direct.chain(symbols).copied().min()
    }
}

fn field(row: &Value, key: &str) -> Result<String, Failure> {
    row[key]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(Failure::internal)
}

fn read_path(branches: &[String], path: &str) -> bool {
    branches.iter().any(|branch| path.starts_with(branch))
}

fn check_size(rows: Vec<Value>) -> Result<Vec<Value>, Failure> {
    if rows.len() > MAX_ENTITIES {
        return Err(work_limit());
    }
    Ok(rows)
}

fn native_item(row: &Value, kind: &'static str, distance: u8) -> Result<WorkItem, Failure> {
    let id = field(row, "id")?;
    let url = match kind {
        "phase" => format!("/phases/{id}"),
        "ticket" => format!("/tasks/{id}"),
        _ => format!("/history/{id}"),
    };
    let mut evidence = BTreeSet::from([Evidence::reference(url)]);
    evidence.extend(
        row["commit_hash"]
            .as_str()
            .filter(|hash| git_oid(hash))
            .map(|hash| Evidence {
                revision: Some(hash.to_owned()),
                ..Evidence::reference(hash.to_owned())
            }),
    );
    Ok(WorkItem {
        id,
        kind,
        distance,
        title: Some(bounded_text(&field(row, "title")?)),
        summary: None,
        applicability: json!({"path": field(row, "path")?}),
        evidence,
        status: row["status"].as_str().map(str::to_owned),
        verification: Some("recorded".into()),
    })
}

impl Operation<'_> {
    pub(super) fn previous_work_anchor(
        &self,
        selector: &Selector,
        branches: &[String],
        depth: u8,
        view: View,
        scope: &mut RecordScope,
        items: &mut Vec<WorkItem>,
    ) -> Result<bool, Failure> {
        let kind = match selector.kind {
            SelectorKind::Ticket => "ticket",
            SelectorKind::Phase => "phase",
            _ => return Ok(true),
        };
        let Some(anchor) = self
            .query(ANCHOR, &[json!(kind), json!(selector.value)])?
            .pop()
        else {
            return Ok(false);
        };
        if !read_path(branches, &field(&anchor, "path")?) {
            return Ok(false);
        }
        items.push(native_item(&anchor, kind, 0)?);
        if depth == 0 {
            return Ok(true);
        }

        let read_branches = json!(json!(branches).to_string());
        if kind == "phase" {
            let members = check_size(self.query(
                PHASE_TASKS,
                &[
                    json!(selector.value),
                    read_branches.clone(),
                    json!(MAX_ENTITIES + 1),
                ],
            )?)?;
            for member in members {
                let item = native_item(&member, "ticket", 1)?;
                scope.tickets.insert(item.id.clone(), item.distance);
                items.push(item);
            }
        }
        let distance = if kind == "phase" { 2 } else { 1 };
        if depth < distance || scope.tickets.is_empty() {
            return Ok(true);
        }

        let args = &[
            json!(json!(scope.tickets.keys().collect::<Vec<_>>()).to_string()),
            read_branches,
            json!(MAX_ENTITIES + 1),
        ];
        for history in check_size(self.query(RELATED_HISTORY, args)?)? {
            let category = match history["kind"].as_str() {
                Some("pr") => "pull_request",
                Some("adr" | "approval") => "decision",
                _ => return Err(Failure::internal()),
            };
            items.push(native_item(&history, category, distance)?);
        }
        if matches!(view, View::Decisions) {
            return Ok(true);
        }
        for turn in check_size(self.query(RELATED_COMMENTS, args)?)? {
            let ticket = field(&turn, "task_id")?;
            let sequence = turn["sequence"].as_i64().ok_or_else(Failure::internal)?;
            items.push(WorkItem {
                id: format!("{ticket}:{sequence}"),
                kind: "comment",
                distance,
                title: None,
                summary: turn["summary"].as_str().map(bounded_text),
                applicability: json!({"ticket": ticket, "revision": turn["revision"],
                    "stale": turn["revision"].as_i64().map(|revision| Some(revision) != turn["current_revision"].as_i64())}),
                evidence: BTreeSet::from([Evidence::reference(format!("/tasks/{ticket}/turns?after={}", sequence - 1))]),
                status: None,
                verification: Some("reported".into()),
            });
        }
        Ok(true)
    }

    pub(super) fn previous_work_memories(
        &self,
        selector: &Selector,
        branches: &[String],
        scope: &RecordScope,
        items: &mut Vec<WorkItem>,
    ) -> Result<(), Failure> {
        if !branches.iter().any(|branch| branch.starts_with("/task/")) {
            return Ok(());
        }
        let symbol = (selector.kind == SelectorKind::Symbol).then_some(selector.value.as_str());
        let args = &[
            json!(self.req.now),
            json!(self.project),
            json!(json!(branches).to_string()),
            json!(json!(scope).to_string()),
            json!(symbol),
            json!(MAX_ENTITIES + 1),
        ];
        let candidates = check_size(self.query(MEMORY_CANDIDATES, args)?)?;
        for candidate in candidates {
            let id = field(&candidate, "id")?;
            let Some(memory) = self.authorized_memory(&id)? else {
                continue;
            };
            let refs = memory["evidence"]
                .as_array()
                .ok_or_else(Failure::internal)?;
            let mut evidence: BTreeSet<_> = refs
                .iter()
                .filter_map(Value::as_str)
                .filter_map(Evidence::linked)
                .collect();
            evidence.insert(Evidence::reference(format!("/memory/{id}")));
            items.push(WorkItem {
                id,
                kind: "memory",
                distance: scope
                    .memory_distance(&memory["scope"], symbol)
                    .ok_or_else(Failure::internal)?,
                title: None,
                summary: memory["body"].as_str().map(bounded_text),
                applicability: memory["scope"].clone(),
                evidence,
                status: (memory["lifecycle"]["challenged"] == true).then(|| "challenged".into()),
                verification: memory["confidence"].as_str().map(str::to_owned),
            });
        }
        Ok(())
    }
}
