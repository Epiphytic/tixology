use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::{ACTIONS, CLAIM, READ, SUGGEST, WRITE},
    forest::not_found,
    task_progress::ProgressInputs,
};

const REFERENCE_BYTES: usize = 256 * 1024;
const MAX_REFERENCES: usize = 256;
const PAGE_SIZE: usize = 20;
const PAGE_BYTES: usize = crate::MAX_BODY_BYTES;
const MAX_SPECIFICATIONS: usize = 2048;
const MAX_PROJECT_ONTOLOGIES: usize = 16;
const MAX_CLAIM_LINKS_PER_SOURCE: usize = 64;

// Project specification roots and task references are the only traversal
// entry points. A spec reachable through an unreadable hop never joins specs.
const CONTEXT: &str = "
WITH RECURSIVE
branches(path) AS (SELECT value FROM json_each(?2)),
rdf_links(source, target) AS (
    SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?4)
),
specs(id) AS (
    SELECT n.id FROM nodes n
    WHERE (n.path >= '/spec/project/' AND n.path < '/spec/project0'
      OR n.path >= '/spec/repository/' AND n.path < '/spec/repository0'
      OR n.path >= '/spec/rules/' AND n.path < '/spec/rules0')
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    UNION
    SELECT n.id
    FROM json_each(?5) e JOIN nodes n ON n.id = e.value
    WHERE substr(n.path, 1, 6) = '/spec/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    UNION
    SELECT n.id
    FROM rdf_links l JOIN nodes n ON n.id = l.target
    WHERE l.source = ?1 AND substr(n.path, 1, 6) = '/spec/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    UNION
    SELECT n.id
    FROM specs s JOIN edges e ON e.from_id = s.id JOIN nodes n ON n.id = e.to_id
    WHERE e.kind = 'references' AND substr(n.path, 1, 6) = '/spec/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    UNION
    SELECT n.id
    FROM specs s JOIN rdf_links l ON l.source = s.id JOIN nodes n ON n.id = l.target
    WHERE substr(n.path, 1, 6) = '/spec/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    LIMIT ?3
),
targets(id) AS (SELECT ?1 UNION SELECT id FROM specs),
entries(kind, id) AS (
    SELECT CASE WHEN n.path GLOB '/spec/rules/*' OR json_extract(n.document, '$.kind') = 'rule'
                THEN 'rules' ELSE 'specifications' END, n.id
    FROM specs s JOIN nodes n ON n.id = s.id
    UNION
    SELECT 'decisions', n.id
    FROM targets t JOIN edges e ON e.to_id = t.id JOIN nodes n ON n.id = e.from_id
    WHERE e.kind = 'records' AND substr(n.path, 1, 9) = '/history/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
)
SELECT e.kind, e.id, n.path, n.title, n.document, n.version, n.priority,
       (SELECT count(*) FROM specs) AS spec_count
FROM entries e JOIN nodes n ON n.id = e.id
ORDER BY e.kind, e.id";

const PINNED_CONTEXT: &str = "
WITH RECURSIVE grants(index_id) AS (
    SELECT 0 WHERE ?4 > 0
    UNION ALL SELECT index_id + 1 FROM grants WHERE index_id + 1 < ?4
),
entries(kind, id, content, inline_archive_id) AS (
    SELECT 'external_references', CAST(value AS TEXT), NULL, NULL FROM json_each(?8)
    UNION ALL
    SELECT 'effective_grants', CAST(index_id AS TEXT), NULL, NULL FROM grants
    UNION ALL
    SELECT 'notes', CAST(rowid AS TEXT), NULL, NULL FROM task_turn_updates WHERE task_id = ?1
    UNION ALL
    SELECT kind, item_id, content, inline_archive_id FROM task_revision_context snapshot
    WHERE task_id = ?1 AND revision = ?2
      AND (?7=1 OR kind<>'project_ontologies') AND EXISTS (
        SELECT 1 FROM json_each(?3)
        WHERE substr(snapshot.path, 1, length(value)) = value
    )
)
SELECT kind, id, content, inline_archive_id FROM entries
ORDER BY kind = 'external_references', kind, CASE WHEN kind = 'notes' THEN CAST(id AS INTEGER) END DESC,
         CASE WHEN kind = 'external_references' THEN CAST(id AS INTEGER) END, id
LIMIT ?5 OFFSET ?6";

impl Operation<'_> {
    pub(super) fn get_claim_context(&self, id: &str, intake: bool) -> Result<Value, Failure> {
        let cursor = context_cursor_parameter(&self.req.route)?;
        let lease = self.owned_context_lease(id)?;
        let token = lease["token"].as_str().ok_or_else(Failure::internal)?;
        if intake {
            self.claim_intake(id, token, cursor)
        } else {
            self.claim_context(id, token, cursor)
        }
    }

    pub(super) fn owned_context_lease(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if !self.permitted("task", &node.path, READ)?
            || !self.permitted("task", &node.path, CLAIM)?
        {
            return Err(not_found());
        }
        let lease = self
            .query(
                "SELECT token,generation,expires_at FROM task_leases
             WHERE task_id=?1 AND owner=?2 AND expires_at>?3",
                &[json!(id), json!(self.req.principal), json!(self.req.now)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        self.caller_retained_claim_eligibility(&node, &lease["generation"])
            .map_err(|_| not_found())?;
        Ok(lease)
    }

    pub(super) fn linked_claim_intake(&self, id: &str) -> Result<Value, Failure> {
        self.linked_claim_intake_query(id, self.parse()?)
    }

    pub(super) fn linked_claim_intake_query(
        &self,
        id: &str,
        mut query: Value,
    ) -> Result<Value, Failure> {
        let lease = self.owned_context_lease(id)?;
        let token = lease["token"].as_str().ok_or_else(Failure::internal)?;
        let claim_id = crate::tasks::claim_id(token);
        let generation = lease["generation"].as_str().ok_or_else(Failure::internal)?;
        let expires_at = lease["expires_at"].as_i64().ok_or_else(Failure::internal)?;
        let revision = self.effective_work_revision(id)?;
        let binding = json!([id, claim_id, generation, revision]);
        if query.get("root").is_none() && query.is_object() {
            if query.get("cursor").is_some() {
                return Err(Failure::new(
                    409,
                    "repeat the linked intake selection to continue",
                ));
            }
            let references = match revision {
                Some(revision) => self.work_revision_content(id, revision)?["edges"].clone(),
                None => json!([]),
            };
            let mut roots = references
                .as_array()
                .ok_or_else(Failure::internal)?
                .iter()
                .filter(|edge| edge["kind"] == "references")
                .filter_map(|edge| edge["to_id"].as_str())
                .map(|id| format!("urn:tixology:node:{}:{id}", self.project))
                .collect::<Vec<_>>();
            roots.sort_unstable();
            roots.dedup();
            roots.truncate(32);
            query["root"] = json!(self.default_intake_rdf_root(&roots)?);
        }
        let features = query
            .as_object_mut()
            .ok_or_else(|| Failure::bad_request("invalid linked intake query"))?;
        for (field, fallback) in [
            ("predicates", json!(["urn:tixology:relation:references"])),
            ("direction", json!("outgoing")),
            ("depth", json!(1)),
            ("page_size", json!(16)),
        ] {
            features.entry(field).or_insert(fallback);
        }
        let neighborhood = self.intake_rdf_neighborhood(query.clone(), &binding, expires_at)?;
        let mut selection = query;
        selection
            .as_object_mut()
            .expect("parsed object")
            .remove("cursor");
        Ok(
            json!({"format":"rdf-neighborhood-v1","project":self.project,"ticket":id,
                  "claim_id":claim_id,"generation":generation,"revision":revision,
                  "selection":selection,"neighborhood":neighborhood}),
        )
    }

    pub(super) fn claim_intake(
        &self,
        id: &str,
        token: &str,
        cursor: Option<&str>,
    ) -> Result<Value, Failure> {
        let mut context = self.claim_context_page(id, token, cursor, None, true, true)?;
        context["ticket"] = json!(id);
        context["claim_id"] = json!(crate::tasks::claim_id(token));
        Ok(context)
    }

    pub(super) fn claim_context(
        &self,
        id: &str,
        token: &str,
        cursor: Option<&str>,
    ) -> Result<Value, Failure> {
        self.claim_context_mode(id, token, cursor, true)
    }

    pub(super) fn get_linked_claim_context(&self, id: &str) -> Result<Value, Failure> {
        let cursor = context_cursor_parameter(&self.req.route)?;
        let lease = self.owned_context_lease(id)?;
        let token = lease["token"].as_str().ok_or_else(Failure::internal)?;
        self.claim_context_mode(id, token, cursor, false)
    }

    pub(super) fn claim_context_mode(
        &self,
        id: &str,
        token: &str,
        cursor: Option<&str>,
        include_ontologies: bool,
    ) -> Result<Value, Failure> {
        let revision = self.effective_work_revision(id)?;
        if revision.is_none() && !include_ontologies {
            return Err(Failure::new(
                409,
                "resume the claim before reading linked assignment context",
            ));
        }
        let mut context =
            self.claim_context_page(id, token, cursor, revision, false, include_ontologies)?;
        let task = self.load_node(id)?;
        context["secrets"] = self.context_secret_catalog(&task.path)?;
        Ok(context)
    }

    pub(super) fn pin_revision_context(&self, id: &str, revision: i64) -> Result<(), Failure> {
        let content = self.work_revision_content(id, revision)?;
        let references: std::collections::BTreeSet<_> = content["edges"]
            .as_array()
            .ok_or_else(Failure::internal)?
            .iter()
            .filter(|edge| edge["kind"] == "references")
            .map(|edge| &edge["to_id"])
            .chain(
                content["document"]["required_references"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|reference| reference["kind"] == "node")
                    .map(|reference| &reference["id"]),
            )
            .filter_map(Value::as_str)
            .collect();
        let branches = json!(self.read_branches()?).to_string();
        let linked = !self
            .query(
                "SELECT 1 FROM rdf_linked_claim_context WHERE task_id=?1",
                &[json!(id)],
            )?
            .is_empty();
        let entries = self.context_entries(
            id,
            &branches,
            &json!(references).to_string(),
            linked.then_some(revision),
        )?;
        if entries.is_empty() {
            return Ok(());
        }
        for row in entries {
            self.query(
                "INSERT INTO task_revision_context
                    (task_id, revision, kind, item_id, path, content, inline_archive_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                &[
                    json!(id),
                    json!(revision),
                    row["kind"].clone(),
                    row["id"].clone(),
                    row["path"].clone(),
                    row["content"].clone(),
                    row["inline_archive_id"].clone(),
                ],
            )?;
        }
        self.pin_schema_help(id, revision, &branches)
    }

    // The tix follows its acknowledged revision. Its context origins come
    // from the first snapshot, even after an edit re-pins other context.
    fn claim_references(
        &self,
        id: &str,
        revision: i64,
        branches: &str,
    ) -> Result<(Vec<Value>, bool), Failure> {
        // Sort only metadata. Fetch through the first overflowing origin so
        // the final digest ordering and byte boundary are decided in Rust.
        let sources = self.query(
            "WITH origins(origin, snapshot, version, n, bytes) AS (
                 SELECT task_id,NULL,revision,json_array_length(content,'$.document.externalReferences'),
                        length(CAST(json_extract(content,'$.document.externalReferences') AS BLOB))
                 FROM task_work_revisions WHERE task_id=?1 AND revision=?2
                 UNION ALL
                 SELECT item_id,rowid,json_extract(content,'$.version'),
                        json_array_length(content,'$.document.externalReferences'),
                        length(CAST(json_extract(content,'$.document.externalReferences') AS BLOB))
                 FROM task_revision_context s
                 WHERE task_id=?1
                   AND revision=(SELECT min(revision) FROM task_work_revisions WHERE task_id=?1)
                   AND kind IN ('specifications','rules','decisions')
                   AND EXISTS (SELECT 1 FROM json_each(?3) WHERE substr(s.path,1,length(value))=value)
             ), bounded AS (
                 SELECT *,sum(n) OVER (ORDER BY origin)-n AS prior,
                        sum(bytes) OVER (ORDER BY origin)-bytes AS consumed
                 FROM origins WHERE n>0
             )
             SELECT origin,version,json_extract(CASE WHEN snapshot IS NULL THEN
                 (SELECT content FROM task_work_revisions WHERE task_id=?1 AND revision=?2)
                 ELSE (SELECT content FROM task_revision_context WHERE rowid=snapshot)
             END,'$.document.externalReferences') AS links FROM bounded
             WHERE prior<=?4 AND consumed<=?5 ORDER BY origin",
            &[json!(id), json!(revision),json!(branches), json!(MAX_REFERENCES), json!(REFERENCE_BYTES)],
        )?;
        let mut bytes = 0;
        let mut result = Vec::new();
        for row in sources {
            let links: Vec<Value> =
                serde_json::from_str(row["links"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            let mut occurrences = std::collections::BTreeMap::new();
            let mut ordered = std::collections::BTreeMap::new();
            for mut link in links {
                if !link.is_object() {
                    return Err(Failure::internal());
                }
                let selector = &link["selector"];
                let digest = &link["digest"];
                let identity = json!([
                    row["origin"],
                    link["relation"],
                    link["target"],
                    link["versionUri"],
                    selector["type"],
                    selector["rangeConvention"],
                    selector["sourceVersion"],
                    selector["value"],
                    digest["algorithm"],
                    digest["covers"],
                    digest["value"]
                ]);
                let hash = format!("{:x}", Sha256::digest(identity.to_string()));
                let ordinal = occurrences.entry(hash.clone()).or_insert(0usize);
                let key = format!("{hash}-{ordinal}");
                *ordinal += 1;
                link["id"] = json!(key);
                link["origin_id"] = row["origin"].clone();
                link["origin_revision"] = row["version"].clone();
                ordered.insert(
                    (
                        link["relation"].as_str().unwrap_or_default().to_owned(),
                        link["target"].as_str().unwrap_or_default().to_owned(),
                        key,
                    ),
                    link,
                );
            }
            for entry in ordered.into_values() {
                bytes += entry.to_string().len();
                if result.len() == MAX_REFERENCES || bytes > REFERENCE_BYTES {
                    return Ok((result, true));
                }
                result.push(entry);
            }
        }
        Ok((result, false))
    }

    fn claim_context_page(
        &self,
        id: &str,
        token: &str,
        cursor: Option<&str>,
        pinned_revision: Option<i64>,
        intake: bool,
        include_ontologies: bool,
    ) -> Result<Value, Failure> {
        let task = self.load_node(id)?;
        let grants = self.effective_grants()?;
        let mut branches: Vec<_> = grants
            .iter()
            .filter(|grant| grant.actions & READ != 0)
            .map(|grant| grant.branch.as_str())
            .collect();
        let scopes: Vec<_> = grants.iter().map(|grant| grant.scope()).collect();
        branches.sort_unstable();
        branches.dedup();
        let revision = if let Some(pinned_revision) = pinned_revision {
            json!(pinned_revision)
        } else {
            self.query(
                "SELECT revision FROM agent_context_revision WHERE id = 1",
                &[],
            )?
            .pop()
            .ok_or_else(Failure::internal)?["revision"]
                .clone()
        };
        let task_references = self.query(
            "SELECT to_id FROM edges WHERE from_id = ?1 AND kind = 'references' ORDER BY to_id",
            &[json!(id)],
        )?;
        let note_tip = self
            .query(
                "SELECT max(rowid) AS last FROM task_turn_updates WHERE task_id = ?1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?["last"]
            .clone();
        let branches = serde_json::to_string(&branches).map_err(|_| Failure::internal())?;
        let (references, truncated) = match pinned_revision {
            Some(rev) => self.claim_references(id, rev, &branches)?,
            None => (Vec::new(), false),
        };
        let mut binding = json!([
            self.project,
            self.req.principal,
            id,
            revision,
            task.version,
            task_references,
            note_tip,
            scopes,
            pinned_revision.is_some(),
            if pinned_revision.is_none() {
                self.effective_work_revision(id)?
            } else {
                pinned_revision
            },
        ]);
        if !references.is_empty() {
            binding.as_array_mut().unwrap().push(json!("references-v1"));
        }
        let cursor_for = |offset: usize| {
            let material = if include_ontologies {
                json!([binding, offset, token])
            } else {
                json!(["linked-assignment-v1", binding, offset, token])
            };
            format!("{offset}.{:x}", Sha256::digest(material.to_string()))
        };
        let offset = context_offset(cursor, &cursor_for)?;
        let feedback = if cursor.is_none() {
            self.detached_review_feedback(&task, token)?
        } else {
            None
        };

        let delegable = |branch: &str, action| {
            grants.iter().any(|grant| {
                grant.can_delegate()
                    && grant.actions & action != 0
                    && branch.starts_with(&grant.branch)
            })
        };
        let can_delegate = delegable(&task.path, WRITE)
            && delegable(&task.path, CLAIM)
            && ["/task/", "/spec/", "/history/"]
                .into_iter()
                .all(|branch| delegable(branch, READ));
        let can_grant = grants.iter().any(|grant| grant.can_delegate());
        let task_actions = grants
            .iter()
            .filter(|grant| task.path.starts_with(&grant.branch))
            .fold(0, |actions, grant| actions | grant.actions);
        let mut permissions: Vec<_> = ACTIONS
            .iter()
            .filter_map(|(name, bit)| (task_actions & bit != 0).then_some(*name))
            .collect();
        if can_grant {
            permissions.push("grant");
        }
        let mut instructions =
            vec!["Check the ticket's current status before continuing work.".to_owned()];
        if can_delegate {
            instructions.push(format!("Use tix subagent new --parent {id} --tix ticket.json --newkey to assign a direct child task."));
        }
        if can_grant {
            if delegable(&task.path, READ) && delegable(&task.path, CLAIM) {
                instructions.push(format!(
                    "Use tix subagent new --newkey --grant read:{path} --grant claim:{path} to give a worker access to this queue scope.",
                    path = task.path,
                ));
            } else if let Some((grant, action)) = grants
                .iter()
                .filter(|grant| grant.can_delegate())
                .find_map(|grant| {
                    ACTIONS
                        .iter()
                        .find_map(|(name, bit)| (grant.actions & bit != 0).then_some((grant, name)))
                })
            {
                instructions.push(format!("Use tix subagent new --newkey --grant {action}:{} to issue this scoped permission.", grant.branch));
            }
        }
        if task_actions & SUGGEST != 0 {
            instructions.push("Use tix suggest change.json to request review of a change or follow-up. A suggestion does not assign work or grant access.".into());
        }
        let mut response = json!({
            "project":self.project,
            "scope_digest":format!("{:x}", Sha256::digest(json!(branches).to_string())),
            "permissions":permissions,
            "can_delegate":can_delegate,
            "can_grant":can_grant,
            "effective_grants":[],
            "instructions":instructions,
            "project_ontologies":[],
            "specifications":[],
            "rules":[],
            "decisions":[],
            "notes":[],
            "next_cursor":null
        });
        if !references.is_empty() {
            response["external_references"] = json!([]);
            response["external_references_truncated"] = json!(truncated);
        }
        let rows = if let Some(revision) = pinned_revision {
            if !include_ontologies {
                let gaps = self.query(
                    "SELECT destination,source,version,reason FROM rdf_linked_claim_link_gaps gap
                     WHERE task_id=?1 AND revision=?2 AND EXISTS (
                         SELECT 1 FROM json_each(?3) WHERE substr(gap.destination,1,length(value))=value
                     )
                     ORDER BY destination,source",
                    &[json!(id), json!(revision), json!(branches)],
                )?;
                response["links_complete"] = json!(gaps.is_empty());
                response["incomplete_link_sources"] = json!(gaps);
            }
            self.query(
                PINNED_CONTEXT,
                &[
                    json!(id),
                    json!(revision),
                    json!(branches),
                    json!(scopes.len()),
                    json!(PAGE_SIZE + 1),
                    json!(offset),
                    json!(i64::from(include_ontologies)),
                    json!(json!((0..references.len()).collect::<Vec<_>>()).to_string()),
                ],
            )?
        } else {
            // Leases created before migration have no pinned context until
            // their holder resumes them through the transactional claim path.
            let references: Vec<_> = task_references.iter().map(|row| &row["to_id"]).collect();
            let mut entries =
                self.context_entries(id, &branches, &json!(references).to_string(), None)?;
            entries.extend(
                scopes
                    .iter()
                    .enumerate()
                    .map(|(index, _)| json!({"kind":"effective_grants","id":index.to_string()})),
            );
            let notes = self.query(
                "SELECT CAST(rowid AS TEXT) AS id, 'notes' AS kind FROM task_turn_updates
                 WHERE task_id = ?1 ORDER BY rowid DESC",
                &[json!(id)],
            )?;
            entries.extend(notes);
            entries.sort_by(|a, b| a["kind"].as_str().cmp(&b["kind"].as_str()));
            entries
                .into_iter()
                .skip(offset)
                .take(PAGE_SIZE + 1)
                .collect()
        };
        self.describe_work_state(id, &mut response)?;
        if cursor.is_none() {
            let handoff = self.latest_handoff(id, None)?;
            if task_actions & READ != 0 {
                response["progress"] = self.reconcile_task_progress(ProgressInputs {
                    task: &task,
                    revision: response["revision"].as_i64().unwrap_or(task.version),
                    pending_revision: response["pending_revision"]["revision"].as_i64(),
                    handoff: handoff.as_ref(),
                    review_feedback: feedback.as_ref(),
                    observed_head: None,
                })?;
            }
            if let Some(handoff) = handoff {
                response["handoff"] = handoff.record;
            }
        }
        if (intake || !include_ontologies)
            && let Some(feedback) = feedback
        {
            response["detached_review_feedback"] = feedback;
        }
        let mut bytes = ["handoff", "detached_review_feedback", "progress"]
            .into_iter()
            .filter_map(|key| response.get(key))
            .map(|value| value.to_string().len())
            .sum::<usize>();
        let has_first_page_data = bytes != 0;
        for (index, row) in rows.into_iter().enumerate() {
            let item_id = row["id"].as_str().ok_or_else(Failure::internal)?;
            let kind = row["kind"].as_str().ok_or_else(Failure::internal)?;
            let index_of = || item_id.parse::<usize>().map_err(|_| Failure::internal());
            let item = if let Some(content) = row["content"].as_str() {
                self.visible_context_entry(kind, content, row["inline_archive_id"].as_i64())?
            } else {
                match kind {
                "external_references" => references.get(index_of()?).cloned().ok_or_else(Failure::internal)?,
                "effective_grants" => scopes
                    .get(index_of()?)
                    .cloned()
                    .ok_or_else(Failure::internal)?,
                "notes" => self
                    .query(
                        "SELECT rowid AS sequence, kind, task_id, owner, claim_id, turn_id, comment, state, recorded_at
                     FROM task_turn_updates WHERE task_id = ?1 AND rowid = ?2",
                        &[json!(id), json!(index_of()?)],
                    )?
                    .pop()
                    .ok_or_else(Failure::internal)?,
                _ => return Err(Failure::internal()),
            }
            };
            bytes += item.to_string().len();
            if index == PAGE_SIZE || ((index != 0 || has_first_page_data) && bytes > PAGE_BYTES) {
                response["next_cursor"] = json!(cursor_for(offset + index));
                break;
            }
            if kind == "schema" && response.get(kind).is_none() {
                response[kind] = json!([]);
            }
            response[kind]
                .as_array_mut()
                .ok_or_else(Failure::internal)?
                .push(item);
        }
        Ok(response)
    }
    pub(super) fn archived_revision_context(
        &self,
        id: &str,
        revision: i64,
    ) -> Result<Value, Failure> {
        let branches = self.read_branches()?;
        let binding = json!([
            "archive",
            self.project,
            self.req.principal,
            id,
            revision,
            branches
        ]);
        let cursor_for = |offset: usize| {
            format!(
                "{offset}.{:x}",
                Sha256::digest(json!([binding, offset]).to_string())
            )
        };
        let offset = context_offset(context_cursor_parameter(&self.req.route)?, &cursor_for)?;
        let rows = self.query(
            "SELECT kind, content, inline_archive_id FROM task_revision_context snapshot
             WHERE task_id = ?1 AND revision = ?2 AND EXISTS (
                 SELECT 1 FROM json_each(?3) WHERE substr(snapshot.path, 1, length(value)) = value
             ) ORDER BY kind, item_id LIMIT ?4 OFFSET ?5",
            &[
                json!(id),
                json!(revision),
                json!(json!(branches).to_string()),
                json!(PAGE_SIZE + 1),
                json!(offset),
            ],
        )?;
        let mut context = json!({
            "specifications":[], "rules":[], "project_ontologies":[], "decisions":[], "next_cursor":null
        });
        let mut bytes = 0;
        for (index, row) in rows.iter().enumerate() {
            let kind = row["kind"].as_str().ok_or_else(Failure::internal)?;
            let content = row["content"].as_str().ok_or_else(Failure::internal)?;
            let item =
                self.visible_context_entry(kind, content, row["inline_archive_id"].as_i64())?;
            bytes += item.to_string().len();
            if index == PAGE_SIZE || (index != 0 && bytes > PAGE_BYTES) {
                context["next_cursor"] = json!(cursor_for(offset + index));
                break;
            }
            if kind == "schema" && context.get(kind).is_none() {
                context[kind] = json!([]);
            }
            context[kind]
                .as_array_mut()
                .ok_or_else(Failure::internal)?
                .push(item);
        }
        Ok(context)
    }

    fn visible_context_entry(
        &self,
        kind: &str,
        content: &str,
        inline_archive_id: Option<i64>,
    ) -> Result<Value, Failure> {
        let mut item: Value = serde_json::from_str(content).map_err(|_| Failure::internal())?;
        if kind == "project_ontologies" && item["storage"] == "linked-inline-v1" {
            let archive_id = inline_archive_id.ok_or_else(Failure::internal)?;
            let branches: Vec<String> = serde_json::from_value(item["pinned_branches"].take())
                .map_err(|_| Failure::internal())?;
            let rows = self.query(
                "SELECT coalesce(archive.document, head.document) AS document
                 FROM rdf_inline_claim_archive archive
                 LEFT JOIN import_graphs head ON archive.current=1
                   AND head.destination=archive.destination
                   AND head.source=archive.source AND head.version=archive.version AND head.staged=0
                 WHERE archive.id=?1 AND archive.destination=?2
                   AND archive.source=?3 AND archive.version=?4",
                &[
                    json!(archive_id),
                    item["destination"].clone(),
                    item["source"].clone(),
                    item["version"].clone(),
                ],
            )?;
            let document = rows
                .first()
                .and_then(|row| row["document"].as_str())
                .ok_or_else(Failure::internal)?;
            return Ok(json!({
                "destination":item["destination"], "source":item["source"], "version":item["version"],
                "turtle":self.visible_rdf_snapshot_with_scope(document, Some(&branches))?,
            }));
        }
        if kind == "project_ontologies" && item.get("delivery").is_none() {
            let turtle = item["turtle"].as_str().ok_or_else(Failure::internal)?;
            item["turtle"] = json!(self.visible_rdf_snapshot(turtle)?);
        }
        Ok(item)
    }

    fn context_entries(
        &self,
        id: &str,
        branches: &str,
        references: &str,
        linked_revision: Option<i64>,
    ) -> Result<Vec<Value>, Failure> {
        let mut entries = Vec::new();
        let graph_bindings = self.query(
            "SELECT g.destination, g.source, g.version, g.staged, r.id AS indexed_revision
             FROM import_graphs g LEFT JOIN rdf_index_revisions r
               ON r.destination=g.destination AND r.source=g.source AND r.version=g.version AND r.ready=1
             WHERE (g.destination = '/spec/' OR g.destination GLOB '/spec/project/*'
                OR g.destination GLOB '/spec/repository/*' OR g.destination GLOB '/spec/rules/*')
               AND EXISTS (
                 SELECT 1 FROM json_each(?1) WHERE substr(g.destination, 1, length(value)) = value
               )
             ORDER BY g.destination, g.source LIMIT ?2",
            &[json!(branches), json!(MAX_PROJECT_ONTOLOGIES + 1)],
        )?;
        if graph_bindings.len() > MAX_PROJECT_ONTOLOGIES {
            return Err(Failure::new(
                422,
                "claim context exceeds 16 project ontologies",
            ));
        }
        let mut rdf_links = std::collections::BTreeSet::new();
        for graph in graph_bindings {
            let destination = graph["destination"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            let source = graph["source"].as_str().ok_or_else(Failure::internal)?;
            let version = graph["version"].as_i64().ok_or_else(Failure::internal)?;
            if let Some(revision) = linked_revision {
                let gap = if let Some(indexed_revision) = graph["indexed_revision"].as_str() {
                    let (links, truncated) =
                        self.indexed_claim_spec_links(indexed_revision, branches)?;
                    rdf_links.extend(links);
                    truncated.then_some("link_limit")
                } else {
                    Some("index_unavailable")
                };
                if let Some(reason) = gap {
                    self.query(
                        "INSERT INTO rdf_linked_claim_link_gaps
                            (task_id,revision,destination,source,version,reason)
                         VALUES (?1,?2,?3,?4,?5,?6)",
                        &[
                            json!(id),
                            json!(revision),
                            json!(destination),
                            json!(source),
                            json!(version),
                            json!(reason),
                        ],
                    )?;
                }
            }
            let mut inline_archive_id = Value::Null;
            let mut export = if graph["staged"] == 1 {
                let metadata = self
                    .staged_rdf_context(destination, source, version)?
                    .ok_or_else(Failure::internal)?;
                if linked_revision.is_none() {
                    rdf_links.extend(metadata.links);
                }
                metadata.item
            } else if linked_revision.is_some() {
                let binding = [json!(destination), json!(source), json!(version)];
                self.query(
                    "INSERT INTO rdf_inline_claim_archive(destination,source,version)
                     SELECT destination,source,version FROM import_graphs
                     WHERE destination=?1 AND source=?2 AND version=?3 AND staged=0
                     ON CONFLICT(destination,source) WHERE current=1 DO NOTHING",
                    &binding,
                )?;
                inline_archive_id = self
                    .query(
                        "SELECT id FROM rdf_inline_claim_archive
                         WHERE destination=?1 AND source=?2 AND version=?3 AND current=1",
                        &binding,
                    )?
                    .pop()
                    .ok_or_else(|| Failure::new(409, "ontology source changed during claim"))?["id"]
                    .clone();
                let pinned_branches: Value =
                    serde_json::from_str(branches).map_err(|_| Failure::internal())?;
                json!({"version":version,"storage":"linked-inline-v1","pinned_branches":pinned_branches})
            } else {
                let export = self.export_rdf(destination, source)?;
                let turtle = export["turtle"].as_str().ok_or_else(Failure::internal)?;
                rdf_links.extend(self.rdf_spec_links(turtle)?);
                export
            };
            export["destination"] = json!(destination);
            export["source"] = json!(source);
            entries.push(json!({"kind":"project_ontologies",
                "id":json!([destination, source]).to_string(), "path":destination,
                "content":export.to_string(), "inline_archive_id":inline_archive_id}));
        }
        let rows = self.query(
            CONTEXT,
            &[
                json!(id),
                json!(branches),
                json!(MAX_SPECIFICATIONS + 1),
                json!(json!(rdf_links).to_string()),
                json!(references),
            ],
        )?;
        if rows
            .first()
            .is_some_and(|row| row["spec_count"] == MAX_SPECIFICATIONS + 1)
        {
            return Err(Failure::new(
                422,
                "claim context exceeds 2048 reachable specifications",
            ));
        }
        for row in rows {
            let kind = row["kind"].clone();
            let node: crate::forest::StoredNode =
                serde_json::from_value(row).map_err(|_| Failure::internal())?;
            entries.push(json!({"kind":kind, "id":node.id, "path":node.path,
                "content":node.response()?.to_string()}));
        }
        Ok(entries)
    }

    fn indexed_claim_spec_links(
        &self,
        revision: &str,
        branches: &str,
    ) -> Result<(Vec<(String, String)>, bool), Failure> {
        let prefix = format!("<urn:tixology:node:{}:", self.project);
        let end = format!("<urn:tixology:node:{};", self.project);
        // Inline imports and staged validation each cap these local links at
        // 2048 per source. Filter the endpoints before counting the lookahead.
        let rows = self.query(
            "SELECT src.id AS source,dest.id AS target
             FROM rdf_assertions INDEXED BY rdf_linked_claim_reference_index
             CROSS JOIN nodes src
               ON src.id=substr(subject,length(?2)+1,length(subject)-length(?2)-1)
             CROSS JOIN nodes dest
               ON dest.id=substr(object,length(?2)+1,length(object)-length(?2)-1)
               AND dest.path GLOB '/spec/*'
             WHERE revision=?1 AND predicate='urn:tixology:relation:references'
               AND subject GLOB '<urn:tixology:node:*>' AND object GLOB '<urn:tixology:node:*>'
               AND subject>=?2 AND subject<?3 AND object>=?2 AND object<?3
               AND EXISTS (
                   SELECT 1 FROM json_each(?4) WHERE substr(src.path,1,length(value))=value
               )
               AND EXISTS (
                   SELECT 1 FROM json_each(?4) WHERE substr(dest.path,1,length(value))=value
               )
             ORDER BY subject,object LIMIT ?5",
            &[
                json!(revision),
                json!(prefix),
                json!(end),
                json!(branches),
                json!(MAX_CLAIM_LINKS_PER_SOURCE + 1),
            ],
        )?;
        let truncated = rows.len() > MAX_CLAIM_LINKS_PER_SOURCE;
        let links = rows
            .iter()
            .take(MAX_CLAIM_LINKS_PER_SOURCE)
            .filter_map(|row| {
                Some((
                    row["source"].as_str()?.to_owned(),
                    row["target"].as_str()?.to_owned(),
                ))
            })
            .collect();
        Ok((links, truncated))
    }
}

fn context_cursor_parameter(route: &str) -> Result<Option<&str>, Failure> {
    route
        .split_once('?')
        .map(|(_, query)| {
            query
                .strip_prefix("cursor=")
                .ok_or_else(|| Failure::bad_request("context accepts a cursor"))
        })
        .transpose()
}

fn context_offset(
    cursor: Option<&str>,
    cursor_for: &impl Fn(usize) -> String,
) -> Result<usize, Failure> {
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let offset = cursor
        .split_once('.')
        .and_then(|(offset, _)| offset.parse::<usize>().ok())
        .filter(|offset| *offset <= i32::MAX as usize)
        .ok_or_else(|| Failure::bad_request("invalid context cursor"))?;
    if cursor_for(offset) != cursor {
        return Err(Failure::new(
            409,
            "context changed or cursor expired; restart context traversal",
        ));
    }
    Ok(offset)
}
