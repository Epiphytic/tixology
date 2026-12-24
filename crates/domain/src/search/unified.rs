use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value, json};

use crate::{Failure, Operation, knowledge_memory::MemoryScope, ticket_list::Completion};

use super::{hex_path, prefix_terms, validate_limit};

const MEMORY_CANDIDATES: &str = "
SELECT d.key, d.id
FROM knowledge_search_fts
CROSS JOIN knowledge_search_documents d ON d.key = knowledge_search_fts.rowid
CROSS JOIN knowledge_memory m ON m.id = d.id
WHERE knowledge_search_fts MATCH ?1
  AND d.kind = 'memory' AND m.disposition = 'published' AND m.ended_at IS NULL
  AND (m.expires_at IS NULL OR m.expires_at > ?2)";

// The scope postings and the live source join constrain candidates before
// scoring. Use field weights rather than corpus statistics. Hidden documents
// must not affect the score or the page boundaries of visible matches.
const PAGE: &str = "
WITH ranked AS MATERIALIZED (
    SELECT d.key, d.path, d.kind, d.id,
           0 AS is_rdf,
           4 * (highlight(knowledge_search_fts, 0, '[', ']') != d.title) +
           2 * (highlight(knowledge_search_fts, 1, '[', ']') != d.body) +
               (highlight(knowledge_search_fts, 2, '[', ']') != d.aliases) AS score
    FROM knowledge_search_fts
    CROSS JOIN knowledge_search_documents d ON d.key = knowledge_search_fts.rowid
    LEFT JOIN nodes n ON n.id = CASE d.kind WHEN 'comment' THEN d.id ->> '$[0]' ELSE d.id END
        AND d.kind <> 'memory' AND n.path = d.path
    LEFT JOIN task_state s ON d.kind = 'ticket' AND s.task_id = n.id AND ?5 = 'completed'
    LEFT JOIN task_turn_updates t ON d.kind = 'comment' AND t.task_id = n.id
        AND t.owner = CASE d.kind WHEN 'comment' THEN d.id ->> '$[1]' END
        AND t.claim_id = CASE d.kind WHEN 'comment' THEN d.id ->> '$[2]' END
        AND t.turn_id = CASE d.kind WHEN 'comment' THEN d.id ->> '$[3]' END
    WHERE knowledge_search_fts MATCH ?1
      AND CASE ?5
          WHEN 'completed' THEN d.kind = 'ticket' AND s.completed_at IS NOT NULL
          WHEN 'unfinished' THEN CASE d.kind
              WHEN 'ticket' THEN n.task_open = 1
              WHEN 'comment' THEN n.task_open = 1
              WHEN 'history' THEN NOT EXISTS (
                  SELECT count(*)
                  FROM edges e JOIN nodes affected ON affected.id = e.to_id
                  WHERE e.from_id = d.id AND e.kind = 'records'
                    AND EXISTS (
                        SELECT 1 FROM json_each(?6) readable
                        WHERE substr(affected.path, 1, length(readable.value)) = readable.value
                    )
                  HAVING min(substr(affected.path, 1, 6) = '/task/' AND affected.task_open = 0)
              )
              ELSE TRUE
          END
          ELSE TRUE
      END
      AND CASE d.kind
          WHEN 'memory' THEN d.key IN (SELECT value FROM json_each(?2))
          WHEN 'comment' THEN t.rowid IS NOT NULL
          ELSE n.id IS NOT NULL
      END
    UNION ALL
    SELECT e.key, e.destination AS path, e.entity_kind AS kind, e.subject AS id,
           1 AS is_rdf,
           4 * (highlight(rdf_search_fts, 0, '[', ']') != e.title) +
           3 * (highlight(rdf_search_fts, 3, '[', ']') != e.files) +
           2 * (highlight(rdf_search_fts, 2, '[', ']') != e.aliases) +
               (highlight(rdf_search_fts, 1, '[', ']') != e.body) AS score
    FROM rdf_search_fts
    CROSS JOIN rdf_search_entities e ON e.key = rdf_search_fts.rowid
    CROSS JOIN rdf_index_revisions r ON r.id = e.revision AND r.ready = 1 AND r.retired = 0
    CROSS JOIN import_graphs g ON g.destination = r.destination AND g.source = r.source AND g.version = r.version
    WHERE ?7 IS NOT NULL AND rdf_search_fts MATCH coalesce(?7, '\"\"')
      AND NOT EXISTS (
          SELECT 1 FROM json_each(e.required_nodes) req
          LEFT JOIN nodes rn ON rn.id = req.value
          WHERE rn.id IS NULL OR NOT EXISTS (
              SELECT 1 FROM json_each(?6) readable
              WHERE substr(rn.path, 1, length(readable.value)) = readable.value
          )
      )
), page AS MATERIALIZED (
    SELECT key, path, kind, id, is_rdf, score FROM ranked
    ORDER BY score DESC, path, kind, id
    LIMIT ?3 OFFSET ?4
), excerpts AS MATERIALIZED (
    SELECT rowid, 0 AS is_rdf, snippet(knowledge_search_fts, 1, '', '', ' … ', 24) AS excerpt
    FROM knowledge_search_fts
    WHERE knowledge_search_fts MATCH ?1 AND rowid IN (SELECT key FROM page WHERE is_rdf = 0)
    UNION ALL
    SELECT rowid, 1 AS is_rdf, snippet(rdf_search_fts, 1, '', '', ' … ', 24) AS excerpt
    FROM rdf_search_fts
    WHERE ?7 IS NOT NULL AND rdf_search_fts MATCH coalesce(?7, '\"\"')
      AND rowid IN (SELECT key FROM page WHERE is_rdf = 1)
)
SELECT counts.total, page.kind, page.score, page.path,
       CASE WHEN page.is_rdf = 1 THEN page.id
            WHEN page.kind = 'comment' THEN t.turn_id
            ELSE page.id END AS id,
       CASE WHEN page.is_rdf = 1 THEN re.title
            WHEN page.kind = 'memory' THEN NULL
            ELSE n.title END AS title,
       m.confidence,
       CASE WHEN page.is_rdf = 1 THEN re.evidence ELSE m.evidence END AS evidence,
       m.expires_at, m.challenged,
       COALESCE(m.created_at, t.recorded_at, h.recorded_at, s.completed_at,
                r.recorded_at, n.accepted_at / 1000000) AS recorded_at,
       t.task_id AS ticket_id, t.rowid AS sequence, h.commit_hash, h.kind AS history_kind,
       CASE WHEN page.is_rdf = 0 AND page.kind = 'ticket' THEN
           CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
                WHEN n.task_open = 0 THEN 'resolved'
                ELSE 'active' END
       END AS status,
       CASE WHEN page.is_rdf = 1 THEN rev.version
            WHEN page.kind = 'ticket' THEN COALESCE(w.effective_revision, n.version)
            WHEN page.kind = 'comment' THEN t.revision ELSE n.version END AS version,
       CASE WHEN page.is_rdf = 0 AND t.revision IS NOT NULL THEN t.revision <> COALESCE(w.effective_revision, n.version) END AS stale,
       CASE WHEN page.is_rdf = 1 THEN re.files END AS files,
       excerpts.excerpt
FROM (SELECT count(*) AS total FROM ranked) counts
LEFT JOIN page ON TRUE
LEFT JOIN excerpts ON excerpts.rowid = page.key AND excerpts.is_rdf = page.is_rdf
LEFT JOIN rdf_search_entities re ON page.is_rdf = 1 AND re.key = page.key
LEFT JOIN rdf_index_revisions rev ON page.is_rdf = 1 AND rev.id = re.revision
LEFT JOIN nodes n ON page.is_rdf = 0
    AND n.id = CASE page.kind WHEN 'comment' THEN page.id ->> '$[0]' ELSE page.id END
    AND page.kind <> 'memory'
LEFT JOIN task_turn_updates t ON page.is_rdf = 0 AND page.kind = 'comment' AND t.task_id = n.id
    AND t.owner = CASE page.kind WHEN 'comment' THEN page.id ->> '$[1]' END
    AND t.claim_id = CASE page.kind WHEN 'comment' THEN page.id ->> '$[2]' END
    AND t.turn_id = CASE page.kind WHEN 'comment' THEN page.id ->> '$[3]' END
LEFT JOIN history_entries h ON page.is_rdf = 0 AND page.kind = 'history' AND h.id = n.id
LEFT JOIN task_state s ON page.is_rdf = 0 AND page.kind = 'ticket' AND s.task_id = n.id
LEFT JOIN task_work_state w ON page.is_rdf = 0 AND page.kind IN ('ticket', 'comment') AND w.task_id = n.id
LEFT JOIN task_work_revisions r ON page.is_rdf = 0 AND r.task_id = n.id AND r.revision = w.effective_revision
LEFT JOIN knowledge_memory m ON page.is_rdf = 0 AND page.kind = 'memory' AND m.id = page.id
ORDER BY page.score DESC, page.path, page.kind, page.id";

#[derive(Default)]
pub(crate) struct UnifiedScope {
    pub path: Option<String>,
    pub applicability: MemoryScope,
}

impl<'de> Deserialize<'de> for UnifiedScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            path: Option<String>,
            #[serde(flatten)]
            applicability: Map<String, Value>,
        }

        let fields = Fields::deserialize(deserializer)?;
        let applicability = serde_json::from_value(Value::Object(fields.applicability))
            .map_err(de::Error::custom)?;
        Ok(Self {
            path: fields.path,
            applicability,
        })
    }
}

#[derive(Serialize)]
pub(crate) struct UnifiedSearchPage {
    pub hits: Vec<UnifiedSearchHit>,
    pub total: u64,
    pub next_offset: Option<u64>,
}

#[derive(Serialize)]
pub(crate) struct UnifiedSearchHit {
    pub id: String,
    pub kind: String,
    pub path: Option<String>,
    pub title: Option<String>,
    pub excerpt: String,
    pub score: u8,
    pub evidence: Vec<String>,
    pub verification: String,
    pub recorded_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenged: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct HitRow {
    id: String,
    kind: String,
    path: Option<String>,
    title: Option<String>,
    excerpt: Option<String>,
    score: u8,
    evidence: Option<String>,
    confidence: Option<String>,
    recorded_at: Option<i64>,
    ticket_id: Option<String>,
    sequence: Option<i64>,
    version: Option<i64>,
    stale: Option<i64>,
    history_kind: Option<String>,
    status: Option<String>,
    expires_at: Option<i64>,
    challenged: Option<i64>,
    commit_hash: Option<String>,
    files: Option<String>,
}

impl HitRow {
    fn into_hit(self) -> Result<UnifiedSearchHit, Failure> {
        let evidence = if let Some(evidence) = self.evidence {
            let parsed: Vec<String> =
                serde_json::from_str(&evidence).map_err(|_| Failure::internal())?;
            if parsed.is_empty()
                && matches!(
                    self.kind.as_str(),
                    "capability" | "decision" | "pull_request" | "change" | "symbol" | "ontology"
                )
            {
                vec![self.id.clone()]
            } else {
                parsed
            }
        } else if let Some(commit) = self.commit_hash {
            vec![commit]
        } else if let (Some(ticket), Some(sequence)) = (&self.ticket_id, self.sequence) {
            vec![format!("/tasks/{ticket}/turns?after={}", sequence - 1)]
        } else {
            vec![format!("/nodes/{}", self.id)]
        };

        let verification = self.confidence.unwrap_or_else(|| {
            match self.kind.as_str() {
                "comment" => "reported",
                "ticket" => "recorded",
                "spec" | "history" | "capability" | "decision" | "pull_request" | "change"
                | "symbol" | "ontology" => "source",
                _ => "unknown",
            }
            .into()
        });
        let files = self.files.and_then(|raw| {
            let list: Vec<String> = serde_json::from_str::<Vec<String>>(&raw)
                .unwrap_or_else(|_| raw.split_whitespace().map(str::to_owned).collect());
            (!list.is_empty()).then_some(list)
        });
        let excerpt = concise(self.excerpt.as_deref().unwrap_or_default());
        Ok(UnifiedSearchHit {
            id: self.id,
            kind: self.kind,
            path: self.path,
            title: self.title,
            excerpt,
            score: self.score,
            evidence,
            verification,
            recorded_at: self.recorded_at,
            ticket_id: self.ticket_id,
            sequence: self.sequence,
            version: self.version,
            stale: self.stale.map(|value| value == 1),
            history_kind: self.history_kind,
            status: self.status,
            expires_at: self.expires_at,
            challenged: self.challenged.map(|value| value == 1),
            files,
        })
    }
}

impl Operation<'_> {
    pub(crate) fn unified_search(
        &self,
        query: &str,
        limit: u16,
        offset: u32,
        mut scope: UnifiedScope,
        completion: Completion,
    ) -> Result<UnifiedSearchPage, Failure> {
        validate_limit(limit)?;
        let terms = prefix_terms(query)?;
        scope.applicability.bind(self.project)?;
        let path = scope.path.as_deref();
        if let Some(path) = path {
            tixology::validate_path(path)
                .map_err(|error| Failure::bad_request(error.to_string()))?;
        }
        let branches = self.read_branches()?;
        let mut paths = branches
            .iter()
            .filter_map(|branch| match path {
                Some(path) if path.starts_with(branch) => Some(path),
                Some(path) if branch.starts_with(path) => Some(branch.as_str()),
                None => Some(branch.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if matches!(completion, Completion::Completed) {
            paths.retain(|path| path.starts_with("/task/"));
        }
        let mut visible_memories = Vec::new();
        let content = format!("{{title body aliases}} : ({terms})");
        if !matches!(completion, Completion::Completed)
            && paths.iter().any(|path| path.starts_with("/task/"))
        {
            let candidates = self.query(
                MEMORY_CANDIDATES,
                &[
                    json!(format!("{content} AND scope : MEMORY")),
                    json!(self.req.now),
                ],
            )?;
            for candidate in candidates {
                let id = candidate["id"].as_str().ok_or_else(Failure::internal)?;
                if self.memory_search_applicable(id, &scope.applicability, path, &branches)? {
                    visible_memories.push(candidate["key"].as_i64().ok_or_else(Failure::internal)?);
                }
            }
        }

        paths.sort_unstable();
        let mut scopes = Vec::<&str>::new();
        for path in paths {
            if scopes
                .last()
                .is_none_or(|ancestor| !path.starts_with(ancestor))
            {
                scopes.push(path);
            }
        }
        let rdf_scope_terms: Vec<String> = scopes
            .iter()
            .filter(|path| path.starts_with("/spec/") || path.starts_with("/history/"))
            .map(|path| hex_path(path))
            .collect();
        let mut scope_terms = scopes.into_iter().map(hex_path).collect::<Vec<_>>();
        if !visible_memories.is_empty() {
            scope_terms.push("MEMORY".into());
        }
        if scope_terms.is_empty() {
            return Ok(UnifiedSearchPage {
                hits: vec![],
                total: 0,
                next_offset: None,
            });
        }
        let query = format!("{content} AND scope : ({})", scope_terms.join(" OR "));
        let rdf_query = (!matches!(completion, Completion::Completed)
            && !rdf_scope_terms.is_empty())
        .then(|| {
            format!(
                "{{title body aliases files}} : ({terms}) AND scope : ({})",
                rdf_scope_terms.join(" OR ")
            )
        });
        let rows = self.query(
            PAGE,
            &[
                json!(query),
                json!(json!(visible_memories).to_string()),
                json!(limit),
                json!(offset),
                json!(completion),
                json!(json!(branches).to_string()),
                json!(rdf_query),
            ],
        )?;
        let total = rows
            .first()
            .and_then(|row| row["total"].as_u64())
            .ok_or_else(Failure::internal)?;
        let hits = rows
            .into_iter()
            .filter(|row| !row["kind"].is_null())
            .map(|row| {
                serde_json::from_value::<HitRow>(row)
                    .map_err(|_| Failure::internal())?
                    .into_hit()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let next = u64::from(offset) + hits.len() as u64;
        Ok(UnifiedSearchPage {
            hits,
            total,
            next_offset: (next < total).then_some(next),
        })
    }

    pub(in crate::search) fn rebuild_unified_search(&self) -> Result<(), Failure> {
        // Repair postings before the delete triggers remove the old projection.
        self.query(
            "INSERT INTO knowledge_search_fts(knowledge_search_fts) VALUES ('rebuild')",
            &[],
        )?;
        self.query("DELETE FROM knowledge_search_documents", &[])?;
        self.query(
            "INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
             SELECT kind, id, path, title, body, aliases, scope FROM knowledge_search_sources",
            &[],
        )?;
        self.rebuild_rdf_search_index()?;
        Ok(())
    }
}

fn concise(excerpt: &str) -> String {
    const MAX_CHARS: usize = 240;
    let excerpt = excerpt.split_whitespace().collect::<Vec<_>>().join(" ");
    if let Some((index, _)) = excerpt.char_indices().nth(MAX_CHARS) {
        return format!("{}…", &excerpt[..index]);
    }
    excerpt
}
