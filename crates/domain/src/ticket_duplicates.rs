use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Failure, Operation, forest::not_found, search::hex_path, ticket_fields, validate_id};

const MAX_SCOPES: usize = 32;
const MAX_KEYS: usize = 32;
const PER_KEY: usize = 64;
const TEXT_CANDIDATES: usize = 128;
const MAX_CANDIDATES: usize = 384;
const MAX_TEXT_BYTES: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    ticket: Option<String>,
    proposed: Option<Proposed>,
    limit: Option<usize>,
    #[serde(default)]
    include_completed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposed {
    title: String,
    #[serde(default)]
    document: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    RecordedResolution,
    ExternalReference,
    ErrorSignature,
    NormalizedTitle,
    SharedFile,
    SharedCapability,
    SharedSpecification,
    SimilarText,
}

impl Kind {
    fn signal(key: i64) -> Option<Self> {
        match key {
            1 => Some(Self::ExternalReference),
            2 => Some(Self::ErrorSignature),
            3 => Some(Self::SharedFile),
            4 => Some(Self::SharedCapability),
            _ => None,
        }
    }

    fn weight(self) -> u16 {
        match self {
            Self::RecordedResolution => 120,
            Self::ExternalReference => 100,
            Self::ErrorSignature => 70,
            Self::NormalizedTitle => 55,
            Self::SimilarText => 28,
            Self::SharedFile => 14,
            Self::SharedCapability => 12,
            Self::SharedSpecification => 10,
        }
    }
}

#[derive(Serialize)]
struct Reason {
    kind: Kind,
    weight: u16,
    shared: usize,
}

#[derive(Serialize)]
struct Match {
    id: String,
    title: String,
    path: String,
    status: String,
    score: u16,
    reasons: Vec<Reason>,
}

#[derive(Serialize)]
pub(super) struct Matches {
    version: u8,
    truncated: bool,
    matches: Vec<Match>,
}

#[derive(Default)]
struct Candidates {
    hits: BTreeMap<String, BTreeMap<Kind, usize>>,
    truncated: bool,
}

impl Candidates {
    fn hit(&mut self, id: &str, reason: Kind) {
        *self
            .hits
            .entry(id.to_owned())
            .or_default()
            .entry(reason)
            .or_default() += 1;
    }
}

fn bounded(value: &str) -> &str {
    let mut n = value.len().min(MAX_TEXT_BYTES);
    while !value.is_char_boundary(n) {
        n -= 1;
    }
    &value[..n]
}

fn tokens(text: &str) -> impl Iterator<Item = String> + '_ {
    bounded(text)
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|word| word.chars().count() >= 3)
        .map(|word| word.to_lowercase())
        .filter(|word| {
            !matches!(
                word.as_str(),
                "add"
                    | "bug"
                    | "docs"
                    | "fix"
                    | "issue"
                    | "task"
                    | "test"
                    | "ticket"
                    | "update"
                    | "and"
                    | "are"
                    | "but"
                    | "can"
                    | "change"
                    | "changes"
                    | "does"
                    | "for"
                    | "from"
                    | "has"
                    | "have"
                    | "into"
                    | "may"
                    | "new"
                    | "not"
                    | "review"
                    | "should"
                    | "that"
                    | "the"
                    | "their"
                    | "then"
                    | "this"
                    | "with"
                    | "work"
            )
        })
}

fn normalized_title(value: &str) -> Vec<String> {
    bounded(value)
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(|word| word.to_lowercase())
        .collect()
}

fn body(document: &Value) -> String {
    ["summary", "description", "body"]
        .into_iter()
        .filter_map(|key| document[key].as_str())
        .map(bounded)
        .collect::<Vec<_>>()
        .join(" ")
}

type Signal = (i64, String);

fn draft_signals(document: &Value) -> Vec<Signal> {
    if !matches!(
        ticket_fields::schema(document),
        ticket_fields::Schema::V1 | ticket_fields::Schema::Legacy
    ) {
        return vec![];
    }
    let mut signals = BTreeSet::new();
    let mut insert = |kind, value: &str| {
        let value = value.trim_matches(' ');
        if !value.is_empty() && value.len() <= 1024 && !value.contains('\0') {
            signals.insert((kind, value.to_owned()));
        }
    };
    for (kind, key) in [(1, "external_ref"), (2, "error_signature")] {
        if let Some(value) = document[key].as_str() {
            insert(kind, value);
        }
    }
    for reference in document["externalReferences"]
        .as_array()
        .into_iter()
        .flatten()
        .take(32)
    {
        if matches!(
            reference["relation"].as_str(),
            Some("trackedAs" | "references" | "cites")
        ) && let Some(target) = reference["target"].as_str()
        {
            insert(1, target);
        }
    }
    for (kind, field) in [
        (2, &document["error_signatures"]),
        (3, &document["files"]),
        (3, &document["affected"]["files"]),
        (3, &document["affected"]["paths"]),
        (4, &document["capabilities"]),
        (4, &document["affected"]["capabilities"]),
    ] {
        for value in field
            .as_array()
            .into_iter()
            .flatten()
            .take(32)
            .filter_map(Value::as_str)
        {
            insert(kind, value);
        }
    }
    signals.into_iter().take(MAX_KEYS + 1).collect()
}

const EXACT: &str = "
WITH wanted AS (SELECT value ->> '$[0]' AS kind, value ->> '$[1]' AS key FROM json_each(?1)),
     ranges AS (SELECT value ->> '$[0]' AS lower, value ->> '$[1]' AS upper FROM json_each(?2))
SELECT wanted.kind, wanted.key, (
    SELECT json_group_array(ticket_id) FROM (
        SELECT s.ticket_id FROM ticket_duplicate_signals s /* index */
        WHERE s.kind = wanted.kind AND s.value = wanted.key AND s.path >= ranges.lower
          AND s.path < ranges.upper AND s.ticket_id <> ?3 AND /* completion */
        ORDER BY s.path, s.ticket_id LIMIT ?4
    )
) AS candidates
FROM wanted CROSS JOIN ranges ORDER BY wanted.kind, wanted.key, ranges.lower";

const TEXT: &str = "
SELECT n.id FROM knowledge_search_fts
CROSS JOIN knowledge_search_documents d ON d.key = knowledge_search_fts.rowid
CROSS JOIN nodes n ON n.id = d.id AND n.path = d.path
WHERE knowledge_search_fts MATCH ?1 AND d.kind = 'ticket' AND d.id <> ?2
  AND (?3 = 1 OR n.task_open = 1)
ORDER BY knowledge_search_fts.rowid LIMIT ?4";

// A referenced specification must itself be readable. Use the edge indexes
// for both directions, and exclude unreadable candidates before the limit.
const SPEC: &str = "
SELECT n.id, count(*) AS shared FROM edges subject
JOIN nodes spec ON spec.id = subject.to_id AND substr(spec.path,1,6) = '/spec/'
JOIN edges other ON other.to_id = spec.id AND other.kind = 'references'
JOIN nodes n ON n.id = other.from_id AND substr(n.path,1,6) = '/task/'
WHERE subject.from_id = ?1 AND subject.kind = 'references' AND n.id <> ?1
  AND (?2 = 1 OR n.task_open = 1)
  AND EXISTS (SELECT 1 FROM json_each(?3) b WHERE substr(spec.path,1,length(b.value)) = b.value)
  AND EXISTS (SELECT 1 FROM json_each(?4) b WHERE substr(n.path,1,length(b.value)) = b.value)
GROUP BY n.id ORDER BY shared DESC, n.id LIMIT ?5";

const RESOLUTION: &str = "
WITH related AS (
    SELECT target_id AS id FROM task_resolution_events
    WHERE task_id = ?1 AND outcome IN ('duplicate','superseded')
    UNION
    SELECT task_id AS id FROM task_resolution_events
    WHERE target_id = ?1 AND outcome IN ('duplicate','superseded')
)
SELECT n.id FROM related JOIN nodes n ON n.id = related.id
WHERE substr(n.path,1,6) = '/task/' AND (?2 = 1 OR n.task_open = 1)
  AND EXISTS (SELECT 1 FROM json_each(?3) b WHERE substr(n.path,1,length(b.value)) = b.value)
ORDER BY n.path, n.id LIMIT ?4";

fn string<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}

impl Operation<'_> {
    pub(super) fn duplicate_tickets(&self) -> Result<Value, Failure> {
        let input: Query = self.parse()?;
        let result = self.rank_duplicate_tickets(input)?;
        Ok(json!(result))
    }

    pub(super) fn inspect_ticket_duplicates(&self, id: &str) -> Result<Value, Failure> {
        self.rank_duplicate_tickets(Query {
            ticket: Some(id.to_owned()),
            proposed: None,
            limit: Some(5),
            include_completed: false,
        })
        .map(|matches| json!(matches))
    }

    pub(super) fn check_proposed_duplicates(
        &self,
        node: &tixology::Node,
        document: &Value,
        preview: bool,
    ) -> Result<Option<Value>, Failure> {
        let result = match self.rank_duplicate_tickets(Query {
            ticket: None,
            proposed: Some(Proposed {
                title: node.title.clone(),
                document: document.clone(),
            }),
            limit: Some(5),
            include_completed: false,
        }) {
            Ok(result) => result,
            Err(failure) if failure.status == 403 => {
                // Write authority can be separate from task read authority.
                // An enforced rule requires a readable scan before submission.
                if !self.duplicate_submission_blocked_by_policy(node, document)? {
                    return Ok(None);
                }
                if preview {
                    return Ok(Some(json!({
                        "version":1,"matches":[],"truncated":false,
                        "blocked_by_policy":true,"unavailable":"task_read_scope_required",
                    })));
                }
                return Err(Failure::new(
                    409,
                    "signed duplicate policy requires task read scope",
                ));
            }
            Err(failure) => return Err(failure),
        };
        if result.matches.is_empty() && !result.truncated {
            return Ok(None);
        }
        let blocked = self.duplicate_submission_blocked_by_policy(node, document)?;
        let mut report = json!(result);
        if blocked {
            report["blocked_by_policy"] = json!(true);
            if !preview {
                let mut failure = Failure::new(
                    409,
                    "signed policy requires duplicate reconciliation before submission",
                );
                failure.body["duplicates"] = report;
                return Err(failure);
            }
        }
        Ok(Some(report))
    }

    pub(super) fn rank_duplicate_tickets(&self, query: Query) -> Result<Matches, Failure> {
        let limit = query.limit.unwrap_or(10);
        if !(1..=50).contains(&limit) {
            return Err(Failure::bad_request(
                "duplicate candidates limit must be between 1 and 50",
            ));
        }
        let branches = self.read_branches()?;
        let mut scopes = Vec::<&str>::new();
        for branch in &branches {
            if branch.starts_with("/task/") {
                scopes.push(branch);
            }
        }
        scopes.sort_unstable();
        let mut coverage = Vec::<&str>::new();
        for branch in scopes {
            if coverage
                .last()
                .is_none_or(|parent| !branch.starts_with(parent))
            {
                coverage.push(branch);
            }
        }

        let (source, title, text, mut signals) = match (query.ticket, query.proposed) {
            (Some(id), None) => {
                validate_id(&id)?;
                let node = self.load_node(&id)?;
                if !node.path.starts_with("/task/")
                    || !coverage.iter().any(|p| node.path.starts_with(p))
                {
                    return Err(not_found());
                }
                let document: Value =
                    serde_json::from_str(&node.document).map_err(|_| Failure::internal())?;
                let signals = self
                    .query(
                        "SELECT kind,value FROM ticket_duplicate_signals WHERE ticket_id = ?1
                     ORDER BY kind,value LIMIT ?2",
                        &[json!(id), json!(MAX_KEYS + 1)],
                    )?
                    .iter()
                    .map(|row| {
                        Ok((
                            row["kind"].as_i64().ok_or_else(Failure::internal)?,
                            string(row, "value")?.to_owned(),
                        ))
                    })
                    .collect::<Result<Vec<_>, Failure>>()?;
                (id, node.title, body(&document), signals)
            }
            (None, Some(proposed)) => {
                if coverage.is_empty() {
                    return Err(Failure::forbidden());
                }
                if proposed.title.trim().is_empty()
                    || proposed.title.len() > 512
                    || proposed.title.contains('\0')
                {
                    return Err(Failure::bad_request(
                        "proposed ticket title requires 1 to 512 bytes and no NUL",
                    ));
                }
                (
                    String::new(),
                    proposed.title,
                    body(&proposed.document),
                    draft_signals(&proposed.document),
                )
            }
            _ => return Err(Failure::bad_request("supply one ticket or proposed ticket")),
        };

        let mut candidates = Candidates {
            truncated: coverage.len() > MAX_SCOPES || signals.len() > MAX_KEYS,
            ..Default::default()
        };
        coverage.truncate(MAX_SCOPES);
        signals.truncate(MAX_KEYS);
        self.duplicate_exact(
            &source,
            &signals,
            &coverage,
            query.include_completed,
            &mut candidates,
        )?;
        let scope = coverage
            .iter()
            .map(|branch| hex_path(branch))
            .collect::<Vec<_>>()
            .join(" OR ");
        let title_terms: BTreeSet<_> = tokens(&title).take(8).collect();
        let keywords: BTreeSet<_> = tokens(&title).chain(tokens(&text)).take(24).collect();
        // A narrow title lane preserves recall for matching titles when a
        // broader description query also finds many common words.
        for (words, columns, operator) in [
            (&title_terms, "title", " AND "),
            (&keywords, "{title body}", " OR "),
        ] {
            if words.len() < 2 {
                continue;
            }
            let terms = words
                .iter()
                .map(|word| format!("\"{word}\""))
                .collect::<Vec<_>>()
                .join(operator);
            let rows = self.query(
                TEXT,
                &[
                    json!(format!("{columns} : ({terms}) AND scope : ({scope})")),
                    json!(source),
                    json!(u8::from(query.include_completed)),
                    json!(TEXT_CANDIDATES + 1),
                ],
            )?;
            candidates.truncated |= rows.len() > TEXT_CANDIDATES;
            for row in rows.iter().take(TEXT_CANDIDATES) {
                candidates
                    .hits
                    .entry(string(row, "id")?.into())
                    .or_default();
            }
        }

        if !source.is_empty() {
            let readable = json!(coverage).to_string();
            let mut phase = self.query(
                SPEC,
                &[
                    json!(source),
                    json!(u8::from(query.include_completed)),
                    json!(json!(branches).to_string()),
                    json!(readable),
                    json!(PER_KEY + 1),
                ],
            )?;
            candidates.truncated |= phase.len() > PER_KEY;
            phase.truncate(PER_KEY);
            for row in phase {
                let count = row["shared"].as_u64().ok_or_else(Failure::internal)? as usize;
                candidates
                    .hits
                    .entry(string(&row, "id")?.into())
                    .or_default()
                    .insert(Kind::SharedSpecification, count);
            }
            let rows = self.query(
                RESOLUTION,
                &[
                    json!(source),
                    json!(u8::from(query.include_completed)),
                    json!(readable),
                    json!(PER_KEY + 1),
                ],
            )?;
            candidates.truncated |= rows.len() > PER_KEY;
            for row in rows.iter().take(PER_KEY) {
                candidates.hit(string(row, "id")?, Kind::RecordedResolution);
            }
        }
        self.finish_duplicate_ranking(candidates, &title, &text, limit)
    }

    fn duplicate_exact(
        &self,
        source: &str,
        signals: &[Signal],
        coverage: &[&str],
        include_completed: bool,
        candidates: &mut Candidates,
    ) -> Result<(), Failure> {
        if signals.is_empty() {
            return Ok(());
        }
        let ranges: Vec<_> = coverage
            .iter()
            .map(|path| [path.to_string(), format!("{}0", path.trim_end_matches('/'))])
            .collect();
        let sql = EXACT
            .replace(
                "/* index */",
                if include_completed {
                    "INDEXED BY ticket_duplicate_signal_paths"
                } else {
                    "INDEXED BY ticket_duplicate_open_signal_paths"
                },
            )
            .replace(
                "/* completion */",
                if include_completed {
                    "1"
                } else {
                    "s.task_open = 1"
                },
            );
        let rows = self.query(
            &sql,
            &[
                json!(json!(signals).to_string()),
                json!(json!(ranges).to_string()),
                json!(source),
                json!(PER_KEY + 1),
            ],
        )?;
        let mut counts = BTreeMap::new();
        for row in rows {
            let key = row["kind"].as_i64().ok_or_else(Failure::internal)?;
            let kind = Kind::signal(key).ok_or_else(Failure::internal)?;
            let value = string(&row, "key")?;
            let ids: Vec<String> = serde_json::from_str(string(&row, "candidates")?)
                .map_err(|_| Failure::internal())?;
            let seen = counts.entry((key, value.to_owned())).or_insert(0);
            for id in ids {
                if *seen == PER_KEY {
                    candidates.truncated = true;
                    break;
                }
                candidates.hit(&id, kind);
                *seen += 1;
            }
        }
        Ok(())
    }

    fn finish_duplicate_ranking(
        &self,
        candidates: Candidates,
        title: &str,
        text: &str,
        limit: usize,
    ) -> Result<Matches, Failure> {
        let mut ranked: Vec<_> = candidates.hits.into_iter().collect();
        ranked.sort_unstable_by(|(a, a_hits), (b, b_hits)| {
            (std::cmp::Reverse(score(a_hits)), a).cmp(&(std::cmp::Reverse(score(b_hits)), b))
        });
        let mut truncated = candidates.truncated || ranked.len() > MAX_CANDIDATES;
        ranked.truncate(MAX_CANDIDATES);
        let mut hits: BTreeMap<_, _> = ranked.into_iter().collect();
        let ids = json!(hits.keys().collect::<Vec<_>>()).to_string();
        let rows = self.query(
            "SELECT n.id,n.title,n.path,substr(d.body,1,4096) AS body,
                    CASE WHEN state.completed_at IS NOT NULL THEN 'completed'
                         WHEN n.task_open = 0 THEN 'resolved' ELSE 'unfinished' END AS status
             FROM json_each(?1) ids CROSS JOIN nodes n ON n.id = ids.value
             LEFT JOIN knowledge_search_documents d ON d.kind = 'ticket' AND d.id = n.id AND d.path = n.path
             LEFT JOIN task_state state ON state.task_id = n.id",
            &[json!(ids)],
        )?;
        let source_text: BTreeSet<_> = tokens(text).collect();
        let title_signal = tokens(title).collect::<BTreeSet<_>>().len() >= 2;
        let title = normalized_title(title);
        let mut matches = Vec::new();
        for row in rows {
            let id = string(&row, "id")?;
            let Some(mut reasons) = hits.remove(id) else {
                return Err(Failure::internal());
            };
            let candidate_title = string(&row, "title")?;
            if title_signal && title == normalized_title(candidate_title) {
                reasons.insert(Kind::NormalizedTitle, title.len());
            }
            let candidate_text: BTreeSet<_> =
                tokens(row["body"].as_str().unwrap_or_default()).collect();
            let shared = source_text.intersection(&candidate_text).count();
            if shared >= 4 && shared * 2 >= source_text.len() + candidate_text.len() - shared {
                reasons.insert(Kind::SimilarText, shared);
            }
            let score = score(&reasons);
            if score < 25 {
                continue;
            }
            matches.push(Match {
                id: id.into(),
                title: candidate_title.into(),
                path: string(&row, "path")?.into(),
                status: string(&row, "status")?.into(),
                score,
                reasons: reasons
                    .into_iter()
                    .map(|(kind, shared)| Reason {
                        kind,
                        shared,
                        weight: kind.weight(),
                    })
                    .collect(),
            });
        }
        matches.sort_unstable_by(|a, b| {
            (std::cmp::Reverse(a.score), &a.path, &a.id).cmp(&(
                std::cmp::Reverse(b.score),
                &b.path,
                &b.id,
            ))
        });
        truncated |= matches.len() > limit;
        matches.truncate(limit);
        Ok(Matches {
            version: 1,
            truncated,
            matches,
        })
    }
}

fn score(reasons: &BTreeMap<Kind, usize>) -> u16 {
    reasons.keys().map(|kind| kind.weight()).sum()
}
