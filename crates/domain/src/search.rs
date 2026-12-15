use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Failure, Operation};

pub(crate) mod previous_work;
pub(crate) mod unified;
use unified::UnifiedScope;

const DEFAULT_LIMIT: u16 = 20;
const MAX_LIMIT: u16 = 100;
const MAX_QUERY_BYTES: usize = 512;

// Weight fields by their relevance to a hit. Corpus statistics such as IDF
// would let inaccessible documents change the result seen by the caller.
// Check the indexed path before returning a match in case a database restore
// reassigned the implicit rowids.
const SEARCH: &str = "
SELECT n.id, n.path, n.title, n.version,
       CASE substr(n.path, 1, 6) WHEN '/spec/' THEN 'spec' ELSE 'history' END AS tree,
       4 * (highlight(node_fts, 0, '[', ']') != node_fts.title) +
       2 * (highlight(node_fts, 1, '[', ']') != node_fts.summary) +
           (highlight(node_fts, 2, '[', ']') != node_fts.aliases) AS score
FROM node_fts
CROSS JOIN nodes n ON n.rowid = node_fts.rowid
WHERE node_fts MATCH ?1 AND n.path = node_fts.path
ORDER BY score DESC, n.path
LIMIT ?2";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    query: Option<String>,
    selector: Option<previous_work::Selector>,
    depth: Option<u8>,
    limit: Option<u16>,
    #[serde(default)]
    include_history: bool,
    mode: Option<SearchMode>,
    offset: Option<u32>,
    scope: Option<UnifiedScope>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SearchMode {
    Unified,
    PreviousWork,
}

impl Operation<'_> {
    pub(super) fn search(&self) -> Result<Value, Failure> {
        let input: Search = self.parse()?;
        let limit = input.limit.unwrap_or(DEFAULT_LIMIT);
        if matches!(input.mode, Some(SearchMode::PreviousWork)) {
            if input.query.is_some()
                || input.scope.is_some()
                || input.offset.is_some()
                || input.include_history
            {
                return Err(Failure::bad_request("invalid previous work query fields"));
            }
            let selector = input
                .selector
                .ok_or_else(|| Failure::bad_request("previous work requires a selector"))?;
            return self
                .previous_work(selector, input.depth, limit)
                .map(|result| json!(result));
        }
        if input.selector.is_some() || input.depth.is_some() {
            return Err(Failure::bad_request(
                "selector and depth require previous work search",
            ));
        }
        let query = input
            .query
            .ok_or_else(|| Failure::bad_request("search requires a query"))?;
        if matches!(input.mode, Some(SearchMode::Unified)) {
            return self
                .unified_search(
                    &query,
                    limit,
                    input.offset.unwrap_or_default(),
                    input.scope.unwrap_or_default(),
                )
                .map(|page| json!(page));
        }
        validate_limit(limit)?;
        let terms = prefix_terms(&query)?;
        if input.scope.is_some() || input.offset.is_some() {
            return Err(Failure::bad_request(
                "scope and offset require unified search",
            ));
        }

        let mut branches = self.read_branches()?;
        branches.retain(|branch| {
            branch.starts_with("/spec/")
                || (input.include_history && branch.starts_with("/history/"))
        });
        branches.sort_unstable();
        let mut scopes = Vec::<String>::new();
        for branch in branches {
            if scopes.last().is_none_or(|scope| !branch.starts_with(scope)) {
                scopes.push(branch);
            }
        }
        if scopes.is_empty() {
            return Ok(json!([]));
        }
        let scope_terms = scopes
            .iter()
            .map(|scope| hex_path(scope))
            .collect::<Vec<_>>()
            .join(" OR ");
        let query = format!("{{title summary aliases}} : ({terms}) AND scope : ({scope_terms})");
        self.query(SEARCH, &[json!(query), json!(limit)])
            .map(Value::Array)
    }

    pub(super) fn rebuild_search(&self) -> Result<Value, Failure> {
        crate::deployment::require_legacy_authority(self.db)?;
        if self.req.principal != self.req.operator {
            return Err(Failure::forbidden());
        }
        self.parse_empty()?;
        self.query("DELETE FROM node_fts", &[])?;
        self.query(
            "INSERT INTO node_fts(rowid, title, summary, aliases, scope, path)
             SELECT rowid, title, summary, aliases, scope, path FROM node_search_source",
            &[],
        )?;
        self.rebuild_unified_search()?;
        Ok(json!({"rebuilt": true}))
    }
}

fn validate_limit(limit: u16) -> Result<(), Failure> {
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(Failure::bad_request(format!(
            "search limit must be between 1 and {MAX_LIMIT}"
        )));
    }
    Ok(())
}

fn prefix_terms(query: &str) -> Result<String, Failure> {
    if query.len() > MAX_QUERY_BYTES || query.contains('\0') {
        return Err(Failure::bad_request(format!(
            "search query must be at most {MAX_QUERY_BYTES} bytes and contain no NUL characters"
        )));
    }
    let terms = query
        .split_whitespace()
        .filter(|word| word.chars().any(char::is_alphanumeric))
        .map(|word| format!("\"{}\"*", word.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" AND ");
    if terms.is_empty() {
        return Err(Failure::bad_request(
            "search query requires a letter or digit",
        ));
    }
    Ok(terms)
}

fn hex_path(path: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut hex = String::with_capacity(path.len() * 2);
    for byte in path.bytes() {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    hex
}
