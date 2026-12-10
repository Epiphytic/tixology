use super::*;

const MAX_RESULTS: usize = 256;
const MAX_RESULT_BYTES: usize = 128 * 1024;
const DEFAULT_CITATIONS: &[&str] = &[
    "http://www.w3.org/ns/prov#wasDerivedFrom",
    "urn:tixology:repo:evidence",
];

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Selection {
    Find {
        query: String,
    },
    Follow {
        iri: String,
        predicate: Option<String>,
        direction: Direction,
    },
    Explain {
        subject: String,
        predicate: String,
        object: String,
        #[serde(default)]
        citation_predicates: Vec<String>,
    },
}

#[derive(Deserialize)]
struct RetrievalPage {
    page_size: usize,
    cursor: Option<String>,
}

fn invalid() -> Failure {
    Failure::bad_request("invalid RDF retrieval query")
}

fn iri(value: &str) -> Result<String, Failure> {
    if value.len() > MAX_QUERY_IRI_BYTES {
        return Err(invalid());
    }
    NamedNodeRef::new(value)
        .map(|node| node.to_string())
        .map_err(|_| invalid())
}

fn object_term(value: &str) -> Result<String, Failure> {
    if value.len() > MAX_QUERY_IRI_BYTES {
        return Err(invalid());
    }
    let object = value.parse::<Term>().map_err(|_| invalid())?;
    if matches!(object, Term::BlankNode(_)) {
        return Err(invalid());
    }
    // Match the persisted assertion term. The v1 transfer codec can use a
    // different, equivalent escape sequence for the same literal.
    Ok(object.to_string())
}

const EXACT_SUBJECT: &str = "a.subject=?3";
const EXACT_OBJECT: &str = "a.object=?3";
const EXACT_ASSERTION: &str = "a.subject=?3 AND a.predicate=?4 AND a.object=?5";
const FILTER_PREDICATE: &str = "AND (?4 IS NULL OR a.predicate=?4)";
// Locate the final quote after masking escaped slashes and quotes. SQLite can
// decode the isolated RDF lexical string as JSON, including escaped controls.
const FIND_TEXT: &str = r#"
    substr(a.subject,1,1)='<'
    AND CASE WHEN substr(a.object,1,1)='"' THEN
        instr(lower(json_extract(substr(a.object,1,
            1+instr(replace(replace(substr(a.object,2),'\\','  '),'\"','  '),'"')), '$')),
            lower(?3))>0
        ELSE 0 END
"#;

impl Selection {
    /// Build SELECT arms with numbered bindings. Only static SQL fragments
    /// enter the statement text.
    fn select(&mut self) -> Result<(String, [Value; 4]), Failure> {
        match self {
            Self::Find { query } => {
                if query.trim().is_empty() || query.len() > MAX_QUERY_IRI_BYTES {
                    return Err(invalid());
                }
                let select = |entity, condition| assertions(0, entity, "''", "''", condition);
                let (arms, term) = match iri(query) {
                    Ok(term) => (
                        format!(
                            "{} UNION {}",
                            select("a.subject", EXACT_SUBJECT),
                            select("a.object", EXACT_OBJECT),
                        ),
                        term,
                    ),
                    Err(_) => (
                        select("a.subject", FIND_TEXT).replacen("SELECT", "SELECT DISTINCT", 1),
                        query.clone(),
                    ),
                };
                Ok((arms, [json!(term), Value::Null, Value::Null, json!("[]")]))
            }
            Self::Follow {
                iri: root,
                predicate,
                direction,
            } => {
                let condition = match direction {
                    Direction::Outgoing => EXACT_SUBJECT,
                    Direction::Incoming => EXACT_OBJECT,
                    Direction::Both => return Err(invalid()),
                };
                let arms = assertions(
                    0,
                    "a.subject",
                    "a.predicate",
                    "a.object",
                    &format!("{condition} {FILTER_PREDICATE}"),
                );
                if let Some(predicate) = predicate.as_deref() {
                    iri(predicate)?;
                }
                Ok((
                    arms,
                    [
                        json!(iri(root)?),
                        json!(predicate),
                        Value::Null,
                        json!("[]"),
                    ],
                ))
            }
            Self::Explain {
                subject,
                predicate,
                object,
                citation_predicates,
            } => {
                if citation_predicates.len() > MAX_PREDICATES {
                    return Err(invalid());
                }
                if citation_predicates.is_empty() {
                    citation_predicates
                        .extend(DEFAULT_CITATIONS.iter().map(|iri| (*iri).to_owned()));
                }
                for predicate in citation_predicates.iter() {
                    iri(predicate)?;
                }
                citation_predicates.sort_unstable();
                citation_predicates.dedup();
                let assertion =
                    assertions(0, "a.subject", "a.predicate", "a.object", EXACT_ASSERTION);
                let citation = assertions(
                    1,
                    "a.subject",
                    "a.predicate",
                    "a.object",
                    "a.subject=?3 AND a.predicate IN (SELECT value FROM json_each(?6))
                     AND (a.predicate!=?4 OR a.object!=?5)
                     AND EXISTS (SELECT 1 FROM exact WHERE exact.revision=a.revision)",
                );
                Ok((
                    format!("{assertion} UNION ALL {citation}"),
                    [
                        json!(iri(subject)?),
                        json!(predicate_value(predicate)?),
                        json!(object_term(object)?),
                        json!(json!(citation_predicates).to_string()),
                    ],
                ))
            }
        }
    }
}

fn predicate_value(value: &str) -> Result<&str, Failure> {
    iri(value)?;
    Ok(value)
}

fn named_iri(term: &Value) -> Option<&str> {
    term.as_str()?.strip_prefix('<')?.strip_suffix('>')
}

fn assertions(kind: usize, subject: &str, predicate: &str, object: &str, filter: &str) -> String {
    format!(
        "SELECT {kind} AS kind, r.destination, r.source, r.version,
                {subject} AS subject, {predicate} AS predicate, {object} AS object
         FROM visible_partitions AS visible
         CROSS JOIN rdf_index_revisions AS r ON r.id=visible.revision
         CROSS JOIN rdf_assertions AS a ON a.revision=visible.revision
             AND a.neighborhood_partition=visible.id
         WHERE {filter}"
    )
}

impl Operation<'_> {
    pub(crate) fn rdf_retrieval(&self, action: &str) -> Result<Value, Failure> {
        let mut body: Value = self.parse()?;
        let page: RetrievalPage = serde_json::from_value(body.clone()).map_err(|_| invalid())?;
        if !(1..=MAX_PAGE_SIZE).contains(&page.page_size) {
            return Err(invalid());
        }
        let fields = body.as_object_mut().ok_or_else(invalid)?;
        fields.remove("page_size");
        fields.remove("cursor");
        if fields.insert("operation".into(), json!(action)).is_some() {
            return Err(invalid());
        }
        let mut selection: Selection = serde_json::from_value(body).map_err(|_| invalid())?;
        let (arms, bindings) = selection.select()?;
        let target_field = match &selection {
            Selection::Follow {
                direction: Direction::Incoming,
                ..
            } => "subject",
            _ => "object",
        };
        let query_key = stable_key(&("rdf-retrieval-v1", selection, page.page_size))?;
        let scope_key = self.neighborhood_scope_key()?;
        let current = read_ranges(self.read_branches()?)?;
        let session = page
            .cursor
            .as_ref()
            .map(|token| self.load_neighborhood_cursor(token, &scope_key, &query_key))
            .transpose()?;
        let (sources, ranges, complete, start) = if let Some(session) = &session {
            let initial: ReadRanges =
                serde_json::from_str(&session.initial_ranges).map_err(|_| Failure::internal())?;
            let ranges = range_intersection(&initial, &current);
            let sources =
                self.retained_neighborhood_sources(&session.source_revisions, &ranges, false)?;
            (
                sources,
                ranges,
                session.coverage_complete == 1,
                session.position,
            )
        } else {
            let (sources, complete) = self.active_neighborhood_sources(&current, false)?;
            (sources, current, complete, 0)
        };

        let (mut items, truncated) =
            self.retrieval_items(&arms, bindings, &sources, &ranges, target_field)?;
        for item in &mut items {
            let fields = item.as_object_mut().ok_or_else(Failure::internal)?;
            if action == "find" {
                let term = fields.remove("subject").ok_or_else(Failure::internal)?;
                let name = named_iri(&term).ok_or_else(Failure::internal)?;
                fields.insert("iri".into(), json!(name));
                for key in ["kind", "predicate", "object"] {
                    fields.remove(key);
                }
            } else {
                let kind = if fields["kind"] == 0 {
                    "assertion"
                } else {
                    "citation"
                };
                let target = json!(named_iri(&fields[target_field]));
                fields.insert("kind".into(), json!(kind));
                fields.insert("target".into(), target);
            }
        }
        let checksum = stable_key(&(&items, truncated))?;
        if session
            .as_ref()
            .is_some_and(|session| session.result_sha256 != checksum || start >= items.len())
        {
            return Err(traversal_restart());
        }
        let next = start + page.page_size;
        let cursor = if next < items.len() {
            let id = match session {
                Some(session) => session.id,
                None => self.save_neighborhood_session(
                    &sources,
                    &ranges,
                    (&scope_key, &query_key),
                    &checksum,
                    complete,
                    self.req.now.saturating_add(300),
                )?,
            };
            Some(self.neighborhood_cursor(&id, next)?)
        } else {
            None
        };
        let page: Vec<_> = items.into_iter().skip(start).take(page.page_size).collect();
        Ok(json!({"items":page,"cursor":cursor,"truncated":truncated,"complete":complete}))
    }

    fn retrieval_items(
        &self,
        arms: &str,
        [root, predicate, object, citation_predicates]: [Value; 4],
        sources: &[String],
        ranges: &ReadRanges,
        target_field: &str,
    ) -> Result<(Vec<Value>, bool), Failure> {
        let sort = "kind,destination,source,version,subject,predicate,object";
        // Filter scope before ordering and taking either visible result limit.
        // Only send a size sentinel if the next row exceeds the byte budget.
        let sql = format!(
            "WITH visible_partitions AS MATERIALIZED (
                SELECT p.id,p.revision
                FROM json_each(?1) AS selected
                CROSS JOIN rdf_neighborhood_partitions AS p ON p.revision=selected.value
                WHERE p.required_count=(
                    SELECT count(*) FROM rdf_neighborhood_requirements AS required
                    CROSS JOIN nodes AS node ON node.id=required.node_id
                    WHERE required.partition=p.id AND EXISTS (
                        SELECT 1 FROM json_each(?2) AS branch
                        WHERE node.path>=branch.value->>0 AND node.path<branch.value->>1
                    )
                )
             ), exact AS (
                SELECT a.revision
                FROM visible_partitions AS visible
                CROSS JOIN rdf_assertions AS a ON a.revision=visible.revision
                    AND a.neighborhood_partition=visible.id
                WHERE {EXACT_ASSERTION}
             ), candidates AS (
                SELECT kind,destination,source,version,subject,predicate,object
                FROM ({arms})
                JOIN import_graphs USING(destination,source,version)
                ORDER BY {sort} LIMIT ?7
             ), sized AS (
                SELECT kind,destination,source,version,subject,predicate,object,
                  row_number() OVER ordered AS row_number,
                  sum(length(CAST(destination AS BLOB))+length(CAST(source AS BLOB))+
                      length(CAST(subject AS BLOB))+length(CAST(predicate AS BLOB))+
                      length(CAST(object AS BLOB))+
                      CASE WHEN substr({target_field},1,1)='<'
                      THEN length(CAST({target_field} AS BLOB))-2 ELSE 0 END + 128
                  ) OVER ordered AS bytes
                FROM candidates
                WINDOW ordered AS (ORDER BY {sort} ROWS UNBOUNDED PRECEDING)
             )
             SELECT kind,destination,source,version,
                 CASE WHEN bytes<=?8 THEN subject END AS subject,
                 CASE WHEN bytes<=?8 THEN predicate END AS predicate,
                 CASE WHEN bytes<=?8 THEN object END AS object
             FROM sized ORDER BY row_number"
        );
        let mut rows = self.query(
            &sql,
            &[
                json!(json!(sources).to_string()),
                json!(json!(ranges).to_string()),
                root,
                predicate,
                object,
                citation_predicates,
                json!(MAX_RESULTS + 1),
                json!(MAX_RESULT_BYTES),
            ],
        )?;
        let keep = rows
            .iter()
            .take(MAX_RESULTS)
            .take_while(|row| row["subject"].is_string())
            .count();
        let truncated = keep < rows.len();
        rows.truncate(keep);
        Ok((rows, truncated))
    }
}
