pub(crate) mod knowledge;
mod retrieval;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use oxrdf::{NamedNodeRef, Term};
use oxttl::NTriplesParser;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation, PoolEvidence,
    authority::READ,
    forest::{not_found, tree},
};

use super::{rdf_backfill::Stall, rdf_index::IndexBudget, validate_binding};

const MAX_DEPTH: usize = 2;
const MAX_ENTITIES: usize = 256;
const MAX_ASSERTIONS: usize = 4_096;
const MAX_ASSERTION_BYTES: usize = 512 * 1024;
const MAX_PREDICATES: usize = 16;
const MAX_PAGE_SIZE: usize = 64;
const MAX_QUERY_IRI_BYTES: usize = 4_096;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Outgoing,
    Incoming,
    Both,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Query {
    root: String,
    predicates: Vec<String>,
    direction: Direction,
    depth: usize,
    page_size: usize,
}

impl Query {
    fn parse(body: Value) -> Result<Self, Failure> {
        let invalid = || Failure::bad_request("invalid RDF neighborhood query");
        let mut query: Self = serde_json::from_value(body).map_err(|_| invalid())?;
        if query.depth > MAX_DEPTH
            || !(1..=MAX_PAGE_SIZE).contains(&query.page_size)
            || query.predicates.len() > MAX_PREDICATES
            || (query.depth != 0 && query.predicates.is_empty())
            || std::iter::once(&query.root)
                .chain(&query.predicates)
                .any(|iri| {
                    iri.len() > MAX_QUERY_IRI_BYTES || NamedNodeRef::new(iri.as_str()).is_err()
                })
        {
            return Err(invalid());
        }
        query.predicates.sort_unstable();
        query.predicates.dedup();
        Ok(query)
    }
}

/// Convert the authoritative grant prefixes into disjoint SQLite BINARY
/// ranges. Every forest branch has a terminal slash (ASCII 0x2f).
fn read_ranges(mut branches: Vec<String>) -> Result<Vec<[String; 2]>, Failure> {
    const MAX_SCOPES: usize = 256;
    branches.sort_unstable();
    let mut ranges: Vec<[String; 2]> = Vec::new();
    for lower in branches {
        let prefix = lower.strip_suffix('/').ok_or_else(Failure::internal)?;
        if ranges
            .last()
            .is_some_and(|range| lower.starts_with(&range[0]))
        {
            continue;
        }
        if ranges.len() == MAX_SCOPES {
            return Err(Failure::new(
                429,
                "RDF neighborhood read scope exceeds its limit",
            ));
        }
        let upper = format!("{prefix}0");
        ranges.push([lower, upper]);
    }
    Ok(ranges)
}

/// Results contain only statements readable under the current scope.
/// Neighbors are local RDF entities reached by those statements through the
/// requested direction and predicates. Literal and external references remain
/// statements. Pass no neighbors when the walk cannot expand the layer.
struct Adjacent {
    neighbors: Vec<String>,
    assertions: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct Entity {
    key: String,
    depth: usize,
    assertions: Vec<String>,
}

/// The first lookup must return the same not-found failure for hidden, unknown
/// or empty roots. Later lookups may return an empty adjacency.
fn walk(
    root: String,
    depth: usize,
    mut lookup: impl FnMut(&str, bool) -> Result<Adjacent, Failure>,
) -> Result<Vec<Entity>, Failure> {
    if depth > MAX_DEPTH {
        return Err(Failure::bad_request("RDF neighborhood depth exceeds 2"));
    }
    let limit = || Failure::new(429, "visible RDF neighborhood exceeds its work limit");
    let mut seen = BTreeSet::from([root.clone()]);
    let mut frontier = BTreeSet::from([(false, root)]);
    let mut result = Vec::new();
    let mut assertions_seen = 0;
    let mut bytes_seen = 0;
    for layer in 0..=depth {
        if frontier.is_empty() {
            break;
        }
        let mut next = BTreeSet::new();
        for (_, key) in frontier {
            let Adjacent {
                neighbors,
                mut assertions,
            } = lookup(&key, layer < depth)?;
            assertions.sort_unstable();
            assertions.dedup();
            assertions_seen += assertions.len();
            bytes_seen += assertions.iter().map(String::len).sum::<usize>();
            if assertions_seen > MAX_ASSERTIONS || bytes_seen > MAX_ASSERTION_BYTES {
                return Err(limit());
            }
            if layer < depth {
                for neighbor in neighbors {
                    if seen.insert(neighbor.clone()) {
                        if seen.len() > MAX_ENTITIES {
                            return Err(limit());
                        }
                        next.insert((neighbor.starts_with("_:"), neighbor));
                    }
                }
            }
            result.push(Entity {
                key,
                depth: layer,
                assertions,
            });
        }
        frontier = next;
    }
    Ok(result)
}

/// Hash canonical N-Triples lines without trailing LF, each framed as one
/// field. This orders complete encoded lines, including their delimiters.
fn digest(entities: &[Entity]) -> String {
    fn length(hash: &mut Sha256, value: usize) {
        let wire = u32::try_from(value).expect("bounded RDF neighborhood field");
        hash.update(wire.to_be_bytes());
    }

    fn field(hash: &mut Sha256, value: &str) {
        length(hash, value.len());
        hash.update(value.as_bytes());
    }

    let mut hash = Sha256::new();
    hash.update(b"tix-rdf-neighborhood-v1\n");
    length(&mut hash, entities.len());
    for entity in entities {
        length(&mut hash, entity.depth);
        field(&mut hash, &entity.key);
        length(&mut hash, entity.assertions.len());
        for assertion in &entity.assertions {
            field(&mut hash, assertion);
        }
    }
    format!("{:x}", hash.finalize())
}

const MAX_SOURCE_BINDINGS: usize = 256;
const PARTITION_PAGE: usize = 32;
const MAX_ENTITY_PARTITIONS: usize = 256;
const STATEMENT_BATCH: usize = 24;

enum SourceSelection {
    Indexed {
        revisions: Vec<String>,
        complete: bool,
    },
    IndexUnavailable,
    SourceLimit,
}

#[derive(Deserialize)]
struct SourceRevision {
    id: Option<String>,
    ready: Option<i64>,
    adjacency_ready: Option<i64>,
}

#[derive(Deserialize)]
struct StoredStatement {
    subject: String,
    predicate: String,
    object: String,
}

type Partition = (usize, i64);

struct Neighborhood<'operation, 'db> {
    operation: &'operation Operation<'db>,
    query: &'operation Query,
    sources: &'operation [String],
    ranges: Value,
    neighbor_presence: BTreeMap<String, bool>,
}

type ReadRanges = Vec<[String; 2]>;

struct TraversalRequest {
    query: Query,
    cursor: Option<String>,
    hash_only: bool,
    expected: Option<String>,
}

impl TraversalRequest {
    fn parse(mut body: Value) -> Result<Self, Failure> {
        let invalid = || Failure::bad_request("invalid RDF neighborhood query");
        let fields = body.as_object_mut().ok_or_else(invalid)?;
        let field = |value: Value| serde_json::from_value::<String>(value).map_err(|_| invalid());
        let cursor = fields.remove("cursor").map(field).transpose()?;
        let hash_only = fields
            .remove("hash_only")
            .map_or(Ok(false), |value| value.as_bool().ok_or_else(invalid))?;
        let expected = fields.remove("expected_sha256").map(field).transpose()?;
        if (hash_only && cursor.is_some())
            || (!hash_only && expected.is_some())
            || expected
                .as_deref()
                .is_some_and(|digest| !valid_sha256(digest))
        {
            return Err(invalid());
        }
        let query = Query::parse(body)?;
        Ok(Self {
            query,
            cursor,
            hash_only,
            expected,
        })
    }
}

#[derive(Deserialize)]
struct TraversalSession {
    id: String,
    source_revisions: String,
    initial_ranges: String,
    result_sha256: String,
    coverage_complete: i64,
    position: usize,
}

fn unavailable_index() -> Failure {
    Failure::new(
        503,
        "RDF neighborhood index unavailable; qualify pending sources",
    )
}

fn traversal_restart() -> Failure {
    Failure::new(
        409,
        "RDF neighborhood snapshot unavailable; restart the query",
    )
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn range_intersection(left: &ReadRanges, right: &ReadRanges) -> ReadRanges {
    let (mut left_index, mut right_index) = (0, 0);
    let mut result = Vec::new();
    while let (Some([left_start, left_end]), Some([right_start, right_end])) =
        (left.get(left_index), right.get(right_index))
    {
        let start = left_start.max(right_start);
        let end = left_end.min(right_end);
        if start < end {
            result.push([start.clone(), end.clone()]);
        }
        match left_end.cmp(right_end) {
            std::cmp::Ordering::Less => left_index += 1,
            std::cmp::Ordering::Greater => right_index += 1,
            std::cmp::Ordering::Equal => {
                left_index += 1;
                right_index += 1;
            }
        }
    }
    result
}

fn stable_key(value: &impl Serialize) -> Result<String, Failure> {
    let encoded = serde_json::to_vec(value).map_err(|_| Failure::internal())?;
    Ok(format!("{:x}", Sha256::digest(encoded)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackfillRequest {
    task: Option<String>,
    destination: String,
    source: String,
    version: i64,
}

impl Operation<'_> {
    pub(crate) fn backfill_rdf_neighborhood(&self) -> Result<Value, Failure> {
        let BackfillRequest {
            task,
            destination,
            source,
            version,
        } = self.parse()?;
        validate_binding(&destination, &source)?;
        if !(1..=9_007_199_254_740_991).contains(&version) {
            return Err(Failure::bad_request("invalid RDF neighborhood revision"));
        }
        if !self.permitted(tree(&destination), &destination, READ)? {
            return Err(not_found());
        }
        let mut budget = IndexBudget::Normal;
        if let Some(task) = task {
            self.owned_context_lease(&task)?;
            // Match the claim intake filter in active_neighborhood_sources.
            if destination == "/spec/"
                || ["/spec/project/", "/spec/repository/", "/spec/rules/"]
                    .iter()
                    .any(|prefix| destination.starts_with(prefix))
            {
                budget = IndexBudget::ClaimIntake;
            }
        }
        let binding = [json!(destination), json!(source), json!(version)];
        let head = self
            .query(
                "SELECT version FROM import_graphs WHERE destination=?1 AND source=?2",
                &binding[..2],
            )?
            .pop()
            .ok_or_else(not_found)?;
        if head["version"] != version {
            return Err(Failure::new(409, "RDF neighborhood source version changed"));
        }
        let status = |operation: &Self| {
            operation
                .query(
                    "SELECT id,ready,adjacency_ready,adjacency_blocked FROM rdf_index_revisions
                 WHERE destination=?1 AND source=?2 AND version=?3 AND retired=0",
                    &binding,
                )
                .map(|mut rows| rows.pop())
        };
        let mut stall = None;
        let revision = status(self)?;
        if let Some(revision) = revision.filter(|row| row["ready"] == 1) {
            if revision["adjacency_ready"] == 0 && revision["adjacency_blocked"] == 0 {
                let id = revision["id"].as_str().ok_or_else(Failure::internal)?;
                let next = self.query(
                    "SELECT subject,predicate,object FROM rdf_assertions
                     WHERE revision=?1 AND neighborhood_partition IS NULL
                     ORDER BY subject,predicate,object LIMIT ?2",
                    &[json!(id), json!(STATEMENT_BATCH)],
                )?;
                let first = next.first().cloned();
                let triples = next
                    .into_iter()
                    .map(|row| {
                        let row: StoredStatement =
                            serde_json::from_value(row).map_err(|_| Failure::internal())?;
                        parse_statement(&format!(
                            "{} <{}> {} .",
                            row.subject, row.predicate, row.object
                        ))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.assign_rdf_adjacency(id, &triples)?;
                // Probe the old first key directly instead of scanning the assigned prefix.
                if let Some(first) = first
                    && !self
                        .query(
                            "SELECT 1 FROM rdf_assertions WHERE revision=?1 AND subject=?2
                         AND predicate=?3 AND object=?4 AND neighborhood_partition IS NULL",
                            &[
                                json!(id),
                                first["subject"].clone(),
                                first["predicate"].clone(),
                                first["object"].clone(),
                            ],
                        )?
                        .is_empty()
                {
                    stall = Some(Stall::NoProgress);
                }
            }
        } else {
            stall = self.advance_exact_rdf_backfill(&binding, budget)?;
        }
        let new = status(self)?;
        let state = if new
            .as_ref()
            .is_some_and(|row| row["ready"] == 1 && row["adjacency_ready"] == 1)
        {
            "ready"
        } else if new
            .as_ref()
            .is_some_and(|row| row["adjacency_blocked"] == 1)
        {
            "unavailable"
        } else if let Some(reason) = stall {
            return Ok(
                json!({"state":"unavailable","reason":reason,"destination":destination,"source":source,"version":version}),
            );
        } else {
            "pending"
        };
        Ok(json!({"state":state,"destination":destination,"source":source,"version":version}))
    }

    pub(crate) fn rdf_neighborhood(&self) -> Result<Value, Failure> {
        self.rdf_neighborhood_page(self.parse()?, None)
    }

    pub(crate) fn default_intake_rdf_root(&self, preferred: &[String]) -> Result<String, Failure> {
        let ranges = read_ranges(self.read_branches()?)?;
        let (sources, complete) = self.active_neighborhood_sources(&ranges, true)?;
        let ranges = json!(json!(&ranges).to_string());
        let ids = json!(json!(&sources).to_string());
        for iri in preferred {
            let named = NamedNodeRef::new(iri).map_err(|_| Failure::internal())?;
            if !self
                .query(
                    include_str!("rdf_neighborhood_partitions.sql"),
                    &[
                        ids.clone(),
                        json!(0),
                        json!(named.to_string()),
                        json!(""),
                        json!(0),
                        ranges.clone(),
                        json!(1),
                    ],
                )?
                .is_empty()
            {
                return Ok(iri.clone());
            }
        }
        let mut limited = false;
        for revision in &sources {
            let row = self
                .query(
                    include_str!("rdf_neighborhood_default_root.sql"),
                    &[json!(revision), ranges.clone()],
                )?
                .pop()
                .ok_or_else(Failure::internal)?;
            if let Some(entity) = row["entity"].as_str() {
                return entity
                    .strip_prefix('<')
                    .and_then(|term| term.strip_suffix('>'))
                    .map(str::to_owned)
                    .ok_or_else(Failure::internal);
            }
            limited |= row["limited"] == 1;
        }
        if limited {
            return Err(Failure::new(
                429,
                "default linked intake root search reached its limit; supply an explicit root",
            ));
        }
        Err(if complete {
            not_found()
        } else {
            unavailable_index()
        })
    }

    pub(crate) fn intake_rdf_neighborhood(
        &self,
        body: Value,
        binding: &Value,
        expires_at: i64,
    ) -> Result<Value, Failure> {
        self.rdf_neighborhood_page(body, Some((binding, expires_at)))
    }

    fn rdf_neighborhood_page(
        &self,
        body: Value,
        intake: Option<(&Value, i64)>,
    ) -> Result<Value, Failure> {
        let TraversalRequest {
            query,
            cursor,
            hash_only,
            expected,
        } = TraversalRequest::parse(body)?;
        let current = read_ranges(self.read_branches()?)?;
        let scope_key = self.neighborhood_scope_key()?;
        let scope_key = if let Some((binding, _)) = intake {
            format!("intake-v1:{}", stable_key(&(scope_key, binding))?)
        } else {
            scope_key
        };
        let expires_at = self
            .req
            .now
            .saturating_add(300)
            .min(intake.map_or(i64::MAX, |(_, deadline)| deadline));
        let query_key = stable_key(&query)?;
        let session = cursor
            .map(|token| self.load_neighborhood_cursor(&token, &scope_key, &query_key))
            .transpose()?;
        let (sources, ranges, start, complete) = if let Some(session) = &session {
            let initial: ReadRanges =
                serde_json::from_str(&session.initial_ranges).map_err(|_| Failure::internal())?;
            let ranges = range_intersection(&initial, &current);
            let sources = self.retained_neighborhood_sources(
                &session.source_revisions,
                &ranges,
                intake.is_some(),
            )?;
            if intake.is_none() {
                let pinned: Vec<String> = serde_json::from_str(&session.source_revisions)
                    .map_err(|_| Failure::internal())?;
                if sources != pinned {
                    return Err(traversal_restart());
                }
            }
            (
                sources,
                ranges,
                session.position,
                session.coverage_complete == 1,
            )
        } else {
            let (sources, complete) =
                self.active_neighborhood_sources(&current, intake.is_some())?;
            (sources, current, 0, complete)
        };
        if !complete && hash_only {
            return Err(Failure::new(
                409,
                "RDF neighborhood coverage incomplete; qualify pending sources",
            ));
        }
        let mut reader = Neighborhood {
            operation: self,
            query: &query,
            sources: &sources,
            ranges: json!(json!(&ranges).to_string()),
            neighbor_presence: BTreeMap::new(),
        };
        let mut entities = walk(query.root.clone(), query.depth, |key, expand| {
            reader.lookup(key, expand)
        })
        .map_err(|error| {
            if session.is_some() && matches!(error.status, 404 | 429 | 503) {
                traversal_restart()
            } else if !complete && error.status == 404 {
                unavailable_index()
            } else {
                error
            }
        })?;
        canonicalize_blanks(&mut entities)?;
        let sha256 = digest(&entities);
        if session
            .as_ref()
            .is_some_and(|session| session.result_sha256 != sha256 || start >= entities.len())
        {
            return Err(traversal_restart());
        }
        if hash_only {
            return Ok(if let Some(expected) = expected {
                json!({"sha256":sha256,"matches":expected==sha256})
            } else {
                json!({"sha256":sha256})
            });
        }
        let next = start + query.page_size;
        let more = next < entities.len();
        let next_cursor = if more {
            let id = match session {
                Some(session) => session.id,
                None => self.save_neighborhood_session(
                    &sources,
                    &ranges,
                    (&scope_key, &query_key),
                    &sha256,
                    complete,
                    expires_at,
                )?,
            };
            Some(self.neighborhood_cursor(&id, next)?)
        } else {
            None
        };
        let entities = entities
            .into_iter()
            .skip(start)
            .take(query.page_size)
            .map(entity_json)
            .collect::<Result<Vec<_>, _>>()?;
        let mut response = json!({"entities":entities,"sha256":(complete && !more).then_some(sha256),"cursor":next_cursor});
        if !complete {
            response["complete"] = json!(false);
        }
        Ok(response)
    }

    fn neighborhood_scope_key(&self) -> Result<String, Failure> {
        let mut scope = self.evidence.cloned();
        if let Some(PoolEvidence::Oidc { groups, .. }) = &mut scope {
            for values in groups.values_mut() {
                values.sort_unstable();
                values.dedup();
            }
        }
        stable_key(&(self.project, self.mechanism, scope))
    }

    fn active_neighborhood_sources(
        &self,
        current: &ReadRanges,
        intake: bool,
    ) -> Result<(Vec<String>, bool), Failure> {
        match self.select_neighborhood_sources(current, intake)? {
            SourceSelection::Indexed {
                revisions,
                complete,
            } => Ok((revisions, complete)),
            SourceSelection::IndexUnavailable => Err(unavailable_index()),
            SourceSelection::SourceLimit => {
                Err(Failure::new(429, "RDF neighborhood source limit reached"))
            }
        }
    }

    fn select_neighborhood_sources(
        &self,
        current: &ReadRanges,
        intake: bool,
    ) -> Result<SourceSelection, Failure> {
        let binding_limit = if intake { 16 } else { MAX_SOURCE_BINDINGS };
        let rows = self.query(
            "SELECT revision.id,revision.ready,revision.adjacency_ready
             FROM import_graphs AS head
             LEFT JOIN rdf_index_revisions AS revision
               ON revision.destination=head.destination AND revision.source=head.source
              AND revision.version=head.version AND revision.retired=0
             WHERE (?3=0 OR head.destination='/spec/' OR head.destination GLOB '/spec/project/*'
                    OR head.destination GLOB '/spec/repository/*' OR head.destination GLOB '/spec/rules/*')
               AND EXISTS (
                   SELECT 1 FROM json_each(?1) AS branch
                   WHERE head.destination>=branch.value->>0 AND head.destination<branch.value->>1
               )
             ORDER BY head.destination,head.source LIMIT ?2",
            &[
                json!(json!(current).to_string()),
                json!(binding_limit + 1),
                json!(i64::from(intake)),
            ],
        )?;
        if rows.len() > binding_limit {
            return Ok(SourceSelection::SourceLimit);
        }
        let mut sources = Vec::new();
        let mut complete = true;
        for row in rows {
            let source: SourceRevision =
                serde_json::from_value(row).map_err(|_| Failure::internal())?;
            if source.ready == Some(1) && source.adjacency_ready == Some(1) {
                sources.push(source.id.ok_or_else(Failure::internal)?);
            } else {
                complete = false;
            }
        }
        if sources.is_empty() && !complete {
            return Ok(SourceSelection::IndexUnavailable);
        }
        Ok(SourceSelection::Indexed {
            revisions: sources,
            complete,
        })
    }

    fn retained_neighborhood_sources(
        &self,
        sources: &str,
        ranges: &ReadRanges,
        intake: bool,
    ) -> Result<Vec<String>, Failure> {
        self.query(
            "SELECT revision.id FROM json_each(?1) AS snapshots
             JOIN rdf_index_revisions AS revision ON revision.id=snapshots.value
             WHERE revision.adjacency_ready=1
               AND ((revision.ready=1 AND revision.retired=0) OR (?3=1 AND revision.retired=1))
               AND EXISTS (
                 SELECT 1 FROM json_each(?2) AS branch
                 WHERE revision.destination>=branch.value->>0 AND revision.destination<branch.value->>1
               )
             ORDER BY snapshots.key",
            &[json!(sources), json!(json!(ranges).to_string()), json!(i64::from(intake))],
        )?.into_iter().map(|row| {
            row["id"].as_str().map(str::to_owned).ok_or_else(Failure::internal)
        }).collect()
    }

    fn save_neighborhood_session(
        &self,
        sources: &[String],
        ranges: &ReadRanges,
        (scope, query): (&str, &str),
        digest: &str,
        complete: bool,
        expires_at: i64,
    ) -> Result<String, Failure> {
        let sources = json!(sources).to_string();
        let ranges = json!(ranges).to_string();
        let full = || Failure::new(429, "RDF neighborhood cursor capacity exhausted");
        if sources.len() > 18_000 || ranges.len() > 24_576 {
            return Err(full());
        }
        self.query(
            "DELETE FROM rdf_neighborhood_sessions WHERE id IN (
                SELECT id FROM rdf_neighborhood_sessions WHERE expires_at<=?1
                ORDER BY expires_at,id LIMIT 8
             )",
            &[json!(self.req.now)],
        )?;
        self.query(
            "INSERT INTO rdf_neighborhood_sessions (
                id,actor,scope_key,query_key,source_revisions,initial_ranges,result_sha256,coverage_complete,expires_at
             )
             SELECT lower(hex(randomblob(32))),?1,?2,?3,?4,?5,?6,?7,?8
             WHERE (SELECT count(*) FROM rdf_neighborhood_sessions
                    WHERE (scope_key GLOB 'intake-v1:*')=(?2 GLOB 'intake-v1:*'))<64
               AND (SELECT count(*) FROM rdf_neighborhood_sessions WHERE actor=?1 AND (
                       (?2 GLOB 'intake-v1:*' AND scope_key=?2)
                       OR (?2 NOT GLOB 'intake-v1:*' AND scope_key NOT GLOB 'intake-v1:*')
                   ))<CASE WHEN ?2 GLOB 'intake-v1:*' THEN 4 ELSE 8 END
             RETURNING id",
            &[json!(self.req.principal),json!(scope),json!(query),json!(sources),json!(ranges),
              json!(digest),json!(i64::from(complete)),json!(expires_at)],
        )?.pop().and_then(|row| row["id"].as_str().map(str::to_owned)).ok_or_else(full)
    }

    fn neighborhood_cursor(&self, id: &str, position: usize) -> Result<String, Failure> {
        // The session secret never leaves the database. An immutable page
        // offset gets the same scoped opaque token on an exact retry.
        let token = stable_key(&("rdf-neighborhood-cursor", id, position))?;
        self.query(
            "INSERT INTO rdf_neighborhood_cursors(token,session,position)
             VALUES(?1,?2,?3) ON CONFLICT(session,position) DO NOTHING",
            &[json!(token), json!(id), json!(position)],
        )?;
        Ok(token)
    }

    fn load_neighborhood_cursor(
        &self,
        token: &str,
        scope: &str,
        query: &str,
    ) -> Result<TraversalSession, Failure> {
        if !valid_sha256(token) {
            return Err(traversal_restart());
        }
        let session = self.query(
            "SELECT session.id,session.source_revisions,session.initial_ranges,session.result_sha256,
                    session.coverage_complete,cursor.position
             FROM rdf_neighborhood_cursors AS cursor
             JOIN rdf_neighborhood_sessions AS session ON session.id=cursor.session
             WHERE cursor.token=?1 AND session.actor=?2 AND session.scope_key=?3
               AND session.query_key=?4 AND session.expires_at>?5",
            &[json!(token),json!(self.req.principal),json!(scope),json!(query),json!(self.req.now)],
        )?.pop().ok_or_else(traversal_restart)?;
        serde_json::from_value(session).map_err(|_| Failure::internal())
    }
}

impl Neighborhood<'_, '_> {
    fn visible_partitions(
        &self,
        term: &str,
        owner: Option<usize>,
        direction: i64,
        maximum: usize,
    ) -> Result<Vec<Partition>, Failure> {
        let source_ids = match owner {
            Some(owner) => {
                let revision = self.sources.get(owner).ok_or_else(Failure::internal)?;
                json!(json!([revision]).to_string())
            }
            None => json!(json!(self.sources).to_string()),
        };
        let mut partitions = Vec::new();
        let (mut after_revision, mut after_partition) = (String::new(), 0);
        loop {
            let limit = PARTITION_PAGE.min(maximum - partitions.len());
            let rows = self.operation.query(
                include_str!("rdf_neighborhood_partitions.sql"),
                &[
                    source_ids.clone(),
                    json!(direction),
                    json!(term),
                    json!(after_revision),
                    json!(after_partition),
                    self.ranges.clone(),
                    json!(limit),
                ],
            )?;
            let length = rows.len();
            for row in rows {
                let revision = row["revision"].as_str().ok_or_else(Failure::internal)?;
                let source = match owner {
                    Some(owner) => owner,
                    None => self
                        .sources
                        .iter()
                        .position(|id| id == revision)
                        .ok_or_else(Failure::internal)?,
                };
                after_revision.clear();
                after_revision.push_str(revision);
                after_partition = row["partition"].as_i64().ok_or_else(Failure::internal)?;
                partitions.push((source, after_partition));
            }
            if length < limit || partitions.len() == maximum {
                return Ok(partitions);
            }
        }
    }

    fn lookup(&mut self, key: &str, expand: bool) -> Result<Adjacent, Failure> {
        let (term, owner) = storage_term(key)?;
        let mut lines = BTreeSet::new();
        let mut neighbors = BTreeSet::new();
        let mut bytes = 0;
        let mut visited_partitions = 0;
        for direction in 0..=i64::from(self.query.direction != Direction::Outgoing) {
            let partitions = self.visible_partitions(
                &term,
                owner,
                direction,
                MAX_ENTITY_PARTITIONS + 1 - visited_partitions,
            )?;
            visited_partitions += partitions.len();
            if visited_partitions > MAX_ENTITY_PARTITIONS {
                return Err(Failure::new(
                    429,
                    "RDF neighborhood has too many visible partitions",
                ));
            }
            for (source, partition) in partitions {
                self.read_partition(&term, direction, source, partition, &mut |row| {
                    let target = if direction == 0 {
                        &row.object
                    } else {
                        &row.subject
                    };
                    let expands_direction =
                        self.query.direction != Direction::Incoming || direction == 1;
                    if expand
                        && expands_direction
                        && self.query.predicates.binary_search(&row.predicate).is_ok()
                    {
                        if let Some(iri) = target
                            .strip_prefix('<')
                            .and_then(|iri| iri.strip_suffix('>'))
                        {
                            neighbors.insert(iri.to_owned());
                        } else if target.starts_with("_:") {
                            neighbors.insert(scope_blank(target, source));
                        }
                    }
                    let line = format!(
                        "{} <{}> {} .",
                        scope_blank(&row.subject, source),
                        row.predicate,
                        scope_blank(&row.object, source)
                    );
                    if !lines.contains(&line) {
                        bytes += line.len();
                        if lines.len() == MAX_ASSERTIONS || bytes > MAX_ASSERTION_BYTES {
                            return Err(Failure::new(
                                429,
                                "visible RDF neighborhood exceeds its work limit",
                            ));
                        }
                        lines.insert(line);
                    }
                    Ok(())
                })?;
            }
        }
        if key == self.query.root && lines.is_empty() {
            return Err(not_found());
        }
        let mut local_neighbors = Vec::new();
        for iri in neighbors {
            // References without a known local subject remain in their
            // assertion. Nothing dereferences a remote URL.
            if self.has_visible_subject(&iri)? {
                local_neighbors.push(iri);
                if local_neighbors.len() > MAX_ENTITIES {
                    return Err(Failure::new(
                        429,
                        "visible RDF neighborhood exceeds its work limit",
                    ));
                }
            }
        }
        Ok(Adjacent {
            neighbors: local_neighbors,
            assertions: lines.into_iter().collect(),
        })
    }

    fn has_visible_subject(&mut self, iri: &str) -> Result<bool, Failure> {
        if let Some(&present) = self.neighbor_presence.get(iri) {
            return Ok(present);
        }
        let (term, owner) = storage_term(iri)?;
        let present = !self.visible_partitions(&term, owner, 0, 1)?.is_empty();
        self.neighbor_presence.insert(iri.to_owned(), present);
        Ok(present)
    }

    fn read_partition(
        &self,
        term: &str,
        direction: i64,
        source: usize,
        partition: i64,
        consume: &mut impl FnMut(StoredStatement) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let predicates = json!(json!(self.query.predicates).to_string());
        let mut after_predicate = String::new();
        let mut after_target = String::new();
        let sql = if direction == 0 {
            "SELECT subject,predicate,object FROM rdf_assertions
             WHERE revision=?1 AND neighborhood_partition=?2 AND subject=?3
               AND (predicate,object)>(?4,?5)
             ORDER BY predicate,object LIMIT ?6"
        } else {
            "SELECT subject,predicate,object FROM rdf_assertions
             WHERE revision=?1 AND neighborhood_partition=?2 AND object=?3
               AND (predicate,subject)>(?4,?5)
               AND predicate IN (SELECT value FROM json_each(?7))
             ORDER BY predicate,subject LIMIT ?6"
        };
        loop {
            let mut args = vec![
                json!(&self.sources[source]),
                json!(partition),
                json!(term),
                json!(after_predicate),
                json!(after_target),
                json!(STATEMENT_BATCH),
            ];
            if direction == 1 {
                args.push(predicates.clone());
            }
            let rows = self.operation.query(sql, &args)?;
            let length = rows.len();
            for row in rows {
                let row: StoredStatement =
                    serde_json::from_value(row).map_err(|_| Failure::internal())?;
                after_predicate.clone_from(&row.predicate);
                after_target.clone_from(if direction == 0 {
                    &row.object
                } else {
                    &row.subject
                });
                consume(row)?;
            }
            if length < STATEMENT_BATCH {
                return Ok(());
            }
        }
    }
}

fn scope_blank(term: &str, source: usize) -> String {
    term.strip_prefix("_:").map_or_else(
        || term.to_owned(),
        |label| format!("_:s{source:04}_{label}"),
    )
}

fn storage_term(key: &str) -> Result<(String, Option<usize>), Failure> {
    if let Some(scoped) = key.strip_prefix("_:s") {
        let (source, label) = scoped.split_once('_').ok_or_else(Failure::internal)?;
        let source = source.parse::<usize>().map_err(|_| Failure::internal())?;
        return Ok((format!("_:{label}"), Some(source)));
    }
    let iri = NamedNodeRef::new(key)
        .map_err(|_| Failure::internal())?
        .to_string();
    Ok((iri, None))
}

fn canonicalize_blanks(entities: &mut [Entity]) -> Result<(), Failure> {
    let mut labels = BTreeMap::new();
    fn label_for<'a>(labels: &'a mut BTreeMap<String, String>, scoped: &str) -> &'a str {
        let next = labels.len();
        labels
            .entry(scoped.to_owned())
            .or_insert_with(|| format!("b{next}"))
    }
    for entity in entities {
        if let Some(scoped) = entity.key.strip_prefix("_:") {
            entity.key = format!("_:{}", label_for(&mut labels, scoped));
        }
        for line in &mut entity.assertions {
            // A named-only line is already in RDF term order. Only lines
            // with possible blank references need a parse and re-encode.
            if !line.contains("_:") {
                continue;
            }
            let statement = NTriplesParser::new()
                .for_slice(line.as_bytes())
                .next()
                .ok_or_else(Failure::internal)?
                .map_err(|_| Failure::internal())?;
            *line = tixology::rdf::encode_v1_statement(&statement, |output, blank| {
                write!(output, "_:{}", label_for(&mut labels, blank.as_str())).unwrap();
                Ok::<_, Failure>(())
            })?;
            if line.ends_with('\n') {
                line.pop();
            }
        }
        entity.assertions.sort_unstable();
    }
    Ok(())
}

fn parse_statement(line: &str) -> Result<oxrdf::Triple, Failure> {
    NTriplesParser::new()
        .for_slice(line.as_bytes())
        .next()
        .ok_or_else(Failure::internal)?
        .map_err(|_| Failure::internal())
}

fn entity_json(entity: Entity) -> Result<Value, Failure> {
    let statements = entity.assertions.iter().map(|line| {
        let triple = NTriplesParser::new()
            .for_slice(line.as_bytes()).next().ok_or_else(Failure::internal)?
            .map_err(|_| Failure::internal())?;
        let object = match &triple.object {
            Term::NamedNode(iri) => json!({"type":"iri","value":iri.as_str()}),
            Term::BlankNode(node) => json!({"type":"blank","value":node.as_str()}),
            Term::Literal(value) => json!({"type":"literal","value":value.value(),
                "datatype": value.datatype().as_str(), "language":value.language()}),
        };
        Ok(json!({"subject":triple.subject.to_string(), "predicate":triple.predicate.as_str(), "object":object}))
    }).collect::<Result<Vec<Value>, Failure>>()?;
    Ok(if let Some(blank) = entity.key.strip_prefix("_:") {
        json!({"blank":blank,"depth":entity.depth,"statements":statements})
    } else {
        json!({"iri":entity.key,"depth":entity.depth,"statements":statements})
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_ranges_are_disjoint_and_exclude_lexical_siblings() {
        let branches = read_ranges(vec![
            "/task/readable/sibling/".into(),
            "/spec/".into(),
            "/task/readable/".into(),
            "/task/readable/child/".into(),
            "/spec/".into(),
        ])
        .unwrap();
        assert_eq!(
            branches,
            [["/spec/", "/spec0"], ["/task/readable/", "/task/readable0"],]
        );
        let root = read_ranges(vec!["/task/readable/".into(), "/".into()]).unwrap();
        assert_eq!(root, [["/", "0"]]);
        assert!(read_ranges(Vec::new()).unwrap().is_empty());
        assert!(read_ranges(vec!["/task/missing-trailing-slash".into()]).is_err());
    }

    #[test]
    fn neighborhood_query_normalizes_predicates_and_enforces_requested_bounds() {
        let query = Query::parse(serde_json::json!({
            "root": "urn:test:root", "predicates": ["urn:test:z", "urn:test:a", "urn:test:z"],
            "direction": "incoming", "depth": 2, "page_size": 16,
        }))
        .unwrap();
        assert_eq!(query.predicates, ["urn:test:a", "urn:test:z"]);
        assert_eq!(query.direction, Direction::Incoming);
        assert_eq!(query.depth, 2);
        for (field, invalid) in [
            ("root", serde_json::json!("relative")),
            ("depth", serde_json::json!(3)),
            ("page_size", serde_json::json!(0)),
            ("page_size", serde_json::json!(65)),
            ("predicates", serde_json::json!(vec!["urn:test:a"; 17])),
            ("predicates", serde_json::json!(["relative"])),
            ("direction", serde_json::json!("undefined")),
            ("unrecognized", serde_json::json!(true)),
        ] {
            let mut input = serde_json::json!({
                "root": "urn:test:root", "predicates": ["urn:test:a"],
                "direction": "incoming", "depth": 2, "page_size": 16,
            });
            input[field] = invalid;
            assert_eq!(Query::parse(input).unwrap_err().status, 400, "{field}");
        }
    }

    #[test]
    fn logical_named_digest_has_fixed_framing() {
        let graph = walk("urn:fixture:root".into(), 0, |_, _| {
            Ok(Adjacent {
                neighbors: Vec::new(),
                assertions: vec![r#"<urn:fixture:root> <urn:fixture:name> "root" ."#.into()],
            })
        })
        .unwrap();
        assert_eq!(
            digest(&graph),
            "b05fccd55af0403e0e0fc10e8220a1e4c9e455c673aeaab2b4d3278dcecb7351",
        );
    }

    #[test]
    fn digest_orders_complete_canonical_statements_and_encodes_entity_depth() {
        let graph = walk("urn:fixture:root".into(), 1, |key, expand| {
            Ok(if expand {
                assert_eq!(key, "urn:fixture:root");
                Adjacent {
                    neighbors: vec!["urn:fixture:leaf".into()],
                    assertions: vec![
                        r#"<urn:fixture:root> <urn:p> "label" ."#.into(),
                        "<urn:fixture:root> <urn:p:x> <urn:fixture:leaf> .".into(),
                    ],
                }
            } else {
                assert_eq!(key, "urn:fixture:leaf");
                Adjacent {
                    neighbors: Vec::new(),
                    assertions: vec![r#"<urn:fixture:leaf> <urn:p> "leaf" ."#.into()],
                }
            })
        })
        .unwrap();
        assert_eq!(
            digest(&graph),
            "9bd306607c0a069f2090c4ae4d51812b6f66e4860a005080058b85b750f5eda9"
        );
    }

    #[test]
    fn exact_entity_and_depth_boundaries() {
        let graph = walk("root".into(), 1, |key, expand| {
            let neighbors = if expand {
                assert_eq!(key, "root");
                (1..MAX_ENTITIES)
                    .map(|index| format!("visible-{index:03}"))
                    .collect()
            } else {
                Vec::new()
            };
            Ok(Adjacent {
                neighbors,
                assertions: Vec::new(),
            })
        })
        .unwrap();
        assert_eq!(graph.len(), MAX_ENTITIES);
        assert_eq!(
            walk("root".into(), MAX_DEPTH + 1, |_, _| panic!(
                "invalid depth reached lookup"
            ))
            .unwrap_err()
            .status,
            400,
        );
    }

    #[test]
    fn breadth_first_uses_global_tie_breaks_and_visits_a_cycle_once() {
        let mut queries = Vec::new();
        let graph = walk("root".into(), 2, |key, _| {
            queries.push(key.to_owned());
            let (neighbors, assertions): (&[&str], &[&str]) = match key {
                "root" => (&["b", "a", "a"], &["label", "link-b", "label", "link-a"]),
                "a" => (&["root", "z"], &[]),
                "b" => (&["c", "z"], &[]),
                "c" => (&["root"], &["c-label"]),
                "z" => (&[], &[]),
                _ => panic!("unexpected lookup {key}"),
            };
            Ok(Adjacent {
                neighbors: neighbors.iter().map(|value| (*value).to_owned()).collect(),
                assertions: assertions.iter().map(|value| (*value).to_owned()).collect(),
            })
        })
        .unwrap();
        assert_eq!(queries, ["root", "a", "b", "c", "z"]);
        assert_eq!(
            graph.iter().map(|node| node.depth).collect::<Vec<_>>(),
            [0, 1, 1, 2, 2]
        );
        assert_eq!(graph[0].assertions, ["label", "link-a", "link-b"]);
        assert_eq!(graph[3].assertions, ["c-label"]);
    }

    #[test]
    fn bound_counts_unique_visible_entities_and_depth_zero_only_reads_root() {
        let mut queries = 0;
        let adjacent = || Adjacent {
            neighbors: (0..MAX_ENTITIES)
                .map(|index| format!("visible-{index:03}"))
                .collect(),
            assertions: vec!["root-label".into()],
        };
        let graph = walk("root".into(), 0, |_, expand| {
            assert!(!expand);
            queries += 1;
            Ok(adjacent())
        })
        .unwrap();
        assert_eq!(queries, 1);
        assert_eq!(graph.len(), 1);
        assert_eq!(graph[0].assertions, ["root-label"]);
        assert_eq!(
            walk("root".into(), 1, |_, _| Ok(adjacent()))
                .unwrap_err()
                .status,
            429,
        );
        assert_eq!(
            walk("root".into(), 1, |_, _| Ok(Adjacent {
                neighbors: vec!["root".into(); MAX_ENTITIES * 2],
                assertions: vec![],
            }))
            .unwrap()
            .len(),
            1
        );
    }
}
