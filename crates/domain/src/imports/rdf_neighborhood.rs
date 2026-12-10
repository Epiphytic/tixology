use std::collections::BTreeSet;

use oxrdf::{NamedNodeRef, Term};
use oxttl::NTriplesParser;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Failure, Operation, forest::not_found};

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
    let mut frontier = BTreeSet::from([root]);
    let mut result = Vec::new();
    let mut assertions_seen = 0;
    let mut bytes_seen = 0;
    for layer in 0..=depth {
        if frontier.is_empty() {
            break;
        }
        let mut next = BTreeSet::new();
        for key in frontier {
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
                        next.insert(neighbor);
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
}

impl Operation<'_> {
    pub(crate) fn rdf_neighborhood(&self) -> Result<Value, Failure> {
        let query = Query::parse(self.parse()?)?;
        let ranges = json!(read_ranges(self.read_branches()?)?.as_slice());
        let sources = self
            .query(
                "SELECT revision.id,revision.ready,revision.adjacency_ready
                 FROM import_graphs AS head
                 LEFT JOIN rdf_index_revisions AS revision
                   ON revision.destination=head.destination AND revision.source=head.source
                  AND revision.version=head.version AND revision.retired=0
                 WHERE EXISTS (
                     SELECT 1 FROM json_each(?1) AS branch
                     WHERE head.destination>=branch.value->>0 AND head.destination<branch.value->>1
                 )
                 ORDER BY head.destination,head.source LIMIT ?2",
                &[json!(ranges.to_string()), json!(MAX_SOURCE_BINDINGS + 1)],
            )?
            .into_iter()
            .map(|row| {
                let source: SourceRevision =
                    serde_json::from_value(row).map_err(|_| Failure::internal())?;
                if source.ready != Some(1) || source.adjacency_ready != Some(1) {
                    return Err(Failure::new(
                        503,
                        "RDF neighborhood index unavailable; retry",
                    ));
                }
                source.id.ok_or_else(Failure::internal)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if sources.len() > MAX_SOURCE_BINDINGS {
            return Err(Failure::new(429, "RDF neighborhood source limit reached"));
        }
        let reader = Neighborhood {
            operation: self,
            query: &query,
            sources: &sources,
            ranges: json!(ranges.to_string()),
        };
        let entities = walk(query.root.clone(), query.depth, |key, expand| {
            reader.lookup(key, expand)
        })?;
        let sha256 = digest(&entities);
        if entities.len() > query.page_size {
            return Err(Failure::new(429, "RDF neighborhood page limit reached"));
        }
        let entities = entities
            .into_iter()
            .map(entity_json)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"entities": entities, "sha256": sha256, "cursor": null}))
    }
}

impl Neighborhood<'_, '_> {
    fn visible_partitions(
        &self,
        term: &str,
        direction: i64,
        maximum: usize,
    ) -> Result<Vec<Partition>, Failure> {
        let mut partitions = Vec::new();
        for (source, revision) in self.sources.iter().enumerate() {
            let mut after = 0;
            loop {
                let rows = self.operation.query(
                    include_str!("rdf_neighborhood_partitions.sql"),
                    &[
                        json!(revision),
                        json!(direction),
                        json!(term),
                        json!(after),
                        self.ranges.clone(),
                        json!(PARTITION_PAGE.min(maximum - partitions.len())),
                    ],
                )?;
                let length = rows.len();
                for row in rows {
                    after = row["partition"].as_i64().ok_or_else(Failure::internal)?;
                    partitions.push((source, after));
                }
                if partitions.len() == maximum {
                    return Ok(partitions);
                }
                if length < PARTITION_PAGE {
                    break;
                }
            }
        }
        Ok(partitions)
    }

    fn lookup(&self, key: &str, expand: bool) -> Result<Adjacent, Failure> {
        let term = NamedNodeRef::new(key)
            .map_err(|_| Failure::internal())?
            .to_string();
        let mut lines = BTreeSet::new();
        let mut neighbors = BTreeSet::new();
        let mut bytes = 0;
        let mut visited_partitions = 0;
        for direction in 0..=i64::from(self.query.direction != Direction::Outgoing) {
            let partitions = self.visible_partitions(
                &term,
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
                        && let Some(iri) = target
                            .strip_prefix('<')
                            .and_then(|value| value.strip_suffix('>'))
                    {
                        neighbors.insert(iri.to_owned());
                    }
                    let line = format!("{} <{}> {} .", row.subject, row.predicate, row.object);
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
            let term = NamedNodeRef::new(&iri)
                .map_err(|_| Failure::internal())?
                .to_string();
            if !self.visible_partitions(&term, 0, 1)?.is_empty() {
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
    Ok(json!({"iri":entity.key,"depth":entity.depth,"statements":statements}))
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
