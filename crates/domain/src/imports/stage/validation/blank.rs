use std::collections::{BTreeMap, HashSet};

use oxrdf::{BlankNode, BlankNodeRef, NamedNode, Triple, TripleRef};

use super::*;
use crate::imports::rdf::{
    BlankSearch, MAX_ISOMORPHISM_STEPS, relabel, search_blank_components, triple_bytes,
};

const COMPONENTS_PER_ADVANCE: usize = 16;
const MATCH_STEPS_PER_ADVANCE: usize = 1024;

#[derive(Default, Deserialize, Serialize)]
pub(super) struct BlankProgress {
    labels: [BTreeMap<String, usize>; 2],
    parents: [Vec<usize>; 2],
    rows: [usize; 2],
    exact_after: i64,
    #[serde(default)]
    comparison: Option<Comparison>,
    steps: usize,
}

#[derive(Default, Deserialize, Serialize)]
struct Comparison {
    after_slice: i64,
    legacy_statement: String,
    components: [BTreeMap<usize, Component>; 2],
    node_fingerprints: [Vec<Fingerprint>; 2],
    left: usize,
    right: usize,
    search: BlankSearch,
}

#[derive(Default, Deserialize, Serialize)]
struct Component {
    triples: Vec<IndexedTriple>,
    fingerprint: Vec<Fingerprint>,
    matched: bool,
}

// Fingerprints only select candidates. Exact indexed assertions decide a match.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
struct Fingerprint {
    degree: usize,
    sum: [u64; 2],
}

impl Fingerprint {
    fn add(&mut self, key: i64, position: u8) {
        let mut hash = Sha256::new();
        hash.update(key.to_le_bytes());
        hash.update([position]);
        let hash = hash.finalize();
        for (sum, word) in self.sum.iter_mut().zip(hash.chunks_exact(8)) {
            *sum = sum.wrapping_add(u64::from_le_bytes(word.try_into().unwrap()));
        }
        self.degree += 1;
    }
}

// Intern the exact ground terms. Keep only their integer key, their search
// weight, and the blank endpoints in durable progress. Keys are scoped to the
// stage and shared by both sides. No RDF payload has to be read during search.
#[derive(Deserialize, Serialize)]
struct IndexedTriple(i64, usize, Option<usize>, Option<usize>);

impl BlankProgress {
    pub(super) fn add_rows(&mut self, side: usize, rows: usize) {
        self.rows[side] += rows;
    }

    pub(super) fn statement<'a>(
        &mut self,
        side: usize,
        triple: &Triple,
        mut nodes: impl Iterator<Item = BlankNodeRef<'a>>,
    ) -> Result<Option<Value>, Failure> {
        let Some(first) = nodes.next() else {
            return Ok(None);
        };
        let first = self.node(side, first)?;
        if let Some(second) = nodes.next() {
            let second = self.node(side, second)?;
            let parents = &mut self.parents[side];
            let a = root(parents, first);
            let b = root(parents, second);
            parents[a.max(b)] = a.min(b);
        }
        let statement = format!("{triple} .\n");
        Ok(Some(json!([first, statement, statement.len()])))
    }

    fn node(&mut self, side: usize, label: BlankNodeRef<'_>) -> Result<usize, Failure> {
        let labels = &mut self.labels[side];
        if let Some(&node) = labels.get(label.as_str()) {
            return Ok(node);
        }
        let node = labels.len();
        if node == MAX_BLANK_NODES {
            return Err(rdf_limit());
        }
        labels.insert(label.as_str().to_owned(), node);
        self.parents[side].push(node);
        Ok(node)
    }

    pub(super) fn different_row_counts(&self) -> bool {
        self.rows[0] != self.rows[1]
    }

    pub(super) fn comparison_started(&self) -> bool {
        self.comparison.is_some()
    }
}

fn root(parents: &[usize], mut node: usize) -> usize {
    while parents[node] != node {
        node = parents[node];
    }
    node
}

impl Component {
    fn graph(&self, labels: &BTreeMap<String, usize>) -> HashSet<Triple> {
        let mut nodes = vec![None; labels.len()];
        for (label, &id) in labels {
            nodes[id] = Some(BlankNode::new_unchecked(label.as_str()));
        }
        let ground = NamedNode::new_unchecked("urn:tixology:validation:ground");
        self.triples
            .iter()
            .map(|&IndexedTriple(key, bytes, subject, object)| {
                let predicate =
                    NamedNode::new_unchecked(format!("urn:tixology:validation:{key}:{bytes}"));
                Triple {
                    subject: match subject {
                        Some(id) => nodes[id].as_ref().unwrap().clone().into(),
                        None => ground.clone().into(),
                    },
                    predicate,
                    object: match object {
                        Some(id) => nodes[id].as_ref().unwrap().clone().into(),
                        None => ground.clone().into(),
                    },
                }
            })
            .collect()
    }
}

fn indexed_triple_bytes(triple: TripleRef<'_>) -> usize {
    // The predicate encodes the size of the original ground terms.
    let (_, ground_bytes) = triple.predicate.as_str().rsplit_once(':').unwrap();
    ground_bytes.parse::<usize>().unwrap()
        + blank_nodes(triple)
            .map(|node| node.as_str().len())
            .sum::<usize>()
}

impl Operation<'_> {
    // Look for a changed exact assertion before constructing match candidates.
    // This also handles large components when the labels themselves agree.
    pub(super) fn compare_exact_blank_slice(
        &self,
        stage: &Stage,
        blank: &mut BlankProgress,
    ) -> Result<Option<bool>, Failure> {
        if blank.rows[0] == 0 {
            return Ok(Some(true));
        }
        let row = self
            .query(
                "WITH next(slice) AS (
                SELECT min(slice) FROM rdf_validation_blank
                 WHERE stage_id=?1 AND slice>=?2 AND side=0
             )
             SELECT slice,EXISTS(
                 SELECT 1 FROM rdf_validation_blank incoming
                 WHERE incoming.stage_id=?1 AND incoming.slice=next.slice AND incoming.side=0
                   AND NOT EXISTS (
                     SELECT 1 FROM rdf_validation_blank previous
                      WHERE previous.stage_id=?1 AND previous.side=1
                        AND previous.statement=incoming.statement
                   )
             ) AS differs FROM next",
                &[json!(stage.id), json!(blank.exact_after)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let Some(slice) = row["slice"].as_i64() else {
            return Ok(Some(true));
        };
        blank.exact_after = slice + 1;
        Ok((row["differs"] == 1).then_some(false))
    }

    pub(super) fn index_blank_components(
        &self,
        stage: &Stage,
        blank: &mut BlankProgress,
    ) -> Result<bool, Failure> {
        let comparison = blank.comparison.get_or_insert_with(|| Comparison {
            node_fingerprints: blank
                .labels
                .each_ref()
                .map(|labels| vec![Fingerprint::default(); labels.len()]),
            ..Comparison::default()
        });
        let rows = self.query(
            "WITH next(slice) AS (
                 SELECT min(slice) FROM rdf_validation_blank WHERE stage_id=?1 AND slice>=?2
             )
             SELECT blank.slice,blank.node,blank.bytes,
                    CASE WHEN blank.bytes<=?3 THEN blank.statement END AS statement
               FROM next JOIN rdf_validation_blank blank
                 ON blank.stage_id=?1 AND blank.slice=next.slice
              ORDER BY blank.node,blank.statement",
            &[
                json!(stage.id),
                json!(comparison.after_slice),
                json!(MAX_PART_BYTES),
            ],
        )?;
        if let Some(first) = rows.first() {
            let slice = first["slice"].as_i64().ok_or_else(Failure::internal)?;
            let side = (slice % 2) as usize;
            let mut ground = Vec::with_capacity(rows.len());
            let mut endpoints = Vec::with_capacity(rows.len());
            for row in rows {
                let statement;
                let text = if let Some(text) = row["statement"].as_str() {
                    text
                } else {
                    let bytes = row["bytes"].as_u64().ok_or_else(Failure::internal)? as usize;
                    let Some(text) = self.index_legacy_blank_statement(
                        stage,
                        slice,
                        bytes,
                        &mut comparison.legacy_statement,
                    )?
                    else {
                        return Ok(false);
                    };
                    statement = text;
                    &statement
                };
                let triple = NTriplesParser::new()
                    .for_slice(text.as_bytes())
                    .next()
                    .ok_or_else(Failure::internal)?
                    .map_err(|_| Failure::internal())?;
                let triple = triple.as_ref();
                let subject = match triple.subject {
                    oxrdf::NamedOrBlankNodeRef::BlankNode(node) => {
                        Some(blank.labels[side][node.as_str()])
                    }
                    _ => None,
                };
                let object = match triple.object {
                    oxrdf::TermRef::BlankNode(node) => Some(blank.labels[side][node.as_str()]),
                    _ => None,
                };
                let node = row["node"].as_u64().ok_or_else(Failure::internal)? as usize;
                let ground_bytes = triple_bytes(triple)
                    - blank_nodes(triple)
                        .map(|label| label.as_str().len())
                        .sum::<usize>();
                let normalized = relabel(triple, |_| Some(BlankNodeRef::new_unchecked("x")))
                    .ok_or_else(Failure::internal)?;
                // An exact named assertion always starts with '<'. This
                // namespace shares only the scratch table and its cleanup.
                ground.push(format!("!{normalized}"));
                endpoints.push((
                    root(&blank.parents[side], node),
                    ground_bytes,
                    subject,
                    object,
                ));
            }
            let ground = json!(ground).to_string();
            self.query(
                "INSERT INTO rdf_validation_named(stage_id,statement,slice,sides)
                 SELECT ?1,value,?2,1 FROM json_each(?3) WHERE true
                 ON CONFLICT(stage_id,statement) DO NOTHING",
                &[json!(stage.id), json!(slice), json!(ground)],
            )?;
            let keys = self.query(
                "SELECT named.key AS term FROM json_each(?2) input
                 JOIN rdf_validation_named named ON named.stage_id=?1 AND named.statement=input.value
                 ORDER BY CAST(input.key AS INTEGER)",
                &[json!(stage.id), json!(ground)],
            )?;
            if keys.len() != endpoints.len() {
                return Err(Failure::internal());
            }
            for (key, (node, bytes, subject, object)) in keys.into_iter().zip(endpoints) {
                let key = key["term"].as_i64().ok_or_else(Failure::internal)?;
                let fingerprints = &mut comparison.node_fingerprints[side];
                match (subject, object) {
                    (Some(s), Some(o)) if s == o => fingerprints[s].add(key, 3),
                    (s, o) => {
                        if let Some(s) = s {
                            fingerprints[s].add(key, 1);
                        }
                        if let Some(o) = o {
                            fingerprints[o].add(key, 2);
                        }
                    }
                }
                comparison.components[side]
                    .entry(node)
                    .or_default()
                    .triples
                    .push(IndexedTriple(key, bytes, subject, object));
            }
            comparison.after_slice = slice + 1;
            return Ok(false);
        }

        // Only one fixed-size fingerprint per blank node remains to group.
        for (side, fingerprints) in std::mem::take(&mut comparison.node_fingerprints)
            .into_iter()
            .enumerate()
        {
            let components = &mut comparison.components[side];
            for (node, fingerprint) in fingerprints.into_iter().enumerate() {
                let root = root(&blank.parents[side], node);
                components
                    .get_mut(&root)
                    .ok_or_else(Failure::internal)?
                    .fingerprint
                    .push(fingerprint);
            }
            for component in components.values_mut() {
                component.fingerprint.sort_unstable();
            }
        }
        Ok(true)
    }

    fn index_legacy_blank_statement(
        &self,
        stage: &Stage,
        slice: i64,
        bytes: usize,
        pending: &mut String,
    ) -> Result<Option<String>, Failure> {
        // A long legacy statement occupied its own validation slice.
        let row = self
            .query(
                "SELECT lower(hex(substr(CAST(statement AS BLOB),?3,?4))) AS raw
               FROM rdf_validation_blank WHERE stage_id=?1 AND slice=?2",
                &[
                    json!(stage.id),
                    json!(slice),
                    json!(pending.len() + 1),
                    json!(MAX_PART_BYTES),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let raw = decode_rdf_window(&row)?;
        let prefix = rdf_window_prefix(&raw)?;
        if prefix.is_empty() {
            return Err(Failure::internal());
        }
        pending.push_str(prefix);
        Ok((pending.len() == bytes).then(|| std::mem::take(pending)))
    }

    pub(super) fn compare_blank_components(
        &self,
        blank: &mut BlankProgress,
    ) -> Result<Option<bool>, Failure> {
        let comparison = blank.comparison.as_mut().ok_or_else(Failure::internal)?;
        let [left, right] = &mut comparison.components;
        let fingerprints = |components: &BTreeMap<usize, Component>| {
            let mut groups = BTreeMap::new();
            for component in components.values() {
                *groups.entry(component.fingerprint.clone()).or_insert(0) += 1;
            }
            groups
        };
        if fingerprints(left) != fingerprints(right) {
            return Ok(Some(false));
        }
        let mut call_steps = MATCH_STEPS_PER_ADVANCE;
        for _ in 0..COMPONENTS_PER_ADVANCE {
            let Some((&left_index, left)) = left.range(comparison.left..).next() else {
                return Ok(Some(true));
            };
            let Some((&index, right)) = right
                .range_mut(comparison.right..)
                .find(|(_, right)| !right.matched && right.fingerprint == left.fingerprint)
            else {
                return Ok(Some(false));
            };
            comparison.right = index;
            let incoming = left.graph(&blank.labels[0]);
            let current = right.graph(&blank.labels[1]);
            let remaining = MAX_ISOMORPHISM_STEPS - blank.steps;
            let initial = remaining.min(call_steps);
            let mut steps = initial;
            let result = search_blank_components(
                &incoming,
                &current,
                &mut comparison.search,
                &mut steps,
                indexed_triple_bytes,
            )?;
            let consumed = initial - steps;
            blank.steps += consumed;
            call_steps -= consumed;
            match result {
                None if consumed == 0 && initial == remaining => return Err(rdf_limit()),
                None => return Ok(None),
                Some(true) => {
                    right.matched = true;
                    comparison.left = left_index + 1;
                    comparison.right = 0;
                }
                Some(false) => comparison.right += 1,
            }
            comparison.search = BlankSearch::default();
        }
        Ok(None)
    }
}
