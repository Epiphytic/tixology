use std::collections::BTreeMap;

use oxrdf::{BlankNodeRef, Triple};

use super::*;
use crate::imports::rdf::{MAX_ISOMORPHISM_STEPS, relabel, triple_bytes};

mod search;
use search::{Search, SearchBudget, edge_key};

const COMPONENTS_PER_ADVANCE: usize = 16;
const MATCH_STEPS_PER_ADVANCE: usize = 1024;
const NAMED: usize = MAX_BLANK_NODES;

#[derive(Default, Deserialize, Serialize)]
pub(super) struct BlankProgress {
    labels: [BTreeMap<String, usize>; 2],
    parents: [Vec<usize>; 2],
    rows: [usize; 2],
    exact_after: i64,
    #[serde(default)]
    indexed: Option<Comparison>,
    steps: usize,
}

#[derive(Default, Deserialize, Serialize)]
struct Comparison {
    after_slice: i64,
    nodes: [Vec<Fingerprint>; 2],
    forest: Forest,
    components: [BTreeMap<usize, Component>; 2],
    left: usize,
    right: usize,
    search: Search,
}

#[derive(Default, Deserialize, Serialize)]
struct Forest {
    parents: Vec<usize>,
    edges: Vec<(usize, usize)>,
}

impl Forest {
    fn join(&mut self, subject: usize, object: usize) {
        let left = root(&self.parents, subject);
        let right = root(&self.parents, object);
        if left != right {
            self.parents[left.max(right)] = left.min(right);
            self.edges.push((subject, object));
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
struct Component {
    rows: usize,
    different: bool,
    fingerprint: [u64; 2],
    matched: bool,
}

// Fingerprints only select candidates. Exact indexed assertions decide a match.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
struct Fingerprint(usize, [u64; 2]);

impl Fingerprint {
    fn add(&mut self, key: i64, position: u8) {
        let mut hash = Sha256::new();
        hash.update(key.to_le_bytes());
        hash.update([position]);
        let hash = hash.finalize();
        let (words, _) = hash.as_chunks::<8>();
        for (sum, word) in self.1.iter_mut().zip(words) {
            *sum = sum.wrapping_add(u64::from_le_bytes(*word));
        }
        self.0 += 1;
    }
}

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
        self.indexed.is_some()
    }
}

fn root(parents: &[usize], mut node: usize) -> usize {
    while parents[node] != node {
        node = parents[node];
    }
    node
}

// Count at most one statement beyond the row budget so a partially counted
// final slice cannot advance the cursor. Indexing also limits the statement
// bytes it reads. Exact comparison stays in SQL and only needs the row and
// slice limits.
const BLANK_SLICE_WINDOW: &str = "page AS (
    SELECT slice,bytes FROM rdf_validation_blank
     WHERE stage_id=?1 AND slice>=?2 AND {filter}
     ORDER BY slice LIMIT ?3
), totals AS (
    SELECT slice, sum(bytes) OVER (ORDER BY slice) AS bytes,
           count(*) OVER (ORDER BY slice) AS rows,
           dense_rank() OVER (ORDER BY slice) AS slices
      FROM page
), last AS (
    SELECT max(slice) AS slice FROM totals
     WHERE (slice=(SELECT min(slice) FROM page)
            OR (rows<=?4 AND slices<=16 AND (?5 IS NULL OR bytes<=?5)))
       AND ((SELECT count(*) FROM page)<=?4 OR slice<(SELECT max(slice) FROM page))
)";

fn slice_window_args(stage: &Stage, after: i64, max_bytes: Option<usize>) -> [Value; 5] {
    [
        json!(stage.id),
        json!(after),
        json!(MAX_PART_STATEMENTS + 1),
        json!(MAX_PART_STATEMENTS),
        json!(max_bytes),
    ]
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
                &format!(
                    "WITH {}
                     SELECT last.slice,EXISTS(
                         SELECT 1 FROM rdf_validation_blank incoming
                          WHERE incoming.stage_id=?1 AND incoming.side=0
                            AND incoming.slice BETWEEN ?2 AND last.slice
                            AND NOT EXISTS (
                                SELECT 1 FROM rdf_validation_blank previous
                                 WHERE previous.stage_id=?1 AND previous.side=1
                                   AND previous.statement=incoming.statement
                            )
                     ) AS differs FROM last",
                    BLANK_SLICE_WINDOW.replace("{filter}", "side=0"),
                ),
                &slice_window_args(stage, blank.exact_after, None),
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
        let index = blank.indexed.get_or_insert_with(|| Comparison {
            nodes: blank
                .labels
                .each_ref()
                .map(|labels| vec![Fingerprint::default(); labels.len()]),
            forest: Forest {
                parents: (0..blank.labels[0].len()).collect(),
                edges: Vec::new(),
            },
            ..Comparison::default()
        });
        let rows = self.query(
            &format!(
                "WITH {}
                 SELECT blank.slice,blank.node,blank.bytes,
                        CASE WHEN blank.bytes<=?5 THEN blank.statement END AS statement,
                        EXISTS(SELECT 1 FROM rdf_validation_blank previous
                             WHERE previous.stage_id=?1 AND previous.side=1
                               AND previous.statement=blank.statement) AS shared
                   FROM last JOIN rdf_validation_blank blank
                     ON blank.stage_id=?1 AND blank.slice BETWEEN ?2 AND last.slice
                  WHERE blank.statement>='<'
                  ORDER BY blank.slice,blank.node,blank.statement",
                BLANK_SLICE_WINDOW.replace("{filter}", "statement>='<'"),
            ),
            &slice_window_args(stage, index.after_slice, Some(MAX_PART_BYTES)),
        )?;
        if rows.is_empty() {
            index.finish(&blank.parents)?;
            index.forest.parents.clear();
            return Ok(true);
        }
        for rows in rows.chunk_by(|a, b| a["slice"] == b["slice"]) {
            let slice = rows[0]["slice"].as_i64().ok_or_else(Failure::internal)?;
            self.index_blank_slice(stage, &blank.labels, &blank.parents, index, slice, rows)?;
            index.after_slice = slice + 1;
        }
        Ok(false)
    }

    fn index_blank_slice(
        &self,
        stage: &Stage,
        labels: &[BTreeMap<String, usize>; 2],
        parents: &[Vec<usize>; 2],
        index: &mut Comparison,
        slice: i64,
        rows: &[Value],
    ) -> Result<(), Failure> {
        let side = (slice % 2) as usize;
        let mut ground = Vec::with_capacity(rows.len());
        let mut assertions = Vec::with_capacity(rows.len());
        for row in rows {
            let long;
            let text = if let Some(text) = row["statement"].as_str() {
                text
            } else {
                let bytes = row["bytes"].as_u64().ok_or_else(Failure::internal)? as usize;
                long = self.read_long_blank_statement(stage, slice, bytes)?;
                &long
            };
            let triple = NTriplesParser::new()
                .for_slice(text.as_bytes())
                .next()
                .ok_or_else(Failure::internal)?
                .map_err(|_| Failure::internal())?;
            let triple = triple.as_ref();
            let subject = match triple.subject {
                oxrdf::NamedOrBlankNodeRef::BlankNode(node) => labels[side][node.as_str()],
                _ => NAMED,
            };
            let object = match triple.object {
                oxrdf::TermRef::BlankNode(node) => labels[side][node.as_str()],
                _ => NAMED,
            };
            let node = row["node"].as_u64().ok_or_else(Failure::internal)? as usize;
            let component = index.components[side]
                .entry(root(&parents[side], node))
                .or_default();
            component.rows += 1;
            component.different |= row["shared"] != 1;
            let ground_bytes = triple_bytes(triple)
                - blank_nodes(triple)
                    .map(|label| label.as_str().len())
                    .sum::<usize>();
            let normalized = relabel(triple, |_| Some(BlankNodeRef::new_unchecked("x")))
                .ok_or_else(Failure::internal)?;
            // An exact named assertion starts with '<'.
            ground.push(format!("!{normalized}"));
            assertions.push((subject, object, ground_bytes));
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
             CROSS JOIN rdf_validation_named named
             WHERE named.stage_id=?1 AND named.statement=input.value
             ORDER BY CAST(input.key AS INTEGER)",
            &[json!(stage.id), json!(ground)],
        )?;
        if keys.len() != assertions.len() {
            return Err(Failure::internal());
        }
        let mut incidence = Vec::new();
        for (key, (subject, object, bytes)) in keys.into_iter().zip(assertions) {
            let key = key["term"].as_i64().ok_or_else(Failure::internal)?;
            index.add_assertion(side, key, subject, object, bytes, &mut incidence);
        }
        self.query(
            "INSERT INTO rdf_validation_blank(stage_id,side,node,statement,bytes,slice)
             SELECT ?1,?2,value->>0,value->>1,value->>2,?3 FROM json_each(?4)",
            &[
                json!(stage.id),
                json!(side),
                json!(slice),
                json!(json!(incidence).to_string()),
            ],
        )?;
        Ok(())
    }

    fn read_long_blank_statement(
        &self,
        stage: &Stage,
        slice: i64,
        bytes: usize,
    ) -> Result<String, Failure> {
        let mut statement = Vec::with_capacity(bytes);
        while statement.len() < bytes {
            let row = self
                .query(
                    "SELECT lower(hex(substr(CAST(statement AS BLOB),?3,?4))) AS raw
                   FROM rdf_validation_blank
                  WHERE stage_id=?1 AND slice=?2 AND statement>='<'",
                    &[
                        json!(stage.id),
                        json!(slice),
                        json!(statement.len() + 1),
                        json!(MAX_PART_BYTES),
                    ],
                )?
                .pop()
                .ok_or_else(Failure::internal)?;
            let raw = decode_rdf_window(&row)?;
            if raw.is_empty() {
                return Err(Failure::internal());
            }
            statement.extend(raw);
        }
        String::from_utf8(statement).map_err(|_| Failure::internal())
    }

    pub(super) fn compare_blank_components(
        &self,
        stage: &Stage,
        blank: &mut BlankProgress,
    ) -> Result<Option<bool>, Failure> {
        let index = blank.indexed.as_mut().ok_or_else(Failure::internal)?;
        let [left, right] = &mut index.components;
        let fingerprints = |components: &BTreeMap<usize, Component>| {
            let mut groups = BTreeMap::new();
            for component in components.values() {
                *groups.entry(component.fingerprint).or_insert(0) += 1;
            }
            groups
        };
        if fingerprints(left) != fingerprints(right) {
            return Ok(Some(false));
        }
        let labels = blank.labels.each_ref().map(|labels| {
            let mut ordered = vec![""; labels.len()];
            for (label, &node) in labels {
                ordered[node] = label.as_str();
            }
            ordered
        });
        let remaining = MAX_ISOMORPHISM_STEPS - blank.steps;
        let initial = remaining.min(MATCH_STEPS_PER_ADVANCE);
        let mut budget = SearchBudget::new(initial);
        for _ in 0..COMPONENTS_PER_ADVANCE {
            let Some((&left_node, left)) = left.range(index.left..).next() else {
                return Ok(Some(true));
            };
            let Some((&right_node, right)) = right
                .range_mut(index.right..)
                .find(|(_, right)| !right.matched && right.fingerprint == left.fingerprint)
            else {
                return Ok(Some(false));
            };
            index.right = right_node;
            let same_labels = !left.different
                && left.rows == right.rows
                && blank.labels[1]
                    .get(labels[0][left_node])
                    .is_some_and(|&node| root(&blank.parents[1], node) == right_node);
            let result = if same_labels {
                Some(true)
            } else if left.rows != right.rows {
                Some(false)
            } else {
                search::compare_pair(
                    self,
                    stage,
                    [left_node, right_node],
                    &blank.parents,
                    &labels,
                    &index.nodes,
                    &index.forest.edges,
                    &mut index.search,
                    &mut budget,
                )?
            };
            match result {
                None => {
                    let consumed = initial - budget.steps;
                    blank.steps += consumed;
                    return if consumed == 0 && initial == remaining && budget.waiting_for_steps {
                        Err(rdf_limit())
                    } else {
                        Ok(None)
                    };
                }
                Some(true) => {
                    right.matched = true;
                    index.left = left_node + 1;
                    index.right = 0;
                }
                Some(false) => index.right += 1,
            }
            index.search = Search::default();
            budget.clear_pages();
        }
        blank.steps += initial - budget.steps;
        Ok(None)
    }
}

impl Comparison {
    fn add_assertion(
        &mut self,
        side: usize,
        key: i64,
        subject: usize,
        object: usize,
        bytes: usize,
        incidence: &mut Vec<Value>,
    ) {
        let nodes = &mut self.nodes[side];
        if subject == object {
            nodes[subject].add(key, 3);
        } else {
            if subject != NAMED {
                nodes[subject].add(key, 1);
            }
            if object != NAMED {
                nodes[object].add(key, 2);
            }
            if side == 0 && subject != NAMED && object != NAMED {
                self.forest.join(subject, object);
            }
        }
        let first = if subject == NAMED { object } else { subject };
        incidence.push(json!([first, edge_key(first, key, subject, object), bytes]));
        if object != NAMED && object != first {
            incidence.push(json!([
                object,
                edge_key(object, key, subject, object),
                bytes
            ]));
        }
    }

    fn finish(&mut self, parents: &[Vec<usize>; 2]) -> Result<(), Failure> {
        for ((components, nodes), parents) in
            self.components.iter_mut().zip(&self.nodes).zip(parents)
        {
            let mut groups = BTreeMap::<usize, Vec<Fingerprint>>::new();
            for (node, fingerprint) in nodes.iter().copied().enumerate() {
                groups
                    .entry(root(parents, node))
                    .or_default()
                    .push(fingerprint);
            }
            for (node, mut fingerprints) in groups {
                fingerprints.sort_unstable();
                let mut hash = Sha256::new();
                for Fingerprint(degree, sum) in fingerprints {
                    hash.update((degree as u64).to_le_bytes());
                    for word in sum {
                        hash.update(word.to_le_bytes());
                    }
                }
                let bytes = hash.finalize();
                components
                    .get_mut(&node)
                    .ok_or_else(Failure::internal)?
                    .fingerprint = [
                    u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                    u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                ];
            }
        }
        Ok(())
    }
}
