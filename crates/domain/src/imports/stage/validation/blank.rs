use std::collections::BTreeMap;

use oxrdf::{BlankNodeRef, Triple};

use super::*;
use crate::imports::rdf::{
    BlankSearch, MAX_ISOMORPHISM_STEPS, blank_component_fingerprint, search_blank_components,
};

const COMPONENTS_PER_ADVANCE: usize = 16;
const MATCH_STEPS_PER_ADVANCE: usize = 1024;

#[derive(Default, Deserialize, Serialize)]
pub(super) struct BlankProgress {
    labels: [BTreeMap<String, usize>; 2],
    parents: [Vec<usize>; 2],
    components: [Vec<Component>; 2],
    rows: [usize; 2],
    exact_after: i64,
    index_side: usize,
    index_node: usize,
    left: usize,
    right: usize,
    search: BlankSearch,
    steps: usize,
}

#[derive(Deserialize, Serialize)]
struct Component {
    node: usize,
    fingerprint: String,
    rows: usize,
    bytes: usize,
    matched: bool,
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

    fn members(&self, side: usize, node: usize) -> String {
        let parents = &self.parents[side];
        json!(
            (node..parents.len())
                .filter(|&n| root(parents, n) == node)
                .collect::<Vec<_>>()
        )
        .to_string()
    }
}

fn root(parents: &[usize], mut node: usize) -> usize {
    while parents[node] != node {
        node = parents[node];
    }
    node
}

struct SliceBudget {
    rows: usize,
    bytes: usize,
}

impl SliceBudget {
    fn new() -> Self {
        Self {
            rows: MAX_PART_STATEMENTS,
            bytes: MAX_PART_BYTES,
        }
    }

    fn take(&mut self, rows: usize, bytes: usize) -> Result<bool, Failure> {
        if rows > MAX_PART_STATEMENTS || bytes > MAX_PART_BYTES {
            return Err(rdf_limit());
        }
        if rows > self.rows || bytes > self.bytes {
            return Ok(false);
        }
        self.rows -= rows;
        self.bytes -= bytes;
        Ok(true)
    }
}

const COMPONENT_ROWS: &str = "FROM rdf_validation_blank WHERE stage_id=?1 AND side=?2
       AND node IN (SELECT value FROM json_each(?3))";

impl Operation<'_> {
    // Look for a changed exact assertion before constructing match candidates.
    // This also handles large components when the labels themselves agree.
    pub(super) fn compare_exact_blank_slice(
        &self,
        stage: &Stage,
        blank: &mut BlankProgress,
    ) -> Result<Option<bool>, Failure> {
        if blank.rows[0] != blank.rows[1] {
            return Ok(Some(false));
        }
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
        let mut budget = SliceBudget::new();
        for _ in 0..COMPONENTS_PER_ADVANCE {
            let side = blank.index_side;
            if side == 2 {
                return Ok(true);
            }
            let parents = &blank.parents[side];
            let Some(node) = (blank.index_node..parents.len()).find(|&n| parents[n] == n) else {
                blank.index_side += 1;
                blank.index_node = 0;
                continue;
            };
            let members = blank.members(side, node);
            let summary = self
                .query(
                    &format!(
                        "SELECT count(*) AS rows,coalesce(sum(bytes),0) AS bytes
                           FROM (SELECT bytes {COMPONENT_ROWS} LIMIT ?4)"
                    ),
                    &[
                        json!(stage.id),
                        json!(side),
                        json!(members),
                        json!(MAX_PART_STATEMENTS + 1),
                    ],
                )?
                .pop()
                .ok_or_else(Failure::internal)?;
            let rows = summary["rows"].as_u64().ok_or_else(Failure::internal)? as usize;
            let bytes = summary["bytes"].as_u64().ok_or_else(Failure::internal)? as usize;
            if !budget.take(rows, bytes)? {
                return Ok(false);
            }
            let document = self.component_document(stage, side, &members)?;
            let fingerprint = blank_component_fingerprint(&read_graph(&document)?)?;
            blank.components[side].push(Component {
                node,
                fingerprint,
                rows,
                bytes,
                matched: false,
            });
            blank.index_node = node + 1;
        }
        Ok(false)
    }

    pub(super) fn compare_blank_components(
        &self,
        stage: &Stage,
        blank: &mut BlankProgress,
    ) -> Result<Option<bool>, Failure> {
        let [left, right] = &blank.components;
        if left.len() != right.len() {
            return Ok(Some(false));
        }
        let mut budget = SliceBudget::new();
        let mut call_steps = MATCH_STEPS_PER_ADVANCE;
        for _ in 0..COMPONENTS_PER_ADVANCE {
            let Some(left) = blank.components[0].get(blank.left) else {
                return Ok(Some(true));
            };
            let Some((index, right)) = blank.components[1]
                .iter()
                .enumerate()
                .skip(blank.right)
                .find(|(_, right)| !right.matched && right.fingerprint == left.fingerprint)
            else {
                return Ok(Some(false));
            };
            if !budget.take(left.rows + right.rows, left.bytes + right.bytes)? {
                return Ok(None);
            }
            blank.right = index;
            let left =
                read_graph(&self.component_document(stage, 0, &blank.members(0, left.node))?)?;
            let right =
                read_graph(&self.component_document(stage, 1, &blank.members(1, right.node))?)?;
            let remaining = MAX_ISOMORPHISM_STEPS - blank.steps;
            let initial = remaining.min(call_steps);
            let mut steps = initial;
            let result = search_blank_components(&left, &right, &mut blank.search, &mut steps)?;
            let consumed = initial - steps;
            blank.steps += consumed;
            call_steps -= consumed;
            match result {
                None if consumed == 0 && initial == remaining => return Err(rdf_limit()),
                None => return Ok(None),
                Some(true) => {
                    blank.components[1][index].matched = true;
                    blank.left += 1;
                    blank.right = 0;
                }
                Some(false) => blank.right += 1,
            }
            blank.search = BlankSearch::default();
        }
        Ok(None)
    }

    fn component_document(
        &self,
        stage: &Stage,
        side: usize,
        members: &str,
    ) -> Result<String, Failure> {
        let rows = self.query(
            &format!("SELECT statement {COMPONENT_ROWS}"),
            &[json!(stage.id), json!(side), json!(members)],
        )?;
        let mut document = String::new();
        for row in rows {
            document.push_str(row["statement"].as_str().ok_or_else(Failure::internal)?);
        }
        Ok(document)
    }
}
