use std::collections::HashMap;
use std::rc::Rc;

use super::*;

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Search {
    choices: Vec<usize>,
    candidate: usize,
    checked: Option<usize>,
    after: String,
    prepaid: usize,
}

pub(super) struct SearchBudget {
    pub(super) steps: usize,
    pub(super) waiting_for_steps: bool,
    rows: usize,
    pages: HashMap<(usize, String), Rc<Vec<Edge>>>,
}

impl SearchBudget {
    pub(super) fn new(steps: usize) -> Self {
        Self {
            steps,
            waiting_for_steps: false,
            rows: MAX_PART_STATEMENTS,
            pages: HashMap::new(),
        }
    }

    pub(super) fn clear_pages(&mut self) {
        self.pages.clear();
    }

    fn page(
        &mut self,
        operation: &Operation<'_>,
        stage: &Stage,
        node: usize,
        after: &str,
        remaining: usize,
    ) -> Result<Option<Rc<Vec<Edge>>>, Failure> {
        let key = (node, after.to_owned());
        if let Some(page) = self.pages.get(&key) {
            return Ok(Some(Rc::clone(page)));
        }
        let size = self.rows.min(remaining);
        if size == 0 {
            return Ok(None);
        }
        let rows = operation.query(
            "SELECT statement,bytes FROM rdf_validation_blank
              WHERE stage_id=?1 AND side=0 AND node=?2 AND statement>?3 AND statement<','
              ORDER BY statement LIMIT ?4",
            &[json!(stage.id), json!(node), json!(after), json!(size)],
        )?;
        if rows.len() != size {
            return Err(Failure::internal());
        }
        self.rows -= rows.len();
        let page = Rc::new(
            rows.into_iter()
                .map(Edge::from_row)
                .collect::<Result<_, _>>()?,
        );
        self.pages.insert(key, Rc::clone(&page));
        Ok(Some(page))
    }
}

struct Edge {
    cursor: String,
    key: i64,
    subject: usize,
    object: usize,
    bytes: usize,
}

impl Edge {
    fn from_row(mut row: Value) -> Result<Self, Failure> {
        let cursor = row["statement"].take();
        let Value::String(cursor) = cursor else {
            return Err(Failure::internal());
        };
        let mut fields = cursor.split(':').skip(1);
        let mut next = || fields.next().ok_or_else(Failure::internal);
        let key = next()?.parse().map_err(|_| Failure::internal())?;
        let subject = next()?.parse().map_err(|_| Failure::internal())?;
        let object = next()?.parse().map_err(|_| Failure::internal())?;
        Ok(Self {
            cursor,
            key,
            subject,
            object,
            bytes: row["bytes"].as_u64().ok_or_else(Failure::internal)? as usize,
        })
    }
}

pub(super) fn edge_key(owner: usize, key: i64, subject: usize, object: usize) -> String {
    format!("+{owner}:{key}:{subject}:{object}")
}

fn spend(steps: &mut usize, prepaid: &mut usize, cost: usize) -> bool {
    let remaining = cost - *prepaid;
    let spent = remaining.min(*steps);
    *steps -= spent;
    if spent == remaining {
        *prepaid = 0;
        true
    } else {
        *prepaid += spent;
        false
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compare_pair(
    operation: &Operation<'_>,
    stage: &Stage,
    components: [usize; 2],
    parents: &[Vec<usize>; 2],
    labels: &[Vec<&str>; 2],
    nodes: &[Vec<Fingerprint>; 2],
    edges: &[(usize, usize)],
    search: &mut Search,
    budget: &mut SearchBudget,
) -> Result<Option<bool>, Failure> {
    let mut buckets = BTreeMap::<Fingerprint, Vec<usize>>::new();
    for (node, &fingerprint) in nodes[1].iter().enumerate() {
        if root(&parents[1], node) == components[1] {
            buckets.entry(fingerprint).or_default().push(node);
        }
    }
    for candidates in buckets.values_mut() {
        candidates.sort_unstable_by_key(|&node| labels[1][node]);
    }
    let mut order = Vec::new();
    for (node, fingerprint) in nodes[0].iter().enumerate() {
        if root(&parents[0], node) != components[0] {
            continue;
        }
        let Some(candidates) = buckets.get(fingerprint) else {
            return Ok(Some(false));
        };
        order.push((node, candidates.as_slice()));
    }
    order.sort_unstable_by_key(|&(node, candidates)| {
        (
            candidates.len(),
            std::cmp::Reverse(nodes[0][node].0),
            labels[0][node],
        )
    });
    let node_count = order.len();
    let order = connected_order(order, edges, nodes[0].len());
    if order.len() != node_count {
        return Err(Failure::internal());
    }
    let mut mapping = vec![None; nodes[0].len()];
    let mut occupied = vec![false; nodes[1].len()];
    for (&(node, candidates), &choice) in order.iter().zip(&search.choices) {
        let candidate = *candidates.get(choice).ok_or_else(Failure::internal)?;
        mapping[node] = Some(candidate);
        occupied[candidate] = true;
    }
    loop {
        let Some(&(node, candidates)) = order.get(search.choices.len()) else {
            return Ok(Some(true));
        };
        let Some(&candidate) = candidates.get(search.candidate) else {
            let Some(previous) = search.choices.pop() else {
                return Ok(Some(false));
            };
            let node = order[search.choices.len()].0;
            let old = mapping[node].take().ok_or_else(Failure::internal)?;
            occupied[old] = false;
            search.candidate = previous + 1;
            search.checked = None;
            search.after.clear();
            continue;
        };
        if search.checked.is_none() {
            let cost = 1 + (labels[0][node].len() + labels[1][candidate].len()) / 128;
            if !spend(&mut budget.steps, &mut search.prepaid, cost) {
                budget.waiting_for_steps = true;
                return Ok(None);
            }
            if occupied[candidate] {
                search.candidate += 1;
                continue;
            }
            search.checked = Some(0);
        }
        mapping[node] = Some(candidate);
        let checked = search.checked.ok_or_else(Failure::internal)?;
        let degree = nodes[0][node].0;
        if checked == degree {
            occupied[candidate] = true;
            search.choices.push(search.candidate);
            search.candidate = 0;
            search.checked = None;
            search.after.clear();
            continue;
        }
        let Some(page) = budget.page(operation, stage, node, &search.after, degree - checked)?
        else {
            return Ok(None);
        };
        match check_page(operation, stage, &page, &mapping, labels, search, budget)? {
            Some(true) => {}
            Some(false) => {
                mapping[node] = None;
                search.candidate += 1;
                search.checked = None;
                search.after.clear();
            }
            None => return Ok(None),
        }
    }
}

fn connected_order<'a>(
    order: Vec<(usize, &'a [usize])>,
    edges: &[(usize, usize)],
    nodes: usize,
) -> Vec<(usize, &'a [usize])> {
    let mut ranks = vec![None; nodes];
    for (rank, &(node, _)) in order.iter().enumerate() {
        ranks[node] = Some(rank);
    }
    let mut adjacent = vec![Vec::new(); order.len()];
    for &(left, right) in edges {
        if let (Some(left), Some(right)) = (ranks[left], ranks[right]) {
            adjacent[left].push(right);
            adjacent[right].push(left);
        }
    }
    for neighbors in &mut adjacent {
        neighbors.sort_unstable_by(|a, b| b.cmp(a));
    }
    let mut pending = vec![0];
    let mut visited = vec![false; order.len()];
    let mut connected = Vec::with_capacity(order.len());
    while let Some(rank) = pending.pop() {
        if !visited[rank] {
            visited[rank] = true;
            connected.push(order[rank]);
            pending.extend(adjacent[rank].iter().copied());
        }
    }
    connected
}

fn check_page(
    operation: &Operation<'_>,
    stage: &Stage,
    page: &[Edge],
    mapping: &[Option<usize>],
    labels: &[Vec<&str>; 2],
    search: &mut Search,
    budget: &mut SearchBudget,
) -> Result<Option<bool>, Failure> {
    let map = |node| {
        if node == NAMED {
            Some(NAMED)
        } else {
            mapping[node]
        }
    };
    let label_bytes =
        |side: usize, node: usize| labels[side].get(node).map_or(0, |label| label.len());
    let mut checks = Vec::new();
    let mut settlements = Vec::new();
    let mut steps = budget.steps;
    let mut prepaid = search.prepaid;
    for (offset, edge) in page.iter().enumerate() {
        let mapped = map(edge.subject).zip(map(edge.object));
        let blank_bytes = label_bytes(0, edge.subject) + label_bytes(0, edge.object);
        let cost = 1
            + blank_bytes / 128
            + mapped.map_or(0, |(subject, object)| {
                1 + (edge.bytes + label_bytes(1, subject) + label_bytes(1, object)) / 128
            });
        if !spend(&mut steps, &mut prepaid, cost) {
            break;
        }
        settlements.push(steps);
        if let Some((subject, object)) = mapped {
            let first = if subject == NAMED { object } else { subject };
            checks.push(json!([offset, edge_key(first, edge.key, subject, object)]));
        }
    }
    if !checks.is_empty() {
        let row = operation
            .query(
                "SELECT min(test.value->>0) AS missing FROM json_each(?2) test
              WHERE NOT EXISTS (
                SELECT 1 FROM rdf_validation_blank current
                 WHERE current.stage_id=?1 AND current.side=1
                   AND current.statement=test.value->>1
              )",
                &[json!(stage.id), json!(json!(checks).to_string())],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if let Some(offset) = row["missing"].as_u64() {
            budget.steps = settlements[offset as usize];
            search.prepaid = 0;
            return Ok(Some(false));
        }
    }
    if let Some(last) = settlements.len().checked_sub(1) {
        search.after.clone_from(&page[last].cursor);
        search.checked = Some(search.checked.ok_or_else(Failure::internal)? + settlements.len());
    }
    budget.steps = steps;
    search.prepaid = prepaid;
    if settlements.len() == page.len() {
        Ok(Some(true))
    } else {
        budget.waiting_for_steps = true;
        Ok(None)
    }
}
