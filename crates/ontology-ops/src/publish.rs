//! Ontology canonicalization, history manifest/shard helpers, and signed
//! publication readback verification matching `deploy/cloudflare/publish_ontology.py`.

use std::collections::{BTreeMap, BTreeSet};

use oxrdf::{BlankNode, Graph, NamedNodeRef, NamedOrBlankNode, Term, Triple};
use oxttl::TurtleParser;
use serde_json::Value;

use crate::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::{is_valid_git_sha, is_valid_sha256, sha256_hex},
};

pub const HISTORY_DEST: &str = "/history/repository/";
pub const REPOSITORY_SPEC_DEST: &str = "/spec/repository/";
pub const HISTORY_V1: &str = "urn:tixology:repository-history:v1:";
pub const HISTORY_MANIFEST_IRI: &str = "urn:tixology:repository-history:v1:manifest";
pub const HISTORY_DESCRIPTOR_IRI: &str = "urn:tixology:repository-history:v1:descriptor";
pub const MAX_SHARDS: usize = 64;
pub const MAX_RAW_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_COMPONENT_BLANKS: usize = 8;

const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

pub fn official_origin(url: &str) -> bool {
    let trimmed = url.trim_end_matches(".git").to_ascii_lowercase();
    matches!(
        trimmed.as_str(),
        "git@github.com:epiphytic/tixology" | "https://github.com/epiphytic/tixology"
    )
}

pub fn manifest_source(source: &str) -> String {
    let suffix = source.strip_prefix("history-").unwrap_or(source);
    format!("history-v1-manifest-{suffix}")
}

pub fn shard_source(digest: &str) -> String {
    format!("history-v1-shard-{digest}")
}

fn format_nt_term(term: &Term) -> String {
    match term {
        Term::NamedNode(n) => format!("<{}>", n.as_str()),
        Term::BlankNode(b) => format!("_:{}", b.as_str()),
        Term::Literal(l) => {
            let mut escaped = String::with_capacity(l.value().len() + 2);
            escaped.push('"');
            for ch in l.value().chars() {
                match ch {
                    '\\' => escaped.push_str("\\\\"),
                    '"' => escaped.push_str("\\\""),
                    '\n' => escaped.push_str("\\n"),
                    '\r' => escaped.push_str("\\r"),
                    '\t' => escaped.push_str("\\u0009"),
                    c if (c as u32) < 0x20 => {
                        escaped.push_str(&format!("\\u{:04x}", c as u32));
                    }
                    c => escaped.push(c),
                }
            }
            escaped.push('"');
            if let Some(lang) = l.language() {
                escaped.push('@');
                escaped.push_str(&lang.to_ascii_lowercase());
            } else if l.datatype().as_str() != XSD_STRING {
                escaped.push_str("^^<");
                escaped.push_str(l.datatype().as_str());
                escaped.push('>');
            }
            escaped
        }
    }
}

/// RDFLib 7.4.0-exact `Literal._quote_encode()` + `n3()` formatting used strictly
/// for `Color.hash_color()` parity (keeps raw tabs & control chars, triple-quotes
/// strings containing `\n`).
fn format_rdflib_n3_term(term: &Term) -> String {
    match term {
        Term::NamedNode(n) => format!("<{}>", n.as_str()),
        Term::BlankNode(b) => format!("_:{}", b.as_str()),
        Term::Literal(l) => {
            let val = l.value();
            let quoted = if val.contains('\n') {
                let mut enc = val.replace('\\', "\\\\");
                if enc.contains("\"\"\"") {
                    enc = enc.replace("\"\"\"", "\\\"\\\"\\\"");
                }
                let bytes = enc.as_bytes();
                if bytes.len() >= 2
                    && bytes[bytes.len() - 1] == b'"'
                    && bytes[bytes.len() - 2] != b'\\'
                {
                    enc.pop();
                    enc.push_str("\\\"");
                }
                format!("\"\"\"{}\"\"\"", enc.replace('\r', "\\r"))
            } else {
                let enc = val
                    .replace('\n', "\\n")
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\r', "\\r");
                format!("\"{enc}\"")
            };
            if let Some(lang) = l.language() {
                format!("{quoted}@{}", lang.to_ascii_lowercase())
            } else if l.datatype().as_str() != XSD_STRING {
                format!("{quoted}^^<{}>", l.datatype().as_str())
            } else {
                quoted
            }
        }
    }
}

fn format_nt_statement(triple: &Triple) -> String {
    let subj = match &triple.subject {
        NamedOrBlankNode::NamedNode(n) => format!("<{}>", n.as_str()),
        NamedOrBlankNode::BlankNode(b) => format!("_:{}", b.as_str()),
    };
    let pred = format!("<{}>", triple.predicate.as_str());
    let obj = format_nt_term(&triple.object);
    format!("{subj} {pred} {obj} .\n")
}

/// Parse Turtle bytes into an ordered `Vec<Triple>`, replacing parser blank-node
/// IDs deterministically in parse order (`b0`, `b1`, ...) like Python `HistoryGraph`.
pub fn parse_turtle_triples(raw: &[u8]) -> OntologyResult<Vec<Triple>> {
    let mut blanks: BTreeMap<String, BlankNode> = BTreeMap::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for triple_res in TurtleParser::new().for_slice(raw) {
        let triple = triple_res.map_err(|_| {
            OntologyOpsError::new("invalid_turtle", "failed to parse Turtle ontology graph")
        })?;
        let subject = match triple.subject {
            NamedOrBlankNode::NamedNode(n) => NamedOrBlankNode::NamedNode(n),
            NamedOrBlankNode::BlankNode(b) => {
                let next_idx = blanks.len();
                let mapped = blanks
                    .entry(b.as_str().to_owned())
                    .or_insert_with(|| BlankNode::new_unchecked(format!("b{next_idx}")))
                    .clone();
                NamedOrBlankNode::BlankNode(mapped)
            }
        };
        let object = match triple.object {
            Term::BlankNode(b) => {
                let next_idx = blanks.len();
                let mapped = blanks
                    .entry(b.as_str().to_owned())
                    .or_insert_with(|| BlankNode::new_unchecked(format!("b{next_idx}")))
                    .clone();
                Term::BlankNode(mapped)
            }
            other => other,
        };
        let norm = Triple::new(subject, triple.predicate, object);
        let key = (
            norm.subject.to_string(),
            norm.predicate.to_string(),
            norm.object.to_string(),
        );
        if seen.insert(key) {
            out.push(norm);
        }
    }
    Ok(out)
}

/// Parse Turtle bytes into an `oxrdf::Graph` with deterministic blank labels.
pub fn parse_turtle_graph(raw: &[u8]) -> OntologyResult<Graph> {
    let mut graph = Graph::new();
    for t in parse_turtle_triples(raw)? {
        graph.insert(&t);
    }
    Ok(graph)
}

fn triple_blanks(t: &Triple) -> Vec<String> {
    let mut out = Vec::new();
    if let NamedOrBlankNode::BlankNode(b) = &t.subject {
        out.push(b.as_str().to_owned());
    }
    if let Term::BlankNode(b) = &t.object {
        out.push(b.as_str().to_owned());
    }
    out
}

fn scope_blanks(triples: &[Triple], prefix: &str) -> Vec<Triple> {
    let mut labels: BTreeSet<String> = BTreeSet::new();
    for t in triples {
        labels.extend(triple_blanks(t));
    }
    let map: BTreeMap<String, BlankNode> = labels
        .into_iter()
        .enumerate()
        .map(|(i, l)| (l, BlankNode::new_unchecked(format!("{prefix}{i}"))))
        .collect();
    triples
        .iter()
        .map(|t| {
            let s = match &t.subject {
                NamedOrBlankNode::BlankNode(b) => {
                    NamedOrBlankNode::BlankNode(map[b.as_str()].clone())
                }
                other => other.clone(),
            };
            let o = match &t.object {
                Term::BlankNode(b) => Term::BlankNode(map[b.as_str()].clone()),
                other => other.clone(),
            };
            Triple::new(s, t.predicate.clone(), o)
        })
        .collect()
}

/// Exact arbitrary-precision unsigned integer addition (little-endian base 2^64)
/// for RDFLib `Color.hash_color()` parity.
fn biguint_add_be32(acc: &mut Vec<u64>, be_bytes: &[u8; 32]) {
    let mut limbs = [0u64; 4];
    for (i, chunk) in be_bytes.chunks_exact(8).enumerate() {
        limbs[3 - i] = u64::from_be_bytes(chunk.try_into().unwrap());
    }
    if acc.len() < 4 {
        acc.resize(4, 0);
    }
    let mut carry = 0u128;
    for i in 0..acc.len() {
        let add = if i < 4 { limbs[i] as u128 } else { 0 };
        let sum = acc[i] as u128 + add + carry;
        acc[i] = sum as u64;
        carry = sum >> 64;
    }
    if carry > 0 {
        acc.push(carry as u64);
    }
}

fn biguint_to_hex(acc: &[u64]) -> String {
    let mut top = acc.len();
    while top > 0 && acc[top - 1] == 0 {
        top -= 1;
    }
    if top == 0 {
        return "0".to_owned();
    }
    let mut out = format!("{:x}", acc[top - 1]);
    for i in (0..top - 1).rev() {
        out.push_str(&format!("{:016x}", acc[i]));
    }
    out
}

fn rdflib_hash_str(s: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(s.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RdfColorKind {
    Fixed(String),
    Tuple(Vec<String>),
}

#[derive(Clone, Debug)]
struct RdfColor {
    nodes: Vec<String>,
    kind: RdfColorKind,
}

impl RdfColor {
    fn hash_color(&self) -> String {
        match &self.kind {
            RdfColorKind::Fixed(s) => s.clone(),
            RdfColorKind::Tuple(items) => {
                let mut acc = Vec::new();
                for item in items {
                    let h = rdflib_hash_str(item);
                    biguint_add_be32(&mut acc, &h);
                }
                biguint_to_hex(&acc)
            }
        }
    }

    fn key(&self) -> (usize, String) {
        (self.nodes.len(), self.hash_color())
    }

    fn discrete(&self) -> bool {
        self.nodes.len() == 1
    }

    fn is_bnode_color(&self) -> bool {
        matches!(self.kind, RdfColorKind::Tuple(_))
    }

    fn distinguish(&self, w: &RdfColor, comp: &[Triple]) -> Vec<RdfColor> {
        let w_hash = w.hash_color();
        let w_nodes: BTreeSet<&str> = w.nodes.iter().map(String::as_str).collect();
        let mut by_hash: BTreeMap<String, RdfColor> = BTreeMap::new();
        for n in &self.nodes {
            let mut new_items = match &self.kind {
                RdfColorKind::Tuple(items) => items.clone(),
                RdfColorKind::Fixed(_) => Vec::new(),
            };
            for node in &w_nodes {
                for t in comp {
                    let s_key = match &t.subject {
                        NamedOrBlankNode::BlankNode(b) => format!("_:{}", b.as_str()),
                        NamedOrBlankNode::NamedNode(nn) => format!("<{}>", nn.as_str()),
                    };
                    let o_key = format_rdflib_n3_term(&t.object);
                    let p_n3 = format!("<{}>", t.predicate.as_str());
                    if s_key == *n && o_key == *node {
                        new_items.push(format!("1 {p_n3} {w_hash}"));
                    }
                    if s_key == *node && o_key == *n {
                        new_items.push(format!("{w_hash} {p_n3} 3"));
                    }
                }
            }
            let cand = RdfColor {
                nodes: Vec::new(),
                kind: RdfColorKind::Tuple(new_items),
            };
            let h = cand.hash_color();
            let entry = by_hash.entry(h).or_insert(cand);
            entry.nodes.push(n.clone());
        }
        by_hash.into_values().collect()
    }
}

fn rdflib_discrete(coloring: &[RdfColor]) -> bool {
    coloring.iter().all(RdfColor::discrete)
}

fn rdflib_refine(
    mut coloring: Vec<RdfColor>,
    mut sequence: Vec<RdfColor>,
    comp: &[Triple],
) -> Vec<RdfColor> {
    sequence.sort_by_key(|x| std::cmp::Reverse(x.key()));
    while let Some(w) = sequence.pop() {
        if rdflib_discrete(&coloring) {
            break;
        }
        let snapshot = coloring.clone();
        for c in snapshot {
            if c.nodes.len() > 1 || c.is_bnode_color() {
                let mut dist = c.distinguish(&w, comp);
                dist.sort_by_key(|x| std::cmp::Reverse(x.key()));
                if let Some(pos) = coloring
                    .iter()
                    .position(|x| x.nodes == c.nodes && x.kind == c.kind)
                {
                    coloring.remove(pos);
                }
                coloring.extend(dist.clone());
                if let Some(si) = sequence
                    .iter()
                    .position(|x| x.nodes == c.nodes && x.kind == c.kind)
                {
                    let tail = sequence.split_off(si + 1);
                    sequence.pop();
                    sequence.extend(dist);
                    sequence.extend(tail);
                } else {
                    let mut next_seq = if dist.len() > 1 {
                        dist[1..].to_vec()
                    } else {
                        Vec::new()
                    };
                    next_seq.extend(sequence);
                    sequence = next_seq;
                }
            }
        }
    }
    let mut combined: Vec<RdfColor> = Vec::new();
    let mut idx_by_hash: BTreeMap<String, usize> = BTreeMap::new();
    for c in coloring {
        let h = c.hash_color();
        if let Some(&idx) = idx_by_hash.get(&h) {
            combined[idx].nodes.extend(c.nodes);
        } else {
            idx_by_hash.insert(h, combined.len());
            combined.push(c);
        }
    }
    combined
}

fn rdflib_individuate(color: &mut RdfColor, individual: &str) -> RdfColor {
    let mut new_items = match &color.kind {
        RdfColorKind::Tuple(items) => items.clone(),
        RdfColorKind::Fixed(_) => Vec::new(),
    };
    new_items.push(format!("{}", color.nodes.len()));
    if let Some(pos) = color.nodes.iter().position(|n| n == individual) {
        color.nodes.remove(pos);
    }
    RdfColor {
        nodes: vec![individual.to_owned()],
        kind: RdfColorKind::Tuple(new_items),
    }
}

fn rdflib_traces(coloring: &[RdfColor], comp: &[Triple]) -> Vec<RdfColor> {
    if rdflib_discrete(coloring) {
        return coloring.to_vec();
    }
    let mut best: Vec<Vec<RdfColor>> = Vec::new();
    let mut best_score: Option<Vec<(usize, String)>> = None;
    for (ci, c) in coloring.iter().enumerate() {
        if c.discrete() {
            continue;
        }
        for candidate in &c.nodes {
            let mut copy = coloring.to_vec();
            let new_color = rdflib_individuate(&mut copy[ci], candidate);
            copy.push(new_color.clone());
            let refined = rdflib_refine(copy, vec![new_color], comp);
            let score: Vec<(usize, String)> = refined.iter().map(RdfColor::key).collect();
            match &best_score {
                None => {
                    best_score = Some(score);
                    best = vec![refined];
                }
                Some(prev) if score > *prev => {
                    best_score = Some(score);
                    best = vec![refined];
                }
                Some(prev) if score == *prev => {
                    best.push(refined);
                }
                Some(_) => {}
            }
        }
    }
    if let Some(d) = best.iter().find(|x| rdflib_discrete(x)) {
        return d.clone();
    }
    let mut chosen = best[0].clone();
    for b in best {
        let next = rdflib_traces(&b, comp);
        if rdflib_discrete(&next) {
            chosen = next;
            break;
        }
    }
    chosen
}

/// Canonicalize a blank-node connected component matching Python
/// `rdflib.compare.to_canonical_graph` + `publish_ontology.py:scope_blanks(..., "b")`.
fn canonicalize_blank_component(comp: &[Triple]) -> OntologyResult<Vec<Triple>> {
    let mut bnodes: BTreeSet<String> = BTreeSet::new();
    let mut others: BTreeSet<String> = BTreeSet::new();
    for t in comp {
        let s_n3 = match &t.subject {
            NamedOrBlankNode::BlankNode(b) => format!("_:{}", b.as_str()),
            NamedOrBlankNode::NamedNode(nn) => format!("<{}>", nn.as_str()),
        };
        let o_n3 = format_rdflib_n3_term(&t.object);
        let p_n3 = format!("<{}>", t.predicate.as_str());
        if matches!(t.subject, NamedOrBlankNode::BlankNode(_)) {
            bnodes.insert(s_n3);
        } else {
            others.insert(s_n3);
        }
        others.insert(p_n3);
        if matches!(t.object, Term::BlankNode(_)) {
            bnodes.insert(o_n3);
        } else {
            others.insert(o_n3);
        }
    }
    if bnodes.len() > MAX_COMPONENT_BLANKS {
        return Err(OntologyOpsError::new(
            "canonicalization_limit",
            "blank-node component exceeds the canonicalization limit",
        ));
    }
    let mut initial = Vec::with_capacity(1 + others.len());
    initial.push(RdfColor {
        nodes: bnodes.into_iter().collect(),
        kind: RdfColorKind::Tuple(Vec::new()),
    });
    for x in others {
        initial.push(RdfColor {
            nodes: vec![x.clone()],
            kind: RdfColorKind::Fixed(x),
        });
    }
    let seq = initial.clone();
    let mut coloring = rdflib_refine(initial, seq, comp);
    if !rdflib_discrete(&coloring) {
        coloring = rdflib_traces(&coloring, comp);
    }
    let mut cb_labels: BTreeMap<String, String> = BTreeMap::new();
    for c in coloring {
        if c.is_bnode_color()
            && let Some(node) = c.nodes.first()
        {
            cb_labels.insert(node.clone(), format!("cb{}", c.hash_color()));
        }
    }
    let mapped: Vec<Triple> = comp
        .iter()
        .map(|t| {
            let s = match &t.subject {
                NamedOrBlankNode::BlankNode(b) => {
                    let key = format!("_:{}", b.as_str());
                    NamedOrBlankNode::BlankNode(BlankNode::new_unchecked(cb_labels[&key].clone()))
                }
                other => other.clone(),
            };
            let o = match &t.object {
                Term::BlankNode(b) => {
                    let key = format!("_:{}", b.as_str());
                    Term::BlankNode(BlankNode::new_unchecked(cb_labels[&key].clone()))
                }
                other => other.clone(),
            };
            Triple::new(s, t.predicate.clone(), o)
        })
        .collect();
    Ok(scope_blanks(&mapped, "b"))
}

/// Produce deterministic canonical N-Triples bytes for a slice of triples,
/// matching Python `publish_ontology.py:canonical_graph_bytes`.
pub fn canonical_triples_bytes(triples: &[Triple]) -> OntologyResult<Vec<u8>> {
    let mut ground_lines: Vec<String> = Vec::new();
    let mut incident: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut blank_triple_indices = Vec::new();

    for (idx, t) in triples.iter().enumerate() {
        let bs = triple_blanks(t);
        if bs.is_empty() {
            ground_lines.push(format_nt_statement(t));
        } else {
            blank_triple_indices.push(idx);
            for b in bs {
                incident.entry(b).or_default().push(idx);
            }
        }
    }

    let mut visited_triples: BTreeSet<usize> = BTreeSet::new();
    let mut canonical_components: Vec<(Vec<u8>, Vec<Triple>)> = Vec::new();
    for start_idx in blank_triple_indices {
        if !visited_triples.insert(start_idx) {
            continue;
        }
        let mut stack = vec![start_idx];
        let mut comp_triples = Vec::new();
        while let Some(idx) = stack.pop() {
            let t = &triples[idx];
            comp_triples.push(t.clone());
            for b in triple_blanks(t) {
                if let Some(adj) = incident.get(&b) {
                    for &next_idx in adj {
                        if visited_triples.insert(next_idx) {
                            stack.push(next_idx);
                        }
                    }
                }
            }
        }
        let canon = canonicalize_blank_component(&comp_triples)?;
        let mut comp_lines: Vec<String> = canon.iter().map(format_nt_statement).collect();
        comp_lines.sort();
        let raw_comp: Vec<u8> = comp_lines.concat().into_bytes();
        canonical_components.push((raw_comp, canon));
    }

    canonical_components.sort_by(|a, b| a.0.cmp(&b.0));
    for (comp_idx, (raw_comp, _)) in canonical_components.into_iter().enumerate() {
        // Match publish_ontology.py:92: history_graph(raw) re-numbers blanks in parse order
        // of the sorted canonical component N-Triples before applying the c{i}b prefix.
        let reparsed = parse_turtle_triples(&raw_comp)?;
        let scoped = scope_blanks(&reparsed, &format!("c{comp_idx}b"));
        for t in scoped {
            ground_lines.push(format_nt_statement(&t));
        }
    }

    ground_lines.sort();
    ground_lines.dedup();
    Ok(ground_lines.concat().into_bytes())
}

/// Parse Turtle bytes and emit deterministic canonical N-Triples bytes.
pub fn canonical_graph_bytes(raw: &[u8]) -> OntologyResult<Vec<u8>> {
    let triples = parse_turtle_triples(raw)?;
    canonical_triples_bytes(&triples)
}

pub type HistoryManifest = (usize, String, Vec<(String, usize)>);

/// Decode a `history-v1-manifest-*` Turtle document matching
/// Python `publish_ontology.py:decode_history_manifest`.
pub fn decode_history_manifest(source: &str, raw: &[u8]) -> OntologyResult<HistoryManifest> {
    let triples = parse_turtle_triples(raw)?;
    let expected_s = NamedNodeRef::new_unchecked(HISTORY_MANIFEST_IRI);
    let expected_p = NamedNodeRef::new_unchecked(HISTORY_DESCRIPTOR_IRI);
    if triples.len() != 1
        || triples[0].subject.as_ref() != expected_s.into()
        || triples[0].predicate.as_ref() != expected_p
    {
        return Err(OntologyOpsError::new(
            "invalid_history",
            "invalid history manifest",
        ));
    }
    let Term::Literal(lit) = &triples[0].object else {
        return Err(OntologyOpsError::new(
            "invalid_history",
            "invalid history manifest descriptor",
        ));
    };
    if lit.language().is_some() || lit.datatype().as_str() != XSD_STRING {
        return Err(OntologyOpsError::new(
            "invalid_history",
            "invalid history manifest descriptor literal",
        ));
    }
    let descriptor: Value = serde_json::from_str(lit.value())?;
    let Some(arr) = descriptor.as_array() else {
        return Err(OntologyOpsError::new(
            "invalid_history",
            "invalid history manifest descriptor",
        ));
    };
    if arr.len() != 4 {
        return Err(OntologyOpsError::new(
            "invalid_history",
            "invalid history manifest descriptor",
        ));
    }
    let binding = arr[0].as_str().unwrap_or("");
    let total = arr[1]
        .as_u64()
        .ok_or_else(|| OntologyOpsError::new("invalid_history", "invalid manifest total"))?
        as usize;
    let graph_sha = arr[2].as_str().unwrap_or("");
    let shards_val = arr[3]
        .as_array()
        .ok_or_else(|| OntologyOpsError::new("invalid_history", "invalid manifest shards"))?;
    if binding != source
        || total < 1
        || !is_valid_sha256(graph_sha)
        || shards_val.is_empty()
        || shards_val.len() > MAX_SHARDS
    {
        return Err(OntologyOpsError::new(
            "invalid_history",
            "invalid history manifest descriptor",
        ));
    }
    let mut shards = Vec::with_capacity(shards_val.len());
    let mut sum = 0usize;
    for item in shards_val {
        let Some(pair) = item.as_array() else {
            return Err(OntologyOpsError::new(
                "invalid_history",
                "invalid shard descriptor entry",
            ));
        };
        if pair.len() != 2 {
            return Err(OntologyOpsError::new(
                "invalid_history",
                "invalid shard descriptor entry",
            ));
        }
        let sha = pair[0]
            .as_str()
            .filter(|s| is_valid_sha256(s))
            .ok_or_else(|| OntologyOpsError::new("invalid_history", "invalid shard digest"))?;
        let count = pair[1]
            .as_u64()
            .ok_or_else(|| OntologyOpsError::new("invalid_history", "invalid shard count"))?
            as usize;
        if count == 0 || count > total {
            return Err(OntologyOpsError::new(
                "invalid_history",
                "invalid shard count",
            ));
        }
        sum = sum
            .checked_add(count)
            .ok_or_else(|| OntologyOpsError::new("invalid_history", "shard count overflow"))?;
        shards.push((sha.to_owned(), count));
    }
    if sum != total {
        return Err(OntologyOpsError::new(
            "invalid_history",
            "history manifest shard total mismatch",
        ));
    }
    Ok((total, graph_sha.to_owned(), shards))
}

/// Reconstruct a `history-v1-*` sharded history graph and verify shard digests,
/// triple counts, non-overlap, total count, and final canonical graph digest.
pub fn reconstruct(
    source: &str,
    manifest_raw: &[u8],
    mut fetch: impl FnMut(&str) -> OntologyResult<Vec<u8>>,
) -> OntologyResult<Vec<u8>> {
    let (total, graph_sha, shards) = decode_history_manifest(source, manifest_raw)?;
    let mut verified: BTreeMap<String, Vec<Triple>> = BTreeMap::new();
    let mut complete_triples: Vec<Triple> = Vec::new();
    let mut complete_set: BTreeSet<(String, String, String)> = BTreeSet::new();

    for (index, (sha, count)) in shards.into_iter().enumerate() {
        if !verified.contains_key(&sha) {
            let read = fetch(&shard_source(&sha))?;
            let triples = parse_turtle_triples(&read)?;
            if triples.is_empty() || sha256_hex(&canonical_triples_bytes(&triples)?) != sha {
                return Err(OntologyOpsError::new(
                    "digest_mismatch",
                    "history snapshot incomplete for this identity: shard digest mismatch",
                ));
            }
            verified.insert(sha.clone(), triples);
        }
        let shard_triples = &verified[&sha];
        if shard_triples.len() != count {
            return Err(OntologyOpsError::new(
                "invalid_history",
                "history shard count does not match the manifest",
            ));
        }
        for triple in scope_blanks(shard_triples, &format!("s{index}b")) {
            let key = (
                triple.subject.to_string(),
                triple.predicate.to_string(),
                triple.object.to_string(),
            );
            if !complete_set.insert(key) {
                return Err(OntologyOpsError::new(
                    "invalid_history",
                    "history snapshot has overlapping shards",
                ));
            }
            complete_triples.push(triple);
        }
    }
    let raw = canonical_triples_bytes(&complete_triples)?;
    if complete_triples.len() != total || sha256_hex(&raw) != graph_sha {
        return Err(OntologyOpsError::new(
            "digest_mismatch",
            "history snapshot graph does not match the manifest",
        ));
    }
    Ok(raw)
}

/// Validate the exact 3-row readback output emitted by `publish_ontology.py`.
pub fn verified_rows(raw: &str, tip: &str) -> OntologyResult<Vec<Value>> {
    if !is_valid_git_sha(tip) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "expected complete 40-char Git commit ID",
        ));
    }
    let rows: Vec<Value> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    if rows.len() != 3 {
        return Err(OntologyOpsError::new(
            "incomplete_readback",
            "incomplete signed publication readback",
        ));
    }
    let first_source = rows[0].get("source").and_then(Value::as_str).unwrap_or("");
    let history_ok = first_source.strip_prefix("history-").is_some_and(|hex12| {
        hex12.len() == 12
            && hex12
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !history_ok
        || rows[1].get("source").and_then(Value::as_str) != Some("vocabulary")
        || rows[2].get("source").and_then(Value::as_str) != Some("specification")
    {
        return Err(OntologyOpsError::new(
            "incomplete_readback",
            "unexpected readback source sequence",
        ));
    }
    let mut out = Vec::with_capacity(3);
    for row in &rows {
        let rev = row.get("revision").and_then(Value::as_str).unwrap_or("");
        let result = row.get("result").and_then(Value::as_str).unwrap_or("");
        let sha = row
            .get("graph_input_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        if rev != tip || !matches!(result, "published" | "verified") || !is_valid_sha256(sha) {
            return Err(OntologyOpsError::new(
                "incomplete_readback",
                "readback row failed verification",
            ));
        }
        out.push(serde_json::json!({
            "source": row["source"],
            "result": result,
            "graph_input_sha256": sha,
        }));
    }
    Ok(out)
}
