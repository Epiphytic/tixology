//! Ontology canonicalization, history manifest/shard helpers, and signed
//! publication readback verification matching `deploy/cloudflare/publish_ontology.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use oxrdf::{BlankNode, Graph, Literal, NamedNodeRef, NamedOrBlankNode, Term, Triple};
use oxttl::TurtleParser;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::{
        is_valid_git_sha, is_valid_sha256, local_git_env, run_with_deadline, sha256_hex,
    },
    transport::{
        CommittedSource, MAX_HISTORY_MANIFEST_BYTES, Preflight, STAGE_ROUTE, SignedHistory,
        SignedSource, SignedTransport, parse_preflight_response,
    },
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

pub const HISTORY_BUCKETS: usize = 16;
const MAX_STAGE_BYTES_V1: usize = 2 * 1024 * 1024;
const MAX_STAGE_STATEMENTS_V1: usize = 8192;
const GIT_TIMEOUT_SECS: u64 = 30;
const STAGE_TIMEOUT_SECS: u64 = 120;

fn run_git_bytes(repo: &Path, args: &[&str]) -> OntologyResult<Vec<u8>> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let env = local_git_env();
    let out = run_with_deadline(
        "git",
        &owned,
        Some(repo),
        Some(&env),
        None,
        std::time::Duration::from_secs(GIT_TIMEOUT_SECS),
    )?;
    if out.timed_out {
        return Err(OntologyOpsError::new("timeout", "git command timed out"));
    }
    if out.status != 0 {
        return Err(OntologyOpsError::new(
            "subprocess_failed",
            format!("git {} failed", args.join(" ")),
        ));
    }
    Ok(out.stdout)
}

fn run_git_trimmed(repo: &Path, args: &[&str]) -> OntologyResult<String> {
    let bytes = run_git_bytes(repo, args)?;
    Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
}

/// Verify repository is non-shallow and optionally enforce the official
/// `epiphytic/tixology` origin URL (matching `ontology_batch.py`).
pub fn check_official_repo_and_ancestry(
    repo: &Path,
    require_official_origin: bool,
) -> OntologyResult<()> {
    if run_git_trimmed(repo, &["rev-parse", "--is-shallow-repository"])? != "false" {
        return Err(OntologyOpsError::new(
            "shallow_repository",
            "fetch full main history before running ontology batch publication",
        ));
    }
    if require_official_origin {
        let origin_url = run_git_trimmed(repo, &["remote", "get-url", "origin"])?;
        if !official_origin(&origin_url) {
            return Err(OntologyOpsError::new(
                "invalid_origin",
                "use the official Epiphytic/tixology origin",
            ));
        }
    }
    Ok(())
}

/// Verify `origin/main` matches `expected_tip` via `ls-remote` (when required).
pub fn verify_remote_main(repo: &Path, expected_tip: &str) -> OntologyResult<()> {
    if !is_valid_git_sha(expected_tip) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "expected complete 40-char Git commit ID",
        ));
    }
    let adv = run_git_trimmed(
        repo,
        &["ls-remote", "--exit-code", "origin", "refs/heads/main"],
    )?;
    let parts: Vec<&str> = adv.split_whitespace().collect();
    if parts.len() != 2 || parts[1] != "refs/heads/main" || parts[0] != expected_tip {
        return Err(OntologyOpsError::new(
            "main_moved",
            "origin/main changed; fetch origin main and retry",
        ));
    }
    let local_ref = run_git_trimmed(repo, &["rev-parse", "origin/main"])?;
    if local_ref != expected_tip {
        return Err(OntologyOpsError::new(
            "main_moved",
            "local origin/main does not match advertised remote tip",
        ));
    }
    Ok(())
}

/// Compute pending ontology commits and phase-boundary flag between `last` and `tip`.
pub fn git_pending_ontology_changes(
    repo: &Path,
    last: &str,
    tip: &str,
) -> OntologyResult<(Vec<(String, i64)>, bool)> {
    if !is_valid_git_sha(last) || !is_valid_git_sha(tip) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "expected complete 40-char Git commit IDs",
        ));
    }
    let ancestry = run_git_trimmed(repo, &["rev-list", "--first-parent", tip])?;
    if !ancestry.lines().any(|line| line.trim() == last) {
        return Err(OntologyOpsError::new(
            "history_diverged",
            "verified commit left main history, reconcile manually",
        ));
    }
    let range = format!("{last}..{tip}");
    let ttl_log = run_git_trimmed(
        repo,
        &[
            "log",
            "--first-parent",
            "--format=%H %ct",
            &range,
            "--",
            ":(top,glob)docs/ontology/**/*.ttl",
        ],
    )?;
    let mut pending = Vec::new();
    for line in ttl_log.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((sha, ts_str)) = trimmed.split_once(' ') else {
            return Err(OntologyOpsError::new(
                "subprocess_failed",
                "unexpected git log format for ontology commits",
            ));
        };
        let ts = ts_str.parse::<i64>().map_err(|_| {
            OntologyOpsError::new("subprocess_failed", "invalid commit timestamp in git log")
        })?;
        pending.push((sha.to_owned(), ts));
    }
    let rel_log = run_git_trimmed(
        repo,
        &[
            "log",
            "--first-parent",
            "--format=%H %ct",
            &range,
            "--",
            ":(top,glob)releases/v*.md",
        ],
    )?;
    let phase_boundary = rel_log.lines().any(|l| !l.trim().is_empty());
    Ok((pending, phase_boundary))
}

/// Read all `docs/ontology/{family}.ttl` and `docs/ontology/{family}/*.ttl`
/// files present at exact Git `revision` (no working-tree contamination).
pub fn read_git_ontology_snapshot(
    repo: &Path,
    revision: &str,
    family: &str,
) -> OntologyResult<BTreeMap<String, Vec<u8>>> {
    if !is_valid_git_sha(revision) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "expected complete 40-char Git commit ID",
        ));
    }
    let mut files = BTreeMap::new();
    let mut total_bytes = 0usize;
    let root_path = format!("docs/ontology/{family}.ttl");
    let root_spec = format!("{revision}:{root_path}");
    let root_bytes = run_git_bytes(repo, &["show", &root_spec])?;
    total_bytes += root_bytes.len();
    if total_bytes > MAX_RAW_BYTES {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "ontology exceeds the raw input limit",
        ));
    }
    files.insert(root_path, root_bytes);

    if family != "vocabulary" {
        let dir_path = format!("docs/ontology/{family}");
        let listing = run_git_bytes(
            repo,
            &[
                "ls-tree",
                "-z",
                "--name-only",
                revision,
                &format!("{dir_path}/"),
            ],
        );
        if let Ok(raw_list) = listing {
            for entry in raw_list.split(|b| *b == 0) {
                if entry.is_empty() {
                    continue;
                }
                let rel = std::str::from_utf8(entry).map_err(|_| {
                    OntologyOpsError::new("invalid_input", "non-UTF-8 ontology module path")
                })?;
                if !rel.ends_with(".ttl") {
                    continue;
                }
                let spec = format!("{revision}:{rel}");
                let bytes = run_git_bytes(repo, &["show", &spec])?;
                total_bytes = total_bytes.checked_add(bytes.len()).ok_or_else(|| {
                    OntologyOpsError::new("invalid_input", "ontology size overflow")
                })?;
                if total_bytes > MAX_RAW_BYTES {
                    return Err(OntologyOpsError::new(
                        "invalid_input",
                        "ontology exceeds the raw input limit",
                    ));
                }
                files.insert(rel.to_owned(), bytes);
            }
        }
    }
    Ok(files)
}

/// Assemble the canonical N-Triples graph bytes for `family` at exact Git `revision`,
/// enforcing the reachable `owl:imports` closure and scoping blank nodes per module.
pub fn assemble_revision_graph(
    repo: &Path,
    revision: &str,
    family: &str,
) -> OntologyResult<Vec<u8>> {
    let files = read_git_ontology_snapshot(repo, revision, family)?;
    let (_reachable, triples) = crate::sync::collect_reachable_closure(family, &files)?;
    canonical_triples_bytes(&triples)
}

fn triple_components(triples: &[Triple]) -> Vec<Vec<Triple>> {
    let mut named = Vec::new();
    let mut incident: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut blank_indices = Vec::new();
    for (idx, t) in triples.iter().enumerate() {
        let bs = triple_blanks(t);
        if bs.is_empty() {
            named.push(vec![t.clone()]);
        } else {
            blank_indices.push(idx);
            for b in bs {
                incident.entry(b).or_default().push(idx);
            }
        }
    }
    let mut visited = BTreeSet::new();
    for start in blank_indices {
        if !visited.insert(start) {
            continue;
        }
        let mut stack = vec![start];
        let mut comp = Vec::new();
        while let Some(idx) = stack.pop() {
            let t = &triples[idx];
            comp.push(t.clone());
            for b in triple_blanks(t) {
                if let Some(adj) = incident.get(&b) {
                    for &next in adj {
                        if visited.insert(next) {
                            stack.push(next);
                        }
                    }
                }
            }
        }
        named.push(comp);
    }
    named
}

fn serialize_raw_triples(triples: &[Triple]) -> Vec<u8> {
    let mut lines: Vec<String> = triples.iter().map(format_nt_statement).collect();
    lines.sort();
    lines.concat().into_bytes()
}

pub fn pack_shard_groups(
    groups: Vec<Vec<Triple>>,
    limit: usize,
    fits: &mut dyn FnMut(&str, &[u8]) -> OntologyResult<bool>,
) -> OntologyResult<Vec<(String, Vec<u8>, usize)>> {
    if limit < 1 {
        return Err(OntologyOpsError::new(
            "history_shard_limit",
            "history snapshot exceeds the shard limit",
        ));
    }
    let placeholder = shard_source(&"0".repeat(64));
    let mut pending = vec![groups];
    let mut shards = Vec::new();
    while let Some(group) = pending.pop() {
        let flat: Vec<Triple> = group.iter().flat_map(|g| g.iter().cloned()).collect();
        let physical = serialize_raw_triples(&flat);
        if fits(&placeholder, &physical)? {
            let raw = canonical_triples_bytes(&flat)?;
            let sha = sha256_hex(&raw);
            if fits(&shard_source(&sha), &raw)? {
                shards.push((sha, raw, flat.len()));
                continue;
            }
        }
        if group.len() < 2 {
            return Err(OntologyOpsError::new(
                "history_shard_limit",
                "a history statement or blank-node component does not fit the publication limits",
            ));
        }
        let mid = group.len() / 2;
        let right = group[mid..].to_vec();
        let left = group[..mid].to_vec();
        pending.push(right);
        pending.push(left);
        if shards.len() + pending.len() > limit {
            return Err(OntologyOpsError::new(
                "history_shard_limit",
                "history snapshot exceeds the shard limit",
            ));
        }
    }
    Ok(shards)
}

pub fn pack_incremental_history(
    triples: &[Triple],
    fits: &mut dyn FnMut(&str, &[u8]) -> OntologyResult<bool>,
) -> OntologyResult<Vec<(String, Vec<u8>, usize)>> {
    let mut buckets: Vec<Vec<(Vec<u8>, Vec<Triple>)>> = vec![Vec::new(); HISTORY_BUCKETS];
    let comps = triple_components(triples);
    for group in comps {
        let raw = if group.len() == 1 && triple_blanks(&group[0]).is_empty() {
            format_nt_statement(&group[0]).into_bytes()
        } else {
            canonical_triples_bytes(&group)?
        };
        let digest = Sha256::digest(&raw);
        let bucket = (digest[0] as usize) % HISTORY_BUCKETS;
        buckets[bucket].push((raw, group));
    }
    let mut shards = Vec::new();
    for mut bucket in buckets {
        if bucket.is_empty() {
            continue;
        }
        bucket.sort_by(|a, b| a.0.cmp(&b.0));
        let groups: Vec<Vec<Triple>> = bucket.into_iter().map(|(_, g)| g).collect();
        match pack_shard_groups(groups, MAX_SHARDS.saturating_sub(shards.len()), fits) {
            Ok(mut part) => shards.append(&mut part),
            Err(err) if err.code == "history_shard_limit" => {
                // Fall back to bounded global packing matching publish_ontology.py.
                let mut all_groups = triple_components(triples);
                all_groups.sort_by_key(|g| serialize_raw_triples(g));
                return pack_shard_groups(all_groups, MAX_SHARDS, fits);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(shards)
}

/// Abstract staged Turtle preflight and signed import driver used by
/// `publish_revision_sources` (backed by `SubprocessStageImporter` in the CLI).
pub trait StageImportDriver {
    fn preflight(
        &mut self,
        destination: &str,
        source: &str,
        raw: &[u8],
        allow_overflow: bool,
    ) -> OntologyResult<Option<Preflight>>;

    #[allow(clippy::too_many_arguments)]
    fn import_staged(
        &mut self,
        destination: &str,
        source: &str,
        raw: &[u8],
        policy: &str,
        operation: &str,
        expected_version: i64,
    ) -> OntologyResult<()>;
}

/// Real subprocess implementation delegating to `<tix_bin> import turtle ...`.
pub struct SubprocessStageImporter {
    cli: Vec<String>,
}

impl SubprocessStageImporter {
    pub fn new(cli: Vec<String>) -> Self {
        Self { cli }
    }
}

/// Match Python `PACK_LIMIT` verbatim for `tix import turtle --preflight` exit code 2.
pub fn is_pack_limit_overflow(status: i32, stderr: &[u8]) -> bool {
    if status != 2 {
        return false;
    }
    let text = String::from_utf8_lossy(stderr);
    text.lines().any(|line| {
        let Some(rest) = line.strip_prefix("tix: ") else {
            return false;
        };
        if let Some(mid) = rest.strip_prefix("Turtle document exceeds ")
            && let Some(digits) = mid.strip_suffix(" distinct blank nodes")
        {
            return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        }
        if let Some(mid) = rest.strip_prefix("RDF packing v1 exceeds ")
            && let Some(digits) = mid.strip_suffix(" parts")
        {
            return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        }
        if let Some(mid) = rest.strip_prefix("RDF emitted statement ")
            && let Some((stmt_idx, tail)) = mid.split_once(" exceeds ")
            && let Some(encoded_bytes) = tail.strip_suffix(" encoded bytes")
        {
            return !stmt_idx.is_empty()
                && stmt_idx.bytes().all(|b| b.is_ascii_digit())
                && !encoded_bytes.is_empty()
                && encoded_bytes.bytes().all(|b| b.is_ascii_digit());
        }
        false
    })
}

impl StageImportDriver for SubprocessStageImporter {
    fn preflight(
        &mut self,
        destination: &str,
        source: &str,
        raw: &[u8],
        allow_overflow: bool,
    ) -> OntologyResult<Option<Preflight>> {
        let mut args: Vec<String> = self.cli[1..].to_vec();
        args.extend([
            "import".into(),
            "turtle".into(),
            destination.into(),
            source.into(),
            "-".into(),
            "--preflight".into(),
        ]);
        let out = run_with_deadline(
            &self.cli[0],
            &args,
            None,
            None,
            Some(raw),
            std::time::Duration::from_secs(STAGE_TIMEOUT_SECS),
        )?;
        if out.timed_out {
            return Err(OntologyOpsError::new(
                "timeout",
                "tix import turtle --preflight timed out",
            ));
        }
        if out.status != 0 {
            if allow_overflow && is_pack_limit_overflow(out.status, &out.stderr) {
                return Ok(None);
            }
            return Err(OntologyOpsError::new(
                "subprocess_failed",
                format!(
                    "tix import turtle --preflight failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        Ok(Some(parse_preflight_response(&out.stdout, raw)?))
    }

    fn import_staged(
        &mut self,
        destination: &str,
        source: &str,
        raw: &[u8],
        policy: &str,
        operation: &str,
        expected_version: i64,
    ) -> OntologyResult<()> {
        let mut args: Vec<String> = self.cli[1..].to_vec();
        args.extend([
            "import".into(),
            "turtle".into(),
            destination.into(),
            source.into(),
            "-".into(),
            "--policy".into(),
            policy.into(),
            "--operation".into(),
            operation.into(),
            "--expected-version".into(),
            expected_version.to_string(),
        ]);
        let out = run_with_deadline(
            &self.cli[0],
            &args,
            None,
            None,
            Some(raw),
            std::time::Duration::from_secs(STAGE_TIMEOUT_SECS),
        )?;
        if out.timed_out {
            return Err(OntologyOpsError::new(
                "timeout",
                "tix import turtle timed out",
            ));
        }
        if out.status != 0 {
            return Err(OntologyOpsError::new(
                "subprocess_failed",
                format!(
                    "tix import turtle failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        Ok(())
    }
}

fn check_committed(
    transport: &mut dyn SignedTransport,
    destination: &str,
    source: &str,
) -> OntologyResult<Option<CommittedSource>> {
    let mut src = SignedSource::new(transport, destination, source);
    match src.check(None) {
        Ok(proof) => Ok(Some(proof)),
        Err(err) if err.code == "source_not_found" => Ok(None),
        Err(err) => Err(err),
    }
}

fn history_source_fits(
    transport: &mut dyn SignedTransport,
    importer: &mut dyn StageImportDriver,
    revision: &str,
    source: &str,
    raw: &[u8],
) -> OntologyResult<bool> {
    if raw.len() > MAX_RAW_BYTES {
        return Ok(false);
    }
    let caps = transport.request("GET", STAGE_ROUTE, None)?;
    if caps.get("protocol").and_then(Value::as_str) != Some("rdf-stage-v1") {
        return Err(OntologyOpsError::new(
            "unsupported_profile",
            "repository history publication requires rdf-stage-v1",
        ));
    }
    let max_parts = caps
        .get("max_parts")
        .and_then(Value::as_i64)
        .filter(|v| *v >= 1)
        .ok_or_else(|| OntologyOpsError::new("unsupported_profile", "invalid max_parts"))?;
    let max_bytes = caps
        .get("max_bytes")
        .and_then(Value::as_i64)
        .filter(|v| *v >= 1)
        .ok_or_else(|| OntologyOpsError::new("unsupported_profile", "invalid max_bytes"))?
        .min(MAX_STAGE_BYTES_V1 as i64);
    let max_statements = caps
        .get("max_statements")
        .and_then(Value::as_i64)
        .filter(|v| *v >= 1)
        .ok_or_else(|| OntologyOpsError::new("unsupported_profile", "invalid max_statements"))?
        .min(MAX_STAGE_STATEMENTS_V1 as i64);
    let max_part_bytes = caps
        .get("max_part_bytes")
        .and_then(Value::as_i64)
        .filter(|v| *v >= 1)
        .ok_or_else(|| OntologyOpsError::new("unsupported_profile", "invalid max_part_bytes"))?;
    let max_begin_body = caps
        .get("manifest_wire")
        .and_then(|m| m.get("max_begin_body_bytes"))
        .and_then(Value::as_i64)
        .filter(|v| *v >= 1)
        .ok_or_else(|| {
            OntologyOpsError::new("unsupported_profile", "invalid max_begin_body_bytes")
        })?;
    let Some(packed) = importer.preflight(HISTORY_DEST, source, raw, true)? else {
        return Ok(false);
    };
    let total_bytes: i64 = packed.sizes.iter().map(|(b, _)| i64::from(*b)).sum();
    let total_stmts: i64 = packed.sizes.iter().map(|(_, s)| i64::from(*s)).sum();
    let biggest_part: i64 = packed
        .sizes
        .iter()
        .map(|(b, _)| i64::from(*b))
        .max()
        .unwrap_or(0);
    let envelope = json!({
        "destination": HISTORY_DEST,
        "source": source,
        "policy": "conflict_on_change",
        "operation": revision,
        "expected_version": i64::MAX,
        "manifest": packed.manifest,
    });
    let env_len = serde_json::to_vec(&envelope)?.len() as i64;
    Ok((packed.sizes.len() as i64) <= max_parts
        && total_bytes <= max_bytes
        && total_stmts <= max_statements
        && biggest_part <= max_part_bytes
        && env_len <= max_begin_body)
}

#[allow(clippy::too_many_arguments)]
fn reconcile_single_source(
    destination: &str,
    source: &str,
    raw: &[u8],
    revision: &str,
    transport: &mut dyn SignedTransport,
    importer: &mut dyn StageImportDriver,
    verify_revision: &mut dyn FnMut() -> OntologyResult<()>,
    before: Option<CommittedSource>,
    packed: Option<Preflight>,
) -> OntologyResult<&'static str> {
    let packed = match packed {
        Some(p) => p,
        None => importer
            .preflight(destination, source, raw, false)?
            .ok_or_else(|| {
                OntologyOpsError::new("invalid_preflight", "preflight returned no manifest")
            })?,
    };
    let before = match before {
        Some(b) => Some(b),
        None => check_committed(transport, destination, source)?,
    };
    if let Some(ref existing) = before
        && existing.sha256 == packed.sha256
    {
        return Ok("verified");
    }
    let immutable = destination == HISTORY_DEST;
    if before.is_some() && immutable {
        return Err(OntologyOpsError::new(
            "immutable_conflict",
            format!("immutable history source {source} has a different checksum"),
        ));
    }
    let version = before.as_ref().map_or(0, |b| b.version);
    verify_revision()?;
    let policy = if immutable {
        "conflict_on_change"
    } else {
        "trust_import"
    };
    let operation = if immutable {
        revision.to_owned()
    } else {
        format!("{revision}-{version}")
    };
    importer.import_staged(destination, source, raw, policy, &operation, version)?;
    let after = check_committed(transport, destination, source)?;
    match after {
        Some(ref proof) if proof.sha256 == packed.sha256 && proof.version > version => {
            Ok("published")
        }
        Some(ref proof) if proof.sha256 == packed.sha256 => Ok("verified"),
        _ => Err(OntologyOpsError::new(
            "readback_mismatch",
            format!("signed readback mismatch for {destination}{source}"),
        )),
    }
}

/// Native Rust equivalent of `deploy/cloudflare/publish_ontology.py`.
/// Publishes `history-<rev12>`, `vocabulary`, and `specification` at exact Git
/// `revision` and returns the 3 verified readback rows.
pub fn publish_revision_sources(
    repo: &Path,
    revision: &str,
    transport: &mut dyn SignedTransport,
    importer: &mut dyn StageImportDriver,
    verify_revision: &mut dyn FnMut() -> OntologyResult<()>,
) -> OntologyResult<Vec<Value>> {
    if !is_valid_git_sha(revision) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "expected complete 40-char Git commit ID",
        ));
    }
    let history_raw = assemble_revision_graph(repo, revision, "history")?;
    let vocab_raw = assemble_revision_graph(repo, revision, "vocabulary")?;
    let spec_raw = assemble_revision_graph(repo, revision, "specification")?;
    let history_name = format!("history-{}", &revision[..12]);

    // 1. History snapshot (direct if fits, else immutable v1 sharded manifest).
    let history_result = {
        let direct = check_committed(transport, HISTORY_DEST, &history_name)?;
        let manifest_name = manifest_source(&history_name);
        let manifest = check_committed(transport, HISTORY_DEST, &manifest_name)?;
        if direct.is_some() && manifest.is_some() {
            return Err(OntologyOpsError::new(
                "invalid_history",
                "both direct and manifest history sources exist",
            ));
        }
        if direct.is_some()
            || (manifest.is_none()
                && history_source_fits(transport, importer, revision, &history_name, &history_raw)?)
        {
            let packed = importer
                .preflight(HISTORY_DEST, &history_name, &history_raw, false)?
                .ok_or_else(|| {
                    OntologyOpsError::new("invalid_preflight", "missing history preflight")
                })?;
            let res = reconcile_single_source(
                HISTORY_DEST,
                &history_name,
                &history_raw,
                revision,
                transport,
                importer,
                verify_revision,
                direct,
                Some(packed.clone()),
            )?;
            let check = check_committed(transport, HISTORY_DEST, &history_name)?;
            if check.as_ref().is_none_or(|c| c.sha256 != packed.sha256) {
                return Err(OntologyOpsError::new(
                    "readback_mismatch",
                    "signed checksum of direct history differs from publication plan",
                ));
            }
            res
        } else {
            let expected = parse_turtle_triples(&history_raw)?;
            if expected.is_empty() {
                return Err(OntologyOpsError::new(
                    "invalid_history",
                    "empty history snapshot does not fit direct publication limits",
                ));
            }
            let shards = pack_incremental_history(&expected, &mut |src, raw| {
                history_source_fits(transport, importer, revision, src, raw)
            })?;
            let original = canonical_triples_bytes(&expected)?;
            let shard_desc: Vec<Value> = shards
                .iter()
                .map(|(sha, _, count)| json!([sha, count]))
                .collect();
            let descriptor = serde_json::to_string(&json!([
                history_name,
                expected.len(),
                sha256_hex(&original),
                shard_desc
            ]))?;
            let manifest_triple = Triple::new(
                NamedOrBlankNode::NamedNode(
                    NamedNodeRef::new_unchecked(HISTORY_MANIFEST_IRI).into(),
                ),
                NamedNodeRef::new_unchecked(HISTORY_DESCRIPTOR_IRI),
                Term::Literal(Literal::new_simple_literal(descriptor)),
            );
            let manifest_bytes = format_nt_statement(&manifest_triple).into_bytes();
            if manifest_bytes.len() > MAX_HISTORY_MANIFEST_BYTES
                || !history_source_fits(
                    transport,
                    importer,
                    revision,
                    &manifest_name,
                    &manifest_bytes,
                )?
            {
                return Err(OntologyOpsError::new(
                    "history_shard_limit",
                    "history manifest does not fit the publication limits",
                ));
            }
            let members: BTreeMap<String, Vec<u8>> = shards
                .iter()
                .map(|(sha, part, _)| (shard_source(sha), part.clone()))
                .collect();
            let rebuilt = reconstruct(&history_name, &manifest_bytes, |name| {
                members.get(name).cloned().ok_or_else(|| {
                    OntologyOpsError::source_not_found(format!("missing planned shard {name}"))
                })
            })?;
            if rebuilt != original {
                return Err(OntologyOpsError::new(
                    "readback_mismatch",
                    "planned history snapshot does not match reviewed graph",
                ));
            }
            let packed_manifest = importer
                .preflight(HISTORY_DEST, &manifest_name, &manifest_bytes, false)?
                .ok_or_else(|| {
                    OntologyOpsError::new("invalid_preflight", "missing manifest preflight")
                })?;
            if let Some(ref existing) = manifest
                && existing.sha256 != packed_manifest.sha256
            {
                let mut hist = SignedHistory::new(transport, &history_name);
                let committed = hist.check(None, None)?;
                if committed.manifest.is_none() || hist.download(&committed)? != original {
                    return Err(OntologyOpsError::new(
                        "readback_mismatch",
                        "immutable history snapshot differs from publication plan",
                    ));
                }
                "verified"
            } else {
                let mut planned = BTreeMap::new();
                for (name, part) in &members {
                    let pf = importer
                        .preflight(HISTORY_DEST, name, part, false)?
                        .ok_or_else(|| {
                            OntologyOpsError::new("invalid_preflight", "missing shard preflight")
                        })?;
                    planned.insert(name.clone(), pf);
                }
                let mut res = "verified";
                if manifest.is_none() {
                    for (name, part) in &members {
                        reconcile_single_source(
                            HISTORY_DEST,
                            name,
                            part,
                            revision,
                            transport,
                            importer,
                            verify_revision,
                            None,
                            Some(planned[name].clone()),
                        )?;
                    }
                    if check_committed(transport, HISTORY_DEST, &history_name)?.is_some() {
                        return Err(OntologyOpsError::new(
                            "invalid_history",
                            "direct history source appeared before manifest publication",
                        ));
                    }
                    res = reconcile_single_source(
                        HISTORY_DEST,
                        &manifest_name,
                        &manifest_bytes,
                        revision,
                        transport,
                        importer,
                        verify_revision,
                        None,
                        Some(packed_manifest.clone()),
                    )?;
                }
                let mut hist = SignedHistory::new(transport, &history_name);
                let committed = hist.check(Some(&manifest_bytes), Some(&packed_manifest))?;
                if committed.manifest.is_none()
                    || committed.members.iter().skip(1).any(|proof| {
                        planned
                            .get(&proof.source)
                            .is_none_or(|p| p.sha256 != proof.sha256)
                    })
                {
                    return Err(OntologyOpsError::new(
                        "readback_mismatch",
                        "immutable history shard checksum differs from publication plan",
                    ));
                }
                res
            }
        }
    };

    // 2. Mutable vocabulary and specification sources.
    let vocab_result = reconcile_single_source(
        REPOSITORY_SPEC_DEST,
        "vocabulary",
        &vocab_raw,
        revision,
        transport,
        importer,
        verify_revision,
        None,
        None,
    )?;
    let spec_result = reconcile_single_source(
        REPOSITORY_SPEC_DEST,
        "specification",
        &spec_raw,
        revision,
        transport,
        importer,
        verify_revision,
        None,
        None,
    )?;

    let raw_rows = format!(
        "{}\n{}\n{}\n",
        json!({
            "source": history_name,
            "revision": revision,
            "result": history_result,
            "graph_input_sha256": sha256_hex(&history_raw),
        }),
        json!({
            "source": "vocabulary",
            "revision": revision,
            "result": vocab_result,
            "graph_input_sha256": sha256_hex(&vocab_raw),
        }),
        json!({
            "source": "specification",
            "revision": revision,
            "result": spec_result,
            "graph_input_sha256": sha256_hex(&spec_raw),
        }),
    );
    verified_rows(&raw_rows, revision)
}
