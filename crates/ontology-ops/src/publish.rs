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
                    '\t' => escaped.push_str("\\t"),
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

fn canonicalize_blank_component(comp: &[Triple]) -> OntologyResult<Vec<Triple>> {
    let mut blank_set: BTreeSet<String> = BTreeSet::new();
    for t in comp {
        blank_set.extend(triple_blanks(t));
    }
    let blanks: Vec<String> = blank_set.into_iter().collect();
    if blanks.len() > MAX_COMPONENT_BLANKS {
        return Err(OntologyOpsError::new(
            "canonicalization_limit",
            "blank-node component exceeds the canonicalization limit",
        ));
    }
    // Build initial structural signatures to partition blanks into refined color classes.
    let mut sigs: BTreeMap<String, Vec<String>> =
        blanks.iter().map(|b| (b.clone(), Vec::new())).collect();
    for t in comp {
        if let NamedOrBlankNode::BlankNode(sb) = &t.subject {
            let o_sig = match &t.object {
                Term::BlankNode(_) => "_:B".to_owned(),
                other => format_nt_term(other),
            };
            sigs.get_mut(sb.as_str()).unwrap().push(format!(
                "S:<{}>:{}",
                t.predicate.as_str(),
                o_sig
            ));
        }
        if let Term::BlankNode(ob) = &t.object {
            let s_sig = match &t.subject {
                NamedOrBlankNode::BlankNode(_) => "_:B".to_owned(),
                NamedOrBlankNode::NamedNode(n) => format!("<{}>", n.as_str()),
            };
            sigs.get_mut(ob.as_str()).unwrap().push(format!(
                "O:{}:<{}>",
                s_sig,
                t.predicate.as_str()
            ));
        }
    }
    for v in sigs.values_mut() {
        v.sort();
    }
    let mut classes_map: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for (b, s) in sigs {
        classes_map.entry(s).or_default().push(b);
    }
    let mut classes: Vec<Vec<String>> = classes_map.into_values().collect();
    for c in &mut classes {
        c.sort();
    }

    // Backtrack permutations within each color class to pick the lexicographically
    // minimum canonical N-Triples serialization (exact isomorphism canonical form).
    struct CanonSearch<'a> {
        classes: &'a [Vec<String>],
        comp: &'a [Triple],
        current: Vec<String>,
        best_lines: Option<Vec<String>>,
        best_triples: Option<Vec<Triple>>,
    }

    impl CanonSearch<'_> {
        fn search(&mut self, class_idx: usize) {
            if class_idx == self.classes.len() {
                let map: BTreeMap<&str, BlankNode> = self
                    .current
                    .iter()
                    .enumerate()
                    .map(|(i, label)| (label.as_str(), BlankNode::new_unchecked(format!("b{i}"))))
                    .collect();
                let mut mapped = Vec::with_capacity(self.comp.len());
                let mut lines = Vec::with_capacity(self.comp.len());
                for t in self.comp {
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
                    let mt = Triple::new(s, t.predicate.clone(), o);
                    lines.push(format_nt_statement(&mt));
                    mapped.push(mt);
                }
                lines.sort();
                if self.best_lines.as_ref().is_none_or(|prev| lines < *prev) {
                    self.best_lines = Some(lines);
                    self.best_triples = Some(mapped);
                }
                return;
            }
            let cls = &self.classes[class_idx];
            let mut used = vec![false; cls.len()];
            self.permute(class_idx, 0, &mut used);
        }

        fn permute(&mut self, class_idx: usize, pos: usize, used: &mut [bool]) {
            let len = self.classes[class_idx].len();
            if pos == len {
                self.search(class_idx + 1);
                return;
            }
            for i in 0..len {
                if used[i] {
                    continue;
                }
                used[i] = true;
                self.current.push(self.classes[class_idx][i].clone());
                self.permute(class_idx, pos + 1, used);
                self.current.pop();
                used[i] = false;
            }
        }
    }

    let mut state = CanonSearch {
        classes: &classes,
        comp,
        current: Vec::with_capacity(blanks.len()),
        best_lines: None,
        best_triples: None,
    };
    state.search(0);
    Ok(state.best_triples.unwrap_or_default())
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
    for (comp_idx, (_, canon)) in canonical_components.into_iter().enumerate() {
        let scoped = scope_blanks(&canon, &format!("c{comp_idx}b"));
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
