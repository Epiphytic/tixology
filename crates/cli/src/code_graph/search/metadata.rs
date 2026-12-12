//! Bounded evidence joined across the live shards.

use super::*;
use crate::code_graph::{SIGNATURE_BYTES, SIGNATURES};

const TERMS: usize = 64;
const TERM_BYTES: usize = 64;
pub(super) const SHARD_BUDGET: [usize; 2] = [4096, 256];
pub(super) const TX: &str = "urn:tixology:repo:";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relationship {
    Implementation,
    Test,
    Documentation,
}

#[derive(Serialize)]
pub struct Capability {
    pub iri: String,
    pub label: Option<String>,
    pub relationships: BTreeSet<Relationship>,
}

#[derive(Default, Deserialize, Serialize)]
struct Evidence {
    signatures: BTreeSet<String>,
    terms: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    truncated: bool,
}

fn insert(set: &mut BTreeSet<String>, value: String, limit: usize, budget: &mut usize) -> bool {
    if set.contains(&value) {
        return false;
    }
    if set.len() == limit {
        set.insert(value);
        set.pop_last();
        return true;
    }
    if *budget == 0 {
        return true;
    }
    *budget -= 1;
    set.insert(value);
    false
}

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Metadata {
    evidence: BTreeMap<String, Evidence>,
    links: Vec<(String, String, Relationship)>,
    related: Vec<(String, String)>,
}

impl Metadata {
    pub(super) fn read(
        &mut self,
        id: &str,
        predicate: &str,
        value: &Term,
        budget: &mut [usize; 2],
    ) {
        let Some(key) = predicate.strip_prefix(NS) else {
            return;
        };
        match value {
            Term::Literal(value) => {
                if !matches!(
                    key,
                    "signature"
                        | "signatureTruncated"
                        | "documentation"
                        | "contract"
                        | "chunkText"
                        | "capabilityLabel"
                ) {
                    return;
                }
                let entry = self.evidence.entry(id.into()).or_default();
                let raw = value.value();
                match key {
                    "signature" | "capabilityLabel" => {
                        let clipped = &raw[..raw.floor_char_boundary(SIGNATURE_BYTES)];
                        entry.truncated |= clipped.len() != raw.len();
                        if key == "signature" {
                            entry.truncated |= insert(
                                &mut entry.signatures,
                                clipped.into(),
                                SIGNATURES,
                                &mut budget[1],
                            );
                        } else if id.starts_with(TX)
                            && entry.label.as_deref().is_none_or(|old| clipped < old)
                        {
                            entry.label = Some(clipped.into());
                        }
                    }
                    "signatureTruncated" => entry.truncated |= raw == "true",
                    _ => {
                        let raw = if key == "chunkText" {
                            entry.truncated = true;
                            raw.trim_start_matches(word).trim_end_matches(word)
                        } else {
                            raw
                        };
                        for term in raw.split(|c| !word(c)).filter(|s| !s.is_empty()) {
                            if term.len() > TERM_BYTES {
                                entry.truncated = true;
                                continue;
                            }
                            let term = term.to_lowercase();
                            entry.truncated |= term.len() > TERM_BYTES
                                || insert(&mut entry.terms, term, TERMS, &mut budget[0]);
                        }
                    }
                }
            }
            Term::NamedNode(value) => {
                let Some(target) = value.as_str().strip_prefix(NS) else {
                    return;
                };
                let relation = match key {
                    "implementedBySymbol" => Relationship::Implementation,
                    "verifiedBySymbol" => Relationship::Test,
                    "documentedBySymbol" => Relationship::Documentation,
                    "targetSymbol" => return self.related.push((target.into(), id.into())),
                    "documentationChunks" | "chunk" => {
                        return self.related.push((id.into(), target.into()));
                    }
                    _ => return,
                };
                if id.starts_with(TX) {
                    self.links.push((id.into(), target.into(), relation));
                }
            }
            _ => {}
        }
    }
}

pub(super) fn enrich(shards: &BTreeMap<String, Shard>, hits: &mut [Hit]) -> (usize, bool) {
    let live: BTreeSet<_> = shards
        .values()
        .flat_map(|s| &s.facts)
        .filter_map(|(id, fact)| {
            matches!(fact, Fact::Kind(kind) if kind == "Symbol").then_some(id.as_str())
        })
        .collect();
    let mut caps = BTreeMap::<_, BTreeSet<_>>::new();
    let mut evidence = BTreeMap::<_, Vec<_>>::new();
    let mut related = BTreeMap::<_, Vec<_>>::new();
    let mut dangling = BTreeSet::new();
    let mut truncated = false;
    for meta in shards.values().map(|s| &s.metadata) {
        for (id, item) in &meta.evidence {
            evidence.entry(id.as_str()).or_default().push(item);
            truncated |= item.truncated;
        }
        for (owner, child) in &meta.related {
            related
                .entry(owner.as_str())
                .or_default()
                .push(child.as_str());
        }
        for link @ (cap, target, relation) in &meta.links {
            if live.contains(target.as_str()) {
                caps.entry(cap.as_str())
                    .or_default()
                    .insert((target.as_str(), *relation));
            } else {
                dangling.insert(link);
            }
        }
    }
    for hit in hits {
        let symbol = hit.iri.strip_prefix(NS).unwrap();
        let mut tests = BTreeSet::new();
        for (&iri, edges) in &caps {
            let relationships: BTreeSet<_> = edges
                .iter()
                .filter(|(id, _)| *id == symbol)
                .map(|(_, rel)| *rel)
                .collect();
            if !relationships.is_empty() {
                let label = evidence
                    .get(iri)
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.label.as_ref())
                    .min()
                    .cloned();
                hit.capabilities.push(Capability {
                    iri: iri.into(),
                    label,
                    relationships,
                });
                tests.extend(
                    edges
                        .iter()
                        .filter(|(_, r)| *r == Relationship::Test)
                        .map(|(id, _)| format!("{NS}{id}")),
                );
            }
        }
        hit.tests = tests.into_iter().collect();
        let mut combined = Evidence::default();
        let mut budget = TERMS + SIGNATURES;
        let mut seen = BTreeSet::new();
        let mut pending = vec![symbol];
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            pending.extend(related.get(id).into_iter().flatten().copied());
            for item in evidence.get(id).into_iter().flatten() {
                combined.truncated |= item.truncated;
                for term in &item.terms {
                    combined.truncated |=
                        insert(&mut combined.terms, term.clone(), TERMS, &mut budget);
                }
                for signature in &item.signatures {
                    combined.truncated |= insert(
                        &mut combined.signatures,
                        signature.clone(),
                        SIGNATURES,
                        &mut budget,
                    );
                }
            }
        }
        hit.signatures = combined.signatures.into_iter().collect();
        hit.terms = combined.terms.into_iter().collect();
        hit.metadata_truncated = combined.truncated;
        truncated |= combined.truncated;
    }
    (dangling.len(), truncated)
}

// Propagate only matched evidence along the reverse of the enrichment edges.
pub(super) fn signals<'a>(
    shards: &'a BTreeMap<String, Shard>,
    keys: &[String],
) -> std::collections::HashMap<&'a str, rank::Score> {
    use std::collections::HashMap;
    let mut scores = HashMap::new();
    let mut upstream = HashMap::<&str, Vec<&str>>::new();
    for m in shards.values().map(|s| &s.metadata) {
        for (from, to) in &m.related {
            upstream.entry(to).or_default().push(from);
        }
        for (cap, id, _) in &m.links {
            upstream.entry(cap).or_default().push(id);
        }
    }
    for (id, item) in shards.values().flat_map(|s| &s.metadata.evidence) {
        let mut value = rank::Score::default();
        for (set, class) in [(&item.signatures, 3), (&item.terms, 2)] {
            for v in set {
                value.add(rank::score(keys, v, class, &mut 0));
            }
        }
        if let Some(v) = &item.label {
            value.add(rank::score(keys, v, 1, &mut 0));
        }
        if value == rank::Score::default() {
            continue;
        }
        let mut pending = vec![id.as_str()];
        while let Some(target) = pending.pop() {
            let s = scores.entry(target).or_insert_with(rank::Score::default);
            let old = *s;
            s.add(value);
            if *s != old {
                pending.extend(upstream.get(target).into_iter().flatten().copied());
            }
        }
    }
    scores
}
