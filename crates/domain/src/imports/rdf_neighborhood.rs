use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use crate::Failure;

const MAX_DEPTH: usize = 2;
const MAX_ENTITIES: usize = 256;
const MAX_ASSERTIONS: usize = 4_096;
const MAX_ASSERTION_BYTES: usize = 512 * 1024;

/// A lookup must return only currently readable statements and neighbors.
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

fn walk(
    root: String,
    depth: usize,
    mut lookup: impl FnMut(&str) -> Result<Adjacent, Failure>,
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
            } = lookup(&key)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_named_digest_has_fixed_framing() {
        let graph = walk("urn:fixture:root".into(), 0, |_| {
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
    fn breadth_first_uses_global_tie_breaks_and_visits_a_cycle_once() {
        let mut queries = Vec::new();
        let graph = walk("root".into(), 2, |key| {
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
        let graph = walk("root".into(), 0, |_| {
            queries += 1;
            Ok(adjacent())
        })
        .unwrap();
        assert_eq!(queries, 1);
        assert_eq!(graph.len(), 1);
        assert_eq!(graph[0].assertions, ["root-label"]);
        assert_eq!(
            walk("root".into(), 1, |_| Ok(adjacent()))
                .unwrap_err()
                .status,
            429,
        );
        assert_eq!(
            walk("root".into(), 1, |_| Ok(Adjacent {
                neighbors: vec!["root".into(); MAX_ENTITIES * 2],
                assertions: vec![],
            }))
            .unwrap()
            .len(),
            1
        );
    }
}
