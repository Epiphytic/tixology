//! Read the local repository ontology for Rust conformance and packing tests.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    path::Path,
};

use oxrdf::{BlankNode, NamedOrBlankNode, Term, Triple};

const BLOB: &str = "https://github.com/Epiphytic/tixology/blob/main/";
const IMPORTS: &str = "http://www.w3.org/2002/07/owl#imports";

type OntologyDocument = (Vec<u8>, Vec<Triple>);

pub fn documents<E: std::fmt::Display>(
    root: &Path,
    family: &str,
    parse: impl Fn(&[u8]) -> Result<Vec<Triple>, E>,
) -> Result<Vec<OntologyDocument>, String> {
    let prefix = format!("docs/ontology/{family}");
    let mut pending = vec![format!("{prefix}.ttl")];
    let mut seen = HashSet::new();
    let mut documents = Vec::new();

    while let Some(path) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        for part in Path::new(&path).ancestors() {
            let metadata = fs::symlink_metadata(root.join(part))
                .map_err(|error| format!("{path}: {error}"))?;
            if metadata.is_symlink() {
                return Err(format!("{path}: symbolic link"));
            }
        }
        let file = root.join(&path);
        if !file.is_file() {
            return Err(format!("{path}: expected a regular file"));
        }
        let raw = fs::read(file).map_err(|error| format!("{path}: {error}"))?;
        let mut triples = parse(&raw).map_err(|error| format!("{path}: {error}"))?;
        let mut imports = BTreeSet::new();
        let mut blanks = HashMap::new();
        let mut scope_blank = |blank: &mut BlankNode| {
            let number = blanks.len();
            *blank = blanks
                .entry(blank.clone())
                .or_insert_with(|| {
                    BlankNode::new(format!("m{}_b{number}", documents.len())).unwrap()
                })
                .clone();
        };
        for triple in &mut triples {
            if triple.predicate.as_str() == IMPORTS {
                let name = match &triple.object {
                    Term::NamedNode(target) if family != "vocabulary" => target
                        .as_str()
                        .strip_prefix(&format!("{BLOB}{prefix}/"))
                        .and_then(|name| name.strip_suffix(".ttl")),
                    _ => None,
                };
                let valid = name.filter(|name| {
                    let mut bytes = name.bytes();
                    bytes.next().is_some_and(|first| {
                        first.is_ascii_alphanumeric() || b"_-".contains(&first)
                    }) && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                });
                let name = valid
                    .ok_or_else(|| format!("{path}: invalid ontology import {}", triple.object))?;
                imports.insert(format!("{prefix}/{name}.ttl"));
            }
            if let NamedOrBlankNode::BlankNode(blank) = &mut triple.subject {
                scope_blank(blank);
            }
            if let Term::BlankNode(blank) = &mut triple.object {
                scope_blank(blank);
            }
        }
        pending.extend(imports.into_iter().rev());
        documents.push((raw, triples));
    }
    Ok(documents)
}
