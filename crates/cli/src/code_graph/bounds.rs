//! Bound each module after generation. Import manifests keep original
//! destinations reachable from the original ontology. A split module's
//! logical imports are the first original destinations along each import path.
//! For split documentation, order each series by chunkIndex and join chunkText.

use super::{LANGUAGES, Modules, NS, Result, hash, literal, ontology};
use oxrdf::{NamedOrBlankNode, Term, Triple};
use std::collections::{BTreeMap, BTreeSet};

const IMPORTS: &str = "http://www.w3.org/2002/07/owl#imports";
const ONTOLOGY: &str = "http://www.w3.org/2002/07/owl#Ontology";
const TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub bytes: usize,
    pub triples: usize,
}

impl Limits {
    pub const CODE: Self = Self {
        bytes: 262_144,
        triples: 2_048,
    };

    fn subtract(self, bytes: usize) -> Option<Self> {
        Some(Self {
            bytes: self.bytes.checked_sub(bytes)?,
            triples: self.triples.checked_sub(1)?,
        })
    }

    fn fits<I>(mut self, lengths: I) -> bool
    where
        I: IntoIterator<Item = usize>,
    {
        lengths.into_iter().all(|len| {
            if let Some(next) = self.subtract(len) {
                self = next;
                true
            } else {
                false
            }
        })
    }
}

fn iri(path: &str) -> String {
    format!(
        "{NS}{}",
        path.strip_suffix("/index.ttl")
            .or_else(|| path.strip_suffix(".ttl"))
            .expect("generated Turtle file")
    )
}

fn import(owner: &str, target: &str) -> String {
    format!("<{owner}> owl:imports <{target}> .\n")
}

pub(super) fn partition(mut output: Modules, limits: Limits) -> Result<Modules> {
    let paths: Vec<_> = output.keys().cloned().collect();
    let mut iris: BTreeSet<_> = paths.iter().map(|path| iri(path)).collect();
    for path in paths {
        let original = &output[&path];
        let triples = oxttl::TurtleParser::new()
            .for_slice(original.as_bytes())
            .map(|triple| triple.map(|triple| (triple.to_string(), triple)))
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()
            .map_err(|error| format!("{path}: invalid generated Turtle: {error}"))?;
        if original.len() <= limits.bytes && triples.len() <= limits.triples {
            continue;
        }
        Split {
            namespace: path.split_once('/').map_or(LANGUAGES[0], |(name, _)| name),
            path: &path,
            output: &mut output,
            iris: &mut iris,
            limits,
        }
        .module(triples)?;
    }
    Ok(output)
}

fn short(value: &str) -> String {
    value.chars().take(160).collect()
}

struct Split<'a> {
    namespace: &'a str,
    path: &'a str,
    output: &'a mut Modules,
    iris: &'a mut BTreeSet<String>,
    limits: Limits,
}

impl Split<'_> {
    fn error(&self, message: &str) -> String {
        format!("{}: {message}", self.path)
    }

    fn reserve(&mut self, kind: &str, body: &str) -> Result<(String, String)> {
        let id = hash(&format!(
            "tix-code-partition-v1\0{kind}\0{}\0{body}",
            self.path
        ));
        let path = format!("{}/{id}.ttl", self.namespace);
        let name = iri(&path);
        if self.output.contains_key(&path) || !self.iris.insert(name.clone()) {
            return Err(self.error(&format!("partition collision at {path}")));
        }
        Ok((path, name))
    }

    fn module(&mut self, triples: BTreeMap<String, Triple>) -> Result<()> {
        let owner = iri(self.path);
        let mut root = ontology(&owner);
        let mut root_space = self
            .limits
            .subtract(root.len())
            .ok_or_else(|| self.error("indivisible ontology header"))?;
        let prototype = format!("{NS}{}/{}", self.namespace, "0".repeat(64));
        let leaf_space = self
            .limits
            .subtract(ontology(&prototype).len())
            .ok_or_else(|| self.error("indivisible partition header"))?;
        let is_owner = |triple: &Triple| matches!(&triple.subject, NamedOrBlankNode::NamedNode(node) if node.as_str() == owner);
        let physical = triples.values().find_map(|triple| {
            if triple.predicate.as_str().strip_prefix(NS) == Some("physicalPath")
                && is_owner(triple)
                && let Term::Literal(path) = &triple.object
            {
                Some(short(path.value()))
            } else {
                None
            }
        });
        let indivisible = |triple: &Triple| {
            let source = physical
                .as_ref()
                .map_or(String::new(), |path| format!(" for {path:?}"));
            self.error(&format!(
                "indivisible record{source}: {} {}",
                short(&triple.subject.to_string()),
                short(triple.predicate.as_str())
            ))
        };
        let mut rows = Vec::new();
        let mut targets = BTreeSet::new();
        for (key, triple) in triples {
            let predicate = triple.predicate.as_str();
            if predicate == IMPORTS {
                if let Term::NamedNode(target) = &triple.object
                    && is_owner(&triple)
                    && self.iris.contains(target.as_str())
                {
                    targets.insert(target.as_str().to_owned());
                } else {
                    return Err(self.error("invalid generated import"));
                }
                continue;
            }
            if matches!(triple.subject, NamedOrBlankNode::BlankNode(_))
                || matches!(triple.object, Term::BlankNode(_))
            {
                return Err(self.error("indivisible blank-node scope"));
            }
            let line = format!("{key} .\n");
            if is_owner(&triple)
                && (predicate == TYPE || predicate.strip_prefix(NS) == Some("physicalPath"))
            {
                if predicate == TYPE
                    && matches!(&triple.object, Term::NamedNode(node) if node.as_str() == ONTOLOGY)
                {
                    continue;
                }
                root_space = root_space
                    .subtract(line.len())
                    .ok_or_else(|| indivisible(&triple))?;
                root.push_str(&line);
            } else if leaf_space.fits([line.len()]) {
                rows.push(line);
            } else if predicate.strip_prefix(NS) == Some("documentation")
                && let Term::Literal(value) = &triple.object
                && value.datatype().as_str() == STRING
            {
                rows.extend(
                    self.chunks(&triple, &key, value.value(), leaf_space)
                        .ok_or_else(|| indivisible(&triple))?,
                );
            } else {
                return Err(indivisible(&triple));
            }
        }

        // Reserve space for two imports so every manifest level can decrease.
        if !root_space.fits([import(&owner, &prototype).len(); 2])
            || !leaf_space.fits([import(&prototype, &prototype).len(); 2])
        {
            return Err(self.error("indivisible root or manifest fanout below two"));
        }

        rows.sort_unstable();
        rows.dedup();
        for group in self.pack(rows, leaf_space, String::len)? {
            let body = group.concat();
            let (path, name) = self.reserve("leaf", &body)?;
            self.output.insert(path, ontology(&name) + &body);
            targets.insert(name);
        }

        let mut targets: Vec<_> = targets.into_iter().collect();
        while !root_space.fits(targets.iter().map(|target| import(&owner, target).len())) {
            let count = targets.len();
            let groups = self.pack(targets, leaf_space, |target| {
                import(&prototype, target).len()
            })?;
            if groups.len() >= count {
                return Err(self.error("partition manifests cannot reduce fanout"));
            }
            targets = Vec::with_capacity(groups.len());
            for group in groups {
                let (path, name) = self.reserve("manifest", &group.join("\0"))?;
                let mut manifest = ontology(&name);
                for target in group {
                    manifest.push_str(&import(&name, &target));
                }
                self.output.insert(path, manifest);
                targets.push(name);
            }
        }
        for target in targets {
            root.push_str(&import(&owner, &target));
        }
        self.output.insert(self.path.into(), root);
        Ok(())
    }

    fn pack<T>(
        &self,
        items: Vec<T>,
        space: Limits,
        width: impl Fn(&T) -> usize,
    ) -> Result<Vec<Vec<T>>> {
        let mut groups = Vec::new();
        let mut group = Vec::new();
        let mut left = space;
        for item in items {
            let size = width(&item);
            if !left.fits([size]) {
                groups.push(std::mem::take(&mut group));
                left = space;
            }
            left = left
                .subtract(size)
                .ok_or_else(|| self.error("indivisible partition record"))?;
            group.push(item);
        }
        if !group.is_empty() {
            groups.push(group);
        }
        Ok(groups)
    }

    fn chunks(
        &self,
        triple: &Triple,
        key: &str,
        mut text: &str,
        space: Limits,
    ) -> Option<Vec<String>> {
        let id = hash(&format!("tix-code-doc-series-v1\0{}\0{key}", self.path));
        let series = format!("{NS}documentation/{id}");
        let mut rows = vec![format!(
            "{} <{NS}documentationChunks> <{series}> .\n",
            triple.subject
        )];
        for ordinal in 0.. {
            if text.is_empty() {
                break;
            }
            let chunk = format!("{series}/{ordinal:016x}");
            let text_row = |value| format!("<{chunk}> <{NS}chunkText> {} .\n", literal(value));
            // Search only UTF-8 boundaries. Measure the escaped Turtle line,
            // including the chunk name and predicate, at each trial.
            let mut lo = 0;
            let mut hi = text.len().min(space.bytes) + 1;
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                let end = text.floor_char_boundary(mid);
                if space.fits([text_row(&text[..end]).len()]) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let end = text.floor_char_boundary(lo);
            if end == 0 {
                return None;
            }
            rows.push(format!("<{series}> <{NS}chunk> <{chunk}> .\n"));
            rows.push(format!("<{chunk}> <{NS}chunkIndex> {ordinal} .\n"));
            rows.push(text_row(&text[..end]));
            text = &text[end..];
        }
        Some(rows)
    }
}
