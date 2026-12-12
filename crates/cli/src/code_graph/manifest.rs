//! Canonical local file commitments. Selective verification proves membership
//! under an externally trusted root and never loads a sibling node or file.

use super::{
    Files, Modules, Path, REVIEWED_LINKS, Result, bounds, hex_id, read_limited, turtle_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const FORMAT: &str = "tix-code-manifest-v1";
pub(super) const DIR: &str = "manifest";
pub(super) const ROOT: &str = "manifest/root.json";
pub(super) const NODE_BYTES: usize = 65_536;
const FANOUT: usize = 64;
const DEPTH: usize = 8;
const ENTRIES: usize = 1_048_576;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub generator: String,
    pub extractors: Vec<String>,
    pub analyzer: String,
    pub profiles: Vec<String>,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Role {
    Turtle,
    Markdown,
    Python,
    Rust,
    CargoManifest,
    CargoLock,
    ReviewedLinks,
}

impl Role {
    fn input(path: &str) -> Option<Self> {
        if path == REVIEWED_LINKS {
            Some(Self::ReviewedLinks)
        } else {
            match path.rsplit('/').next()? {
                "Cargo.toml" => Some(Self::CargoManifest),
                "Cargo.lock" => Some(Self::CargoLock),
                name if name.ends_with(".md") => Some(Self::Markdown),
                name if name.ends_with(".py") => Some(Self::Python),
                name if name.ends_with(".rs") => Some(Self::Rust),
                _ => None,
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    role: Role,
    digest: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Child {
    first: String,
    last: String,
    count: usize,
    digest: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Node {
    Leaf { entries: Vec<Entry> },
    Branch { children: Vec<Child> },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    node: Node,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    tree: Child,
    settings: Settings,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    format: String,
    limits: [usize; 5],
    input_digest: String,
    input: Inputs,
    generated: Child,
}

const LIMITS: [usize; 5] = [
    FANOUT,
    NODE_BYTES,
    DEPTH,
    ENTRIES,
    bounds::Limits::CODE.bytes,
];

fn hash_fields(domain: &[u8], fields: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    for field in std::iter::once(domain).chain(fields.iter().copied()) {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hex::encode(hash.finalize())
}

pub(super) fn root_digest(bytes: &[u8]) -> String {
    hash_fields(b"tix-code-manifest/root/v1", &[bytes])
}

fn canonical(value: &impl Serialize) -> Result<String> {
    let mut text = serde_json::to_string(value).map_err(|e| e.to_string())?;
    text.push('\n');
    Ok(text)
}

pub(super) fn manifest_path(path: &str) -> bool {
    path == ROOT
        || path
            .strip_prefix("manifest/")
            .and_then(|file| file.strip_suffix(".json"))
            .is_some_and(hex_id)
}

pub(super) const STAMP: &str = "{\"format\":\"tix-code-manifest-v1\",";

pub(super) fn node_path(digest: &str) -> String {
    format!("{DIR}/{digest}.json")
}

fn role(path: &str, generated: bool) -> Option<Role> {
    if generated {
        turtle_path(path).then_some(Role::Turtle)
    } else if super::symbols::SourceFile::new(path, Some(b"")).is_ok() {
        Role::input(path)
    } else {
        None
    }
}

impl Node {
    fn digest(&self, bytes: &[u8]) -> String {
        let domain = match self {
            Self::Leaf { .. } => b"tix-code-manifest/leaf/v1".as_slice(),
            Self::Branch { .. } => b"tix-code-manifest/branch/v1",
        };
        hash_fields(domain, &[bytes])
    }

    fn summary(&self, digest: String, generated: bool) -> Result<Child> {
        let (first, last, count) = match self {
            Self::Leaf { entries } => {
                if entries.len() > FANOUT
                    || entries.windows(2).any(|pair| pair[0].path >= pair[1].path)
                    || entries
                        .iter()
                        .any(|e| !hex_id(&e.digest) || role(&e.path, generated) != Some(e.role))
                {
                    return Err("invalid manifest leaf entries".into());
                }
                (
                    entries.first().map_or("", |e| &e.path),
                    entries.last().map_or("", |e| &e.path),
                    entries.len(),
                )
            }
            Self::Branch { children } => {
                if children.is_empty()
                    || children.len() > FANOUT
                    || children
                        .windows(2)
                        .any(|pair| pair[0].last >= pair[1].first)
                    || children
                        .iter()
                        .any(|child| !child.valid(generated) || child.count == 0)
                {
                    return Err("invalid manifest branch ranges".into());
                }
                let count = children.iter().map(|c| c.count).sum::<usize>();
                (
                    children[0].first.as_str(),
                    children.last().unwrap().last.as_str(),
                    count,
                )
            }
        };
        if count > ENTRIES {
            return Err("manifest entry limit exceeded".into());
        }
        Ok(Child {
            first: first.into(),
            last: last.into(),
            count,
            digest,
        })
    }
}

impl Child {
    fn valid(&self, generated: bool) -> bool {
        let valid_path = |path| role(path, generated).is_some();
        hex_id(&self.digest)
            && self.count <= ENTRIES
            && if self.count == 0 {
                self.first.is_empty() && self.last.is_empty()
            } else {
                valid_path(&self.first)
                    && valid_path(&self.last)
                    && (self.count == 1 && self.first == self.last
                        || self.count > 1 && self.first < self.last)
            }
    }
}

fn store(output: &mut Modules, node: Node, generated: bool) -> Result<Child> {
    let envelope = Envelope {
        format: FORMAT.into(),
        node,
    };
    let bytes = canonical(&envelope)?;
    if bytes.len() > NODE_BYTES {
        return Err("manifest node byte limit exceeded".into());
    }
    let summary = envelope
        .node
        .summary(envelope.node.digest(bytes.as_bytes()), generated)?;
    let path = node_path(&summary.digest);
    if let Some(existing) = output.get(&path) {
        if *existing != bytes {
            return Err(format!("manifest path collision {path}"));
        }
    } else {
        output.insert(path, bytes);
    }
    Ok(summary)
}

// Choose the largest consecutive groups that fit the fanout and wire limits.
// JSON entries are separate array elements, with one byte between neighbors.
fn groups<T: Serialize>(items: Vec<T>, empty_size: usize) -> Result<Vec<Vec<T>>> {
    let mut groups = Vec::new();
    let mut group = Vec::new();
    let mut size = empty_size;
    for item in items {
        let raw = canonical(&item)?.len() - 1;
        if raw > NODE_BYTES - empty_size {
            return Err("indivisible manifest entry".into());
        }
        if group.len() == FANOUT || size + raw + usize::from(!group.is_empty()) > NODE_BYTES {
            groups.push(std::mem::take(&mut group));
            size = empty_size;
        }
        size += raw + usize::from(!group.is_empty());
        group.push(item);
    }
    groups.push(group);
    Ok(groups)
}

fn tree(output: &mut Modules, entries: Vec<Entry>, generated: bool) -> Result<Child> {
    if entries.len() > ENTRIES {
        return Err("manifest entry limit exceeded".into());
    }
    let empty_size = |node| {
        canonical(&Envelope {
            format: FORMAT.into(),
            node,
        })
        .map(|s| s.len())
    };
    let leaf_size = empty_size(Node::Leaf {
        entries: Vec::new(),
    })?;
    let branch_size = empty_size(Node::Branch {
        children: Vec::new(),
    })?;
    let mut level = groups(entries, leaf_size)?
        .into_iter()
        .map(|entries| store(output, Node::Leaf { entries }, generated))
        .collect::<Result<Vec<_>>>()?;
    for _ in 0..DEPTH {
        if level.len() == 1 {
            return Ok(level.pop().unwrap());
        }
        let count = level.len();
        let packed = groups(level, branch_size)?;
        if packed.len() >= count {
            return Err("manifest branches cannot reduce fanout".into());
        }
        level = packed
            .into_iter()
            .map(|children| store(output, Node::Branch { children }, generated))
            .collect::<Result<Vec<_>>>()?;
    }
    Err("manifest depth limit exceeded".into())
}

pub(super) fn file_digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn input_digest(input: &Inputs) -> Result<String> {
    Ok(hash_fields(
        b"tix-code-manifest/input/v1",
        &[canonical(input)?.as_bytes()],
    ))
}

pub(super) fn build(output: &mut Modules, files: &Files, settings: &Settings) -> Result<String> {
    if files.len().saturating_add(output.len()) > ENTRIES {
        return Err("manifest entry limit exceeded".into());
    }
    let generated = output
        .iter()
        .map(|(path, graph)| Entry {
            path: path.clone(),
            role: Role::Turtle,
            digest: file_digest(graph.as_bytes()),
        })
        .collect();
    let inputs = files
        .iter()
        .map(|(path, raw)| {
            Ok(Entry {
                path: path.clone(),
                role: Role::input(path).ok_or_else(|| format!("invalid manifest input {path}"))?,
                digest: file_digest(raw),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let generated = tree(output, generated, true)?;
    let input = Inputs {
        tree: tree(output, inputs, false)?,
        settings: settings.clone(),
    };
    let root = Root {
        format: FORMAT.into(),
        limits: LIMITS,
        input_digest: input_digest(&input)?,
        input,
        generated,
    };
    let raw = canonical(&root)?;
    if raw.len() > NODE_BYTES {
        return Err("manifest root byte limit exceeded".into());
    }
    let digest = root_digest(raw.as_bytes());
    if output.insert(ROOT.into(), raw).is_some() {
        return Err("manifest root path collision".into());
    }
    Ok(digest)
}

fn parse_root(raw: &[u8]) -> Result<Root> {
    let manifest: Root =
        serde_json::from_slice(raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
    if canonical(&manifest)?.as_bytes() != raw {
        return Err("noncanonical manifest bytes".into());
    }
    if manifest.format != FORMAT
        || manifest.limits != LIMITS
        || !manifest.input.tree.valid(false)
        || !manifest.generated.valid(true)
        || manifest.input.tree.count + manifest.generated.count > ENTRIES
        || manifest.input_digest != input_digest(&manifest.input)?
    {
        return Err("invalid manifest root fields".into());
    }
    Ok(manifest)
}

pub(super) struct Inventory {
    pub source: BTreeMap<String, String>,
    pub graphs: BTreeMap<String, String>,
}

pub(super) fn inventory(files: &Modules, settings: &Settings) -> Result<Inventory> {
    fn scan(
        files: &Modules,
        tree: Child,
        generated: bool,
        seen: &mut BTreeSet<String>,
    ) -> Result<BTreeMap<String, String>> {
        let mut entries = BTreeMap::new();
        let mut stack = vec![(tree, 0)];
        while let Some((expected, depth)) = stack.pop() {
            let path = node_path(&expected.digest);
            if depth >= DEPTH || !seen.insert(path.clone()) {
                return Err(format!("repeated or over-depth node {path}"));
            }
            let raw = files.get(&path).ok_or("missing manifest node")?;
            let node: Envelope =
                serde_json::from_str(raw).map_err(|e| super::contextual(e, &path))?;
            if node.format != FORMAT
                || canonical(&node)? != *raw
                || node
                    .node
                    .summary(node.node.digest(raw.as_bytes()), generated)?
                    != expected
            {
                return Err(format!("invalid manifest node {path}"));
            }
            match node.node {
                Node::Leaf { entries: leaf } => {
                    entries.extend(leaf.into_iter().map(|e| (e.path, e.digest)))
                }
                Node::Branch { children } => {
                    stack.extend(children.into_iter().map(|child| (child, depth + 1)))
                }
            }
        }
        Ok(entries)
    }

    let raw = files.get(ROOT).ok_or("missing code manifest root")?;
    let manifest = parse_root(raw.as_bytes())?;
    let actual = &manifest.input.settings;
    if actual.generator != settings.generator
        || actual.extractors != settings.extractors
        || actual.analyzer != settings.analyzer
    {
        return Err("code index generator settings differ".into());
    }
    let mut seen = BTreeSet::from([ROOT.to_owned()]);
    let source = scan(files, manifest.input.tree, false, &mut seen)?;
    let graphs = scan(files, manifest.generated, true, &mut seen)?;
    if !graphs.contains_key("index.ttl") {
        return Err("missing generated code index".into());
    }
    for (path, digest) in &graphs {
        if files
            .get(path)
            .is_none_or(|raw| raw == super::STAMP || file_digest(raw.as_bytes()) != *digest)
        {
            return Err(format!("{path}: generated file digest mismatch"));
        }
        seen.insert(path.clone());
    }
    if !files.keys().eq(seen.iter()) {
        return Err("generated file membership differs".into());
    }
    Ok(Inventory { source, graphs })
}

pub(super) fn verify(root: &Path, trusted: &str, path: &str) -> Result<()> {
    if !turtle_path(path) || !hex_id(trusted) {
        return Err("invalid code file path or trusted root digest".into());
    }
    let raw = read_limited(root, ROOT, NODE_BYTES)?;
    if root_digest(&raw) != trusted {
        return Err("manifest root digest mismatch".into());
    }
    let manifest = parse_root(&raw)?;
    let mut expected = manifest.generated;
    for _ in 0..DEPTH {
        if path < expected.first.as_str() || path > expected.last.as_str() {
            break;
        }
        let file = node_path(&expected.digest);
        let raw = read_limited(root, &file, NODE_BYTES)?;
        let node: Envelope = serde_json::from_slice(&raw)
            .map_err(|e| format!("{file}: invalid manifest node: {e}"))?;
        let digest = node.node.digest(&raw);
        if digest != expected.digest {
            return Err(format!("{file}: manifest node digest mismatch"));
        }
        if canonical(&node)?.as_bytes() != raw {
            return Err(format!("{file}: noncanonical manifest bytes"));
        }
        if node.format != FORMAT || node.node.summary(digest, true)? != expected {
            return Err(format!(
                "{file}: manifest node does not match authenticated range"
            ));
        }
        match node.node {
            Node::Leaf { entries } => {
                if let Ok(index) = entries.binary_search_by(|entry| entry.path.as_str().cmp(path)) {
                    let bytes = read_limited(root, path, bounds::Limits::CODE.bytes)?;
                    if file_digest(&bytes) == entries[index].digest {
                        return Ok(());
                    }
                    return Err(format!("{path}: generated file digest mismatch"));
                }
                break;
            }
            Node::Branch { children } => {
                let Some(child) = children
                    .into_iter()
                    .find(|c| c.first.as_str() <= path && path <= c.last.as_str())
                else {
                    break;
                };
                expected = child;
            }
        }
    }
    Err(format!("{path}: membership was not proved"))
}
