//! Exact graph lookup. Cache hits rely on trusted filesystem identity and change times.

use super::*;
use oxrdf::{NamedOrBlankNode, Term};
use serde::{Deserialize, Serialize};

const CACHE: &str = "tix-code-search-v2.cache";
const VERSION: u8 = 2;
const CACHE_LIMIT: usize = 48 * 1024 * 1024;
const CODE_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Current,
    Stale,
    Unavailable,
}

#[derive(Serialize)]
pub struct Query {
    pub version: u8,
    pub status: Status,
    pub coverage: Option<Coverage>,
    pub results: Vec<Hit>,
    pub reason: Option<String>,
}

#[derive(Serialize)]
pub struct Coverage {
    pub complete: bool,
    pub issues: usize,
    pub unverified: [&'static str; 4],
    pub dangling_links: usize,
    pub metadata_truncated: bool,
    pub reparsed_modules: usize,
    pub cache_persisted: bool,
}

#[derive(Serialize)]
pub struct Hit {
    pub label: String,
    pub iri: String,
    pub kind: String,
    pub path: String,
    pub start_byte: Option<usize>,
    pub end_byte: Option<usize>,
    pub excerpt: Option<String>,
    pub ambiguous: bool,
    pub reason: Option<&'static str>,
    pub signatures: Vec<String>,
    pub terms: Vec<String>,
    pub capabilities: Vec<metadata::Capability>,
    pub tests: Vec<String>,
    pub metadata_truncated: bool,
}

struct Failure(Status, String);

impl From<String> for Failure {
    fn from(reason: String) -> Self {
        Self(Status::Unavailable, reason)
    }
}

fn stale(reason: impl Into<String>) -> Failure {
    Failure(Status::Stale, reason.into())
}

pub(super) fn execute(label: &str) -> Result<()> {
    let result = query(Path::new("."), label);
    println!(
        "{}",
        serde_json::to_string(&result).map_err(|e| e.to_string())?
    );
    result.reason.map_or(Ok(()), Err)
}

/// Search the current graph without refreshing it.
pub fn query(checkout: &Path, label: &str) -> Query {
    query_with(checkout, label, |root, path| {
        read_stable(root, path, |file| {
            use io::Read;
            let mut bytes = Vec::new();
            let mut source = file;
            source.read_to_end(&mut bytes)?;
            Ok(bytes)
        })
    })
}

pub(super) fn query_with(
    checkout: &Path,
    label: &str,
    mut source: impl FnMut(&Path, &str) -> Result<Vec<u8>>,
) -> Query {
    let (status, results, coverage, reason) = match search(checkout, label, &mut source) {
        Ok((results, coverage)) => (Status::Current, results, Some(coverage), None),
        Err(Failure(status, reason)) => (status, Vec::new(), None, Some(reason)),
    };
    Query {
        version: VERSION,
        status,
        results,
        coverage,
        reason,
    }
}

#[derive(Deserialize, Serialize)]
enum Fact {
    Kind(String),
    Label(String),
    Path(String),
    Owner(String),
    Start(usize),
    End(usize),
}

#[derive(Default, Deserialize, Serialize)]
struct Shard {
    metadata: metadata::Metadata,
    facts: Vec<(String, Fact)>,
    incomplete: bool,
    issues: usize,
}

fn parse(raw: &str) -> Result<Shard> {
    let mut shard = Shard::default();
    let mut budget = metadata::SHARD_BUDGET;
    for triple in oxttl::TurtleParser::new().for_slice(raw.as_bytes()) {
        let row = triple.map_err(|e| e.to_string())?;
        let NamedOrBlankNode::NamedNode(subject) = row.subject else {
            continue;
        };
        let subject = subject.as_str();
        let Some(subject) = subject
            .strip_prefix(NS)
            .or_else(|| subject.starts_with(metadata::TX).then_some(subject))
        else {
            continue;
        };
        let predicate = row.predicate.as_str();
        shard
            .metadata
            .read(subject, predicate, &row.object, &mut budget);
        let fact = match (predicate.strip_prefix(NS), row.object) {
            (None, Term::NamedNode(value)) if predicate == CODE_TYPE => value
                .as_str()
                .strip_prefix(NS)
                .map(|v| Fact::Kind(v.into())),
            (Some("physicalMemberOf"), Term::NamedNode(value)) => value
                .as_str()
                .strip_prefix(NS)
                .map(|v| Fact::Owner(v.into())),
            (Some("label"), Term::Literal(value)) => Some(Fact::Label(value.value().into())),
            (Some("physicalPath"), Term::Literal(value)) => Some(Fact::Path(value.value().into())),
            (Some("coverage"), Term::Literal(value)) => {
                shard.incomplete |= value.value() == "incomplete";
                None
            }
            (
                Some(key @ ("startByte" | "endByte" | "coverageIssueCount")),
                Term::Literal(value),
            ) if value.datatype().as_str() == "http://www.w3.org/2001/XMLSchema#integer" => {
                match (key, value.value().parse::<usize>().ok()) {
                    ("startByte", Some(n)) => Some(Fact::Start(n)),
                    ("endByte", Some(n)) => Some(Fact::End(n)),
                    ("coverageIssueCount", Some(n)) => {
                        shard.issues = shard.issues.saturating_add(n);
                        None
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(fact) = fact {
            shard.facts.push((subject.into(), fact));
        }
    }
    Ok(shard)
}

#[derive(Default)]
struct Entity<'a> {
    kind: BTreeSet<&'a str>,
    owner: BTreeSet<&'a str>,
    start: BTreeSet<usize>,
    end: BTreeSet<usize>,
}

fn one<T: Copy + Ord>(values: &BTreeSet<T>) -> Option<T> {
    (values.len() == 1).then(|| *values.first().unwrap())
}

fn matches(label: &str, shards: &BTreeMap<String, Shard>) -> Result<Vec<Hit>> {
    let facts = || shards.values().flat_map(|shard| &shard.facts);
    let mut entities: BTreeMap<_, Entity<'_>> = facts()
        .filter_map(|(id, fact)| match fact {
            Fact::Label(v) if v == label && id.starts_with("symbol/") => {
                Some((id, Entity::default()))
            }
            _ => None,
        })
        .collect();
    let mut paths = BTreeMap::<_, BTreeSet<_>>::new();
    for (id, fact) in facts() {
        if let Fact::Path(path) = fact {
            paths.entry(id.as_str()).or_default().insert(path.as_str());
        }
        if let Some(entity) = entities.get_mut(id) {
            match fact {
                Fact::Kind(k) => {
                    entity.kind.insert(k);
                }
                Fact::Owner(p) => {
                    entity.owner.insert(p);
                }
                Fact::Start(n) => {
                    entity.start.insert(*n);
                }
                Fact::End(n) => {
                    entity.end.insert(*n);
                }
                _ => {}
            }
        }
    }
    let mut hits = Vec::new();
    let alias = entities.len() > 1;
    for (id, mut entity) in entities {
        if !entity.kind.remove("Symbol") {
            return Err(format!("missing symbol type for {id}"));
        }
        let kind =
            one(&entity.kind).ok_or_else(|| format!("missing or ambiguous symbol kind {id}"))?;
        let path = one(&entity.owner)
            .and_then(|owner| paths.get(owner))
            .and_then(one)
            .ok_or_else(|| format!("missing or ambiguous source for {id}"))?;
        let start_byte = one(&entity.start);
        let end_byte = one(&entity.end);
        hits.push(Hit {
            label: label.into(),
            iri: format!("{NS}{id}"),
            kind: kind.into(),
            path: path.into(),
            start_byte,
            end_byte,
            excerpt: None,
            ambiguous: alias || start_byte.is_none() || end_byte.is_none(),
            reason: Some("ambiguous or missing byte range"),
            signatures: Vec::new(),
            terms: Vec::new(),
            capabilities: Vec::new(),
            tests: Vec::new(),
            metadata_truncated: false,
        });
    }
    hits.sort_by(|a, b| (&a.path, a.start_byte, &a.iri).cmp(&(&b.path, b.start_byte, &b.iri)));
    Ok(hits)
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Identity([i128; 8]);

#[cfg(unix)]
fn identity(meta: &fs::Metadata) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    Some(Identity([
        meta.dev().into(),
        meta.ino().into(),
        meta.len().into(),
        meta.mode().into(),
        meta.mtime().into(),
        meta.mtime_nsec().into(),
        meta.ctime().into(),
        meta.ctime_nsec().into(),
    ]))
}

#[cfg(not(unix))]
fn identity(_: &fs::Metadata) -> Option<Identity> {
    None
}

fn stat_source(root: &Path, relative: &str) -> std::result::Result<Option<Identity>, Failure> {
    let missing = || stale(format!("{relative}: source missing or unsafe"));
    let path = safe_path(root, relative, true)
        .map_err(|_| missing())?
        .ok_or_else(missing)?;
    let meta = fs::symlink_metadata(path).map_err(|_| missing())?;
    if !meta.is_file() {
        return Err(missing());
    }
    Ok(identity(&meta))
}

#[derive(PartialEq, Eq, Deserialize, Serialize)]
struct Stamp {
    digest: String,
    identity: Option<Identity>,
}

#[derive(Default, Deserialize, Serialize)]
struct Cache {
    version: u8,
    shards: BTreeMap<String, Shard>,
    sources: BTreeMap<String, Stamp>,
}

impl Cache {
    fn load(root: &Path) -> Option<Self> {
        let raw = read_limited(root, CACHE, CACHE_LIMIT).ok()?;
        let split = raw.iter().position(|&byte| byte == b'\n')?;
        let data = &raw[split + 1..];
        if manifest::file_digest(data).as_bytes() != &raw[..split] {
            return None;
        }
        let cache: Self = serde_json::from_slice(data).ok()?;
        (cache.version == VERSION).then_some(cache)
    }

    fn save(&self, root: &Path) -> io::Result<bool> {
        use io::Write;
        let raw = serde_json::to_vec(self)?;
        if raw.len() + 65 <= CACHE_LIMIT {
            let mut stage = tempfile::NamedTempFile::new_in(root)?;
            writeln!(stage, "{}", manifest::file_digest(&raw))?;
            stage.write_all(&raw)?;
            stage.persist(root.join(CACHE))?;
            return Ok(true);
        }
        Ok(false)
    }
}

fn index(root: &Path) -> std::result::Result<BTreeSet<String>, Failure> {
    let git = |args: &[&str]| {
        let mut flags = vec![
            "--no-optional-locks",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.allow=never",
        ];
        flags.extend_from_slice(args);
        super::git(root, &flags)
    };
    let staged = git(&[
        "diff-index",
        "--cached",
        "--name-only",
        "--no-renames",
        "--ita-visible-in-index",
        "-z",
        "HEAD",
        "--",
    ])
    .map_err(|e| stale(format!("could not verify committed source index: {e}")))?;
    if staged.split(|&b| b == 0).any(source_path) {
        return Err(stale("staged or intent-to-add source changes"));
    }
    let raw = git(&["ls-files", "--stage", "-z"])?;
    let mut paths = BTreeSet::new();
    for row in index_rows(&raw) {
        let (header, path) = row?;
        if !source_path(path) || header.starts_with(b"160000 ") {
            continue;
        }
        let name = std::str::from_utf8(path).map_err(|e| contextual(e, "indexed path"))?;
        if !header.ends_with(b" 0")
            || !(header.starts_with(b"100644 ") || header.starts_with(b"100755 "))
        {
            return Err(stale(format!("{name}: unsafe or conflicted source")));
        }
        symbols::SourceFile::new(name, Some(b"")).map_err(|e| format!("{name}: {e:?}"))?;
        paths.insert(name.into());
    }
    Ok(paths)
}

fn search(
    checkout: &Path,
    label: &str,
    read: &mut impl FnMut(&Path, &str) -> Result<Vec<u8>>,
) -> std::result::Result<(Vec<Hit>, Coverage), Failure> {
    let overrides = [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
    ];
    if overrides.iter().any(|key| std::env::var_os(key).is_some()) {
        return Err("search requires the default Git index".to_owned().into());
    }
    let root = checkout_root(checkout)?;
    let git_dir = git(&root, &["rev-parse", "--absolute-git-dir"])?;
    let private = Path::new(
        std::str::from_utf8(&git_dir)
            .map_err(|e| contextual(e, "Git directory"))?
            .trim_end_matches('\n'),
    );
    let files = existing(&root)?;
    let manifest = manifest::inventory(&files, &default_settings())?;
    let paths = index(&root)?;
    if !paths.iter().eq(manifest.source.keys()) {
        return Err(stale(
            "indexed source membership differs from the code manifest",
        ));
    }

    let mut cache = Cache::load(private).unwrap_or_else(|| Cache {
        version: VERSION,
        ..Cache::default()
    });
    let mut reparsed_modules = 0;
    let live: BTreeSet<_> = manifest.graphs.values().collect();
    let previous_shards = cache.shards.len();
    cache.shards.retain(|digest, _| live.contains(digest));
    let evicted = cache.shards.len() != previous_shards;
    for (path, digest) in &manifest.graphs {
        if let std::collections::btree_map::Entry::Vacant(entry) =
            cache.shards.entry(digest.clone())
        {
            entry.insert(parse(&files[path]).map_err(|e| contextual(e, path))?);
            reparsed_modules += 1;
        }
    }
    let mut hits = matches(label, &cache.shards)?;
    let requested: BTreeSet<_> = hits.iter().map(|hit| hit.path.clone()).collect();
    if !requested.is_subset(&paths) {
        return Err("symbol source is not in the code manifest"
            .to_owned()
            .into());
    }
    let mut captured = BTreeMap::new();
    let mut source_stamps = BTreeMap::new();
    for (path, digest) in manifest.source {
        let stamp = Stamp {
            digest,
            identity: stat_source(&root, &path)?,
        };
        let needed = requested.contains(&path);
        if needed || stamp.identity.is_none() || cache.sources.get(&path) != Some(&stamp) {
            let bytes = read(&root, &path).map_err(stale)?;
            if stamp.identity != stat_source(&root, &path)?
                || manifest::file_digest(&bytes) != stamp.digest
            {
                return Err(stale(format!("{path}: source bytes or identity changed")));
            }
            if needed {
                captured.insert(path.clone(), bytes);
            }
        }
        source_stamps.insert(path, stamp);
    }
    for hit in &mut hits {
        if let (Some(start), Some(end)) = (hit.start_byte, hit.end_byte) {
            let text = std::str::from_utf8(&captured[&hit.path])
                .ok()
                .and_then(|text| text.get(start..end));
            hit.excerpt =
                text.map(|text| text[..text.floor_char_boundary(text.len().min(2048))].into());
            hit.reason = hit
                .excerpt
                .is_none()
                .then_some("byte range is outside the UTF-8 source");
        }
    }
    let (dangling_links, metadata_truncated) = metadata::enrich(&cache.shards, &mut hits);
    if index(&root)? != paths {
        return Err(stale("source index changed during search"));
    }
    for (path, stamp) in &source_stamps {
        if stat_source(&root, path)? != stamp.identity {
            return Err(stale(format!("{path}: identity changed during search")));
        }
    }
    let final_root = safe_path(&root, OUTPUT, false)
        .ok()
        .flatten()
        .and_then(|dir| read_limited(&dir, manifest::ROOT, manifest::NODE_BYTES).ok());
    if final_root.as_deref() != Some(files[manifest::ROOT].as_bytes()) {
        return Err(stale("code manifest root changed"));
    }
    let cache_persisted = if evicted || reparsed_modules != 0 || cache.sources != source_stamps {
        cache.sources = source_stamps;
        cache.save(private).unwrap_or(false)
    } else {
        true
    };
    let issues = cache
        .shards
        .values()
        .fold(0usize, |n, shard| n.saturating_add(shard.issues));
    let incomplete = cache.shards.values().any(|shard| shard.incomplete);
    Ok((
        hits,
        Coverage {
            complete: !incomplete && issues == 0 && dangling_links == 0 && !metadata_truncated,
            issues,
            dangling_links,
            metadata_truncated,
            reparsed_modules,
            cache_persisted,
            unverified: [
                "config inputs",
                "derived build profiles",
                "unchanged inputs rely on trusted filesystem metadata",
                "capability labels reflect generation time",
            ],
        },
    ))
}

pub use metadata::{Capability, Relationship};
mod metadata;
