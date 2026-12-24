//! Exact and ranked lookup. Cache hits rely on trusted filesystem identity and change times.

use super::*;
mod rank;
use oxrdf::{NamedOrBlankNode, Term};
pub use rank::Options;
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
    pub skipped_malformed: usize,
    pub typo_budget_exhausted: bool,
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
    pub name: String,
    pub language: &'static str,
    pub line: Option<usize>,
    pub column: Option<usize>,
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

pub(super) fn execute(options: &Options) -> Result<()> {
    if options.strict_manifest {
        let result = request(Path::new("."), &options.query, Some(options), source_bytes);
        if options.json {
            println!(
                "{}",
                serde_json::to_string(&result).map_err(|e| e.to_string())?
            );
        } else {
            for h in result.results {
                let pos = |n: Option<usize>| n.map_or_else(|| "?".into(), |n| n.to_string());
                println!(
                    "{}:{}:{} [{}] {}",
                    h.path,
                    pos(h.line),
                    pos(h.column),
                    h.language,
                    h.name
                );
                if let Some(text) = h.excerpt {
                    println!("{text}");
                }
            }
        }
        return result.reason.map_or(Ok(()), Err);
    }
    let default_limit = if options.json { 20 } else { 8 };
    let record_telemetry = !options.no_telemetry
        && tixology_code_search::telemetry::workspace_telemetry_enabled(Path::new(".")).is_some();
    let want_breakdown = options.explain || record_telemetry;
    let query_opts = tixology_code_search::QueryOptions {
        query: options.query.clone(),
        lang: options
            .lang
            .as_deref()
            .and_then(tixology_code_search::Language::parse),
        path: options.path.clone(),
        kind: tixology_code_search::KindFilter::parse(&options.kind).unwrap_or_default(),
        limit: options.limit.unwrap_or(default_limit) as usize,
        excerpt: options.excerpt,
        include_breakdown: want_breakdown,
    };
    let (mut response, used_soft_fallback) =
        tixology_code_search::search_workspace_detailed(Path::new("."), &query_opts);
    let telemetry_hits = if record_telemetry {
        response
            .results
            .iter()
            .map(|h| tixology_code_search::telemetry::TelemetryHit {
                path: Some(h.path.clone()),
                line: Some(h.line),
                kind: h.kind.as_str().to_owned(),
                language: Some(h.language.as_str().to_owned()),
                score: h.score,
                breakdown: h.score_breakdown.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    if !options.explain {
        for hit in &mut response.results {
            hit.score_breakdown = None;
        }
    }
    let rendered = tixology_code_search::render_text(
        &response,
        tixology_code_search::FormatOptions {
            json: options.json,
            excerpt: options.excerpt,
        },
    );
    if record_telemetry {
        tixology_code_search::telemetry::record_search_event(
            Path::new("."),
            "code_search",
            &options.query,
            "live",
            tixology_code_search::telemetry::TelemetryFilters {
                lang: options.lang.clone(),
                path: options.path.clone(),
                kind: Some(options.kind.clone()),
                limit: query_opts.limit,
                excerpt: options.excerpt,
                completion: None,
            },
            response.elapsed_ms,
            response.indexed_files,
            response.total_matches,
            response.results.len(),
            rendered.len(),
            used_soft_fallback,
            telemetry_hits,
        );
    }
    print!("{rendered}");
    if response.status == tixology_code_search::SearchStatus::Unavailable {
        return Err(response
            .reason
            .unwrap_or_else(|| "code search unavailable".into()));
    }
    Ok(())
}

pub fn query(checkout: &Path, label: &str) -> Query {
    request(checkout, label, None, source_bytes)
}

fn source_bytes(root: &Path, path: &str) -> Result<Vec<u8>> {
    read_stable(root, path, |file| {
        use io::Read;
        let mut bytes = Vec::new();
        let mut source = file;
        source.read_to_end(&mut bytes)?;
        Ok(bytes)
    })
}

pub(super) fn request(
    checkout: &Path,
    label: &str,
    options: Option<&Options>,
    mut source: impl FnMut(&Path, &str) -> Result<Vec<u8>>,
) -> Query {
    let (status, results, coverage, reason) = match search(checkout, label, options, &mut source) {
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

fn matches(
    label: &str,
    shards: &BTreeMap<String, Shard>,
    options: Option<&Options>,
    skipped: &mut usize,
    budget: &mut usize,
) -> Result<Vec<Hit>> {
    use std::collections::HashMap;
    let keys: Vec<_> = options
        .into_iter()
        .flat_map(|_| rank::words(label))
        .map(str::to_lowercase)
        .collect();
    let facts = || shards.values().flat_map(|shard| &shard.facts);
    let mut scores = if options.is_some() {
        metadata::signals(shards, &keys)
    } else {
        HashMap::new()
    };
    let mut labels = HashMap::new();
    let mut aliases = HashMap::new();
    for (id, fact) in facts() {
        match fact {
            Fact::Label(v) if (v == label || options.is_some()) && id.starts_with("symbol/") => {
                labels.insert(id, v.as_str());
                *aliases.entry(v.as_str()).or_insert(0usize) += 1;
                if options.is_some() {
                    let value = rank::score(&keys, v, 7, budget);
                    if value != rank::Score::default() {
                        scores.entry(id).or_default().add(value);
                    }
                }
            }
            Fact::Path(path) if options.is_some() => {
                scores.insert(id, rank::score(&keys, path, 3, budget));
            }
            _ => {}
        }
    }
    let mut entities = HashMap::new();
    for (id, fact) in facts() {
        if let Fact::Owner(owner) = fact
            && let Some(v) = scores.get(owner.as_str()).copied()
            && v != rank::Score::default()
        {
            scores.entry(id).or_default().add(v);
        }
    }
    for (&id, &v) in &labels {
        if v == label
            || scores
                .get(id.as_str())
                .is_some_and(|s| s.value(keys.len()) > 0)
        {
            entities.insert(id, Entity::default());
        }
    }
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
    let mut best = BTreeMap::new();
    for (id, mut entity) in entities {
        let name = labels[id];
        let path = one(&entity.owner)
            .and_then(|owner| paths.get(owner))
            .and_then(one);
        let symbol = entity.kind.remove("Symbol");
        let typed = one(&entity.kind).and_then(|k| {
            Some((
                k,
                match k {
                    "Heading" => "markdown",
                    "RustSymbol" | "RustModule" => "rust",
                    "PythonFunction" | "PythonClass" | "PythonMethod" => "python",
                    _ => return None,
                },
            ))
        });
        let Some(((kind, language), path)) = typed.zip(path).filter(|_| symbol) else {
            if name == label {
                return Err(format!("invalid symbol {id}"));
            }
            *skipped += 1;
            continue;
        };
        if options.is_some_and(|o| {
            o.lang.as_deref().is_some_and(|l| l != language)
                || o.path.as_ref().is_some_and(|p| !path.starts_with(p))
        }) {
            continue;
        }
        let start_byte = one(&entity.start);
        let end_byte = one(&entity.end);
        if name != label && start_byte.zip(end_byte).is_none_or(|(a, b)| a > b) {
            *skipped += 1;
            continue;
        }
        let score = if name == label {
            1000
        } else {
            scores[id.as_str()].value(keys.len())
        };
        best.insert(
            (std::cmp::Reverse(score), path, start_byte, id),
            (kind, language, end_byte),
        );
        if options.is_some_and(|o| best.len() > o.limit.unwrap_or(20) as usize) {
            best.pop_last();
        }
    }
    let mut hits = Vec::new();
    for ((_, path, start_byte, id), (kind, language, end_byte)) in best {
        let label = labels[id];
        let alias = aliases[label] > 1;
        hits.push(Hit {
            label: label.into(),
            name: label.into(),
            language,
            line: None,
            column: None,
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

    Ok(hits)
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Identity([i128; 8]);

impl Identity {
    fn supports_stat_reuse(&self) -> bool {
        // A whole-second ctime can survive a same-tick rewrite with restored mtime.
        self.0[7] != 0
    }
}

#[cfg(unix)]
fn identity(meta: &fs::Metadata) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    #[cfg(test)]
    let (change_seconds, change_nanos) = if COARSE_CHANGE_TIME.with(std::cell::Cell::get) {
        (1_700_000_000, 0)
    } else {
        (meta.ctime(), meta.ctime_nsec())
    };
    #[cfg(not(test))]
    let (change_seconds, change_nanos) = (meta.ctime(), meta.ctime_nsec());
    Some(Identity([
        meta.dev().into(),
        meta.ino().into(),
        meta.len().into(),
        meta.mode().into(),
        meta.mtime().into(),
        meta.mtime_nsec().into(),
        change_seconds.into(),
        change_nanos.into(),
    ]))
}

#[cfg(all(unix, test))]
thread_local! {
    pub(super) static COARSE_CHANGE_TIME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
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

impl Stamp {
    fn supports_stat_reuse(&self) -> bool {
        self.identity
            .as_ref()
            .is_some_and(Identity::supports_stat_reuse)
    }

    fn verify_bytes(
        &self,
        root: &Path,
        path: &str,
        read: &mut impl FnMut(&Path, &str) -> Result<Vec<u8>>,
    ) -> std::result::Result<Vec<u8>, Failure> {
        let bytes = read(root, path).map_err(stale)?;
        if self.identity != stat_source(root, path)? || manifest::file_digest(&bytes) != self.digest
        {
            return Err(stale(format!("{path}: source bytes or identity changed")));
        }
        Ok(bytes)
    }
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
    options: Option<&Options>,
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
    let mut skipped = 0;
    let mut budget = 500_000;
    let mut hits = matches(label, &cache.shards, options, &mut skipped, &mut budget)?;
    hits.retain(|h| {
        let skip = h.label != label && !paths.contains(&h.path);
        skipped += usize::from(skip);
        !skip
    });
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
        if needed || !stamp.supports_stat_reuse() || cache.sources.get(&path) != Some(&stamp) {
            let bytes = stamp.verify_bytes(&root, &path, read)?;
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
                .and_then(|text| {
                    let excerpt = text.get(start..end)?;
                    let (line, column) = rank::position(&text[..start]);
                    hit.line = Some(line);
                    hit.column = Some(column);
                    Some(excerpt)
                });
            hit.excerpt =
                text.map(|text| text[..text.floor_char_boundary(text.len().min(2048))].into());
            hit.reason = hit
                .excerpt
                .is_none()
                .then_some("byte range is outside the UTF-8 source");
        }
    }
    hits.retain(|h| {
        let skip = h.label != label && h.excerpt.is_none();
        skipped += usize::from(skip);
        !skip
    });
    let (dangling_links, metadata_truncated) = metadata::enrich(&cache.shards, &mut hits);
    if index(&root)? != paths {
        return Err(stale("source index changed during search"));
    }
    for (path, stamp) in &source_stamps {
        // Metadata alone may also miss a rewrite after the first byte check.
        if !stamp.supports_stat_reuse() {
            stamp.verify_bytes(&root, path, read)?;
        } else if stat_source(&root, path)? != stamp.identity {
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
            skipped_malformed: skipped,
            typo_budget_exhausted: budget == 0,
            complete: skipped == 0
                && budget > 0
                && !incomplete
                && issues == 0
                && dangling_links == 0
                && !metadata_truncated,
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
