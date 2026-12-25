//! Git/worktree repository ontology synchronization client matching
//! `deploy/cloudflare/{sync_repository_ontology,repository_ontology_sync}.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use oxrdf::{BlankNode, NamedOrBlankNode, Term, Triple};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::{
        atomic_write_private, is_valid_git_sha, is_valid_sha256, local_git_env, open_private_read,
        run_with_deadline, sha256_hex, try_flock,
    },
    publish::{
        MAX_RAW_BYTES, canonical_graph_bytes, canonical_triples_bytes, parse_turtle_triples,
    },
    transport::{CommittedSource, MAX_VERSION, PROFILE, SignedSource, SignedTransport},
};

pub const AGREEMENT_PROFILE: &str = "tixology-repository-sync-v1";
pub const GRAPH_PROFILE: &str = "tixology-canonical-graph-v1";
pub const MANIFEST_PROFILE: &str = "tixology-repository-manifest-v1";
pub const ALLOWED_FAMILIES: &[&str] = &["history", "specification", "vocabulary"];

fn validate_family(family: &str) -> OntologyResult<()> {
    if !ALLOWED_FAMILIES.contains(&family) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            format!("unknown repository ontology family: {family}"),
        ));
    }
    Ok(())
}

fn read_regular_bounded(repo: &Path, rel: &str, limit: usize) -> OntologyResult<Vec<u8>> {
    let mut cur = repo.to_path_buf();
    for part in rel.split('/') {
        cur.push(part);
        let meta = fs::symlink_metadata(&cur).map_err(|_| {
            OntologyOpsError::source_not_found(format!("missing ontology module: {rel}"))
        })?;
        if meta.file_type().is_symlink() {
            return Err(OntologyOpsError::new(
                "insecure_path",
                format!("non_regular_ontology_module: {rel}"),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(&cur).map_err(|_| {
        OntologyOpsError::new(
            "insecure_path",
            format!("cannot safely open ontology module: {rel}"),
        )
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(OntologyOpsError::new(
            "insecure_path",
            format!("non_regular_ontology_module: {rel}"),
        ));
    }
    if meta.len() > limit as u64 {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "ontology module exceeds the raw input limit",
        ));
    }
    let mut buf = Vec::new();
    (&mut file).take((limit + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "ontology module exceeds the raw input limit",
        ));
    }
    Ok(buf)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub origin: String,
    pub project: String,
    pub signer: String,
    pub family: String,
    pub destination: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceManifest {
    pub manifest_profile: String,
    pub manifest_sha256: String,
    pub graph_profile: String,
    pub graph_sha256: String,
}

/// Compute manifest and canonical graph digests for a map of `rel_path -> raw_bytes`,
/// matching Python `repository_ontology_sync.py:source_manifest` wire encoding and
/// per-module blank-node scoping.
pub fn compute_source_manifest(
    files: &BTreeMap<String, Vec<u8>>,
) -> OntologyResult<SourceManifest> {
    let mut sorted_paths: Vec<&String> = files.keys().collect();
    sorted_paths.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

    let mut wire = Vec::new();
    wire.extend_from_slice(MANIFEST_PROFILE.as_bytes());
    wire.push(b'\n');
    wire.extend_from_slice(&(sorted_paths.len() as u32).to_be_bytes());

    let mut all_triples: Vec<Triple> = Vec::new();
    let mut seen_triples: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut total_bytes = 0usize;

    for (idx, path) in sorted_paths.into_iter().enumerate() {
        let bytes = &files[path];
        total_bytes = total_bytes
            .checked_add(bytes.len())
            .ok_or_else(|| OntologyOpsError::new("invalid_input", "ontology size overflow"))?;
        if total_bytes > MAX_RAW_BYTES {
            return Err(OntologyOpsError::new(
                "invalid_input",
                "ontology exceeds the raw input limit",
            ));
        }
        let path_bytes = path.as_bytes();
        wire.extend_from_slice(&(path_bytes.len() as u32).to_be_bytes());
        wire.extend_from_slice(path_bytes);
        let file_digest = Sha256::digest(bytes);
        wire.extend_from_slice(&file_digest);

        let scope_idx = idx + 1;
        for triple in parse_turtle_triples(bytes)? {
            let s = match triple.subject {
                NamedOrBlankNode::BlankNode(b) => NamedOrBlankNode::BlankNode(
                    BlankNode::new_unchecked(format!("m{scope_idx}_{}", b.as_str())),
                ),
                other => other,
            };
            let o = match triple.object {
                Term::BlankNode(b) => Term::BlankNode(BlankNode::new_unchecked(format!(
                    "m{scope_idx}_{}",
                    b.as_str()
                ))),
                other => other,
            };
            let scoped = Triple::new(s, triple.predicate, o);
            let key = (
                scoped.subject.to_string(),
                scoped.predicate.to_string(),
                scoped.object.to_string(),
            );
            if seen_triples.insert(key) {
                all_triples.push(scoped);
            }
        }
    }

    let graph_bytes = canonical_triples_bytes(&all_triples)?;
    Ok(SourceManifest {
        manifest_profile: MANIFEST_PROFILE.into(),
        manifest_sha256: sha256_hex(&wire),
        graph_profile: GRAPH_PROFILE.into(),
        graph_sha256: sha256_hex(&graph_bytes),
    })
}

pub fn read_worktree_snapshot(
    repo: &Path,
    family: &str,
) -> OntologyResult<BTreeMap<String, Vec<u8>>> {
    validate_family(family)?;
    let mut out = BTreeMap::new();
    let mut total_bytes = 0usize;
    let root_file = format!("docs/ontology/{family}.ttl");
    let full = repo.join(&root_file);
    if fs::symlink_metadata(&full).is_ok() {
        let bytes = read_regular_bounded(repo, &root_file, MAX_RAW_BYTES - total_bytes)?;
        total_bytes += bytes.len();
        out.insert(root_file, bytes);
    }
    if family != "vocabulary" {
        let sub_dir = repo.join("docs/ontology").join(family);
        if let Ok(sub_meta) = fs::symlink_metadata(&sub_dir) {
            if sub_meta.file_type().is_symlink() {
                return Err(OntologyOpsError::new(
                    "insecure_path",
                    "ontology module directory cannot be a symlink",
                ));
            }
            if sub_meta.file_type().is_dir() {
                let mut entries = Vec::new();
                for ent in fs::read_dir(&sub_dir)? {
                    let ent = ent?;
                    let p = ent.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("ttl") {
                        let meta = fs::symlink_metadata(&p)?;
                        if meta.file_type().is_symlink() {
                            return Err(OntologyOpsError::new(
                                "insecure_path",
                                "ontology module file cannot be a symlink",
                            ));
                        }
                        if meta.file_type().is_file() {
                            entries.push(p);
                        }
                    }
                }
                entries.sort();
                for p in entries {
                    let rel = p
                        .strip_prefix(repo)
                        .map_err(|_| {
                            OntologyOpsError::new("insecure_path", "ontology outside repo")
                        })?
                        .to_string_lossy()
                        .replace('\\', "/");
                    let bytes = read_regular_bounded(
                        repo,
                        &rel,
                        MAX_RAW_BYTES.saturating_sub(total_bytes),
                    )?;
                    total_bytes += bytes.len();
                    out.insert(rel, bytes);
                }
            }
        }
    }
    if out.is_empty() {
        return Err(OntologyOpsError::source_not_found(
            "no ontology Turtle files found for requested family",
        ));
    }
    Ok(out)
}

pub fn read_git_snapshot(
    repo: &Path,
    revision: &str,
    family: &str,
) -> OntologyResult<BTreeMap<String, Vec<u8>>> {
    validate_family(family)?;
    let env = local_git_env();
    let ls = run_with_deadline(
        "git",
        &[
            "-C".into(),
            repo.to_string_lossy().into_owned(),
            "ls-tree".into(),
            "-r".into(),
            "--name-only".into(),
            revision.into(),
            "--".into(),
            format!("docs/ontology/{family}.ttl"),
            format!("docs/ontology/{family}"),
        ],
        None,
        Some(&env),
        None,
        Duration::from_secs(30),
    )?;
    if ls.status != 0 || ls.timed_out {
        return Err(OntologyOpsError::new(
            "subprocess_failed",
            "git ls-tree failed for ontology snapshot",
        ));
    }
    let mut paths: Vec<String> = String::from_utf8_lossy(&ls.stdout)
        .lines()
        .filter(|l| l.ends_with(".ttl"))
        .map(str::to_owned)
        .collect();
    paths.sort();
    if paths.is_empty() {
        return Err(OntologyOpsError::source_not_found(
            "no ontology Turtle files in requested Git revision",
        ));
    }
    let mut out = BTreeMap::new();
    for rel in paths {
        let spec = format!("{revision}:{rel}");
        let cat = run_with_deadline(
            "git",
            &[
                "-C".into(),
                repo.to_string_lossy().into_owned(),
                "cat-file".into(),
                "blob".into(),
                spec,
            ],
            None,
            Some(&env),
            None,
            Duration::from_secs(30),
        )?;
        if cat.status != 0 || cat.timed_out {
            return Err(OntologyOpsError::new(
                "subprocess_failed",
                "git cat-file failed for ontology blob",
            ));
        }
        out.insert(rel, cat.stdout);
    }
    Ok(out)
}

pub struct SyncSession {
    pub repo: PathBuf,
    pub state: PathBuf,
    pub binding: Binding,
}

impl SyncSession {
    pub fn new(repo: PathBuf, state: PathBuf, binding: Binding) -> Self {
        Self {
            repo,
            state,
            binding,
        }
    }

    pub fn load_agreement(&self) -> OntologyResult<Value> {
        let raw = open_private_read(&self.state, 1024 * 1024).map_err(|e| {
            if e.code == "not_found" {
                OntologyOpsError::new(
                    "not_found",
                    "no agreed revision, adopt a matching Git commit first",
                )
            } else {
                e
            }
        })?;
        let record: Value = serde_json::from_slice(&raw)?;
        let expected_binding = serde_json::to_value(&self.binding)?;
        if record.get("binding") != Some(&expected_binding)
            || record.get("profile").and_then(Value::as_str) != Some(AGREEMENT_PROFILE)
            || record.get("graph_profile").and_then(Value::as_str) != Some(GRAPH_PROFILE)
            || record.get("manifest_profile").and_then(Value::as_str) != Some(MANIFEST_PROFILE)
            || record.get("transport_profile").and_then(Value::as_str) != Some(PROFILE)
            || !record
                .get("git_revision")
                .and_then(Value::as_str)
                .is_some_and(is_valid_git_sha)
            || !record
                .get("remote_version")
                .and_then(Value::as_i64)
                .is_some_and(|v| (1..=MAX_VERSION).contains(&v))
            || !["manifest_sha256", "graph_sha256", "remote_sha256"]
                .iter()
                .all(|k| {
                    record
                        .get(*k)
                        .and_then(Value::as_str)
                        .is_some_and(is_valid_sha256)
                })
        {
            return Err(OntologyOpsError::new(
                "invalid_agreement",
                "invalid agreement or a different repository sync binding",
            ));
        }
        Ok(record)
    }

    fn build_record(
        &self,
        revision: &str,
        manifest: &SourceManifest,
        proof: &CommittedSource,
    ) -> Value {
        json!({
            "profile": AGREEMENT_PROFILE,
            "binding": self.binding,
            "git_revision": revision,
            "manifest_profile": manifest.manifest_profile,
            "manifest_sha256": manifest.manifest_sha256,
            "graph_profile": manifest.graph_profile,
            "graph_sha256": manifest.graph_sha256,
            "transport_profile": PROFILE,
            "remote_version": proof.version,
            "remote_sha256": proof.sha256,
        })
    }

    pub fn adopt(
        &self,
        revision: &str,
        transport: &mut dyn SignedTransport,
    ) -> OntologyResult<Value> {
        let lock_path = self.state.with_extension("lock");
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let Some(_lock) = try_flock(&lock_path, false)? else {
            return Err(OntologyOpsError::new("busy", "sync agreement lock held"));
        };
        let snapshot = read_git_snapshot(&self.repo, revision, &self.binding.family)?;
        let manifest = compute_source_manifest(&snapshot)?;
        let mut src = SignedSource::new(transport, &self.binding.destination, &self.binding.source);
        let proof = src.check(None)?;
        let remote_raw = src.download(&proof, &BTreeMap::new(), 32 * 1024 * 1024)?;
        let remote_canon = canonical_graph_bytes(&remote_raw)?;
        if sha256_hex(&remote_canon) != manifest.graph_sha256 {
            return Err(OntologyOpsError::new(
                "digest_mismatch",
                "Git commit and Tix revision do not have the same agreed graph",
            ));
        }
        let record = self.build_record(revision, &manifest, &proof);
        let mut bytes = serde_json::to_vec(&record)?;
        bytes.push(b'\n');
        atomic_write_private(&self.state, &bytes)?;
        Ok(record)
    }

    pub fn check(&self, transport: &mut dyn SignedTransport) -> OntologyResult<Value> {
        let base = self.load_agreement()?;
        let mut src = SignedSource::new(transport, &self.binding.destination, &self.binding.source);
        let proof = src.check(None)?;
        let local = read_worktree_snapshot(&self.repo, &self.binding.family)?;
        let manifest = compute_source_manifest(&local)?;
        Ok(json!({
            "git_revision": base["git_revision"],
            "repository_changed": manifest.manifest_sha256 != base["manifest_sha256"].as_str().unwrap_or(""),
            "graph_changed": manifest.graph_sha256 != base["graph_sha256"].as_str().unwrap_or(""),
            "service_changed": proof.sha256 != base["remote_sha256"].as_str().unwrap_or(""),
            "service_version_changed": proof.version != base["remote_version"].as_i64().unwrap_or(0),
            "source_version": proof.version,
            "manifest_sha256": manifest.manifest_sha256,
            "graph_sha256": manifest.graph_sha256,
            "remote_sha256": proof.sha256,
        }))
    }
}
