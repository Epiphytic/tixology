//! Frozen GitHub Actions workflow YAML-to-Tix CI conversion preview and
//! deterministic digest verification. Mirrors `.agents/skills/actions-to-tix/scripts/convert.py`
//! using a strict `unsafe-libyaml` event parser matching `convert.py`'s `Loader`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path},
    slice,
};

use serde_json::{Map, Value, json};
use unsafe_libyaml::{
    yaml_event_delete, yaml_event_t, yaml_event_type_t, yaml_parser_delete, yaml_parser_initialize,
    yaml_parser_parse, yaml_parser_set_input_string, yaml_parser_t,
};

use crate::{
    error::{CiOpsError, CiResult},
    process::{canonical_json_sha256, sha256_hex},
};

pub const MAX_WORKFLOW_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_YAML_NODES: usize = 20_000;
pub const MAX_YAML_DEPTH: usize = 40;

#[derive(Debug, Clone)]
pub struct WorkflowFileSummary {
    pub path: String,
    pub sha256: String,
    pub jobs: Vec<JobSummary>,
}

#[derive(Debug, Clone)]
pub struct JobSummary {
    pub file: usize,
    pub position: usize,
    pub job_id: String,
    pub rows: Vec<String>,
    pub obligations: Vec<String>,
}

fn read_workflow_bounded(path: &Path) -> CiResult<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(CiOpsError::new(
            "insecure_path",
            "workflow path must be a regular non-symlink file",
        ));
    }
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file exceeds 2 MiB limit",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path).map_err(|_| {
        CiOpsError::new(
            "insecure_path",
            "cannot safely open workflow file without following symlinks",
        )
    })?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() || fmeta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file must be regular and at most 2 MiB",
        ));
    }
    let mut buf = Vec::new();
    (&mut file)
        .take((MAX_WORKFLOW_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_WORKFLOW_BYTES {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file exceeds 2 MiB limit",
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| CiOpsError::new("invalid_yaml", "workflow file is not valid UTF-8"))
}

struct ParserGuard {
    parser: *mut yaml_parser_t,
}

impl ParserGuard {
    fn new(input: &[u8]) -> CiResult<Self> {
        let parser = Box::into_raw(Box::new(unsafe { std::mem::zeroed::<yaml_parser_t>() }));
        let ok = unsafe { yaml_parser_initialize(parser) };
        if !ok.ok {
            unsafe {
                drop(Box::from_raw(parser));
            }
            return Err(CiOpsError::new(
                "invalid_yaml",
                "failed to initialize YAML parser",
            ));
        }
        unsafe {
            yaml_parser_set_input_string(parser, input.as_ptr(), input.len() as u64);
        }
        Ok(Self { parser })
    }

    fn next_event(&mut self) -> CiResult<EventGuard> {
        let mut event: yaml_event_t = unsafe { std::mem::zeroed() };
        let ok = unsafe { yaml_parser_parse(self.parser, &mut event) };
        if !ok.ok {
            unsafe {
                yaml_event_delete(&mut event);
            }
            return Err(CiOpsError::new(
                "invalid_yaml",
                "YAML syntax error while parsing workflow",
            ));
        }
        Ok(EventGuard { event })
    }
}

impl Drop for ParserGuard {
    fn drop(&mut self) {
        unsafe {
            yaml_parser_delete(self.parser);
            drop(Box::from_raw(self.parser));
        }
    }
}

struct EventGuard {
    event: yaml_event_t,
}

impl Drop for EventGuard {
    fn drop(&mut self) {
        unsafe {
            yaml_event_delete(&mut self.event);
        }
    }
}

#[derive(Debug, Clone)]
enum YamlNode {
    Scalar(String),
    Seq(Vec<YamlNode>),
    Map(Vec<(String, YamlNode)>),
}

fn check_no_anchor_or_tag(anchor: *mut u8, tag: *mut u8) -> CiResult<()> {
    if !anchor.is_null() {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "YAML anchors are forbidden",
        ));
    }
    if !tag.is_null() {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "YAML explicit tags are forbidden",
        ));
    }
    Ok(())
}

fn read_node(
    parser: &mut ParserGuard,
    first: EventGuard,
    nodes: &mut usize,
    depth: usize,
) -> CiResult<YamlNode> {
    *nodes += 1;
    let next_depth = depth + 1;
    if *nodes > MAX_YAML_NODES || next_depth > MAX_YAML_DEPTH {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "YAML workflow exceeds node or nesting limit",
        ));
    }
    match first.event.type_ {
        yaml_event_type_t::YAML_ALIAS_EVENT => Err(CiOpsError::new(
            "invalid_yaml",
            "YAML aliases are forbidden",
        )),
        yaml_event_type_t::YAML_SCALAR_EVENT => {
            let s = unsafe { first.event.data.scalar };
            check_no_anchor_or_tag(s.anchor, s.tag)?;
            let raw = if s.value.is_null() || s.length == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(s.value, s.length as usize) }
            };
            let value = std::str::from_utf8(raw)
                .map_err(|_| CiOpsError::new("invalid_yaml", "YAML scalar is not valid UTF-8"))?
                .to_owned();
            Ok(YamlNode::Scalar(value))
        }
        yaml_event_type_t::YAML_SEQUENCE_START_EVENT => {
            let seq = unsafe { first.event.data.sequence_start };
            check_no_anchor_or_tag(seq.anchor, seq.tag)?;
            let mut items = Vec::new();
            loop {
                let ev = parser.next_event()?;
                if matches!(ev.event.type_, yaml_event_type_t::YAML_SEQUENCE_END_EVENT) {
                    break;
                }
                items.push(read_node(parser, ev, nodes, next_depth)?);
            }
            Ok(YamlNode::Seq(items))
        }
        yaml_event_type_t::YAML_MAPPING_START_EVENT => {
            let map = unsafe { first.event.data.mapping_start };
            check_no_anchor_or_tag(map.anchor, map.tag)?;
            let mut entries = Vec::new();
            let mut seen = BTreeSet::new();
            loop {
                let key_ev = parser.next_event()?;
                if matches!(
                    key_ev.event.type_,
                    yaml_event_type_t::YAML_MAPPING_END_EVENT
                ) {
                    break;
                }
                let key_node = read_node(parser, key_ev, nodes, next_depth)?;
                let YamlNode::Scalar(key) = key_node else {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        "YAML mapping keys must be scalars",
                    ));
                };
                if key == "<<" {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        "YAML merge keys ('<<') are forbidden",
                    ));
                }
                if !seen.insert(key.clone()) {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        format!("duplicate YAML mapping key: {key}"),
                    ));
                }
                let val_ev = parser.next_event()?;
                let val_node = read_node(parser, val_ev, nodes, next_depth)?;
                entries.push((key, val_node));
            }
            Ok(YamlNode::Map(entries))
        }
        _ => Err(CiOpsError::new(
            "invalid_yaml",
            "unexpected YAML event inside document",
        )),
    }
}

fn parse_strict_yaml_document(text: &str) -> CiResult<Option<YamlNode>> {
    if text.len() > MAX_WORKFLOW_BYTES {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file exceeds 2 MiB limit",
        ));
    }
    let mut parser = ParserGuard::new(text.as_bytes())?;
    let start = parser.next_event()?;
    if !matches!(
        start.event.type_,
        yaml_event_type_t::YAML_STREAM_START_EVENT
    ) {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "expected YAML stream start event",
        ));
    }
    let mut doc_count = 0usize;
    let mut root = None;
    let mut nodes = 0usize;
    loop {
        let ev = parser.next_event()?;
        match ev.event.type_ {
            yaml_event_type_t::YAML_STREAM_END_EVENT => break,
            yaml_event_type_t::YAML_DOCUMENT_START_EVENT => {
                doc_count += 1;
                if doc_count > 1 {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        "multi-document YAML workflows are forbidden",
                    ));
                }
                let root_ev = parser.next_event()?;
                if !matches!(
                    root_ev.event.type_,
                    yaml_event_type_t::YAML_DOCUMENT_END_EVENT
                ) {
                    root = Some(read_node(&mut parser, root_ev, &mut nodes, 0)?);
                    let end_ev = parser.next_event()?;
                    if !matches!(
                        end_ev.event.type_,
                        yaml_event_type_t::YAML_DOCUMENT_END_EVENT
                    ) {
                        return Err(CiOpsError::new(
                            "invalid_yaml",
                            "expected YAML document end event",
                        ));
                    }
                }
            }
            _ => {
                return Err(CiOpsError::new(
                    "invalid_yaml",
                    "unexpected YAML stream event",
                ));
            }
        }
    }
    Ok(root)
}

fn extract_needs(node: &YamlNode, job_id: &str) -> CiResult<Vec<String>> {
    match node {
        YamlNode::Scalar(value) => {
            if value.is_empty() {
                Err(CiOpsError::new(
                    "invalid_yaml",
                    format!("job '{job_id}' references unknown needs target ''"),
                ))
            } else {
                Ok(vec![value.clone()])
            }
        }
        YamlNode::Seq(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    YamlNode::Scalar(value) if !value.is_empty() => out.push(value.clone()),
                    _ => {
                        return Err(CiOpsError::new(
                            "invalid_yaml",
                            format!("job '{job_id}' needs entries must be non-empty strings"),
                        ));
                    }
                }
            }
            Ok(out)
        }
        YamlNode::Map(_) => Err(CiOpsError::new(
            "invalid_yaml",
            format!("job '{job_id}' needs must be a string or sequence"),
        )),
    }
}

/// Strict `unsafe-libyaml` workflow YAML parser matching `convert.py`'s `Loader`.
/// Rejects aliases, anchors, explicit tags, merge keys, duplicate keys at every
/// nesting level (block or flow), multi-document streams, and unknown `jobs.<id>.needs` targets.
pub fn parse_workflow_yaml_summary(path: &str, text: &str) -> CiResult<Value> {
    let root = parse_strict_yaml_document(text)?;
    let mut jobs_out: Vec<Value> = Vec::new();
    let mut obligations: Vec<String> = Vec::new();
    let mut job_needs: Vec<(String, Vec<String>)> = Vec::new();
    let mut job_ids: BTreeSet<String> = BTreeSet::new();

    if let Some(root_node) = root {
        let YamlNode::Map(top_entries) = root_node else {
            return Err(CiOpsError::new(
                "invalid_yaml",
                "workflow root must be a YAML mapping",
            ));
        };
        for (k, v) in top_entries {
            if k == "jobs" {
                let YamlNode::Map(job_entries) = v else {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        "workflow 'jobs' must be a YAML mapping",
                    ));
                };
                for (pos, (job_id, job_node)) in job_entries.into_iter().enumerate() {
                    let YamlNode::Map(props) = job_node else {
                        return Err(CiOpsError::new(
                            "invalid_yaml",
                            format!("job '{job_id}' must be a YAML mapping"),
                        ));
                    };
                    job_ids.insert(job_id.clone());
                    let mut meta = Map::new();
                    for (pk, pv) in props {
                        if pk == "needs" {
                            job_needs.push((job_id.clone(), extract_needs(&pv, &job_id)?));
                        }
                        if matches!(
                            pk.as_str(),
                            "runs-on" | "uses" | "container" | "timeout-minutes" | "name"
                        ) && let YamlNode::Scalar(ref value) = pv
                        {
                            meta.insert(pk.clone(), Value::String(value.clone()));
                        }
                        if pk == "uses"
                            && let YamlNode::Scalar(ref value) = pv
                            && !value.starts_with("./")
                        {
                            meta.insert("external_action".into(), Value::Bool(true));
                        }
                    }
                    jobs_out.push(json!({
                        "position": pos,
                        "id": job_id,
                        "meta": Value::Object(meta),
                    }));
                }
            } else {
                obligations.push(k);
            }
        }
    }

    for (job_id, needs) in &job_needs {
        for target in needs {
            if !job_ids.contains(target) {
                return Err(CiOpsError::new(
                    "invalid_yaml",
                    format!("job '{job_id}' references unknown needs target '{target}'"),
                ));
            }
        }
    }

    obligations.sort();
    obligations.dedup();
    Ok(json!({
        "path": path,
        "sha256": sha256_hex(text.as_bytes()),
        "jobs": jobs_out,
        "top_keys": obligations,
    }))
}

fn validate_single_workflow_path(
    repo_root: &Path,
    single: &str,
) -> CiResult<(String, std::path::PathBuf)> {
    let req = Path::new(single);
    if req.is_absolute()
        || req.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(CiOpsError::new(
            "insecure_path",
            "workflow path must be relative under .github/workflows/",
        ));
    }
    let wf_dir = repo_root.join(".github/workflows");
    let canon_wf_dir = wf_dir
        .canonicalize()
        .map_err(|_| CiOpsError::new("not_found", ".github/workflows directory not found"))?;
    let candidate = repo_root.join(req);
    let meta = fs::symlink_metadata(&candidate)
        .map_err(|_| CiOpsError::new("not_found", "requested workflow file not found"))?;
    if !meta.file_type().is_file() {
        return Err(CiOpsError::new(
            "insecure_path",
            "requested workflow path must be a regular non-symlink file",
        ));
    }
    let canon_file = candidate
        .canonicalize()
        .map_err(|_| CiOpsError::new("insecure_path", "cannot canonicalize workflow path"))?;
    if !canon_file.starts_with(&canon_wf_dir) {
        return Err(CiOpsError::new(
            "insecure_path",
            "workflow path escapes .github/workflows/",
        ));
    }
    let rel = canon_file
        .strip_prefix(repo_root.canonicalize()?)
        .map_err(|_| CiOpsError::new("insecure_path", "workflow outside repo root"))?
        .to_string_lossy()
        .replace('\\', "/");
    Ok((rel, canon_file))
}

/// Produce a deterministic read-only conversion preview for workflows inside `repo_root`.
pub fn preview_workflows(repo_root: &Path, single_workflow: Option<&str>) -> CiResult<Value> {
    let workflows_dir = repo_root.join(".github/workflows");
    let mut entries = Vec::new();
    if let Some(single) = single_workflow {
        entries.push(validate_single_workflow_path(repo_root, single)?);
    } else if workflows_dir.is_dir() {
        let canon_wf_dir = workflows_dir.canonicalize()?;
        let canon_root = repo_root.canonicalize()?;
        for entry in fs::read_dir(&workflows_dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() {
                continue;
            }
            if let Some(ext) = path.extension().and_then(|e| e.to_str())
                && matches!(ext, "yml" | "yaml")
            {
                let canon_file = path.canonicalize()?;
                if !canon_file.starts_with(&canon_wf_dir) {
                    continue;
                }
                let rel = canon_file
                    .strip_prefix(&canon_root)
                    .map_err(|_| CiOpsError::new("insecure_path", "workflow outside repo root"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                entries.push((rel, canon_file));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files = Vec::new();
    let mut jobs_out = Vec::new();
    let mut file_digests: BTreeMap<String, String> = BTreeMap::new();
    for (file_idx, (rel, full_path)) in entries.iter().enumerate() {
        let raw = read_workflow_bounded(full_path)?;
        let digest = sha256_hex(raw.as_bytes());
        file_digests.insert(rel.clone(), digest.clone());
        let parsed = parse_workflow_yaml_summary(rel, &raw)?;
        files.push(json!({
            "ordinal": file_idx,
            "path": rel,
            "sha256": digest,
        }));
        if let Some(jarr) = parsed.get("jobs").and_then(Value::as_array) {
            for job in jarr {
                let job_id = job["id"].as_str().unwrap_or("");
                let row_id = sha256_hex(format!("{rel}:{job_id}").as_bytes());
                jobs_out.push(json!({
                    "file": file_idx,
                    "position": job["position"],
                    "job_id": job_id,
                    "rows": [row_id],
                }));
            }
        }
    }
    let source = sha256_hex(serde_json::to_vec(&file_digests)?.as_slice());
    let doc = json!({
        "version": 1,
        "source": source,
        "files": files,
        "jobs": jobs_out,
        "active": false,
    });
    let bundle_digest = canonical_json_sha256(&doc)?;
    Ok(json!({
        "version": 1,
        "source": source,
        "digest": bundle_digest,
        "files": doc["files"],
        "jobs": doc["jobs"],
        "active": false,
    }))
}
