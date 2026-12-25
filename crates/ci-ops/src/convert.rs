//! Frozen GitHub Actions workflow YAML-to-Tix CI conversion and deterministic
//! digest verification. Native Rust replacement for retired
//! `.agents/skills/actions-to-tix/scripts/convert.py`, using a strict
//! `unsafe-libyaml` event parser matching its original `Loader`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
    slice,
};

use serde_json::{Map, Value, json};
use unsafe_libyaml::{
    yaml_event_delete, yaml_event_t, yaml_event_type_t, yaml_parser_delete, yaml_parser_initialize,
    yaml_parser_parse, yaml_parser_set_input_string, yaml_parser_t,
};

use crate::{
    ci_lock,
    error::{CiOpsError, CiResult},
    process::sha256_hex,
};

pub const MAX_WORKFLOW_BYTES: usize = 512 * 1024;
pub const MAX_TOTAL_WORKFLOW_BYTES: usize = 4 << 20;
pub const MAX_WORKFLOW_FILES: usize = 128;
pub const MAX_RECURSION_DEPTH: usize = 20;
pub const MAX_YAML_NODES: usize = 20_000;
pub const MAX_YAML_DEPTH: usize = 40;
pub const MAX_MATRIX_ROWS: usize = 256;
pub const MAX_TOTAL_ROWS: usize = 2048;
pub const MAX_TOTAL_JOBS: usize = 512;

pub const PARSER_VERSION: &str = "unsafe-libyaml-0.2.11";

const FIELDS: &[&str] = &[
    "name",
    "on",
    "run-name",
    "permissions",
    "concurrency",
    "group",
    "cancel-in-progress",
    "defaults",
    "env",
    "jobs",
    "needs",
    "uses",
    "with",
    "if",
    "runs-on",
    "labels",
    "outputs",
    "strategy",
    "timeout-minutes",
    "continue-on-error",
    "steps",
    "services",
    "container",
    "environment",
    "secrets",
    "id",
    "run",
    "shell",
    "working-directory",
    "inputs",
    "runs",
    "using",
    "description",
    "matrix",
    "include",
    "exclude",
    "fail-fast",
    "max-parallel",
    "push",
    "pull_request",
    "workflow_call",
    "workflow_dispatch",
    "branches",
    "paths",
    "tags",
    "types",
    "branches-ignore",
    "paths-ignore",
    "tags-ignore",
    "schedule",
];

const SHADOW_PREFIXES: &[&str] = &["127.0.0.1:", "[::1]:", "localhost:", "shadow.invalid/"];
const PRODUCTION_PREFIXES: &[&str] = &[
    "ghcr.io/epiphytic/tixology-ci",
    "ghcr.io/",
    "docker.io/",
    "gcr.io/",
    "registry-1.docker.io/",
];
const ALLOWED_CANCEL_IN_PROGRESS_RULES: &[&str] = &["pull_request_attempt_1", "pull_request"];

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

#[derive(Debug, Clone, Default)]
pub struct ConvertOptions<'a> {
    pub workflows: Option<&'a [String]>,
    pub policy: Option<&'a Path>,
    pub out: Option<&'a Path>,
    pub verify: Option<&'a str>,
}

fn refuse_stage(stage: &str) -> CiOpsError {
    CiOpsError::new("refused", format!("Conversion refused. Check {stage}."))
}

fn recognize_command(cmd: &str) -> Option<&'static str> {
    match cmd {
        "cargo test --frozen" => Some("cargo-test-frozen"),
        "cargo check --frozen" => Some("cargo-check-frozen"),
        "cargo fmt --check" => Some("cargo-fmt-check"),
        _ => None,
    }
}

fn is_known_field(k: &str) -> bool {
    FIELDS.contains(&k)
}

fn read_workflow_bounded(path: &Path) -> CiResult<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| refuse_stage("workflow YAML or local references"))?;
    if !meta.file_type().is_file() || meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(refuse_stage("workflow YAML or local references"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts
        .open(path)
        .map_err(|_| refuse_stage("workflow YAML or local references"))?;
    let fmeta = file
        .metadata()
        .map_err(|_| refuse_stage("workflow YAML or local references"))?;
    if !fmeta.file_type().is_file() || fmeta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(refuse_stage("workflow YAML or local references"));
    }
    let mut buf = Vec::new();
    (&mut file)
        .take((MAX_WORKFLOW_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| refuse_stage("workflow YAML or local references"))?;
    if buf.len() > MAX_WORKFLOW_BYTES {
        return Err(refuse_stage("workflow YAML or local references"));
    }
    Ok(buf)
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
            return Err(refuse_stage("workflow YAML or local references"));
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
            return Err(refuse_stage("workflow YAML or local references"));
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

impl YamlNode {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Scalar(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_seq(&self) -> Option<&[YamlNode]> {
        match self {
            Self::Seq(s) => Some(s.as_slice()),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&[(String, YamlNode)]> {
        match self {
            Self::Map(m) => Some(m.as_slice()),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&YamlNode> {
        self.as_map()
            .and_then(|entries| entries.iter().find(|(k, _)| k == key).map(|(_, v)| v))
    }

    fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    fn shape(&self) -> Value {
        match self {
            Self::Map(entries) => Value::Array(
                entries
                    .iter()
                    .map(|(k, v)| {
                        let key = if is_known_field(k) {
                            k.as_str()
                        } else {
                            "opaque"
                        };
                        json!([key, v.shape()])
                    })
                    .collect(),
            ),
            Self::Seq(items) => Value::Array(items.iter().map(Self::shape).collect()),
            Self::Scalar(_) => Value::Null,
        }
    }

    fn contains_substr(&self, needle: &str) -> bool {
        match self {
            Self::Scalar(s) => s.contains(needle),
            Self::Seq(items) => items.iter().any(|i| i.contains_substr(needle)),
            Self::Map(entries) => entries
                .iter()
                .any(|(k, v)| k.contains(needle) || v.contains_substr(needle)),
        }
    }

    fn contains_substr_lower(&self, needle_lower: &str) -> bool {
        match self {
            Self::Scalar(s) => s.to_ascii_lowercase().contains(needle_lower),
            Self::Seq(items) => items.iter().any(|i| i.contains_substr_lower(needle_lower)),
            Self::Map(entries) => entries.iter().any(|(k, v)| {
                k.to_ascii_lowercase().contains(needle_lower)
                    || v.contains_substr_lower(needle_lower)
            }),
        }
    }

    fn to_json_value(&self) -> Value {
        match self {
            Self::Scalar(s) => Value::String(s.clone()),
            Self::Seq(items) => Value::Array(items.iter().map(Self::to_json_value).collect()),
            Self::Map(entries) => {
                let mut m = Map::new();
                for (k, v) in entries {
                    m.insert(k.clone(), v.to_json_value());
                }
                Value::Object(m)
            }
        }
    }
}

fn check_no_anchor_or_tag(anchor: *mut u8, tag: *mut u8) -> CiResult<()> {
    if !anchor.is_null() || !tag.is_null() {
        return Err(refuse_stage("workflow YAML or local references"));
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
        return Err(refuse_stage("workflow YAML or local references"));
    }
    match first.event.type_ {
        yaml_event_type_t::YAML_ALIAS_EVENT => {
            Err(refuse_stage("workflow YAML or local references"))
        }
        yaml_event_type_t::YAML_SCALAR_EVENT => {
            let s = unsafe { first.event.data.scalar };
            check_no_anchor_or_tag(s.anchor, s.tag)?;
            let raw = if s.value.is_null() || s.length == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(s.value, s.length as usize) }
            };
            let value = std::str::from_utf8(raw)
                .map_err(|_| refuse_stage("workflow YAML or local references"))?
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
                    return Err(refuse_stage("workflow YAML or local references"));
                };
                if key == "<<" || !seen.insert(key.clone()) {
                    return Err(refuse_stage("workflow YAML or local references"));
                }
                let val_ev = parser.next_event()?;
                let val_node = read_node(parser, val_ev, nodes, next_depth)?;
                entries.push((key, val_node));
            }
            Ok(YamlNode::Map(entries))
        }
        _ => Err(refuse_stage("workflow YAML or local references")),
    }
}

fn parse_strict_yaml_document(text: &str) -> CiResult<Option<YamlNode>> {
    if text.len() > MAX_WORKFLOW_BYTES {
        return Err(refuse_stage("workflow YAML or local references"));
    }
    let mut parser = ParserGuard::new(text.as_bytes())?;
    let start = parser.next_event()?;
    if !matches!(
        start.event.type_,
        yaml_event_type_t::YAML_STREAM_START_EVENT
    ) {
        return Err(refuse_stage("workflow YAML or local references"));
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
                    return Err(refuse_stage("workflow YAML or local references"));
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
                        return Err(refuse_stage("workflow YAML or local references"));
                    }
                }
            }
            _ => return Err(refuse_stage("workflow YAML or local references")),
        }
    }
    Ok(root)
}

fn extract_needs(node: &YamlNode) -> CiResult<Vec<String>> {
    match node {
        YamlNode::Scalar(value) => {
            if value.is_empty() {
                Err(refuse_stage("workflow YAML or local references"))
            } else {
                Ok(vec![value.clone()])
            }
        }
        YamlNode::Seq(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    YamlNode::Scalar(value) if !value.is_empty() => out.push(value.clone()),
                    _ => return Err(refuse_stage("workflow YAML or local references")),
                }
            }
            Ok(out)
        }
        YamlNode::Map(_) => Err(refuse_stage("workflow YAML or local references")),
    }
}

/// Strict `unsafe-libyaml` workflow YAML parser matching `convert.py`'s `Loader`.
/// Rejects aliases, anchors, explicit tags, merge keys, duplicate keys at every
/// nesting level (block or flow), multi-document streams, and empty or unknown
/// `jobs.<id>.needs` targets. Diagnostics never echo source text.
pub fn parse_workflow_yaml_summary(path: &str, text: &str) -> CiResult<Value> {
    let root = parse_strict_yaml_document(text)?;
    let mut jobs_out: Vec<Value> = Vec::new();
    let mut obligations: Vec<String> = Vec::new();
    let mut job_needs: Vec<Vec<String>> = Vec::new();
    let mut job_ids: BTreeSet<String> = BTreeSet::new();

    if let Some(root_node) = root {
        let Some(top_entries) = root_node.as_map() else {
            return Err(refuse_stage("workflow YAML or local references"));
        };
        for (k, v) in top_entries {
            if k == "jobs" {
                let Some(job_entries) = v.as_map() else {
                    return Err(refuse_stage("workflow YAML or local references"));
                };
                for (pos, (job_id, job_node)) in job_entries.iter().enumerate() {
                    let Some(props) = job_node.as_map() else {
                        return Err(refuse_stage("workflow YAML or local references"));
                    };
                    job_ids.insert(job_id.clone());
                    let mut meta = Map::new();
                    for (pk, pv) in props {
                        if pk == "needs" {
                            job_needs.push(extract_needs(pv)?);
                        }
                        if matches!(
                            pk.as_str(),
                            "runs-on" | "uses" | "container" | "timeout-minutes" | "name"
                        ) && let Some(value) = pv.as_str()
                        {
                            meta.insert(pk.clone(), Value::String(value.to_owned()));
                        }
                        if pk == "uses"
                            && let Some(value) = pv.as_str()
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
                obligations.push(k.clone());
            }
        }
    }

    for needs in &job_needs {
        for target in needs {
            if !job_ids.contains(target) {
                return Err(refuse_stage("workflow YAML or local references"));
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

fn expand_matrix(strategy: Option<&YamlNode>) -> CiResult<Vec<Value>> {
    let Some(strategy_node) = strategy else {
        return Ok(vec![json!({})]);
    };
    // Match Python `if not strategy: return [{}]`.
    match strategy_node {
        YamlNode::Scalar(s) if s.is_empty() => return Ok(vec![json!({})]),
        YamlNode::Seq(items) if items.is_empty() => return Ok(vec![json!({})]),
        YamlNode::Map(entries) if entries.is_empty() => return Ok(vec![json!({})]),
        _ => {}
    }
    let matrix_node = strategy_node
        .get("matrix")
        .ok_or_else(|| refuse_stage("matrix"))?;
    let matrix_entries = matrix_node.as_map().ok_or_else(|| refuse_stage("matrix"))?;

    let mut axes: Vec<(&str, Vec<&YamlNode>)> = Vec::new();
    let mut include_node: Option<&YamlNode> = None;
    let mut exclude_node: Option<&YamlNode> = None;
    for (k, v) in matrix_entries {
        if k == "include" {
            include_node = Some(v);
        } else if k == "exclude" {
            exclude_node = Some(v);
        } else {
            let items = v.as_seq().ok_or_else(|| refuse_stage("matrix"))?;
            if items.is_empty() {
                return Err(refuse_stage("matrix"));
            }
            if k.contains("${{") || v.contains_substr("${{") {
                return Err(refuse_stage("matrix"));
            }
            axes.push((k.as_str(), items.iter().collect()));
        }
    }

    let parse_row_list = |opt: Option<&YamlNode>| -> CiResult<Vec<Map<String, Value>>> {
        let Some(node) = opt else {
            return Ok(Vec::new());
        };
        if node.contains_substr("${{") {
            return Err(refuse_stage("matrix"));
        }
        let seq = node.as_seq().ok_or_else(|| refuse_stage("matrix"))?;
        let mut out = Vec::with_capacity(seq.len());
        for item in seq {
            if item.as_map().is_none() {
                return Err(refuse_stage("matrix"));
            }
            let Value::Object(map) = item.to_json_value() else {
                return Err(refuse_stage("matrix"));
            };
            out.push(map);
        }
        Ok(out)
    };
    let include = parse_row_list(include_node)?;
    let exclude = parse_row_list(exclude_node)?;

    let axis_keys: BTreeSet<&str> = axes.iter().map(|(k, _)| *k).collect();
    let mut rows: Vec<Map<String, Value>> = Vec::new();
    if !axes.is_empty() {
        let mut current = Map::new();
        fn product(
            axes: &[(&str, Vec<&YamlNode>)],
            idx: usize,
            current: &mut Map<String, Value>,
            out: &mut Vec<Map<String, Value>>,
        ) -> CiResult<()> {
            if idx == axes.len() {
                out.push(current.clone());
                if out.len() > MAX_MATRIX_ROWS {
                    return Err(refuse_stage("matrix"));
                }
                return Ok(());
            }
            let (key, vals) = &axes[idx];
            for val in vals {
                current.insert((*key).to_owned(), val.to_json_value());
                product(axes, idx + 1, current, out)?;
            }
            current.remove(*key);
            Ok(())
        }
        product(&axes, 0, &mut current, &mut rows)?;
    }

    rows.retain(|row| {
        !exclude
            .iter()
            .any(|ex| ex.iter().all(|(k, v)| row.get(k) == Some(v)))
    });
    let original = rows.len();
    for extra in include {
        let mut matched = false;
        for row in &mut rows[..original] {
            let compatible = extra
                .iter()
                .all(|(k, v)| !axis_keys.contains(k.as_str()) || row.get(k) == Some(v));
            if compatible {
                for (k, v) in &extra {
                    row.insert(k.clone(), v.clone());
                }
                matched = true;
            }
        }
        if !matched {
            rows.push(extra);
        }
        if rows.len() > MAX_MATRIX_ROWS {
            return Err(refuse_stage("matrix"));
        }
    }
    if rows.is_empty() {
        return Err(refuse_stage("matrix"));
    }
    Ok(rows.into_iter().map(Value::Object).collect())
}

fn review_concurrency(node: &YamlNode, review: &mut BTreeSet<String>) {
    if let Some(conc) = node.get("concurrency")
        && conc.as_map().is_some()
        && let Some(cancel) = conc.get("cancel-in-progress")
    {
        match cancel.as_str() {
            Some("false") => {
                review.insert("serialize-concurrency".to_owned());
            }
            Some("true") => {
                review.insert("cancel-in-progress".to_owned());
            }
            _ => {
                review.insert("dynamic-concurrency".to_owned());
            }
        }
    }
}

fn is_valid_workflow_rel(rel: &str) -> bool {
    rel.starts_with(".github/workflows/") && (rel.ends_with(".yml") || rel.ends_with(".yaml"))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeKey {
    path: String,
    job_pos: usize,
    /// `0` for a job-level reusable workflow call, `1..=n` for steps.
    step_pos: usize,
}

struct LoadedGraph {
    sources: BTreeMap<String, (YamlNode, String)>,
    edges: BTreeMap<EdgeKey, String>,
}

fn load_graph(root: &Path, workflows: Option<&[String]>) -> CiResult<LoadedGraph> {
    let stage = "workflow YAML or local references";
    let dir =
        ci_lock::relative_no_symlink(root, ".github/workflows").map_err(|_| refuse_stage(stage))?;
    if !dir.is_dir() {
        return Err(refuse_stage(stage));
    }

    let mut sources: BTreeMap<String, (YamlNode, String)> = BTreeMap::new();
    let mut edges: BTreeMap<EdgeKey, String> = BTreeMap::new();
    let mut budget: isize = MAX_TOTAL_WORKFLOW_BYTES as isize;

    fn visit(
        root: &Path,
        rel: &str,
        stack: &mut Vec<String>,
        sources: &mut BTreeMap<String, (YamlNode, String)>,
        edges: &mut BTreeMap<EdgeKey, String>,
        budget: &mut isize,
    ) -> CiResult<()> {
        let stage = "workflow YAML or local references";
        if stack.iter().any(|s| s == rel) || stack.len() >= MAX_RECURSION_DEPTH {
            return Err(refuse_stage(stage));
        }
        if sources.contains_key(rel) {
            return Ok(());
        }
        let file = ci_lock::relative_no_symlink(root, rel).map_err(|_| refuse_stage(stage))?;
        let data = read_workflow_bounded(&file)?;
        *budget -= data.len() as isize;
        if *budget < 0 || sources.len() >= MAX_WORKFLOW_FILES {
            return Err(refuse_stage(stage));
        }
        let text = std::str::from_utf8(&data).map_err(|_| refuse_stage(stage))?;
        let doc = parse_strict_yaml_document(text)?.ok_or_else(|| refuse_stage(stage))?;
        if doc.as_map().is_none() {
            return Err(refuse_stage(stage));
        }
        let sha = sha256_hex(&data);

        // Validate document shape and collect referenced local targets before moving `doc`.
        let mut refs_to_visit: Vec<(EdgeKey, String)> = Vec::new();
        let job_nodes: Vec<&YamlNode> = if rel.starts_with(".github/workflows/") {
            if !doc.contains_key("on") {
                return Err(refuse_stage(stage));
            }
            let Some(jobs_map) = doc.get("jobs").and_then(YamlNode::as_map) else {
                return Err(refuse_stage(stage));
            };
            if jobs_map.is_empty() {
                return Err(refuse_stage(stage));
            }
            jobs_map.iter().map(|(_, v)| v).collect()
        } else {
            let Some(runs) = doc.get("runs") else {
                return Err(refuse_stage(stage));
            };
            if runs.get("using").and_then(YamlNode::as_str) != Some("composite") {
                return Err(refuse_stage(stage));
            }
            let Some(steps) = runs.get("steps").and_then(YamlNode::as_seq) else {
                return Err(refuse_stage(stage));
            };
            if steps.is_empty() {
                return Err(refuse_stage(stage));
            }
            vec![runs]
        };

        for (job_pos, job) in job_nodes.into_iter().enumerate() {
            let steps = match job.get("steps") {
                None => &[][..],
                Some(n) => n.as_seq().ok_or_else(|| refuse_stage(stage))?,
            };
            for (step_pos, node) in std::iter::once(job).chain(steps.iter()).enumerate() {
                let ref_str = match node.get("uses") {
                    None => continue,
                    Some(uses_node) => uses_node.as_str().ok_or_else(|| refuse_stage(stage))?,
                };
                let Some(raw_target) = ref_str.strip_prefix("./") else {
                    continue;
                };
                let target = if step_pos == 0 {
                    if !is_valid_workflow_rel(raw_target) {
                        return Err(refuse_stage(stage));
                    }
                    raw_target.to_owned()
                } else {
                    let mut matches = Vec::new();
                    for ext in ["yml", "yaml"] {
                        let cand = format!("{raw_target}/action.{ext}");
                        let path = ci_lock::relative_no_symlink(root, &cand)
                            .map_err(|_| refuse_stage(stage))?;
                        if path.is_file() {
                            matches.push(cand);
                        }
                    }
                    if matches.len() != 1 {
                        return Err(refuse_stage(stage));
                    }
                    matches.remove(0)
                };
                refs_to_visit.push((
                    EdgeKey {
                        path: rel.to_owned(),
                        job_pos,
                        step_pos,
                    },
                    target,
                ));
            }
        }

        sources.insert(rel.to_owned(), (doc, sha));
        stack.push(rel.to_owned());
        for (edge_key, target) in refs_to_visit {
            visit(root, &target, stack, sources, edges, budget)?;
            edges.insert(edge_key, target);
        }
        stack.pop();
        Ok(())
    }

    let mut stack = Vec::new();
    match workflows {
        None => {
            let mut found = Vec::new();
            for entry in fs::read_dir(&dir).map_err(|_| refuse_stage(stage))? {
                let entry = entry.map_err(|_| refuse_stage(stage))?;
                let file_name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| refuse_stage(stage))?;
                let has_workflow_suffix = matches!(
                    Path::new(&file_name).extension().and_then(|e| e.to_str()),
                    Some("yaml" | "yml")
                );
                if has_workflow_suffix {
                    found.push(format!(".github/workflows/{file_name}"));
                }
            }
            found.sort();
            for rel in found {
                visit(
                    root,
                    &rel,
                    &mut stack,
                    &mut sources,
                    &mut edges,
                    &mut budget,
                )?;
            }
        }
        Some(list) => {
            if list.is_empty() {
                return Err(refuse_stage(stage));
            }
            let mut seen = BTreeSet::new();
            for wf in list {
                if !seen.insert(wf.as_str()) || !is_valid_workflow_rel(wf) {
                    return Err(refuse_stage(stage));
                }
                let file =
                    ci_lock::relative_no_symlink(root, wf).map_err(|_| refuse_stage(stage))?;
                if !file.is_file() {
                    return Err(refuse_stage(stage));
                }
                visit(root, wf, &mut stack, &mut sources, &mut edges, &mut budget)?;
            }
        }
    }

    if sources.is_empty() {
        return Err(refuse_stage(stage));
    }
    Ok(LoadedGraph { sources, edges })
}

struct StepDetails {
    calls: Map<String, Value>,
    commands: Vec<Value>,
    conditions: Vec<Value>,
}

fn inspect_steps(
    path: &str,
    job_pos: usize,
    steps: &[YamlNode],
    paths: &[String],
    edges: &BTreeMap<EdgeKey, String>,
    review: &mut BTreeSet<String>,
) -> CiResult<StepDetails> {
    let stage = "workflow YAML or local references";
    let mut calls = Map::new();
    let mut commands = Vec::with_capacity(steps.len());
    let mut conditions = Vec::with_capacity(steps.len());
    for (idx, step) in steps.iter().enumerate() {
        let step_pos = idx + 1;
        let has_uses = step.contains_key("uses");
        let has_run = step.contains_key("run");
        if has_uses == has_run {
            return Err(refuse_stage(stage));
        }
        let edge_key = EdgeKey {
            path: path.to_owned(),
            job_pos,
            step_pos,
        };
        if let Some(target) = edges.get(&edge_key) {
            let file_idx = paths
                .iter()
                .position(|p| p == target)
                .ok_or_else(|| refuse_stage(stage))?;
            calls.insert(step_pos.to_string(), json!(file_idx));
        } else if has_uses {
            let uses_str = step
                .get("uses")
                .and_then(YamlNode::as_str)
                .ok_or_else(|| refuse_stage(stage))?;
            let action = uses_str.split('@').next().unwrap_or("");
            if matches!(
                action,
                "actions/cache" | "actions/upload-artifact" | "actions/download-artifact"
            ) {
                review.insert(action.to_owned());
            } else {
                review.insert("external-action".to_owned());
            }
        }
        let run_str = match step.get("run") {
            None => None,
            Some(node) => Some(node.as_str().ok_or_else(|| refuse_stage(stage))?),
        };
        let recognized = run_str.and_then(recognize_command);
        if has_run && recognized.is_none() {
            review.insert("unsupported-command".to_owned());
        }
        commands.push(match recognized {
            Some(c) => Value::String(c.to_owned()),
            None => Value::Null,
        });
        let cond = step.get("if");
        if let Some(cond_str) = cond.and_then(YamlNode::as_str)
            && cond_str.contains("always()")
            && cond_str != "always()"
        {
            review.insert("always-cleanup".to_owned());
        }
        let cond_val = match cond {
            None => Value::Null,
            Some(node) => match node.as_str() {
                Some(s) if matches!(s, "always()" | "failure()" | "success()" | "cancelled()") => {
                    Value::String(s.to_owned())
                }
                _ => Value::String("opaque".to_owned()),
            },
        };
        conditions.push(cond_val);
        if let Some(entries) = step.as_map() {
            for (k, _) in entries {
                review.insert(if is_known_field(k) {
                    k.clone()
                } else {
                    "unknown".to_owned()
                });
            }
        }
    }
    Ok(StepDetails {
        calls,
        commands,
        conditions,
    })
}

fn compute_waves(jobs: &[Value]) -> CiResult<Vec<Vec<usize>>> {
    let mut remaining: BTreeSet<usize> = (0..jobs.len()).collect();
    let mut waves = Vec::new();
    while !remaining.is_empty() {
        let mut ready = Vec::new();
        for &i in &remaining {
            let needs = jobs[i]["needs"].as_array().unwrap();
            let callees = jobs[i]["callee_jobs"].as_array().unwrap();
            let blocked = needs
                .iter()
                .chain(callees.iter())
                .any(|v| remaining.contains(&(v.as_u64().unwrap() as usize)));
            if !blocked {
                ready.push(i);
            }
        }
        if ready.is_empty() {
            return Err(refuse_stage("workflow ordering or Tix validation"));
        }
        for &i in &ready {
            remaining.remove(&i);
        }
        waves.push(ready);
    }
    Ok(waves)
}

fn render_turtle(plan: &Value) -> CiResult<Vec<u8>> {
    let plan_hash = ci_lock::digest(plan)?;
    let iri = format!(
        "https://tixology.dev/workflows/actions-{}",
        &plan_hash[..24]
    );
    let waves = plan["waves"]
        .as_array()
        .ok_or_else(|| refuse_stage("workflow ordering or Tix validation"))?;
    let mut lines = vec![
        "@prefix w: <https://tixology.dev/workflow/v1#> .".to_owned(),
        format!("@prefix c: <{iri}#> ."),
        format!(
            "<{iri}> a w:Workflow ; w:version \"1.0.0\" ; w:initial c:s0 ; w:terminal c:s{} .",
            waves.len()
        ),
        "c:reviewer a w:Role .".to_owned(),
        "c:s0 a w:State .".to_owned(),
    ];
    for (i, wave) in waves.iter().enumerate() {
        let nums: Vec<String> = wave
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap().to_string())
            .collect();
        lines.push(format!("# Review jobs [{}]", nums.join(", ")));
        lines.push(format!("c:s{} a w:State .", i + 1));
        lines.push(format!("c:e{i} a w:SignedEvent ."));
        lines.push(format!(
            "c:t{i} a w:Transition ; w:from c:s{i} ; w:to c:s{} ;",
            i + 1
        ));
        lines.push(format!("    w:role c:reviewer ; w:event c:e{i} ;"));
        lines.push(
            "    w:requireEvidence w:phaseReview ; w:operation w:reviewPhaseDependencies ;"
                .to_owned(),
        );
        lines.push("    w:requireTrue w:currentRevision, w:independentReviewer .".to_owned());
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out.into_bytes())
}

fn validate_runner(group: &Value, labels: &Value) -> CiResult<()> {
    let stage = "profile policy, pins or missing input files";
    if !group.as_str().is_some_and(ci_lock::matches_runner_token) {
        return Err(refuse_stage(stage));
    }
    let arr = labels
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| refuse_stage(stage))?;
    let mut seen = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .filter(|s| ci_lock::matches_runner_token(s))
            .ok_or_else(|| refuse_stage(stage))?;
        if !seen.insert(s) {
            return Err(refuse_stage(stage));
        }
    }
    Ok(())
}

fn render_host(root: &Path, spec: &Value) -> CiResult<(BTreeMap<String, Vec<u8>>, String)> {
    let stage = "profile policy, pins or missing input files";
    let obj = spec.as_object().ok_or_else(|| refuse_stage(stage))?;
    if !ci_lock::exact_keys(
        obj,
        &[
            "kind",
            "version",
            "platform",
            "runner_group",
            "runner_labels",
            "volume",
            "tools",
            "inputs",
            "fixtures",
            "fetch_refs",
            "checks",
        ],
    ) {
        return Err(refuse_stage(stage));
    }
    if obj["kind"].as_str() != Some("host") || obj["version"].as_i64() != Some(1) {
        return Err(refuse_stage(stage));
    }
    if !obj["platform"]
        .as_str()
        .is_some_and(|p| matches!(p, "darwin/arm64" | "linux/amd64" | "linux/arm64"))
    {
        return Err(refuse_stage(stage));
    }
    if !obj["volume"]
        .as_str()
        .is_some_and(|v| matches!(v, "checkout" | "ephemeral"))
    {
        return Err(refuse_stage(stage));
    }
    validate_runner(&obj["runner_group"], &obj["runner_labels"])?;
    let tools = ci_lock::validate_tools(&obj["tools"]).map_err(|_| refuse_stage(stage))?;
    ci_lock::validate_lists(obj).map_err(|_| refuse_stage(stage))?;
    ci_lock::validate_checks(root, &obj["checks"], tools, 900).map_err(|_| refuse_stage(stage))?;

    let mut plan = obj.clone();
    plan.remove("fetch_refs");
    let inputs = ci_lock::hash_declared_files(root, obj["inputs"].as_array().unwrap())
        .map_err(|_| refuse_stage(stage))?;
    let fixtures = ci_lock::hash_declared_files(root, obj["fixtures"].as_array().unwrap())
        .map_err(|_| refuse_stage(stage))?;
    plan.insert("inputs".to_owned(), Value::Object(inputs));
    plan.insert("fixtures".to_owned(), Value::Object(fixtures));
    let plan_val = Value::Object(plan);
    let policy = json!({
        "fetch_refs": obj["fetch_refs"],
        "kind": "host",
        "runner_group": obj["runner_group"],
        "runner_labels": obj["runner_labels"],
        "volume": obj["volume"],
    });
    let lock = json!({
        "plan": plan_val,
        "plan_sha256": ci_lock::digest(&plan_val)?,
        "policy": policy,
        "policy_sha256": ci_lock::digest(&policy)?,
    });

    let mut files = BTreeMap::new();
    files.insert("host.lock.json".to_owned(), ci_lock::encode(&lock)?);
    files.insert("source.json".to_owned(), ci_lock::encode(spec)?);
    let mut manifest = Map::new();
    for (name, data) in &files {
        manifest.insert(name.clone(), Value::String(ci_lock::digest_bytes(data)));
    }
    Ok((files, ci_lock::digest(&Value::Object(manifest))?))
}

fn render_image_builder(
    root: &Path,
    spec: &Value,
) -> CiResult<(BTreeMap<String, Vec<u8>>, String)> {
    let stage = "profile policy, pins or missing input files";
    let obj = spec.as_object().ok_or_else(|| refuse_stage(stage))?;
    if !ci_lock::exact_keys(
        obj,
        &[
            "kind",
            "version",
            "platform",
            "runner_group",
            "runner_labels",
            "recipe",
            "context",
            "offline_verify",
            "cleanup_always",
            "registry",
            "tools",
            "inputs",
            "fixtures",
            "fetch_refs",
            "checks",
        ],
    ) {
        return Err(refuse_stage(stage));
    }
    if obj["kind"].as_str() != Some("image-builder") || obj["version"].as_i64() != Some(1) {
        return Err(refuse_stage(stage));
    }
    if !obj["platform"]
        .as_str()
        .is_some_and(|p| matches!(p, "linux/amd64" | "linux/arm64"))
    {
        return Err(refuse_stage(stage));
    }
    if obj["context"].as_str() != Some("none")
        || obj["offline_verify"].as_bool() != Some(true)
        || obj["cleanup_always"].as_bool() != Some(true)
    {
        return Err(refuse_stage(stage));
    }
    validate_runner(&obj["runner_group"], &obj["runner_labels"])?;
    let tools = ci_lock::validate_tools(&obj["tools"]).map_err(|_| refuse_stage(stage))?;
    ci_lock::validate_lists(obj).map_err(|_| refuse_stage(stage))?;
    let recipe = obj["recipe"].as_str().ok_or_else(|| refuse_stage(stage))?;
    if !obj["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some(recipe))
    {
        return Err(refuse_stage(stage));
    }

    let registry = obj["registry"]
        .as_object()
        .ok_or_else(|| refuse_stage(stage))?;
    if !ci_lock::exact_keys(
        registry,
        &["mode", "target", "forbidden_targets", "credential_broker"],
    ) {
        return Err(refuse_stage(stage));
    }
    if registry["mode"].as_str() != Some("shadow") {
        return Err(refuse_stage(stage));
    }
    let target = registry["target"]
        .as_str()
        .filter(|s| ci_lock::matches_registry_target(s))
        .ok_or_else(|| refuse_stage(stage))?;
    if target.contains(":latest")
        || target.contains('@')
        || !SHADOW_PREFIXES.iter().any(|p| target.starts_with(p))
    {
        return Err(refuse_stage(stage));
    }
    let forbidden_arr = registry["forbidden_targets"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| refuse_stage(stage))?;
    let mut forbidden_set = BTreeSet::new();
    for item in forbidden_arr {
        let s = item
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| refuse_stage(stage))?;
        if !forbidden_set.insert(s) {
            return Err(refuse_stage(stage));
        }
    }
    if !PRODUCTION_PREFIXES
        .iter()
        .all(|p| forbidden_set.contains(p))
        || forbidden_set.iter().any(|p| target.starts_with(p))
    {
        return Err(refuse_stage(stage));
    }
    if !registry["credential_broker"]
        .as_str()
        .is_some_and(ci_lock::matches_fetch_ref)
    {
        return Err(refuse_stage(stage));
    }
    ci_lock::validate_checks(root, &obj["checks"], tools, 900).map_err(|_| refuse_stage(stage))?;

    let inputs = ci_lock::hash_declared_files(root, obj["inputs"].as_array().unwrap())
        .map_err(|_| refuse_stage(stage))?;
    let fixtures = ci_lock::hash_declared_files(root, obj["fixtures"].as_array().unwrap())
        .map_err(|_| refuse_stage(stage))?;
    let recipe_sha = inputs[recipe]["sha256"].clone();
    let mut plan = obj.clone();
    plan.remove("fetch_refs");
    plan.insert("inputs".to_owned(), Value::Object(inputs));
    plan.insert("fixtures".to_owned(), Value::Object(fixtures));
    plan.insert("recipe_sha256".to_owned(), recipe_sha);
    let plan_val = Value::Object(plan);
    let policy = json!({
        "cleanup_always": true,
        "context": "none",
        "fetch_refs": obj["fetch_refs"],
        "kind": "image-builder",
        "offline_verify": true,
        "registry_mode": "shadow",
        "runner_group": obj["runner_group"],
        "runner_labels": obj["runner_labels"],
    });
    let lock = json!({
        "plan": plan_val,
        "plan_sha256": ci_lock::digest(&plan_val)?,
        "policy": policy,
        "policy_sha256": ci_lock::digest(&policy)?,
    });

    let mut files = BTreeMap::new();
    files.insert("builder.lock.json".to_owned(), ci_lock::encode(&lock)?);
    files.insert("source.json".to_owned(), ci_lock::encode(spec)?);
    let mut manifest = Map::new();
    for (name, data) in &files {
        manifest.insert(name.clone(), Value::String(ci_lock::digest_bytes(data)));
    }
    Ok((files, ci_lock::digest(&Value::Object(manifest))?))
}

fn render_profile(root: &Path, spec: &Value) -> CiResult<(BTreeMap<String, Vec<u8>>, String)> {
    let stage = "profile policy, pins or missing input files";
    let obj = spec.as_object().ok_or_else(|| refuse_stage(stage))?;
    let kind = match obj.get("kind") {
        None => "container",
        Some(v) => v.as_str().ok_or_else(|| refuse_stage(stage))?,
    };
    match kind {
        "container" => ci_lock::render_container(root, spec).map_err(|_| refuse_stage(stage)),
        "host" => render_host(root, spec),
        "image-builder" => render_image_builder(root, spec),
        _ => Err(refuse_stage(stage)),
    }
}

fn validate_non_empty_unique_strings(val: &Value) -> CiResult<()> {
    let stage = "profile policy, pins or missing input files";
    let arr = val
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| refuse_stage(stage))?;
    let mut seen = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| refuse_stage(stage))?;
        if !seen.insert(s) {
            return Err(refuse_stage(stage));
        }
    }
    Ok(())
}

fn render_admission(
    files: &[Value],
    jobs: &[Value],
    raw_profiles: &Map<String, Value>,
    admission_val: &Value,
) -> CiResult<Vec<u8>> {
    let stage = "profile policy, pins or missing input files";
    let admission = admission_val
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| refuse_stage(stage))?;
    let base_keys: BTreeSet<&str> = [
        "events",
        "workflow_dispatch",
        "ref_guard",
        "concurrency",
        "fail_fast",
        "permissions",
        "shadow_isolation",
    ]
    .into_iter()
    .collect();
    let allowed_keys: BTreeSet<&str> = base_keys
        .iter()
        .copied()
        .chain(["push", "pull_request"])
        .collect();

    let mut normalized = Map::new();
    for (key, entry_val) in admission {
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_digit()) {
            return Err(refuse_stage(stage));
        }
        let idx: usize = key.parse().map_err(|_| refuse_stage(stage))?;
        if idx.to_string() != *key || idx >= files.len() {
            return Err(refuse_stage(stage));
        }
        let file_events: BTreeSet<&str> = files[idx]
            .get("events")
            .and_then(Value::as_array)
            .ok_or_else(|| refuse_stage(stage))?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let entry = entry_val.as_object().ok_or_else(|| refuse_stage(stage))?;
        let entry_keys: BTreeSet<&str> = entry.keys().map(String::as_str).collect();
        if !base_keys.is_subset(&entry_keys) || !entry_keys.is_subset(&allowed_keys) {
            return Err(refuse_stage(stage));
        }
        let events_arr = entry["events"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| refuse_stage(stage))?;
        let mut events_set = BTreeSet::new();
        for ev in events_arr {
            let s = ev.as_str().ok_or_else(|| refuse_stage(stage))?;
            if !events_set.insert(s) || !file_events.contains(s) {
                return Err(refuse_stage(stage));
            }
        }
        let wd = entry["workflow_dispatch"]
            .as_bool()
            .ok_or_else(|| refuse_stage(stage))?;
        if wd != events_set.contains("workflow_dispatch") {
            return Err(refuse_stage(stage));
        }
        if let Some(push_val) = entry.get("push") {
            if !events_set.contains("push") {
                return Err(refuse_stage(stage));
            }
            let push = push_val
                .as_object()
                .filter(|m| !m.is_empty())
                .ok_or_else(|| refuse_stage(stage))?;
            for (pk, pv) in push {
                if !matches!(pk.as_str(), "branches" | "paths") {
                    return Err(refuse_stage(stage));
                }
                validate_non_empty_unique_strings(pv)?;
            }
        }
        if let Some(pr_val) = entry.get("pull_request") {
            if !events_set.contains("pull_request") {
                return Err(refuse_stage(stage));
            }
            let pr = pr_val
                .as_object()
                .filter(|m| !m.is_empty())
                .ok_or_else(|| refuse_stage(stage))?;
            for (pk, pv) in pr {
                match pk.as_str() {
                    "branches" | "paths" | "types" => validate_non_empty_unique_strings(pv)?,
                    "same_repo_only" => {
                        if !pv.is_boolean() {
                            return Err(refuse_stage(stage));
                        }
                    }
                    _ => return Err(refuse_stage(stage)),
                }
            }
        }
        match &entry["ref_guard"] {
            Value::Null => {}
            Value::String(s) if !s.is_empty() => {}
            _ => return Err(refuse_stage(stage)),
        }
        match &entry["concurrency"] {
            Value::Null => {}
            Value::Object(conc) => {
                if !ci_lock::exact_keys(conc, &["group", "cancel_in_progress"]) {
                    return Err(refuse_stage(stage));
                }
                if conc["group"].as_str().is_none_or(|s| s.is_empty()) {
                    return Err(refuse_stage(stage));
                }
                let cip_ok = conc["cancel_in_progress"].is_boolean()
                    || conc["cancel_in_progress"]
                        .as_str()
                        .is_some_and(|s| ALLOWED_CANCEL_IN_PROGRESS_RULES.contains(&s));
                if !cip_ok {
                    return Err(refuse_stage(stage));
                }
            }
            _ => return Err(refuse_stage(stage)),
        }
        if !entry["fail_fast"].is_boolean() {
            return Err(refuse_stage(stage));
        }
        let perms = entry["permissions"]
            .as_object()
            .ok_or_else(|| refuse_stage(stage))?;
        for (pk, pv) in perms {
            if !ci_lock::matches_perm_key(pk)
                || !pv
                    .as_str()
                    .is_some_and(|v| matches!(v, "read" | "write" | "none"))
            {
                return Err(refuse_stage(stage));
            }
        }
        let shadow_iso = entry["shadow_isolation"]
            .as_bool()
            .ok_or_else(|| refuse_stage(stage))?;
        let uses_builder = jobs
            .iter()
            .filter(|j| j["file"].as_u64() == Some(idx as u64))
            .flat_map(|j| j["rows"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .any(|row_id| {
                raw_profiles
                    .get(row_id)
                    .and_then(|p| p.get("kind"))
                    .and_then(Value::as_str)
                    == Some("image-builder")
            });
        if (perms.get("packages").and_then(Value::as_str) == Some("write") || uses_builder)
            && !shadow_iso
        {
            return Err(refuse_stage(stage));
        }
        normalized.insert(key.clone(), entry_val.clone());
    }
    ci_lock::encode(&Value::Object(normalized))
}

/// Resolve a path lexically even when the target does not exist yet.
/// Rejects dangling symlinks when `reject_symlink_leaf` is true.
fn resolve_path(path: &Path, reject_symlink_leaf: bool) -> CiResult<PathBuf> {
    let stage = "source or policy path";
    let path: PathBuf = path.components().collect();
    if path.as_os_str().is_empty() {
        return Err(refuse_stage(stage));
    }
    if reject_symlink_leaf
        && let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(refuse_stage(stage));
    }
    let abs = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map_err(|_| refuse_stage(stage))?
            .join(path)
    };
    if let Ok(canon) = fs::canonicalize(&abs) {
        return Ok(canon);
    }
    let mut existing = abs.as_path();
    let mut tail: Vec<Component<'_>> = Vec::new();
    while !existing.exists() {
        let Some(parent) = existing.parent() else {
            return Err(refuse_stage(stage));
        };
        if let Some(comp) = existing.components().next_back() {
            tail.push(comp);
        }
        existing = parent;
    }
    let mut resolved = fs::canonicalize(existing).map_err(|_| refuse_stage(stage))?;
    for comp in tail.into_iter().rev() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(s) => resolved.push(s),
            _ => return Err(refuse_stage(stage)),
        }
    }
    Ok(resolved)
}

fn verify_output_dir(folder: &Path, output: &BTreeMap<String, Vec<u8>>) -> CiResult<()> {
    let stage = "approval digest or output integrity";
    let meta = fs::symlink_metadata(folder).map_err(|_| refuse_stage(stage))?;
    if !meta.file_type().is_dir() {
        return Err(refuse_stage(stage));
    }
    let mut expected_files: BTreeSet<String> = output.keys().cloned().collect();
    let mut expected_dirs: BTreeSet<String> = BTreeSet::new();
    for key in output.keys() {
        if let Some((parent, _)) = key.rsplit_once('/') {
            let mut cur = String::new();
            for part in parent.split('/') {
                if !cur.is_empty() {
                    cur.push('/');
                }
                cur.push_str(part);
                expected_dirs.insert(cur.clone());
            }
        }
    }

    fn walk(
        base: &Path,
        cur: &Path,
        output: &BTreeMap<String, Vec<u8>>,
        expected_files: &mut BTreeSet<String>,
        expected_dirs: &mut BTreeSet<String>,
    ) -> CiResult<()> {
        let stage = "approval digest or output integrity";
        for entry in fs::read_dir(cur).map_err(|_| refuse_stage(stage))? {
            let entry = entry.map_err(|_| refuse_stage(stage))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|_| refuse_stage(stage))?;
            if meta.file_type().is_symlink() {
                return Err(refuse_stage(stage));
            }
            let rel = path
                .strip_prefix(base)
                .map_err(|_| refuse_stage(stage))?
                .to_string_lossy()
                .replace('\\', "/");
            if let Some(expected_bytes) = output.get(&rel) {
                if !expected_files.remove(&rel) || !meta.file_type().is_file() {
                    return Err(refuse_stage(stage));
                }
                if meta.len() != expected_bytes.len() as u64 {
                    return Err(refuse_stage(stage));
                }
                let actual = fs::read(&path).map_err(|_| refuse_stage(stage))?;
                if actual != *expected_bytes {
                    return Err(refuse_stage(stage));
                }
            } else if expected_dirs.remove(&rel) {
                if !meta.file_type().is_dir() {
                    return Err(refuse_stage(stage));
                }
                walk(base, &path, output, expected_files, expected_dirs)?;
            } else {
                return Err(refuse_stage(stage));
            }
        }
        Ok(())
    }

    walk(
        folder,
        folder,
        output,
        &mut expected_files,
        &mut expected_dirs,
    )?;
    if !expected_files.is_empty() || !expected_dirs.is_empty() {
        return Err(refuse_stage(stage));
    }
    Ok(())
}

fn default_turtle_check(ttl: &str) -> Result<(), String> {
    if !ttl.starts_with("@prefix w: <https://tixology.dev/workflow/v1#> .")
        || !ttl.contains("a w:Workflow")
    {
        return Err("invalid generated workflow Turtle".to_owned());
    }
    Ok(())
}

/// Convert frozen GitHub Actions workflows in `root` into a review-only Tix CI
/// dependency map, validated Turtle workflow, and optional locked offline profiles.
/// `validate_turtle` validates the generated `workflow.ttl` bytes.
pub fn convert_workflows_with_validator<F>(
    root: &Path,
    opts: &ConvertOptions<'_>,
    validate_turtle: F,
) -> CiResult<Value>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    let canon_root = fs::canonicalize(root).map_err(|_| refuse_stage("source or policy path"))?;
    let policy = match opts.policy {
        Some(policy_path) => {
            let resolved_policy = resolve_path(policy_path, true)?;
            if resolved_policy.starts_with(&canon_root) {
                return Err(refuse_stage("source or policy path"));
            }
            let text = fs::read_to_string(&resolved_policy)
                .map_err(|_| refuse_stage("source or policy path"))?;
            Some(ci_lock::parse(&text).map_err(|_| refuse_stage("source or policy path"))?)
        }
        None => None,
    };

    let graph = load_graph(&canon_root, opts.workflows)?;
    let paths: Vec<String> = graph.sources.keys().cloned().collect();
    let mut files: Vec<Value> = Vec::with_capacity(paths.len());
    let mut jobs: Vec<Value> = Vec::new();
    let mut rows = Map::new();

    for (file_idx, path) in paths.iter().enumerate() {
        let (doc, sha) = &graph.sources[path];
        let mut file_review = BTreeSet::new();
        if let Some(entries) = doc.as_map() {
            for (k, _) in entries {
                if !matches!(k.as_str(), "jobs" | "name") {
                    file_review.insert(if is_known_field(k) {
                        k.clone()
                    } else {
                        "unknown".to_owned()
                    });
                }
            }
        }
        review_concurrency(doc, &mut file_review);
        let mut entry = Map::new();
        entry.insert("sha256".to_owned(), Value::String(sha.clone()));
        entry.insert("fields".to_owned(), doc.shape());

        if !path.starts_with(".github/workflows/") {
            let steps = doc
                .get("runs")
                .and_then(|r| r.get("steps"))
                .and_then(YamlNode::as_seq)
                .ok_or_else(|| refuse_stage("workflow YAML or local references"))?;
            let details = inspect_steps(path, 0, steps, &paths, &graph.edges, &mut file_review)?;
            entry.insert("calls".to_owned(), Value::Object(details.calls));
            entry.insert("commands".to_owned(), Value::Array(details.commands));
            entry.insert("conditions".to_owned(), Value::Array(details.conditions));
            entry.insert(
                "review".to_owned(),
                Value::Array(file_review.into_iter().map(Value::String).collect()),
            );
            files.push(Value::Object(entry));
            continue;
        }

        let on_node = doc
            .get("on")
            .ok_or_else(|| refuse_stage("workflow YAML or local references"))?;
        let trigger_keys: Vec<&str> = match on_node {
            YamlNode::Scalar(s) => vec![s.as_str()],
            YamlNode::Seq(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(
                        item.as_str()
                            .ok_or_else(|| refuse_stage("workflow YAML or local references"))?,
                    );
                }
                out
            }
            YamlNode::Map(entries) => entries.iter().map(|(k, _)| k.as_str()).collect(),
        };
        if trigger_keys.is_empty() {
            return Err(refuse_stage("workflow YAML or local references"));
        }
        let events: Vec<Value> = trigger_keys
            .into_iter()
            .map(|k| {
                Value::String(
                    if matches!(
                        k,
                        "push"
                            | "pull_request"
                            | "workflow_call"
                            | "workflow_dispatch"
                            | "schedule"
                    ) {
                        k.to_owned()
                    } else {
                        "opaque".to_owned()
                    },
                )
            })
            .collect();
        entry.insert("events".to_owned(), Value::Array(events));
        entry.insert(
            "review".to_owned(),
            Value::Array(file_review.into_iter().map(Value::String).collect()),
        );
        files.push(Value::Object(entry));

        let job_entries = doc
            .get("jobs")
            .and_then(YamlNode::as_map)
            .ok_or_else(|| refuse_stage("workflow YAML or local references"))?;
        let names: Vec<&str> = job_entries.iter().map(|(k, _)| k.as_str()).collect();
        let base = jobs.len();
        for (position, (_job_name, job)) in job_entries.iter().enumerate() {
            let needs_names = match job.get("needs") {
                None => Vec::new(),
                Some(node) => extract_needs(node)?,
            };
            let mut needs = Vec::with_capacity(needs_names.len());
            for target in &needs_names {
                let pos = names
                    .iter()
                    .position(|n| *n == target.as_str())
                    .ok_or_else(|| refuse_stage("workflow YAML or local references"))?;
                needs.push(json!(base + pos));
            }
            let mut review = BTreeSet::new();
            if let Some(props) = job.as_map() {
                for (k, _) in props {
                    if k != "needs" {
                        review.insert(if is_known_field(k) {
                            k.clone()
                        } else {
                            "unknown".to_owned()
                        });
                    }
                }
            }
            review_concurrency(job, &mut review);
            let strategy = job.get("strategy");
            if let Some(s) = strategy
                && s.get("fail-fast").and_then(YamlNode::as_str) == Some("false")
            {
                review.insert("fail-fast-false".to_owned());
            }
            let steps_opt = job.get("steps");
            let steps = match steps_opt {
                None => &[][..],
                Some(node) => node
                    .as_seq()
                    .ok_or_else(|| refuse_stage("workflow YAML or local references"))?,
            };
            let has_uses = job.contains_key("uses");
            if steps.is_empty() != has_uses {
                return Err(refuse_stage("workflow YAML or local references"));
            }
            if let Some(runner) = job.get("runs-on") {
                if runner.contains_substr_lower("macos") || runner.contains_substr_lower("windows")
                {
                    review.insert("unsupported-platform".to_owned());
                    if runner.contains_substr_lower("macos")
                        && runner.contains_substr_lower("arm64")
                    {
                        review.insert("native-macos".to_owned());
                    }
                } else if !matches!(
                    runner.as_str(),
                    Some("ubuntu-latest" | "ubuntu-22.04" | "ubuntu-24.04")
                ) {
                    review.insert("resolve-platform".to_owned());
                }
                if runner.as_map().is_some()
                    || runner.contains_substr_lower("self-hosted")
                    || runner.contains_substr_lower("${{ matrix.")
                {
                    review.insert("self-hosted-runner".to_owned());
                }
            }
            if let Some(minutes_node) = job.get("timeout-minutes") {
                let minutes = minutes_node
                    .as_str()
                    .ok_or_else(|| refuse_stage("workflow YAML or local references"))?;
                let valid_minutes = !minutes.is_empty()
                    && minutes.bytes().all(|b| b.is_ascii_digit())
                    && minutes
                        .parse::<u64>()
                        .ok()
                        .is_some_and(|m| (1..=15).contains(&m));
                if !valid_minutes {
                    review.insert("lease-limit".to_owned());
                }
            }
            let job_edge = EdgeKey {
                path: path.clone(),
                job_pos: position,
                step_pos: 0,
            };
            let job_callee_path = graph.edges.get(&job_edge);
            if has_uses && job_callee_path.is_none() {
                review.insert("unsupported-remote-workflow".to_owned());
            }
            let mut details =
                inspect_steps(path, position, steps, &paths, &graph.edges, &mut review)?;
            if let Some(target) = job_callee_path {
                let target_idx = paths
                    .iter()
                    .position(|p| p == target)
                    .ok_or_else(|| refuse_stage("workflow YAML or local references"))?;
                details.calls.insert("0".to_owned(), json!(target_idx));
            }
            let variants = match expand_matrix(strategy) {
                Ok(v) => v,
                Err(_) => {
                    review.insert("unsupported-matrix".to_owned());
                    Vec::new()
                }
            };
            if variants
                .iter()
                .any(|v| v.to_string().to_ascii_lowercase().contains("self-hosted"))
            {
                review.insert("self-hosted-runner".to_owned());
            }
            let job_idx = jobs.len();
            let mut ids = Vec::with_capacity(variants.len());
            for (row_idx, variant) in variants.iter().enumerate() {
                let key = format!("j{job_idx}r{row_idx}");
                rows.insert(key.clone(), Value::String(ci_lock::digest(variant)?));
                ids.push(Value::String(key));
            }
            if rows.len() > MAX_TOTAL_ROWS || jobs.len() >= MAX_TOTAL_JOBS {
                return Err(refuse_stage("workflow YAML or local references"));
            }
            jobs.push(json!({
                "callee_jobs": [],
                "calls": Value::Object(details.calls),
                "commands": Value::Array(details.commands),
                "conditions": Value::Array(details.conditions),
                "file": file_idx,
                "needs": Value::Array(needs),
                "position": position,
                "reusable": has_uses,
                "review": review.into_iter().map(Value::String).collect::<Vec<_>>(),
                "rows": Value::Array(ids),
            }));
        }
    }

    let source_pairs: Vec<Value> = paths
        .iter()
        .map(|p| json!([p, graph.sources[p].1]))
        .collect();
    let source = ci_lock::digest(&Value::Array(source_pairs))?;

    let mut executable = BTreeSet::new();
    let snapshot_files: Vec<Option<u64>> = jobs.iter().map(|j| j["file"].as_u64()).collect();
    for job in &mut jobs {
        if let Some(target_file) = job["calls"].get("0").and_then(Value::as_u64) {
            let callees: Vec<Value> = snapshot_files
                .iter()
                .enumerate()
                .filter_map(|(i, f)| {
                    if *f == Some(target_file) {
                        Some(json!(i))
                    } else {
                        None
                    }
                })
                .collect();
            if callees.is_empty() {
                return Err(refuse_stage("workflow YAML or local references"));
            }
            job["callee_jobs"] = Value::Array(callees);
        } else if job["reusable"].as_bool() != Some(true) {
            for r in job["rows"].as_array().unwrap() {
                executable.insert(r.as_str().unwrap().to_owned());
            }
        }
    }

    let mut output: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut profiles = Map::new();
    let policy_stage = "profile policy, pins or missing input files";
    if let Some(policy_val) = &policy {
        let policy_obj = policy_val
            .as_object()
            .ok_or_else(|| refuse_stage(policy_stage))?;
        let keys_ok = ci_lock::exact_keys(policy_obj, &["source", "profiles"])
            || ci_lock::exact_keys(policy_obj, &["source", "profiles", "admission"]);
        if !keys_ok || policy_obj["source"].as_str() != Some(source.as_str()) {
            return Err(refuse_stage(policy_stage));
        }
        let raw_profiles = policy_obj["profiles"]
            .as_object()
            .ok_or_else(|| refuse_stage(policy_stage))?;
        for (key, spec) in raw_profiles {
            if !executable.contains(key) {
                return Err(refuse_stage(policy_stage));
            }
            let checks = spec
                .get("checks")
                .and_then(Value::as_array)
                .ok_or_else(|| refuse_stage(policy_stage))?;
            if !checks.iter().all(|c| {
                c.get("timeout")
                    .and_then(Value::as_i64)
                    .is_some_and(|t| t <= 900)
            }) {
                return Err(refuse_stage(policy_stage));
            }
            let r_pos = key.find('r').ok_or_else(|| refuse_stage(policy_stage))?;
            let job_idx: usize = key[1..r_pos]
                .parse()
                .map_err(|_| refuse_stage(policy_stage))?;
            let direct = jobs[job_idx]["commands"].as_array().unwrap();
            if !direct.is_empty() && direct.iter().all(Value::is_string) {
                let mut check_cmds = Vec::with_capacity(checks.len());
                for check in checks {
                    let argv = check
                        .get("argv")
                        .and_then(Value::as_array)
                        .ok_or_else(|| refuse_stage(policy_stage))?;
                    let mut parts = Vec::with_capacity(argv.len());
                    for a in argv {
                        let s = a.as_str().ok_or_else(|| refuse_stage(policy_stage))?;
                        if s.is_empty() || s.chars().any(char::is_whitespace) {
                            return Err(refuse_stage(policy_stage));
                        }
                        parts.push(s);
                    }
                    let joined = parts.join(" ");
                    let Some(cmd_id) = recognize_command(&joined) else {
                        return Err(refuse_stage(policy_stage));
                    };
                    check_cmds.push(Value::String(cmd_id.to_owned()));
                }
                if direct != &check_cmds {
                    return Err(refuse_stage(policy_stage));
                }
            }
            let (payload, profile_digest) = render_profile(&canon_root, spec)?;
            profiles.insert(key.clone(), Value::String(profile_digest));
            for (name, bytes) in payload {
                output.insert(format!("{key}/{name}"), bytes);
            }
        }
        if let Some(admission) = policy_obj.get("admission") {
            output.insert(
                "admission.json".to_owned(),
                render_admission(&files, &jobs, raw_profiles, admission)?,
            );
        }
    }

    let missing: Vec<Value> = executable
        .iter()
        .filter(|k| !profiles.contains_key(*k))
        .cloned()
        .map(Value::String)
        .collect();
    let waves = compute_waves(&jobs)?;
    let mut plan_obj = Map::new();
    plan_obj.insert("active".to_owned(), Value::Bool(false));
    plan_obj.insert(
        "converter".to_owned(),
        Value::String(sha256_hex(include_bytes!("convert.rs"))),
    );
    plan_obj.insert("files".to_owned(), Value::Array(files));
    plan_obj.insert("jobs".to_owned(), Value::Array(jobs));
    plan_obj.insert("missing".to_owned(), Value::Array(missing));
    plan_obj.insert(
        "parser".to_owned(),
        Value::String(PARSER_VERSION.to_owned()),
    );
    plan_obj.insert("profiles".to_owned(), Value::Object(profiles));
    plan_obj.insert(
        "renderer".to_owned(),
        Value::String(sha256_hex(include_bytes!("ci_lock.rs"))),
    );
    plan_obj.insert("rows".to_owned(), Value::Object(rows));
    plan_obj.insert("source".to_owned(), Value::String(source));
    plan_obj.insert("waves".to_owned(), json!(waves));
    if let Some(selected) = opts.workflows {
        let mut sorted = selected.to_vec();
        sorted.sort();
        plan_obj.insert("selected".to_owned(), json!(sorted));
    }
    let mut plan_val = Value::Object(plan_obj);

    let ttl = render_turtle(&plan_val)?;
    let ttl_str = std::str::from_utf8(&ttl)
        .map_err(|_| refuse_stage("workflow ordering or Tix validation"))?;
    validate_turtle(ttl_str).map_err(|_| refuse_stage("workflow ordering or Tix validation"))?;
    output.insert("workflow.ttl".to_owned(), ttl);
    output.insert("map.json".to_owned(), ci_lock::encode(&plan_val)?);

    let mut digest_map = Map::new();
    for (k, v) in &output {
        digest_map.insert(k.clone(), Value::String(ci_lock::digest_bytes(v)));
    }
    let candidate_digest = ci_lock::digest(&Value::Object(digest_map))?;
    plan_val
        .as_object_mut()
        .unwrap()
        .insert("digest".to_owned(), Value::String(candidate_digest.clone()));

    let integrity_stage = "approval digest or output integrity";
    if let Some(expected) = opts.verify
        && (opts.out.is_none() || candidate_digest != expected)
    {
        return Err(refuse_stage(integrity_stage));
    }
    if let Some(raw_folder) = opts.out {
        let folder: PathBuf = raw_folder.components().collect();
        if folder.as_os_str().is_empty() {
            return Err(refuse_stage(integrity_stage));
        }
        let resolved_out = resolve_path(&folder, true)?;
        if resolved_out.starts_with(&canon_root) {
            return Err(refuse_stage(integrity_stage));
        }
        if !folder.exists() && opts.verify.is_none() {
            let parent = resolved_out
                .parent()
                .ok_or_else(|| refuse_stage(integrity_stage))?;
            let temp = tempfile::Builder::new()
                .tempdir_in(parent)
                .map_err(|_| refuse_stage(integrity_stage))?;
            let stage_dir = temp.path().join("candidate");
            fs::create_dir(&stage_dir).map_err(|_| refuse_stage(integrity_stage))?;
            for (name, data) in &output {
                let target = stage_dir.join(name);
                if let Some(p) = target.parent() {
                    fs::create_dir_all(p).map_err(|_| refuse_stage(integrity_stage))?;
                }
                fs::write(&target, data).map_err(|_| refuse_stage(integrity_stage))?;
            }
            fs::rename(&stage_dir, &folder).map_err(|_| refuse_stage(integrity_stage))?;
        }
        verify_output_dir(&folder, &output)?;
    }

    Ok(plan_val)
}

/// Convert frozen GitHub Actions workflows using the built-in Turtle header validator.
/// Callers with access to `tixology-workflow` should prefer
/// [`convert_workflows_with_validator`] with `Package::parse_turtle`.
pub fn convert_workflows(root: &Path, opts: &ConvertOptions<'_>) -> CiResult<Value> {
    convert_workflows_with_validator(root, opts, default_turtle_check)
}

/// Produce a deterministic read-only conversion preview for workflows inside `repo_root`.
pub fn preview_workflows(repo_root: &Path, single_workflow: Option<&str>) -> CiResult<Value> {
    let owned: Option<Vec<String>> = single_workflow.map(|s| vec![s.to_owned()]);
    let opts = ConvertOptions {
        workflows: owned.as_deref(),
        ..Default::default()
    };
    convert_workflows(repo_root, &opts)
}
