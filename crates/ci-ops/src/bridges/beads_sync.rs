//! `beads-sync` `BridgePlugin` adapter and deterministic reconciliation logic
//! matching `integrations/beads-sync/sync.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Mutex,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_plugin_sdk::{
    BridgeDisposition, BridgeEnvelope, BridgePlugin, ConformanceFault, ConformanceHooks,
    HealthStatus, PluginConfig, PluginError, PluginErrorKind, PluginManifest, PluginRegistry,
    PreflightContext, PreflightReport, TixPlugin,
};

use crate::{
    bridges::{BridgeLifecycleState, load_embedded_plugin},
    error::{CiOpsError, CiResult},
    process::{ProcessOptions, parse_unique_json, run_with_deadline, sha256_hex},
};

pub const MANIFEST_TOML: &str = include_str!("../../../../plugins/bridge/beads-sync/plugin.toml");
pub const SCHEMA_JSON: &str = include_str!("../../../../plugins/bridge/beads-sync/schema.json");
pub const VOCAB: &str = "urn:tixology:vocab:";

const VALID_STATUSES: &[&str] = &[
    "open",
    "claimed",
    "completed",
    "awaiting_review",
    "reviewing",
    "held",
    "accepted",
];

pub fn manifest() -> Result<PluginManifest, PluginError> {
    Ok(load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?.0)
}

pub fn register_beads_sync_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    let (manifest, schema) = load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?;
    registry.register(manifest, Some(schema))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsSyncConfig {
    pub origin: String,
    pub project: String,
    pub scope: String,
    pub tracker: String,
    pub prefix: String,
    #[serde(default = "default_import_sources")]
    pub import_sources: Vec<String>,
    #[serde(default = "default_interval")]
    pub interval_seconds: u64,
}

fn default_import_sources() -> Vec<String> {
    vec!["tracker".into()]
}

fn default_interval() -> u64 {
    60
}

/// Exact digest parity with Python `integrations/beads-sync/sync.py:digest`.
pub fn beads_digest(domain: &[u8], parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        let encoded = part.as_bytes();
        hasher.update((encoded.len() as u64).to_be_bytes());
        hasher.update(encoded);
    }
    hex::encode(hasher.finalize())
}

fn node_field<'a>(node: &'a Value, name: &str) -> CiResult<&'a Value> {
    let key = format!("{VOCAB}{name}");
    let arr = node
        .get(&key)
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("invalid_input", "missing vocab field array"))?;
    if arr.len() != 1 {
        return Err(CiOpsError::new(
            "invalid_input",
            "expected exactly one vocab field value",
        ));
    }
    Ok(&arr[0])
}

fn is_valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Map a JSON-LD task node to `(issue_id, Option<external_ref>)`.
pub fn target(config: &BeadsSyncConfig, node: &Value) -> CiResult<(String, Option<String>)> {
    let task = node_field(node, "id")?
        .as_str()
        .ok_or_else(|| CiOpsError::new("invalid_input", "task id must be string"))?;
    if !is_valid_id(task) {
        return Err(CiOpsError::new("invalid_input", "invalid task ID"));
    }
    if let Some(rest) = task.strip_prefix("import-")
        && rest.len() == 64
        && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        let path = node_field(node, "path")?
            .as_str()
            .ok_or_else(|| CiOpsError::new("invalid_input", "task path must be string"))?;
        let destination = path.strip_suffix(&format!("{task}/")).unwrap_or(path);
        let doc_raw = node_field(node, "document")?
            .get("@value")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_input", "document missing @value"))?;
        let doc_val = parse_unique_json(doc_raw)?;
        let external = doc_val
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_input", "invalid imported issue ID"))?;
        if external.trim().is_empty()
            || external.len() > 256
            || external.chars().any(|c| c.is_control())
        {
            return Err(CiOpsError::new(
                "invalid_input",
                "invalid imported issue ID",
            ));
        }
        for src in &config.import_sources {
            let expected = beads_digest(
                b"tixology:import:beads:v1\0",
                &[&config.project, destination, src, external],
            );
            if task == format!("import-{expected}") {
                return Ok((external.to_owned(), None));
            }
        }
        return Err(CiOpsError::new(
            "refused",
            "imported issue does not match a configured source",
        ));
    }
    let identity = beads_digest(
        b"tixology:mirror:beads:v1\0",
        &[&config.origin, &config.project, task],
    );
    Ok((
        format!("{}-{}", config.prefix, &identity[..32]),
        Some(format!("tixology:{identity}")),
    ))
}

/// Spawn `tix` or `bd` with stripped `TIXOLOGY_*` / `BEADS_DB` env vars for `bd`.
pub fn call_cli_json(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    body: Option<&Value>,
) -> CiResult<Value> {
    let mut env_override = None;
    if program == "bd" {
        let dir =
            cwd.ok_or_else(|| CiOpsError::new("invalid_config", "bd requires tracker cwd"))?;
        let beads = dir.join(".beads");
        if !beads.is_dir() {
            return Err(CiOpsError::new(
                "invalid_config",
                "configured tracker has no .beads directory",
            ));
        }
        let mut clean: BTreeMap<String, String> = std::env::vars()
            .filter(|(k, _)| !k.starts_with("TIXOLOGY_") && k != "BEADS_DB")
            .collect();
        clean.insert("BEADS_DIR".into(), beads.to_string_lossy().into_owned());
        env_override = Some(clean);
    }
    let input_bytes = body.map(serde_json::to_vec).transpose()?;
    let opts = ProcessOptions {
        cwd,
        env: env_override.as_ref(),
        clear_env: env_override.is_some(),
        stdin: input_bytes.as_deref(),
        timeout: Duration::from_secs(30),
        cancel_grace: Duration::ZERO,
        max_output_bytes: 16 * 1024 * 1024,
    };
    let out = run_with_deadline(program, args, &opts, None)?;
    if out.timed_out || out.status != 0 {
        return Err(CiOpsError::new(
            "subprocess_failed",
            format!("{program} command failed"),
        ));
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| CiOpsError::new("invalid_json", "command output not UTF-8"))?;
    Ok(serde_json::from_str(text)?)
}

pub fn reconcile_node(
    node: &Value,
    status: &Value,
    issue_id: &str,
    identity: Option<&str>,
    current: Option<&Value>,
    check_only: bool,
    mut update_fn: impl FnMut(&[String]) -> CiResult<()>,
) -> CiResult<&'static str> {
    let task = node_field(node, "id")?.as_str().unwrap_or("");
    let path = node_field(node, "path")?.as_str().unwrap_or("");
    let title = node_field(node, "title")?.as_str().unwrap_or("");
    let st = status.get("status").and_then(Value::as_str).unwrap_or("");
    if status.get("id").and_then(Value::as_str) != Some(task)
        || status.get("path").and_then(Value::as_str) != Some(path)
        || !VALID_STATUSES.contains(&st)
    {
        return Err(CiOpsError::new(
            "refused",
            "task status does not match the export",
        ));
    }
    let desired_status = if st == "completed" { "closed" } else { "open" };
    let Some(cur) = current else {
        let Some(ext_ref) = identity else {
            return Err(CiOpsError::new(
                "refused",
                "imported issue is absent from the configured tracker",
            ));
        };
        if check_only {
            return Ok("pending");
        }
        update_fn(&[
            "create".into(),
            format!("--id={issue_id}"),
            format!("--title={title}"),
            format!("--external-ref={ext_ref}"),
        ])?;
        if desired_status == "closed" {
            update_fn(&[
                "update".into(),
                "--status=closed".into(),
                "--".into(),
                issue_id.into(),
            ])?;
        }
        return Ok("updated");
    };
    if let Some(ext_ref) = identity
        && cur.get("external_ref").and_then(Value::as_str) != Some(ext_ref)
    {
        return Err(CiOpsError::new(
            "refused",
            "native issue ID belongs to a different issue",
        ));
    }
    let mut changes = Vec::new();
    if cur.get("title").and_then(Value::as_str) != Some(title) {
        changes.push(format!("--title={title}"));
    }
    if cur.get("status").and_then(Value::as_str) != Some(desired_status) {
        changes.push(format!("--status={desired_status}"));
    }
    if changes.is_empty() {
        return Ok("current");
    }
    if check_only {
        return Ok("pending");
    }
    let mut args = vec!["update".into()];
    args.extend(changes);
    args.push("--".into());
    args.push(issue_id.into());
    update_fn(&args)?;
    Ok("updated")
}

/// Poll using abstract `tix_fn` and `bd_fn` callbacks (enabling real CLI & stubbed tests).
pub fn poll_with_backends(
    config: &BeadsSyncConfig,
    check_only: bool,
    mut tix_fn: impl FnMut(&[String], Option<&Value>) -> CiResult<Value>,
    mut bd_fn: impl FnMut(&[String]) -> CiResult<Value>,
) -> CiResult<Value> {
    let mut current_count = 0usize;
    let mut updated_count = 0usize;
    let mut pending_count = 0usize;
    let mut failed_count = 0usize;

    let selection = json!({ "mode": "forest", "history_limit": 0 });
    let export = tix_fn(
        &["export".into(), "jsonld".into(), "-".into()],
        Some(&selection),
    )?;
    let nodes = export
        .get("@graph")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("invalid_input", "export missing @graph"))?;

    let mut candidates = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for node in nodes {
        let Ok(path_val) = node_field(node, "path") else {
            continue;
        };
        if !path_val
            .as_str()
            .is_some_and(|p| p.starts_with(&config.scope))
        {
            continue;
        }
        match target(config, node) {
            Ok((issue_id, identity)) => {
                *counts.entry(issue_id.clone()).or_insert(0) += 1;
                candidates.push((issue_id, identity, node));
            }
            Err(_) => {
                failed_count += 1;
            }
        }
    }
    let dup_ids: BTreeSet<&str> = counts
        .iter()
        .filter(|(_, c)| **c > 1)
        .map(|(k, _)| k.as_str())
        .collect();
    for id in &dup_ids {
        failed_count += counts[*id];
    }

    let mut lists = Vec::new();
    let mut exact = Vec::new();
    for item in candidates
        .into_iter()
        .filter(|(id, _, _)| !dup_ids.contains(id.as_str()))
    {
        let is_list_id = !item.0.is_empty()
            && item
                .0
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if is_list_id {
            lists.push(item);
        } else {
            exact.push(item);
        }
    }
    type LookupItem<'a> = (String, Option<String>, &'a Value);
    let mut lookups: Vec<(Vec<LookupItem<'_>>, Vec<String>)> = exact
        .into_iter()
        .map(|item| {
            let show_arg = format!("--id={}", item.0);
            (vec![item], vec!["show".into(), show_arg])
        })
        .collect();
    for chunk in lists.chunks(50) {
        let ids: Vec<&str> = chunk.iter().map(|(id, _, _)| id.as_str()).collect();
        lookups.push((
            chunk.to_vec(),
            vec![
                "list".into(),
                "--all".into(),
                "--include-gates".into(),
                "--limit=0".into(),
                format!("--id={}", ids.join(",")),
            ],
        ));
    }
    for (batch, args) in lookups {
        let lookup = bd_fn(&args);
        let found: BTreeMap<String, Value> = match lookup {
            Ok(Value::Array(arr)) => arr
                .into_iter()
                .filter_map(|v| {
                    let id = v.get("id").and_then(Value::as_str)?.to_owned();
                    Some((id, v))
                })
                .collect(),
            _ => {
                failed_count += batch.len();
                continue;
            }
        };
        for (issue_id, identity, node) in &batch {
            let task = node_field(node, "id")?.as_str().unwrap_or("");
            let status_res = tix_fn(&["status".into(), "--".into(), task.into()], None);
            let Ok(status) = status_res else {
                failed_count += 1;
                continue;
            };
            let res = reconcile_node(
                node,
                &status,
                issue_id,
                identity.as_deref(),
                found.get(issue_id),
                check_only,
                |uargs| bd_fn(uargs).map(|_| ()),
            );
            match res {
                Ok("current") => current_count += 1,
                Ok("updated") => updated_count += 1,
                Ok("pending") => pending_count += 1,
                _ => failed_count += 1,
            }
        }
    }

    Ok(json!({
        "current": current_count,
        "updated": updated_count,
        "pending": pending_count,
        "failed": failed_count,
    }))
}

/// Abstract backend pair for `BeadsSyncBridge::ingest` so no fake callbacks exist.
pub trait BeadsBackend: Send + Sync {
    fn tix(&mut self, args: &[String], body: Option<&Value>) -> CiResult<Value>;
    fn bd(&mut self, args: &[String]) -> CiResult<Value>;
}

pub struct BeadsSyncBridge {
    manifest: PluginManifest,
    schema: Value,
    state: Mutex<BridgeLifecycleState>,
    backend: Option<Box<dyn BeadsBackend>>,
}

impl std::fmt::Debug for BeadsSyncBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BeadsSyncBridge")
            .field("id", &self.manifest.id)
            .field("has_backend", &self.backend.is_some())
            .finish_non_exhaustive()
    }
}

impl BeadsSyncBridge {
    pub fn new() -> Result<Self, PluginError> {
        let (manifest, schema) = load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?;
        Ok(Self {
            manifest,
            schema,
            state: Mutex::new(BridgeLifecycleState::default()),
            backend: None,
        })
    }

    pub fn with_backend(mut self, backend: Box<dyn BeadsBackend>) -> Self {
        self.backend = Some(backend);
        self
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, BridgeLifecycleState>, PluginError> {
        self.state.lock().map_err(|_| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "state_poisoned",
                "beads-sync bridge state lock poisoned",
            )
        })
    }
}

impl TixPlugin for BeadsSyncBridge {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        BridgeLifecycleState::validate_config(&self.manifest, &self.schema, config)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        let mut report = self
            .lock_state()?
            .preflight(&self.manifest, &self.schema, ctx)?;
        let backend_ready = self.backend.is_some();
        report.checks.push(tixology_plugin_sdk::PreflightCheck {
            name: "beads_backend".into(),
            passed: backend_ready,
            message: if backend_ready {
                "beads-sync backend configured".into()
            } else {
                "beads-sync tix/bd backend is not configured; ingest will refuse".into()
            },
        });
        if !backend_ready {
            report.ready = false;
        }
        Ok(report)
    }

    fn health(&self) -> HealthStatus {
        self.state
            .lock()
            .map(|s| s.health())
            .unwrap_or_else(|_| HealthStatus {
                state: tixology_plugin_sdk::HealthState::Unhealthy,
                message: "bridge state unavailable".into(),
                active_handles: 0,
                revision: 0,
            })
    }

    fn shutdown(&mut self) -> Result<(), PluginError> {
        self.lock_state()?.shutdown()
    }
}

impl BridgePlugin for BeadsSyncBridge {
    fn ingest(&mut self, event: &BridgeEnvelope) -> Result<BridgeDisposition, PluginError> {
        {
            let mut st = self.lock_state()?;
            if let Some(dup) = st.guard_ingest(event)? {
                return Ok(dup);
            }
        }
        let res = (|| -> Result<usize, PluginError> {
            let obj = event.payload.as_object().ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_beads_payload",
                    "beads-sync payload must be a JSON object",
                )
            })?;
            let cfg_val = obj.get("config").ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "missing_beads_config",
                    "beads-sync payload requires config",
                )
            })?;
            let cfg: BeadsSyncConfig = serde_json::from_value(cfg_val.clone()).map_err(|_| {
                PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_beads_config",
                    "invalid beads-sync config",
                )
            })?;
            let check_only = obj
                .get("check_only")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let Some(backend) = self.backend.as_deref_mut() else {
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "unsupported",
                    "beads-sync ingest requires an injected real tix/bd backend",
                ));
            };
            let backend_cell = std::cell::RefCell::new(backend);
            let report = poll_with_backends(
                &cfg,
                check_only,
                |args, body| backend_cell.borrow_mut().tix(args, body),
                |args| backend_cell.borrow_mut().bd(args),
            )
            .map_err(|e| PluginError::new(PluginErrorKind::InvalidConfig, e.code, e.message))?;
            if report.get("failed").and_then(Value::as_u64).unwrap_or(0) > 0 {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "beads_sync_failed",
                    "one or more beads-sync items failed reconciliation",
                ));
            }
            // Count ONLY confirmed mutations applied to the tracker (0 when already current / check_only).
            Ok(report["updated"].as_u64().unwrap_or(0) as usize)
        })();
        let effects = match res {
            Ok(n) => n,
            Err(err) => {
                if let Ok(mut st) = self.lock_state() {
                    st.abort_ingest();
                }
                return Err(err);
            }
        };
        let cp = sha256_hex(
            format!(
                "beads-sync:{}:{}:{}",
                event.sequence, event.delivery_id, event.payload_digest
            )
            .as_bytes(),
        );
        let mut st = self.lock_state()?;
        Ok(st.record_accepted(event, cp, effects))
    }

    fn checkpoint(&self) -> Result<Option<String>, PluginError> {
        Ok(self.lock_state()?.checkpoint())
    }
}

impl ConformanceHooks for BeadsSyncBridge {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        if let Ok(mut st) = self.state.lock() {
            st.inject_fault(fault);
        }
    }

    fn effect_count(&self) -> usize {
        self.state.lock().map(|s| s.effect_count()).unwrap_or(0)
    }

    fn leaked_resources(&self) -> usize {
        self.state.lock().map(|s| s.leaked_resources()).unwrap_or(0)
    }
}
