//! Image build policy evaluation, Dockerfile digest-pin validation, shadow
//! target guards, concurrency control, trigger evaluation, and parity/baseline
//! helpers. Mirrors `docs/ci-migration/{images,checks,baseline,evidence,parity,report}.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::{
    error::{CiOpsError, CiResult},
    process::is_sha256_hex,
    schemas::load_image_policy,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrencyDecision {
    pub accepted: bool,
    pub cancelled: Vec<String>,
    pub active: Option<String>,
    pub queued: usize,
}

#[derive(Debug, Default)]
pub struct ConcurrencyController {
    active: BTreeMap<String, String>,
    queues: BTreeMap<String, Vec<String>>,
}

impl ConcurrencyController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn submit(
        &mut self,
        group: &str,
        run_id: &str,
        cancel_in_progress: bool,
    ) -> ConcurrencyDecision {
        let mut cancelled = Vec::new();
        if let Some(current) = self.active.get(group).cloned() {
            if cancel_in_progress {
                cancelled.push(current);
                if let Some(q) = self.queues.get_mut(group) {
                    cancelled.append(q);
                }
                self.active.insert(group.to_owned(), run_id.to_owned());
            } else {
                let q = self.queues.entry(group.to_owned()).or_default();
                if !q.is_empty() {
                    let prev = q.remove(0);
                    cancelled.push(prev);
                }
                q.push(run_id.to_owned());
            }
        } else {
            self.active.insert(group.to_owned(), run_id.to_owned());
        }
        ConcurrencyDecision {
            accepted: true,
            cancelled,
            active: self.active.get(group).cloned(),
            queued: self.queues.get(group).map(Vec::len).unwrap_or(0),
        }
    }

    pub fn complete(&mut self, group: &str, run_id: &str) -> Option<String> {
        if self.active.get(group).map(String::as_str) != Some(run_id) {
            return None;
        }
        self.active.remove(group);
        if let Some(q) = self.queues.get_mut(group)
            && !q.is_empty()
        {
            let next = q.remove(0);
            self.active.insert(group.to_owned(), next.clone());
            return Some(next);
        }
        None
    }

    pub fn cancel_active(&mut self, group: &str, run_id: &str) -> bool {
        if self.active.get(group).map(String::as_str) == Some(run_id) {
            self.active.remove(group);
            return true;
        }
        if let Some(q) = self.queues.get_mut(group)
            && let Some(pos) = q.iter().position(|x| x == run_id)
        {
            q.remove(pos);
            return true;
        }
        false
    }
}

/// Assert every `FROM` instruction in a Dockerfile/Containerfile is pinned to an
/// immutable `@sha256:<64 hex>` digest.
pub fn validate_dockerfile_pins(path: &Path) -> CiResult<Vec<String>> {
    let text = fs::read_to_string(path)?;
    let mut pins = Vec::new();
    let mut stages = BTreeSet::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("FROM") {
            continue;
        }
        let mut image = parts.next().ok_or_else(|| {
            CiOpsError::new("invalid_config", format!("empty FROM at line {}", idx + 1))
        })?;
        if image.starts_with("--platform=") {
            image = parts.next().ok_or_else(|| {
                CiOpsError::new(
                    "invalid_config",
                    format!("missing image after --platform at line {}", idx + 1),
                )
            })?;
        }
        let stage_alias = if let Some(as_kw) = parts.next()
            && as_kw.eq_ignore_ascii_case("AS")
        {
            parts.next().map(str::to_owned)
        } else {
            None
        };
        if stages.contains(image) {
            if let Some(alias) = stage_alias {
                stages.insert(alias);
            }
            continue;
        }
        let Some((_, digest)) = image.split_once("@sha256:") else {
            return Err(CiOpsError::new(
                "invalid_config",
                format!("unpinned FROM image at line {}: {image}", idx + 1),
            ));
        };
        if !is_sha256_hex(digest) {
            return Err(CiOpsError::new(
                "invalid_config",
                format!("invalid sha256 digest pin at line {}", idx + 1),
            ));
        }
        pins.push(image.to_owned());
        if let Some(alias) = stage_alias {
            stages.insert(alias);
        }
    }
    if pins.is_empty() {
        return Err(CiOpsError::new(
            "invalid_config",
            "no FROM instructions found",
        ));
    }
    Ok(pins)
}

/// Ensure an image push target belongs to an approved shadow registry host.
pub fn assert_shadow_target(target: &str) -> CiResult<String> {
    let policy = load_image_policy()?;
    let without_digest = target.split('@').next().unwrap_or(target);
    let url_str = format!("https://{without_digest}");
    let parsed = Url::parse(&url_str)
        .map_err(|_| CiOpsError::new("invalid_config", "invalid shadow image target"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| CiOpsError::new("invalid_config", "shadow target missing host"))?;
    if !policy.allowed_registry_hosts.iter().any(|h| h == host) {
        return Err(CiOpsError::new(
            "refused",
            "image target host is not in allowed shadow registries",
        ));
    }
    if !target.contains("shadow") {
        return Err(CiOpsError::new(
            "refused",
            "shadow target must include 'shadow' namespace",
        ));
    }
    Ok(host.to_owned())
}

/// Evaluate whether an admission entry accepts an incoming event.
pub fn evaluate_trigger(admission: &Value, event: &Value) -> Value {
    let event_name = event.get("event").and_then(Value::as_str).unwrap_or("");
    let branch = event.get("ref").and_then(Value::as_str).unwrap_or("");
    let paths: Vec<&str> = event
        .get("paths")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let allowed_events: Vec<&str> = admission
        .get("events")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !allowed_events.contains(&event_name) {
        return json!({ "triggered": false, "reason": "event_not_allowed" });
    }
    if let Some(guard) = admission.get("ref_guard").and_then(Value::as_str)
        && branch != guard
    {
        return json!({ "triggered": false, "reason": "ref_guard_mismatch" });
    }
    if let Some(req_paths) = admission
        .get("push")
        .and_then(|p| p.get("paths"))
        .and_then(Value::as_array)
        && !req_paths.is_empty()
    {
        let matched = paths.iter().any(|p| {
            req_paths.iter().filter_map(Value::as_str).any(|pat| {
                if let Some((prefix, suffix)) = pat.split_once('*') {
                    p.starts_with(prefix) && p.ends_with(suffix)
                } else {
                    *p == pat
                }
            })
        });
        if !matched {
            return json!({ "triggered": false, "reason": "path_filter_mismatch" });
        }
    }
    json!({ "triggered": true, "reason": "matched" })
}

/// Build a credential-stripped subprocess environment for image builds.
pub fn strip_credentials_env(
    base: &BTreeMap<String, String>,
    docker_config: &Path,
    arch: &str,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in ["PATH", "HOME", "TMPDIR", "LANG"] {
        if let Some(v) = base.get(key) {
            env.insert(key.to_owned(), v.clone());
        }
    }
    env.insert(
        "DOCKER_CONFIG".to_owned(),
        docker_config.to_string_lossy().into_owned(),
    );
    env.insert("TARGETARCH".to_owned(), arch.to_owned());
    env
}

/// Compare two CI run outcome maps for migration parity reporting.
pub fn compare_outcomes(github_eval: &Value, tix_eval: &Value) -> Value {
    let gh_ok = github_eval
        .get("passed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tx_ok = tix_eval
        .get("passed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    json!({
        "parity": gh_ok == tx_ok,
        "github_passed": gh_ok,
        "tix_passed": tx_ok,
    })
}
