//! Image build policy evaluation, Dockerfile digest-pin validation, shadow
//! target guards, concurrency control, trigger evaluation, image matrix
//! pipeline, macOS FSEvents qualification, and parity/baseline helpers.
//! Native Rust implementation replacing retired `docs/ci-migration/images.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    convert::{self, ConvertOptions},
    error::{CiOpsError, CiResult},
    process::{ProcessOptions, is_sha1_hex, is_sha256_hex, run_with_deadline, sha256_hex},
};

pub const WORKFLOW_CI_IMAGES: &str = ".github/workflows/ci-images.yml";
pub const WORKFLOW_MACOS_EVENTS: &str = ".github/workflows/macos-file-events.yml";
pub const DOCKERFILE_REL: &str = ".github/ci/Dockerfile";
pub const MACOS_PROBE_REL: &str = "qa/macos_file_events.py";
pub const RUST_SETUP_REL: &str = ".github/scripts/runner-rust.sh";
pub const RUST_TOOLCHAIN: &str = "1.100.1";
pub const DEFAULT_SHADOW_REPO: &str = "127.0.0.1:5000/shadow/tixology-ci";
pub const CANCEL_GRACE_SECONDS: u64 = 3;
pub const BUILDX_DOWNLOAD_TIMEOUT_SECS: u64 = 60;
pub const BUILDX_DOWNLOAD_RETRIES: usize = 5;

pub const SHADOW_PREFIXES: [&str; 4] = ["127.0.0.1:", "[::1]:", "localhost:", "shadow.invalid/"];
pub const PRODUCTION_PREFIXES: [&str; 5] = [
    "ghcr.io/epiphytic/tixology-ci",
    "ghcr.io/",
    "docker.io/",
    "gcr.io/",
    "registry-1.docker.io/",
];

pub const BUILDX_VERSION: &str = "v0.39.1";
pub const BUILDX_SHA256_AMD64: &str =
    "903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4";
pub const BUILDX_SHA256_ARM64: &str =
    "05c88e0f9152825e609a1cdb391faf14d5f94d23d071eaecb87bae69d98da8b8";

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
                // Match Python ConcurrencyController: cancel active only, preserve queued run.
                cancelled.push(current);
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

    pub fn complete(&mut self, group: &str, run_id: &str) -> CiResult<Option<String>> {
        if self.active.get(group).map(String::as_str) != Some(run_id) {
            return Err(CiOpsError::new(
                "invalid_input",
                "run is not active in group",
            ));
        }
        self.active.remove(group);
        if let Some(q) = self.queues.get_mut(group)
            && !q.is_empty()
        {
            let next = q.remove(0);
            self.active.insert(group.to_owned(), next.clone());
            return Ok(Some(next));
        }
        Ok(None)
    }

    pub fn cancel_active(&mut self, group: &str, run_id: &str) -> CiResult<Option<String>> {
        if self.active.get(group).map(String::as_str) != Some(run_id) {
            return Err(CiOpsError::new(
                "invalid_input",
                "run is not active in group",
            ));
        }
        self.active.remove(group);
        if let Some(q) = self.queues.get_mut(group)
            && !q.is_empty()
        {
            let next = q.remove(0);
            self.active.insert(group.to_owned(), next.clone());
            return Ok(Some(next));
        }
        Ok(None)
    }
}

pub fn offline_verify_script() -> &'static str {
    r#"test "$(dpkg --print-architecture)" = "$ARCH"
rustc --version | grep -F "rustc 1.100.1 "
rustup target list --installed | grep -Fx wasm32-unknown-unknown
cargo clippy --version
cargo fmt --version
test "$(worker-build --version)" = 0.9.0
proof=$(mktemp -d)
ssh-keygen -q -t ed25519 -N "" -f "$proof/key"
echo "worker $(cat "$proof/key.pub")" > "$proof/allowed"
echo receipt > "$proof/input"
ssh-keygen -Y sign -f "$proof/key" -n tix-ci "$proof/input"
ssh-keygen -Y verify -f "$proof/allowed" -I worker -n tix-ci -s "$proof/input.sig" < "$proof/input"
sccache --version
gh --version
node --version | grep "^v22\."
python3 -c "import rdflib, yaml, cryptography; assert rdflib.__version__ == \"7.4.0\""
env -i HOME=/tmp PATH="$PATH" RUSTUP_HOME="$RUSTUP_HOME" cargo --version
env -i HOME=/tmp PATH="$PATH" WRANGLER_SEND_METRICS=false npx --offline --yes wrangler@4.170.0 --version
if [[ "$ARCH" == amd64 ]]; then "$TIX_WORKFLOW_LEAN" --version | grep -F 4.36.0; fi
"#
}

/// Assert every `FROM` instruction in a Dockerfile/Containerfile is pinned to an
/// immutable `@sha256:<64 hex>` digest and forbids `GITHUB_TOKEN` and `:latest`.
pub fn validate_dockerfile_pins(path: &Path) -> CiResult<Vec<String>> {
    let text = fs::read_to_string(path)?;
    if text.contains("GITHUB_TOKEN") {
        return Err(CiOpsError::new(
            "invalid_config",
            "Dockerfile must not reference GITHUB_TOKEN",
        ));
    }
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
        if trimmed.contains(":latest") {
            return Err(CiOpsError::new(
                "invalid_config",
                format!("Dockerfile must not use :latest at line {}", idx + 1),
            ));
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

/// Validate Dockerfile pins and return the SHA-256 hex digest of its raw bytes
/// (matching `images.py::validate_dockerfile_pins`).
pub fn validate_dockerfile_recipe_sha256(path: &Path) -> CiResult<String> {
    let data = fs::read(path)?;
    let _ = validate_dockerfile_pins(path)?;
    Ok(sha256_hex(&data))
}

/// Ensure an image push target belongs to an approved loopback or
/// `shadow.invalid/` shadow registry and rejects production registries,
/// `:latest`, and `@` digest suffixes (matching `images.py`).
pub fn assert_shadow_target(target: &str) -> CiResult<String> {
    if target.is_empty() {
        return Err(CiOpsError::new("refused", "invalid shadow target"));
    }
    if target.contains(":latest") || target.contains('@') {
        return Err(CiOpsError::new(
            "refused",
            "shadow target must not use :latest or digest suffix",
        ));
    }
    for prefix in PRODUCTION_PREFIXES {
        if target.starts_with(prefix) {
            return Err(CiOpsError::new(
                "refused",
                format!("refusing production registry target: {prefix}"),
            ));
        }
    }
    if !SHADOW_PREFIXES.iter().any(|p| target.starts_with(p)) {
        return Err(CiOpsError::new(
            "refused",
            "shadow target must use loopback or shadow.invalid registry",
        ));
    }
    Ok(registry_host(target).to_owned())
}

fn registry_host(target: &str) -> &str {
    target.split('/').next().unwrap_or(target)
}

/// Evaluate whether an admission entry accepts an incoming event
/// (matching `images.py::evaluate_trigger`).
pub fn evaluate_trigger(admission: &Value, event: &Value) -> Value {
    let event_name = event.get("event").and_then(Value::as_str).unwrap_or("");
    let branch_ref = event.get("ref").and_then(Value::as_str).unwrap_or("");
    let changed: Vec<&str> = event
        .get("changed_paths")
        .or_else(|| event.get("paths"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let allowed_events: Vec<&str> = admission
        .get("events")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !allowed_events.contains(&event_name) {
        return json!({ "admitted": false, "reason": "event_not_allowed" });
    }
    let Some(guard) = admission.get("ref_guard").and_then(Value::as_str) else {
        return json!({ "admitted": false, "reason": "ref_guard_rejected" });
    };
    if branch_ref != guard {
        return json!({ "admitted": false, "reason": "ref_guard_rejected" });
    }
    if event_name == "workflow_dispatch" {
        let ok = admission
            .get("workflow_dispatch")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return json!({ "admitted": ok, "reason": Value::Null });
    }
    if event_name == "push" {
        let Some(push) = admission.get("push").and_then(Value::as_object) else {
            return json!({ "admitted": false, "reason": "push_not_configured" });
        };
        let Some(branch) = branch_ref.strip_prefix("refs/heads/") else {
            return json!({ "admitted": false, "reason": "branch_filtered" });
        };
        let allowed_branches: Vec<&str> = push
            .get("branches")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !allowed_branches.contains(&branch) {
            return json!({ "admitted": false, "reason": "branch_filtered" });
        }
        let allowed_paths: Vec<&str> = push
            .get("paths")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !changed.iter().any(|p| allowed_paths.contains(p)) {
            return json!({ "admitted": false, "reason": "path_filtered" });
        }
        return json!({ "admitted": true, "reason": Value::Null });
    }
    json!({ "admitted": false, "reason": "unsupported_event" })
}

/// Build a review-only `actions-to-tix` conversion policy for `ci-images.yml`
/// and `macos-file-events.yml`, emitting `tix ci images ...` commands and
/// surviving Rust/schema input paths.
pub fn build_policy(
    source_hash: &str,
    shadow_repo: &str,
    expected_head: Option<&str>,
) -> CiResult<Value> {
    assert_shadow_target(&format!("{shadow_repo}:probe"))?;
    let builder_profile = |arch: &str, labels: &[&str]| {
        json!({
            "kind": "image-builder",
            "version": 1,
            "platform": format!("linux/{arch}"),
            "runner_group": "epiphytic-ci",
            "runner_labels": labels,
            "recipe": DOCKERFILE_REL,
            "context": "none",
            "offline_verify": true,
            "cleanup_always": true,
            "registry": {
                "mode": "shadow",
                "target": shadow_repo,
                "forbidden_targets": PRODUCTION_PREFIXES,
                "credential_broker": "shadow-registry-broker",
            },
            "tools": { "tix": "0.1.0", "python3": "3.11.0" },
            "inputs": [
                DOCKERFILE_REL,
                "crates/ci-ops/src/images.rs",
                "schemas/ci-migration/v1/image-policy.json"
            ],
            "fixtures": [],
            "fetch_refs": [],
            "checks": [
                {
                    "check_id": format!("build-{arch}"),
                    "version": "1",
                    "argv": ["tix", "ci", "images", "image-pipeline", "--arch", arch, "--phase", "build"],
                    "cwd": ".",
                    "timeout": 900,
                },
                {
                    "check_id": format!("verify-offline-{arch}"),
                    "version": "1",
                    "argv": ["tix", "ci", "images", "image-pipeline", "--arch", arch, "--phase", "verify"],
                    "cwd": ".",
                    "timeout": 600,
                },
                {
                    "check_id": format!("publish-shadow-{arch}"),
                    "version": "1",
                    "argv": ["tix", "ci", "images", "image-pipeline", "--arch", arch, "--phase", "publish"],
                    "cwd": ".",
                    "timeout": 300,
                },
                {
                    "check_id": format!("cleanup-{arch}"),
                    "version": "1",
                    "argv": ["tix", "ci", "images", "image-pipeline", "--arch", arch, "--phase", "cleanup"],
                    "cwd": ".",
                    "timeout": 60,
                },
            ],
        })
    };

    let mut macos_argv = vec!["tix", "ci", "images", "qualify-macos"];
    if let Some(head) = expected_head {
        if !is_sha1_hex(head) {
            return Err(CiOpsError::new(
                "invalid_input",
                "expected_head must be a 40-character lowercase commit SHA",
            ));
        }
        macos_argv.push("--expected-head");
        macos_argv.push(head);
    }

    Ok(json!({
        "source": source_hash,
        "profiles": {
            "j0r0": builder_profile("amd64", &["self-hosted", "Linux", "X64", "bel-ci"]),
            "j0r1": builder_profile("arm64", &["self-hosted", "Linux", "ARM64", "laptop-ci"]),
            "j1r0": {
                "kind": "host",
                "version": 1,
                "platform": "darwin/arm64",
                "runner_group": "epiphytic-ci",
                "runner_labels": ["self-hosted", "macOS", "ARM64", "laptop-ci"],
                "volume": "checkout",
                "tools": {
                    "tix": "0.1.0",
                    "python3": "3.11.0",
                    "rustc": RUST_TOOLCHAIN,
                    "cargo": RUST_TOOLCHAIN,
                },
                "inputs": [
                    MACOS_PROBE_REL,
                    "crates/ci-ops/src/images.rs",
                    RUST_SETUP_REL
                ],
                "fixtures": [],
                "fetch_refs": [],
                "checks": [{
                    "check_id": "qualify-macos-file-events",
                    "version": "1",
                    "argv": macos_argv,
                    "cwd": ".",
                    "timeout": 900,
                }],
            },
        },
        "admission": {
            "0": {
                "events": ["push", "workflow_dispatch"],
                "push": {
                    "branches": ["main"],
                    "paths": [DOCKERFILE_REL, WORKFLOW_CI_IMAGES],
                },
                "workflow_dispatch": true,
                "ref_guard": "refs/heads/main",
                "concurrency": {
                    "group": "phase-images-${{ github.ref }}",
                    "cancel_in_progress": false,
                },
                "fail_fast": false,
                "permissions": { "contents": "read", "packages": "write" },
                "shadow_isolation": true,
            },
            "1": {
                "events": ["workflow_dispatch"],
                "workflow_dispatch": true,
                "ref_guard": "refs/heads/main",
                "concurrency": Value::Null,
                "fail_fast": true,
                "permissions": { "contents": "read" },
                "shadow_isolation": false,
            },
        },
    }))
}

fn python_bin() -> String {
    std::env::var("TIX_PYTHON")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "python3".to_owned())
}

fn default_turtle_check(ttl: &str) -> Result<(), String> {
    if !ttl.starts_with("@prefix w: <https://tixology.dev/workflow/v1#> .")
        || !ttl.contains("a w:Workflow")
    {
        return Err("invalid generated workflow Turtle".to_owned());
    }
    Ok(())
}

/// Convert `ci-images.yml` and `macos-file-events.yml` via native `crate::convert`,
/// check idempotency, and verify the rendered bundle digest.
pub fn convert_and_verify_with_validator<F>(
    repo_root: &Path,
    work_dir: &Path,
    shadow_repo: &str,
    expected_head: Option<&str>,
    mut validate_turtle: F,
) -> CiResult<Value>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let repo_abs = repo_root.canonicalize()?;
    fs::create_dir_all(work_dir)?;
    let work_abs = work_dir.canonicalize()?;
    if work_abs.starts_with(&repo_abs) {
        return Err(CiOpsError::new(
            "invalid_input",
            "work directory must be outside repository root",
        ));
    }
    let wfs = [
        WORKFLOW_CI_IMAGES.to_owned(),
        WORKFLOW_MACOS_EVENTS.to_owned(),
    ];
    let preview = convert::convert_workflows_with_validator(
        &repo_abs,
        &ConvertOptions {
            workflows: Some(&wfs),
            ..Default::default()
        },
        &mut validate_turtle,
    )?;
    let source = preview["source"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing source"))?;
    let policy = build_policy(source, shadow_repo, expected_head)?;
    let policy_path = work_abs.join("policy.json");
    fs::write(&policy_path, serde_json::to_vec(&policy)?)?;
    let out_dir = work_abs.join("bundle");
    let render_opts = ConvertOptions {
        workflows: Some(&wfs),
        policy: Some(&policy_path),
        out: Some(&out_dir),
        verify: None,
    };
    let plan =
        convert::convert_workflows_with_validator(&repo_abs, &render_opts, &mut validate_turtle)?;
    let rerun =
        convert::convert_workflows_with_validator(&repo_abs, &render_opts, &mut validate_turtle)?;
    if rerun != plan {
        return Err(CiOpsError::new(
            "refused",
            "conversion rerun was not idempotent",
        ));
    }
    let digest = plan["digest"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "plan missing digest"))?
        .to_owned();
    let _ = convert::convert_workflows_with_validator(
        &repo_abs,
        &ConvertOptions {
            workflows: Some(&wfs),
            policy: Some(&policy_path),
            out: Some(&out_dir),
            verify: Some(&digest),
        },
        &mut validate_turtle,
    )?;
    Ok(json!({
        "plan": plan,
        "policy": policy,
        "policy_path": policy_path.to_string_lossy(),
        "out": out_dir.to_string_lossy(),
    }))
}

pub fn convert_and_verify(
    repo_root: &Path,
    work_dir: &Path,
    shadow_repo: &str,
    expected_head: Option<&str>,
) -> CiResult<Value> {
    convert_and_verify_with_validator(
        repo_root,
        work_dir,
        shadow_repo,
        expected_head,
        default_turtle_check,
    )
}

/// Build a credential-stripped subprocess environment for image builds.
pub fn strip_credentials_env(
    base: &BTreeMap<String, String>,
    docker_config: &Path,
    arch: &str,
) -> BTreeMap<String, String> {
    strip_credentials_env_ext(base, docker_config, arch, false, None, None)
}

fn strip_credentials_env_ext(
    base: &BTreeMap<String, String>,
    docker_config: &Path,
    arch: &str,
    allow_registry: bool,
    actor: Option<&str>,
    token: Option<&str>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (k, v) in base {
        if !matches!(
            k.as_str(),
            "GH_TOKEN" | "GITHUB_TOKEN" | "SHADOW_TOKEN" | "DOCKER_AUTH_CONFIG"
        ) {
            env.insert(k.clone(), v.clone());
        }
    }
    env.insert(
        "DOCKER_CONFIG".into(),
        docker_config.to_string_lossy().into_owned(),
    );
    env.insert("ARCH".into(), arch.to_owned());
    env.insert("TARGETARCH".into(), arch.to_owned());
    if allow_registry {
        let orig_path = env
            .get("PATH")
            .cloned()
            .unwrap_or_else(|| "/usr/bin:/bin".to_owned());
        env.insert(
            "PATH".into(),
            format!("{}:{orig_path}", docker_config.to_string_lossy()),
        );
        if let Some(a) = actor {
            env.insert("SHADOW_ACTOR".into(), a.to_owned());
        }
        if let Some(t) = token {
            env.insert("SHADOW_TOKEN".into(), t.to_owned());
        }
    }
    env
}

pub struct ImagePipelineParams<'a> {
    pub arch: &'a str,
    pub recipe: &'a Path,
    pub shadow_repo: &'a str,
    pub runner_temp: &'a Path,
    pub actor: &'a str,
    pub token: &'a str,
    pub phase: &'a str,
    pub expected_digest: Option<&'a str>,
}

fn extract_push_digest(stdout: &str) -> Option<String> {
    let idx = stdout.find("digest: sha256:")?;
    let rest = &stdout[idx + "digest: ".len()..];
    let candidate = rest.get(.."sha256:".len() + 64)?;
    candidate
        .strip_prefix("sha256:")
        .is_some_and(is_sha256_hex)
        .then(|| candidate.to_owned())
}

/// Callback to download a buildx binary from `url` into `dest`, returning
/// `Ok(true)` on success, `Ok(false)` on cancellation, or `Err(...)` on failure.
pub type BuildxFetcher<'a> =
    &'a mut dyn FnMut(&str, &Path, &mut dyn FnMut() -> bool) -> CiResult<bool>;

fn download_buildx_curl(
    url: &str,
    dest: &Path,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<bool> {
    if !url.starts_with("https://") {
        return Err(CiOpsError::new("refused", "buildx URL must use https://"));
    }
    let parent = dest
        .parent()
        .ok_or_else(|| CiOpsError::new("io_error", "buildx dest missing parent"))?;
    let mut last_err = None;
    for attempt in 0..=BUILDX_DOWNLOAD_RETRIES {
        if cancelled() {
            return Ok(false);
        }
        let tmp = tempfile::Builder::new()
            .prefix(".buildx.")
            .tempfile_in(parent)?;
        let tmp_path = tmp.path().to_path_buf();
        let out = run_with_deadline(
            "curl",
            &[
                "--proto".into(),
                "=https".into(),
                "--tlsv1.2".into(),
                "-fsSL".into(),
                "--max-time".into(),
                BUILDX_DOWNLOAD_TIMEOUT_SECS.to_string(),
                "-o".into(),
                tmp_path.to_string_lossy().into_owned(),
                url.to_owned(),
            ],
            &ProcessOptions {
                timeout: Duration::from_secs(BUILDX_DOWNLOAD_TIMEOUT_SECS + 5),
                cancel_grace: Duration::from_secs(CANCEL_GRACE_SECONDS),
                ..Default::default()
            },
            Some(cancelled),
        );
        match out {
            Ok(res) if res.cancelled => {
                return Ok(false);
            }
            Ok(res) if res.status == 0 && !res.timed_out => {
                tmp.persist(dest).map_err(|e| e.error)?;
                return Ok(true);
            }
            Ok(res) => {
                last_err = Some(CiOpsError::new(
                    "download_failed",
                    format!(
                        "curl failed (status={}, timed_out={})",
                        res.status, res.timed_out
                    ),
                ));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
        if attempt >= BUILDX_DOWNLOAD_RETRIES {
            break;
        }
        let backoff = (1u64 << attempt.min(4)).min(10);
        let sleep_end = Instant::now() + Duration::from_secs(backoff);
        while Instant::now() < sleep_end {
            if cancelled() {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Err(last_err.unwrap_or_else(|| CiOpsError::new("download_failed", "buildx download failed")))
}

/// Run the credential-isolated shadow image build/verify/publish/cleanup pipeline.
pub fn run_image_pipeline(
    p: &ImagePipelineParams<'_>,
    cancelled: Option<&mut dyn FnMut() -> bool>,
) -> CiResult<Value> {
    run_image_pipeline_with_fetcher(p, cancelled, None)
}

/// Run the shadow image pipeline with an optional custom `buildx` downloader callback.
pub fn run_image_pipeline_with_fetcher(
    p: &ImagePipelineParams<'_>,
    mut cancelled: Option<&mut dyn FnMut() -> bool>,
    fetch_buildx: Option<BuildxFetcher<'_>>,
) -> CiResult<Value> {
    if !matches!(p.arch, "amd64" | "arm64") {
        return Err(CiOpsError::new("invalid_input", "unsupported architecture"));
    }
    if !matches!(p.phase, "all" | "build" | "verify" | "publish" | "cleanup") {
        return Err(CiOpsError::new("invalid_input", "unsupported phase"));
    }
    let recipe_sha = validate_dockerfile_recipe_sha256(p.recipe)?;
    let target = format!("{}:{}-{recipe_sha}", p.shadow_repo, p.arch);
    let host = assert_shadow_target(&target)?;
    let docker_tmp = tempfile::Builder::new()
        .prefix("docker.")
        .tempdir_in(p.runner_temp)?;
    let docker_config = docker_tmp.path().to_path_buf();
    fs::set_permissions(&docker_config, fs::Permissions::from_mode(0o700))?;

    let base_env: BTreeMap<String, String> = std::env::vars().collect();
    let build_env = strip_credentials_env_ext(&base_env, &docker_config, p.arch, false, None, None);
    let grace = Duration::from_secs(CANCEL_GRACE_SECONDS);

    let mut result = json!({
        "arch": p.arch,
        "phase": p.phase,
        "target": target,
        "recipe_sha256": recipe_sha,
        "outcome": "failed",
        "reason": "unstarted",
        "digest": Value::Null,
        "cleaned": false,
    });
    let mut built = false;

    let cleanup_if_built = |built_flag: bool, res: &mut Value| {
        if built_flag {
            let rm_env =
                strip_credentials_env_ext(&base_env, &docker_config, p.arch, false, None, None);
            let rm = run_with_deadline(
                "docker",
                &["image".into(), "rm".into(), target.clone()],
                &ProcessOptions {
                    env: Some(&rm_env),
                    clear_env: true,
                    timeout: Duration::from_secs(60),
                    cancel_grace: grace,
                    ..Default::default()
                },
                None,
            );
            let ok = rm.is_ok_and(|o| o.status == 0 && !o.timed_out);
            res["cleaned"] = json!(ok);
            if !ok && res["outcome"] == json!("passed") {
                res["outcome"] = json!("failed");
                res["reason"] = json!("cleanup_failed");
            }
        }
    };

    // Run body inside a closure so image cleanup always executes on early `?` returns after build.
    let body_res = (|| -> CiResult<()> {
        if matches!(p.phase, "all" | "build") {
            let bx = run_with_deadline(
                "docker",
                &["buildx".into(), "version".into()],
                &ProcessOptions {
                    env: Some(&build_env),
                    clear_env: true,
                    timeout: Duration::from_secs(60),
                    cancel_grace: grace,
                    ..Default::default()
                },
                cancelled
                    .as_deref_mut()
                    .map(|f| f as &mut dyn FnMut() -> bool),
            )?;
            if bx.cancelled {
                result["outcome"] = json!("cancelled");
                result["reason"] = json!("cancelled");
                return Ok(());
            }
            if bx.status != 0 || bx.timed_out {
                let plugin_dir = docker_config.join("cli-plugins");
                fs::create_dir_all(&plugin_dir)?;
                fs::set_permissions(&plugin_dir, fs::Permissions::from_mode(0o700))?;
                let plugin = plugin_dir.join("docker-buildx");
                let url = format!(
                    "https://github.com/docker/buildx/releases/download/{BUILDX_VERSION}/buildx-{BUILDX_VERSION}.linux-{}",
                    p.arch
                );
                let mut never_cancelled = || false;
                let dl_res = {
                    let cancel_cb: &mut dyn FnMut() -> bool = match cancelled.as_deref_mut() {
                        Some(f) => f,
                        None => &mut never_cancelled,
                    };
                    if let Some(fetcher) = fetch_buildx {
                        fetcher(&url, &plugin, cancel_cb)
                    } else {
                        download_buildx_curl(&url, &plugin, cancel_cb)
                    }
                };
                match dl_res {
                    Ok(false) => {
                        result["outcome"] = json!("cancelled");
                        result["reason"] = json!("cancelled");
                        result["cleaned"] = json!(true);
                        return Ok(());
                    }
                    Err(_) => {
                        result["outcome"] = json!("failed");
                        result["reason"] = json!("buildx_download_failed");
                        result["cleaned"] = json!(true);
                        return Ok(());
                    }
                    Ok(true) => {}
                }
                let expected_sha = if p.arch == "amd64" {
                    BUILDX_SHA256_AMD64
                } else {
                    BUILDX_SHA256_ARM64
                };
                let actual = sha256_hex(&fs::read(&plugin)?);
                if actual != expected_sha {
                    result["outcome"] = json!("failed");
                    result["reason"] = json!("buildx_checksum_mismatch");
                    result["cleaned"] = json!(true);
                    return Ok(());
                }
                fs::set_permissions(&plugin, fs::Permissions::from_mode(0o700))?;
                let bx2 = run_with_deadline(
                    "docker",
                    &["buildx".into(), "version".into()],
                    &ProcessOptions {
                        env: Some(&build_env),
                        clear_env: true,
                        timeout: Duration::from_secs(60),
                        cancel_grace: grace,
                        ..Default::default()
                    },
                    cancelled
                        .as_deref_mut()
                        .map(|f| f as &mut dyn FnMut() -> bool),
                )?;
                if bx2.cancelled {
                    result["outcome"] = json!("cancelled");
                    result["reason"] = json!("cancelled");
                    return Ok(());
                }
                if bx2.status != 0 || bx2.timed_out {
                    result["outcome"] = json!("failed");
                    result["reason"] = json!("buildx_unavailable");
                    result["cleaned"] = json!(true);
                    return Ok(());
                }
            }
            built = p.phase == "all";
            let recipe_bytes = fs::read(p.recipe)?;
            let b = run_with_deadline(
                "docker",
                &[
                    "build".into(),
                    "--provenance=false".into(),
                    "--tag".into(),
                    target.clone(),
                    "-".into(),
                ],
                &ProcessOptions {
                    env: Some(&build_env),
                    clear_env: true,
                    stdin: Some(&recipe_bytes),
                    timeout: Duration::from_secs(900),
                    cancel_grace: grace,
                    ..Default::default()
                },
                cancelled
                    .as_deref_mut()
                    .map(|f| f as &mut dyn FnMut() -> bool),
            )?;
            if b.cancelled {
                result["outcome"] = json!("cancelled");
                result["reason"] = json!("cancelled");
                return Ok(());
            }
            if b.status != 0 || b.timed_out {
                result["outcome"] = json!("failed");
                result["reason"] = json!("build_failed");
                return Ok(());
            }
            if p.phase == "build" {
                result["outcome"] = json!("passed");
                result["reason"] = Value::Null;
                return Ok(());
            }
        }

        if matches!(p.phase, "all" | "verify") {
            let v = run_with_deadline(
                "docker",
                &[
                    "run".into(),
                    "--rm".into(),
                    "--network".into(),
                    "none".into(),
                    "-e".into(),
                    "ARCH".into(),
                    target.clone(),
                    "bash".into(),
                    "-euo".into(),
                    "pipefail".into(),
                    "-c".into(),
                    offline_verify_script().into(),
                ],
                &ProcessOptions {
                    env: Some(&build_env),
                    clear_env: true,
                    timeout: Duration::from_secs(600),
                    cancel_grace: grace,
                    ..Default::default()
                },
                cancelled
                    .as_deref_mut()
                    .map(|f| f as &mut dyn FnMut() -> bool),
            )?;
            if v.cancelled {
                result["outcome"] = json!("cancelled");
                result["reason"] = json!("cancelled");
                return Ok(());
            }
            if v.status != 0 || v.timed_out {
                result["outcome"] = json!("failed");
                result["reason"] = json!("offline_verify_failed");
                return Ok(());
            }
            if p.phase == "verify" {
                result["outcome"] = json!("passed");
                result["reason"] = Value::Null;
                return Ok(());
            }
        }

        if matches!(p.phase, "all" | "publish") {
            fs::write(
                docker_config.join("config.json"),
                json!({ "credHelpers": { host.clone(): "phase" } }).to_string(),
            )?;
            let helper = docker_config.join("docker-credential-phase");
            let helper_src = format!(
                "#!/usr/bin/env python3\nimport json, os, sys\nif sys.argv[1:] != [\"get\"] or sys.stdin.read().strip() != {host:?}:\n    sys.exit(1)\nprint(json.dumps({{\"Username\": os.environ[\"SHADOW_ACTOR\"], \"Secret\": os.environ[\"SHADOW_TOKEN\"]}}))\n"
            );
            fs::write(&helper, helper_src)?;
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o700))?;
            let push_env = strip_credentials_env_ext(
                &base_env,
                &docker_config,
                p.arch,
                true,
                Some(p.actor),
                Some(p.token),
            );
            let push = run_with_deadline(
                "docker",
                &["push".into(), target.clone()],
                &ProcessOptions {
                    env: Some(&push_env),
                    clear_env: true,
                    timeout: Duration::from_secs(300),
                    cancel_grace: grace,
                    ..Default::default()
                },
                cancelled,
            )?;
            if push.cancelled {
                result["outcome"] = json!("cancelled");
                result["reason"] = json!("cancelled");
                return Ok(());
            }
            if push.status != 0 || push.timed_out {
                result["outcome"] = json!("failed");
                result["reason"] = json!("push_failed");
                return Ok(());
            }
            let stdout = String::from_utf8_lossy(&push.stdout);
            let Some(digest_val) = extract_push_digest(&stdout) else {
                result["outcome"] = json!("failed");
                result["reason"] = json!("invalid_digest");
                return Ok(());
            };
            if let Some(exp) = p.expected_digest
                && digest_val != exp
            {
                result["outcome"] = json!("failed");
                result["reason"] = json!("digest_mismatch");
                result["digest"] = json!(digest_val);
                return Ok(());
            }
            result["outcome"] = json!("passed");
            result["reason"] = Value::Null;
            result["digest"] = json!(digest_val);
            result["pin"] = json!(format!("{}@{digest_val}", p.shadow_repo));
            return Ok(());
        }

        // phase == "cleanup"
        let rm = run_with_deadline(
            "docker",
            &["image".into(), "rm".into(), target.clone()],
            &ProcessOptions {
                env: Some(&build_env),
                clear_env: true,
                timeout: Duration::from_secs(60),
                cancel_grace: grace,
                ..Default::default()
            },
            None,
        )?;
        let ok = rm.status == 0 && !rm.timed_out;
        result["outcome"] = json!(if ok { "passed" } else { "failed" });
        result["reason"] = if ok {
            Value::Null
        } else {
            json!("cleanup_failed")
        };
        result["cleaned"] = json!(ok);
        Ok(())
    })();
    cleanup_if_built(built, &mut result);
    body_res?;
    Ok(result)
}

/// Run the `amd64` / `arm64` shadow image matrix with `fail_fast: false` and
/// stale `recipe_sha256` rejection.
#[allow(clippy::too_many_arguments)]
pub fn run_image_matrix(
    recipe: &Path,
    shadow_repo: &str,
    runner_temp: &Path,
    actor: &str,
    token: &str,
    only_arches: Option<&[String]>,
    previous: Option<&Value>,
    runner: &mut dyn FnMut(&ImagePipelineParams<'_>) -> CiResult<Value>,
) -> CiResult<Value> {
    let recipe_sha = validate_dockerfile_recipe_sha256(recipe)?;
    let mut rows = serde_json::Map::new();
    if let Some(prev) = previous
        && let Some(prev_rows) = prev.get("rows").and_then(Value::as_object)
    {
        for (arch, row) in prev_rows {
            if row.get("recipe_sha256").and_then(Value::as_str) != Some(recipe_sha.as_str()) {
                return Err(CiOpsError::new(
                    "invalid_input",
                    format!("stale matrix row for {arch}: recipe_sha256 mismatch"),
                ));
            }
            rows.insert(arch.clone(), row.clone());
        }
    }
    let default_arches = vec!["amd64".to_owned(), "arm64".to_owned()];
    let arches = only_arches.unwrap_or(&default_arches);
    for arch in arches {
        let params = ImagePipelineParams {
            arch,
            recipe,
            shadow_repo,
            runner_temp,
            actor,
            token,
            phase: "all",
            expected_digest: None,
        };
        let row = match runner(&params) {
            Ok(mut r) => {
                if let Some(rs) = r.get("recipe_sha256").and_then(Value::as_str)
                    && rs != recipe_sha
                {
                    return Err(CiOpsError::new(
                        "invalid_input",
                        format!("runner recipe_sha256 mismatch for {arch}"),
                    ));
                }
                r["recipe_sha256"] = json!(recipe_sha);
                r
            }
            Err(err) => {
                let raw_msg = err.to_string();
                let redacted = if !token.is_empty() {
                    raw_msg.replace(token, "[redacted]")
                } else {
                    raw_msg
                };
                json!({
                    "arch": arch,
                    "phase": "all",
                    "target": format!("{shadow_repo}:{arch}-{recipe_sha}"),
                    "recipe_sha256": recipe_sha,
                    "outcome": "failed",
                    "reason": format!("{}: {redacted}", err.code),
                    "digest": Value::Null,
                    "cleaned": false,
                })
            }
        };
        rows.insert(arch.clone(), row);
    }
    let outcomes: Vec<&str> = ["amd64", "arm64"]
        .iter()
        .filter_map(|a| {
            rows.get(*a)
                .and_then(|r| r.get("outcome"))
                .and_then(Value::as_str)
        })
        .collect();
    let overall = if outcomes.contains(&"cancelled") {
        "cancelled"
    } else if outcomes.len() == 2 && outcomes.iter().all(|o| *o == "passed") {
        "passed"
    } else {
        "failed"
    };
    Ok(json!({
        "outcome": overall,
        "fail_fast": false,
        "recipe_sha256": recipe_sha,
        "rows": Value::Object(rows),
    }))
}

fn parse_watcher_trials(text: &str) -> (u64, u64) {
    let suffix = " native watcher trials passed.";
    for line in text.lines().rev() {
        if let Some(prefix) = line.trim().strip_suffix(suffix)
            && let Some((a, b)) = prefix.split_once('/')
            && let (Ok(passed), Ok(total)) = (a.parse::<u64>(), b.parse::<u64>())
        {
            return (passed, total);
        }
    }
    (0, 0)
}

/// Qualify native macOS Apple Silicon FSEvents watcher trials (5/5 required).
pub fn qualify_macos(
    repo_root: &Path,
    expected_head: Option<&str>,
    probe: Option<&Path>,
    provision_rust: Option<bool>,
    timeout: Duration,
    cancelled: Option<&mut dyn FnMut() -> bool>,
) -> CiResult<Value> {
    if !cfg!(target_os = "macos") {
        return Err(CiOpsError::new(
            "refused",
            "macOS is required for native FSEvents qualification",
        ));
    }
    if !cfg!(target_arch = "aarch64") {
        return Err(CiOpsError::new(
            "refused",
            "Apple Silicon arm64 is required for macOS qualification",
        ));
    }
    let repo_abs = repo_root.canonicalize()?;
    let head_out = run_with_deadline(
        "git",
        &[
            "-C".into(),
            repo_abs.to_string_lossy().into_owned(),
            "rev-parse".into(),
            "HEAD".into(),
        ],
        &ProcessOptions {
            timeout: Duration::from_secs(30),
            ..Default::default()
        },
        None,
    )?;
    if head_out.status != 0 {
        return Err(CiOpsError::new("refused", "failed to read git HEAD"));
    }
    let head = String::from_utf8_lossy(&head_out.stdout).trim().to_owned();
    if let Some(exp) = expected_head
        && head != exp
    {
        return Err(CiOpsError::new(
            "refused",
            "checked-out HEAD does not match expected revision",
        ));
    }
    let sw = run_with_deadline(
        "sw_vers",
        &["-productVersion".into()],
        &ProcessOptions {
            timeout: Duration::from_secs(10),
            ..Default::default()
        },
        None,
    )?;
    let os_version = String::from_utf8_lossy(&sw.stdout).trim().to_owned();
    let probe_path: PathBuf = probe
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_abs.join(MACOS_PROBE_REL));
    let use_rust_setup = provision_rust.unwrap_or(probe.is_none());
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    let py = python_bin();
    let _rust_tmp = if use_rust_setup {
        let script_path = repo_abs.join(RUST_SETUP_REL);
        if !script_path.is_file() {
            return Err(CiOpsError::new("refused", "Rust setup script not found"));
        }
        let rt = tempfile::Builder::new().prefix("mci06-rust.").tempdir()?;
        env.insert(
            "RUNNER_TEMP".into(),
            rt.path().to_string_lossy().into_owned(),
        );
        Some(rt)
    } else {
        None
    };

    let (prog, argv): (&str, Vec<String>) = if use_rust_setup {
        let script = repo_abs.join(RUST_SETUP_REL);
        (
            "bash",
            vec![
                "-euo".into(),
                "pipefail".into(),
                "-c".into(),
                format!(
                    "source \"$1\"\nrustc --version | grep -F \"rustc {RUST_TOOLCHAIN} \"\nshift\n\"$@\""
                ),
                "--".into(),
                script.to_string_lossy().into_owned(),
                py,
                "-B".into(),
                probe_path.to_string_lossy().into_owned(),
            ],
        )
    } else {
        (
            py.as_str(),
            vec!["-B".into(), probe_path.to_string_lossy().into_owned()],
        )
    };

    let start = Instant::now();
    let out = run_with_deadline(
        prog,
        &argv,
        &ProcessOptions {
            cwd: Some(&repo_abs),
            env: Some(&env),
            clear_env: true,
            timeout,
            cancel_grace: Duration::from_secs(CANCEL_GRACE_SECONDS),
            ..Default::default()
        },
        cancelled,
    )?;
    let elapsed = (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let (passed, total) = parse_watcher_trials(&combined);
    let outcome = if out.cancelled {
        "cancelled"
    } else if out.timed_out {
        "failed"
    } else if out.status == 0 && passed == 5 && total == 5 {
        "passed"
    } else {
        "failed"
    };
    let tail: Vec<&str> = combined
        .lines()
        .filter(|l| !l.trim().is_empty())
        .rev()
        .take(20)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let rust_ver = if use_rust_setup {
        Some(RUST_TOOLCHAIN.to_owned())
    } else {
        env.get("RUSTUP_TOOLCHAIN").cloned()
    };
    Ok(json!({
        "outcome": outcome,
        "exit_code": if out.cancelled {
            Value::Null
        } else if out.timed_out {
            json!(124)
        } else {
            json!(out.status)
        },
        "os_version": os_version,
        "arch": "arm64",
        "head": head,
        "rust_toolchain": rust_ver,
        "trials_passed": passed,
        "trials_total": total,
        "elapsed_s": elapsed,
        "output_tail": tail,
    }))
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
