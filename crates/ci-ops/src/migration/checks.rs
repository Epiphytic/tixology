//! MCI-07 workflow catalog, `actions-to-tix` conversion policy verification,
//! PR smoke selection, admission parity evaluation, and log/artifact parity checks.
//! Native Rust implementation replacing retired `docs/ci-migration/checks.py`
//! (still parity-matched against live `.github/scripts/pr_smoke.py`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use serde_json::{Map, Value, json};

use crate::{
    convert::{self, ConvertOptions},
    error::{CiOpsError, CiResult},
    migration::evidence::{expand_matrix, parse_yaml_base},
    process::{canonical_json_sha256, sha256_hex},
};

pub const SHADOW_PREFIX: &str = "Tix shadow / ";
pub const IMAGE_AMD64: &str = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8";
pub const IMAGE_ARM64: &str = "ghcr.io/epiphytic/tixology-ci@sha256:c9b2a8f2074224c8808e58552d40485631021f225555e9a773bb7f0f5874158f";
pub const IMAGE_MULTI: &str = "ghcr.io/epiphytic/tixology-ci@sha256:542b9d241a234e67b09d0f28868fdf0196952365c497a0be8013aa86a79be129";
pub const IMAGE_UBUNTU_2204_WORKFLOW: &str =
    "ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb";
pub const IMAGE_UBUNTU_2204_LOCK: &str = "docker.io/library/ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb";

pub const BEL_LABELS: [&str; 4] = ["self-hosted", "Linux", "X64", "bel-ci"];
pub const LINUX_ANY_LABELS: [&str; 2] = ["self-hosted", "Linux"];
pub const LINUX_ARM_LABELS: [&str; 4] = ["self-hosted", "Linux", "ARM64", "laptop-ci"];
pub const MAC_ARM_LABELS: [&str; 4] = ["self-hosted", "macOS", "ARM64", "laptop-ci"];

pub const EXPECTED_WORKFLOW_FILES: [&str; 3] = [
    ".github/workflows/phase-checks.yml",
    ".github/workflows/release-checks.yml",
    ".github/workflows/workflow-handoffs.yml",
];
pub const EXPECTED_ACTION_FILE: &str = ".github/actions/rust-cache/action.yml";

pub const EXPECTED_SOURCE_DIGESTS: [(&str, &str); 4] = [
    (
        ".github/workflows/phase-checks.yml",
        "c8b9ccd432d9c8e0fb9ef6b562abcd4bffdad04ec4318917dbbdc1dd5ea937d3",
    ),
    (
        ".github/workflows/release-checks.yml",
        "b4bc804056afbba48901954fc0e1fff4beb76c2a9154ff0b13cf969ceda03a51",
    ),
    (
        ".github/workflows/workflow-handoffs.yml",
        "75f77bc116cbdf0389127436143c31cd9e31d3bcbdf3ce51a457216a81c2b47b",
    ),
    (
        ".github/actions/rust-cache/action.yml",
        "87a34fd25c8557f68d7fce257dd0abcfcefe20bf9a8dad49c122d606ad63e3d4",
    ),
];

const EXPECTED_QUALITY_SUITES: [&str; 9] = [
    "conformance-worker",
    "unit-tests",
    "conformance-native",
    "preview-native",
    "lint",
    "preview-worker",
    "parity",
    "lean",
    "profile",
];

const EXPECTED_RDF_TARGETS: [&str; 4] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
];

const EXPECTED_CODEX_VERSIONS: [&str; 3] = ["0.177.4", "0.178.0", "0.179.0"];
const UNIT_TESTS_TMPFS: &str = "--tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777";

const MACOS_PYTHON_VERSION: &str = "3.12.16";
const MACOS_PYTHON_SHA256: &str =
    "608715a9847420a9928bdf8d2fb8138b85fdd688880a5f957c25513160597255";
const MACOS_TERMINAL_WHEELS: [(&str, &str); 3] = [
    (
        "ptyprocess==0.7.0",
        "4b41f3967fce3af57cc7e94b888626c18bf37a083e3651ca8feeb66d492fef35",
    ),
    (
        "pyte==0.8.2",
        "85db42a35798a5aafa96ac4d8da78b090b2c933248819157fc0e6f78876a0135",
    ),
    (
        "wcwidth==0.2.13",
        "3da69048e4540d84af32131829ff948f1e022c1c6bdb8d6102117aac784f6859",
    ),
];

const RUST_CACHE_KEY_DIMENSIONS: [&str; 6] =
    ["event_name", "ref", "arch", "image", "suite", "cargo_locks"];

const MAIN_PUSH_IF: &str = "github.event_name == 'push' && github.ref == 'refs/heads/main'";
const INTERNAL_PR_IF: &str = "github.event_name == 'pull_request' && github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id";

const MISSING_REASONS_ORDER: [&str; 5] = [
    "missing_macos_native",
    "missing_driver",
    "missing_prebuilt_image",
    "missing_container_options_and_history",
    "missing_workspace_input_snapshot",
];

const EXPECTED_MISSING_COUNTS: [(&str, usize); 5] = [
    ("missing_macos_native", 5),
    ("missing_driver", 3),
    ("missing_prebuilt_image", 2),
    ("missing_container_options_and_history", 1),
    ("missing_workspace_input_snapshot", 8),
];

const DEFERRED_DRIVER_JOBS: [&str; 3] = ["smoke", "install", "handoffs"];

// Constants mirroring `.github/scripts/pr_smoke.py`.
const ROOT_RUST: [&str; 5] = [
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "rust-toolchain",
    "rust-toolchain.toml",
];
const CRATE_INPUTS: [&str; 2] = ["Cargo.toml", "Cargo.lock"];
const PROVIDER_SUITE: &str = "qa/provider-conformance/Cargo.toml";
const PROVIDER_INPUTS: [&str; 6] = [
    "agent-cloud",
    "agent-kubernetes",
    "agent-localvm",
    "agent-terraform",
    "agent-provider",
    "identity",
];
const ONTOLOGY_DRIFT_SUITE: &str = "crates/workflow-lean/Cargo.toml";
const ONTOLOGY_DRIFT_CRATES: [&str; 2] = ["config-core", "plugin-sdk"];
const ONTOLOGY_BLOB_PREFIX: &str = "https://github.com/Epiphytic/tixology/blob/main/";
const PLUGIN_TESTS: [&str; 8] = [
    "qa/agent_turn.py",
    "qa/test_phased_worker.py",
    "qa/test_stop_supervisor.py",
    "qa/test_host_lifecycle.py",
    "qa/native_host_lifecycle.py",
    "qa/host_lifecycle_service.py",
    "qa/test_other_host_lifecycle.py",
    "qa/native_other_host_lifecycle.py",
];

fn expected_permissions() -> Value {
    json!({ "contents": "read", "packages": "read" })
}

fn smoke_job_env() -> Value {
    json!({
        "CARGO_BUILD_JOBS": "2",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
}

fn handoffs_job_env() -> Value {
    json!({
        "CARGO_TARGET_DIR": "<RUNNER_TEMP>/handoff-target",
        "RUNNER_TEMP": "<RUNNER_TEMP>",
    })
}

fn rust_cache_spec(image: &str) -> Value {
    json!({
        "action": EXPECTED_ACTION_FILE,
        "image": image,
        "sccache_cache_size": "256M",
        "paths": ["/opt/cargo/registry", "/opt/cargo/git", "/opt/ci-cache/sccache"],
        "key_dimensions": RUST_CACHE_KEY_DIMENSIONS,
    })
}

fn require(cond: bool, msg: impl Into<String>) -> CiResult<()> {
    if cond {
        Ok(())
    } else {
        Err(CiOpsError::new("refused", msg.into()))
    }
}

fn is_empty_yaml_value(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        _ => false,
    }
}

fn string_slice_eq(val: &Value, expected: &[&str]) -> bool {
    val.as_array().is_some_and(|arr| {
        arr.len() == expected.len()
            && arr
                .iter()
                .zip(expected.iter())
                .all(|(a, b)| a.as_str() == Some(*b))
    })
}

fn has_unexpanded_var(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'$'
            && let Some(&next) = b.get(i + 1)
            && (next.is_ascii_alphabetic() || next == b'_' || next == b'{' || next == b'(')
        {
            return true;
        }
    }
    false
}

/// Match a GitHub Actions `paths` glob pattern (`**/`, `**`, `*`) against `path`.
pub fn match_pr_path(pattern: &str, path: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        if p.is_empty() {
            return s.is_empty();
        }
        if p.starts_with(b"**/") {
            let rest = &p[3..];
            if go(rest, s) {
                return true;
            }
            for (i, &b) in s.iter().enumerate() {
                if b == b'/' && go(rest, &s[i + 1..]) {
                    return true;
                }
            }
            return false;
        }
        if p.starts_with(b"**") {
            let rest = &p[2..];
            for i in 0..=s.len() {
                if go(rest, &s[i..]) {
                    return true;
                }
            }
            return false;
        }
        if p[0] == b'*' {
            let rest = &p[1..];
            for i in 0..=s.len() {
                if go(rest, &s[i..]) {
                    return true;
                }
                if i < s.len() && s[i] == b'/' {
                    break;
                }
            }
            return false;
        }
        if !s.is_empty() && p[0] == s[0] {
            return go(&p[1..], &s[1..]);
        }
        false
    }
    go(pattern.as_bytes(), path.as_bytes())
}

/// Load and validate the three MCI-07 workflows and `rust-cache/action.yml`.
pub fn load_sources(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let expected: BTreeMap<&str, &str> = EXPECTED_SOURCE_DIGESTS.into_iter().collect();
    let expected_perms = expected_permissions();
    let expected_jobs: BTreeMap<&str, Vec<&str>> = BTreeMap::from([
        (
            "phase-checks",
            vec!["release-checks", "workflow-handoffs", "smoke", "quality"],
        ),
        (
            "release-checks",
            vec!["install", "rdf-preflight", "codex-native"],
        ),
        ("workflow-handoffs", vec!["handoffs"]),
    ]);

    let mut workflows = Map::new();
    let mut digests = Map::new();
    for rel in EXPECTED_WORKFLOW_FILES {
        let raw = fs::read(root.join(rel))?;
        let sha = sha256_hex(&raw);
        if expected.get(rel).copied() != Some(sha.as_str()) {
            return Err(CiOpsError::new(
                "refused",
                format!("source digest drift in {rel}: {sha} != {}", expected[rel]),
            ));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CiOpsError::new("invalid_yaml", format!("{rel} not UTF-8")))?;
        let doc = parse_yaml_base(text)?;
        let stem = Path::new(rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        require(
            doc.get("permissions") == Some(&expected_perms),
            format!("permission drift in {rel}: {:?}", doc.get("permissions")),
        )?;
        let jobs = doc
            .get("jobs")
            .and_then(Value::as_object)
            .ok_or_else(|| CiOpsError::new("refused", format!("missing jobs in {stem}")))?;
        let job_keys: BTreeSet<&str> = jobs.keys().map(String::as_str).collect();
        let expected_set: BTreeSet<&str> = expected_jobs[stem.as_str()].iter().copied().collect();
        require(
            job_keys == expected_set,
            format!("job drift in {stem}: {job_keys:?}"),
        )?;
        for (job_id, job) in jobs {
            if let Some(jp) = job.get("permissions") {
                require(
                    jp == &expected_perms,
                    format!("job permission escalation in {stem}/{job_id}"),
                )?;
            }
        }
        workflows.insert(stem, doc);
        digests.insert(rel.to_owned(), Value::String(sha));
    }

    let act_raw = fs::read(root.join(EXPECTED_ACTION_FILE))?;
    let act_sha = sha256_hex(&act_raw);
    if expected.get(EXPECTED_ACTION_FILE).copied() != Some(act_sha.as_str()) {
        return Err(CiOpsError::new(
            "refused",
            format!("source digest drift in {EXPECTED_ACTION_FILE}"),
        ));
    }
    let rust_cache = parse_yaml_base(
        std::str::from_utf8(&act_raw)
            .map_err(|_| CiOpsError::new("invalid_yaml", "action.yml not UTF-8"))?,
    )?;
    require(
        rust_cache["runs"]["using"].as_str() == Some("composite"),
        "rust-cache must remain a composite action",
    )?;
    digests.insert(EXPECTED_ACTION_FILE.to_owned(), Value::String(act_sha));

    let pc = &workflows["phase-checks"];
    let pc_on = pc["on"]
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "phase-checks trigger drift"))?;
    require(
        pc_on.contains_key("workflow_call") && pc_on.contains_key("pull_request"),
        "phase-checks trigger drift",
    )?;
    require(
        pc["jobs"]["release-checks"]["uses"].as_str()
            == Some("./.github/workflows/release-checks.yml"),
        "release-checks call drift",
    )?;
    require(
        pc["jobs"]["workflow-handoffs"]["uses"].as_str()
            == Some("./.github/workflows/workflow-handoffs.yml"),
        "workflow-handoffs call drift",
    )?;
    require(
        pc["jobs"]["smoke"]["if"].as_str() == Some(INTERNAL_PR_IF),
        "smoke guard drift",
    )?;
    require(
        pc["jobs"]["smoke"]["container"]["image"].as_str() == Some(IMAGE_MULTI),
        "smoke image digest drift",
    )?;
    require(
        string_slice_eq(&pc["jobs"]["smoke"]["runs-on"]["labels"], &LINUX_ANY_LABELS),
        "smoke runner labels drift",
    )?;

    let quality = &pc["jobs"]["quality"];
    require(
        quality["if"].as_str() == Some(MAIN_PUSH_IF),
        "quality guard drift",
    )?;
    require(
        quality["strategy"]["fail-fast"].as_str() == Some("false"),
        "quality fail-fast drift",
    )?;
    let q_rows = expand_matrix(&quality["strategy"]["matrix"])?;
    let expected_suites: BTreeSet<&str> = EXPECTED_QUALITY_SUITES.into_iter().collect();
    let got_suites: BTreeSet<&str> = q_rows.iter().filter_map(|r| r["suite"].as_str()).collect();
    require(got_suites == expected_suites, "quality matrix suite drift")?;
    for row in &q_rows {
        let suite = row["suite"].as_str().unwrap_or("");
        if matches!(suite, "lean" | "profile") {
            require(
                string_slice_eq(&row["labels"], &BEL_LABELS),
                format!("quality runner labels drift for {suite}"),
            )?;
            require(
                row["image"].as_str() == Some(IMAGE_AMD64),
                format!("quality amd64 image drift for {suite}"),
            )?;
        } else {
            require(
                string_slice_eq(&row["labels"], &LINUX_ANY_LABELS),
                format!("quality runner labels drift for {suite}"),
            )?;
            require(
                row["image"].as_str() == Some(IMAGE_MULTI),
                format!("quality multi-arch image drift for {suite}"),
            )?;
        }
        let expected_opts = if suite == "unit-tests" {
            Some(UNIT_TESTS_TMPFS)
        } else {
            None
        };
        require(
            row.get("options").and_then(Value::as_str) == expected_opts,
            format!("quality options drift for {suite}"),
        )?;
    }

    let rc = &workflows["release-checks"];
    let rc_on = rc["on"]
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "release-checks trigger drift"))?;
    require(
        rc_on.len() == 1 && is_empty_yaml_value(rc_on.get("workflow_call")),
        "release-checks trigger drift",
    )?;
    require(
        rc["jobs"]["install"]["if"].as_str() == Some(MAIN_PUSH_IF),
        "install guard drift",
    )?;
    require(
        rc["jobs"]["install"]["container"]["image"].as_str() == Some(IMAGE_MULTI),
        "install image digest drift",
    )?;
    require(
        string_slice_eq(
            &rc["jobs"]["install"]["runs-on"]["labels"],
            &LINUX_ANY_LABELS,
        ),
        "install runner labels drift",
    )?;

    let rdf = &rc["jobs"]["rdf-preflight"];
    require(
        rdf["if"].as_str() == Some(MAIN_PUSH_IF),
        "rdf-preflight guard drift",
    )?;
    require(
        rdf["strategy"]["fail-fast"].as_str() == Some("false"),
        "rdf-preflight fail-fast drift",
    )?;
    let rdf_rows = expand_matrix(&rdf["strategy"]["matrix"])?;
    let expected_targets: BTreeSet<&str> = EXPECTED_RDF_TARGETS.into_iter().collect();
    let got_targets: BTreeSet<&str> = rdf_rows
        .iter()
        .filter_map(|r| r["target"].as_str())
        .collect();
    require(
        got_targets == expected_targets,
        "rdf-preflight target drift",
    )?;
    for row in &rdf_rows {
        let target = row["target"].as_str().unwrap_or("");
        if row["labels"][1].as_str() == Some("Linux") {
            require(
                row.get("image").and_then(Value::as_str) == Some(IMAGE_UBUNTU_2204_WORKFLOW),
                format!("rdf-preflight image drift for {target}"),
            )?;
        } else {
            require(
                string_slice_eq(&row["labels"], &MAC_ARM_LABELS),
                format!("rdf-preflight labels drift for {target}"),
            )?;
        }
    }

    let codex = &rc["jobs"]["codex-native"];
    require(
        codex["if"].as_str() == Some(MAIN_PUSH_IF),
        "codex-native guard drift",
    )?;
    require(
        codex["strategy"]["fail-fast"].as_str() == Some("false"),
        "codex-native fail-fast drift",
    )?;
    let codex_rows = expand_matrix(&codex["strategy"]["matrix"])?;
    let got_versions: Vec<&str> = codex_rows
        .iter()
        .filter_map(|r| r["codex"].as_str())
        .collect();
    require(
        got_versions == EXPECTED_CODEX_VERSIONS,
        "codex-native version drift",
    )?;
    require(
        string_slice_eq(&codex["runs-on"]["labels"], &MAC_ARM_LABELS),
        "codex-native labels drift",
    )?;

    let wh = &workflows["workflow-handoffs"];
    let wh_on = wh["on"]
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "workflow-handoffs trigger drift"))?;
    require(
        wh_on.len() == 1 && is_empty_yaml_value(wh_on.get("workflow_call")),
        "workflow-handoffs trigger drift",
    )?;
    require(
        wh["jobs"]["handoffs"]["if"].as_str() == Some(MAIN_PUSH_IF),
        "handoffs guard drift",
    )?;
    require(
        wh["jobs"]["handoffs"]["container"]["image"].as_str() == Some(IMAGE_MULTI),
        "handoffs image drift",
    )?;
    require(
        string_slice_eq(
            &wh["jobs"]["handoffs"]["runs-on"]["labels"],
            &LINUX_ANY_LABELS,
        ),
        "handoffs labels drift",
    )?;

    Ok(json!({
        "workflows": Value::Object(workflows),
        "actions": { "rust-cache": rust_cache },
        "digests": Value::Object(digests),
    }))
}

fn gate_family_for_suite(suite: &str) -> String {
    if suite == "unit-tests" {
        "unit".to_owned()
    } else {
        suite.to_owned()
    }
}

fn quality_checkpoints(suite: &str) -> Value {
    if suite == "lean" {
        json!([
            {
                "check_id": "lean-fmt",
                "version": "1",
                "argv": ["cargo", "fmt", "--manifest-path", "crates/workflow-lean/Cargo.toml", "--", "--check"],
                "cwd": ".",
                "timeout": 300,
            },
            {
                "check_id": "lean-clippy",
                "version": "1",
                "argv": [
                    "cargo", "clippy", "--locked", "--manifest-path", "crates/workflow-lean/Cargo.toml",
                    "--all-targets", "--", "-D", "warnings",
                ],
                "cwd": ".",
                "timeout": 600,
            },
            {
                "check_id": "lean-test",
                "version": "1",
                "argv": ["cargo", "test", "--locked", "--manifest-path", "crates/workflow-lean/Cargo.toml"],
                "cwd": ".",
                "timeout": 900,
            },
        ])
    } else {
        json!([
            {
                "check_id": format!("quality-{suite}"),
                "version": "1",
                "argv": ["make", suite],
                "cwd": ".",
                "timeout": 900,
            }
        ])
    }
}

fn smoke_row(perms: &Value) -> Value {
    let mut smoke_plan_env = smoke_job_env();
    smoke_plan_env["GIT_CONFIG_COUNT"] = json!("1");
    smoke_plan_env["GIT_CONFIG_KEY_0"] = json!("safe.directory");
    smoke_plan_env["GIT_CONFIG_VALUE_0"] = json!("<GITHUB_WORKSPACE>");
    smoke_plan_env["BASE_SHA"] = json!("<BASE_SHA>");
    smoke_plan_env["HEAD_SHA"] = json!("<HEAD_SHA>");
    smoke_plan_env["GITHUB_OUTPUT"] = json!("<GITHUB_OUTPUT>");

    let mut smoke_rel_env = smoke_job_env();
    smoke_rel_env["PYTHONPATH"] = json!(".github/scripts");

    let mut smoke_rust_env = smoke_job_env();
    smoke_rust_env["RUST_MANIFESTS"] = json!("steps.changed.outputs.rust");
    smoke_rust_env["CARGO_TARGET_DIR"] = json!("<RUNNER_TEMP>/pr-smoke-target");
    smoke_rust_env["RUNNER_TEMP"] = json!("<RUNNER_TEMP>");

    let checkpoints = json!([
        {
            "check_id": "smoke-plan-inventory",
            "version": "1",
            "argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "qa", "-p", "test_split_qa.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-composable-plan",
            "version": "1",
            "argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "qa", "-p", "test_composable_plan.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-assignment-inventory",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_assignment_inventory.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-assignment-telemetry",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_assignment_telemetry.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-ontology-batch",
            "version": "1",
            "argv": ["python3", "-B", "-m", "unittest", "deploy.cloudflare.tests.test_ontology_batch"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-ontology-capacity",
            "version": "1",
            "argv": [
                "python3", "-B", "-m", "unittest",
                "deploy.cloudflare.tests.test_publish_ontology.Publication.test_mutable_repository_graphs_fit_single_stage_statement_limit",
            ],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-release-scripts",
            "version": "1",
            "argv": [
                "python3", "-B", "-m", "unittest",
                "test_workflows", "test_phase", "test_release",
                "test_release_inputs", "test_publish", "test_ci_images",
                "test_post_release_codex_adoption", "test_apple_release",
            ],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-ci-fixtures",
            "version": "1",
            "argv": ["python3", "-B", "-m", "unittest", "discover", "-s", ".devcontainer/tix-ci"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-ci-qualification",
            "version": "1",
            "argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "qa", "-p", "test_ci_qualification.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-ci-setup",
            "version": "1",
            "argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "integrations/agent-turn/skills/ci-setup"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-plugin-discovery",
            "version": "1",
            "argv": ["python3", "-B", "qa/plugin_discovery.py", "FindingGuidance"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-phased-worker",
            "version": "1",
            "argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "qa", "-p", "test_phased_worker.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-stop-supervisor",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_stop_supervisor.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-host-lifecycle",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_host_lifecycle.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-other-host-lifecycle",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_other_host_lifecycle.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-agent-turn",
            "version": "1",
            "argv": [
                "python3", "-B", "qa/agent_turn.py",
                "AgentTurn.test_stop_sends_one_comment_without_assistant_text_or_state",
                "AgentTurn.test_unbound_or_wrong_project_fails_closed_before_delivery",
            ],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "smoke-check-rust",
            "version": "1",
            "argv": ["python3", "-B", ".github/scripts/pr_smoke.py", "check-rust"],
            "cwd": ".",
            "timeout": 900,
        },
    ]);

    let checkpoint_requirements = json!({
        "smoke-plan-inventory": { "env": smoke_plan_env },
        "smoke-composable-plan": { "env": smoke_job_env() },
        "smoke-assignment-inventory": { "env": smoke_job_env() },
        "smoke-assignment-telemetry": { "env": smoke_job_env() },
        "smoke-ontology-batch": { "env": smoke_job_env() },
        "smoke-ontology-capacity": { "env": smoke_job_env() },
        "smoke-release-scripts": {
            "condition": "steps.changed.outputs.release == 'true'",
            "env": smoke_rel_env,
            "umask": "0002",
        },
        "smoke-ci-fixtures": { "env": smoke_job_env() },
        "smoke-ci-qualification": { "env": smoke_job_env() },
        "smoke-ci-setup": { "env": smoke_job_env() },
        "smoke-plugin-discovery": {
            "condition": "steps.changed.outputs.plugin == 'true'",
            "env": smoke_job_env(),
            "umask": "0002",
        },
        "smoke-phased-worker": {
            "condition": "steps.changed.outputs.plugin == 'true'",
            "env": smoke_job_env(),
            "umask": "0002",
        },
        "smoke-stop-supervisor": {
            "condition": "steps.changed.outputs.plugin == 'true'",
            "env": smoke_job_env(),
            "umask": "0002",
        },
        "smoke-host-lifecycle": {
            "condition": "steps.changed.outputs.plugin == 'true'",
            "env": smoke_job_env(),
            "umask": "0002",
        },
        "smoke-other-host-lifecycle": {
            "condition": "steps.changed.outputs.plugin == 'true'",
            "env": smoke_job_env(),
            "umask": "0002",
        },
        "smoke-agent-turn": {
            "condition": "steps.changed.outputs.plugin == 'true'",
            "env": smoke_job_env(),
            "umask": "0002",
        },
        "smoke-check-rust": {
            "condition": "steps.changed.outputs.rust != ''",
            "env": smoke_rust_env,
            "requires_rust_cache": true,
        },
    });

    json!({
        "check_id": "smoke",
        "gate_family": "pr-smoke",
        "workflow": "phase-checks",
        "workflow_path": ".github/workflows/phase-checks.yml",
        "job": "smoke",
        "job_position": 2,
        "matrix_variant": {},
        "github_check_name": "Phase checks / smoke",
        "shadow_check_name": format!("{SHADOW_PREFIX}phase-checks / smoke"),
        "pool_id": "pr-smoke-linux",
        "platform": "linux/any",
        "runner_labels": LINUX_ANY_LABELS,
        "image": IMAGE_MULTI,
        "lock_image": IMAGE_MULTI,
        "container_options": Value::Null,
        "execution_class": "linux-container-offline-profile",
        "fetch_depth": 0,
        "rust_cache": rust_cache_spec(IMAGE_MULTI),
        "permissions_ceiling": perms,
        "fail_fast": false,
        "concurrency": { "group": "phase-trial-<pr> | phase-suite-<run>-<attempt>", "cancel_attempt_1": true },
        "timeout_minutes": 20,
        "conversion_status": "missing_driver",
        "blocking_reasons": [
            "pr_diff_env",
            "umask_0002",
            "conditional_rust_manifests",
            "missing_driver_script_inputs",
        ],
        "host_prerequisites": ["git_safe_directory", "pr_diff_base_head"],
        "step_conditions": {
            "release_scripts": "steps.changed.outputs.release == 'true'",
            "agent_turn_fixtures": "steps.changed.outputs.plugin == 'true'",
            "rust_cache_and_check": "steps.changed.outputs.rust != ''",
        },
        "fetch_refs": [],
        "checkpoints": checkpoints,
        "checkpoint_requirements": checkpoint_requirements,
        "log_contract": { "streams": ["stdout", "stderr"], "error_tail_limit": 10 },
        "artifact_contract": Value::Null,
    })
}

fn install_row(perms: &Value) -> Value {
    let checkpoints = json!([
        {
            "check_id": "install-apt-mirror",
            "version": "1",
            "argv": ["python3", ".github/scripts/check-apt-mirror.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-ci-scripts",
            "version": "1",
            "argv": ["python3", "-m", "unittest", "discover", "-s", ".github/scripts"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-cloudflare-tests",
            "version": "1",
            "argv": ["python3", "-m", "unittest", "discover", "-s", "deploy/cloudflare/tests"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-keychain-fixture",
            "version": "1",
            "argv": ["python3", "qa/test_keychain_fixture.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-phased-worker",
            "version": "1",
            "argv": ["python3", "-m", "unittest", "discover", "-s", "qa", "-p", "test_phased_worker.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-agent-turn",
            "version": "1",
            "argv": ["python3", "qa/agent_turn.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-agent-activity",
            "version": "1",
            "argv": ["python3", "qa/agent_activity.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-command-activity",
            "version": "1",
            "argv": ["python3", "qa/test_command_activity.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-installer-script",
            "version": "1",
            "argv": ["bash", "qa/installer.sh"],
            "cwd": ".",
            "timeout": 600,
        },
        {
            "check_id": "install-workflow-tests",
            "version": "1",
            "argv": ["cargo", "test", "--locked", "--manifest-path", "crates/workflow/Cargo.toml"],
            "cwd": ".",
            "timeout": 900,
        },
        {
            "check_id": "install-cli-workflow-tests",
            "version": "1",
            "argv": ["cargo", "test", "--locked", "--manifest-path", "crates/cli/Cargo.toml", "--test", "workflow"],
            "cwd": ".",
            "timeout": 900,
        },
        {
            "check_id": "install-cargo-install",
            "version": "1",
            "argv": ["cargo", "install", "--locked", "--path", "crates/cli"],
            "cwd": ".",
            "timeout": 900,
        },
        {
            "check_id": "install-build-release-cli",
            "version": "1",
            "argv": [
                "cargo", "build", "--locked", "--release",
                "--manifest-path", "crates/cli/Cargo.toml", "--bin", "tix",
            ],
            "cwd": ".",
            "timeout": 900,
        },
        {
            "check_id": "install-verify-dep-info",
            "version": "1",
            "argv": ["python3", ".github/scripts/release.py", "--verify-dep-info"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-cli-tix-version",
            "version": "1",
            "argv": ["cli/bin/tix", "--version"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-cli-tixology-version",
            "version": "1",
            "argv": ["cli/bin/tixology", "--version"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-cli-init-help",
            "version": "1",
            "argv": ["cli/bin/tix", "init", "--help"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "install-build-native",
            "version": "1",
            "argv": ["cargo", "build", "--locked", "--manifest-path", "crates/native/Cargo.toml"],
            "cwd": ".",
            "timeout": 900,
        },
        {
            "check_id": "install-secret-service",
            "version": "1",
            "argv": [
                "bash", "qa/secret-service.sh",
                "cli/bin/tix", "crates/native/target/debug/tixology-native",
            ],
            "cwd": ".",
            "timeout": 600,
        },
        {
            "check_id": "install-double-tix-init",
            "version": "1",
            "argv": ["dbus-run-session", "--", "bash", "-seu"],
            "cwd": ".",
            "timeout": 300,
        },
    ]);

    let checkpoint_requirements = json!({
        "install-ci-scripts": {
            "env": {
                "PYTHONDONTWRITEBYTECODE": "1",
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "safe.directory",
                "GIT_CONFIG_VALUE_0": "<GITHUB_WORKSPACE>",
            },
        },
        "install-cloudflare-tests": { "env": { "PYTHONDONTWRITEBYTECODE": "1" } },
        "install-keychain-fixture": { "env": { "PYTHONDONTWRITEBYTECODE": "1" } },
        "install-phased-worker": { "env": { "PYTHONDONTWRITEBYTECODE": "1" }, "umask": "0002" },
        "install-agent-turn": { "env": { "PYTHONDONTWRITEBYTECODE": "1" }, "umask": "0002" },
        "install-agent-activity": { "env": { "PYTHONDONTWRITEBYTECODE": "1" }, "umask": "0002" },
        "install-command-activity": { "env": { "PYTHONDONTWRITEBYTECODE": "1" }, "umask": "0002" },
        "install-installer-script": { "wrapper": "bash" },
        "install-workflow-tests": {
            "env": {
                "TIX_RELEASE_VERSION": "9.8.7",
                "CARGO_TARGET_DIR": "<RUNNER_TEMP>/cli-target",
                "RUNNER_TEMP": "<RUNNER_TEMP>",
            },
        },
        "install-cli-workflow-tests": {
            "env": {
                "TIX_RELEASE_VERSION": "9.8.7",
                "CARGO_TARGET_DIR": "<RUNNER_TEMP>/cli-target",
                "RUNNER_TEMP": "<RUNNER_TEMP>",
            },
        },
        "install-cargo-install": {
            "env": {
                "TIX_RELEASE_VERSION": "9.8.7",
                "CARGO_TARGET_DIR": "<RUNNER_TEMP>/cli-target",
                "RUNNER_TEMP": "<RUNNER_TEMP>",
            },
            "args_note": "--root <RUNNER_TEMP>/cli",
        },
        "install-build-release-cli": {
            "env": {
                "TIX_RELEASE_VERSION": "9.8.7",
                "CARGO_TARGET_DIR": "<RUNNER_TEMP>/cli-target",
                "RUNNER_TEMP": "<RUNNER_TEMP>",
            },
        },
        "install-verify-dep-info": {
            "env": {
                "TIX_RELEASE_VERSION": "9.8.7",
                "CARGO_TARGET_DIR": "<RUNNER_TEMP>/cli-target",
                "RUNNER_TEMP": "<RUNNER_TEMP>",
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "safe.directory",
                "GIT_CONFIG_VALUE_0": "<GITHUB_WORKSPACE>",
            },
            "args_note": "<CARGO_TARGET_DIR>/release/tix.d",
        },
        "install-cli-tix-version": {
            "env": { "TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>" },
            "cwd_note": "<RUNNER_TEMP>",
            "expected_stdout": "tix 9.8.7",
        },
        "install-cli-tixology-version": {
            "env": { "TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>" },
            "cwd_note": "<RUNNER_TEMP>",
            "expected_stdout": "tixology 9.8.7",
        },
        "install-cli-init-help": {
            "env": { "TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>" },
            "cwd_note": "<RUNNER_TEMP>",
        },
        "install-build-native": {
            "env": { "TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>" },
        },
        "install-secret-service": {
            "wrapper": "bash",
            "env": { "TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>" },
            "args_note": "first arg at <RUNNER_TEMP>/cli/bin/tix",
        },
        "install-double-tix-init": {
            "wrapper": "dbus-run-session+bash",
            "requires": ["gnome-keyring-daemon"],
            "env": {
                "RUNNER_TEMP": "<RUNNER_TEMP>",
                "HOME": "<RUNNER_TEMP>/client",
                "XDG_RUNTIME_DIR": "<RUNNER_TEMP>/client/run",
                "PATH": "<RUNNER_TEMP>/cli/bin:<PATH>",
            },
            "script_note": "unlock gnome-keyring-daemon, run tix init twice, verify 64-hex pubkey matches tixology pubkey and .config/tixology/client.env mode is 600",
        },
    });

    json!({
        "check_id": "install",
        "gate_family": "install",
        "workflow": "release-checks",
        "workflow_path": ".github/workflows/release-checks.yml",
        "job": "install",
        "job_position": 0,
        "matrix_variant": {},
        "github_check_name": "Release checks / install",
        "shadow_check_name": format!("{SHADOW_PREFIX}release-checks / install"),
        "pool_id": "quality-linux",
        "platform": "linux/any",
        "runner_labels": LINUX_ANY_LABELS,
        "image": IMAGE_MULTI,
        "lock_image": IMAGE_MULTI,
        "container_options": Value::Null,
        "execution_class": "linux-container-offline-profile",
        "fetch_depth": 0,
        "rust_cache": rust_cache_spec(IMAGE_MULTI),
        "permissions_ceiling": perms,
        "fail_fast": false,
        "concurrency": { "group": "release-checks-rerun-<run>-<attempt>", "cancel_attempt_1": false },
        "timeout_minutes": 30,
        "conversion_status": "missing_driver",
        "blocking_reasons": [
            "umask_0002",
            "shared_build_artifacts",
            "bash_scripts",
            "dbus_keyring_session",
            "env_isolation",
            "missing_driver_script_inputs",
        ],
        "host_prerequisites": ["full_git_history", "dbus_run_session_keyring", "umask_0002"],
        "step_conditions": { "signed_apt_fixture": true, "secret_service_double_init": true },
        "fetch_refs": [],
        "checkpoints": checkpoints,
        "checkpoint_requirements": checkpoint_requirements,
        "log_contract": { "streams": ["stdout", "stderr"], "error_tail_limit": 10 },
        "artifact_contract": Value::Null,
    })
}

fn handoffs_row(perms: &Value) -> Value {
    let checkpoints = json!([
        {
            "check_id": "handoffs-build-cli",
            "version": "1",
            "argv": ["cargo", "build", "--locked", "--manifest-path", "crates/cli/Cargo.toml", "--bin", "tix"],
            "cwd": ".",
            "timeout": 900,
        },
        {
            "check_id": "handoffs-build-native",
            "version": "1",
            "argv": ["cargo", "build", "--locked", "--manifest-path", "crates/native/Cargo.toml"],
            "cwd": ".",
            "timeout": 900,
        },
        {
            "check_id": "handoffs-build-worker",
            "version": "1",
            "argv": ["worker-build", "--release", "--locked"],
            "cwd": "crates/worker",
            "timeout": 900,
        },
        {
            "check_id": "handoffs-live-codex-credentials",
            "version": "1",
            "argv": ["python3", "-m", "unittest", "discover", "-s", "qa", "-p", "test_live_codex_credentials.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "handoffs-phased-worker",
            "version": "1",
            "argv": ["python3", "-m", "unittest", "discover", "-s", "qa", "-p", "test_phased_worker.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "handoffs-codex-hook-upgrade",
            "version": "1",
            "argv": ["python3", "qa/test_codex_hook_upgrade.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "handoffs-assignment-upgrade",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_assignment_upgrade.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "handoffs-agent-turn",
            "version": "1",
            "argv": ["python3", "qa/agent_turn.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "handoffs-agent-activity",
            "version": "1",
            "argv": ["python3", "qa/agent_activity.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "handoffs-command-activity",
            "version": "1",
            "argv": ["python3", "qa/test_command_activity.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "handoffs-ordinary-handoff",
            "version": "1",
            "argv": ["bash", "qa/ordinary-handoff.sh"],
            "cwd": ".",
            "timeout": 600,
        },
        {
            "check_id": "handoffs-observer-stop-gate",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_native_pool_observer_stop_gate.py"],
            "cwd": ".",
            "timeout": 300,
        },
        {
            "check_id": "handoffs-observer-restartability-native",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_native_pool_observer_restartability.py", "native"],
            "cwd": ".",
            "timeout": 900,
        },
        {
            "check_id": "handoffs-observer-restartability-workerd",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_native_pool_observer_restartability.py", "workerd"],
            "cwd": ".",
            "timeout": 900,
        },
    ]);

    let checkpoint_requirements = json!({
        "handoffs-build-cli": { "env": handoffs_job_env() },
        "handoffs-build-native": { "env": handoffs_job_env() },
        "handoffs-build-worker": { "env": handoffs_job_env() },
        "handoffs-live-codex-credentials": { "env": handoffs_job_env() },
        "handoffs-phased-worker": { "env": handoffs_job_env() },
        "handoffs-codex-hook-upgrade": { "env": handoffs_job_env() },
        "handoffs-assignment-upgrade": { "env": handoffs_job_env() },
        "handoffs-agent-turn": { "env": handoffs_job_env() },
        "handoffs-agent-activity": { "env": handoffs_job_env() },
        "handoffs-command-activity": { "env": handoffs_job_env() },
        "handoffs-ordinary-handoff": {
            "wrapper": "bash",
            "env": handoffs_job_env(),
            "args_note": "<CARGO_TARGET_DIR>/debug/tix <CARGO_TARGET_DIR>/debug/tixology-native",
        },
        "handoffs-observer-stop-gate": { "env": handoffs_job_env() },
        "handoffs-observer-restartability-native": {
            "env": handoffs_job_env(),
            "args_note": "--cli <CARGO_TARGET_DIR>/debug/tix --native-executable <CARGO_TARGET_DIR>/debug/tixology-native",
        },
        "handoffs-observer-restartability-workerd": {
            "env": handoffs_job_env(),
            "args_note": "--cli <CARGO_TARGET_DIR>/debug/tix",
        },
    });

    json!({
        "check_id": "handoffs",
        "gate_family": "handoffs",
        "workflow": "workflow-handoffs",
        "workflow_path": ".github/workflows/workflow-handoffs.yml",
        "job": "handoffs",
        "job_position": 0,
        "matrix_variant": {},
        "github_check_name": "Workflow handoffs / handoffs",
        "shadow_check_name": format!("{SHADOW_PREFIX}workflow-handoffs / handoffs"),
        "pool_id": "quality-linux",
        "platform": "linux/any",
        "runner_labels": LINUX_ANY_LABELS,
        "image": IMAGE_MULTI,
        "lock_image": IMAGE_MULTI,
        "container_options": Value::Null,
        "execution_class": "linux-container-offline-profile",
        "fetch_depth": 0,
        "rust_cache": rust_cache_spec(IMAGE_MULTI),
        "permissions_ceiling": perms,
        "fail_fast": false,
        "concurrency": { "group": "workflow-handoffs-rerun-<run>", "cancel_attempt_1": false },
        "timeout_minutes": 60,
        "conversion_status": "missing_driver",
        "blocking_reasons": [
            "shared_build_artifacts",
            "bash_script",
            "local_workerd",
            "missing_driver_script_inputs",
        ],
        "host_prerequisites": ["full_git_history", "dbus_run_session", "local_workerd"],
        "step_conditions": {},
        "fetch_refs": [],
        "checkpoints": checkpoints,
        "checkpoint_requirements": checkpoint_requirements,
        "log_contract": { "streams": ["stdout", "stderr"], "error_tail_limit": 10 },
        "artifact_contract": Value::Null,
    })
}

/// Build the complete 19-row, 80-checkpoint MCI-07 checks catalog and pool index.
pub fn build_catalog(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let sources = load_sources(root)?;
    let wfs = sources["workflows"].as_object().unwrap();
    let pc = &wfs["phase-checks"];
    let rc = &wfs["release-checks"];
    let perms = expected_permissions();

    let reusable_calls = json!([
        {
            "id": "phase-checks/release-checks",
            "caller": ".github/workflows/phase-checks.yml",
            "callee": ".github/workflows/release-checks.yml",
            "condition": pc["jobs"]["release-checks"]["if"],
            "permissions_ceiling": perms,
            "callee_jobs": ["install", "rdf-preflight", "codex-native"],
        },
        {
            "id": "phase-checks/workflow-handoffs",
            "caller": ".github/workflows/phase-checks.yml",
            "callee": ".github/workflows/workflow-handoffs.yml",
            "condition": pc["jobs"]["workflow-handoffs"]["if"],
            "permissions_ceiling": perms,
            "callee_jobs": ["handoffs"],
        },
    ]);

    let mut rows: Vec<Value> = Vec::new();
    let mut pools: BTreeMap<String, Value> = BTreeMap::new();

    let mut add_row = |row: Value| {
        let pool_id = row["pool_id"].as_str().unwrap().to_owned();
        let cid = row["check_id"].as_str().unwrap().to_owned();
        let entry = pools.entry(pool_id.clone()).or_insert_with(|| {
            json!({
                "pool_id": pool_id,
                "platform": row["platform"],
                "runner_labels": row["runner_labels"],
                "image": row["image"],
                "container_options": row["container_options"],
                "execution_class": row["execution_class"],
                "check_ids": [],
            })
        });
        entry["check_ids"].as_array_mut().unwrap().push(json!(cid));
        rows.push(row);
    };

    // 1. phase-checks / smoke (1 row, 17 checkpoints, linux/arm64)
    add_row(smoke_row(&perms));

    // 2. phase-checks / quality (9 rows, 11 checkpoints, 3 Linux pools)
    for variant in expand_matrix(&pc["jobs"]["quality"]["strategy"]["matrix"])? {
        let suite = variant["suite"].as_str().unwrap_or("");
        let labels = &variant["labels"];
        let image = variant["image"].as_str().unwrap_or("");
        let opts = variant.get("options").cloned().unwrap_or(Value::Null);
        let (pool_id, platform, fetch_depth, prereqs, conversion_status, blocking_reasons) =
            if suite == "unit-tests" {
                (
                    "quality-unit-tests-linux-tmpfs",
                    "linux/any",
                    0,
                    vec![
                        "private_home_root",
                        "tmpfs_tmp_rw_exec_nosuid_nodev_1777",
                        "full_git_history",
                    ],
                    "missing_container_options_and_history",
                    vec![
                        "tmpfs_tmp_mount_required",
                        "private_home_root_required",
                        "full_git_history_required",
                        "missing_workspace_input_snapshot",
                        "missing_vendored_cargo_cache",
                    ],
                )
            } else if string_slice_eq(labels, &LINUX_ANY_LABELS) {
                (
                    "quality-linux",
                    "linux/any",
                    1,
                    vec!["git_safe_directory"],
                    "missing_workspace_input_snapshot",
                    vec![
                        "missing_workspace_input_snapshot",
                        "missing_vendored_cargo_cache",
                    ],
                )
            } else {
                let mut pr = vec!["git_safe_directory"];
                if suite == "lean" {
                    pr.push("lean_4_36_0");
                }
                (
                    "phase-linux-amd64",
                    "linux/amd64",
                    1,
                    pr,
                    "missing_workspace_input_snapshot",
                    vec![
                        "missing_workspace_input_snapshot",
                        "missing_vendored_cargo_cache",
                    ],
                )
            };
        add_row(json!({
            "check_id": format!("quality/{suite}"),
            "gate_family": gate_family_for_suite(suite),
            "workflow": "phase-checks",
            "workflow_path": ".github/workflows/phase-checks.yml",
            "job": "quality",
            "job_position": 3,
            "matrix_variant": variant,
            "github_check_name": format!("Phase checks / quality ({suite})"),
            "shadow_check_name": format!("{SHADOW_PREFIX}phase-checks / quality ({suite})"),
            "pool_id": pool_id,
            "platform": platform,
            "runner_labels": labels,
            "image": image,
            "lock_image": image,
            "container_options": opts,
            "execution_class": "linux-container-offline-profile",
            "fetch_depth": fetch_depth,
            "rust_cache": rust_cache_spec(image),
            "permissions_ceiling": perms,
            "fail_fast": false,
            "concurrency": { "group": "phase-suite-<run>-<attempt>", "cancel_attempt_1": false },
            "timeout_minutes": 90,
            "conversion_status": conversion_status,
            "blocking_reasons": blocking_reasons,
            "host_prerequisites": prereqs,
            "step_conditions": { "always_report_and_upload": true, "extract_profile_p95": suite == "profile" },
            "fetch_refs": [],
            "checkpoints": quality_checkpoints(suite),
            "log_contract": { "streams": ["stdout", "stderr"], "error_tail_limit": 10 },
            "artifact_contract": {
                "name_template": format!("phase-{suite}-<attempt>"),
                "retention_days": 30,
                "required_files": ["suite.log", "result.md"],
                "if_no_files_found": "error",
                "upload_on_failure": true,
            },
        }));
    }

    // 3. release-checks / install (1 row, 20 checkpoints, linux/amd64)
    add_row(install_row(&perms));

    // 4. release-checks / rdf-preflight (4 rows, 8 checkpoints)
    for variant in expand_matrix(&rc["jobs"]["rdf-preflight"]["strategy"]["matrix"])? {
        let target = variant["target"].as_str().unwrap_or("");
        let labels = &variant["labels"];
        let is_linux = labels[1].as_str() == Some("Linux");
        let (
            platform,
            pool_id,
            image,
            lock_image,
            exec_class,
            prereqs,
            fetch_refs,
            blocking_reasons,
            status,
        ) = if is_linux {
            let arch = if labels[2].as_str() == Some("X64") {
                "amd64"
            } else {
                "arm64"
            };
            (
                format!("linux/{arch}"),
                format!("rdf-ubuntu2204-linux-{arch}"),
                Value::String(IMAGE_UBUNTU_2204_WORKFLOW.into()),
                Value::String(IMAGE_UBUNTU_2204_LOCK.into()),
                "linux-container-offline-profile",
                vec![
                    "ubuntu_2204_glibc_2_35",
                    "apt_build_essential",
                    "rustup_toolchain_1_100_1",
                ],
                vec!["ubuntu-apt", "rustup-dist"],
                vec![
                    "stock_ubuntu_lacks_build_essential_and_rustc_1_100_1",
                    "network_none_forbids_apt_and_rustup",
                    "missing_workspace_input_snapshot",
                ],
                "missing_prebuilt_image",
            )
        } else {
            let mut pr = vec!["apple_silicon_host", "rustup_toolchain_1_100_1"];
            let br = if target == "x86_64-apple-darwin" {
                pr.push("rosetta_x86_64");
                vec![
                    "macos_native_host_required",
                    "rosetta_x86_64",
                    "rustup_toolchain_fetch",
                ]
            } else {
                vec!["macos_native_host_required", "rustup_toolchain_fetch"]
            };
            (
                "darwin/arm64".into(),
                "release-darwin-arm64-native".into(),
                Value::Null,
                Value::Null,
                "macos-native-host-only",
                pr,
                vec!["rustup-dist"],
                br,
                "missing_macos_native",
            )
        };
        add_row(json!({
            "check_id": format!("rdf-preflight/{target}"),
            "gate_family": "rdf-preflight",
            "workflow": "release-checks",
            "workflow_path": ".github/workflows/release-checks.yml",
            "job": "rdf-preflight",
            "job_position": 1,
            "matrix_variant": variant,
            "github_check_name": format!("Release checks / rdf-preflight ({target})"),
            "shadow_check_name": format!("{SHADOW_PREFIX}release-checks / rdf-preflight ({target})"),
            "pool_id": pool_id,
            "platform": platform,
            "runner_labels": labels,
            "image": image,
            "lock_image": lock_image,
            "container_options": Value::Null,
            "execution_class": exec_class,
            "fetch_depth": 1,
            "rust_cache": Value::Null,
            "permissions_ceiling": perms,
            "fail_fast": false,
            "concurrency": { "group": "release-checks-rerun-<run>-<attempt>", "cancel_attempt_1": false },
            "timeout_minutes": 45,
            "conversion_status": status,
            "blocking_reasons": blocking_reasons,
            "host_prerequisites": prereqs,
            "step_conditions": {
                "install_linux_deps": is_linux,
                "rosetta_required": target == "x86_64-apple-darwin",
            },
            "fetch_refs": fetch_refs,
            "checkpoints": [
                {
                    "check_id": format!("rdf-bin-{target}"),
                    "version": "1",
                    "argv": [
                        "cargo", "test", "--locked", "--manifest-path", "crates/cli/Cargo.toml",
                        "--target", target, "--bin", "tixology", "rdf_preflight",
                    ],
                    "cwd": ".",
                    "timeout": 900,
                },
                {
                    "check_id": format!("rdf-test-{target}"),
                    "version": "1",
                    "argv": [
                        "cargo", "test", "--locked", "--manifest-path", "crates/cli/Cargo.toml",
                        "--target", target, "--test", "rdf_preflight",
                    ],
                    "cwd": ".",
                    "timeout": 900,
                },
            ],
            "log_contract": { "streams": ["stdout", "stderr"], "error_tail_limit": 10 },
            "artifact_contract": Value::Null,
        }));
    }

    // 5. release-checks / codex-native (3 rows, 10 checkpoints, darwin/arm64)
    for variant in expand_matrix(&rc["jobs"]["codex-native"]["strategy"]["matrix"])? {
        let version = variant["codex"].as_str().unwrap_or("");
        let is_marketplace = version == "0.179.0";
        let mut checkpoints = vec![
            json!({
                "check_id": format!("codex-upgrade-{version}"),
                "version": "1",
                "argv": [
                    "python3", "-B", "qa/test_assignment_upgrade.py", "--require-no-skips",
                    "NativeAssignmentUpgrade.test_clean_current_native_install",
                    "NativeAssignmentUpgrade.test_install_during_live_assignment_on_0_15",
                    "NativeAssignmentUpgrade.test_install_during_live_assignment_on_v1_38",
                ],
                "cwd": ".",
                "timeout": 600,
            }),
            json!({
                "check_id": format!("codex-launch-{version}"),
                "version": "1",
                "argv": ["python3", "-B", "qa/codex_release_launch_native.py"],
                "cwd": ".",
                "timeout": 600,
            }),
            json!({
                "check_id": format!("codex-registry-{version}"),
                "version": "1",
                "argv": ["python3", "-B", "qa/codex_release_registry_native.py"],
                "cwd": ".",
                "timeout": 600,
            }),
        ];
        if is_marketplace {
            checkpoints.push(json!({
                "check_id": format!("codex-hook-marketplace-{version}"),
                "version": "1",
                "argv": ["python3", "-B", "qa/codex_hook_marketplace_native.py"],
                "cwd": ".",
                "timeout": 600,
            }));
        }
        let mut reqs = Map::new();
        reqs.insert(
            format!("codex-upgrade-{version}"),
            json!({
                "env": {
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "TIX_QA_NATIVE_ASSIGNMENT_UPGRADE": "1",
                },
                "requires": ["isolated_env", "pinned_python_3_12_16", format!("codex_{version}")],
            }),
        );
        reqs.insert(
            format!("codex-launch-{version}"),
            json!({
                "env": { "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "qa" },
                "requires": ["isolated_env", "pinned_python_3_12_16", format!("codex_{version}")],
            }),
        );
        reqs.insert(
            format!("codex-registry-{version}"),
            json!({
                "env": { "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "qa" },
                "requires": ["isolated_env", "pinned_python_3_12_16", format!("codex_{version}")],
            }),
        );
        if is_marketplace {
            reqs.insert(
                format!("codex-hook-marketplace-{version}"),
                json!({
                    "env": { "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "qa:<scratch>/terminal" },
                    "requires": [
                        "isolated_env",
                        "pinned_python_3_12_16",
                        format!("codex_{version}"),
                        "pinned_terminal_wheels",
                    ],
                }),
            );
        }
        let mut wheels = Map::new();
        if is_marketplace {
            for (k, v) in MACOS_TERMINAL_WHEELS {
                wheels.insert(k.to_owned(), Value::String(v.to_owned()));
            }
        }
        let mut fetch_refs = vec!["python-build-standalone", "npm-registry"];
        let blocking_reasons = if is_marketplace {
            fetch_refs.push("pypi-wheels");
            vec![
                "macos_native_host_required",
                "pinned_python_and_codex_fetch",
                "pinned_terminal_wheels_fetch",
            ]
        } else {
            vec![
                "macos_native_host_required",
                "pinned_python_and_codex_fetch",
            ]
        };
        add_row(json!({
            "check_id": format!("codex-native/{version}"),
            "gate_family": "codex-native",
            "workflow": "release-checks",
            "workflow_path": ".github/workflows/release-checks.yml",
            "job": "codex-native",
            "job_position": 2,
            "matrix_variant": variant,
            "github_check_name": format!("Release checks / codex-native ({version})"),
            "shadow_check_name": format!("{SHADOW_PREFIX}release-checks / codex-native ({version})"),
            "pool_id": "release-darwin-arm64-native",
            "platform": "darwin/arm64",
            "runner_labels": MAC_ARM_LABELS,
            "image": Value::Null,
            "lock_image": Value::Null,
            "container_options": Value::Null,
            "execution_class": "macos-native-host-only",
            "fetch_depth": 0,
            "rust_cache": Value::Null,
            "permissions_ceiling": perms,
            "fail_fast": false,
            "concurrency": { "group": "release-checks-rerun-<run>-<attempt>", "cancel_attempt_1": false },
            "timeout_minutes": 18,
            "conversion_status": "missing_macos_native",
            "blocking_reasons": blocking_reasons,
            "host_prerequisites": ["apple_silicon_host", "full_git_history", "disposable_terminal"],
            "step_conditions": { "codex_hook_marketplace_native": is_marketplace },
            "pinned_inputs": {
                "python_version": MACOS_PYTHON_VERSION,
                "python_sha256": MACOS_PYTHON_SHA256,
                "codex_version": version,
                "terminal_wheels": Value::Object(wheels),
            },
            "fetch_refs": fetch_refs,
            "checkpoints": checkpoints,
            "checkpoint_requirements": Value::Object(reqs),
            "log_contract": { "streams": ["stdout", "stderr"], "error_tail_limit": 10 },
            "artifact_contract": Value::Null,
        }));
    }

    // 6. workflow-handoffs / handoffs (1 row, 14 checkpoints, linux/amd64)
    add_row(handoffs_row(&perms));

    let mut missing_by_reason: BTreeMap<String, Vec<String>> = MISSING_REASONS_ORDER
        .iter()
        .map(|r| ((*r).to_owned(), Vec::new()))
        .collect();
    let mut deferred_ids = Vec::new();
    let mut mac_ids = Vec::new();
    let mut linux_ids = Vec::new();
    for r in &rows {
        let status = r["conversion_status"].as_str().unwrap();
        let cid = r["check_id"].as_str().unwrap().to_owned();
        missing_by_reason.get_mut(status).unwrap().push(cid.clone());
        if DEFERRED_DRIVER_JOBS.contains(&r["job"].as_str().unwrap_or("")) {
            deferred_ids.push(cid.clone());
        }
        if r["platform"].as_str() == Some("darwin/arm64") {
            mac_ids.push(cid);
        } else {
            linux_ids.push(cid);
        }
    }
    for v in missing_by_reason.values_mut() {
        v.sort();
    }
    let mut wf_names: Vec<String> = wfs.keys().cloned().collect();
    wf_names.sort();

    Ok(json!({
        "schema": "mci-07-checks-v1",
        "workflows": wf_names,
        "composite_actions": [EXPECTED_ACTION_FILE],
        "source_digests": sources["digests"],
        "reusable_calls": reusable_calls,
        "rows": rows,
        "pools": pools,
        "converted_linux_check_ids": [],
        "deferred_driver_check_ids": deferred_ids,
        "macos_native_check_ids": mac_ids,
        "linux_check_ids": linux_ids,
        "missing_by_reason": missing_by_reason,
    }))
}

fn scan_ontology_blob_paths(text: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(idx) = rest.find(ONTOLOGY_BLOB_PREFIX) {
        let after = &rest[idx + ONTOLOGY_BLOB_PREFIX.len()..];
        let end = after
            .find(|c: char| c == '>' || c == '#' || c.is_whitespace())
            .unwrap_or(after.len());
        if end > 0 {
            out.insert(after[..end].to_owned());
        }
        rest = &after[end..];
    }
}

fn collect_ttl_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("ttl") {
                out.push(p);
            }
        }
    }
}

fn ontology_evidence_paths(root: &Path) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    let ont_root = root.join("docs/ontology");
    let mut files = Vec::new();
    collect_ttl_files(&ont_root, &mut files);
    collect_ttl_files(&ont_root.join("specification"), &mut files);
    collect_ttl_files(&ont_root.join("history"), &mut files);
    for f in files {
        if let Ok(text) = fs::read_to_string(&f) {
            scan_ontology_blob_paths(&text, &mut paths);
        }
    }
    paths
}

fn plugin_linked_rust_paths(root: &Path) -> BTreeSet<String> {
    let mut linked = BTreeSet::new();
    let ont_root = root.join("docs/ontology");
    let mut files = Vec::new();
    let spec_root = ont_root.join("specification.ttl");
    if spec_root.is_file() {
        files.push(spec_root);
    }
    collect_ttl_files(&ont_root.join("specification"), &mut files);
    for f in files {
        let Ok(text) = fs::read_to_string(&f) else {
            continue;
        };
        let mut block = String::new();
        for line in text.lines().chain(std::iter::once("")) {
            if line.trim().is_empty() {
                if let Some((_, after_impl)) = block.split_once("tx:implementedBy") {
                    let impl_part = after_impl.split("tx:verifiedBy").next().unwrap_or("");
                    let mut paths = BTreeSet::new();
                    scan_ontology_blob_paths(impl_part, &mut paths);
                    let is_plugin_linked = paths.iter().any(|p| {
                        p.starts_with("plugins/")
                            || p.starts_with("crates/plugin-sdk/")
                            || p.starts_with("schemas/plugin-manifest/")
                            || p == "integrations/agent-turn/hooks/hooks.json"
                            || p == "integrations/agent-turn/hooks.json"
                    });
                    if is_plugin_linked {
                        for p in paths {
                            if p.starts_with("crates/")
                                && p.ends_with(".rs")
                                && !p.ends_with("/src/main.rs")
                            {
                                linked.insert(p);
                            }
                        }
                    }
                }
                block.clear();
            } else {
                block.push_str(line);
                block.push('\n');
            }
        }
    }
    linked
}

fn plugin_entrypoint_crate_dirs(root: &Path) -> BTreeSet<String> {
    let mut crates_by_pkg: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(root.join("crates")) {
        for entry in rd.flatten() {
            let dir = entry.path();
            let cargo = dir.join("Cargo.toml");
            if !cargo.is_file() {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&cargo) else {
                continue;
            };
            let mut in_pkg = false;
            for line in raw.lines() {
                let t = line.trim();
                if t.starts_with('[') {
                    in_pkg = t == "[package]";
                    continue;
                }
                if in_pkg
                    && let Some(rest) = t.strip_prefix("name")
                    && let Some(val) = rest.trim_start().strip_prefix('=')
                    && let Some(name) = val
                        .trim()
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                    && let Some(dir_name) = dir.file_name().and_then(|n| n.to_str())
                {
                    crates_by_pkg.insert(name.to_owned(), dir_name.to_owned());
                    break;
                }
            }
        }
    }
    let mut dirs = BTreeSet::new();
    if let Ok(rd1) = fs::read_dir(root.join("plugins")) {
        for e1 in rd1.flatten() {
            if let Ok(rd2) = fs::read_dir(e1.path()) {
                for e2 in rd2.flatten() {
                    let manifest = e2.path().join("plugin.toml");
                    let Ok(raw) = fs::read_to_string(&manifest) else {
                        continue;
                    };
                    for line in raw.lines() {
                        let t = line.trim();
                        if let Some(rest) = t.strip_prefix("crate")
                            && let Some(val) = rest.trim_start().strip_prefix('=')
                            && let Some(pkg) = val
                                .trim()
                                .strip_prefix('"')
                                .and_then(|s| s.strip_suffix('"'))
                            && let Some(dir_name) = crates_by_pkg.get(pkg)
                        {
                            dirs.insert(dir_name.clone());
                        }
                    }
                }
            }
        }
    }
    dirs
}

fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Select targeted PR checks matching `.github/scripts/pr_smoke.py::select`.
pub fn pr_smoke_select(root: &Path, paths: &[&str]) -> CiResult<Value> {
    let mut crates = BTreeSet::new();
    let plugin_crate_dirs = plugin_entrypoint_crate_dirs(root);
    let evidence_paths = ontology_evidence_paths(root);
    let plugin_linked_rust = plugin_linked_rust_paths(root);

    for &path in paths {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let last = parts.last().copied().unwrap_or("");
        if ROOT_RUST.contains(&path)
            || path.starts_with("src/")
            || path.starts_with(".cargo/")
            || (path.starts_with("tests/") && path.ends_with(".rs"))
        {
            crates.insert("Cargo.toml".to_owned());
        } else if path.starts_with("migrations/") && path.ends_with(".sql") {
            if last == "0001_initial.sql" {
                crates.insert("Cargo.toml".to_owned());
            } else {
                crates.insert("crates/domain/Cargo.toml".to_owned());
            }
        } else if path.starts_with("qa/") && (path.ends_with(".rs") || CRATE_INPUTS.contains(&last))
        {
            if parts.len() >= 3 && root.join("qa").join(parts[1]).join("Cargo.toml").is_file() {
                if !is_safe_segment(parts[1]) {
                    return Err(CiOpsError::new(
                        "invalid_input",
                        format!("invalid QA package directory {:?}", parts[1]),
                    ));
                }
                crates.insert(format!("qa/{}/Cargo.toml", parts[1]));
            } else {
                crates.insert("qa/Cargo.toml".to_owned());
            }
        } else if parts.len() >= 3
            && parts[0] == "crates"
            && (path.ends_with(".rs")
                || (parts.len() == 3 && CRATE_INPUTS.contains(&last))
                || path.starts_with("crates/workflow/packages/"))
        {
            let krate = parts[1];
            if !is_safe_segment(krate) {
                return Err(CiOpsError::new(
                    "invalid_input",
                    format!("invalid crate directory {:?}", krate),
                ));
            }
            crates.insert(format!("crates/{krate}/Cargo.toml"));
            if PROVIDER_INPUTS.contains(&krate) {
                crates.insert(PROVIDER_SUITE.to_owned());
            }
            if ONTOLOGY_DRIFT_CRATES.contains(&krate)
                || plugin_crate_dirs.contains(krate)
                || krate.starts_with("plugin-")
            {
                crates.insert(ONTOLOGY_DRIFT_SUITE.to_owned());
            }
        }

        let is_ont_drift = path.starts_with("crates/workflow-lean/lean/")
            || path.starts_with("schemas/")
            || path.starts_with("plugins/")
            || path.starts_with("integrations/agent-turn/hooks/")
            || path.starts_with("integrations/agent-turn/scripts/")
            || (path.starts_with("integrations/agent-turn/skills/") && path.ends_with("/SKILL.md"))
            || (path.starts_with("docs/ontology/")
                && (path.ends_with(".ttl") || path == "docs/ontology/code-links.json"))
            || matches!(
                path,
                ".tixology/config.toml" | "integrations/agent-turn/hooks.json"
            )
            || plugin_linked_rust.contains(path)
            || (evidence_paths.contains(path) && !root.join(path).is_file());
        if is_ont_drift {
            crates.insert(ONTOLOGY_DRIFT_SUITE.to_owned());
        }
    }

    let release = paths.iter().any(|p| {
        p.starts_with(".github/")
            || *p == "integrations/agent-turn/skills/devcontainer-setup/assets/Dockerfile"
    });
    let plugin = paths
        .iter()
        .any(|p| p.starts_with("integrations/agent-turn/") || PLUGIN_TESTS.contains(p));
    let rust = crates
        .into_iter()
        .filter(|m| root.join(m).is_file())
        .collect::<Vec<_>>()
        .join(" ");

    Ok(json!({
        "rust": rust,
        "release": if release { "true" } else { "false" },
        "plugin": if plugin { "true" } else { "false" },
    }))
}

/// Build the targeted PR smoke `cargo` command matching `.github/scripts/pr_smoke.py::rust_command`.
pub fn pr_smoke_rust_command(manifest: &str) -> Vec<String> {
    let mut args = vec![
        "cargo".to_owned(),
        "check".to_owned(),
        "--locked".to_owned(),
        "--manifest-path".to_owned(),
        manifest.to_owned(),
    ];
    if manifest == "qa/r2-archive/Cargo.toml" {
        return vec![
            "cargo".to_owned(),
            "test".to_owned(),
            "--locked".to_owned(),
            "--manifest-path".to_owned(),
            manifest.to_owned(),
            "--all-targets".to_owned(),
        ];
    }
    if manifest == PROVIDER_SUITE {
        args.push("--all-targets".to_owned());
        args.push("--all-features".to_owned());
        return args;
    }
    if manifest == "crates/worker/Cargo.toml" {
        args.push("--target".to_owned());
        args.push("wasm32-unknown-unknown".to_owned());
        return args;
    }
    if manifest == "Cargo.toml" {
        args.push("--all-targets".to_owned());
        args.push("--features".to_owned());
        args.push("rdf".to_owned());
        return args;
    }
    if matches!(
        manifest,
        "crates/workflow/Cargo.toml" | "crates/cli/Cargo.toml"
    ) {
        args.push("--all-targets".to_owned());
        args.push("--features".to_owned());
        args.push("workflow-role-preview".to_owned());
        return args;
    }
    args.push("--all-targets".to_owned());
    args
}

fn check_upstream(event: &Value) -> CiResult<Option<String>> {
    let Some(raw) = event.get("upstream_dependencies") else {
        return Ok(None);
    };
    let deps = raw.as_object().ok_or_else(|| {
        CiOpsError::new(
            "invalid_input",
            "upstream_dependencies must be a JSON object",
        )
    })?;
    let sorted: BTreeMap<&str, &Value> = deps.iter().map(|(k, v)| (k.as_str(), v)).collect();
    for (name, val) in sorted {
        let state = val.as_str().ok_or_else(|| {
            CiOpsError::new(
                "invalid_input",
                format!("upstream dependency {name} state must be a string"),
            )
        })?;
        if state != "passed" {
            return Ok(Some(format!("upstream {name} {state}")));
        }
    }
    Ok(None)
}

fn require_event_str<'a>(event: &'a Value, field: &str) -> CiResult<&'a str> {
    event
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CiOpsError::new(
                "invalid_input",
                format!("event missing or invalid string field {field}"),
            )
        })
}

fn require_event_i64(event: &Value, field: &str) -> CiResult<i64> {
    event.get(field).and_then(Value::as_i64).ok_or_else(|| {
        CiOpsError::new(
            "invalid_input",
            format!("event missing or invalid integer field {field}"),
        )
    })
}

fn concurrency_for(event: &Value) -> CiResult<(String, bool)> {
    let ev = require_event_str(event, "event_name")?;
    let attempt = require_event_i64(event, "run_attempt")?;
    if ev == "pull_request" && attempt == 1 {
        let pr = require_event_i64(event, "pr_number")?;
        Ok((format!("phase-trial-{pr}"), true))
    } else {
        let run_id = require_event_i64(event, "run_id")?;
        Ok((format!("phase-suite-{run_id}-{attempt}"), false))
    }
}

pub fn evaluate_admission(system: &str, root: &Path, event: &Value) -> CiResult<Value> {
    if !matches!(system, "github" | "tix") {
        return Err(CiOpsError::new(
            "invalid_input",
            format!("unknown CI system: {system}"),
        ));
    }
    let catalog = build_catalog(root)?;
    let sources = load_sources(root)?;
    let ev = require_event_str(event, "event_name")?;
    let (group, cancel) = concurrency_for(event)?;
    let perms = expected_permissions();
    if let Some(blocked) = check_upstream(event)? {
        return Ok(json!({
            "system": system,
            "event_name": ev,
            "admitted_checks": [],
            "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
            "concurrency_group": group,
            "cancel_in_progress": cancel,
            "fail_fast": false,
            "selected_smoke_checks": Value::Null,
            "permissions_ceiling": perms,
            "blocked_reason": blocked,
        }));
    }
    if ev == "pull_request" {
        let head_repo_id = event.get("head_repo_id").filter(|v| !v.is_null());
        let base_repo_id = event.get("base_repo_id").filter(|v| !v.is_null());
        let (Some(head_repo_id), Some(base_repo_id)) = (head_repo_id, base_repo_id) else {
            return Err(CiOpsError::new(
                "invalid_input",
                "pull_request event missing head_repo_id or base_repo_id",
            ));
        };
        let patterns: Vec<&str> =
            sources["workflows"]["phase-checks"]["on"]["pull_request"]["paths"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
        let changed: Vec<&str> = match event.get("changed_paths") {
            None => Vec::new(),
            Some(v) => {
                let arr = v.as_array().ok_or_else(|| {
                    CiOpsError::new("invalid_input", "changed_paths must be an array of strings")
                })?;
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        CiOpsError::new("invalid_input", "changed_paths entries must be strings")
                    })?;
                    out.push(s);
                }
                out
            }
        };
        let path_match = changed
            .iter()
            .any(|p| patterns.iter().any(|pat| match_pr_path(pat, p)));
        let same_repo = head_repo_id == base_repo_id;
        if path_match && same_repo {
            let selected = pr_smoke_select(root, &changed)?;
            let mut out = json!({
                "system": system,
                "event_name": "pull_request",
                "admitted_checks": ["smoke"],
                "skipped_jobs": ["release-checks", "workflow-handoffs", "quality"],
                "concurrency_group": group,
                "cancel_in_progress": cancel,
                "fail_fast": false,
                "selected_smoke_checks": selected,
                "permissions_ceiling": perms,
                "blocked_reason": Value::Null,
            });
            if system == "tix" {
                let rust_cmds: Vec<Vec<String>> = out["selected_smoke_checks"]["rust"]
                    .as_str()
                    .unwrap_or("")
                    .split_whitespace()
                    .map(pr_smoke_rust_command)
                    .collect();
                out["selected_rust_commands"] = json!(rust_cmds);
            }
            return Ok(out);
        }
        return Ok(json!({
            "system": system,
            "event_name": "pull_request",
            "admitted_checks": [],
            "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
            "concurrency_group": group,
            "cancel_in_progress": cancel,
            "fail_fast": false,
            "selected_smoke_checks": Value::Null,
            "permissions_ceiling": perms,
            "blocked_reason": Value::Null,
        }));
    } else if ev == "push" && require_event_str(event, "ref")? == "refs/heads/main" {
        let main_ids: Vec<&str> = catalog["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["check_id"].as_str())
            .filter(|id| *id != "smoke")
            .collect();
        return Ok(json!({
            "system": system,
            "event_name": "push",
            "admitted_checks": main_ids,
            "skipped_jobs": ["smoke"],
            "concurrency_group": group,
            "cancel_in_progress": false,
            "fail_fast": false,
            "selected_smoke_checks": Value::Null,
            "permissions_ceiling": perms,
            "blocked_reason": Value::Null,
        }));
    }
    Ok(json!({
        "system": system,
        "event_name": ev,
        "admitted_checks": [],
        "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
        "concurrency_group": group,
        "cancel_in_progress": false,
        "fail_fast": false,
        "selected_smoke_checks": Value::Null,
        "permissions_ceiling": perms,
        "blocked_reason": Value::Null,
    }))
}

pub fn compare_outcomes(
    github_eval: &Value,
    tix_eval: &Value,
    row_results: &BTreeMap<String, String>,
) -> CiResult<Value> {
    let mut mismatches = Vec::new();
    for field in [
        "admitted_checks",
        "skipped_jobs",
        "concurrency_group",
        "cancel_in_progress",
        "fail_fast",
        "selected_smoke_checks",
        "permissions_ceiling",
        "blocked_reason",
    ] {
        if github_eval.get(field) != tix_eval.get(field) {
            mismatches.push(format!(
                "{field}: {:?} != {:?}",
                github_eval.get(field),
                tix_eval.get(field)
            ));
        }
    }
    if !mismatches.is_empty() {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "matched-revision parity mismatch: {}",
                mismatches.join("; ")
            ),
        ));
    }
    if !github_eval["blocked_reason"].is_null() {
        return Ok(json!({
            "verdict": "blocked",
            "blocked_reason": github_eval["blocked_reason"],
            "failed_checks": [],
            "cancelled_siblings": [],
            "mismatches": [],
        }));
    }
    let admitted: Vec<&str> = github_eval["admitted_checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if admitted.is_empty() {
        return Ok(json!({
            "verdict": "skipped",
            "failed_checks": [],
            "cancelled_siblings": [],
            "mismatches": [],
        }));
    }
    for cid in &admitted {
        if !row_results.contains_key(*cid) {
            return Err(CiOpsError::new(
                "refused",
                format!("missing row result for {cid}"),
            ));
        }
    }
    let failed: Vec<&str> = admitted
        .iter()
        .copied()
        .filter(|id| row_results[*id] == "failed")
        .collect();
    let cancelled: Vec<&str> = admitted
        .iter()
        .copied()
        .filter(|id| row_results[*id] == "cancelled")
        .collect();
    let verdict = if !failed.is_empty() {
        "failed"
    } else if !cancelled.is_empty() {
        "cancelled"
    } else if admitted.iter().all(|id| row_results[*id] == "passed") {
        "passed"
    } else {
        return Err(CiOpsError::new(
            "refused",
            "unresolved non-terminal check state in row_results",
        ));
    };
    Ok(json!({
        "verdict": verdict,
        "failed_checks": failed,
        "cancelled_siblings": cancelled,
        "mismatches": [],
    }))
}

/// Verify Actions `suite.log`/`result.md`/artifact parity against a complete Tix archive.
#[allow(clippy::too_many_arguments)]
pub fn compare_logs_and_artifacts(
    suite: &str,
    revision: &str,
    attempt: i64,
    outcome: &str,
    github_log: &[u8],
    github_result_md: &[u8],
    artifact_name: &str,
    retention_days: i64,
    artifact_suite_log: &[u8],
    artifact_result_md: &[u8],
    tix_archive_complete: bool,
    tix_archive_sha256: &str,
    tix_archive_bytes: &[u8],
    error_tail: Option<&[String]>,
) -> CiResult<Value> {
    let expected_name = format!("phase-{suite}-{attempt}");
    if artifact_name != expected_name || retention_days != 30 {
        return Err(CiOpsError::new(
            "refused",
            "artifact name or retention mismatch",
        ));
    }
    if artifact_suite_log != github_log || artifact_result_md != github_result_md {
        return Err(CiOpsError::new("refused", "artifact bytes mismatch"));
    }
    let header = format!("### {suite} at `{revision}` — {outcome}");
    let md_text = std::str::from_utf8(github_result_md)
        .map_err(|_| CiOpsError::new("refused", "result.md not UTF-8"))?;
    if !md_text.starts_with(&header) {
        return Err(CiOpsError::new("refused", "result.md header mismatch"));
    }
    let log_text = String::from_utf8_lossy(github_log);
    let measurements: Vec<String> = log_text
        .lines()
        .filter(|l| {
            (l.starts_with("native signed ") || l.starts_with("worker signed "))
                && l.contains(" p95=")
        })
        .map(str::to_owned)
        .collect();
    for line in &measurements {
        if !md_text.contains(&format!("    {line}")) {
            return Err(CiOpsError::new(
                "refused",
                "measurement line missing from result.md",
            ));
        }
    }
    if !tix_archive_complete {
        return Err(CiOpsError::new("refused", "Tix archive is incomplete"));
    }
    let expected_digest = sha256_hex(github_log);
    if tix_archive_sha256 != expected_digest || tix_archive_bytes != github_log {
        return Err(CiOpsError::new(
            "refused",
            "Tix archive digest/bytes mismatch",
        ));
    }
    if outcome == "failure" {
        let tail = error_tail.ok_or_else(|| CiOpsError::new("refused", "missing error_tail"))?;
        for t in tail {
            if !log_text.contains(t.as_str()) {
                return Err(CiOpsError::new(
                    "refused",
                    "error_tail line absent from suite.log",
                ));
            }
        }
    }
    Ok(json!({
        "matched": true,
        "artifact": expected_name,
        "sha256": expected_digest,
        "measurements": measurements,
    }))
}

/// Validate rendered lockfile check `argv` entries disallow `python -c` and unexpanded vars.
pub fn check_rendered_argv(row_key: &str, lock_doc: &Value) -> CiResult<()> {
    let rendered = lock_doc["plan"]["checks"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            CiOpsError::new(
                "refused",
                format!("rendered profile {row_key} has no checks"),
            )
        })?;
    for check in rendered {
        let cid = check["check_id"].as_str().unwrap_or("");
        let argv = check["argv"].as_array().ok_or_else(|| {
            CiOpsError::new(
                "refused",
                format!("rendered check {row_key}/{cid} missing argv"),
            )
        })?;
        let is_py_c = argv.len() >= 2
            && argv[0].as_str().is_some_and(|p| {
                Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("python"))
            })
            && argv[1..].iter().any(|a| a.as_str() == Some("-c"));
        if is_py_c {
            return Err(CiOpsError::new(
                "refused",
                format!("rendered check {row_key}/{cid} uses disallowed python -c wrapper"),
            ));
        }
        for arg in argv {
            let s = arg.as_str().unwrap_or("");
            if has_unexpanded_var(s) {
                return Err(CiOpsError::new(
                    "refused",
                    format!(
                        "rendered check {row_key}/{cid} contains unexpanded variable or command substitution: {s}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Keep all 19 MCI-07 rows honestly in `missing` with blocking reasons (zero unrunnable locks).
pub fn build_convert_policy(root: &Path, preview: &Value) -> CiResult<Value> {
    let catalog = build_catalog(root)?;
    let files = preview["files"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing files"))?;
    let mut digest_to_file: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, entry) in files.iter().enumerate() {
        if let Some(s) = entry.get("sha256").and_then(Value::as_str) {
            digest_to_file.insert(s, idx);
        }
    }
    let mut path_to_file: BTreeMap<&str, usize> = BTreeMap::new();
    for rel in EXPECTED_WORKFLOW_FILES {
        let file_sha = catalog["source_digests"][rel].as_str().unwrap_or("");
        let idx = digest_to_file.get(file_sha).copied().ok_or_else(|| {
            CiOpsError::new("refused", format!("workflow missing from preview: {rel}"))
        })?;
        path_to_file.insert(rel, idx);
    }

    let jobs = preview["jobs"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing jobs"))?;
    let preview_rows = preview["rows"]
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing rows"))?;

    let mut missing_by_reason: BTreeMap<String, Vec<String>> = MISSING_REASONS_ORDER
        .iter()
        .map(|r| ((*r).to_owned(), Vec::new()))
        .collect();
    for row in catalog["rows"].as_array().unwrap() {
        let wf_path = row["workflow_path"].as_str().unwrap_or("");
        let job_pos = row["job_position"].as_u64().unwrap_or(0);
        let file_idx = path_to_file[wf_path] as u64;
        let matches: Vec<&Value> = jobs
            .iter()
            .filter(|j| {
                j["file"].as_u64() == Some(file_idx) && j["position"].as_u64() == Some(job_pos)
            })
            .collect();
        require(
            matches.len() == 1,
            format!("ambiguous job match for {}", row["check_id"]),
        )?;
        let expected_variant_digest = canonical_json_sha256(&row["matrix_variant"])?;
        let row_matches: Vec<&str> = matches[0]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .filter(|rk| {
                preview_rows.get(*rk).and_then(Value::as_str)
                    == Some(expected_variant_digest.as_str())
            })
            .collect();
        require(
            row_matches.len() == 1,
            format!("ambiguous matrix row match for {}", row["check_id"]),
        )?;
        let status = row["conversion_status"].as_str().unwrap_or("");
        require(
            missing_by_reason.contains_key(status),
            format!(
                "unexpected conversion_status for {}: {status}",
                row["check_id"]
            ),
        )?;
        require(
            row["blocking_reasons"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            format!("missing blocking_reasons for {}", row["check_id"]),
        )?;
        missing_by_reason
            .get_mut(status)
            .unwrap()
            .push(row_matches[0].to_owned());
    }
    for v in missing_by_reason.values_mut() {
        v.sort();
    }

    Ok(json!({
        "policy": { "source": preview["source"], "profiles": {} },
        "rendered_mci07_rows": [],
        "missing_by_reason": missing_by_reason,
        "macos_native_rows": missing_by_reason["missing_macos_native"],
        "deferred_driver_rows": missing_by_reason["missing_driver"],
        "prebuilt_image_rows": missing_by_reason["missing_prebuilt_image"],
        "container_options_and_history_rows": missing_by_reason["missing_container_options_and_history"],
        "workspace_input_snapshot_rows": missing_by_reason["missing_workspace_input_snapshot"],
    }))
}

/// Run native `crate::convert` verification confirming all 19 MCI-07 rows
/// remain honestly missing with zero unrunnable locks.
pub fn verify_conversion_with_validator<F>(root: &Path, mut validate_turtle: F) -> CiResult<Value>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let tmp = tempfile::Builder::new()
        .prefix("tix-mci07-convert-")
        .tempdir()?;
    let preview = convert::convert_workflows_with_validator(
        root,
        &ConvertOptions::default(),
        &mut validate_turtle,
    )?;
    let built = build_convert_policy(root, &preview)?;
    let policy_path = tmp.path().join("policy.json");
    let out_dir = tmp.path().join("candidate");
    fs::write(&policy_path, serde_json::to_vec(&built["policy"])?)?;

    let plan = convert::convert_workflows_with_validator(
        root,
        &ConvertOptions {
            policy: Some(&policy_path),
            out: Some(&out_dir),
            ..Default::default()
        },
        &mut validate_turtle,
    )?;
    let digest = plan["digest"].as_str().unwrap_or("").to_owned();
    let _ = convert::convert_workflows_with_validator(
        root,
        &ConvertOptions {
            policy: Some(&policy_path),
            out: Some(&out_dir),
            verify: Some(&digest),
            ..Default::default()
        },
        &mut validate_turtle,
    )?;

    let bad_digest = "0".repeat(64);
    let tamper_rejected = convert::convert_workflows_with_validator(
        root,
        &ConvertOptions {
            policy: Some(&policy_path),
            out: Some(&out_dir),
            verify: Some(&bad_digest),
            ..Default::default()
        },
        &mut validate_turtle,
    )
    .is_err();

    require(
        built["policy"]["profiles"]
            .as_object()
            .is_some_and(Map::is_empty)
            && built["rendered_mci07_rows"]
                .as_array()
                .is_some_and(Vec::is_empty),
        "expected 0 rendered MCI-07 rows",
    )?;
    let missing_by_reason = built["missing_by_reason"].as_object().unwrap();
    let mut all_mci07_missing = BTreeSet::new();
    for (reason, expected_count) in EXPECTED_MISSING_COUNTS {
        let rows_for_reason = missing_by_reason[reason].as_array().unwrap();
        require(
            rows_for_reason.len() == expected_count,
            format!(
                "expected {expected_count} rows for {reason}, got {}",
                rows_for_reason.len()
            ),
        )?;
        for rk in rows_for_reason {
            let s = rk.as_str().unwrap_or("");
            require(
                all_mci07_missing.insert(s),
                format!("duplicate row classification in {reason}"),
            )?;
        }
    }
    require(
        all_mci07_missing.len() == 19,
        format!(
            "expected 19 missing MCI-07 rows, got {}",
            all_mci07_missing.len()
        ),
    )?;
    let missing_set: BTreeSet<&str> = plan["missing"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    require(
        all_mci07_missing.is_subset(&missing_set),
        "not all 19 MCI-07 rows appear in convert missing list",
    )?;
    require(
        out_dir.join("workflow.ttl").is_file() && out_dir.join("map.json").is_file(),
        "conversion bundle incomplete",
    )?;

    Ok(json!({
        "active": plan["active"],
        "source": plan["source"],
        "digest": digest,
        "waves_valid": !plan["waves"].as_array().unwrap().is_empty(),
        "rendered_mci07_rows": built["rendered_mci07_rows"],
        "missing_by_reason": built["missing_by_reason"],
        "macos_native_rows": built["macos_native_rows"],
        "deferred_driver_rows": built["deferred_driver_rows"],
        "prebuilt_image_rows": built["prebuilt_image_rows"],
        "container_options_and_history_rows": built["container_options_and_history_rows"],
        "workspace_input_snapshot_rows": built["workspace_input_snapshot_rows"],
        "missing": plan["missing"],
        "verified": true,
        "tamper_rejected": tamper_rejected,
    }))
}

/// Run native conversion verification using `convert`'s built-in Turtle header validator.
pub fn verify_conversion(root: &Path) -> CiResult<Value> {
    verify_conversion_with_validator(root, |ttl| {
        if !ttl.starts_with("@prefix w: <https://tixology.dev/workflow/v1#> .")
            || !ttl.contains("a w:Workflow")
        {
            return Err("invalid generated workflow Turtle".to_owned());
        }
        Ok(())
    })
}
