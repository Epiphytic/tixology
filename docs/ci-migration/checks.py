"""MCI-07 workflow catalog, actions-to-tix conversion policy, and parity checks."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
SCRIPTS_DIR = REPO_ROOT / ".github/scripts"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from inventory import expand  # noqa: E402
from pr_smoke import rust_command, select  # noqa: E402

SHADOW_PREFIX = "Tix shadow / "

IMAGE_AMD64 = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8"
IMAGE_ARM64 = "ghcr.io/epiphytic/tixology-ci@sha256:c9b2a8f2074224c8808e58552d40485631021f225555e9a773bb7f0f5874158f"
IMAGE_UBUNTU_2204_WORKFLOW = "ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb"
IMAGE_UBUNTU_2204_LOCK = "docker.io/library/ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb"

BEL_LABELS = ["self-hosted", "Linux", "X64", "bel-ci"]
LINUX_ARM_LABELS = ["self-hosted", "Linux", "ARM64", "laptop-ci"]
MAC_ARM_LABELS = ["self-hosted", "macOS", "ARM64", "laptop-ci"]

EXPECTED_PERMISSIONS = {"contents": "read", "packages": "read"}
EXPECTED_WORKFLOW_FILES = (
    ".github/workflows/phase-checks.yml",
    ".github/workflows/release-checks.yml",
    ".github/workflows/workflow-handoffs.yml",
)
EXPECTED_ACTION_FILE = ".github/actions/rust-cache/action.yml"
EXPECTED_SOURCE_DIGESTS = {
    ".github/workflows/phase-checks.yml": "c7746804a9ffa25e3128a94acc58f21841c4ab54feedbf6f6edaee17b66dc14d",
    ".github/workflows/release-checks.yml": "9c4f8121898cec92a6b49a618ea947f2cfb6c1465408b7b4acbe28a20523c38a",
    ".github/workflows/workflow-handoffs.yml": "f2929db6478407f785242c14b363831539699dfa634203d4e1846951ff1d5a09",
    ".github/actions/rust-cache/action.yml": "87a34fd25c8557f68d7fce257dd0abcfcefe20bf9a8dad49c122d606ad63e3d4",
}
EXPECTED_JOBS = {
    "phase-checks": ["release-checks", "workflow-handoffs", "smoke", "quality"],
    "release-checks": ["install", "rdf-preflight", "codex-native"],
    "workflow-handoffs": ["handoffs"],
}
EXPECTED_QUALITY_SUITES = {
    "conformance-worker",
    "unit-tests",
    "conformance-native",
    "preview-native",
    "lint",
    "preview-worker",
    "parity",
    "lean",
    "profile",
}
DEFERRED_DRIVER_JOBS = ("smoke", "install", "handoffs")
MISSING_REASONS_ORDER = (
    "missing_macos_native",
    "missing_driver",
    "missing_prebuilt_image",
    "missing_container_options_and_history",
    "missing_workspace_input_snapshot",
)
EXPECTED_MISSING_COUNTS = {
    "missing_macos_native": 5,
    "missing_driver": 3,
    "missing_prebuilt_image": 2,
    "missing_container_options_and_history": 1,
    "missing_workspace_input_snapshot": 8,
}
UNEXPANDED_VAR_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]*\}|\()")
SMOKE_JOB_ENV = {
    "CARGO_BUILD_JOBS": "2",
    "PYTHONDONTWRITEBYTECODE": "1",
}
HANDOFFS_JOB_ENV = {
    "CARGO_TARGET_DIR": "<RUNNER_TEMP>/handoff-target",
    "RUNNER_TEMP": "<RUNNER_TEMP>",
}
EXPECTED_RDF_TARGETS = {
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
}
EXPECTED_CODEX_VERSIONS = ("0.177.4", "0.178.0", "0.179.0")
UNIT_TESTS_TMPFS = "--tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777"

CI_TOOLS_BASE = {
    "cargo": "1.100.1",
    "rustc": "1.100.1",
    "worker-build": "0.9.0",
    "sccache": "0.21.0",
    "gh": "2.106.0",
    "make": "4.3",
    "python3": "3.12.3",
    "git": "2.43.0",
}
CI_TOOLS_AMD64 = dict(CI_TOOLS_BASE, lean="4.36.0")
UBUNTU_2204_TOOLS = {
    "cargo": "1.100.1",
    "rustc": "1.100.1",
    "rustup": "1.28.1",
    "git": "2.34.1",
}

MACOS_PYTHON_VERSION = "3.12.16"
MACOS_PYTHON_SHA256 = "608715a9847420a9928bdf8d2fb8138b85fdd688880a5f957c25513160597255"
MACOS_TERMINAL_WHEELS = {
    "ptyprocess==0.7.0": "4b41f3967fce3af57cc7e94b888626c18bf37a083e3651ca8feeb66d492fef35",
    "pyte==0.8.2": "85db42a35798a5aafa96ac4d8da78b090b2c933248819157fc0e6f78876a0135",
    "wcwidth==0.2.13": "3da69048e4540d84af32131829ff948f1e022c1c6bdb8d6102117aac784f6859",
}

RUST_CACHE_KEY_DIMENSIONS = ["event_name", "ref", "arch", "image", "suite", "cargo_locks"]
MAIN_PUSH_IF = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
INTERNAL_PR_IF = (
    "github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id"
)
MEASUREMENT_RE = re.compile(rb"^(?:native|worker) signed .* p95=.*$", re.MULTILINE)


def _encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _sha256(data):
    return sha256(data).hexdigest()


def _load_yaml(path):
    raw = path.read_bytes()
    doc = yaml.load(raw.decode("utf-8"), Loader=yaml.BaseLoader)
    if not isinstance(doc, dict):
        raise ValueError(f"invalid YAML document: {path}")
    return doc, _sha256(raw)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _match_pr_path(pattern, path):
    regex = (
        re.escape(pattern)
        .replace(r"\*\*/", "(?:.*/)?")
        .replace(r"\*\*", ".*")
        .replace(r"\*", "[^/]*")
    )
    return re.fullmatch(regex, path) is not None


def _rust_cache_spec(image):
    return {
        "action": EXPECTED_ACTION_FILE,
        "image": image,
        "sccache_cache_size": "256M",
        "paths": ["/opt/cargo/registry", "/opt/cargo/git", "/opt/ci-cache/sccache"],
        "key_dimensions": list(RUST_CACHE_KEY_DIMENSIONS),
    }


def load_sources(root):
    """Load and validate the three MCI-07 workflows and rust-cache action."""
    root = Path(root)
    workflows = {}
    digests = {}
    for rel in EXPECTED_WORKFLOW_FILES:
        stem = Path(rel).stem
        doc, sha = _load_yaml(root / rel)
        _require(
            sha == EXPECTED_SOURCE_DIGESTS[rel],
            f"source digest drift in {rel}: {sha} != {EXPECTED_SOURCE_DIGESTS[rel]}",
        )
        workflows[stem] = doc
        digests[rel] = sha
        _require(
            doc.get("permissions") == EXPECTED_PERMISSIONS,
            f"permission drift in {rel}: {doc.get('permissions')}",
        )
        _require(
            list(doc.get("jobs", {})) == EXPECTED_JOBS[stem],
            f"job drift in {stem}: {list(doc.get('jobs', {}))}",
        )
        for job_id, job in doc["jobs"].items():
            _require(
                "permissions" not in job or job["permissions"] == EXPECTED_PERMISSIONS,
                f"job permission escalation in {stem}/{job_id}",
            )

    rust_cache, rc_sha = _load_yaml(root / EXPECTED_ACTION_FILE)
    _require(
        rc_sha == EXPECTED_SOURCE_DIGESTS[EXPECTED_ACTION_FILE],
        f"source digest drift in {EXPECTED_ACTION_FILE}: {rc_sha} != {EXPECTED_SOURCE_DIGESTS[EXPECTED_ACTION_FILE]}",
    )
    digests[EXPECTED_ACTION_FILE] = rc_sha
    _require(
        rust_cache.get("runs", {}).get("using") == "composite",
        "rust-cache must remain a composite action",
    )

    pc = workflows["phase-checks"]
    _require("workflow_call" in pc["on"] and "pull_request" in pc["on"], "phase-checks trigger drift")
    _require(pc["jobs"]["release-checks"]["uses"] == "./.github/workflows/release-checks.yml",
             "release-checks call drift")
    _require(pc["jobs"]["workflow-handoffs"]["uses"] == "./.github/workflows/workflow-handoffs.yml",
             "workflow-handoffs call drift")
    _require(pc["jobs"]["smoke"]["if"] == INTERNAL_PR_IF, "smoke guard drift")
    _require(pc["jobs"]["smoke"]["container"]["image"] == IMAGE_ARM64, "smoke image digest drift")
    _require(pc["jobs"]["smoke"]["runs-on"]["labels"] == LINUX_ARM_LABELS, "smoke runner labels drift")

    quality = pc["jobs"]["quality"]
    _require(quality["if"] == MAIN_PUSH_IF, "quality guard drift")
    _require(quality["strategy"]["fail-fast"] == "false", "quality fail-fast drift")
    q_rows = expand(quality["strategy"]["matrix"])
    _require({r["suite"] for r in q_rows} == EXPECTED_QUALITY_SUITES, "quality matrix suite drift")
    for row in q_rows:
        if row["labels"] == BEL_LABELS:
            _require(row["image"] == IMAGE_AMD64, f"quality amd64 image drift for {row['suite']}")
        elif row["labels"] == LINUX_ARM_LABELS:
            _require(row["image"] == IMAGE_ARM64, f"quality arm64 image drift for {row['suite']}")
        else:
            raise ValueError(f"unexpected quality runner labels: {row['labels']}")
        expected_opts = UNIT_TESTS_TMPFS if row["suite"] == "unit-tests" else None
        _require(row.get("options") == expected_opts, f"quality options drift for {row['suite']}")

    rc = workflows["release-checks"]
    _require(rc["on"] == {"workflow_call": ""}, "release-checks trigger drift")
    _require(rc["jobs"]["install"]["if"] == MAIN_PUSH_IF, "install guard drift")
    _require(rc["jobs"]["install"]["container"]["image"] == IMAGE_AMD64, "install image digest drift")
    _require(rc["jobs"]["install"]["runs-on"]["labels"] == BEL_LABELS, "install runner labels drift")

    rdf = rc["jobs"]["rdf-preflight"]
    _require(rdf["if"] == MAIN_PUSH_IF, "rdf-preflight guard drift")
    _require(rdf["strategy"]["fail-fast"] == "false", "rdf-preflight fail-fast drift")
    rdf_rows = expand(rdf["strategy"]["matrix"])
    _require({r["target"] for r in rdf_rows} == EXPECTED_RDF_TARGETS, "rdf-preflight target drift")
    for row in rdf_rows:
        if row["labels"][1] == "Linux":
            _require(row.get("image") == IMAGE_UBUNTU_2204_WORKFLOW,
                     f"rdf-preflight image drift for {row['target']}")
        else:
            _require(row["labels"] == MAC_ARM_LABELS, f"rdf-preflight labels drift for {row['target']}")

    codex = rc["jobs"]["codex-native"]
    _require(codex["if"] == MAIN_PUSH_IF, "codex-native guard drift")
    _require(codex["strategy"]["fail-fast"] == "false", "codex-native fail-fast drift")
    codex_rows = expand(codex["strategy"]["matrix"])
    _require(tuple(r["codex"] for r in codex_rows) == EXPECTED_CODEX_VERSIONS,
             "codex-native version drift")
    _require(codex["runs-on"]["labels"] == MAC_ARM_LABELS, "codex-native labels drift")

    wh = workflows["workflow-handoffs"]
    _require(wh["on"] == {"workflow_call": ""}, "workflow-handoffs trigger drift")
    _require(wh["jobs"]["handoffs"]["if"] == MAIN_PUSH_IF, "handoffs guard drift")
    _require(wh["jobs"]["handoffs"]["container"]["image"] == IMAGE_AMD64, "handoffs image drift")
    _require(wh["jobs"]["handoffs"]["runs-on"]["labels"] == BEL_LABELS, "handoffs labels drift")

    return {"workflows": workflows, "actions": {"rust-cache": rust_cache}, "digests": digests}


def _gate_family_for_suite(suite):
    if suite == "unit-tests":
        return "unit"
    return suite


def _quality_checkpoints(suite):
    if suite == "lean":
        return [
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
        ]
    return [
        {
            "check_id": f"quality-{suite}",
            "version": "1",
            "argv": ["make", suite],
            "cwd": ".",
            "timeout": 900,
        }
    ]


def build_catalog(root):
    """Build the deterministic MCI-07 catalog covering all 19 executable rows."""
    sources = load_sources(root)
    pc = sources["workflows"]["phase-checks"]
    rc = sources["workflows"]["release-checks"]
    wh = sources["workflows"]["workflow-handoffs"]

    reusable_calls = [
        {
            "id": "phase-checks/release-checks",
            "caller": ".github/workflows/phase-checks.yml",
            "callee": ".github/workflows/release-checks.yml",
            "condition": pc["jobs"]["release-checks"]["if"],
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "callee_jobs": ["install", "rdf-preflight", "codex-native"],
        },
        {
            "id": "phase-checks/workflow-handoffs",
            "caller": ".github/workflows/phase-checks.yml",
            "callee": ".github/workflows/workflow-handoffs.yml",
            "condition": pc["jobs"]["workflow-handoffs"]["if"],
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "callee_jobs": ["handoffs"],
        },
    ]

    rows = []
    pools = {}

    def add_row(row):
        rows.append(row)
        pool = pools.setdefault(
            row["pool_id"],
            {
                "pool_id": row["pool_id"],
                "platform": row["platform"],
                "runner_labels": row["runner_labels"],
                "image": row["image"],
                "container_options": row["container_options"],
                "execution_class": row["execution_class"],
                "check_ids": [],
            },
        )
        pool["check_ids"].append(row["check_id"])

    # 1. phase-checks / smoke (1 row, linux/arm64)
    add_row({
        "check_id": "smoke",
        "gate_family": "pr-smoke",
        "workflow": "phase-checks",
        "workflow_path": ".github/workflows/phase-checks.yml",
        "job": "smoke",
        "job_position": 2,
        "matrix_variant": {},
        "github_check_name": "Phase checks / smoke",
        "shadow_check_name": SHADOW_PREFIX + "phase-checks / smoke",
        "pool_id": "pr-smoke-linux-arm64",
        "platform": "linux/arm64",
        "runner_labels": LINUX_ARM_LABELS,
        "image": IMAGE_ARM64,
        "lock_image": IMAGE_ARM64,
        "container_options": None,
        "execution_class": "linux-container-offline-profile",
        "fetch_depth": 0,
        "rust_cache": _rust_cache_spec(IMAGE_ARM64),
        "permissions_ceiling": EXPECTED_PERMISSIONS,
        "fail_fast": False,
        "concurrency": {"group": "phase-trial-<pr> | phase-suite-<run>-<attempt>", "cancel_attempt_1": True},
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
        "checkpoints": [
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
        ],
        "checkpoint_requirements": {
            "smoke-plan-inventory": {
                "env": {
                    **SMOKE_JOB_ENV,
                    "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": "safe.directory",
                    "GIT_CONFIG_VALUE_0": "<GITHUB_WORKSPACE>",
                    "BASE_SHA": "<BASE_SHA>",
                    "HEAD_SHA": "<HEAD_SHA>",
                    "GITHUB_OUTPUT": "<GITHUB_OUTPUT>",
                },
            },
            "smoke-composable-plan": {"env": dict(SMOKE_JOB_ENV)},
            "smoke-assignment-inventory": {"env": dict(SMOKE_JOB_ENV)},
            "smoke-assignment-telemetry": {"env": dict(SMOKE_JOB_ENV)},
            "smoke-ontology-batch": {"env": dict(SMOKE_JOB_ENV)},
            "smoke-ontology-capacity": {"env": dict(SMOKE_JOB_ENV)},
            "smoke-release-scripts": {
                "condition": "steps.changed.outputs.release == 'true'",
                "env": {**SMOKE_JOB_ENV, "PYTHONPATH": ".github/scripts"},
                "umask": "0002",
            },
            "smoke-ci-fixtures": {"env": dict(SMOKE_JOB_ENV)},
            "smoke-ci-qualification": {"env": dict(SMOKE_JOB_ENV)},
            "smoke-ci-setup": {"env": dict(SMOKE_JOB_ENV)},
            "smoke-plugin-discovery": {
                "condition": "steps.changed.outputs.plugin == 'true'",
                "env": dict(SMOKE_JOB_ENV),
                "umask": "0002",
            },
            "smoke-phased-worker": {
                "condition": "steps.changed.outputs.plugin == 'true'",
                "env": dict(SMOKE_JOB_ENV),
                "umask": "0002",
            },
            "smoke-stop-supervisor": {
                "condition": "steps.changed.outputs.plugin == 'true'",
                "env": dict(SMOKE_JOB_ENV),
                "umask": "0002",
            },
            "smoke-host-lifecycle": {
                "condition": "steps.changed.outputs.plugin == 'true'",
                "env": dict(SMOKE_JOB_ENV),
                "umask": "0002",
            },
            "smoke-other-host-lifecycle": {
                "condition": "steps.changed.outputs.plugin == 'true'",
                "env": dict(SMOKE_JOB_ENV),
                "umask": "0002",
            },
            "smoke-agent-turn": {
                "condition": "steps.changed.outputs.plugin == 'true'",
                "env": dict(SMOKE_JOB_ENV),
                "umask": "0002",
            },
            "smoke-check-rust": {
                "condition": "steps.changed.outputs.rust != ''",
                "env": {
                    **SMOKE_JOB_ENV,
                    "RUST_MANIFESTS": "steps.changed.outputs.rust",
                    "CARGO_TARGET_DIR": "<RUNNER_TEMP>/pr-smoke-target",
                    "RUNNER_TEMP": "<RUNNER_TEMP>",
                },
                "requires_rust_cache": True,
            },
        },
        "log_contract": {"streams": ["stdout", "stderr"], "error_tail_limit": 10},
        "artifact_contract": None,
    })

    # 2. phase-checks / quality (9 rows across 3 Linux pools)
    for variant in expand(pc["jobs"]["quality"]["strategy"]["matrix"]):
        suite = variant["suite"]
        labels = variant["labels"]
        image = variant["image"]
        opts = variant.get("options")
        if suite == "unit-tests":
            pool_id = "quality-unit-tests-linux-arm64-tmpfs"
            platform = "linux/arm64"
            fetch_depth = 0
            prereqs = ["private_home_root", "tmpfs_tmp_rw_exec_nosuid_nodev_1777", "full_git_history"]
            conversion_status = "missing_container_options_and_history"
            blocking_reasons = [
                "tmpfs_tmp_mount_required",
                "private_home_root_required",
                "full_git_history_required",
                "missing_workspace_input_snapshot",
                "missing_vendored_cargo_cache",
            ]
        elif labels == LINUX_ARM_LABELS:
            pool_id = "quality-linux-arm64"
            platform = "linux/arm64"
            fetch_depth = 1
            prereqs = ["git_safe_directory"]
            conversion_status = "missing_workspace_input_snapshot"
            blocking_reasons = [
                "missing_workspace_input_snapshot",
                "missing_vendored_cargo_cache",
            ]
        else:
            pool_id = "phase-linux-amd64"
            platform = "linux/amd64"
            fetch_depth = 1
            prereqs = ["git_safe_directory"]
            if suite == "lean":
                prereqs.append("lean_4_36_0")
            conversion_status = "missing_workspace_input_snapshot"
            blocking_reasons = [
                "missing_workspace_input_snapshot",
                "missing_vendored_cargo_cache",
            ]
        add_row({
            "check_id": f"quality/{suite}",
            "gate_family": _gate_family_for_suite(suite),
            "workflow": "phase-checks",
            "workflow_path": ".github/workflows/phase-checks.yml",
            "job": "quality",
            "job_position": 3,
            "matrix_variant": variant,
            "github_check_name": f"Phase checks / quality ({suite})",
            "shadow_check_name": SHADOW_PREFIX + f"phase-checks / quality ({suite})",
            "pool_id": pool_id,
            "platform": platform,
            "runner_labels": labels,
            "image": image,
            "lock_image": image,
            "container_options": opts,
            "execution_class": "linux-container-offline-profile",
            "fetch_depth": fetch_depth,
            "rust_cache": _rust_cache_spec(image),
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "fail_fast": False,
            "concurrency": {"group": "phase-suite-<run>-<attempt>", "cancel_attempt_1": False},
            "timeout_minutes": 90,
            "conversion_status": conversion_status,
            "blocking_reasons": blocking_reasons,
            "host_prerequisites": prereqs,
            "step_conditions": {"always_report_and_upload": True, "extract_profile_p95": suite == "profile"},
            "fetch_refs": [],
            "checkpoints": _quality_checkpoints(suite),
            "log_contract": {"streams": ["stdout", "stderr"], "error_tail_limit": 10},
            "artifact_contract": {
                "name_template": f"phase-{suite}-<attempt>",
                "retention_days": 30,
                "required_files": ["suite.log", "result.md"],
                "if_no_files_found": "error",
                "upload_on_failure": True,
            },
        })

    # 3. release-checks / install (1 row, linux/amd64)
    add_row({
        "check_id": "install",
        "gate_family": "install",
        "workflow": "release-checks",
        "workflow_path": ".github/workflows/release-checks.yml",
        "job": "install",
        "job_position": 0,
        "matrix_variant": {},
        "github_check_name": "Release checks / install",
        "shadow_check_name": SHADOW_PREFIX + "release-checks / install",
        "pool_id": "phase-linux-amd64",
        "platform": "linux/amd64",
        "runner_labels": BEL_LABELS,
        "image": IMAGE_AMD64,
        "lock_image": IMAGE_AMD64,
        "container_options": None,
        "execution_class": "linux-container-offline-profile",
        "fetch_depth": 0,
        "rust_cache": _rust_cache_spec(IMAGE_AMD64),
        "permissions_ceiling": EXPECTED_PERMISSIONS,
        "fail_fast": False,
        "concurrency": {"group": "release-checks-rerun-<run>-<attempt>", "cancel_attempt_1": False},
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
        "step_conditions": {"signed_apt_fixture": True, "secret_service_double_init": True},
        "fetch_refs": [],
        "checkpoints": [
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
                "argv": [
                    "python3", ".github/scripts/release.py",
                    "--verify-dep-info",
                ],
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
        ],
        "checkpoint_requirements": {
            "install-ci-scripts": {
                "env": {
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": "safe.directory",
                    "GIT_CONFIG_VALUE_0": "<GITHUB_WORKSPACE>",
                },
            },
            "install-cloudflare-tests": {"env": {"PYTHONDONTWRITEBYTECODE": "1"}},
            "install-keychain-fixture": {"env": {"PYTHONDONTWRITEBYTECODE": "1"}},
            "install-phased-worker": {"env": {"PYTHONDONTWRITEBYTECODE": "1"}, "umask": "0002"},
            "install-agent-turn": {"env": {"PYTHONDONTWRITEBYTECODE": "1"}, "umask": "0002"},
            "install-agent-activity": {"env": {"PYTHONDONTWRITEBYTECODE": "1"}, "umask": "0002"},
            "install-command-activity": {"env": {"PYTHONDONTWRITEBYTECODE": "1"}, "umask": "0002"},
            "install-installer-script": {"wrapper": "bash"},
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
                "env": {"TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>"},
                "cwd_note": "<RUNNER_TEMP>",
                "expected_stdout": "tix 9.8.7",
            },
            "install-cli-tixology-version": {
                "env": {"TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>"},
                "cwd_note": "<RUNNER_TEMP>",
                "expected_stdout": "tixology 9.8.7",
            },
            "install-cli-init-help": {
                "env": {"TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>"},
                "cwd_note": "<RUNNER_TEMP>",
            },
            "install-build-native": {
                "env": {"TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>"},
            },
            "install-secret-service": {
                "wrapper": "bash",
                "env": {"TIX_RELEASE_VERSION": "9.8.7", "RUNNER_TEMP": "<RUNNER_TEMP>"},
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
                "script_note": (
                    "unlock gnome-keyring-daemon, run tix init twice, verify 64-hex pubkey "
                    "matches tixology pubkey and .config/tixology/client.env mode is 600"
                ),
            },
        },
        "log_contract": {"streams": ["stdout", "stderr"], "error_tail_limit": 10},
        "artifact_contract": None,
    })

    # 4. release-checks / rdf-preflight (4 rows: 2 Linux Ubuntu 22.04, 2 macOS ARM64)
    for variant in expand(rc["jobs"]["rdf-preflight"]["strategy"]["matrix"]):
        target = variant["target"]
        labels = variant["labels"]
        is_linux = labels[1] == "Linux"
        if is_linux:
            arch = "amd64" if labels[2] == "X64" else "arm64"
            platform = f"linux/{arch}"
            pool_id = f"rdf-ubuntu2204-linux-{arch}"
            image = IMAGE_UBUNTU_2204_WORKFLOW
            lock_image = IMAGE_UBUNTU_2204_LOCK
            exec_class = "linux-container-offline-profile"
            prereqs = ["ubuntu_2204_glibc_2_35", "apt_build_essential", "rustup_toolchain_1_100_1"]
            fetch_refs = ["ubuntu-apt", "rustup-dist"]
        else:
            platform = "darwin/arm64"
            pool_id = "release-darwin-arm64-native"
            image = None
            lock_image = None
            exec_class = "macos-native-host-only"
            prereqs = ["apple_silicon_host", "rustup_toolchain_1_100_1"]
            fetch_refs = ["rustup-dist"]
            if target == "x86_64-apple-darwin":
                prereqs.append("rosetta_x86_64")
        add_row({
            "check_id": f"rdf-preflight/{target}",
            "gate_family": "rdf-preflight",
            "workflow": "release-checks",
            "workflow_path": ".github/workflows/release-checks.yml",
            "job": "rdf-preflight",
            "job_position": 1,
            "matrix_variant": variant,
            "github_check_name": f"Release checks / rdf-preflight ({target})",
            "shadow_check_name": SHADOW_PREFIX + f"release-checks / rdf-preflight ({target})",
            "pool_id": pool_id,
            "platform": platform,
            "runner_labels": labels,
            "image": image,
            "lock_image": lock_image,
            "container_options": None,
            "execution_class": exec_class,
            "fetch_depth": 1,
            "rust_cache": None,
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "fail_fast": False,
            "concurrency": {"group": "release-checks-rerun-<run>-<attempt>", "cancel_attempt_1": False},
            "timeout_minutes": 45,
            "conversion_status": "missing_prebuilt_image" if is_linux else "missing_macos_native",
            "blocking_reasons": (
                [
                    "stock_ubuntu_lacks_build_essential_and_rustc_1_100_1",
                    "network_none_forbids_apt_and_rustup",
                    "missing_workspace_input_snapshot",
                ]
                if is_linux
                else (
                    ["macos_native_host_required", "rosetta_x86_64", "rustup_toolchain_fetch"]
                    if target == "x86_64-apple-darwin"
                    else ["macos_native_host_required", "rustup_toolchain_fetch"]
                )
            ),
            "host_prerequisites": prereqs,
            "step_conditions": {
                "install_linux_deps": is_linux,
                "rosetta_required": target == "x86_64-apple-darwin",
            },
            "fetch_refs": fetch_refs,
            "checkpoints": [
                {
                    "check_id": f"rdf-bin-{target}",
                    "version": "1",
                    "argv": [
                        "cargo", "test", "--locked", "--manifest-path", "crates/cli/Cargo.toml",
                        "--target", target, "--bin", "tixology", "rdf_preflight",
                    ],
                    "cwd": ".",
                    "timeout": 900,
                },
                {
                    "check_id": f"rdf-test-{target}",
                    "version": "1",
                    "argv": [
                        "cargo", "test", "--locked", "--manifest-path", "crates/cli/Cargo.toml",
                        "--target", target, "--test", "rdf_preflight",
                    ],
                    "cwd": ".",
                    "timeout": 900,
                },
            ],
            "log_contract": {"streams": ["stdout", "stderr"], "error_tail_limit": 10},
            "artifact_contract": None,
        })

    # 5. release-checks / codex-native (3 rows, darwin/arm64 native host only)
    for variant in expand(rc["jobs"]["codex-native"]["strategy"]["matrix"]):
        version = variant["codex"]
        is_marketplace = version == "0.179.0"
        checkpoints = [
            {
                "check_id": f"codex-upgrade-{version}",
                "version": "1",
                "argv": [
                    "python3", "-B", "qa/test_assignment_upgrade.py", "--require-no-skips",
                    "NativeAssignmentUpgrade.test_clean_current_native_install",
                    "NativeAssignmentUpgrade.test_install_during_live_assignment_on_0_15",
                    "NativeAssignmentUpgrade.test_install_during_live_assignment_on_v1_38",
                ],
                "cwd": ".",
                "timeout": 600,
            },
            {
                "check_id": f"codex-launch-{version}",
                "version": "1",
                "argv": ["python3", "-B", "qa/codex_release_launch_native.py"],
                "cwd": ".",
                "timeout": 600,
            },
            {
                "check_id": f"codex-registry-{version}",
                "version": "1",
                "argv": ["python3", "-B", "qa/codex_release_registry_native.py"],
                "cwd": ".",
                "timeout": 600,
            },
        ]
        if is_marketplace:
            checkpoints.append({
                "check_id": f"codex-hook-marketplace-{version}",
                "version": "1",
                "argv": ["python3", "-B", "qa/codex_hook_marketplace_native.py"],
                "cwd": ".",
                "timeout": 600,
            })
        codex_requirements = {
            f"codex-upgrade-{version}": {
                "env": {
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "TIX_QA_NATIVE_ASSIGNMENT_UPGRADE": "1",
                },
                "requires": ["isolated_env", "pinned_python_3_12_16", f"codex_{version}"],
            },
            f"codex-launch-{version}": {
                "env": {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "qa"},
                "requires": ["isolated_env", "pinned_python_3_12_16", f"codex_{version}"],
            },
            f"codex-registry-{version}": {
                "env": {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "qa"},
                "requires": ["isolated_env", "pinned_python_3_12_16", f"codex_{version}"],
            },
        }
        if is_marketplace:
            codex_requirements[f"codex-hook-marketplace-{version}"] = {
                "env": {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "qa:<scratch>/terminal"},
                "requires": [
                    "isolated_env",
                    "pinned_python_3_12_16",
                    f"codex_{version}",
                    "pinned_terminal_wheels",
                ],
            }
        add_row({
            "check_id": f"codex-native/{version}",
            "gate_family": "codex-native",
            "workflow": "release-checks",
            "workflow_path": ".github/workflows/release-checks.yml",
            "job": "codex-native",
            "job_position": 2,
            "matrix_variant": variant,
            "github_check_name": f"Release checks / codex-native ({version})",
            "shadow_check_name": SHADOW_PREFIX + f"release-checks / codex-native ({version})",
            "pool_id": "release-darwin-arm64-native",
            "platform": "darwin/arm64",
            "runner_labels": MAC_ARM_LABELS,
            "image": None,
            "lock_image": None,
            "container_options": None,
            "execution_class": "macos-native-host-only",
            "fetch_depth": 0,
            "rust_cache": None,
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "fail_fast": False,
            "concurrency": {"group": "release-checks-rerun-<run>-<attempt>", "cancel_attempt_1": False},
            "timeout_minutes": 18,
            "conversion_status": "missing_macos_native",
            "blocking_reasons": (
                [
                    "macos_native_host_required",
                    "pinned_python_and_codex_fetch",
                    "pinned_terminal_wheels_fetch",
                ]
                if is_marketplace
                else ["macos_native_host_required", "pinned_python_and_codex_fetch"]
            ),
            "host_prerequisites": ["apple_silicon_host", "full_git_history", "disposable_terminal"],
            "step_conditions": {"codex_hook_marketplace_native": is_marketplace},
            "pinned_inputs": {
                "python_version": MACOS_PYTHON_VERSION,
                "python_sha256": MACOS_PYTHON_SHA256,
                "codex_version": version,
                "terminal_wheels": dict(MACOS_TERMINAL_WHEELS) if is_marketplace else {},
            },
            "fetch_refs": ["python-build-standalone", "npm-registry"] + (["pypi-wheels"] if is_marketplace else []),
            "checkpoints": checkpoints,
            "checkpoint_requirements": codex_requirements,
            "log_contract": {"streams": ["stdout", "stderr"], "error_tail_limit": 10},
            "artifact_contract": None,
        })

    # 6. workflow-handoffs / handoffs (1 row, linux/amd64)
    add_row({
        "check_id": "handoffs",
        "gate_family": "handoffs",
        "workflow": "workflow-handoffs",
        "workflow_path": ".github/workflows/workflow-handoffs.yml",
        "job": "handoffs",
        "job_position": 0,
        "matrix_variant": {},
        "github_check_name": "Workflow handoffs / handoffs",
        "shadow_check_name": SHADOW_PREFIX + "workflow-handoffs / handoffs",
        "pool_id": "phase-linux-amd64",
        "platform": "linux/amd64",
        "runner_labels": BEL_LABELS,
        "image": IMAGE_AMD64,
        "lock_image": IMAGE_AMD64,
        "container_options": None,
        "execution_class": "linux-container-offline-profile",
        "fetch_depth": 0,
        "rust_cache": _rust_cache_spec(IMAGE_AMD64),
        "permissions_ceiling": EXPECTED_PERMISSIONS,
        "fail_fast": False,
        "concurrency": {"group": "workflow-handoffs-rerun-<run>", "cancel_attempt_1": False},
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
        "checkpoints": [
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
                "argv": [
                    "python3", "-B", "qa/test_native_pool_observer_restartability.py", "native",
                ],
                "cwd": ".",
                "timeout": 900,
            },
            {
                "check_id": "handoffs-observer-restartability-workerd",
                "version": "1",
                "argv": [
                    "python3", "-B", "qa/test_native_pool_observer_restartability.py", "workerd",
                ],
                "cwd": ".",
                "timeout": 900,
            },
        ],
        "checkpoint_requirements": {
            "handoffs-build-cli": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-build-native": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-build-worker": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-live-codex-credentials": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-phased-worker": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-codex-hook-upgrade": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-assignment-upgrade": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-agent-turn": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-agent-activity": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-command-activity": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-ordinary-handoff": {
                "wrapper": "bash",
                "env": dict(HANDOFFS_JOB_ENV),
                "args_note": "<CARGO_TARGET_DIR>/debug/tix <CARGO_TARGET_DIR>/debug/tixology-native",
            },
            "handoffs-observer-stop-gate": {"env": dict(HANDOFFS_JOB_ENV)},
            "handoffs-observer-restartability-native": {
                "env": dict(HANDOFFS_JOB_ENV),
                "args_note": "--cli <CARGO_TARGET_DIR>/debug/tix --native-executable <CARGO_TARGET_DIR>/debug/tixology-native",
            },
            "handoffs-observer-restartability-workerd": {
                "env": dict(HANDOFFS_JOB_ENV),
                "args_note": "--cli <CARGO_TARGET_DIR>/debug/tix",
            },
        },
        "log_contract": {"streams": ["stdout", "stderr"], "error_tail_limit": 10},
        "artifact_contract": None,
    })

    missing_by_reason = {reason: [] for reason in MISSING_REASONS_ORDER}
    for row in rows:
        missing_by_reason[row["conversion_status"]].append(row["check_id"])
    for reason in MISSING_REASONS_ORDER:
        missing_by_reason[reason].sort()

    return {
        "schema": "mci-07-checks-v1",
        "workflows": sorted(sources["workflows"]),
        "composite_actions": [EXPECTED_ACTION_FILE],
        "source_digests": sources["digests"],
        "reusable_calls": reusable_calls,
        "rows": rows,
        "pools": pools,
        "converted_linux_check_ids": [],
        "deferred_driver_check_ids": [
            r["check_id"] for r in rows if r["job"] in DEFERRED_DRIVER_JOBS
        ],
        "macos_native_check_ids": [r["check_id"] for r in rows if r["platform"] == "darwin/arm64"],
        "linux_check_ids": [r["check_id"] for r in rows if r["platform"].startswith("linux/")],
        "missing_by_reason": missing_by_reason,
    }


def _row_inputs(row):
    base = [
        row["workflow_path"],
        "Cargo.toml",
        "Cargo.lock",
        "Makefile",
    ]
    if row["job"] == "smoke":
        base.extend([
            EXPECTED_ACTION_FILE,
            ".github/scripts/pr_smoke.py",
        ])
    elif row["job"] == "quality":
        base.extend([
            EXPECTED_ACTION_FILE,
            "crates/workflow-lean/Cargo.toml" if row["matrix_variant"]["suite"] == "lean" else ".github/ci/Dockerfile",
        ])
    elif row["job"] == "install":
        base.extend([
            EXPECTED_ACTION_FILE,
            ".github/scripts/check-apt-mirror.py",
            ".github/scripts/release.py",
            "crates/workflow/Cargo.toml",
            "crates/cli/Cargo.toml",
            "qa/installer.sh",
            "qa/secret-service.sh",
        ])
    elif row["job"] == "rdf-preflight":
        base.extend([
            ".github/scripts/runner-rust.sh",
            "crates/cli/Cargo.toml",
        ])
    elif row["job"] == "handoffs":
        base.extend([
            EXPECTED_ACTION_FILE,
            "crates/cli/Cargo.toml",
            "crates/native/Cargo.toml",
            "crates/worker/Cargo.toml",
            "qa/ordinary-handoff.sh",
        ])
    # Preserve order while deduplicating.
    return list(dict.fromkeys(base))


def build_convert_policy(root, preview):
    """Keep all 19 MCI-07 rows honestly in missing with blocking reasons (zero unrunnable locks)."""
    catalog = build_catalog(root)
    digest_to_file = {entry["sha256"]: idx for idx, entry in enumerate(preview["files"])}
    path_to_file = {}
    for rel in EXPECTED_WORKFLOW_FILES:
        file_sha = catalog["source_digests"][rel]
        _require(file_sha in digest_to_file, f"workflow missing from preview: {rel}")
        path_to_file[rel] = digest_to_file[file_sha]

    profiles = {}
    missing_by_reason = {reason: [] for reason in MISSING_REASONS_ORDER}
    for row in catalog["rows"]:
        file_idx = path_to_file[row["workflow_path"]]
        job_matches = [
            j for j in preview["jobs"]
            if j["file"] == file_idx and j["position"] == row["job_position"]
        ]
        _require(len(job_matches) == 1, f"ambiguous job match for {row['check_id']}")
        job = job_matches[0]
        expected_variant_digest = _sha256(_encode(row["matrix_variant"]))
        row_matches = [
            rk for rk in job["rows"]
            if preview["rows"].get(rk) == expected_variant_digest
        ]
        _require(len(row_matches) == 1, f"ambiguous matrix row match for {row['check_id']}")
        row_key = row_matches[0]

        status = row["conversion_status"]
        _require(status in missing_by_reason, f"unexpected conversion_status for {row['check_id']}: {status}")
        _require(bool(row.get("blocking_reasons")), f"missing blocking_reasons for {row['check_id']}")
        missing_by_reason[status].append(row_key)

    for reason in MISSING_REASONS_ORDER:
        missing_by_reason[reason].sort()

    return {
        "policy": {"source": preview["source"], "profiles": profiles},
        "rendered_mci07_rows": sorted(profiles),
        "missing_by_reason": missing_by_reason,
        "macos_native_rows": list(missing_by_reason["missing_macos_native"]),
        "deferred_driver_rows": list(missing_by_reason["missing_driver"]),
        "prebuilt_image_rows": list(missing_by_reason["missing_prebuilt_image"]),
        "container_options_and_history_rows": list(
            missing_by_reason["missing_container_options_and_history"]
        ),
        "workspace_input_snapshot_rows": list(missing_by_reason["missing_workspace_input_snapshot"]),
    }


def _check_rendered_argv(row_key, lock_doc):
    rendered_checks = lock_doc["plan"]["checks"]
    _require(rendered_checks, f"rendered profile {row_key} has no checks")
    for check in rendered_checks:
        argv = check["argv"]
        _require(
            not (len(argv) >= 2 and Path(argv[0]).name.startswith("python") and "-c" in argv[1:]),
            f"rendered check {row_key}/{check.get('check_id')} uses disallowed python -c wrapper",
        )
        for arg in argv:
            _require(
                UNEXPANDED_VAR_RE.search(arg) is None,
                f"rendered check {row_key}/{check.get('check_id')} contains unexpanded variable or command substitution: {arg}",
            )


def verify_conversion(root):
    """Run actions-to-tix convert.py against root in a private temporary directory."""
    root = Path(root).resolve()
    converter = root / ".agents/skills/actions-to-tix/scripts/convert.py"
    with tempfile.TemporaryDirectory(prefix="tix-mci07-convert-") as tmp:
        work = Path(tmp)
        preview_raw = subprocess.check_output(
            [sys.executable, "-I", "-B", str(converter), str(root)],
            cwd=work,
            text=True,
        )
        preview = json.loads(preview_raw)
        built = build_convert_policy(root, preview)
        policy_path = work / "policy.json"
        out_dir = work / "candidate"
        policy_path.write_text(json.dumps(built["policy"], sort_keys=True))

        rendered_raw = subprocess.check_output(
            [
                sys.executable, "-I", "-B", str(converter), str(root),
                "--policy", str(policy_path), "--out", str(out_dir),
            ],
            cwd=work,
            text=True,
        )
        plan = json.loads(rendered_raw)

        # Verify against approved digest
        subprocess.run(
            [
                sys.executable, "-I", "-B", str(converter), str(root),
                "--policy", str(policy_path), "--out", str(out_dir),
                "--verify", plan["digest"],
            ],
            cwd=work,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Tampered digest MUST be rejected
        tamper = subprocess.run(
            [
                sys.executable, "-I", "-B", str(converter), str(root),
                "--policy", str(policy_path), "--out", str(out_dir),
                "--verify", "0" * 64,
            ],
            cwd=work,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        tamper_rejected = tamper.returncode != 0

        # Ensure zero unrunnable locks are rendered and all 19 MCI-07 rows appear in missing.
        _require(
            built["policy"]["profiles"] == {} and built["rendered_mci07_rows"] == [],
            f"expected 0 rendered MCI-07 rows, got {len(built['rendered_mci07_rows'])}",
        )
        all_mci07_missing = set()
        for reason, expected_count in EXPECTED_MISSING_COUNTS.items():
            rows_for_reason = built["missing_by_reason"][reason]
            _require(
                len(rows_for_reason) == expected_count,
                f"expected {expected_count} rows for {reason}, got {len(rows_for_reason)}",
            )
            _require(
                all_mci07_missing.isdisjoint(rows_for_reason),
                f"duplicate row classification in {reason}",
            )
            all_mci07_missing.update(rows_for_reason)
        _require(len(all_mci07_missing) == 19, f"expected 19 missing MCI-07 rows, got {len(all_mci07_missing)}")
        missing_set = set(plan["missing"])
        _require(
            all_mci07_missing <= missing_set,
            "not all 19 MCI-07 rows appear in convert.py missing list",
        )

        # If any row is ever rendered in profiles, verify its lockfiles and argv hygiene.
        for row_key in built["rendered_mci07_rows"]:
            for name in ("ci.lock.json", "devcontainer.json", "source.json"):
                _require((out_dir / row_key / name).is_file(), f"missing {row_key}/{name}")
            lock_doc = json.loads((out_dir / row_key / "ci.lock.json").read_text())
            _check_rendered_argv(row_key, lock_doc)
        _require((out_dir / "workflow.ttl").is_file(), "missing workflow.ttl")
        _require((out_dir / "map.json").is_file(), "missing map.json")

        return {
            "active": plan["active"],
            "source": plan["source"],
            "digest": plan["digest"],
            "waves_valid": bool(plan["waves"]),
            "rendered_mci07_rows": built["rendered_mci07_rows"],
            "missing_by_reason": built["missing_by_reason"],
            "macos_native_rows": built["macos_native_rows"],
            "deferred_driver_rows": built["deferred_driver_rows"],
            "prebuilt_image_rows": built["prebuilt_image_rows"],
            "container_options_and_history_rows": built["container_options_and_history_rows"],
            "workspace_input_snapshot_rows": built["workspace_input_snapshot_rows"],
            "missing": plan["missing"],
            "verified": True,
            "tamper_rejected": tamper_rejected,
        }


def _check_upstream(event):
    for name, state in sorted(event.get("upstream_dependencies", {}).items()):
        if state != "passed":
            return f"upstream {name} {state}"
    return None


def _concurrency(event):
    if event["event_name"] == "pull_request" and event["run_attempt"] == 1:
        return f"phase-trial-{event['pr_number']}", True
    return f"phase-suite-{event['run_id']}-{event['run_attempt']}", False


def evaluate_github(root, event):
    """Evaluate GitHub Actions workflow admission semantics without executing steps."""
    sources = load_sources(root)
    pc = sources["workflows"]["phase-checks"]
    group, cancel = _concurrency(event)
    blocked = _check_upstream(event)
    if blocked:
        return {
            "system": "github",
            "event_name": event["event_name"],
            "admitted_checks": [],
            "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
            "concurrency_group": group,
            "cancel_in_progress": cancel,
            "fail_fast": False,
            "selected_smoke_checks": None,
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "blocked_reason": blocked,
        }

    patterns = pc["on"]["pull_request"]["paths"]
    if event["event_name"] == "pull_request":
        path_match = any(
            _match_pr_path(pat, p) for p in event.get("changed_paths", []) for pat in patterns
        )
        same_repo = event["head_repo_id"] == event["base_repo_id"]
        if path_match and same_repo:
            selected = select(event.get("changed_paths", []))
            return {
                "system": "github",
                "event_name": "pull_request",
                "admitted_checks": ["smoke"],
                "skipped_jobs": ["release-checks", "workflow-handoffs", "quality"],
                "concurrency_group": group,
                "cancel_in_progress": cancel,
                "fail_fast": False,
                "selected_smoke_checks": selected,
                "permissions_ceiling": EXPECTED_PERMISSIONS,
                "blocked_reason": None,
            }
        return {
            "system": "github",
            "event_name": "pull_request",
            "admitted_checks": [],
            "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
            "concurrency_group": group,
            "cancel_in_progress": cancel,
            "fail_fast": False,
            "selected_smoke_checks": None,
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "blocked_reason": None,
        }

    if event["event_name"] == "push" and event["ref"] == "refs/heads/main":
        catalog = build_catalog(root)
        main_ids = [r["check_id"] for r in catalog["rows"] if r["check_id"] != "smoke"]
        return {
            "system": "github",
            "event_name": "push",
            "admitted_checks": main_ids,
            "skipped_jobs": ["smoke"],
            "concurrency_group": group,
            "cancel_in_progress": False,
            "fail_fast": False,
            "selected_smoke_checks": None,
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "blocked_reason": None,
        }

    return {
        "system": "github",
        "event_name": event["event_name"],
        "admitted_checks": [],
        "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
        "concurrency_group": group,
        "cancel_in_progress": False,
        "fail_fast": False,
        "selected_smoke_checks": None,
        "permissions_ceiling": EXPECTED_PERMISSIONS,
        "blocked_reason": None,
    }


def evaluate_tix(catalog, event):
    """Evaluate converted Tix CI plan admission semantics for a matched event."""
    group, cancel = _concurrency(event)
    blocked = _check_upstream(event)
    if blocked:
        return {
            "system": "tix",
            "event_name": event["event_name"],
            "admitted_checks": [],
            "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
            "concurrency_group": group,
            "cancel_in_progress": cancel,
            "fail_fast": False,
            "selected_smoke_checks": None,
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "blocked_reason": blocked,
        }

    # Re-read PR path filter patterns from the workflow matching the catalog digest.
    pc, _ = _load_yaml(REPO_ROOT / ".github/workflows/phase-checks.yml")
    patterns = pc["on"]["pull_request"]["paths"]

    if event["event_name"] == "pull_request":
        path_match = any(
            _match_pr_path(pat, p) for p in event.get("changed_paths", []) for pat in patterns
        )
        same_repo = event["head_repo_id"] == event["base_repo_id"]
        if path_match and same_repo:
            selected = select(event.get("changed_paths", []))
            rust_commands = [rust_command(m) for m in selected["rust"].split()]
            return {
                "system": "tix",
                "event_name": "pull_request",
                "admitted_checks": ["smoke"],
                "skipped_jobs": ["release-checks", "workflow-handoffs", "quality"],
                "concurrency_group": group,
                "cancel_in_progress": cancel,
                "fail_fast": False,
                "selected_smoke_checks": selected,
                "selected_rust_commands": rust_commands,
                "permissions_ceiling": EXPECTED_PERMISSIONS,
                "blocked_reason": None,
            }
        return {
            "system": "tix",
            "event_name": "pull_request",
            "admitted_checks": [],
            "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
            "concurrency_group": group,
            "cancel_in_progress": cancel,
            "fail_fast": False,
            "selected_smoke_checks": None,
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "blocked_reason": None,
        }

    if event["event_name"] == "push" and event["ref"] == "refs/heads/main":
        main_ids = [r["check_id"] for r in catalog["rows"] if r["check_id"] != "smoke"]
        return {
            "system": "tix",
            "event_name": "push",
            "admitted_checks": main_ids,
            "skipped_jobs": ["smoke"],
            "concurrency_group": group,
            "cancel_in_progress": False,
            "fail_fast": False,
            "selected_smoke_checks": None,
            "permissions_ceiling": EXPECTED_PERMISSIONS,
            "blocked_reason": None,
        }

    return {
        "system": "tix",
        "event_name": event["event_name"],
        "admitted_checks": [],
        "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
        "concurrency_group": group,
        "cancel_in_progress": False,
        "fail_fast": False,
        "selected_smoke_checks": None,
        "permissions_ceiling": EXPECTED_PERMISSIONS,
        "blocked_reason": None,
    }


def compare_outcomes(github_eval, tix_eval, row_results):
    """Compare GitHub and Tix admission and terminal outcomes on a matched revision."""
    mismatches = []
    for field in (
        "admitted_checks",
        "skipped_jobs",
        "concurrency_group",
        "cancel_in_progress",
        "fail_fast",
        "selected_smoke_checks",
        "permissions_ceiling",
        "blocked_reason",
    ):
        if github_eval.get(field) != tix_eval.get(field):
            mismatches.append(f"{field}: {github_eval.get(field)!r} != {tix_eval.get(field)!r}")
    if mismatches:
        raise ValueError("matched-revision parity mismatch: " + "; ".join(mismatches))

    if github_eval["blocked_reason"] is not None:
        return {
            "verdict": "blocked",
            "blocked_reason": github_eval["blocked_reason"],
            "failed_checks": [],
            "cancelled_siblings": [],
            "mismatches": [],
        }
    admitted = github_eval["admitted_checks"]
    if not admitted:
        return {
            "verdict": "skipped",
            "failed_checks": [],
            "cancelled_siblings": [],
            "mismatches": [],
        }

    missing = [cid for cid in admitted if cid not in row_results]
    if missing:
        raise ValueError(f"missing row results for: {missing}")

    failed = [cid for cid in admitted if row_results[cid] == "failed"]
    cancelled = [cid for cid in admitted if row_results[cid] == "cancelled"]
    if failed and not github_eval["fail_fast"]:
        cancelled_siblings = [cid for cid in cancelled if cid not in failed]
        verdict = "failed"
    elif failed:
        cancelled_siblings = cancelled
        verdict = "failed"
    elif cancelled:
        cancelled_siblings = cancelled
        verdict = "cancelled"
    elif all(row_results[cid] == "passed" for cid in admitted):
        cancelled_siblings = []
        verdict = "passed"
    else:
        raise ValueError("unresolved non-terminal check state in row_results")

    return {
        "verdict": verdict,
        "failed_checks": failed,
        "cancelled_siblings": cancelled_siblings,
        "mismatches": [],
    }


def compare_logs_and_artifacts(
    suite, revision, attempt, outcome, github_log, github_result_md, github_artifact, tix_archive
):
    """Verify Actions suite.log/result.md/artifact parity against a complete Tix archive."""
    expected_name = f"phase-{suite}-{attempt}"
    _require(github_artifact.get("name") == expected_name, "artifact name mismatch")
    _require(github_artifact.get("retention_days") == 30, "artifact retention mismatch")
    files = github_artifact.get("files", {})
    _require({"suite.log", "result.md"} <= set(files), "if-no-files-found: missing required artifact files")
    _require(files["suite.log"] == github_log, "artifact suite.log bytes mismatch")
    _require(files["result.md"] == github_result_md, "artifact result.md bytes mismatch")

    header = f"### {suite} at `{revision}` — {outcome}".encode()
    _require(github_result_md.startswith(header), "result.md header mismatch")
    measurements = [m.decode("utf-8", errors="replace") for m in MEASUREMENT_RE.findall(github_log)]
    for line in measurements:
        _require(("    " + line).encode() in github_result_md, "measurement line missing from result.md")

    _require(tix_archive.get("complete") is True, "Tix archive is incomplete")
    expected_digest = _sha256(github_log)
    _require(tix_archive.get("sha256") == expected_digest, "Tix archive SHA-256 mismatch")
    _require(tix_archive.get("bytes") == github_log, "Tix archive bytes mismatch")
    if outcome == "failure":
        _require(isinstance(tix_archive.get("error_tail"), list), "missing error_tail for failure")
        for tail_line in tix_archive["error_tail"]:
            _require(tail_line.encode() in github_log, "error_tail line absent from suite.log")

    return {
        "matched": True,
        "artifact": expected_name,
        "sha256": expected_digest,
        "measurements": measurements,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("catalog", "verify-conversion"))
    args = parser.parse_args()
    if args.command == "catalog":
        print(json.dumps(build_catalog(REPO_ROOT), indent=2, sort_keys=True))
    else:
        print(json.dumps(verify_conversion(REPO_ROOT), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
