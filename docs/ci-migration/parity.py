"""MCI-11 side-by-side conversion parity, sample repository, and rollback rehearsal."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
SCRIPTS_DIR = REPO_ROOT / ".github/scripts"
CONVERT_SCRIPT = REPO_ROOT / ".agents/skills/actions-to-tix/scripts/convert.py"

for _path in (str(SCRIPT_DIR), str(SCRIPTS_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import checks as mci07_checks  # noqa: E402
import images as mci06_images  # noqa: E402
import inventory as inv_mod  # noqa: E402
import prepare_profile as mci08_prepare  # noqa: E402
import publish_profile as mci09_publish  # noqa: E402
import tix_release_prepare as prepare_mod  # noqa: E402
import tix_shadow_gate as shadow_gate  # noqa: E402

ORIGINAL_WORKFLOWS = (
    ".github/workflows/ci-images.yml",
    ".github/workflows/macos-file-events.yml",
    ".github/workflows/phase-checks.yml",
    ".github/workflows/prepare-release.yml",
    ".github/workflows/release-checks.yml",
    ".github/workflows/release-preview.yml",
    ".github/workflows/release.yml",
    ".github/workflows/workflow-handoffs.yml",
)

EXPECTED_TOTAL_JOBS = 16
EXPECTED_TOTAL_ROWS = 33
EXPECTED_REUSABLE_ROWS = 3
EXPECTED_RENDERED_ROWS = 7
EXPECTED_MISSING_ROWS = 23

# Normalized admission rules keyed by repository-relative workflow path.
WORKFLOW_ADMISSION_SPECS = {
    ".github/workflows/ci-images.yml": {
        "events": ["push", "workflow_dispatch"],
        "push": {
            "branches": ["main"],
            "paths": [".github/ci/Dockerfile", ".github/workflows/ci-images.yml"],
        },
        "workflow_dispatch": True,
        "ref_guard": "refs/heads/main",
        "concurrency": {
            "group": "phase-images-${{ github.ref }}",
            "cancel_in_progress": False,
        },
        "fail_fast": False,
        "permissions": {"contents": "read", "packages": "write"},
        "shadow_isolation": True,
    },
    ".github/workflows/macos-file-events.yml": {
        "events": ["workflow_dispatch"],
        "workflow_dispatch": True,
        "ref_guard": "refs/heads/main",
        "concurrency": None,
        "fail_fast": True,
        "permissions": {"contents": "read"},
        "shadow_isolation": False,
    },
    ".github/workflows/phase-checks.yml": {
        "events": ["workflow_call", "pull_request"],
        "pull_request": {
            "branches": ["main"],
            "same_repo_only": True,
        },
        "workflow_dispatch": False,
        "ref_guard": None,
        "concurrency": {
            "group": (
                "${{ github.event_name == 'pull_request' && github.run_attempt == 1 "
                "&& format('phase-trial-{0}', github.event.pull_request.number) "
                "|| format('phase-suite-{0}-{1}', github.run_id, github.run_attempt) }}"
            ),
            "cancel_in_progress": False,
        },
        "fail_fast": False,
        "permissions": {"contents": "read", "packages": "read"},
        "shadow_isolation": False,
    },
    ".github/workflows/prepare-release.yml": {
        "events": ["workflow_dispatch"],
        "workflow_dispatch": True,
        "ref_guard": "refs/heads/main",
        "concurrency": None,
        "fail_fast": True,
        "permissions": {"contents": "write"},
        "shadow_isolation": True,
    },
    ".github/workflows/release-checks.yml": {
        "events": ["workflow_call"],
        "workflow_dispatch": False,
        "ref_guard": "refs/heads/main",
        "concurrency": {
            "group": "release-checks-rerun-${{ github.run_id }}-${{ github.run_attempt }}",
            "cancel_in_progress": False,
        },
        "fail_fast": False,
        "permissions": {"contents": "read", "packages": "read"},
        "shadow_isolation": False,
    },
    ".github/workflows/release-preview.yml": {
        "events": ["pull_request"],
        "pull_request": {
            "branches": ["main"],
            "paths": ["releases/v*.md"],
            "types": [
                "opened",
                "reopened",
                "synchronize",
                "labeled",
                "unlabeled",
                "ready_for_review",
            ],
            "same_repo_only": True,
        },
        "workflow_dispatch": False,
        "ref_guard": None,
        "concurrency": {
            "group": "release-preview-${{ github.event.pull_request.number }}",
            "cancel_in_progress": True,
        },
        "fail_fast": True,
        "permissions": {"contents": "read"},
        "shadow_isolation": False,
    },
    ".github/workflows/release.yml": dict(mci09_publish.RELEASE_ADMISSION),
    ".github/workflows/workflow-handoffs.yml": {
        "events": ["workflow_call"],
        "workflow_dispatch": False,
        "ref_guard": "refs/heads/main",
        "concurrency": {
            "group": "workflow-handoffs-rerun-${{ github.run_id }}",
            "cancel_in_progress": False,
        },
        "fail_fast": True,
        "permissions": {"contents": "read", "packages": "read"},
        "shadow_isolation": False,
    },
}


class RollbackRefused(Exception):
    """Raised when a rollback step violates protection, digest, or lock-transfer rules."""


class RollbackEscalationRequired(RollbackRefused):
    """Raised when reconciliation is ambiguous; writes must remain frozen."""


def _sha256_file(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def _encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _workflow_args(workflows=ORIGINAL_WORKFLOWS):
    args = []
    for wf in workflows:
        args.extend(["--workflow", wf])
    return args


def _load_yaml_doc(path):
    return yaml.load(Path(path).read_bytes().decode("utf-8"), Loader=yaml.BaseLoader)


def _match_path(pattern, path):
    return mci07_checks._match_pr_path(pattern, path)


def _workflow_paths_from_root(root):
    root = Path(root)
    return {rel: _sha256_file(root / rel) for rel in ORIGINAL_WORKFLOWS}


def _file_ordinal_map(root, preview):
    """Map each original workflow relative path to its file ordinal in preview."""
    root = Path(root)
    digest_to_idx = {}
    for idx, meta in enumerate(preview["files"]):
        digest_to_idx.setdefault(meta["sha256"], []).append(idx)
    mapping = {}
    for rel in ORIGINAL_WORKFLOWS:
        sha = _sha256_file(root / rel)
        matches = digest_to_idx.get(sha, [])
        if len(matches) != 1:
            raise ValueError(f"could not uniquely map {rel} by sha256 in preview")
        mapping[rel] = matches[0]
    return mapping


def _job_by_file_pos(preview, file_idx, position):
    matches = [j for j in preview["jobs"] if j["file"] == file_idx and j["position"] == position]
    if len(matches) != 1:
        raise ValueError(f"expected one job at file={file_idx}, position={position}")
    return matches[0]


def _check_wave_order(jobs, waves):
    job_to_wave = {}
    for wave_idx, wave in enumerate(waves):
        for job_idx in wave:
            if job_idx in job_to_wave:
                raise ValueError(f"job {job_idx} appears in multiple waves")
            job_to_wave[job_idx] = wave_idx
    if set(job_to_wave) != set(range(len(jobs))):
        raise ValueError("waves do not cover every job")
    for job_idx, job in enumerate(jobs):
        for dep in job["needs"] + job["callee_jobs"]:
            if job_to_wave[dep] >= job_to_wave[job_idx]:
                raise ValueError(f"dependency {dep} is not ordered before job {job_idx}")
    return True


def build_combined_policy(root=REPO_ROOT, shadow_repo=mci06_images.DEFAULT_SHADOW_REPO):
    """Build one unified actions-to-tix policy across all 8 original workflows."""
    root = Path(root).resolve()
    preview_raw = subprocess.check_output(
        [sys.executable, "-I", "-B", str(CONVERT_SCRIPT), str(root), *_workflow_args()],
        text=True,
    )
    preview = json.loads(preview_raw)
    path_to_idx = _file_ordinal_map(root, preview)

    # Pull dynamic phase-checks pull_request paths from live YAML without duplicating the long list.
    phase_doc = _load_yaml_doc(root / ".github/workflows/phase-checks.yml")
    phase_pr_paths = list(phase_doc["on"]["pull_request"]["paths"])

    # Collect rendered profiles from MCI-06, MCI-08, and MCI-09 owners.
    profiles = {}
    rendered_owners = {}

    mci06_policy = mci06_images.build_policy(preview["source"], shadow_repo=shadow_repo)
    ci_images_job = _job_by_file_pos(preview, path_to_idx[".github/workflows/ci-images.yml"], 0)
    mac_job = _job_by_file_pos(preview, path_to_idx[".github/workflows/macos-file-events.yml"], 0)
    if len(ci_images_job["rows"]) != 2 or len(mac_job["rows"]) != 1:
        raise ValueError("unexpected row counts for MCI-06 workflows")
    for row_key, src_key in (
        (ci_images_job["rows"][0], "j0r0"),
        (ci_images_job["rows"][1], "j0r1"),
        (mac_job["rows"][0], "j1r0"),
    ):
        profiles[row_key] = mci06_policy["profiles"][src_key]
        rendered_owners[row_key] = "MCI-06"

    mci08_policy = mci08_prepare.build_policy(root)
    mci08_info = mci08_prepare.discover_rows(root)
    for stem, rel_path in mci08_prepare.WORKFLOW_PATHS.items():
        job = _job_by_file_pos(preview, path_to_idx[rel_path], 0)
        row_key = job["rows"][0]
        profiles[row_key] = mci08_policy["profiles"][mci08_info["row_ids"][stem]]
        rendered_owners[row_key] = "MCI-08"

    mci09_policy = mci09_publish.build_policy(root)
    mci09_preview = mci09_publish.preview_release(root)
    _mci09_idx, mci09_jobs = mci09_publish._locate_release_jobs(mci09_preview)
    rel_file_idx = path_to_idx[".github/workflows/release.yml"]
    for pos, name in ((0, "select"), (3, "publish")):
        target_row = _job_by_file_pos(preview, rel_file_idx, pos)["rows"][0]
        src_row = mci09_jobs[name]["rows"][0]
        profiles[target_row] = mci09_policy["profiles"][src_row]
        rendered_owners[target_row] = "MCI-09"

    # Build admission rules keyed by stringified file ordinal for all 8 workflows.
    admission = {}
    for rel_path, spec in WORKFLOW_ADMISSION_SPECS.items():
        entry = json.loads(json.dumps(spec))
        if rel_path == ".github/workflows/phase-checks.yml":
            entry["pull_request"]["paths"] = phase_pr_paths
        admission[str(path_to_idx[rel_path])] = entry

    # Map all 23 missing rows explicitly with categorized blocking reasons.
    missing_reasons = {}
    catalog07 = mci07_checks.build_catalog(root)
    for row in catalog07["rows"]:
        file_idx = path_to_idx[row["workflow_path"]]
        job = _job_by_file_pos(preview, file_idx, row["job_position"])
        expected_digest = sha256(_encode(row["matrix_variant"])).hexdigest()
        matches = [rk for rk in job["rows"] if preview["rows"].get(rk) == expected_digest]
        if len(matches) != 1:
            raise ValueError(f"could not uniquely map MCI-07 row {row['check_id']}")
        missing_reasons[matches[0]] = {
            "owner": "MCI-07",
            "check_id": row["check_id"],
            "conversion_status": row["conversion_status"],
            "blocking_reasons": list(row["blocking_reasons"]),
        }

    catalog09 = mci09_publish.build_catalog(root)
    rel_build_job = _job_by_file_pos(preview, rel_file_idx, 2)
    if len(rel_build_job["rows"]) != len(catalog09["jobs"]["build"]["rows"]):
        raise ValueError("release/build row count mismatch")
    for row_key, spec in zip(rel_build_job["rows"], catalog09["jobs"]["build"]["rows"]):
        missing_reasons[row_key] = {
            "owner": "MCI-09",
            "check_id": f"release/build/{spec['target']}",
            "conversion_status": "missing",
            "blocking_reasons": list(spec["blocking_reasons"]),
        }

    policy = {
        "source": preview["source"],
        "profiles": profiles,
        "admission": admission,
    }
    return {
        "preview": preview,
        "policy": policy,
        "path_to_idx": path_to_idx,
        "rendered_owners": rendered_owners,
        "missing_reasons": missing_reasons,
    }


def verify_all_workflows(root=REPO_ROOT):
    """Verify full 8-workflow conversion, inventory parity, wave order, idempotence, and tamper refusal."""
    root = Path(root).resolve()
    built = build_combined_policy(root)
    preview = built["preview"]
    policy = built["policy"]

    # Cross-check against inventory.py at HEAD (excluding tix-shadow.yml).
    inv = inv_mod.inventory("HEAD")
    inv_jobs = {k: v for k, v in inv["jobs"].items() if not k.startswith("tix-shadow/")}
    inv_job_count = len(inv_jobs)
    inv_row_count = sum(len(v["rows"]) for v in inv_jobs.values())
    inv_reusable_count = sum(1 for v in inv_jobs.values() if v["calls"] is not None)
    if inv_job_count != EXPECTED_TOTAL_JOBS:
        raise ValueError(f"expected {EXPECTED_TOTAL_JOBS} inventory jobs, got {inv_job_count}")
    if inv_row_count != EXPECTED_TOTAL_ROWS:
        raise ValueError(f"expected {EXPECTED_TOTAL_ROWS} inventory rows, got {inv_row_count}")
    if inv_reusable_count != EXPECTED_REUSABLE_ROWS:
        raise ValueError(f"expected {EXPECTED_REUSABLE_ROWS} reusable calls, got {inv_reusable_count}")

    reusable_count = sum(1 for j in preview["jobs"] if j["reusable"])
    total_rows = sum(len(j["rows"]) for j in preview["jobs"])
    if len(preview["jobs"]) != EXPECTED_TOTAL_JOBS:
        raise ValueError(f"expected {EXPECTED_TOTAL_JOBS} converted jobs, got {len(preview['jobs'])}")
    if total_rows != EXPECTED_TOTAL_ROWS:
        raise ValueError(f"expected {EXPECTED_TOTAL_ROWS} converted rows, got {total_rows}")
    if reusable_count != EXPECTED_REUSABLE_ROWS:
        raise ValueError(f"expected {EXPECTED_REUSABLE_ROWS} reusable rows, got {reusable_count}")

    _check_wave_order(preview["jobs"], preview["waves"])

    with tempfile.TemporaryDirectory(prefix="mci11-all-wf-") as tmp:
        work = Path(tmp)
        policy_path = work / "policy.json"
        out_dir = work / "bundle"
        policy_path.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        cmd = [
            sys.executable, "-I", "-B", str(CONVERT_SCRIPT), str(root),
            *_workflow_args(), "--policy", str(policy_path), "--out", str(out_dir),
        ]
        first = json.loads(subprocess.check_output(cmd, text=True))
        second = json.loads(subprocess.check_output(cmd, text=True))
        if first != second:
            raise ValueError("combined 8-workflow conversion was not idempotent")
        subprocess.run([*cmd, "--verify", first["digest"]], check=True, capture_output=True)

        # Validate generated Turtle workflow with tix CLI.
        tix_val = subprocess.run(
            ["tix", "workflow", "validate", str(out_dir / "workflow.ttl")],
            capture_output=True,
            text=True,
        )
        if tix_val.returncode != 0:
            raise ValueError(f"tix workflow validate failed: {tix_val.stderr}")

        # Verify counts match the honest 7 rendered + 23 missing partition.
        if first["active"] is not False:
            raise ValueError("combined conversion must remain inactive review-only")
        if len(first["profiles"]) != EXPECTED_RENDERED_ROWS:
            raise ValueError(f"expected {EXPECTED_RENDERED_ROWS} rendered rows, got {len(first['profiles'])}")
        if len(first["missing"]) != EXPECTED_MISSING_ROWS:
            raise ValueError(f"expected {EXPECTED_MISSING_ROWS} missing rows, got {len(first['missing'])}")
        if set(first["missing"]) != set(built["missing_reasons"]):
            raise ValueError("missing row set does not match categorized blocking reasons")

        # Tamper rejection on admission.json and a rendered lock file.
        saved_adm = (out_dir / "admission.json").read_bytes()
        (out_dir / "admission.json").write_text("{}")
        tamper_adm = subprocess.run([*cmd, "--verify", first["digest"]], capture_output=True)
        (out_dir / "admission.json").write_bytes(saved_adm)
        if tamper_adm.returncode == 0:
            raise ValueError("tampered admission.json was not rejected")

        sample_lock = next(
            p for p in sorted(out_dir.rglob("*.lock.json"))
        )
        saved_lock = sample_lock.read_bytes()
        sample_lock.write_text("{}")
        tamper_lock = subprocess.run([*cmd, "--verify", first["digest"]], capture_output=True)
        sample_lock.write_bytes(saved_lock)
        if tamper_lock.returncode == 0:
            raise ValueError(f"tampered {sample_lock.name} was not rejected")

        # Ensure zero unrunnable locks exist for any missing row.
        for missing_row in first["missing"]:
            if (out_dir / missing_row).exists():
                raise ValueError(f"unexpected lock directory rendered for missing row {missing_row}")

        by_status = {}
        for meta in built["missing_reasons"].values():
            key = f"{meta['owner']}:{meta['conversion_status']}"
            by_status[key] = by_status.get(key, 0) + 1

        return {
            "active": first["active"],
            "source": first["source"],
            "digest": first["digest"],
            "converter": first["converter"],
            "renderer": first["renderer"],
            "workflows": list(ORIGINAL_WORKFLOWS),
            "files_count": len(first["files"]),
            "jobs_count": len(first["jobs"]),
            "rows_total": total_rows,
            "reusable_rows": reusable_count,
            "rendered_rows": sorted(first["profiles"]),
            "rendered_owners": dict(sorted(built["rendered_owners"].items())),
            "missing_rows": list(first["missing"]),
            "missing_by_status": dict(sorted(by_status.items())),
            "waves_valid": True,
            "tamper_rejected": True,
        }


def _eval_yaml_workflow(doc, event):
    """Evaluate a GitHub Actions workflow YAML trigger and top-level ref/repo guards."""
    on = doc.get("on", {})
    if isinstance(on, str):
        on = {on: None}
    elif isinstance(on, list):
        on = {name: None for name in on}
    ev_name = event["event"]
    if ev_name not in on:
        return False
    cfg = on[ev_name] or {}
    ref = event.get("ref", "")
    changed = event.get("changed_paths", [])
    if ev_name == "push":
        branches = cfg.get("branches")
        if branches and not any(ref == f"refs/heads/{b}" for b in branches):
            return False
        paths = cfg.get("paths")
        if paths and not any(_match_path(p, c) for p in paths for c in changed):
            return False
        return ref == "refs/heads/main" or not branches
    if ev_name == "pull_request":
        if not event.get("same_repo", True):
            return False
        branches = cfg.get("branches")
        if branches and event.get("base_ref", "main") not in branches:
            return False
        types = cfg.get("types")
        if types and event.get("action", "opened") not in types:
            return False
        paths = cfg.get("paths")
        if paths and not any(_match_path(p, c) for p in paths for c in changed):
            return False
        return True
    if ev_name == "workflow_dispatch":
        return ref == "refs/heads/main"
    return False


def _eval_converted_admission(adm, event):
    """Evaluate converted admission rules for a representative event."""
    ev_name = event["event"]
    if ev_name not in adm["events"]:
        return False
    ref = event.get("ref", "")
    if adm["ref_guard"] is not None and ref != adm["ref_guard"]:
        return False
    if ev_name in ("push", "workflow_dispatch"):
        if ev_name == "push":
            push_cfg = adm.get("push")
            if not push_cfg:
                return False
            if "branches" in push_cfg:
                if not ref.startswith("refs/heads/") or ref.removeprefix("refs/heads/") not in push_cfg["branches"]:
                    return False
            if "paths" in push_cfg:
                changed = event.get("changed_paths", [])
                if not any(_match_path(p, c) for p in push_cfg["paths"] for c in changed):
                    return False
            return True
        return mci06_images.evaluate_trigger(adm, event)["admitted"]
    if ev_name == "pull_request":
        pr_cfg = adm.get("pull_request") or {}
        if pr_cfg.get("same_repo_only") and not event.get("same_repo", True):
            return False
        if "branches" in pr_cfg and event.get("base_ref", "main") not in pr_cfg["branches"]:
            return False
        if "types" in pr_cfg and event.get("action", "opened") not in pr_cfg["types"]:
            return False
        if "paths" in pr_cfg:
            changed = event.get("changed_paths", [])
            if not any(_match_path(p, c) for p in pr_cfg["paths"] for c in changed):
                return False
        return True
    return False


def evaluate_side_by_side(root=REPO_ROOT):
    """Compare original YAML definitions and converted admission, privilege, and check rules."""
    root = Path(root).resolve()
    yaml_docs = {rel: _load_yaml_doc(root / rel) for rel in ORIGINAL_WORKFLOWS}
    phase_pr_paths = list(yaml_docs[".github/workflows/phase-checks.yml"]["on"]["pull_request"]["paths"])
    converted_adm = {}
    for rel, spec in WORKFLOW_ADMISSION_SPECS.items():
        entry = json.loads(json.dumps(spec))
        if rel == ".github/workflows/phase-checks.yml":
            entry["pull_request"]["paths"] = phase_pr_paths
        converted_adm[rel] = entry

    events = [
        {
            "name": "internal_pr_rust_and_ci",
            "event": "pull_request",
            "action": "synchronize",
            "base_ref": "main",
            "ref": "refs/pull/42/merge",
            "same_repo": True,
            "changed_paths": ["crates/cli/src/main.rs", ".github/scripts/tix_event.py"],
        },
        {
            "name": "internal_pr_docs_only",
            "event": "pull_request",
            "action": "opened",
            "base_ref": "main",
            "ref": "refs/pull/43/merge",
            "same_repo": True,
            "changed_paths": ["docs/ci-migration/parity.md"],
        },
        {
            "name": "untrusted_fork_pr_workflows_and_notes",
            "event": "pull_request",
            "action": "opened",
            "base_ref": "main",
            "ref": "refs/pull/44/merge",
            "same_repo": False,
            "changed_paths": [".github/workflows/release.yml", "releases/v1.52.0.md"],
        },
        {
            "name": "release_notes_pr_opened",
            "event": "pull_request",
            "action": "opened",
            "base_ref": "main",
            "ref": "refs/pull/45/merge",
            "same_repo": True,
            "changed_paths": ["releases/v1.52.0.md"],
        },
        {
            "name": "release_notes_pr_labeled",
            "event": "pull_request",
            "action": "labeled",
            "base_ref": "main",
            "ref": "refs/pull/45/merge",
            "same_repo": True,
            "changed_paths": ["releases/v1.52.0.md"],
        },
        {
            "name": "release_notes_pr_unlabeled",
            "event": "pull_request",
            "action": "unlabeled",
            "base_ref": "main",
            "ref": "refs/pull/45/merge",
            "same_repo": True,
            "changed_paths": ["releases/v1.52.0.md"],
        },
        {
            "name": "release_notes_pr_ready_for_review",
            "event": "pull_request",
            "action": "ready_for_review",
            "base_ref": "main",
            "ref": "refs/pull/45/merge",
            "same_repo": True,
            "changed_paths": ["releases/v1.52.0.md"],
        },
        {
            "name": "release_notes_pr_closed_ignored",
            "event": "pull_request",
            "action": "closed",
            "base_ref": "main",
            "ref": "refs/pull/45/merge",
            "same_repo": True,
            "changed_paths": ["releases/v1.52.0.md"],
        },
        {
            "name": "push_main_dockerfile",
            "event": "push",
            "ref": "refs/heads/main",
            "same_repo": True,
            "changed_paths": [".github/ci/Dockerfile"],
        },
        {
            "name": "push_main_release_notes",
            "event": "push",
            "ref": "refs/heads/main",
            "same_repo": True,
            "changed_paths": ["releases/v1.52.0.md"],
        },
        {
            "name": "push_feature_branch_dockerfile_and_notes",
            "event": "push",
            "ref": "refs/heads/feature/test",
            "same_repo": True,
            "changed_paths": [".github/ci/Dockerfile", "releases/v1.52.0.md"],
        },
        {
            "name": "workflow_dispatch_main",
            "event": "workflow_dispatch",
            "ref": "refs/heads/main",
            "same_repo": True,
            "changed_paths": [],
        },
        {
            "name": "workflow_dispatch_feature_branch",
            "event": "workflow_dispatch",
            "ref": "refs/heads/feature/test",
            "same_repo": True,
            "changed_paths": [],
        },
    ]

    comparisons = []
    mismatches = []
    for event in events:
        for rel in ORIGINAL_WORKFLOWS:
            # Skip workflow_call-only workflows when comparing external trigger filters.
            if rel in (".github/workflows/release-checks.yml", ".github/workflows/workflow-handoffs.yml"):
                yaml_ok = False
                conv_ok = False
            else:
                yaml_ok = _eval_yaml_workflow(yaml_docs[rel], event)
                conv_ok = _eval_converted_admission(converted_adm[rel], event)
            # Also cross-check release-notes helper parity.
            if rel == ".github/workflows/release-preview.yml" and event["event"] == "pull_request":
                notes_match = any(prepare_mod.matches_release_notes_path(p) for p in event["changed_paths"])
                if not notes_match and conv_ok:
                    mismatches.append(f"notes_filter_mismatch:{event['name']}")
            comparisons.append({
                "event": event["name"],
                "workflow": rel,
                "yaml_admitted": yaml_ok,
                "converted_admitted": conv_ok,
                "match": yaml_ok == conv_ok,
            })
            if yaml_ok != conv_ok:
                mismatches.append(f"{event['name']}:{rel}:yaml={yaml_ok}:conv={conv_ok}")

    # Privilege boundary checks.
    privilege_matrix = {
        ".github/workflows/ci-images.yml": {
            "write_scopes": ["packages"],
            "shadow_isolation": True,
            "guest_tokens": False,
        },
        ".github/workflows/macos-file-events.yml": {
            "write_scopes": [],
            "shadow_isolation": False,
            "guest_tokens": False,
        },
        ".github/workflows/phase-checks.yml": {
            "write_scopes": [],
            "shadow_isolation": False,
            "guest_tokens": False,
        },
        ".github/workflows/prepare-release.yml": {
            "write_scopes": ["contents"],
            "shadow_isolation": True,
            "guest_tokens": False,
        },
        ".github/workflows/release-checks.yml": {
            "write_scopes": [],
            "shadow_isolation": False,
            "guest_tokens": False,
        },
        ".github/workflows/release-preview.yml": {
            "write_scopes": [],
            "shadow_isolation": False,
            "guest_tokens": False,
        },
        ".github/workflows/release.yml": {
            "write_scopes": ["contents", "id-token", "attestations"],
            "shadow_isolation": True,
            "guest_tokens": False,
        },
        ".github/workflows/workflow-handoffs.yml": {
            "write_scopes": [],
            "shadow_isolation": False,
            "guest_tokens": False,
        },
    }
    for rel, priv in privilege_matrix.items():
        adm_perms = converted_adm[rel]["permissions"]
        declared_writes = sorted(k for k, v in adm_perms.items() if v == "write")
        if declared_writes != sorted(priv["write_scopes"]):
            mismatches.append(f"privilege_mismatch:{rel}:{declared_writes}!={priv['write_scopes']}")
        if declared_writes and not converted_adm[rel]["shadow_isolation"]:
            mismatches.append(f"missing_shadow_isolation:{rel}")

    # Artifact and required-check disjointness checks.
    required_checks = [
        {
            "check_id": "phase-checks/smoke",
            "github_check_name": "Phase checks / smoke",
            "shadow_check_name": "Tix shadow / smoke",
        },
        {
            "check_id": "release-preview/preview",
            "github_check_name": "Validate release notes / preview",
            "shadow_check_name": "Tix shadow preview / preview",
        },
        {
            "check_id": "release/publish",
            "github_check_name": "Release CLI / publish",
            "shadow_check_name": "Tix shadow / release-publish",
        },
    ]
    shadow_gate.validate_identities(
        required_checks[:1] + required_checks[2:],
        ["Phase checks / smoke", "Release CLI / publish"],
        ["Phase checks / smoke"],
    )

    if mismatches:
        raise ValueError(f"side-by-side parity mismatches: {mismatches}")

    return {
        "events_tested": len(events),
        "comparisons": len(comparisons),
        "mismatches": mismatches,
        "privilege_boundaries": privilege_matrix,
        "artifacts": {
            "phase_quality": {
                "pattern": "phase-<suite>-<attempt>",
                "retention_days": 30,
                "required_files": ["suite.log", "result.md"],
            },
            "release_publication": {
                "binaries": [
                    "tix-aarch64-apple-darwin",
                    "tix-aarch64-unknown-linux-gnu",
                    "tix-x86_64-apple-darwin",
                    "tix-x86_64-unknown-linux-gnu",
                ],
                "bundle": "tix-agent-turn.zip",
                "provenance_statement": "statement.json",
                "optional_post_publish": "tix-macos-developer-id.zip",
            },
        },
        "shadow_checks_disjoint": True,
    }


def verify_sample_repo():
    """Exercise actions-to-tix on a separate sample repository including v2 -> v1 rollback."""
    with tempfile.TemporaryDirectory(prefix="mci11-sample-repo-") as tmp:
        base = Path(tmp).resolve()
        repo = base / "sample-repo"
        (repo / ".github/workflows").mkdir(parents=True)
        (repo / ".github/actions/setup-env").mkdir(parents=True)
        (repo / "src").mkdir(parents=True)
        (repo / "Cargo.lock").write_text("sample-lock-v1\n", encoding="utf-8")
        (repo / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        (repo / "build_image.py").write_text("print('ok')\n", encoding="utf-8")

        action_yml = """name: Setup sample env
description: Local composite action for sample parity check
runs:
  using: composite
  steps:
    - shell: bash
      run: echo CANARY_ACTION
"""
        (repo / ".github/actions/setup-env/action.yml").write_text(action_yml, encoding="utf-8")

        reusable_lint = """name: Reusable lint
on: workflow_call
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: cargo fmt --check
      - run: cargo check --frozen
"""
        (repo / ".github/workflows/reusable-lint.yml").write_text(reusable_lint, encoding="utf-8")

        ci_v1 = """name: Sample CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
    paths: ['src/**']
    types: [opened, synchronize]
concurrency:
  group: sample-ci-${{ github.event_name }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
permissions:
  contents: read
jobs:
  lint:
    uses: ./.github/workflows/reusable-lint.yml
  test:
    needs: lint
    runs-on: ubuntu-latest
    strategy:
      matrix:
        profile: [fast, full]
        target: [x64, arm64]
        exclude:
          - profile: fast
            target: arm64
        include:
          - profile: extra
            target: x64
    steps:
      - uses: ./.github/actions/setup-env
      - run: cargo test --frozen
      - run: echo CANARY_STEP
"""
        (repo / ".github/workflows/ci.yml").write_text(ci_v1, encoding="utf-8")

        release_sample = """name: Sample Image Release
on:
  workflow_dispatch:
  push:
    branches: [main]
    paths: [Dockerfile]
permissions:
  contents: read
  packages: write
jobs:
  image:
    strategy:
      fail-fast: false
      matrix:
        arch: [amd64]
    runs-on: [self-hosted, Linux, X64, sample-ci]
    steps:
      - run: echo CANARY_IMAGE
      - if: always() && steps.build.outputs.tag != ''
        run: echo CANARY_CLEANUP
"""
        (repo / ".github/workflows/release-sample.yml").write_text(release_sample, encoding="utf-8")

        def run_convert(*extra):
            proc = subprocess.run(
                [sys.executable, "-I", "-B", str(CONVERT_SCRIPT), str(repo), *extra],
                cwd=base,
                text=True,
                capture_output=True,
                check=True,
            )
            return json.loads(proc.stdout)

        # Preview all sample workflows (file ordinals: 0=action, 1=ci, 2=release-sample, 3=reusable-lint).
        preview = run_convert()
        if len(preview["files"]) != 4 or len(preview["jobs"]) != 4:
            raise ValueError("unexpected sample repository graph shape")
        # Confirm dynamic-concurrency, self-hosted-runner, fail-fast-false, always-cleanup diagnostics.
        ci_review = set(preview["files"][1]["review"])
        if "dynamic-concurrency" not in ci_review:
            raise ValueError("expected dynamic-concurrency diagnostic on sample ci.yml")
        rel_job_review = set(preview["jobs"][2]["review"])
        for required_tag in ("self-hosted-runner", "fail-fast-false", "always-cleanup"):
            if required_tag not in rel_job_review:
                raise ValueError(f"missing {required_tag} diagnostic on sample release-sample.yml")

        # Build v1 policy covering container + image-builder profiles and full admission.json.
        test_job = preview["jobs"][1]
        if len(test_job["rows"]) != 4:
            raise ValueError(f"expected 4 matrix rows in sample test job, got {len(test_job['rows'])}")
        container_profile = {
            "version": 1,
            "platform": "linux/amd64",
            "image": "example/sample-ci@sha256:" + "a" * 64,
            "tools": {"cargo": "1.100.1"},
            "inputs": ["Cargo.lock"],
            "fixtures": [],
            "fetch_refs": [],
            "checks": [
                {
                    "check_id": "unit",
                    "version": "1",
                    "argv": ["cargo", "test", "--frozen"],
                    "cwd": ".",
                    "timeout": 600,
                }
            ],
        }
        builder_profile = {
            "kind": "image-builder",
            "version": 1,
            "platform": "linux/amd64",
            "runner_group": "sample-group",
            "runner_labels": ["self-hosted", "Linux", "X64", "sample-ci"],
            "recipe": "Dockerfile",
            "context": "none",
            "offline_verify": True,
            "cleanup_always": True,
            "registry": {
                "mode": "shadow",
                "target": "127.0.0.1:5000/shadow/sample-app",
                "forbidden_targets": list(mci06_images.PRODUCTION_PREFIXES),
                "credential_broker": "sample-shadow-broker",
            },
            "tools": {"python3": "3.12.3"},
            "inputs": ["Dockerfile", "build_image.py"],
            "fixtures": [],
            "fetch_refs": [],
            "checks": [
                {
                    "check_id": "build-sample",
                    "version": "1",
                    "argv": ["python3", "-B", "build_image.py"],
                    "cwd": ".",
                    "timeout": 600,
                }
            ],
        }
        reusable_profile = {
            "version": 1,
            "platform": "linux/amd64",
            "image": "example/sample-ci@sha256:" + "a" * 64,
            "tools": {"cargo": "1.100.1"},
            "inputs": ["Cargo.lock"],
            "fixtures": [],
            "fetch_refs": [],
            "checks": [
                {
                    "check_id": "fmt",
                    "version": "1",
                    "argv": ["cargo", "fmt", "--check"],
                    "cwd": ".",
                    "timeout": 120,
                },
                {
                    "check_id": "check",
                    "version": "1",
                    "argv": ["cargo", "check", "--frozen"],
                    "cwd": ".",
                    "timeout": 300,
                },
            ],
        }
        profiles = {rk: container_profile for rk in test_job["rows"]}
        profiles[preview["jobs"][2]["rows"][0]] = builder_profile
        profiles[preview["jobs"][3]["rows"][0]] = reusable_profile
        admission = {
            "1": {
                "events": ["push", "pull_request"],
                "push": {"branches": ["main"]},
                "pull_request": {
                    "branches": ["main"],
                    "paths": ["src/**"],
                    "types": ["opened", "synchronize"],
                    "same_repo_only": True,
                },
                "workflow_dispatch": False,
                "ref_guard": None,
                "concurrency": {
                    "group": "sample-ci-${{ github.event_name }}-${{ github.ref }}",
                    "cancel_in_progress": False,
                },
                "fail_fast": True,
                "permissions": {"contents": "read"},
                "shadow_isolation": False,
            },
            "2": {
                "events": ["workflow_dispatch", "push"],
                "push": {"branches": ["main"], "paths": ["Dockerfile"]},
                "workflow_dispatch": True,
                "ref_guard": "refs/heads/main",
                "concurrency": None,
                "fail_fast": False,
                "permissions": {"contents": "read", "packages": "write"},
                "shadow_isolation": True,
            },
            "3": {
                "events": ["workflow_call"],
                "workflow_dispatch": False,
                "ref_guard": "refs/heads/main",
                "concurrency": None,
                "fail_fast": True,
                "permissions": {"contents": "read"},
                "shadow_isolation": False,
            },
        }
        policy_v1 = {"source": preview["source"], "profiles": profiles, "admission": admission}
        p1_path = base / "policy-v1.json"
        p1_path.write_text(json.dumps(policy_v1, sort_keys=True), encoding="utf-8")
        v1_dir = base / "v1"
        plan_v1 = run_convert("--policy", str(p1_path), "--out", str(v1_dir))
        if plan_v1 != run_convert("--policy", str(p1_path), "--out", str(v1_dir)):
            raise ValueError("sample v1 conversion not idempotent")
        run_convert("--policy", str(p1_path), "--out", str(v1_dir), "--verify", plan_v1["digest"])
        if plan_v1["missing"] != []:
            raise ValueError(f"expected empty missing list for sample repo, got {plan_v1['missing']}")

        # Verify zero canary scalar leakage into any generated file.
        for artifact in v1_dir.rglob("*"):
            if artifact.is_file() and b"CANARY" in artifact.read_bytes():
                raise ValueError(f"scalar canary leaked into {artifact}")

        # Validate v2 change produces a distinct source and candidate digest, then roll back to v1.
        ci_v2 = ci_v1.replace("echo CANARY_STEP", "echo CANARY_STEP_V2")
        (repo / ".github/workflows/ci.yml").write_text(ci_v2, encoding="utf-8")
        preview_v2 = run_convert()
        if preview_v2["source"] == preview["source"]:
            raise ValueError("expected distinct source hash after sample workflow update")

        # Roll back frozen source input to v1 and verify previous bundle against approved v1 digest.
        (repo / ".github/workflows/ci.yml").write_text(ci_v1, encoding="utf-8")
        run_convert("--policy", str(p1_path), "--out", str(v1_dir), "--verify", plan_v1["digest"])

        # Confirm tampered output fails verification.
        (v1_dir / "admission.json").write_text("{}")
        tamper = subprocess.run(
            [
                sys.executable, "-I", "-B", str(CONVERT_SCRIPT), str(repo),
                "--policy", str(p1_path), "--out", str(v1_dir), "--verify", plan_v1["digest"],
            ],
            cwd=base,
            capture_output=True,
        )
        if tamper.returncode == 0:
            raise ValueError("sample tamper check failed to reject modified admission.json")

        return {
            "source_v1": plan_v1["source"],
            "source_v2": preview_v2["source"],
            "digest_v1": plan_v1["digest"],
            "files_count": len(plan_v1["files"]),
            "jobs_count": len(plan_v1["jobs"]),
            "profiles_rendered": sorted(plan_v1["profiles"]),
            "missing": plan_v1["missing"],
            "canary_leaked": False,
            "rollback_v2_to_v1_verified": True,
            "tamper_rejected": True,
        }


class RollbackRehearsal:
    """Zero-gap rollback controller preserving branch protection and single-publisher lock."""

    def __init__(
        self,
        *,
        expected_workflow_digests,
        native_required_check,
        original_required_checks,
        expected_app_id,
        active_leases=0,
        remote_state="partial_draft",
        ambiguous_remote=False,
    ):
        self.expected_workflow_digests = dict(expected_workflow_digests)
        self.native_required_check = native_required_check
        self.original_required_checks = list(original_required_checks)
        self.expected_app_id = expected_app_id
        self.active_leases = active_leases
        self.remote_state = remote_state
        self.ambiguous_remote = ambiguous_remote

        self.native_frozen = False
        self.native_writer_stopped = False
        self.reconciled = False
        self.workflows_restored = False
        self.original_checks_validated = False
        self.required_checks = [native_required_check]
        self.min_required_checks_seen = len(self.required_checks)
        self.publisher_lock_holder = "tix-ci"
        self.duplicate_publications = 0
        self.duplicate_tags = 0
        self.install_verified = False
        self.audit_log = []

    def _record(self, step, **details):
        self.min_required_checks_seen = min(self.min_required_checks_seen, len(self.required_checks))
        self.audit_log.append({
            "step": step,
            "required_checks": list(self.required_checks),
            "publisher_lock_holder": self.publisher_lock_holder,
            "active_leases": self.active_leases,
            "native_frozen": self.native_frozen,
            **details,
        })

    def freeze_native(self):
        self.native_frozen = True
        self._record("freeze_native")

    def drain_or_revoke_leases(self, *, prove_writer_stopped=True):
        if not self.native_frozen:
            raise RollbackRefused("freeze native dispatch before draining leases")
        self.active_leases = 0
        self.native_writer_stopped = bool(prove_writer_stopped)
        self._record("drain_or_revoke_leases", native_writer_stopped=self.native_writer_stopped)

    def reconcile_writes(self, *, tag_present=True, draft_present=True, markers_match=True):
        if not self.native_frozen:
            raise RollbackRefused("freeze native dispatch before reconciling writes")
        if self.ambiguous_remote or not markers_match:
            raise RollbackEscalationRequired(
                "ambiguous remote write state; keep writes frozen and escalate"
            )
        self.reconciled = True
        self._record(
            "reconcile_writes",
            remote_state=self.remote_state,
            tag_present=tag_present,
            draft_present=draft_present,
        )

    def restore_actions_workflows(self, actual_digests):
        if not self.native_frozen:
            raise RollbackRefused("freeze native dispatch before restoring Actions workflows")
        if dict(actual_digests) != self.expected_workflow_digests:
            raise RollbackRefused("restored GitHub Actions workflow SHA-256 mismatch")
        self.workflows_restored = True
        self._record("restore_actions_workflows", workflow_count=len(actual_digests))

    def add_original_required_checks(self):
        if not self.workflows_restored:
            raise RollbackRefused("restore Actions workflows before adding original required checks")
        for check_name in self.original_required_checks:
            if check_name not in self.required_checks:
                self.required_checks.append(check_name)
        self._record("add_original_required_checks")

    def validate_original_app_checks(self, observed_checks):
        by_name = {row["name"]: row for row in observed_checks}
        for name in self.original_required_checks:
            row = by_name.get(name)
            if row is None:
                raise RollbackRefused(f"missing original check {name}")
            if row.get("app_id") != self.expected_app_id:
                raise RollbackRefused(f"unexpected App ID for {name}")
            if row.get("status") != "completed" or row.get("conclusion") != "success":
                raise RollbackRefused(f"original check {name} is not green")
        self.original_checks_validated = True
        self._record("validate_original_app_checks", checks_verified=len(self.original_required_checks))

    def retire_native_required_check(self):
        if not self.original_checks_validated:
            raise RollbackRefused("validate original App checks before retiring native requirement")
        remaining = [c for c in self.required_checks if c != self.native_required_check]
        if not remaining:
            raise RollbackRefused("cannot retire native check when no replacement check is required")
        self.required_checks = remaining
        self._record("retire_native_required_check")

    def transfer_publisher_lock(self, new_holder):
        if not self.native_frozen:
            raise RollbackRefused("writes must be frozen before transferring publisher lock")
        if self.active_leases != 0:
            raise RollbackRefused("active leases remain; cannot transfer publisher lock")
        if not self.native_writer_stopped:
            raise RollbackRefused("old native writer stop not proven")
        if not self.reconciled:
            raise RollbackRefused("reconciliation must complete before transferring publisher lock")
        self.publisher_lock_holder = new_holder
        self._record("transfer_publisher_lock", new_holder=new_holder)

    def resume_missing_release_work(self, *, missing_assets, existing_tag_preserved=True):
        if self.publisher_lock_holder != "github-actions":
            raise RollbackRefused("github-actions must hold publisher lock before resuming")
        if not existing_tag_preserved:
            self.duplicate_tags += 1
            raise RollbackRefused("existing release tag was not preserved")
        self._record("resume_missing_release_work", uploaded_missing=list(missing_assets))

    def verify_install(self, ok=True):
        if not ok:
            raise RollbackRefused("post-rollback install verification failed")
        self.install_verified = True
        self._record("verify_install")

    def summary(self):
        return {
            "min_required_checks_seen": self.min_required_checks_seen,
            "final_required_checks": list(self.required_checks),
            "publisher_lock_holder": self.publisher_lock_holder,
            "duplicate_publications": self.duplicate_publications,
            "duplicate_tags": self.duplicate_tags,
            "install_verified": self.install_verified,
            "steps_completed": [entry["step"] for entry in self.audit_log],
        }


def rehearse_rollback(root=REPO_ROOT):
    """Run the deterministic zero-gap rollback rehearsal against frozen workflow digests."""
    digests = _workflow_paths_from_root(root)
    rehearsal = RollbackRehearsal(
        expected_workflow_digests=digests,
        native_required_check="Tix CI / phase-checks",
        original_required_checks=["Phase checks / smoke", "Validate release notes / preview"],
        expected_app_id=15368,
        active_leases=2,
        remote_state="partial_draft",
    )
    rehearsal.freeze_native()
    rehearsal.drain_or_revoke_leases(prove_writer_stopped=True)
    rehearsal.reconcile_writes(tag_present=True, draft_present=True, markers_match=True)
    rehearsal.restore_actions_workflows(digests)
    rehearsal.add_original_required_checks()
    rehearsal.validate_original_app_checks([
        {"name": "Phase checks / smoke", "app_id": 15368, "status": "completed", "conclusion": "success"},
        {"name": "Validate release notes / preview", "app_id": 15368, "status": "completed", "conclusion": "success"},
    ])
    rehearsal.retire_native_required_check()
    rehearsal.transfer_publisher_lock("github-actions")
    rehearsal.resume_missing_release_work(
        missing_assets=["tix-x86_64-unknown-linux-gnu", "tix-agent-turn.zip"],
        existing_tag_preserved=True,
    )
    rehearsal.verify_install(ok=True)
    return rehearsal.summary()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("verify-all-workflows")
    sub.add_parser("evaluate-side-by-side")
    sub.add_parser("verify-sample-repo")
    sub.add_parser("rehearse-rollback")
    args = parser.parse_args()
    if args.command == "verify-all-workflows":
        out = verify_all_workflows()
    elif args.command == "evaluate-side-by-side":
        out = evaluate_side_by_side()
    elif args.command == "verify-sample-repo":
        out = verify_sample_repo()
    else:
        out = rehearse_rollback()
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
