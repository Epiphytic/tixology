"""MCI-09 release.yml catalog, actions-to-tix conversion policy, and verification."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
CONVERT_SCRIPT = REPO_ROOT / ".agents/skills/actions-to-tix/scripts/convert.py"

WORKFLOW_PATH = ".github/workflows/release.yml"
EXPECTED_RELEASE_DIGEST = "6a24865647b339b84d6bce8cfecdcffdb1472dfbdd9a42e260c786a62462409d"

IMAGE_AMD64 = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8"
IMAGE_UBUNTU_2204 = "ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb"
PLATFORM_AMD64 = "linux/amd64"
TOOLS = {"python3": "3.12.3", "git": "2.43.0"}

SELECT_INPUTS = [
    ".github/scripts/tix_release_publish.py",
    ".github/scripts/release.py",
    ".github/scripts/phase.py",
    ".github/scripts/tix_event.py",
    ".github/scripts/tix_shadow.py",
    ".github/scripts/fixtures/phase-v1.36.0.json",
    ".github/scripts/fixtures/phase-v1.36.0-head.txt",
]
PUBLISH_INPUTS = [
    ".github/scripts/tix_release_publish.py",
    ".github/scripts/release.py",
    ".github/scripts/tix_event.py",
    ".github/scripts/tix_shadow.py",
    ".github/scripts/bundle_codex_release.py",
    ".github/scripts/stage_codex_release.py",
    ".devcontainer/tix-ci/release/statement.py",
]
FIXTURES = [
    ".github/scripts/fixtures/phase-v1.36.0.bundle",
]

BUILD_TARGETS = [
    {
        "target": "x86_64-unknown-linux-gnu",
        "labels": ["self-hosted", "Linux", "X64", "bel-ci"],
        "image": IMAGE_UBUNTU_2204,
        "glibc_baseline": "2.35",
        "blocking_reasons": ["missing_prebuilt_image_and_workspace"],
    },
    {
        "target": "aarch64-unknown-linux-gnu",
        "labels": ["self-hosted", "Linux", "ARM64", "laptop-ci"],
        "image": IMAGE_UBUNTU_2204,
        "glibc_baseline": "2.35",
        "blocking_reasons": ["missing_prebuilt_image_and_workspace"],
    },
    {
        "target": "x86_64-apple-darwin",
        "labels": ["self-hosted", "macOS", "ARM64", "laptop-ci"],
        "image": None,
        "mach_o_check": "lipo -verify_arch x86_64",
        "rosetta_optional": True,
        "blocking_reasons": ["missing_macos_native_and_workspace"],
    },
    {
        "target": "aarch64-apple-darwin",
        "labels": ["self-hosted", "macOS", "ARM64", "laptop-ci"],
        "image": None,
        "mach_o_check": "lipo -verify_arch arm64",
        "rosetta_optional": False,
        "blocking_reasons": ["missing_macos_native_and_workspace"],
    },
]

RELEASE_ADMISSION = {
    "events": ["push"],
    "push": {
        "branches": ["main"],
        "paths": ["releases/v*.md"],
    },
    "workflow_dispatch": False,
    "ref_guard": "refs/heads/main",
    "concurrency": {
        "group": "release-${{ github.sha }}",
        "cancel_in_progress": False,
    },
    "fail_fast": False,
    "permissions": {
        "contents": "write",
        "pull-requests": "read",
        "packages": "read",
        "id-token": "write",
        "attestations": "write",
    },
    "shadow_isolation": True,
}


def load_source_digest(root=REPO_ROOT):
    path = Path(root) / WORKFLOW_PATH
    actual = sha256(path.read_bytes()).hexdigest()
    if actual != EXPECTED_RELEASE_DIGEST:
        raise ValueError(
            f"{WORKFLOW_PATH} digest changed: expected {EXPECTED_RELEASE_DIGEST}, got {actual}"
        )
    return actual


def preview_release(root=REPO_ROOT):
    root = Path(root)
    load_source_digest(root)
    proc = subprocess.run(
        [sys.executable, "-B", str(CONVERT_SCRIPT), str(root), "--workflow", WORKFLOW_PATH],
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)


def _locate_release_jobs(preview):
    matching_files = [
        idx for idx, meta in enumerate(preview["files"])
        if meta.get("sha256") == EXPECTED_RELEASE_DIGEST
    ]
    if len(matching_files) != 1:
        raise ValueError("could not uniquely identify release.yml file ordinal in preview")
    file_idx = matching_files[0]
    release_jobs = sorted(
        (job for job in preview["jobs"] if job["file"] == file_idx),
        key=lambda j: j["position"],
    )
    if len(release_jobs) != 4:
        raise ValueError(f"expected 4 jobs in release.yml, found {len(release_jobs)}")
    return file_idx, {
        "select": release_jobs[0],
        "checks": release_jobs[1],
        "build": release_jobs[2],
        "publish": release_jobs[3],
    }


def build_catalog(root=REPO_ROOT):
    preview = preview_release(root)
    file_idx, jobs = _locate_release_jobs(preview)
    if len(jobs["build"]["rows"]) != 4:
        raise ValueError("expected 4 matrix rows in release/build")
    build_rows = []
    for row_id, spec in zip(jobs["build"]["rows"], BUILD_TARGETS):
        build_rows.append(dict(row_id=row_id, max_checkpoint_seconds=900, **spec))
    return {
        "workflow": WORKFLOW_PATH,
        "file_ordinal": file_idx,
        "workflow_sha256": EXPECTED_RELEASE_DIGEST,
        "source": preview["source"],
        "admission": RELEASE_ADMISSION,
        "jobs": {
            "select": {
                "row_id": jobs["select"]["rows"][0],
                "conversion_status": "converted_offline",
                "max_checkpoint_seconds": 600,
                "image": IMAGE_AMD64,
            },
            "checks": {
                "row_id": jobs["checks"]["rows"][0],
                "reusable": True,
                "conversion_status": "delegated_to_mci07",
                "callee_jobs": jobs["checks"]["callee_jobs"],
            },
            "build": {
                "conversion_status": "missing",
                "rows": build_rows,
            },
            "publish": {
                "row_id": jobs["publish"]["rows"][0],
                "conversion_status": "converted_offline",
                "max_checkpoint_seconds": 600,
                "image": IMAGE_AMD64,
            },
        },
        "rendered_rows": [jobs["select"]["rows"][0], jobs["publish"]["rows"][0]],
        "missing_build_rows": [r["row_id"] for r in build_rows],
    }


def build_policy(root=REPO_ROOT):
    preview = preview_release(root)
    file_idx, jobs = _locate_release_jobs(preview)
    select_row = jobs["select"]["rows"][0]
    publish_row = jobs["publish"]["rows"][0]
    profiles = {
        select_row: {
            "version": 1,
            "platform": PLATFORM_AMD64,
            "image": IMAGE_AMD64,
            "tools": dict(TOOLS),
            "inputs": list(SELECT_INPUTS),
            "fixtures": list(FIXTURES),
            "fetch_refs": [],
            "checks": [
                {
                    "check_id": "release-select-offline",
                    "version": "1",
                    "argv": [
                        "python3", "-B",
                        ".github/scripts/tix_release_publish.py",
                        "self-check", "--mode", "select",
                    ],
                    "cwd": ".",
                    "timeout": 600,
                }
            ],
        },
        publish_row: {
            "version": 1,
            "platform": PLATFORM_AMD64,
            "image": IMAGE_AMD64,
            "tools": dict(TOOLS),
            "inputs": list(PUBLISH_INPUTS),
            "fixtures": [],
            "fetch_refs": [],
            "checks": [
                {
                    "check_id": "release-publish-offline",
                    "version": "1",
                    "argv": [
                        "python3", "-B",
                        ".github/scripts/tix_release_publish.py",
                        "self-check", "--mode", "publish",
                    ],
                    "cwd": ".",
                    "timeout": 600,
                }
            ],
        },
    }
    return {
        "source": preview["source"],
        "profiles": profiles,
        "admission": {str(file_idx): RELEASE_ADMISSION},
    }


def run_conversion(work_dir, root=REPO_ROOT):
    root = Path(root)
    work_dir = Path(work_dir).resolve()
    work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    policy = build_policy(root)
    policy_path = work_dir / "policy.json"
    policy_path.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    bundle_dir = work_dir / "bundle"
    cmd = [
        sys.executable, "-I", "-B", str(CONVERT_SCRIPT), str(root),
        "--workflow", WORKFLOW_PATH,
        "--policy", str(policy_path),
        "--out", str(bundle_dir),
    ]
    first = json.loads(subprocess.check_output(cmd, text=True))
    # Confirm idempotent rerun produces identical digest.
    second = json.loads(subprocess.check_output(cmd, text=True))
    if first["digest"] != second["digest"]:
        raise ValueError("conversion output digest was not idempotent")
    # Confirm --verify accepts the digest.
    subprocess.run([*cmd, "--verify", first["digest"]], check=True, capture_output=True)
    # Validate generated workflow Turtle when tix CLI is available.
    tix_check = subprocess.run(
        ["tix", "workflow", "validate", str(bundle_dir / "workflow.ttl")],
        capture_output=True,
        text=True,
    )
    if tix_check.returncode != 0:
        raise ValueError(f"workflow.ttl validation failed: {tix_check.stderr}")
    return {
        "source": first["source"],
        "digest": first["digest"],
        "rendered_rows": sorted(first["profiles"].keys()),
        "missing": first["missing"],
        "active": first["active"],
    }


def verify_conversion(root=REPO_ROOT):
    with tempfile.TemporaryDirectory() as tmp:
        result = run_conversion(Path(tmp), root=root)
        catalog = build_catalog(root)
        if set(result["rendered_rows"]) != set(catalog["rendered_rows"]):
            raise ValueError("rendered rows do not match catalog")
        for row in catalog["missing_build_rows"]:
            if row not in result["missing"]:
                raise ValueError(f"expected build row {row} to stay in missing")
        if result["active"] is not False:
            raise ValueError("conversion must remain inactive review-only")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("catalog")
    p_conv = sub.add_parser("convert")
    p_conv.add_argument("--work-dir", type=Path, required=True)
    sub.add_parser("verify-conversion")
    args = parser.parse_args()
    if args.command == "catalog":
        out = build_catalog()
    elif args.command == "convert":
        out = run_conversion(args.work_dir)
    else:
        out = verify_conversion()
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
