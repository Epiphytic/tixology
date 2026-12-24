"""Generate review-only Tix CI conversion policy for MCI-08 workflows."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CONVERT_SCRIPT = ROOT / ".agents/skills/actions-to-tix/scripts/convert.py"
WORKFLOW_PATHS = {
    "prepare-release": ".github/workflows/prepare-release.yml",
    "release-preview": ".github/workflows/release-preview.yml",
}
IMAGE = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8"
PLATFORM = "linux/amd64"
TOOLS = {"python3": "3.12.3", "git": "2.43.0"}
INPUTS = [
    ".github/scripts/tix_release_prepare.py",
    ".github/scripts/release.py",
    ".github/scripts/phase.py",
    ".github/scripts/tix_shadow.py",
    ".github/scripts/tix_event.py",
    ".github/scripts/fixtures/phase-v1.36.0.json",
    ".github/scripts/fixtures/phase-v1.36.0-head.txt",
]
FIXTURES = [
    ".github/scripts/fixtures/phase-v1.36.0.bundle",
]

OBLIGATIONS = {
    "prepare-release": {
        "container": "Replaced mutable ubuntu:24.04 tag with digest-pinned tixology-ci image.",
        "defaults": "No shell in locked guest; direct argv execution only.",
        "env": "GH_TOKEN stays in host-side prepare adapter; never enters guest env.",
        "external-action": "actions/checkout replaced by frozen read-only workspace snapshot.",
        "id": "Step output tag is returned as structured JSON from compute-notes/prepare.",
        "if": "Host adapter enforces pin['ref'] == 'refs/heads/main' and live main == base.",
        "lease-limit": "Split from 20m workflow timeout to 600s offline check timeout (<= 900s).",
        "name": "Mapped to check_id 'prepare-notes-offline'.",
        "permissions": "contents: write isolated to host-side prepare adapter; tags/releases refused.",
        "resolve-platform": "Mapped epiphytic-ci linux/x64 runner label to linux/amd64 profile.",
        "run": "Shell steps translated to direct python3 argv offline self-check.",
        "runs-on": "Bound to linux/amd64 offline profile; host adapter handles GitHub API.",
        "self-hosted-runner": "Replaced epiphytic-ci self-hosted runner binding with digest-pinned linux/amd64 offline profile and host adapter.",
        "steps": "Ordered offline verification steps plus host-side idempotent branch push.",
        "timeout-minutes": "Enforced as 600s check timeout inside ci.lock.json.",
        "unsupported-command": "apt-get, runner-gh.sh, git push replaced by digest image and REST adapter.",
        "uses": "No runtime third-party actions inside locked guest.",
        "with": "fetch-depth: 0 and persist-credentials: false preserved in declared phase-v1.36.0.bundle fixture.",
    },
    "release-preview": {
        "container": "Replaced mutable ubuntu:24.04 tag with digest-pinned tixology-ci image.",
        "env": "GH_TOKEN stays in host-side admit-preview/report-preview adapters only.",
        "external-action": "actions/checkout replaced by frozen PR head snapshot.",
        "if": "Host adapter verifies same-repository open PR against main.",
        "lease-limit": "Split from 20m workflow timeout to 600s offline check timeout (<= 900s).",
        "resolve-platform": "Mapped epiphytic-ci linux/x64 runner label to linux/amd64 profile.",
        "run": "Shell validation replaced by direct python3 argv offline self-check.",
        "runs-on": "Bound to linux/amd64 offline profile; host adapter handles webhooks and checks.",
        "self-hosted-runner": "Replaced epiphytic-ci self-hosted runner binding with digest-pinned linux/amd64 offline profile and host adapter.",
        "steps": "Ordered offline preview validation plus neutral shadow check reporter.",
        "timeout-minutes": "Enforced as 600s check timeout inside ci.lock.json.",
        "unsupported-command": "apt-get and runner-gh.sh replaced by digest image and REST adapter.",
        "uses": "No runtime third-party actions inside locked guest.",
        "with": "PR head ref, fetch-depth: 0 and persist-credentials: false preserved via declared phase-v1.36.0.bundle fixture.",
    },
}


def _file_ordinals(root):
    root = Path(root)
    paths = []
    workflows_dir = root / ".github/workflows"
    if workflows_dir.is_dir():
        paths.extend(p.relative_to(root).as_posix() for p in workflows_dir.iterdir() if p.suffix in (".yml", ".yaml"))
    actions_dir = root / ".github/actions"
    if actions_dir.is_dir():
        for ext in ("action.yml", "action.yaml"):
            paths.extend(p.relative_to(root).as_posix() for p in actions_dir.rglob(ext))
    return {path: index for index, path in enumerate(sorted(set(paths)))}


def discover_rows(root=ROOT):
    """Run read-only actions-to-tix preview and locate MCI-08 job rows."""
    root = Path(root)
    proc = subprocess.run(
        [sys.executable, "-B", str(CONVERT_SCRIPT), str(root)],
        text=True,
        capture_output=True,
        check=True,
    )
    preview = json.loads(proc.stdout)
    ordinals = _file_ordinals(root)
    row_ids = {}
    jobs = {}
    for stem, rel_path in WORKFLOW_PATHS.items():
        file_idx = ordinals[rel_path]
        matches = [job for job in preview["jobs"] if job["file"] == file_idx]
        if len(matches) != 1 or len(matches[0]["rows"]) != 1:
            raise ValueError(f"expected one job row for {rel_path}")
        job = matches[0]
        row_ids[stem] = job["rows"][0]
        jobs[stem] = job
    return {"source": preview["source"], "row_ids": row_ids, "jobs": jobs}


def build_policy(root=ROOT):
    """Build a review-only actions-to-tix policy JSON for prepare-release and release-preview."""
    info = discover_rows(root)
    profiles = {}
    for stem, check_id in (
        ("prepare-release", "prepare-notes-offline"),
        ("release-preview", "preview-notes-offline"),
    ):
        mode = "prepare" if stem == "prepare-release" else "preview"
        row_id = info["row_ids"][stem]
        argv = [
            "python3",
            "-B",
            ".github/scripts/tix_release_prepare.py",
            "self-check",
            "--mode",
            mode,
        ]
        if mode == "preview":
            argv.extend(["--phase-release-label", "true"])
        profiles[row_id] = {
            "version": 1,
            "platform": PLATFORM,
            "image": IMAGE,
            "tools": dict(TOOLS),
            "inputs": list(INPUTS),
            "fixtures": list(FIXTURES),
            "fetch_refs": [],
            "checks": [
                {
                    "check_id": check_id,
                    "version": "1",
                    "argv": argv,
                    "cwd": ".",
                    "timeout": 600,
                }
            ],
        }
    return {"source": info["source"], "profiles": profiles}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    policy = build_policy(args.root)
    if args.out is not None:
        args.out.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        print(json.dumps(policy, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
