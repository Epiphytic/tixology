"""MCI-06 conversion, shadow image pipeline, admission rules, and macOS qualification."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.request import urlretrieve

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONVERTER = ROOT / ".agents/skills/actions-to-tix/scripts/convert.py"
WORKFLOW_CI_IMAGES = ".github/workflows/ci-images.yml"
WORKFLOW_MACOS_EVENTS = ".github/workflows/macos-file-events.yml"
DOCKERFILE_REL = ".github/ci/Dockerfile"
MACOS_PROBE_REL = "qa/macos_file_events.py"
DEFAULT_SHADOW_REPO = "127.0.0.1:5000/shadow/tixology-ci"

SHADOW_PREFIXES = ("127.0.0.1:", "[::1]:", "localhost:", "shadow.invalid/")
PRODUCTION_PREFIXES = (
    "ghcr.io/epiphytic/tixology-ci",
    "ghcr.io/",
    "docker.io/",
    "gcr.io/",
    "registry-1.docker.io/",
)
BUILDX_VERSION = "v0.39.1"
BUILDX_SHA256 = {
    "amd64": "903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4",
    "arm64": "05c88e0f9152825e609a1cdb391faf14d5f94d23d071eaecb87bae69d98da8b8",
}
RUNNER_LABELS = {
    "amd64": ["self-hosted", "Linux", "X64", "bel-ci"],
    "arm64": ["self-hosted", "Linux", "ARM64", "laptop-ci"],
    "darwin/arm64": ["self-hosted", "macOS", "ARM64", "laptop-ci"],
}


def offline_verify_script():
    return """test "$(dpkg --print-architecture)" = "$ARCH"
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
node --version | grep "^v22\\."
python3 -c "import rdflib, yaml, cryptography; assert rdflib.__version__ == \\"7.4.0\\""
env -i HOME=/tmp PATH="$PATH" RUSTUP_HOME="$RUSTUP_HOME" cargo --version
env -i HOME=/tmp PATH="$PATH" WRANGLER_SEND_METRICS=false npx --offline --yes wrangler@4.170.0 --version
if [[ "$ARCH" == amd64 ]]; then "$TIX_WORKFLOW_LEAN" --version | grep -F 4.36.0; fi
"""


def build_policy(source_hash, shadow_repo=DEFAULT_SHADOW_REPO):
    assert_shadow_target(f"{shadow_repo}:probe")

    def builder_profile(arch):
        return {
            "kind": "image-builder",
            "version": 1,
            "platform": f"linux/{arch}",
            "runner_group": "epiphytic-ci",
            "runner_labels": list(RUNNER_LABELS[arch]),
            "recipe": DOCKERFILE_REL,
            "context": "none",
            "offline_verify": True,
            "cleanup_always": True,
            "registry": {
                "mode": "shadow",
                "target": shadow_repo,
                "forbidden_targets": list(PRODUCTION_PREFIXES),
                "credential_broker": "shadow-registry-broker",
            },
            "tools": {"python3": "3.11.0"},
            "inputs": [DOCKERFILE_REL, "docs/ci-migration/images.py"],
            "fixtures": [],
            "fetch_refs": [],
            "checks": [
                {
                    "check_id": f"build-{arch}",
                    "version": "1",
                    "argv": ["python3", "-B", "docs/ci-migration/images.py", "image-pipeline",
                             "--arch", arch, "--phase", "build"],
                    "cwd": ".",
                    "timeout": 900,
                },
                {
                    "check_id": f"verify-offline-{arch}",
                    "version": "1",
                    "argv": ["python3", "-B", "docs/ci-migration/images.py", "image-pipeline",
                             "--arch", arch, "--phase", "verify"],
                    "cwd": ".",
                    "timeout": 600,
                },
                {
                    "check_id": f"publish-shadow-{arch}",
                    "version": "1",
                    "argv": ["python3", "-B", "docs/ci-migration/images.py", "image-pipeline",
                             "--arch", arch, "--phase", "publish"],
                    "cwd": ".",
                    "timeout": 300,
                },
                {
                    "check_id": f"cleanup-{arch}",
                    "version": "1",
                    "argv": ["python3", "-B", "docs/ci-migration/images.py", "image-pipeline",
                             "--arch", arch, "--phase", "cleanup"],
                    "cwd": ".",
                    "timeout": 60,
                },
            ],
        }

    macos_profile = {
        "kind": "host",
        "version": 1,
        "platform": "darwin/arm64",
        "runner_group": "epiphytic-ci",
        "runner_labels": list(RUNNER_LABELS["darwin/arm64"]),
        "volume": "checkout",
        "tools": {"python3": "3.11.0"},
        "inputs": [MACOS_PROBE_REL, ".github/scripts/runner-rust.sh"],
        "fixtures": [],
        "fetch_refs": [],
        "checks": [
            {
                "check_id": "qualify-macos-file-events",
                "version": "1",
                "argv": ["python3", "-B", MACOS_PROBE_REL],
                "cwd": ".",
                "timeout": 900,
            }
        ],
    }

    return {
        "source": source_hash,
        "profiles": {
            "j0r0": builder_profile("amd64"),
            "j0r1": builder_profile("arm64"),
            "j1r0": macos_profile,
        },
        "admission": {
            "0": {
                "events": ["push", "workflow_dispatch"],
                "push": {
                    "branches": ["main"],
                    "paths": [DOCKERFILE_REL, WORKFLOW_CI_IMAGES],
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
            "1": {
                "events": ["workflow_dispatch"],
                "workflow_dispatch": True,
                "ref_guard": "refs/heads/main",
                "concurrency": None,
                "fail_fast": True,
                "permissions": {"contents": "read"},
                "shadow_isolation": False,
            },
        },
    }


def _converter_cmd(repo_root, *extra):
    return [
        sys.executable, "-I", "-B", str(CONVERTER), str(repo_root),
        "--workflow", WORKFLOW_CI_IMAGES,
        "--workflow", WORKFLOW_MACOS_EVENTS,
        *extra,
    ]


def verify_bundle(repo_root, policy_path, out_dir, approved_digest):
    subprocess.run(
        _converter_cmd(repo_root, "--policy", str(policy_path),
                       "--out", str(out_dir), "--verify", approved_digest),
        check=True,
        capture_output=True,
        text=True,
    )


def convert_and_verify(repo_root, work_dir, shadow_repo=DEFAULT_SHADOW_REPO):
    work_dir = Path(work_dir).resolve()
    repo_root = Path(repo_root).resolve()
    if work_dir.is_relative_to(repo_root):
        raise ValueError("work directory must be outside repository root")
    work_dir.mkdir(parents=True, exist_ok=True)
    preview_raw = subprocess.check_output(_converter_cmd(repo_root), text=True)
    preview = json.loads(preview_raw)
    policy = build_policy(preview["source"], shadow_repo=shadow_repo)
    policy_path = work_dir / "policy.json"
    policy_path.write_text(json.dumps(policy, sort_keys=True, separators=(",", ":")))
    out_dir = work_dir / "bundle"
    rendered_raw = subprocess.check_output(
        _converter_cmd(repo_root, "--policy", str(policy_path), "--out", str(out_dir)),
        text=True,
    )
    plan = json.loads(rendered_raw)
    rerun_raw = subprocess.check_output(
        _converter_cmd(repo_root, "--policy", str(policy_path), "--out", str(out_dir)),
        text=True,
    )
    if json.loads(rerun_raw) != plan:
        raise ValueError("conversion rerun was not idempotent")
    verify_bundle(repo_root, policy_path, out_dir, plan["digest"])
    return {
        "plan": plan,
        "policy": policy,
        "policy_path": str(policy_path),
        "out": str(out_dir),
    }


def evaluate_trigger(admission_entry, event):
    name = event.get("event")
    ref = event.get("ref", "")
    changed = event.get("changed_paths", [])
    if name not in admission_entry["events"]:
        return {"admitted": False, "reason": "event_not_allowed"}
    if ref != admission_entry["ref_guard"]:
        return {"admitted": False, "reason": "ref_guard_rejected"}
    if name == "workflow_dispatch":
        return {"admitted": bool(admission_entry["workflow_dispatch"]), "reason": None}
    if name == "push":
        push = admission_entry.get("push")
        if not push:
            return {"admitted": False, "reason": "push_not_configured"}
        branch = ref.removeprefix("refs/heads/")
        if not ref.startswith("refs/heads/") or branch not in push["branches"]:
            return {"admitted": False, "reason": "branch_filtered"}
        if not any(path in push["paths"] for path in changed):
            return {"admitted": False, "reason": "path_filtered"}
        return {"admitted": True, "reason": None}
    return {"admitted": False, "reason": "unsupported_event"}


class ConcurrencyController:
    """Serialize or replace concurrency groups according to workflow policy."""

    def __init__(self):
        self._groups = {}

    def submit(self, group, run_id, *, cancel_in_progress=False):
        state = self._groups.setdefault(group, {"active": None, "queued": None})
        cancelled = None
        replaced = None
        if state["active"] is None:
            state["active"] = run_id
            return {"status": "running", "active": run_id, "cancelled": None, "replaced": None}
        if cancel_in_progress:
            cancelled = state["active"]
            state["active"] = run_id
            return {"status": "running", "active": run_id, "cancelled": cancelled, "replaced": None}
        if state["queued"] is not None:
            replaced = state["queued"]
        state["queued"] = run_id
        return {"status": "queued", "active": state["active"], "cancelled": None, "replaced": replaced}

    def complete(self, group, run_id):
        state = self._groups.setdefault(group, {"active": None, "queued": None})
        if state["active"] != run_id:
            raise ValueError("run is not active in group")
        next_run = state["queued"]
        state["active"] = next_run
        state["queued"] = None
        status = "running" if next_run is not None else "idle"
        return {"status": status, "active": next_run, "queued": None}

    def cancel_active(self, group, run_id):
        state = self._groups.setdefault(group, {"active": None, "queued": None})
        if state["active"] != run_id:
            raise ValueError("run is not active in group")
        next_run = state["queued"]
        state["active"] = next_run
        state["queued"] = None
        return {"status": "cancelled", "active": next_run}


def validate_dockerfile_pins(dockerfile_path):
    data = Path(dockerfile_path).read_bytes()
    text = data.decode("utf-8")
    if "GITHUB_TOKEN" in text:
        raise ValueError("Dockerfile must not reference GITHUB_TOKEN")
    from_lines = [line.strip() for line in text.splitlines() if line.strip().startswith("FROM ")]
    if not from_lines:
        raise ValueError("Dockerfile has no FROM instruction")
    for line in from_lines:
        if ":latest" in line:
            raise ValueError("Dockerfile must not use :latest")
        if not re.fullmatch(r"FROM\s+\S+@sha256:[0-9a-f]{64}(?:\s+AS\s+\w+)?", line):
            raise ValueError("Dockerfile FROM instruction must be pinned by sha256 digest")
    return sha256(data).hexdigest()


def assert_shadow_target(target):
    if not isinstance(target, str) or not target:
        raise ValueError("invalid shadow target")
    if ":latest" in target or "@" in target:
        raise ValueError("shadow target must not use :latest or digest suffix")
    for prefix in PRODUCTION_PREFIXES:
        if target.startswith(prefix):
            raise ValueError(f"refusing production registry target: {prefix}")
    if not any(target.startswith(prefix) for prefix in SHADOW_PREFIXES):
        raise ValueError("shadow target must use loopback or shadow.invalid registry")


def _registry_host(target):
    return target.split("/", 1)[0]


def _run_cancellable(argv, *, env, stdin_bytes=None, cancelled=None, timeout=900, cwd=None):
    deadline = time.monotonic() + timeout
    with subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=cwd,
        start_new_session=True,
    ) as proc:
        if stdin_bytes is not None:
            try:
                proc.stdin.write(stdin_bytes)
            except BrokenPipeError:
                pass
            finally:
                proc.stdin.close()
        while True:
            ret = proc.poll()
            if ret is not None:
                return ret, proc.stdout.read().decode("utf-8", errors="replace"), proc.stderr.read().decode("utf-8", errors="replace")
            if cancelled is not None and cancelled():
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)
                return None, "", "cancelled"
            if time.monotonic() >= deadline:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)
                return 124, "", "timeout"
            time.sleep(0.05)


def _strip_credentials_env(base_env, *, docker_config, arch, allow_registry=False, actor=None, token=None):
    env = {
        k: v for k, v in base_env.items()
        if k not in ("GH_TOKEN", "GITHUB_TOKEN", "SHADOW_TOKEN", "DOCKER_AUTH_CONFIG")
    }
    env["DOCKER_CONFIG"] = str(docker_config)
    env["ARCH"] = arch
    if allow_registry:
        env["PATH"] = f"{docker_config}:{env.get('PATH', os.defpath)}"
        if actor is not None:
            env["SHADOW_ACTOR"] = actor
        if token is not None:
            env["SHADOW_TOKEN"] = token
    return env


def run_image_pipeline(
    *,
    arch,
    recipe,
    shadow_repo=DEFAULT_SHADOW_REPO,
    runner_temp,
    actor,
    token,
    phase="all",
    expected_digest=None,
    cancelled=None,
    fetch_buildx=None,
):
    if arch not in ("amd64", "arm64"):
        raise ValueError("unsupported architecture")
    if phase not in ("all", "build", "verify", "publish", "cleanup"):
        raise ValueError("unsupported phase")
    recipe = Path(recipe)
    recipe_sha = validate_dockerfile_pins(recipe)
    target = f"{shadow_repo}:{arch}-{recipe_sha}"
    assert_shadow_target(target)
    host = _registry_host(shadow_repo)
    docker_config = Path(tempfile.mkdtemp(prefix="docker.", dir=str(runner_temp)))
    os.chmod(docker_config, 0o700)
    built = False
    base_env = os.environ.copy()
    result = {"arch": arch, "phase": phase, "target": target, "outcome": "failed",
              "reason": "unstarted", "digest": None, "cleaned": False}
    try:
        build_env = _strip_credentials_env(base_env, docker_config=docker_config, arch=arch)
        if phase in ("all", "build"):
            rc, _, _ = _run_cancellable(["docker", "buildx", "version"], env=build_env, cancelled=cancelled, timeout=60)
            if rc is None:
                result.update(outcome="cancelled", reason="cancelled")
                return result
            if rc != 0:
                plugin_dir = docker_config / "cli-plugins"
                plugin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                plugin = plugin_dir / "docker-buildx"
                url = f"https://github.com/docker/buildx/releases/download/{BUILDX_VERSION}/buildx-{BUILDX_VERSION}.linux-{arch}"
                if fetch_buildx is not None:
                    fetch_buildx(url, plugin)
                else:
                    urlretrieve(url, plugin)
                actual = sha256(plugin.read_bytes()).hexdigest()
                if actual != BUILDX_SHA256[arch]:
                    result.update(outcome="failed", reason="buildx_checksum_mismatch", cleaned=True)
                    return result
                os.chmod(plugin, 0o700)
                rc, _, _ = _run_cancellable(["docker", "buildx", "version"], env=build_env, cancelled=cancelled, timeout=60)
                if rc is None:
                    result.update(outcome="cancelled", reason="cancelled")
                    return result
                if rc != 0:
                    result.update(outcome="failed", reason="buildx_unavailable", cleaned=True)
                    return result

            built = phase == "all"
            rc, _, _ = _run_cancellable(
                ["docker", "build", "--provenance=false", "--tag", target, "-"],
                env=build_env,
                stdin_bytes=recipe.read_bytes(),
                cancelled=cancelled,
                timeout=900,
            )
            if rc is None:
                result.update(outcome="cancelled", reason="cancelled")
                return result
            if rc != 0:
                result.update(outcome="failed", reason="build_failed")
                return result
            if phase == "build":
                result.update(outcome="passed", reason=None)
                return result

        if phase in ("all", "verify"):
            rc, _, _ = _run_cancellable(
                ["docker", "run", "--rm", "--network", "none", "-e", "ARCH",
                 target, "bash", "-euo", "pipefail", "-c", offline_verify_script()],
                env=build_env,
                cancelled=cancelled,
                timeout=600,
            )
            if rc is None:
                result.update(outcome="cancelled", reason="cancelled")
                return result
            if rc != 0:
                result.update(outcome="failed", reason="offline_verify_failed")
                return result
            if phase == "verify":
                result.update(outcome="passed", reason=None)
                return result

        if phase in ("all", "publish"):
            (docker_config / "config.json").write_text(json.dumps({"credHelpers": {host: "phase"}}))
            helper = docker_config / "docker-credential-phase"
            helper.write_text(f"""#!/usr/bin/env python3
import json, os, sys
if sys.argv[1:] != ["get"] or sys.stdin.read().strip() != {host!r}:
    sys.exit(1)
print(json.dumps({{"Username": os.environ["SHADOW_ACTOR"], "Secret": os.environ["SHADOW_TOKEN"]}}))
""")
            os.chmod(helper, 0o700)
            push_env = _strip_credentials_env(
                base_env, docker_config=docker_config, arch=arch,
                allow_registry=True, actor=actor, token=token,
            )
            rc, out, _ = _run_cancellable(
                ["docker", "push", target],
                env=push_env,
                cancelled=cancelled,
                timeout=300,
            )
            if rc is None:
                result.update(outcome="cancelled", reason="cancelled")
                return result
            if rc != 0:
                result.update(outcome="failed", reason="push_failed")
                return result

            match = re.search(r"digest: (sha256:[a-f0-9]{64}) size: [0-9]+", out)
            if not match:
                result.update(outcome="failed", reason="invalid_digest")
                return result
            digest_value = match.group(1)
            if expected_digest is not None and digest_value != expected_digest:
                result.update(outcome="failed", reason="digest_mismatch", digest=digest_value)
                return result

            result.update(
                outcome="passed",
                reason=None,
                digest=digest_value,
                pin=f"{shadow_repo}@{digest_value}",
            )
            return result

        if phase == "cleanup":
            rm_rc, _, _ = _run_cancellable(["docker", "image", "rm", target], env=build_env, timeout=60)
            result.update(
                outcome="passed" if rm_rc == 0 else "failed",
                reason=None if rm_rc == 0 else "cleanup_failed",
                cleaned=rm_rc == 0,
            )
            return result
    finally:
        if built:
            rm_env = _strip_credentials_env(base_env, docker_config=docker_config, arch=arch)
            rm_rc, _, _ = _run_cancellable(["docker", "image", "rm", target], env=rm_env, timeout=60)
            result["cleaned"] = rm_rc == 0
        shutil.rmtree(docker_config, ignore_errors=True)


def run_image_matrix(
    *,
    recipe,
    shadow_repo=DEFAULT_SHADOW_REPO,
    runner_temp,
    actor,
    token,
    only_arches=None,
    previous=None,
    cancelled=None,
    runner=run_image_pipeline,
):
    rows = dict(previous["rows"]) if previous else {}
    arches = list(only_arches) if only_arches else ["amd64", "arm64"]
    for arch in arches:
        rows[arch] = runner(
            arch=arch,
            recipe=recipe,
            shadow_repo=shadow_repo,
            runner_temp=runner_temp,
            actor=actor,
            token=token,
            cancelled=cancelled,
        )
    outcomes = [rows[a]["outcome"] for a in ("amd64", "arm64") if a in rows]
    if "cancelled" in outcomes:
        overall = "cancelled"
    elif all(o == "passed" for o in outcomes) and len(outcomes) == 2:
        overall = "passed"
    else:
        overall = "failed"
    return {"outcome": overall, "fail_fast": False, "rows": rows}


def qualify_macos(repo_root, *, expected_head=None, probe=None, cancelled=None, timeout=900):
    if platform.system() != "Darwin":
        raise RuntimeError("macOS is required for native FSEvents qualification")
    if platform.machine() != "arm64":
        raise RuntimeError("Apple Silicon arm64 is required for macOS qualification")
    repo_root = Path(repo_root).resolve()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_root, text=True).strip()
    if expected_head is not None and head != expected_head:
        raise ValueError("checked-out HEAD does not match expected revision")
    os_version = subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip()
    probe_path = Path(probe) if probe is not None else repo_root / MACOS_PROBE_REL
    started = time.monotonic()
    rc, out, err = _run_cancellable(
        [sys.executable, "-B", str(probe_path)],
        env=os.environ.copy(),
        cancelled=cancelled,
        timeout=timeout,
        cwd=repo_root,
    )
    elapsed = round(time.monotonic() - started, 3)
    combined = out + "\n" + err
    match = re.search(r"(\d+)/(\d+) native watcher trials passed\.", combined)
    passed = int(match.group(1)) if match else 0
    total = int(match.group(2)) if match else 0
    if rc is None:
        outcome = "cancelled"
    elif rc == 0 and passed == 5 and total == 5:
        outcome = "passed"
    else:
        outcome = "failed"
    return {
        "outcome": outcome,
        "exit_code": rc,
        "os_version": os_version,
        "arch": "arm64",
        "head": head,
        "trials_passed": passed,
        "trials_total": total,
        "elapsed_s": elapsed,
        "output_tail": [line for line in combined.splitlines() if line.strip()][-20:],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    conv = sub.add_parser("convert")
    conv.add_argument("--work-dir", type=Path, required=True)
    conv.add_argument("--shadow-repo", default=DEFAULT_SHADOW_REPO)
    ev = sub.add_parser("evaluate-trigger")
    ev.add_argument("--admission", type=Path, required=True)
    ev.add_argument("--workflow-index", required=True)
    ev.add_argument("--event", required=True)
    ev.add_argument("--ref", required=True)
    ev.add_argument("--changed-path", action="append", default=[])
    pipe = sub.add_parser("image-pipeline")
    pipe.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    pipe.add_argument("--phase", choices=("all", "build", "verify", "publish", "cleanup"), default="all")
    pipe.add_argument("--recipe", type=Path, default=ROOT / DOCKERFILE_REL)
    pipe.add_argument("--shadow-repo", default=DEFAULT_SHADOW_REPO)
    pipe.add_argument("--runner-temp", type=Path,
                      default=Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())))
    pipe.add_argument("--actor", default="shadow-ci")
    pipe.add_argument("--expected-digest")
    mac = sub.add_parser("qualify-macos")
    mac.add_argument("--expected-head")
    args = parser.parse_args()
    if args.command == "convert":
        result = convert_and_verify(ROOT, args.work_dir, shadow_repo=args.shadow_repo)
        print(json.dumps({
            "source": result["plan"]["source"],
            "digest": result["plan"]["digest"],
            "missing": result["plan"]["missing"],
            "profiles": result["plan"]["profiles"],
            "out": result["out"],
        }, sort_keys=True))
    elif args.command == "evaluate-trigger":
        adm = json.loads(args.admission.read_text())[args.workflow_index]
        verdict = evaluate_trigger(adm, {
            "event": args.event, "ref": args.ref, "changed_paths": args.changed_path,
        })
        print(json.dumps(verdict, sort_keys=True))
    elif args.command == "image-pipeline":
        token = os.environ.get("SHADOW_TOKEN", "")
        result = run_image_pipeline(
            arch=args.arch, recipe=args.recipe, shadow_repo=args.shadow_repo,
            runner_temp=args.runner_temp, actor=args.actor, token=token,
            phase=args.phase, expected_digest=args.expected_digest,
        )
        print(json.dumps(result, sort_keys=True))
        raise SystemExit(0 if result["outcome"] == "passed" else 1)
    elif args.command == "qualify-macos":
        result = qualify_macos(ROOT, expected_head=args.expected_head)
        print(json.dumps(result, sort_keys=True))
        raise SystemExit(0 if result["outcome"] == "passed" else 1)


if __name__ == "__main__":
    main()
