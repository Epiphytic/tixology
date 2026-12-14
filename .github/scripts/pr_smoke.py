"""Select targeted PR checks from NUL-separated Git paths."""

import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


REPO_ROOT = Path(__file__).resolve().parents[2]
ROOT_RUST = {"Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain", "rust-toolchain.toml"}
CRATE_INPUTS = {"Cargo.toml", "Cargo.lock"}
PLUGIN_TESTS = {
    "qa/agent_turn.py", "qa/test_phased_worker.py", "qa/test_stop_supervisor.py",
    "qa/test_host_lifecycle.py", "qa/native_host_lifecycle.py", "qa/host_lifecycle_service.py",
    "qa/test_other_host_lifecycle.py", "qa/native_other_host_lifecycle.py",
}


def select(paths):
    crates = set()
    for path in paths:
        parts = PurePosixPath(path).parts
        if path in ROOT_RUST or path.startswith(("src/", ".cargo/")):
            crates.add("Cargo.toml")
        elif path.startswith("tests/") and path.endswith(".rs"):
            crates.add("Cargo.toml")
        elif path.startswith("migrations/") and path.endswith(".sql"):
            crates.add("Cargo.toml" if parts[-1] == "0001_initial.sql" else "crates/domain/Cargo.toml")
        elif path.startswith("qa/") and (path.endswith(".rs") or path[3:] in CRATE_INPUTS):
            crates.add("qa/Cargo.toml")
        elif (len(parts) >= 3 and parts[0] == "crates"
              and (path.endswith(".rs") or (len(parts) == 3 and parts[-1] in CRATE_INPUTS)
                   or path.startswith("crates/workflow/packages/"))):
            crate = parts[1]
            if not re.fullmatch(r"[a-zA-Z0-9_-]+", crate):
                raise ValueError(f"invalid crate directory {crate!r}")
            crates.add(f"crates/{crate}/Cargo.toml")

    release = any(path.startswith(".github/") for path in paths)
    plugin = any(path.startswith("integrations/agent-turn/") or path in PLUGIN_TESTS for path in paths)
    return {
        "rust": " ".join(manifest for manifest in sorted(crates) if (REPO_ROOT / manifest).is_file()),
        "release": str(release).lower(),
        "plugin": str(plugin).lower(),
    }


def rust_command(manifest):
    args = ["cargo", "check", "--locked", "--manifest-path", manifest]
    if manifest == "crates/worker/Cargo.toml":
        return [*args, "--target", "wasm32-unknown-unknown"]
    if manifest == "Cargo.toml":
        return [*args, "--all-targets", "--features", "rdf"]
    if manifest in {"crates/workflow/Cargo.toml", "crates/cli/Cargo.toml"}:
        return [*args, "--all-targets", "--features", "workflow-role-preview"]
    return [*args, "--all-targets"]


def main():
    if sys.argv[1:] == ["select"]:
        paths = [os.fsdecode(path) for path in sys.stdin.buffer.read().split(b"\0") if path]
        for name, value in select(paths).items():
            print(f"{name}={value}")
    elif sys.argv[1:] == ["check-rust"]:
        for manifest in os.environ["RUST_MANIFESTS"].split():
            command = rust_command(manifest)
            print("+ " + " ".join(command), flush=True)
            subprocess.run(command, cwd=REPO_ROOT, check=True)
    else:
        raise SystemExit("usage: pr_smoke.py select|check-rust")


if __name__ == "__main__":
    main()
