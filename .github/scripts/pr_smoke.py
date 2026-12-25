"""Select targeted PR checks from NUL-separated Git paths."""

import functools
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


REPO_ROOT = Path(__file__).resolve().parents[2]
ROOT_RUST = {"Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain", "rust-toolchain.toml"}
CRATE_INPUTS = {"Cargo.toml", "Cargo.lock"}
PROVIDER_SUITE = "qa/provider-conformance/Cargo.toml"
PROVIDER_INPUTS = {
    "agent-cloud", "agent-kubernetes", "agent-localvm", "agent-terraform",
    "agent-provider", "identity",
}
ONTOLOGY_DRIFT_SUITE = "crates/workflow-lean/Cargo.toml"
ONTOLOGY_DRIFT_CRATES = {"config-core", "plugin-sdk"}
ONTOLOGY_BLOB_RE = re.compile(r"https://github\.com/Epiphytic/tixology/blob/main/([^>#\s]+)")
PLUGIN_CRATE_RE = re.compile(r'^crate\s*=\s*"([^"]+)"', re.MULTILINE)
PLUGIN_TESTS = {
    "qa/agent_turn.py", "qa/test_phased_worker.py", "qa/test_stop_supervisor.py",
    "qa/test_host_lifecycle.py", "qa/native_host_lifecycle.py", "qa/host_lifecycle_service.py",
    "qa/test_other_host_lifecycle.py", "qa/native_other_host_lifecycle.py",
}


@functools.lru_cache(maxsize=1)
def _ontology_evidence_paths():
    paths = set()
    ont_root = REPO_ROOT / "docs/ontology"
    for pattern in ("*.ttl", "specification/*.ttl", "history/*.ttl"):
        for ttl in ont_root.glob(pattern):
            try:
                text = ttl.read_text(encoding="utf-8")
            except OSError:
                continue
            paths.update(ONTOLOGY_BLOB_RE.findall(text))
    return frozenset(paths)


@functools.lru_cache(maxsize=1)
def _plugin_linked_rust_paths():
    """Return non-main.rs Rust files attached to plugin- or hook-linked capabilities."""
    linked = set()
    spec_root = REPO_ROOT / "docs/ontology"
    for pattern in ("specification.ttl", "specification/*.ttl"):
        for ttl in spec_root.glob(pattern):
            try:
                text = ttl.read_text(encoding="utf-8")
            except OSError:
                continue
            for block in re.split(r"\n\s*\n", text):
                if "tx:implementedBy" not in block:
                    continue
                impl_part = block.split("tx:implementedBy", 1)[1].split("tx:verifiedBy", 1)[0]
                paths = ONTOLOGY_BLOB_RE.findall(impl_part)
                if any(
                    p.startswith(("plugins/", "crates/plugin-sdk/", "schemas/plugin-manifest/"))
                    or p in {"integrations/agent-turn/hooks/hooks.json", "integrations/agent-turn/hooks.json"}
                    for p in paths
                ):
                    for p in paths:
                        if p.startswith("crates/") and p.endswith(".rs") and not p.endswith("/src/main.rs"):
                            linked.add(p)
    return frozenset(linked)


@functools.lru_cache(maxsize=1)
def _plugin_entrypoint_crate_dirs():
    crate_dirs = set()
    plugins_root = REPO_ROOT / "plugins"
    if not plugins_root.is_dir():
        return frozenset()
    crates_by_pkg = {}
    crates_root = REPO_ROOT / "crates"
    if crates_root.is_dir():
        for cargo in crates_root.glob("*/Cargo.toml"):
            try:
                raw = cargo.read_text(encoding="utf-8")
            except OSError:
                continue
            match = re.search(r'(?ms)^\[package\].*?^name\s*=\s*"([^"]+)"', raw)
            if match:
                crates_by_pkg[match.group(1)] = cargo.parent.name
    for manifest in plugins_root.glob("*/*/plugin.toml"):
        try:
            raw = manifest.read_text(encoding="utf-8")
        except OSError:
            continue
        for pkg in PLUGIN_CRATE_RE.findall(raw):
            if pkg in crates_by_pkg:
                crate_dirs.add(crates_by_pkg[pkg])
    return frozenset(crate_dirs)


def select(paths):
    crates = set()
    plugin_crate_dirs = _plugin_entrypoint_crate_dirs()
    evidence_paths = _ontology_evidence_paths()
    plugin_linked_rust = _plugin_linked_rust_paths()
    for path in paths:
        parts = PurePosixPath(path).parts
        if path in ROOT_RUST or path.startswith(("src/", ".cargo/")):
            crates.add("Cargo.toml")
        elif path.startswith("tests/") and path.endswith(".rs"):
            crates.add("Cargo.toml")
        elif path.startswith("migrations/") and path.endswith(".sql"):
            crates.add("Cargo.toml" if parts[-1] == "0001_initial.sql" else "crates/domain/Cargo.toml")
        elif path.startswith("qa/") and (path.endswith(".rs") or parts[-1] in CRATE_INPUTS):
            # A nested QA package has an independent dependency lock.
            if len(parts) >= 3 and (REPO_ROOT / "qa" / parts[1] / "Cargo.toml").is_file():
                if not re.fullmatch(r"[a-zA-Z0-9_-]+", parts[1]):
                    raise ValueError(f"invalid QA package directory {parts[1]!r}")
                crates.add(f"qa/{parts[1]}/Cargo.toml")
            else:
                crates.add("qa/Cargo.toml")
        elif (len(parts) >= 3 and parts[0] == "crates"
              and (path.endswith(".rs") or (len(parts) == 3 and parts[-1] in CRATE_INPUTS)
                   or path.startswith("crates/workflow/packages/"))):
            crate = parts[1]
            if not re.fullmatch(r"[a-zA-Z0-9_-]+", crate):
                raise ValueError(f"invalid crate directory {crate!r}")
            crates.add(f"crates/{crate}/Cargo.toml")
            if crate in PROVIDER_INPUTS:
                crates.add(PROVIDER_SUITE)
            if crate in ONTOLOGY_DRIFT_CRATES or crate in plugin_crate_dirs or crate.startswith("plugin-"):
                crates.add(ONTOLOGY_DRIFT_SUITE)
        if (path.startswith(("crates/workflow-lean/lean/", "schemas/", "plugins/",
                             "integrations/agent-turn/hooks/", "integrations/agent-turn/scripts/"))
                or (path.startswith("integrations/agent-turn/skills/") and path.endswith("/SKILL.md"))
                or (path.startswith("docs/ontology/") and (path.endswith(".ttl") or path == "docs/ontology/code-links.json"))
                or path in {".tixology/config.toml", "integrations/agent-turn/hooks.json"}
                or path in plugin_linked_rust
                or (path in evidence_paths and not (REPO_ROOT / path).is_file())):
            crates.add(ONTOLOGY_DRIFT_SUITE)

    release = any(path.startswith(".github/")
                  or path == "integrations/agent-turn/skills/devcontainer-setup/assets/Dockerfile"
                  for path in paths)
    plugin = any(path.startswith("integrations/agent-turn/") or path in PLUGIN_TESTS for path in paths)
    return {
        "rust": " ".join(manifest for manifest in sorted(crates) if (REPO_ROOT / manifest).is_file()),
        "release": str(release).lower(),
        "plugin": str(plugin).lower(),
    }


def rust_command(manifest):
    args = ["cargo", "check", "--locked", "--manifest-path", manifest]
    if manifest == "qa/r2-archive/Cargo.toml":
        return ["cargo", "test", "--locked", "--manifest-path", manifest, "--all-targets"]
    if manifest == PROVIDER_SUITE:
        return [*args, "--all-targets", "--all-features"]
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
