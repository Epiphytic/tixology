"""Shared release version, GitHub provenance and compiler input checks."""

import json
import re
import shlex
import subprocess
import sys
import time

from pathlib import Path

SEED = (0, 1, 0)
RELEASE_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
ANGULAR_HEADER = re.compile(r"([a-z]+)(?:\([^()\n]+\))?(!)?: .+")
BREAKING_FOOTER = re.compile(r"(?m)^BREAKING[ -]CHANGE: \S")


# Inputs to cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix.
# The crates have independent locks; only the CLI lock resolves this build.
RELEASE_INPUTS = (
    "src", "crates/cli/src", "crates/identity/src", "crates/workflow/src",
    "crates/code-search/Cargo.toml", "crates/code-search/src", "crates/config-core/Cargo.toml", "crates/config-core/src", "crates/plugin-sdk/Cargo.toml", "crates/plugin-sdk/src", "crates/plugin-harness/Cargo.toml", "crates/plugin-harness/src", "crates/plugin-cloud-gcp/Cargo.toml", "crates/plugin-cloud-gcp/src", "crates/plugin-cloud-cloudflare/Cargo.toml", "crates/plugin-cloud-cloudflare/src", "crates/plugin-sandbox-devcontainer/Cargo.toml", "crates/plugin-sandbox-devcontainer/src", "crates/plugin-sandbox-localvm/Cargo.toml", "crates/plugin-sandbox-localvm/src", "crates/plugin-sandbox-kubernetes/Cargo.toml", "crates/plugin-sandbox-kubernetes/src", "crates/turn-policy/Cargo.toml", "crates/turn-policy/src", "crates/turn-runtime/Cargo.toml", "crates/turn-runtime/src", "crates/ci-ops/Cargo.toml", "crates/ci-ops/src", "crates/ontology-ops/Cargo.toml", "crates/ontology-ops/src", "crates/pool-ops/Cargo.toml", "crates/pool-ops/src", "deploy/native-pool/reviewer-intake.patch", "integrations/native-pool/scheduler_guard.py", "schemas", "plugins/harness/agy/plugin.toml", "plugins/harness/agy/schema.json", "plugins/harness/claude/plugin.toml", "plugins/harness/claude/schema.json", "plugins/harness/codex/plugin.toml", "plugins/harness/codex/schema.json", "plugins/harness/opencode/plugin.toml", "plugins/harness/opencode/schema.json", "plugins/cloud/gcp/plugin.toml", "plugins/cloud/gcp/schema.json", "plugins/cloud/cloudflare/plugin.toml", "plugins/cloud/cloudflare/schema.json", "plugins/sandbox/devcontainer/plugin.toml", "plugins/sandbox/devcontainer/schema.json", "plugins/sandbox/localvm/plugin.toml", "plugins/sandbox/localvm/schema.json", "plugins/sandbox/kubernetes/plugin.toml", "plugins/sandbox/kubernetes/schema.json", "plugins/bridge/github-events/plugin.toml", "plugins/bridge/github-events/schema.json", "plugins/bridge/beads-sync/plugin.toml", "plugins/bridge/beads-sync/schema.json", "plugins/bridge/queue-watcher/plugin.toml", "plugins/bridge/queue-watcher/schema.json",
    "crates/ontology/Cargo.toml", "crates/ontology/src",
    "crates/agent-transport/Cargo.toml", "crates/agent-transport/src",
    "integrations/agent-turn/plugin.json", "integrations/agent-turn/hooks/hooks.json",
    "integrations/agent-turn/scripts/codex_release_launch.py",
    "integrations/agent-turn/scripts/codex_release_registry.py",
    "crates/agentd/Cargo.toml", "crates/agentd/src",
    "crates/agent-host/Cargo.toml", "crates/agent-host/src",
    "crates/agent-journal/Cargo.toml", "crates/agent-journal/src",
    "crates/agent-cloud/Cargo.toml", "crates/agent-cloud/src", "crates/agent-localvm/Cargo.toml", "crates/agent-localvm/src", "crates/agent-kubernetes/Cargo.toml", "crates/agent-kubernetes/src",
    "crates/agent-provider/Cargo.toml", "crates/agent-provider/src",
    "crates/agent-upgrade/Cargo.toml", "crates/agent-upgrade/src",
    "crates/workflow/packages",  # included by crates/workflow/src/lib.rs
    "Cargo.toml", "crates/cli/Cargo.toml", "crates/identity/Cargo.toml", "crates/workflow/Cargo.toml",
    "crates/cli/Cargo.lock", "build.rs", "crates/cli/build.rs", "crates/identity/build.rs",
    ".github/scripts/runner-rust.sh",
    ".cargo/config", ".cargo/config.toml", "rust-toolchain", "rust-toolchain.toml",
    "migrations/0001_initial.sql",  # included by src/lib.rs
    ":(exclude)crates/identity/src/main.rs",  # standalone tixology-sign binary
    ":(exclude)crates/cli/src/federation_tests.rs",
    ":(exclude)crates/cli/src/execution_trace/recovery_tests.rs",
    ":(exclude)crates/cli/src/session/tests.rs",
    ":(exclude)crates/cli/src/retry/approval/tests.rs",
    ":(exclude)crates/cli/src/retry/scenarios.rs",
)


def verify_dep_info(dep_file):
    root = Path(git("rev-parse", "--show-toplevel")).resolve()
    covered = set(git("-C", str(root), "ls-files", "-z", "--", *RELEASE_INPUTS).split("\0"))
    inputs = shlex.split(dep_file.read_text().split(": ", 1)[1])
    local = {p.relative_to(root).as_posix() for name in inputs
             if (p := Path(name).resolve()).is_relative_to(root)}
    if not local or local - covered:
        raise ValueError(f"check CLI release inputs against compiler dependencies: {sorted(local - covered)}")


def severity(message):
    header = ANGULAR_HEADER.fullmatch(message.split("\n", 1)[0])
    if BREAKING_FOOTER.search(message) or (header and header[2]):
        return 2
    return int(bool(header and header[1] == "feat"))


def bump(version, messages):
    major, minor, patch = version
    change = max(map(severity, messages), default=0)
    if change == 2:
        return major + 1, 0, 0
    if change == 1:
        return major, minor + 1, 0
    return major, minor, patch + 1


def checkpoint(history, tagged, before):
    for sha in reversed(history[:history.index(before) + 1]):
        if tag := tagged.get(sha):
            return sha, tuple(map(int, RELEASE_TAG.fullmatch(tag).groups()))
    return None, SEED


def git(*arguments):
    return subprocess.check_output(["git", *arguments], text=True).rstrip("\n")


def github_pages(endpoint):
    return json.loads(subprocess.check_output(
        ["gh", "api", "--paginate", "--slurp", endpoint], text=True
    ))


def published_tags(repo):
    tagged = {}
    for page in github_pages(f"repos/{repo}/releases?per_page=100"):
        for release in page:
            tag = release["tag_name"]
            if release["draft"] or release["prerelease"] or not RELEASE_TAG.fullmatch(tag):
                continue
            ref = f"refs/tags/{tag}"
            if subprocess.run(
                ["git", "show-ref", "--verify", "--quiet", ref], check=False
            ).returncode == 0:
                sha = git("rev-parse", f"{ref}^{{commit}}")
                if sha in tagged:
                    raise ValueError(f"multiple stable releases tag commit {sha}")
                tagged[sha] = tag
    return tagged


def merged_pulls(repo, sha, require_tip):
    # The push event can arrive before GitHub has indexed the merged PR.
    # Every push to protected main must have provenance before we pick a tag.
    for delay in (0, 2, 5, 10, 20):
        if delay:
            time.sleep(delay)
        pages = github_pages(f"repos/{repo}/commits/{sha}/pulls")
        pulls = [
            pull for page in pages for pull in page
            if pull["merged_at"] and pull["base"]["ref"] == "main"
        ]
        if pulls and (not require_tip or any(pull["merge_commit_sha"] == sha for pull in pulls)):
            return pulls
    raise ValueError(f"GitHub has not confirmed the merged PR for {sha}; rerun this release job")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--verify-dep-info":
        sys.exit("usage: release.py --verify-dep-info FILE")
    verify_dep_info(Path(sys.argv[2]))
