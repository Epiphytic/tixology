"""Select the release for a GitHub push to main."""

import json
import os
import re
import shlex
import subprocess
import sys
import time

import yaml
from dataclasses import dataclass
from pathlib import Path

SEED = (0, 1, 0)
WORKFLOW = ".github/workflows/release.yml"
RELEASE_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
ANGULAR_HEADER = re.compile(r"([a-z]+)(?:\([^()\n]+\))?(!)?: .+")
BREAKING_FOOTER = re.compile(r"(?m)^BREAKING[ -]CHANGE: \S")


# Inputs to cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix.
# The crates have independent locks; only the CLI lock resolves this build.
RELEASE_INPUTS = (
    "src", "crates/cli/src", "crates/identity/src", "crates/workflow/src",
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


def paths_changed(base, tip, paths):
    root = git("rev-parse", "--show-toplevel")
    result = subprocess.run(["git", "-C", root, "diff", "--quiet", "--no-ext-diff", "--no-renames",
                             base, tip, "--", *paths])
    if result.returncode in (0, 1):
        return result.returncode == 1
    result.check_returncode()


def verify_dep_info(dep_file):
    root = Path(git("rev-parse", "--show-toplevel")).resolve()
    covered = set(git("-C", str(root), "ls-files", "-z", "--", *RELEASE_INPUTS).split("\0"))
    inputs = shlex.split(dep_file.read_text().split(": ", 1)[1])
    local = {p.relative_to(root).as_posix() for name in inputs
             if (p := Path(name).resolve()).is_relative_to(root)}
    if not local or local - covered:
        raise ValueError(f"check CLI release inputs against compiler dependencies: {sorted(local - covered)}")


def build_recipe(revision):
    if not git("ls-tree", "--full-tree", revision, "--", WORKFLOW):
        return None
    workflow = yaml.load(git("show", f"{revision}:{WORKFLOW}"), Loader=yaml.BaseLoader)
    job = workflow["jobs"]["build"]
    # Capture compiler setup, target images and commands up to the build.
    # Publishing and provenance steps run after the binary already exists.
    steps = []
    for step in job["steps"]:
        steps.append({k: v for k, v in step.items() if k not in ("name", "id")})
        if step.get("id") == "compile" or step.get("name") == "Build and smoke-test release binary":
            break
    else:
        raise ValueError("release workflow build job has no recognized compile step")
    return (workflow.get("env"), workflow.get("defaults"), job.get("env"), job.get("defaults"),
            job.get("container"), job["strategy"]["matrix"], steps)


def release_inputs_changed(base, tip):
    if paths_changed(base, tip, RELEASE_INPUTS):
        return True
    return paths_changed(base, tip, [WORKFLOW]) and build_recipe(base) != build_recipe(tip)


@dataclass(frozen=True)
class Commit:
    sha: str
    pull: int | None
    messages: list[str]
    changes_release: bool = True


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


def plan_release(commits, pushed_count, version=SEED):
    merged_this_push = [commit for commit in commits[-pushed_count:] if commit.pull is not None]
    if not merged_this_push:
        return None
    if len(merged_this_push) > 1:
        raise ValueError("push contains multiple merged PRs and has one attestable push tip")
    if merged_this_push[0].sha != commits[-1].sha:
        raise ValueError("merged PR is behind the push tip and cannot use its provenance")

    if not merged_this_push[0].changes_release:
        return None

    for commit in commits:
        if commit.pull is not None and commit.changes_release:
            version = bump(version, commit.messages)
    return "v" + ".".join(map(str, version))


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


def commits_for(repo, shas):
    rebased_messages = {}
    rebased_bases = {}
    for sha in shas:
        pulls = merged_pulls(repo, sha, require_tip=sha == shas[-1])
        merged = [pull for pull in pulls if pull["merge_commit_sha"] == sha]
        if len(merged) > 1:
            raise ValueError(f"commit {sha} is the merge result of multiple pull requests")
        parents = git("show", "-s", "--format=%P", sha).split()
        messages = git("log", "--format=%B%x00", f"{sha}^1..{sha}").split("\0")[:-1]
        messages = [message.lstrip("\n") for message in messages]
        if not merged:
            for pull in pulls:
                rebased_bases.setdefault(pull["number"], parents[0])
                rebased_messages.setdefault(pull["number"], []).extend(messages)
            yield Commit(sha, None, messages)
            continue
        number = merged[0]["number"]
        if len(parents) == 1:
            messages.extend(rebased_messages.pop(number, []))
        base = rebased_bases.pop(number, parents[0]) if len(parents) == 1 else parents[0]
        yield Commit(sha, number, messages, release_inputs_changed(base, sha))


def main():
    tip = os.environ["GITHUB_SHA"]
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as event:
        before = json.load(event)["before"]

    if not release_inputs_changed(before, tip):
        print("Skipping release: no CLI build inputs changed.")
        return

    history = git("rev-list", "--first-parent", "--reverse", tip).splitlines()
    added = git(
        "log", "--first-parent", "--diff-filter=A", "--format=%H", tip, "--", WORKFLOW
    ).splitlines()
    if not added or before not in history:
        raise ValueError("release workflow requires a push advancing the first-parent history of main")
    shas = history[history.index(added[-1]):]
    pushed_count = min(len(shas), len(history) - history.index(before) - 1)
    if not pushed_count:
        return

    repo = os.environ["GITHUB_REPOSITORY"]
    version = SEED
    if before in shas:
        prior, version = checkpoint(shas, published_tags(repo), before)
        if prior:
            shas = shas[shas.index(prior) + 1:]
    commits = list(commits_for(repo, shas))
    tag = plan_release(commits, pushed_count, version)
    if tag:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
            print(f"tag={tag}", file=outputs)
            print(f"pull={commits[-1].pull}", file=outputs)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--verify-dep-info":
            verify_dep_info(Path(sys.argv[2]))
        else:
            main()
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release selection failed: {error}")
