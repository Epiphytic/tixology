"""Resolve a signed implementation artifact through reviewer-controlled Git refs."""
from contextlib import contextmanager
from functools import partial
import json
import os
from pathlib import Path
import re
import tempfile

SLUG = "Epiphytic/tixology"
ORIGIN = f"https://github.com/{SLUG}.git"
FEATURE_BRANCH = re.compile(r"(feat|fix|docs|test|refactor|chore|repair|recover)/[a-zA-Z0-9._/+-]+")


def same_repository_pr(head, run):
    rows = json.loads(run(["gh", "api", "--hostname", "github.com", f"repos/{SLUG}/commits/{head}/pulls"]))
    matches = []
    for row in rows:
        source, target = row["head"], row["base"]
        if (source["sha"] == head
                and (source.get("repo") or {}).get("full_name") == SLUG
                and (target.get("repo") or {}).get("full_name") == SLUG
                and target["ref"] == "main"
                and (row["state"] == "open" or row.get("merged_at"))
                and type(row["number"]) is int and row["number"] > 0
                and FEATURE_BRANCH.fullmatch(source["ref"])):
            matches.append((row["number"], source["ref"], row["state"] == "open"))
    return matches[0] if len(matches) == 1 else None


@contextmanager
def hosted_checkout(head, run):
    """Yield a fresh repo with the verified branch and PR for this exact head."""
    pr = same_repository_pr(head, run)
    if pr is None:
        yield None
        return
    number, branch, is_open = pr
    git_env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("GIT_", "TIXOLOGY_"))
    }
    git_env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    with tempfile.TemporaryDirectory(prefix="tix-native-hosted-review-") as temp:
        tree = Path(temp)
        git = partial(run, cwd=tree, env=git_env)
        git(["git", "init", "--quiet", "--template=", "--object-format=sha1"])
        refs = ["refs/heads/main:refs/remotes/origin/main", f"refs/pull/{number}/head:refs/review/pr"]
        if is_open:
            refs.append(f"refs/heads/{branch}:refs/review/branch")
        try:
            git(["git", "check-ref-format", f"refs/heads/{branch}"])
            git(["git", "fetch", "--no-tags", "--no-recurse-submodules", ORIGIN, *refs], timeout=90)
        except RuntimeError:
            yield None
            return
        if (git(["git", "rev-parse", "refs/review/pr^{commit}"]).strip() != head
                or (is_open and git(["git", "rev-parse", "refs/review/branch^{commit}"]).strip() != head)):
            yield None
            return
        git(["git", "checkout", "--quiet", "--detach", head])
        yield git, tree, branch, number
