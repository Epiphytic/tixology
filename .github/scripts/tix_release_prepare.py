"""Tix CI phase release preparation and preview validation (MCI-08).

Offline subcommands compute release notes, validate preview diffs, and run
self-checks without network access or credentials. Host-side adapter commands
keep GitHub as the repository and PR destination while enforcing private state,
stale-base checks, idempotent retries, and structural guards against duplicate
PRs, tags, or releases.
"""
import argparse
import fcntl
from hashlib import sha256
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release import RELEASE_TAG, bump, checkpoint  # noqa: E402
from tix_event import (  # noqa: E402
    AwaitingPlan,
    LIMIT,
    Superseded,
    Unconfirmed,
    _inspect_dispatch,
    digest,
    requester,
    unique,
)
from tix_shadow import (  # noqa: E402
    Refused,
    check_pull,
    current,
    private,
    require,
    validate_pin,
)

REPO_PATTERN = r"[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*"
OID_PATTERN = r"[a-f0-9]{40}"
ID_PATTERN = r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}"
RELEASE_BRANCH_REF = re.compile(
    r"refs/heads/release/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
)
RELEASE_NOTES_PATH = re.compile(r"releases/v[^/]*\.md")
POST_ALLOWLIST = frozenset(
    {"git/blobs", "git/trees", "git/commits", "git/refs", "pulls", "check-runs"}
)
PR_LABELS_PATH = re.compile(r"issues/[1-9][0-9]*/labels")
BOT_NAME = "github-actions[bot]"
BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
PREVIEW_ACTIONS = frozenset(
    {"opened", "reopened", "synchronize", "labeled", "unlabeled", "ready_for_review"}
)
PHASE_RELEASE_LABEL = "phase-release"


MISSING_OBJECT_MARKERS = (
    "promisor",
    "unable to read",
    "could not read",
    "missing object",
    "bad object",
)


class LocalRepoIncomplete(Exception):
    """Raised when --repo-dir is shallow, partial, or lacks objects/tags needed for preview validation."""


def _raise_git_error(args, exc):
    stderr_text = (exc.stderr or b"").decode("utf-8", errors="replace").lower()
    if any(marker in stderr_text for marker in MISSING_OBJECT_MARKERS):
        raise LocalRepoIncomplete(f"local repo object error during git {args[0]}") from exc
    raise Refused(f"git {args[0]} failed") from exc


def _verify_local_repo_objects(repo_dir, base, tip, releases):
    """Confirm --repo-dir is full (non-shallow, non-partial) and has base, tip, trees, and published tags."""
    root = Path(repo_dir)
    if not root.is_dir():
        raise LocalRepoIncomplete("local repo is missing or shallow")
    shallow = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-shallow-repository"],
        capture_output=True,
        text=True,
        env=_git_env(root),
        timeout=30,
        check=False,
    )
    if shallow.returncode != 0 or shallow.stdout.strip() != "false":
        raise LocalRepoIncomplete("local repo is missing or shallow")
    partial = subprocess.run(
        ["git", "-C", str(root), "config", "--get", "extensions.partialclone"],
        capture_output=True,
        text=True,
        env=_git_env(root),
        timeout=30,
        check=False,
    )
    if partial.returncode == 0 and partial.stdout.strip():
        raise LocalRepoIncomplete("local repo is a partial clone")
    promisor = subprocess.run(
        ["git", "-C", str(root), "config", "--get-regexp", r"^remote\..*\.promisor$"],
        capture_output=True,
        text=True,
        env=_git_env(root),
        timeout=30,
        check=False,
    )
    if promisor.returncode == 0 and any(
        line.strip().lower().endswith("true")
        for line in promisor.stdout.splitlines()
        if line.strip()
    ):
        raise LocalRepoIncomplete("local repo has a promisor remote")
    for label, oid in (("base", base), ("PR head", tip)):
        check = subprocess.run(
            ["git", "-C", str(root), "cat-file", "-e", f"{oid}^{{commit}}"],
            capture_output=True,
            env=_git_env(root),
            timeout=30,
            check=False,
        )
        if check.returncode != 0:
            raise LocalRepoIncomplete(f"local repo lacks {label} commit {oid}")
        tree_check = subprocess.run(
            ["git", "-C", str(root), "cat-file", "-e", f"{oid}^{{tree}}"],
            capture_output=True,
            env=_git_env(root),
            timeout=30,
            check=False,
        )
        if tree_check.returncode != 0:
            raise LocalRepoIncomplete(f"local repo lacks {label} tree {oid}")
    require(isinstance(releases, list))
    for rel in releases:
        require(isinstance(rel, dict) and isinstance(rel.get("tag_name"), str))
        tag = rel["tag_name"]
        if rel.get("draft") or rel.get("prerelease") or not RELEASE_TAG.fullmatch(tag):
            continue
        tag_check = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
            capture_output=True,
            env=_git_env(root),
            timeout=30,
            check=False,
        )
        if tag_check.returncode != 0:
            raise LocalRepoIncomplete(f"local repo lacks published release tag refs/tags/{tag}")


def _git_env(repo_dir, extra=None):
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "safe.directory",
        "GIT_CONFIG_VALUE_0": str(Path(repo_dir).resolve()),
    }
    for key in ("GIT_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_INDEX_FILE"):
        if key in os.environ:
            env[key] = os.environ[key]
    if extra:
        env.update(extra)
    return env


def git_output(repo_dir, *args, input_bytes=None, env=None):
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            input=input_bytes,
            capture_output=True,
            env=_git_env(repo_dir, env),
            timeout=60,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        _raise_git_error(args, exc)
    return proc.stdout.decode("utf-8").rstrip("\n")


def git_bytes(repo_dir, *args):
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            capture_output=True,
            env=_git_env(repo_dir),
            timeout=60,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        _raise_git_error(args, exc)
    return proc.stdout


def matches_release_notes_path(path):
    return isinstance(path, str) and RELEASE_NOTES_PATH.fullmatch(path) is not None


def _has_label(pull):
    labels = pull.get("labels", [])
    require(isinstance(labels, list))
    return any(isinstance(item, dict) and item.get("name") == PHASE_RELEASE_LABEL for item in labels)


def compute_published_tags(repo_dir, releases):
    """Return (tagged_by_sha, published_tag_names, all_release_tag_names)."""
    require(isinstance(releases, list))
    tagged_by_sha = {}
    published_names = set()
    all_names = set()
    for rel in releases:
        require(isinstance(rel, dict) and isinstance(rel.get("tag_name"), str))
        tag = rel["tag_name"]
        if tag:
            all_names.add(tag)
        if rel.get("draft") or rel.get("prerelease") or not RELEASE_TAG.fullmatch(tag):
            continue
        if tag in published_names:
            raise Refused(f"duplicate stable release entry for {tag}")
        published_names.add(tag)
        ref = f"refs/tags/{tag}"
        check = subprocess.run(
            ["git", "-C", str(repo_dir), "show-ref", "--verify", "--quiet", ref],
            env=_git_env(repo_dir),
            timeout=30,
            check=False,
        )
        if check.returncode == 0:
            sha = git_output(repo_dir, "rev-parse", f"{ref}^{{commit}}")
            if sha in tagged_by_sha:
                raise Refused(f"multiple stable releases tag commit {sha}")
            tagged_by_sha[sha] = tag
    return tagged_by_sha, published_names, all_names


def _compute_notes_inner(repo, base, releases, *, repo_dir, reject_existing_tag):
    require(isinstance(repo, str) and re.fullmatch(REPO_PATTERN, repo))
    require(isinstance(base, str) and re.fullmatch(OID_PATTERN, base))
    history = git_output(repo_dir, "rev-list", "--first-parent", "--reverse", base).splitlines()
    require(base in history)
    tagged_by_sha, _published, all_names = compute_published_tags(repo_dir, releases)
    prior, version = checkpoint(history, tagged_by_sha, base)
    if not prior or prior == base:
        raise Refused("expected work after a published stable release")
    previous = "v" + ".".join(map(str, version))
    messages = git_output(repo_dir, "log", "--format=%B%x00", f"{prior}..{base}").split("\0")[:-1]
    tag = "v" + ".".join(map(str, bump(version, (m.lstrip("\n") for m in messages))))
    if reject_existing_tag:
        if tag in all_names:
            raise Refused(f"release {tag} already exists")
        existing = subprocess.run(
            ["git", "-C", str(repo_dir), "show-ref", "--verify", "--quiet", f"refs/tags/{tag}"],
            env=_git_env(repo_dir),
            timeout=30,
            check=False,
        )
        if existing.returncode == 0:
            raise Refused(f"tag refs/tags/{tag} already exists")
    url = f"https://github.com/{repo}"
    lines = [f"# {tag}", "", f"[Changes since {previous}]({url}/compare/{previous}...{base})", ""]
    for row in git_output(
        repo_dir, "log", "--first-parent", "--reverse", "--format=%H %s", f"{prior}..{base}"
    ).splitlines():
        sha, _, title = row.partition(" ")
        lines.append(f"- [{sha[:8]}]({url}/commit/{sha}) {title}")
    notes = "\n".join(lines) + "\n"
    branch = f"release/{tag}"
    commit_message = f"chore(release): complete phase {tag}"
    notes_path = f"releases/{tag}.md"
    base_tree = git_output(repo_dir, "rev-parse", f"{base}^{{tree}}")
    return {
        "tag": tag,
        "previous": previous,
        "prior": prior,
        "base": base,
        "base_tree": base_tree,
        "notes_path": notes_path,
        "notes": notes,
        "notes_sha256": sha256(notes.encode("utf-8")).hexdigest(),
        "branch": branch,
        "commit_message": commit_message,
        "pr_metadata": {
            "base": "main",
            "head": branch,
            "label": PHASE_RELEASE_LABEL,
            "title": commit_message,
            "fill": True,
            "command": f"gh pr create --base main --head {branch} --label {PHASE_RELEASE_LABEL} --fill",
        },
    }


def compute_notes(repo, base, releases, *, repo_dir=None, reject_existing_tag=True):
    """Compute release version, notes, branch, and PR metadata offline."""
    root = Path.cwd() if repo_dir is None else Path(repo_dir)
    return _compute_notes_inner(
        repo, base, releases, repo_dir=root, reject_existing_tag=reject_existing_tag
    )


def compute_tree_sha(repo_dir, base, notes_path, notes_bytes):
    """Compute (blob_sha, tree_sha) without mutating repo_dir's Git store."""
    require(isinstance(base, str) and re.fullmatch(OID_PATTERN, base))
    require(matches_release_notes_path(notes_path))
    require(isinstance(notes_bytes, (bytes, bytearray)))
    root = Path(repo_dir)
    alt_objects = git_output(root, "rev-parse", "--path-format=absolute", "--git-path", "objects")
    existing_alt = os.environ.get("GIT_ALTERNATE_OBJECT_DIRECTORIES")
    if existing_alt:
        alt_objects = alt_objects + os.pathsep + existing_alt
    with tempfile.TemporaryDirectory(prefix="tix-release-tree-") as scratch:
        objects_dir = Path(scratch) / "objects"
        objects_dir.mkdir()
        index_file = Path(scratch) / "index"
        env = {
            "GIT_OBJECT_DIRECTORY": str(objects_dir),
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": alt_objects,
            "GIT_INDEX_FILE": str(index_file),
        }
        blob_sha = git_output(
            root, "hash-object", "-w", "--stdin", input_bytes=bytes(notes_bytes), env=env
        )
        git_output(root, "read-tree", base, env=env)
        git_output(
            root,
            "update-index",
            "--add",
            "--cacheinfo",
            f"100644,{blob_sha},{notes_path}",
            env=env,
        )
        tree_sha = git_output(root, "write-tree", env=env)
    return blob_sha, tree_sha


def validate_preview_offline(
    repo, base, tip, pull, releases, *, repo_dir=None, live_main=None, working_tree=None
):
    """Validate a release-notes preview PR offline against pinned release inputs."""
    root = Path.cwd() if repo_dir is None else Path(repo_dir)
    require(isinstance(repo, str) and re.fullmatch(REPO_PATTERN, repo))
    require(isinstance(base, str) and re.fullmatch(OID_PATTERN, base))
    require(isinstance(tip, str) and re.fullmatch(OID_PATTERN, tip))
    require(isinstance(pull, dict) and pull.get("state") == "open")
    require(type(pull.get("number")) is int and pull["number"] > 0)

    head = pull.get("head")
    pr_base = pull.get("base")
    require(isinstance(head, dict) and isinstance(pr_base, dict))
    require(head.get("sha") == tip and pr_base.get("sha") == base)
    require(pr_base.get("ref") == "main")
    head_repo = head.get("repo")
    base_repo = pr_base.get("repo")
    require(isinstance(head_repo, dict) and isinstance(base_repo, dict))
    require(head_repo.get("full_name") == repo and base_repo.get("full_name") == repo)
    require(
        type(head_repo.get("id")) is int
        and head_repo["id"] > 0
        and head_repo["id"] == base_repo.get("id")
    )
    if live_main is not None and live_main != base:
        raise Refused("stale base: live main does not match PR base")

    # Confirm tip descends from base.
    ancestor = subprocess.run(
        ["git", "-C", str(root), "merge-base", "--is-ancestor", base, tip],
        capture_output=True,
        env=_git_env(root),
        timeout=30,
        check=False,
    )
    if ancestor.returncode == 1:
        raise Refused("PR head does not descend from base")
    if ancestor.returncode != 0:
        raise LocalRepoIncomplete("local repo could not verify PR ancestry")

    info = _compute_notes_inner(repo, base, releases, repo_dir=root, reject_existing_tag=False)
    tag = info["tag"]
    notes_path = info["notes_path"]
    expected_bytes = info["notes"].encode("utf-8")

    if head.get("ref") != f"release/{tag}":
        raise Refused("expected head ref release/" + tag)
    if not _has_label(pull):
        raise Refused("missing required phase-release label")

    # Match phase.py (--no-renames) so renamed docs/ontology/*.ttl files are accepted
    # while renames involving any non-ontology path fail the path allowlist check.
    name_status = git_output(root, "diff", "--no-renames", "--name-status", "-z", base, tip).split("\0")
    i = 0
    files = []
    while i < len(name_status) and name_status[i]:
        status = name_status[i]
        if status.startswith(("R", "C")):
            raise Refused("renamed or copied files are not allowed in release PR")
        i += 1
        require(i < len(name_status))
        files.append(name_status[i])
        i += 1
    if notes_path not in files:
        raise Refused(f"missing expected notes file {notes_path}")
    for path in files:
        if path != notes_path and not (path.startswith("docs/ontology/") and path.endswith(".ttl")):
            raise Refused(f"unexpected file changed in release PR: {path}")

    # Require notes_path to be a regular non-executable file (mode 100644), rejecting symlinks (120000).
    tree_entries = [
        entry
        for entry in git_output(root, "ls-tree", "-z", tip, "--", notes_path).split("\0")
        if entry
    ]
    if not (
        len(tree_entries) == 1
        and tree_entries[0].startswith("100644 blob ")
        and tree_entries[0].endswith("\t" + notes_path)
    ):
        raise Refused("release notes must be a regular 100644 file")

    committed_bytes = git_bytes(root, "cat-file", "blob", f"{tip}:{notes_path}")
    if committed_bytes != expected_bytes:
        raise Refused("release notes are stale or edited")

    if working_tree is not None:
        wt_path = Path(working_tree) / notes_path
        require(wt_path.is_file() and not wt_path.is_symlink())
        if wt_path.read_bytes() != expected_bytes:
            raise Refused("working tree release notes differ from expected bytes")

    return {
        "tag": tag,
        "number": pull["number"],
        "notes_path": notes_path,
        "notes_sha256": info["notes_sha256"],
    }


def _reserve(state, name):
    marker = state / name
    try:
        with marker.open("xb") as handle:
            os.fsync(handle.fileno())
    except FileExistsError:
        raise Refused(f"unresolved previous reservation {name}") from None
    directory = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _live_main(github, expected_base):
    tip = github("git/ref/heads/main")["object"]
    require(tip["type"] == "commit" and tip["sha"] == expected_base)


def _validate_prepare_pin(pin, now):
    allowed = {"repository", "repository_id", "base", "ref", "expires_at", "create_pr"}
    required = allowed - {"create_pr"}
    require(isinstance(pin, dict) and required <= set(pin) <= allowed)
    require(isinstance(pin["repository"], str) and re.fullmatch(REPO_PATTERN, pin["repository"]))
    require(type(pin["repository_id"]) is int and pin["repository_id"] > 0)
    require(isinstance(pin["base"], str) and re.fullmatch(OID_PATTERN, pin["base"]))
    require(pin["ref"] == "refs/heads/main")
    require(type(pin["expires_at"]) is int and now() < pin["expires_at"])
    create_pr = pin.get("create_pr", False)
    require(type(create_pr) is bool)
    return create_pr


def github_api(repository, token):
    """GitHub REST API client structurally incapable of creating tags or releases."""
    require(isinstance(repository, str) and re.fullmatch(REPO_PATTERN, repository))
    require(isinstance(token, str) and token and token.isascii() and token.isprintable())

    def call(path, body=None, *, method="GET", allow_404=False, allow_422=False):
        if method == "POST":
            if path == "git/refs":
                require(isinstance(body, dict) and isinstance(body.get("ref"), str))
                if not RELEASE_BRANCH_REF.fullmatch(body["ref"]):
                    raise Refused("only release/vX.Y.Z branch refs may be created")
            elif path not in POST_ALLOWLIST and not PR_LABELS_PATH.fullmatch(path):
                raise Refused(f"POST {path} is not allowed in prepare/preview adapter")
        elif method != "GET":
            raise Refused(f"unsupported HTTP method {method}")

        endpoint = f"/repos/{repository}" if not path else f"/repos/{repository}/{path}"
        client = http.client.HTTPSConnection("api.github.com", timeout=20)
        try:
            payload = None if body is None else json.dumps(body)
            client.request(
                method,
                endpoint,
                payload,
                {
                    "Authorization": "Bearer " + token,
                    "User-Agent": "tix-release-prepare",
                    "Accept": "application/vnd.github+json",
                    "Content-Type": "application/json",
                },
            )
            response = client.getresponse()
            if response.status == 404 and allow_404:
                response.read()
                return None
            if response.status == 422 and allow_422:
                response.read()
                return None
            expected = (200,) if method == "GET" else (200, 201)
            require(response.status in expected)
            raw = response.read(4 * 1024 * 1024)
            return json.loads(raw, object_pairs_hook=unique)
        finally:
            client.close()

    return call


def github_paginated(github, endpoint, *, per_page=100, max_pages=50):
    sep = "&" if "?" in endpoint else "?"
    items = []
    for page in range(1, max_pages + 1):
        batch = github(f"{endpoint}{sep}per_page={per_page}&page={page}")
        require(isinstance(batch, list))
        items.extend(batch)
        if len(batch) < per_page:
            return items
    raise Refused("pagination limit exceeded")


def _verify_matching_branch_commit(github, branch_sha, expected_base, expected_tree, expected_message):
    commit = github(f"git/commits/{branch_sha}", allow_404=True)
    require(isinstance(commit, dict))
    parents = commit.get("parents")
    require(isinstance(parents, list) and len(parents) == 1 and parents[0].get("sha") == expected_base)
    require(isinstance(commit.get("tree"), dict) and commit["tree"].get("sha") == expected_tree)
    require(commit.get("message") == expected_message)
    return branch_sha


def _ensure_pr_label(github, pr):
    if _has_label(pr):
        return pr
    labels = github(
        f"issues/{pr['number']}/labels",
        {"labels": [PHASE_RELEASE_LABEL]},
        method="POST",
    )
    return {**pr, "labels": labels}


def prepare_release(pin, repo_dir, github, state, *, now=time.time):
    """Prepare one release/vX.Y.Z branch (and optional PR) idempotently."""
    private(state, directory=True)
    create_pr = _validate_prepare_pin(pin, now)
    repo = pin["repository"]
    base = pin["base"]
    root = Path(repo_dir)

    repo_meta = github("")
    require(
        isinstance(repo_meta, dict)
        and repo_meta.get("id") == pin["repository_id"]
        and repo_meta.get("full_name") == repo
    )
    _live_main(github, base)
    releases = github_paginated(github, "releases")
    info = compute_notes(repo, base, releases, repo_dir=root)
    tag = info["tag"]
    branch = info["branch"]
    notes_bytes = info["notes"].encode("utf-8")
    _blob_sha, expected_tree = compute_tree_sha(root, base, info["notes_path"], notes_bytes)

    existing_tag = github(f"git/ref/tags/{tag}", allow_404=True)
    if existing_tag is not None:
        raise Refused(f"tag refs/tags/{tag} already exists on GitHub")

    identity = sha256(
        json.dumps(
            {
                "repository": repo,
                "repository_id": pin["repository_id"],
                "base": base,
                "tag": tag,
                "tree": expected_tree,
                "message": info["commit_message"],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    ref_path = f"git/ref/heads/{branch}"
    existing_ref = github(ref_path, allow_404=True)
    if existing_ref is not None:
        commit_sha = _verify_matching_branch_commit(
            github, existing_ref["object"]["sha"], base, expected_tree, info["commit_message"]
        )
    else:
        _reserve(state, f"branch-{identity}")
        _live_main(github, base)
        require(now() < pin["expires_at"])
        blob = github(
            "git/blobs",
            {"content": info["notes"], "encoding": "utf-8"},
            method="POST",
        )
        tree = github(
            "git/trees",
            {
                "base_tree": info["base_tree"],
                "tree": [
                    {
                        "path": info["notes_path"],
                        "mode": "100644",
                        "type": "blob",
                        "sha": blob["sha"],
                    }
                ],
            },
            method="POST",
        )
        if tree["sha"] != expected_tree:
            raise Refused("remote tree SHA disagrees with offline computation")
        base_date = git_output(root, "show", "-s", "--format=%aI", base)
        author = {"name": BOT_NAME, "email": BOT_EMAIL, "date": base_date}
        commit = github(
            "git/commits",
            {
                "message": info["commit_message"],
                "tree": expected_tree,
                "parents": [base],
                "author": author,
                "committer": author,
            },
            method="POST",
        )
        commit_sha = commit["sha"]
        _live_main(github, base)
        created = github(
            "git/refs",
            {"ref": f"refs/heads/{branch}", "sha": commit_sha},
            method="POST",
            allow_422=True,
        )
        if created is None:
            raced = github(ref_path, allow_404=True)
            require(raced is not None)
            commit_sha = _verify_matching_branch_commit(
                github, raced["object"]["sha"], base, expected_tree, info["commit_message"]
            )

    pull_number = None
    pull_url = None
    if create_pr:
        owner = repo.split("/", 1)[0]
        query = urlencode({"state": "open", "head": f"{owner}:{branch}", "base": "main"})
        open_pulls = github_paginated(github, f"pulls?{query}")
        if len(open_pulls) > 1:
            raise Refused(f"multiple open PRs exist for {branch}")
        if len(open_pulls) == 1:
            pr = open_pulls[0]
            if pr["base"]["sha"] != base or pr["head"]["sha"] != commit_sha:
                raise Refused("existing open PR has stale base or head")
            pr = _ensure_pr_label(github, pr)
        else:
            _reserve(state, f"pr-{identity}")
            _live_main(github, base)
            require(now() < pin["expires_at"])
            pr = github(
                "pulls",
                {
                    "title": info["commit_message"],
                    "head": branch,
                    "base": "main",
                    "body": "",
                },
                method="POST",
            )
            pr = _ensure_pr_label(github, pr)
        pull_number = pr["number"]
        pull_url = pr.get("html_url")

    return {
        "tag": tag,
        "previous": info["previous"],
        "prior": info["prior"],
        "base": base,
        "branch": branch,
        "tree": expected_tree,
        "commit": commit_sha,
        "notes_path": info["notes_path"],
        "notes_sha256": info["notes_sha256"],
        "pull_number": pull_number,
        "pull_url": pull_url,
        "pr_metadata": info["pr_metadata"],
    }


def _approved_preview(pin, plan, now):
    require(
        set(pin)
        == {
            "project",
            "ticket",
            "revision",
            "plan_sha256",
            "repository_id",
            "pr",
            "base",
            "has_phase_release_label",
            "expires_at",
        }
    )
    for name in ("pr", "repository_id", "revision", "expires_at"):
        require(type(pin[name]) is int and pin[name] > 0)
    require(type(pin["has_phase_release_label"]) is bool)
    require(now() < pin["expires_at"])
    fields = {"repository", "head", "tree", "checks", "execution", "execution_sha256", "policy_sha256"}
    require(set(plan) == fields or (set(plan) == fields | {"optional_checks"} and plan["optional_checks"]))
    require(digest(plan) == pin["plan_sha256"] and plan["execution"]["approval"])
    require(re.fullmatch(REPO_PATTERN, plan["repository"]))
    for oid in (pin["base"], plan["head"], plan["tree"]):
        require(re.fullmatch(OID_PATTERN, oid))
    checks = plan["checks"]
    require(1 <= len(checks) <= 32 and all(c["kind"] == "command" for c in checks))
    ids = [c["check_id"] for c in checks]
    require(len(set(ids)) == len(ids))
    for value in (pin["project"], pin["ticket"], *ids):
        require(re.fullmatch(ID_PATTERN, value))
    # Bind label state into every approved check argv so label changes produce a
    # distinct plan_sha256 and server-computed request_id (crates/domain/src/ticket_ci.rs).
    expected_label_arg = "true" if pin["has_phase_release_label"] else "false"
    for check in checks:
        argv = check.get("argv")
        require(isinstance(argv, list) and all(isinstance(a, str) for a in argv))
        flag_positions = [i for i, a in enumerate(argv) if a == "--phase-release-label"]
        require(
            len(flag_positions) == 1
            and flag_positions[0] + 1 < len(argv)
            and argv[flag_positions[0] + 1] == expected_label_arg
        )
    target = dict(pin, head=plan["head"], repository=plan["repository"])
    return target, ids


def _preview_snapshot(pin, plan):
    frozen = {k: pin[k] for k in ("project", "ticket", "revision", "plan_sha256")}
    frozen.update({k: plan[k] for k in ("repository", "tree", "head", "checks", "policy_sha256")})
    frozen.update(state="ready_for_ci", version=1)
    frozen["request_id"] = digest(frozen)
    return frozen


def _check_live_preview(target, expected_label, github):
    _live_main(github, target["base"])
    pr = current(target, github)
    require(pr["base"]["ref"] == "main")
    require(_has_label(pr) == expected_label)


def preview_stale(target, expected_label, github):
    pr = github(f"pulls/{target['pr']}")
    require(pr["number"] == target["pr"] and pr["state"] in ("open", "closed"))
    for ref in ("head", "base"):
        repo = pr[ref]["repo"]
        require(repo and repo["id"] == target["repository_id"] and repo["full_name"] == target["repository"])
        require(re.fullmatch(OID_PATTERN, pr[ref]["sha"]))
    require(isinstance(pr["base"]["ref"], str) and pr["base"]["ref"])
    return (
        pr["state"] == "closed"
        or pr["base"]["ref"] != "main"
        or any(pr[ref]["sha"] != target[ref] for ref in ("head", "base"))
        or _has_label(pr) != expected_label
    )


def admit_preview(pin, plan, secret, signature, raw, github, tix, *, now=time.time):
    """Admit an authenticated release-preview PR webhook delivery to Tix CI."""
    require(len(secret) >= 32 and 0 < len(raw) <= LIMIT)
    expected = "sha256=" + hmac.digest(secret, raw, "sha256").hex()
    require(hmac.compare_digest(expected, signature))
    event = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(event["action"] in PREVIEW_ACTIONS)
    target, ids = _approved_preview(pin, plan, now)
    require(
        event["repository"]["id"] == pin["repository_id"]
        and event["repository"]["full_name"] == plan["repository"]
        and event["number"] == pin["pr"]
    )
    if event["pull_request"]["head"]["sha"] != plan["head"]:
        raise AwaitingPlan()
    check_pull(target, event["pull_request"])
    require(event["pull_request"]["base"]["ref"] == "main")
    require(_has_label(event["pull_request"]) == pin["has_phase_release_label"])

    files = github_paginated(github, f"pulls/{pin['pr']}/files")
    if not any(matches_release_notes_path(item.get("filename")) for item in files):
        return {"status": "skipped", "reason": "no_release_notes_path"}

    commit = github("git/commits/" + plan["head"])
    require(commit["sha"] == plan["head"] and commit["tree"]["sha"] == plan["tree"])
    _check_live_preview(target, pin["has_phase_release_label"], github)

    operation = "preview-v1-" + digest({k: v for k, v in pin.items() if k != "expires_at"})
    args = [
        "request",
        pin["ticket"],
        "--revision",
        str(pin["revision"]),
        "--plan-sha256",
        pin["plan_sha256"],
        "--operation-key",
        operation,
    ]
    for check in ids:
        args.extend(["--check", check])
    require(now() < pin["expires_at"])
    request = tix(*args)
    frozen = _preview_snapshot(pin, plan)
    require(request == frozen)
    try:
        observed = tix("inspect", pin["ticket"], frozen["request_id"])
        if observed["dispatch"]["state"] == "superseded":
            raise Superseded()
        require(
            observed["request"] == frozen
            and observed["dispatch"]["state"] in ("waiting_for_listener", "blocked", "passed")
        )
        _check_live_preview(target, pin["has_phase_release_label"], github)
    except Superseded:
        raise
    except (
        Refused,
        ValueError,
        KeyError,
        TypeError,
        OSError,
        http.client.HTTPException,
        RecursionError,
        subprocess.SubprocessError,
    ):
        raise Unconfirmed(
            f"Inspect preview request {frozen['request_id']} and supersede if stale."
        ) from None
    return frozen["request_id"]


def supersede_preview(pin, plan, key, github, tix, *, now=time.time):
    """Durably supersede a preview request when PR ref, base, state, or label changed."""
    target, ids = _approved_preview(pin, plan, now)
    frozen = _preview_snapshot(pin, plan)
    require(frozen["request_id"] == key)
    ticket = pin["ticket"]
    inspect = lambda: _inspect_dispatch(frozen, ids, plan, ticket, key, tix)
    durable = lambda s: (
        s["state"] == "superseded"
        and type(s.get("superseded_at")) is int
        and s["superseded_at"] > 0
    )

    status = inspect()
    require(preview_stale(target, pin["has_phase_release_label"], github))
    if not durable(status):
        require(now() + 60 < pin["expires_at"])
        try:
            tix("supersede", ticket, key)
        except (Refused, OSError, ValueError, subprocess.SubprocessError):
            pass
        status = inspect()
    if not durable(status):
        raise Unconfirmed(f"Inspect {key}. Preview supersession unconfirmed.")
    active = ("leased", "running", "expired")
    pending = [c["check_id"] for c in status["checks"] if c["state"] in active]
    if pending:
        raise Unconfirmed(f"Inspect {key}. Reconcile active checks {', '.join(pending)}.")
    return [c["run_id"] for c in status["checks"] if c["state"] == "cancelled"]


def report_preview(pin, verify, github, state, *, repo_dir=None):
    """Post a neutral shadow preview check run idempotently with live PR validation."""
    private(state, directory=True)
    validate_pin(pin)
    pr = current(pin, github)
    main_tip = github("git/ref/heads/main")["object"]
    require(main_tip["type"] == "commit" and main_tip["sha"] == pin["base"])
    head = pin["head"]
    commit = github(f"git/commits/{head}")
    require(commit["sha"] == head and commit["tree"]["sha"] == pin["tree"])
    releases = github_paginated(github, "releases")
    root = Path.cwd() if repo_dir is None else Path(repo_dir)
    _verify_local_repo_objects(root, pin["base"], head, releases)
    identity = sha256(json.dumps(pin, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    name = "Tix shadow preview " + identity[:24]
    query = urlencode({"check_name": name, "filter": "all", "per_page": 100})
    listing = github(f"commits/{head}/check-runs?{query}")
    rows = listing["check_runs"]
    require(len(rows) == listing["total_count"] and len(rows) <= 1)
    outcome = verify()
    require(outcome in ("passed", "failed"))
    try:
        validate_preview_offline(
            pin["repository"],
            pin["base"],
            head,
            pr,
            releases,
            repo_dir=repo_dir,
            live_main=main_tip["sha"],
        )
        pr_valid = True
    except Refused:
        pr_valid = False
    if not pr_valid:
        outcome = "failed"
    summary = (
        "Informational Tix release-preview receipt for this commit."
        if pr_valid
        else "Informational Tix release-preview receipt for this commit; live PR validation failed."
    )
    body = {
        "name": name,
        "external_id": identity,
        "head_sha": head,
        "status": "completed",
        "conclusion": "neutral",
        "output": {
            "title": "Shadow preview " + outcome,
            "summary": summary,
        },
    }
    pr_after = current(pin, github)
    _live_main(github, pin["base"])
    require(_has_label(pr_after) == _has_label(pr))
    if rows:
        result = rows[0]
    else:
        _reserve(state, f"preview-{identity}")
        result = github("check-runs", body, method="POST")
    require(
        result["app"]["id"] == pin["app"]
        and all(result[k] == v for k, v in body.items() if k != "output")
        and all(result["output"][k] == v for k, v in body["output"].items())
    )
    require(type(result["id"]) is int and result["id"] > 0)
    return result["id"]


def _clone_fixture_bundle(bundle_path, dest_dir):
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    proc = subprocess.run(
        ["git", "clone", "--quiet", str(bundle_path), str(dest_dir)],
        capture_output=True,
        env=env,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise Refused("git clone fixture bundle failed")


def _self_check(mode, phase_release_label=None):
    fixtures_dir = Path(__file__).with_name("fixtures")
    fixture_path = fixtures_dir / "phase-v1.36.0.json"
    bundle_path = fixtures_dir / "phase-v1.36.0.bundle"
    evidence = json.loads(fixture_path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if mode not in ("prepare", "preview"):
        raise Refused(f"unknown self-check mode {mode}")
    if phase_release_label is not None and mode == "preview":
        require(phase_release_label == ("true" if _has_label(evidence["pull"]) else "false"))
    with tempfile.TemporaryDirectory(prefix="tix-selfcheck-") as scratch:
        repo_dir = Path(scratch) / "repo"
        _clone_fixture_bundle(bundle_path, repo_dir)
        if mode == "prepare":
            info = compute_notes(
                evidence["repository"],
                evidence["pull"]["base"]["sha"],
                [{"tag_name": evidence["previous"]["tag"], "draft": False, "prerelease": False}],
                repo_dir=repo_dir,
                reject_existing_tag=False,
            )
            require(info["tag"] == evidence["release"]["tag_name"])
            require(info["notes_sha256"] == evidence["notes_sha256"])
            return {"mode": "prepare", "tag": info["tag"], "notes_sha256": info["notes_sha256"]}

        require(matches_release_notes_path(f"releases/{evidence['release']['tag_name']}.md"))
        require(not matches_release_notes_path("README.md"))
        head_bytes = (fixtures_dir / "phase-v1.36.0-head.txt").read_bytes()
        objects = Path(scratch) / "objects"
        objects.mkdir()
        alt_objects = git_output(repo_dir, "rev-parse", "--path-format=absolute", "--git-path", "objects")
        env = {
            "GIT_DIR": git_output(repo_dir, "rev-parse", "--absolute-git-dir"),
            "GIT_OBJECT_DIRECTORY": str(objects),
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": alt_objects,
        }
        head = git_output(repo_dir, "hash-object", "-t", "commit", "-w", "--stdin", input_bytes=head_bytes, env=env)
        require(head == evidence["pull"]["head"]["sha"])
        pull = {
            **evidence["pull"],
            "state": "open",
            "head": {**evidence["pull"]["head"], "repo": {"id": 1481722192, "full_name": evidence["repository"]}},
            "base": {**evidence["pull"]["base"], "repo": {"id": 1481722192, "full_name": evidence["repository"]}},
        }
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            checked = validate_preview_offline(
                evidence["repository"],
                evidence["pull"]["base"]["sha"],
                head,
                pull,
                [{"tag_name": evidence["previous"]["tag"], "draft": False, "prerelease": False}],
                repo_dir=repo_dir,
                live_main=evidence["pull"]["base"]["sha"],
            )
        finally:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        return {"mode": "preview", "tag": checked["tag"], "number": checked["number"]}


def _read_private(state, name):
    path = state / name
    private(path)
    return path.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)

    p_self = sub.add_parser("self-check", help="offline locked-container verification")
    p_self.add_argument("--mode", choices=("prepare", "preview"), required=True)
    p_self.add_argument("--phase-release-label", choices=("true", "false"))

    p_notes = sub.add_parser("compute-notes", help="compute release notes offline from JSON releases")
    p_notes.add_argument("--repo", required=True)
    p_notes.add_argument("--base", required=True)
    p_notes.add_argument("--releases", type=Path, required=True)
    p_notes.add_argument("--repo-dir", type=Path, default=Path.cwd())

    p_verify = sub.add_parser("verify-preview", help="validate release preview PR offline")
    p_verify.add_argument("--repo", required=True)
    p_verify.add_argument("--base", required=True)
    p_verify.add_argument("--tip", required=True)
    p_verify.add_argument("--pull", type=Path, required=True)
    p_verify.add_argument("--releases", type=Path, required=True)
    p_verify.add_argument("--live-main")
    p_verify.add_argument("--repo-dir", type=Path, default=Path.cwd())

    p_prep = sub.add_parser("prepare", help="prepare release/vX.Y.Z branch on GitHub")
    p_prep.add_argument("state", type=Path)
    p_prep.add_argument("--repo-dir", type=Path, default=Path.cwd())

    p_admit = sub.add_parser("admit-preview", help="admit a release-preview webhook delivery")
    p_admit.add_argument("state", type=Path)
    p_admit.add_argument("--tix", type=Path, required=True)
    p_admit.add_argument("--profile", required=True)
    p_admit.add_argument("--origin", required=True)

    p_sup = sub.add_parser("supersede-preview", help="supersede a stale release-preview request")
    p_sup.add_argument("state", type=Path)
    p_sup.add_argument("request_id")
    p_sup.add_argument("--tix", type=Path, required=True)
    p_sup.add_argument("--profile", required=True)
    p_sup.add_argument("--origin", required=True)

    p_rep = sub.add_parser("report-preview", help="report a neutral shadow preview check run")
    p_rep.add_argument("state", type=Path)
    p_rep.add_argument("--tix", type=Path, required=True)
    p_rep.add_argument("--profile", required=True)
    p_rep.add_argument("--origin", required=True)
    p_rep.add_argument("--repo-dir", type=Path, default=Path.cwd())

    args = parser.parse_args()
    if args.command == "self-check":
        print(json.dumps(_self_check(args.mode, args.phase_release_label), sort_keys=True))
        return
    if args.command == "compute-notes":
        releases = json.loads(args.releases.read_text(encoding="utf-8"), object_pairs_hook=unique)
        print(json.dumps(compute_notes(args.repo, args.base, releases, repo_dir=args.repo_dir), sort_keys=True))
        return
    if args.command == "verify-preview":
        pull = json.loads(args.pull.read_text(encoding="utf-8"), object_pairs_hook=unique)
        releases = json.loads(args.releases.read_text(encoding="utf-8"), object_pairs_hook=unique)
        result = validate_preview_offline(
            args.repo, args.base, args.tip, pull, releases, repo_dir=args.repo_dir, live_main=args.live_main
        )
        print(json.dumps(result, sort_keys=True))
        return

    state = args.state.absolute()
    private(state, directory=True)
    fd = os.open(state, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if args.command == "prepare":
            pin = json.loads(_read_private(state, "prepare.json"), object_pairs_hook=unique)
            token = _read_private(state, "github.token").decode("ascii").strip()
            gh = github_api(pin["repository"], token)
            print(json.dumps(prepare_release(pin, args.repo_dir, gh, state), sort_keys=True))
            return

        require(args.tix.is_absolute() and re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?", args.origin))
        pin = json.loads(_read_private(state, "admission.json" if args.command != "report-preview" else "pin.json"), object_pairs_hook=unique)
        env = {k: os.environ[k] for k in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME") if k in os.environ}
        env["PATH"] = os.defpath
        command = [args.tix, "--origin", args.origin, "--profile", args.profile]
        token = _read_private(state, "github.token").decode("ascii").strip()

        if args.command == "report-preview":
            from tix_shadow import verify_attempt

            gh = github_api(pin["repository"], token)
            verify = lambda: verify_attempt(pin, command, state / "trust.json", env)
            print(
                json.dumps(
                    {"check_run_id": report_preview(pin, verify, gh, state, repo_dir=args.repo_dir)},
                    sort_keys=True,
                )
            )
            return

        plan = json.loads(_read_private(state, "plan.json"), object_pairs_hook=unique)
        gh = github_api(plan["repository"], token)
        tix = requester(command, pin, env, state)
        if args.command == "supersede-preview":
            jobs = supersede_preview(pin, plan, args.request_id, gh, tix)
            print(json.dumps({"request_id": args.request_id, "cancelled": jobs}, sort_keys=True))
            return

        signature = sys.stdin.buffer.readline(73)
        require(re.fullmatch(rb"sha256=[0-9a-f]{64}\n", signature))
        raw = sys.stdin.buffer.read(LIMIT + 1)
        require(len(raw) <= LIMIT)
        result = admit_preview(pin, plan, _read_private(state, "hook.key"), signature[:-1].decode(), raw, gh, tix)
        if isinstance(result, dict):
            print(json.dumps(result, sort_keys=True))
        else:
            print(json.dumps({"request_id": result}, sort_keys=True))
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except LocalRepoIncomplete as error:
        sys.exit(str(error))
    except Unconfirmed as error:
        sys.exit(str(error))
    except AwaitingPlan:
        sys.exit("Different head. Check the live PR and obtain approval for its current plan.")
    except Superseded:
        sys.exit("Superseded preview request. Check ticket revision and plan before resubmitting.")
    except (Refused, ValueError, KeyError, TypeError, OSError, http.client.HTTPException,
            RecursionError, subprocess.SubprocessError):
        sys.exit("Release preparation or preview operation refused. Reconcile state before retrying.")
