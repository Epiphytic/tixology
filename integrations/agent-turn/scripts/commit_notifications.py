"""Bounded local feed of authenticated commits in a shared Git object store."""

from contextlib import closing, contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import sqlite3
import subprocess
import time

from activity import private_file
from assignment import SESSION_CAPABILITY as SESSION, logical_session_selector
from notification_delivery import LedgerCapacityError, OID, PUBLIC_HANDLE, key
from path_policy import COMMIT_DIFF
from tix_command import recovery_options, tix_binary

HORIZON = 24 * 60 * 60
MAX_EVENTS = 1024
MAX_EVENTS_PER_COMMAND = 64
MAX_BYTES = 8 * 1024 * 1024
MAX_GIT_OUTPUT = 512 * 1024
MAX_PATHS = 256
MAX_NOTICES = 4
NOTICE_PATHS = 12
REBASE_WRITE = re.compile(rb" \((?:pick|reword|edit|squash|fixup|continue|merge)\): ")
SCHEMA = """
CREATE TABLE IF NOT EXISTS commits (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, oid TEXT NOT NULL,
    origin TEXT NOT NULL, proof TEXT NOT NULL, created INTEGER NOT NULL,
    UNIQUE(scope, oid, origin)
);
CREATE TABLE IF NOT EXISTS commit_paths (
    sequence INTEGER NOT NULL REFERENCES commits(sequence) ON DELETE CASCADE,
    path TEXT NOT NULL, PRIMARY KEY(path, sequence)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS commit_paths_sequence ON commit_paths(sequence);
CREATE TABLE IF NOT EXISTS commit_sessions (
    namespace TEXT NOT NULL, host_session TEXT NOT NULL, proof_session TEXT NOT NULL,
    PRIMARY KEY(namespace, host_session), UNIQUE(namespace, proof_session)
) WITHOUT ROWID;
"""


def git(root, env, *args, binary="git", deadline=None):
    """Bound both output and elapsed time, including malformed or large objects."""
    deadline = min(time.monotonic() + 1, deadline or float("inf"))
    from git_activity_capture import probe_environment

    with subprocess.Popen([binary, "-C", root, *args], env=probe_environment(env),
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL) as child, selectors.DefaultSelector() as selector:
        try:
            selector.register(child.stdout, selectors.EVENT_READ)
            output = bytearray()
            while selector.select(max(0, deadline - time.monotonic())):
                chunk = os.read(child.stdout.fileno(), min(65536, MAX_GIT_OUTPUT + 1 - len(output)))
                if not chunk:
                    status = child.wait(timeout=max(0, deadline - time.monotonic()))
                    if status:
                        raise subprocess.CalledProcessError(status, "git")
                    return bytes(output)
                output.extend(chunk)
                if len(output) > MAX_GIT_OUTPUT:
                    raise ValueError("Git notification input exceeds its size limit")
                if time.monotonic() >= deadline:
                    break
            raise subprocess.TimeoutExpired("git", 1)
        finally:
            if child.returncode is None:
                child.kill()


def reflog_entries(root, env, ref, binary):
    rows = git(root, env, "reflog", "show", "-n", str(2 * MAX_EVENTS_PER_COMMAND + 8),
               "--format=%H%x00%gs", "-z", ref, binary=binary).rstrip(b"\0").split(b"\0")
    return list(zip(rows[::2], rows[1::2]))


def branch_rebase_start(root, env, ref, token, head, base, binary):
    from git_activity_capture import ref_name

    if ref_name(ref) is None or not ref.startswith(b"refs/heads/"):
        return []
    rows = reflog_entries(root, env, ref.decode("utf-8"), binary)
    finish = token + b" (finish): " + ref + b" onto " + base
    for index, (oid, message) in enumerate(rows[:-1]):
        if oid == head and message == finish:
            return [rows[index + 1][0].decode("ascii"), base.decode("ascii")]
    return []


def capture_commits(root, env, operation, marker, *, binary="git", rebase_context=None):
    """Read worktree-local reflog entries created by this invocation."""
    token = marker.encode("ascii")
    commits = {}
    entries = reflog_entries(root, env, "HEAD", binary)
    start = finish = None
    finish_prefix = b" (finish): returning to "
    for index, (oid, message) in enumerate(entries):
        if not message.startswith(token):
            continue
        action = message[len(token):]
        if action.startswith(finish_prefix):
            finish = (oid, action.removeprefix(finish_prefix))
        if action.startswith(b" (start): ") and index + 1 < len(entries):
            start = (entries[index + 1][0], oid)
        if (operation == "commit" and action.startswith(b": ")
                or operation == "merge" and action.startswith(b": Merge made by ")
                or operation == "rebase" and REBASE_WRITE.match(action)):
            if OID.fullmatch(object_id := oid.decode("ascii")):
                commits[object_id] = None
    if commits and rebase_context is not None and start:
        original, base = start
        if finish:
            # With an explicit branch operand, HEAD can start on another branch.
            # Use the matching target ref update to identify the original tip.
            head, ref = finish
            rebase_context[:] = branch_rebase_start(root, env, ref, token, head, base, binary)
        else:
            rebase_context[:] = [original.decode("ascii"), base.decode("ascii")]
    if len(commits) > MAX_EVENTS_PER_COMMAND:
        raise LedgerCapacityError("commit notification command exceeded its commit limit")
    return list(reversed(commits))


def rebase_state(root, env, binary):
    """Read the active rebase's original tip and onto commit before --continue."""
    directory = Path(os.fsdecode(git(root, env, "rev-parse", "--absolute-git-dir", binary=binary)
                                .removesuffix(b"\n")))
    for name in ("rebase-merge", "rebase-apply"):
        base = directory / name
        if not base.is_dir():
            continue
        result = []
        for file in ("orig-head", "onto"):
            with (base / file).open("rb") as stream:
                value = stream.read(66).removesuffix(b"\n").decode("ascii")
            if not OID.fullmatch(value):
                raise ValueError("invalid Git rebase state")
            result.append(value)
        return result
    return []


def patch_fingerprints(root, env, commits, binary, deadline):
    from git_activity_capture import probe_environment

    if not commits:
        return {}
    raw = git(root, env, "log", "--no-walk=unsorted", "--format=commit %H", "--first-parent",
              "--diff-merges=first-parent", "--no-notes", "--no-show-signature", "--no-ext-diff",
              "--no-textconv", "--no-renames", "--no-color", "--no-indent-heuristic",
              "--diff-algorithm=myers", "--unified=3", "--binary", "-p", *commits, "--",
              binary=binary, deadline=deadline)
    patch_ids = subprocess.run([binary, "-C", root, "patch-id", "--verbatim"], input=raw, capture_output=True,
                               env=probe_environment(env), check=True, timeout=max(0, deadline - time.monotonic()))
    patches = {oid: patch_id for patch_id, oid in (line.split() for line in patch_ids.stdout.splitlines())}
    meta = git(root, env, "show", "--no-notes", "--no-show-signature", "-s",
               "--format=%H%x00%an%x00%ae%x00%s", "-z", *commits, "--", binary=binary,
               deadline=deadline).rstrip(b"\0").split(b"\0")
    return {oid.decode("ascii"): (patches[oid], author, email, subject)
            for oid, author, email, subject in zip(meta[::4], meta[1::4], meta[2::4], meta[3::4])
            if oid in patches}


def material_rebase_commits(root, env, original, base, rewritten, *, binary="git", deadline=None):
    """Suppress unchanged replays, including a peer replaying another session's work."""
    if not (OID.fullmatch(original) and OID.fullmatch(base)):
        raise ValueError("the original Git rebase range is unavailable")
    deadline = deadline or time.monotonic() + 4
    cap = 2 * MAX_EVENTS_PER_COMMAND
    history = git(root, env, "rev-list", f"--max-count={cap + 1}", original, "--not", base, "--",
                  binary=binary, deadline=deadline).decode("ascii").splitlines()
    if len(history) > cap:
        raise LedgerCapacityError("commit notification exceeded its original rebase range limit")
    originals = set(patch_fingerprints(root, env, history, binary, deadline).values())
    current = patch_fingerprints(root, env, rewritten, binary, deadline)
    return [oid for oid in rewritten if oid in current and current[oid] not in originals]


def valid_path(path):
    return (
        1 <= len(path) <= 2048 and PurePosixPath(path).as_posix() == path
        and all(part not in {"", ".", "..", ".git"} for part in path.split("/"))
        and all(char.isprintable() for char in path)
    )


def commit_projection(root, env, oid, *, binary="git", deadline=None):
    if not OID.fullmatch(oid):
        raise ValueError("commit notification requires an exact object ID")
    raw = git(root, env, "show", "-s", "--no-notes", "--no-show-signature",
              "--format=%H%x00%s%x00%an%x00%P", oid, "--", binary=binary, deadline=deadline)
    observed, subject, author, parents = raw.removesuffix(b"\n").split(b"\0")
    if observed.decode("ascii") != oid:
        raise ValueError("notification object is not the expected commit")
    # Disabling rename detection yields both names and includes deleted paths.
    base = (parents.split()[0].decode("ascii"), oid) if parents else ("--root", oid)
    names = git(root, env, "diff-tree", "--no-commit-id", "--no-ext-diff", "--no-textconv",
                "--no-renames", "--name-only", "-z", "-r", *base, "--", binary=binary, deadline=deadline)
    paths = {decoded for path in names.split(b"\0")
             if valid_path(decoded := path.decode("utf-8", errors="surrogateescape"))}
    if len(paths) > MAX_PATHS:
        raise LedgerCapacityError("commit notification exceeded its changed path limit")
    return paths, subject.decode("utf-8", errors="replace")[:200], author.decode("utf-8", errors="replace")[:120]


def authorization(env, mode, scope, items, deadline):
    data = json.dumps(dict(scope=scope, items=items), separators=(",", ":"))
    result = subprocess.run([tix_binary(env), "learn", "commit-origin", mode],
                            input=data, text=True, capture_output=True, check=True,
                            **recovery_options(deadline, env=env))
    return json.loads(result.stdout)


def project_scope(binding):
    # The signed launch binding uses the CLI's canonical origin and project ID.
    return binding["origin"].rstrip("/") + "/projects/" + binding["project"]


def repository_scope(workspace, env, binding):
    common = git(workspace, env, "rev-parse", "--path-format=absolute", "--git-common-dir")
    info = Path(os.fsdecode(common.removesuffix(b"\n"))).stat()
    return key("commit-repository", project_scope(binding), info.st_dev, info.st_ino)


class CommitFeed:
    def __init__(self, ledger, scope):
        self.path = ledger.path.with_name("commit-feed.sqlite3")
        self.scope = scope
        private_file(self.path)
        with self.database() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def database(self, *, write=False):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=0.2)) as db:
            db.execute("PRAGMA foreign_keys = ON")
            pages = MAX_BYTES // db.execute("PRAGMA page_size").fetchone()[0]
            db.execute(f"PRAGMA max_page_count = {pages}")
            try:
                with db:
                    if write:
                        db.execute("BEGIN IMMEDIATE")
                    yield db
            except sqlite3.OperationalError as error:
                if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
                    raise LedgerCapacityError("commit notification feed reached its storage limit") from None
                raise

    def pin(self, namespace, host, session, identity):
        if not PUBLIC_HANDLE.fullmatch(identity):
            raise ValueError("invalid verified notification session")
        namespace = key("commit-session-namespace", namespace)
        host_session = key("commit-host-session", host, session)
        proof_session = key("commit-proof-session", identity)
        with self.database(write=True) as db:
            db.execute("INSERT OR IGNORE INTO commit_sessions VALUES (?, ?, ?)",
                       (namespace, host_session, proof_session))
            return db.execute("""
                SELECT proof_session FROM commit_sessions WHERE namespace = ? AND host_session = ?
                """, (namespace, host_session)).fetchone() == (proof_session,)

    def position(self):
        with self.database() as db:
            row = db.execute("SELECT seq FROM sqlite_sequence WHERE name = 'commits'").fetchone()
        return (row[0] if row else 0) + 1

    def add(self, origin, events):
        now = int(time.time())
        with self.database(write=True) as db:
            db.execute("DELETE FROM commits WHERE created < ?", (now - HORIZON,))
            for oid, proof, paths in events:
                row = db.execute("""
                    INSERT INTO commits(scope, oid, origin, proof, created) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(scope, oid, origin) DO NOTHING RETURNING sequence
                    """, (self.scope, oid, origin, proof, now)).fetchone()
                if row:
                    db.executemany("INSERT INTO commit_paths VALUES (?, ?)",
                                   ((row[0], key(self.scope, path)) for path in paths))
            if db.execute("SELECT count(*) FROM commits").fetchone()[0] > MAX_EVENTS:
                raise LedgerCapacityError("commit notification feed reached its event limit")

    def candidates(self, floor, paths):
        hashes = tuple(key(self.scope, path) for path in paths)
        if not hashes:
            return []
        placeholders = ",".join("?" for _ in hashes)
        with self.database() as db:
            return db.execute(f"""
                SELECT oid, origin, proof FROM commits
                JOIN (
                    SELECT DISTINCT sequence FROM commit_paths
                    WHERE path IN ({placeholders}) AND sequence >= ?
                ) relevant USING(sequence)
                WHERE scope = ? AND created >= ?
                ORDER BY sequence
                """, (*hashes, floor, self.scope, int(time.time()) - HORIZON)).fetchall()


def enabled(activation, env):
    selector = logical_session_selector(env)
    return bool(activation and activation["host"] in {"codex", "claude"}
                and selector and activation.get("notification_selector") == selector)


def publish(real, cwd, env, operation, marker, recovery_range=()):
    """Bind observed commits to the logical session before adding them to the feed."""
    import assignment
    from git_activity_capture import SHIM, try_lock
    from notification_delivery import DeliveryLedger

    shim = env.get(SHIM)
    if not shim:
        return
    fd = try_lock(Path(shim), "running")
    if fd is not None:
        os.close(fd)
        return
    root = Path(os.fsdecode(git(cwd, env, "rev-parse", "--show-toplevel", binary=real)
                           .removesuffix(b"\n"))).resolve()
    activation = assignment.load(env, workspace=root)
    if not enabled(activation, env):
        return
    pin = assignment.session_pin(Path(env[assignment.ACTIVATION]))
    session = assignment.private_json(pin)["session"]
    assignment.validate_local(activation, {"cwd": str(root), "session_id": session}, env)
    rebase_context = list(recovery_range)
    commits = capture_commits(root, env, operation, marker, binary=real,
                              rebase_context=rebase_context if operation == "rebase" else None)
    if not commits:
        return
    deadline = time.monotonic() + 4
    if operation == "rebase":
        if len(rebase_context) != 2:
            return
        commits = material_rebase_commits(root, env, *rebase_context, commits, binary=real, deadline=deadline)
    scope = repository_scope(root, env, activation["binding"])
    projections = []
    for oid in commits:
        paths, _, _ = commit_projection(root, env, oid, binary=real, deadline=deadline)
        if paths:
            projections.append((oid, paths))
    if not projections:
        return
    signed = authorization(env, "sign", scope, [{"oid": oid} for oid, _ in projections], deadline)
    origin, proofs = signed["session"], signed["proofs"]
    if (not PUBLIC_HANDLE.fullmatch(origin) or len(proofs) != len(projections)
            or any(not isinstance(proof, str) or len(proof) > 8192 for proof in proofs)):
        raise ValueError("invalid commit origin result")
    feed = CommitFeed(DeliveryLedger.for_workspace(root), scope)
    if feed.pin(project_scope(activation["binding"]), activation["host"], session, origin):
        feed.add(origin, [(oid, proof, paths) for (oid, paths), proof in zip(projections, proofs)])


def available(root, path):
    target = root / path
    try:
        if target.resolve() != target:
            return False
        if target.exists():
            return target.is_file() and target.stat().st_nlink == 1 and os.access(target, os.R_OK)
        # A deleted file can remain in the session footprint.
        return True
    except (OSError, RuntimeError):
        return False


def deliver(ledger, feed, audience, floor, active, workspace, env, authorize, *, deadline=None):
    from collections import Counter
    from notification_delivery import Change

    deadline = deadline or time.monotonic() + 4
    workspace = workspace.resolve()
    rows = feed.candidates(floor, active)
    pending = set(ledger.pending(audience, (Change("commit", oid, 0, None) for oid, _, _ in rows)))
    counts = Counter(oid for oid, _, _ in rows)
    # Recheck conflicting rows even when an earlier offer has consumed its slot.
    eligible = [row for row in rows
                if counts[row[0]] > 1 or (row[0] in pending and row[1] != audience.session)]
    accepted = []
    for offset in range(0, len(eligible), MAX_EVENTS_PER_COMMAND):
        page = eligible[offset:offset + MAX_EVENTS_PER_COMMAND]
        identities = authorization(
            env, "verify", feed.scope, [{"oid": oid, "proof": proof} for oid, _, proof in page], deadline)
        if len(identities) != len(page):
            raise ValueError("invalid verified commit origin response")
        for (oid, origin, _), verified in zip(page, identities):
            if origin == verified and PUBLIC_HANDLE.fullmatch(origin):
                accepted.append(Change("commit", oid, 0, verified))
    # Record verified conflicts before authorizing any projection.
    ordered = [change for change in accepted if ledger.screen(audience, change)]
    notices = []
    for change in ordered:
        if len(notices) >= MAX_NOTICES or time.monotonic() >= deadline:
            break
        try:
            paths, subject, author = commit_projection(workspace, env, change.subject, deadline=deadline)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        intersect = frozenset(path for path in paths & active if available(workspace, path))
        if not intersect:
            continue
        allowed = frozenset()

        def check(_audience, _change, expires_at):
            nonlocal allowed
            until = min(deadline, time.monotonic() + max(0, expires_at - time.time()))
            try:
                if authorize(intersect, until):
                    allowed = intersect
                elif len(intersect) > 1:
                    allowed = frozenset(path for path in sorted(intersect)
                                        if time.monotonic() < until and authorize(frozenset({path}), until))
            except (OSError, ValueError, subprocess.SubprocessError):
                return False
            return bool(allowed)

        receipt = ledger.offer(audience, change, check)
        if receipt:
            selected = sorted(allowed)[:NOTICE_PATHS]
            notices.append(dict(oid=change.subject, subject=subject, author=author, paths=selected,
                                diff=["git", *COMMIT_DIFF, change.subject, "--", *selected]))
            ledger.confirm(audience, receipt)
    return notices
