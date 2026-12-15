"""Observe enrolled Git commands and sampled Git refs without installing hooks."""

from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata

SHIM = "TIXOLOGY_ACTIVITY_GIT_SHIM"
REAL_GIT = "TIXOLOGY_ACTIVITY_REAL_GIT"
NAMESPACES = ("refs/heads/", "refs/tags/", "refs/notes/")
OPERATIONS = frozenset("""
    add branch checkout cherry-pick commit diff fetch log merge pull push rebase reset
    restore revert rev-parse show status switch tag
""".split())
REDIRECT = frozenset("""
    GIT_DIR GIT_COMMON_DIR GIT_WORK_TREE GIT_NAMESPACE GIT_IMPLICIT_WORK_TREE
    GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
    GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_CONFIG_SYSTEM
""".split())
INTERVAL = 0.5
OVERFLOW_RECHECK = 5
GIT_TIMEOUT = 0.5
MAX_REFS = 4096
MAX_CHANGES = 128
SAMPLE_BUDGET = 1.0
OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


class ExcludedRef(ValueError):
    pass


def probe_environment(env):
    return {**{key: value for key, value in env.items() if not key.startswith("GIT_")},
            "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
            "GIT_NO_REPLACE_OBJECTS": "1"}


def ref_name(raw):
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if (len(raw) > 1024 or not name.startswith(NAMESPACES) or name.endswith(".")
            or ".." in name or "@" in name
            or any(c.isspace() or unicodedata.category(c) == "Cc" or c in "~^:?*[\\"
                   for c in name)
            or any(not part or part.startswith(".") or part.endswith(".lock")
                   for part in name.split("/"))):
        return None
    return name


def oid(raw):
    value = raw.decode("ascii", errors="replace")
    return value if OID.fullmatch(value) else None


def git_query(binary, cwd, env, *args, timeout=GIT_TIMEOUT):
    completed = subprocess.run(
        [binary, "-C", cwd, *args], env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
    )
    return completed.returncode, completed.stdout.removesuffix(b"\n")


def metadata_path(binary, cwd, env, option):
    status, raw = git_query(binary, cwd, env, "rev-parse", "--path-format=absolute", option)
    if status or not raw:
        raise ValueError("Git checkout metadata is unavailable")
    return Path(os.fsdecode(raw))


def observe_head(binary, cwd, env):
    status, raw = git_query(binary, cwd, env, "symbolic-ref", "-q", "HEAD")
    if status not in (0, 1):
        raise ValueError("Git HEAD is unavailable")
    target = ref_name(raw) if status == 0 and raw.startswith(b"refs/heads/") else None
    if status == 0 and target is None:
        raise ExcludedRef("Git HEAD target is outside the evidence contract")
    status, raw = git_query(binary, cwd, env, "rev-parse", "--verify", "HEAD")
    head = oid(raw) if status == 0 else None
    if head is None and target is None:
        raise ValueError("Git HEAD is unavailable")
    expected = (0, target.encode()) if target else (1, b"")
    if git_query(binary, cwd, env, "symbolic-ref", "-q", "HEAD") != expected:
        raise ValueError("Git HEAD moved while sampling")
    return target, head


def restore(env):
    shim = env.pop(SHIM, None)
    env.pop(REAL_GIT, None)
    if shim:
        env["PATH"] = os.pathsep.join(path for path in env.get("PATH", "").split(os.pathsep)
                                     if path != shim)


def try_lock(directory, key):
    path = directory / ("git-" + key + ".lock")
    fd = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise
    return fd


class RunPresence:
    """Track live participants and invalidate samples spanning a start or exit."""

    def __init__(self, directory, repository, worktree, run):
        self.directory = directory / ("git-runs-" + repository)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.worktree = worktree
        self.key = f"run-{worktree}-{run}"
        self.fd = None
        with self.guard():
            self.fd = try_lock(self.directory, self.key)
            if self.fd is None:
                raise ValueError("Git observer run already exists")
            try:
                self.advance()
            except OSError:
                os.close(self.fd)
                raise

    @contextmanager
    def guard(self):
        fd = os.open(self.directory / "registry", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def advance(self):
        epoch = os.urandom(16)
        for name in ("repository-epoch", "head-" + self.worktree):
            (self.directory / name).write_bytes(epoch)

    def snapshot(self):
        with self.guard():
            repository = (self.directory / "repository-epoch").read_bytes()
            head = (self.directory / ("head-" + self.worktree)).read_bytes()
            head_count = repo_count = 1
            for path in self.directory.glob("git-run-*.lock"):
                key = path.stem.removeprefix("git-")
                if key == self.key:
                    continue
                fd = try_lock(self.directory, key)
                if fd is None:
                    repo_count += 1
                    head_count += key.startswith(f"run-{self.worktree}-")
                else:
                    os.close(fd)
                    path.unlink()
        return (repository, repo_count), (head, head_count)

    def close(self):
        try:
            with self.guard():
                self.advance()
                (self.directory / f"git-{self.key}.lock").unlink()
        finally:
            os.close(self.fd)


class Capture:
    def __init__(self, cwd, env, outbox, run):
        self.cwd = Path(cwd)
        self.outbox = outbox
        self.run = run
        self.directory = outbox.path.parent
        self.real = shutil.which("git", path=env.get("PATH", os.defpath))
        if self.real is None:
            raise ValueError("Git executable is unavailable")
        self.real = os.path.abspath(self.real)
        self.env = probe_environment(env)
        self.checkout = metadata_path(self.real, cwd, self.env, "--show-toplevel")
        metadata = self.checkout.stat()
        self.checkout_identity = (metadata.st_dev, metadata.st_ino)
        common = metadata_path(self.real, cwd, self.env, "--git-common-dir").stat()
        self.repository = hashlib.sha256(f"{common.st_dev}:{common.st_ino}".encode()).hexdigest()
        self.head_key = f"head-{outbox.worktree}"
        self.head_lock = self.repo_lock = None
        self.head = self.refs = None
        self.head_gap = None
        self.excluded_refs = set()
        self.refs_overflow = False
        self.next_shared_poll = 0
        self.head_waited = self.repo_waited = False
        self.failed_since = None
        self.presence = None
        self.previous_presence = None
        self.overlap = False
        self.lost_since = None
        self.stopped = threading.Event()
        self.poll_finished = False
        self.thread = threading.Thread(target=self.poll, daemon=True)
        self.shim = tempfile.TemporaryDirectory(prefix="git-", dir=self.directory)
        self.running = None
        try:
            path = Path(self.shim.name) / "git"
            script = str(Path(__file__).resolve())
            command = shlex.join([sys.executable, "-B", "-E", "-S", script, self.real])
            path.write_text(
                f'#!/bin/sh\n'
                f'if [ -x {shlex.quote(sys.executable)} ] && [ -r {shlex.quote(script)} ]; then\n'
                f'    exec {command} "$@"\n'
                f'fi\nexec {shlex.quote(self.real)} "$@"\n', encoding="utf-8",
            )
            path.chmod(0o700)
            self.running = try_lock(Path(self.shim.name), "running")
            self.presence = RunPresence(self.directory, self.repository, outbox.worktree, run)
            self.sample()
            env.update({SHIM: self.shim.name, REAL_GIT: self.real,
                        "PATH": self.shim.name + os.pathsep + env.get("PATH", os.defpath)})
        except BaseException:
            self.close()
            raise

    def poll(self):
        while not self.stopped.wait(INTERVAL):
            self.sample()
        self.poll_finished = True

    def close(self, *, final=False):
        self.stopped.set()
        if self.thread.is_alive():
            self.thread.join()
        try:
            enqueued = not final or self.sample(final=True)
            if self.presence is not None:
                self.presence.close()
            return enqueued and (self.thread.ident is None or self.poll_finished)
        finally:
            for fd in (self.head_lock, self.repo_lock, self.running):
                if fd is not None:
                    os.close(fd)
            self.shim.cleanup()

    def sample(self, *, final=False):
        now = int(time.time())
        available = True
        try:
            present = self.presence.snapshot()
            events = self.observations(now, present)
            after = self.presence.snapshot()
            if after != present:
                self.head = self.refs = None
                events = [gap("unattributed", now, 1)]
            self.previous_presence = after
        except (OSError, ValueError, subprocess.SubprocessError):
            available = False
            self.head = self.refs = None
            if self.failed_since is not None and not final and self.lost_since is None:
                return
            if self.failed_since is None:
                self.failed_since = now
            events = [gap("unavailable", now, 1, since=self.failed_since)]
        else:
            if self.failed_since is not None:
                events.insert(0, gap("unavailable", now, 1, since=self.failed_since))
        if self.lost_since is not None:
            events.insert(0, gap("unavailable", now, 1, since=self.lost_since))
        try:
            enqueued = self.outbox.record(self.run, events, now)
        except (OSError, sqlite3.Error):
            # The next usable observation cannot span the lost sample.
            self.head = self.refs = None
            if self.lost_since is None:
                self.lost_since = now
            return False
        if enqueued:
            self.lost_since = None
            if available:
                self.failed_since = None
        return enqueued

    def observations(self, now, present):
        metadata = self.checkout.stat()
        if self.checkout_identity != (metadata.st_dev, metadata.st_ino):
            raise ValueError("Git checkout was replaced")
        events = []
        if self.head_lock is None:
            self.head_lock = try_lock(self.directory, self.head_key)
            if self.head_waited != (self.head_lock is None):
                self.head_waited = self.head_lock is None
                events.append(gap("unattributed" if self.head_waited else "restarted", now, 1))
        if self.repo_lock is None:
            self.repo_lock = try_lock(self.directory, self.repository)
            if self.repo_waited and self.repo_lock is not None:
                events.append(gap("restarted", now, 1))
            self.repo_waited = self.repo_lock is None

        current_repo, current_head = present
        previous_repo, previous_head = self.previous_presence or present
        repo_ambiguous = current_repo[1] > 1 or current_repo != previous_repo
        head_ambiguous = current_head[1] > 1 or current_head != previous_head
        overlap = (self.repo_lock is not None and repo_ambiguous
                   or self.head_lock is not None and head_ambiguous)
        if overlap and not self.overlap:
            events.append(gap("unattributed", now, 1))
        self.overlap = overlap
        if repo_ambiguous:
            self.refs = None
        if head_ambiguous:
            self.head = None

        changed = []
        if self.head_lock is not None and current_head[1] == 1:
            try:
                head = observe_head(self.real, self.cwd, self.env)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                reason = "excluded" if isinstance(error, ExcludedRef) else "unavailable"
                if self.head_gap != reason:
                    events.append(gap(reason, now, 1))
                self.head = None
                self.head_gap = reason
            else:
                self.head_gap = None
                if self.head is not None and self.head != head:
                    old_target, old = self.head
                    target, new = head
                    changed.append(dict(ref="HEAD", scope="worktree", old=old, new=new, head=new,
                                        old_target=old_target, new_target=target))
                self.head = head
        if (self.repo_lock is not None and current_repo[1] == 1
                and time.monotonic() >= self.next_shared_poll):
            status, raw = git_query(self.real, self.cwd, self.env, "for-each-ref",
                                    f"--count={MAX_REFS + 1}", "--format=%(objectname) %(refname)",
                                    *NAMESPACES)
            if status:
                raise ValueError("Git refs are unavailable")
            rows = raw.splitlines()
            if len(rows) > MAX_REFS:
                if not self.refs_overflow:
                    events.append(gap("overflow", now, len(rows) - MAX_REFS))
                self.refs_overflow = True
                self.refs = None
                self.next_shared_poll = time.monotonic() + OVERFLOW_RECHECK
            else:
                self.refs_overflow = False
                refs = {}
                excluded = set()
                for row in rows:
                    raw_oid, _, raw_ref = row.partition(b" ")
                    name = ref_name(raw_ref)
                    value = oid(raw_oid)
                    if name is None or value is None:
                        excluded.add(hashlib.sha256(raw_ref).digest())
                    else:
                        refs[name] = value
                newly_excluded = excluded - self.excluded_refs
                if newly_excluded:
                    events.append(gap("excluded", now, len(newly_excluded)))
                self.excluded_refs = excluded
                if self.refs is not None:
                    for name in sorted(self.refs.keys() | refs.keys()):
                        before, after = self.refs.get(name), refs.get(name)
                        if before != after:
                            changed.append(dict(ref=name, scope="repository", old=before, new=after))
                self.refs = refs
        if len(changed) > MAX_CHANGES:
            events.append(gap("overflow", now, len(changed) - MAX_CHANGES))
        deadline = time.monotonic() + SAMPLE_BUDGET
        timestamps = {}
        for payload in changed[:MAX_CHANGES]:
            new = payload["new"]
            if new and new not in timestamps and time.monotonic() < deadline:
                timestamps[new] = self.timestamps(new, deadline)
            if new in timestamps:
                payload.update(timestamps[new])
            events.append(("git_ref_update", payload))
        return events

    def timestamps(self, new, deadline):
        try:
            status, raw = git_query(self.real, self.cwd, self.env, "show", "-s",
                                    "--no-notes", "--no-show-signature", "--format=%at %ct",
                                    new + "^{commit}", "--",
                                    timeout=max(0.001, min(GIT_TIMEOUT, deadline - time.monotonic())))
        except (OSError, subprocess.SubprocessError):
            return {}
        if status == 0 and re.fullmatch(rb"[0-9]{1,16} [0-9]{1,16}", raw):
            author, commit = map(int, raw.split())
            if max(author, commit) <= 9_007_199_254_740_991:
                return dict(author_time=author, commit_time=commit)
        return {}


def gap(reason, now, count, *, since=None):
    return "coverage_gap", {"count": count, "reason": reason,
                            "from": now if since is None else min(since, now), "to": now}


def command_location(args):
    """Identify options that can be interpreted without using command operands."""
    cwd = Path.cwd()
    redirected = False
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("-C", "-c") and index + 1 < len(args):
            if arg == "-C" and args[index + 1]:
                cwd /= args[index + 1]
            if arg == "-c":
                redirected = True
            index += 2
        elif arg.startswith(("--git-dir=", "--work-tree=", "--namespace=", "--config-env=")):
            redirected = True
            index += 1
        elif arg in ("--no-pager", "--paginate", "-P", "-p", "--no-optional-locks",
                     "--no-replace-objects", "--literal-pathspecs"):
            index += 1
        elif arg.startswith("-"):
            return "other", None
        else:
            return arg.replace("-", "_") if arg in OPERATIONS else "other", None if redirected else cwd
    return "other", None if redirected else cwd


def record_command(real, args, status, elapsed):
    import activity

    worktree = os.environ.get(activity.WORKTREE, "")
    run = os.environ.get(activity.RUN, "")
    if not (activity.HEX_ID.fullmatch(worktree) and activity.HEX_ID.fullmatch(run)):
        return
    # A killed launcher leaves an unknown exit record and releases its lock.
    # A shell that inherited the shim must not keep writing to that dead run.
    shim = os.environ.get(SHIM)
    if not shim:
        return
    fd = try_lock(Path(shim), "running")
    if fd is not None:
        os.close(fd)
        return
    outbox = activity.Outbox(activity.state_directory(), worktree, existing=True)
    now = int(time.time())
    operation, cwd = command_location(args)
    payload = dict(operation=operation, outcome="success" if status == 0 else
                   "interrupted" if status < 0 else "failure", elapsed_ms=elapsed)
    if cwd is not None and not REDIRECT.intersection(os.environ):
        env = probe_environment(os.environ)
        try:
            directory = metadata_path(real, cwd, env, "--absolute-git-dir")
            if activity.marker_value(directory, directory.stat()) != worktree:
                return
        except (OSError, ValueError, subprocess.SubprocessError):
            return
        try:
            target, head = observe_head(real, cwd, env)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        else:
            payload.update(ref=target, head=head)
        outbox.record(run, [("git_command", payload)], now)
    else:
        outbox.record(run, [("git_command", payload), gap("unattributed", now, 1)], now)


def main(real, args):
    # Probes, imports of optional collector state, and SQLite work must never
    # replace the underlying Git status or print evidence to the terminal.
    started = time.monotonic()
    operation, cwd = command_location(args)
    command_env = os.environ
    marker = None
    recovery_range = ()
    if (operation in {"commit", "merge", "rebase"} and cwd is not None
            and "TIXOLOGY_MEMORY_SESSION" in os.environ and "TIXOLOGY_HOOK_ACTIVATION" in os.environ
            and not REDIRECT.intersection(os.environ) and "GIT_REFLOG_ACTION" not in os.environ):
        marker = "tix-commit-" + secrets.token_hex(16)
        command_env = {**os.environ, "GIT_REFLOG_ACTION": marker}
        if operation == "rebase" and "--continue" in args:
            try:
                from commit_notifications import rebase_state
                recovery_range = rebase_state(cwd, os.environ, real)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
    try:
        with subprocess.Popen([real, *args], env=command_env) as child:
            def forward(signum, _frame):
                try:
                    child.send_signal(signum)
                except ProcessLookupError:
                    pass

            for signum in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM, signal.SIGQUIT):
                signal.signal(signum, forward)
            status = child.wait()
    except OSError as error:
        print(f"git: {error.strerror}", file=sys.stderr)
        return 127 if isinstance(error, FileNotFoundError) else 126
    elapsed = min(4_294_967_295, int((time.monotonic() - started) * 1000))
    try:
        record_command(real, args, status, elapsed)
    except Exception:
        # A broken collector cannot turn an already completed Git command into a failure.
        pass
    if marker and status == 0:
        try:
            from commit_notifications import publish
            publish(real, cwd, os.environ, operation, marker, recovery_range)
        except Exception:
            print("Tixology could not record the commit notice.", file=sys.stderr)
    if status < 0:
        signum = -status
        if signum not in (signal.SIGKILL, signal.SIGSTOP):
            signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
