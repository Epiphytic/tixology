"""Coalesce Dev graph publication on the trusted repository coordinator."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

SHA = re.compile("[0-9a-f]{40}")


def save(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(json.dumps(value, sort_keys=True).encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(tmp, path)
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def coordinate(directory, mode, now, maximum, head, changes, publish):
    """One writer per deployment and Git common directory. Git is the queue."""
    if not 1 <= maximum <= 86400:
        raise ValueError("maximum age must be 1..86400 seconds")
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if directory.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("use a private coordinator directory")
    receipt = directory / "receipt.json"
    with (directory / "writer.lock").open("a") as lock:
        busy = False
        try:
            access = fcntl.LOCK_SH if mode == "status" else fcntl.LOCK_EX
            fcntl.flock(lock, access | fcntl.LOCK_NB)
        except BlockingIOError:
            if mode == "flush":
                raise
            busy = True
        record = json.loads(receipt.read_bytes()) if receipt.exists() else {}
        if not isinstance(record, dict):
            raise ValueError("invalid coordinator receipt")
        last = record.get("last_verified")
        tip = head()
        if not SHA.fullmatch(tip) or (last is not None and not SHA.fullmatch(str(last))):
            raise ValueError("expected complete Git commit IDs")
        pending, boundary = changes(last, tip) if last and last != tip else ([], False)
        interrupted = bool(record.get("attempt"))
        age = max(0, now - min((t for _, t in pending), default=now))
        if interrupted:
            reason = "retry"
        elif not last:
            reason = "initial"
        elif not pending:
            reason = "current"
        elif boundary:
            reason = "phase"
        elif age >= maximum or any(t > now for _, t in pending):
            reason = "overdue"
        else:
            reason = "waiting"
        if busy:
            reason = "busy"
            interrupted = True
        elif mode != "status" and (mode == "flush" or reason not in ("current", "waiting")):
            save(receipt, dict(record, attempt=tip))
            sources = publish(tip)
            if head() != tip:
                raise ValueError("main moved during publication, run tick again")
            record = dict(last_verified=tip, sources=sources, verified_at=int(time.time()))
            save(receipt, record)
            pending, age, interrupted = [], 0, False
            reason = "published"
        return dict(record, busy=busy, active=None if interrupted else record.get("last_verified"),
                    main=tip, pending=[sha for sha, _ in pending], age_seconds=age,
                    reason=reason, max_age_seconds=maximum)


def verified_rows(raw, tip):
    rows = [json.loads(line) for line in raw.splitlines()]
    if (len(rows) != 3 or not re.fullmatch("history-[a-f0-9]{12}", rows[0]["source"])
            or [r["source"] for r in rows[1:]] != ["vocabulary", "specification"]
            or any(r["revision"] != tip or r["result"] not in ("published", "verified")
                   or not re.fullmatch("[a-f0-9]{64}", r["graph_input_sha256"]) for r in rows)):
        raise ValueError("incomplete signed publication readback")
    return [{k: row[k] for k in ("source", "result", "graph_input_sha256")} for row in rows]


def official(url):
    return url.removesuffix(".git").lower() in {
        "git@github.com:epiphytic/tixology", "https://github.com/epiphytic/tixology"
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("tick", "status", "flush"))
    parser.add_argument("--max-age", type=int, default=86400)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--project", required=True)
    args = parser.parse_args()
    if (args.origin, args.project) != ("https://tix.dev.epiphytic.org", "tixology"):
        parser.error("this coordinator targets the tixology Dev project only")
    env = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1", GIT_GRAFT_FILE=os.devnull)

    def git(*cmd):
        return subprocess.check_output(["git", *cmd], env=env, text=True).strip()

    if not official(git("remote", "get-url", "origin")):
        parser.error("use the official Epiphytic/tixology origin")
    repo = git("rev-parse", "--show-toplevel")
    common = Path(git("rev-parse", "--path-format=absolute", "--git-common-dir"))
    if git("rev-parse", "--is-shallow-repository") != "false":
        parser.error("fetch full main history")
    scope = hashlib.sha256((args.origin + "/" + args.project).encode()).hexdigest()[:20]

    def head():
        ref = git("ls-remote", "--exit-code", "origin", "refs/heads/main").split()
        if len(ref) != 2 or ref[1] != "refs/heads/main" or ref[0] != git("rev-parse", "origin/main"):
            raise ValueError("fetch origin main before checking publication")
        return ref[0]

    def changes(last, tip):
        if last not in git("rev-list", "--first-parent", tip).splitlines():
            raise ValueError("verified commit left main history, reconcile manually")
        def log(path):
            return git("log", "--first-parent", "--format=%H %ct", last + ".." + tip,
                       "--", path).splitlines()
        rows = [(sha, int(t)) for sha, t in (s.split() for s in log(":(top,glob)docs/ontology/**/*.ttl"))]
        return rows, bool(log(":(top,glob)releases/v*.md"))

    def publish(tip):
        script = Path(__file__).resolve().with_name("publish_ontology.py")
        output = subprocess.check_output([
            "uv", "run", "--script", script, "--repo", repo, "--revision", tip,
            "--origin", args.origin, "--project", args.project,
        ], env=dict(os.environ, GIT_NO_REPLACE_OBJECTS="1"))
        return verified_rows(output, tip)

    print(json.dumps(coordinate(common / ("ontology-" + scope), args.mode,
                                int(time.time()), args.max_age, head, changes, publish)))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Dev ontology batch pending. {error}") from error
