#!/usr/bin/env python3
"""Reserve and claim one initial reviewed-build lease through two scoped profiles."""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

WORKFLOW = "https://tixology.dev/workflows/reviewed-build#"
LEASE_SECONDS = 300
MINIMUM_REMAINING_US = 30_000_000
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
SHA256 = re.compile(r"[0-9a-f]{64}")
GRANT = re.compile(r"subagent-[0-9a-f]{64}")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class GuardError(Exception):
    """The guard cannot confirm that a new claim is safe or succeeded."""


@dataclass(frozen=True)
class Dispatch:
    origin: str
    project: str
    phase: str
    task: str
    revision: int
    workflow_digest: str
    reader_profile: str
    builder_profile: str

    def validate(self):
        url = urlsplit(self.origin)
        port = url.port
        if (url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
                or url.path or url.query or url.fragment
                or self.origin != f"{url.scheme}://{url.netloc}"
                or not re.fullmatch(r"[A-Za-z0-9.:-]+", url.hostname)):
            raise GuardError("origin must be an explicit HTTP(S) origin")
        host = url.hostname
        if ":" in host:
            host = f"[{host}]"
        canonical = host if port in (None, {"https": 443, "http": 80}[url.scheme]) else f"{host}:{port}"
        if url.netloc != canonical:
            raise GuardError("use the canonical origin without default port or uppercase host")
        if not all(ID.fullmatch(item) for item in (
            self.project, self.phase, self.task, self.reader_profile, self.builder_profile,
        )):
            raise GuardError("project, phase, task and profiles must be simple identifiers")
        if self.reader_profile == self.builder_profile:
            raise GuardError("phase reader and scoped builder profiles must differ")
        if type(self.revision) is not int or self.revision < 1 or not SHA256.fullmatch(self.workflow_digest):
            raise GuardError("a positive revision and lowercase SHA-256 workflow digest are required")


def fields_match(obj, expected):
    # JSON booleans compare equal to integers in Python.
    return isinstance(obj, dict) and all(
        key in obj and type(obj[key]) is type(value) and obj[key] == value
        for key, value in expected.items()
    )


def check_schedule(spec, snapshot):
    if (not fields_match(snapshot, {"expiry_alerts": [], "idle_listeners": []})
            or not fields_match(snapshot.get("policy"), {
                "phase_id": spec.phase, "parallelism": 1, "build_limit": 1,
            })
            or not fields_match(snapshot.get("occupancy"), dict.fromkeys((
                "active", "build", "review", "integration",
            ), 0))):
        raise GuardError("phase schedule is missing, mismatched or not idle at capacity one")


def claim_step(spec, snapshot):
    route = f"/tasks/{spec.task}/workflow/leases"
    if not fields_match(snapshot, {"type": "snapshot", "expiry_alerts": [], "live": []}):
        raise GuardError("builder ready snapshot is missing, active or alerted")
    tasks = snapshot.get("tasks")
    if not isinstance(tasks, list) or len(tasks) != 1:
        raise GuardError("scoped builder must see exactly one ready task")
    task = tasks[0]
    if not fields_match(task, {
        "task_id": spec.task, "work_revision": spec.revision, "workflow_digest": spec.workflow_digest,
        "stage": "build", "expected_state": WORKFLOW + "ready", "claim_role": WORKFLOW + "builder",
        "phase_started": False,
    }):
        raise GuardError("scoped ready task does not match the initial build")
    step = task.get("step")
    if (not fields_match(step, {
        "event": WORKFLOW + "claim-build", "transition": WORKFLOW + "claim-build-transition",
        "role": WORKFLOW + "builder", "route": route, "expected_generation": 0,
        "unavailable": None, "operation": None, "required_evidence": [],
    })
            or type(step.get("expected_sequence")) is not int or step["expected_sequence"] < 1
            or not isinstance(step.get("grant_id"), str) or not GRANT.fullmatch(step["grant_id"])):
        raise GuardError("scoped ready step does not authorize the exact builder claim")
    return step


def reserve(spec, home, route, body):
    scope = (spec.origin, spec.project)
    markers = [
        kind + "-" + hashlib.sha256(json.dumps(key).encode()).hexdigest() + ".json"
        for kind, key in (("phase", (*scope, spec.phase)), ("revision", (*scope, spec.task, spec.revision)))
    ]
    record = {
        "origin": spec.origin, "project": spec.project, "phase": spec.phase,
        "task": spec.task, "revision": spec.revision,
        "profile": spec.builder_profile, "route": route, "body": body,
    }
    temp = ".pending-" + secrets.token_hex(16)
    with ExitStack() as opened:
        parent = os.open(home, DIR_FLAGS)
        opened.callback(os.close, parent)
        for part in (".local", "state", "tixology", "build-guard"):
            try:
                os.mkdir(part, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            # Persist the entry even if a concurrent invocation created it.
            os.fsync(parent)
            parent = os.open(part, DIR_FLAGS, dir_fd=parent)
            opened.callback(os.close, parent)
        directory = os.fstat(parent)
        if directory.st_uid != os.getuid() or stat.S_IMODE(directory.st_mode) != 0o700:
            raise GuardError("reservation directory must belong to the operator and have mode 0700")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(record, stream, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            # A failed second link leaves the first fence in place for reconciliation.
            for marker in markers:
                try:
                    os.link(temp, marker, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                except FileExistsError as exc:
                    raise GuardError("this phase or task revision is already reserved") from exc
                os.fsync(parent)
        finally:
            os.unlink(temp, dir_fd=parent)


def check_receipt(receipt, step, claim_started, now):
    if (not fields_match(receipt, {
        "generation": 1, "sequence": step["expected_sequence"], "state": WORKFLOW + "claimed",
    })
            or not isinstance(receipt.get("event_id"), str) or not SHA256.fullmatch(receipt["event_id"])
            or type(receipt.get("recorded_at")) is not int or type(receipt.get("expires_at")) is not int):
        raise GuardError("claim returned an invalid lease receipt")
    recorded, expires = receipt["recorded_at"], receipt["expires_at"]
    if (recorded < claim_started - MINIMUM_REMAINING_US or recorded > now + MINIMUM_REMAINING_US
            or expires - recorded != LEASE_SECONDS * 1_000_000
            or expires - now < MINIMUM_REMAINING_US):
        raise GuardError("claim returned a stale or invalid lease window")


def dispatch(spec, call, *, home=None, now_us=lambda: time.time_ns() // 1000):
    spec.validate()
    check_schedule(spec, call(spec.reader_profile, ("request", "GET", f"/phases/{spec.phase}/schedule")))
    step = claim_step(spec, call(spec.builder_profile, (
        "ready", "--phase", spec.phase, "--task", spec.task, "--stage", "build",
    )))
    body = json.dumps({
        "workflow_digest": spec.workflow_digest, "expected_revision": spec.revision,
        "expected_state": WORKFLOW + "ready", "expected_sequence": step["expected_sequence"],
        "role": WORKFLOW + "builder", "attempt": 1, "enrollment_grant_id": step["grant_id"],
        "expected_generation": 0, "idempotency_key": secrets.token_hex(16), "lease_seconds": LEASE_SECONDS,
    }, sort_keys=True)
    reserve(spec, Path.home() if home is None else home, step["route"], body)
    claim_started = now_us()
    try:
        receipt = call(spec.builder_profile, ("request", "POST", step["route"], "--json", "-"), body)
        check_receipt(receipt, step, claim_started, now_us())
    except (GuardError, OSError, ValueError, subprocess.SubprocessError) as exc:
        raise GuardError(f"claim outcome unconfirmed; reservation retained ({exc})") from exc
    return receipt


def tix_client(binary, spec, *, session_binary=None):
    session_binary = binary if session_binary is None else session_binary
    target = ["--origin", spec.origin, "--project", spec.project]
    # Named profiles must supply credentials even if this guard was invoked inside a broker.
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}

    def call(profile, args, body=None):
        command = [session_binary, *target, "--profile", profile, "session", "run", "--no-prompt",
                   "--", binary, *target, *args]
        result = subprocess.run(command, env=env, input=body if body is not None else "",
                                capture_output=True, text=True, timeout=20)
        if result.returncode:
            raise GuardError(f"tix {args[0]} exited {result.returncode}")
        try:
            return json.loads(result.stdout)
        except ValueError as exc:
            raise GuardError(f"tix {args[0]} returned invalid JSON") from exc

    return call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("origin", "project", "phase", "task", "workflow-digest", "reader-profile", "builder-profile"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--revision", type=int, required=True)
    parser.add_argument("--tix", default="tix")
    parser.add_argument("--session-tix", help="signing-session executable (defaults to --tix)")
    flags = vars(parser.parse_args())
    tix = flags.pop("tix")
    binary = shutil.which(tix)
    session_binary = shutil.which(flags.pop("session_tix") or tix)
    if binary is None or session_binary is None:
        parser.error("--tix or --session-tix executable was not found")
    spec = Dispatch(**flags)
    try:
        call = tix_client(os.path.abspath(binary), spec, session_binary=os.path.abspath(session_binary))
        receipt = dispatch(spec, call)
    except (GuardError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Build guard refused dispatch. {exc}", file=sys.stderr)
        return 1
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
