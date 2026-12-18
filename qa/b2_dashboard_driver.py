"""Qualify one managed child with a committed command response withheld at the caller.

Supply the normal and QA CLI builds and a local backend. For Dev, supply a
reviewed private scope manifest and its digest. The issuer prepares the
temporary operator grant and native profiles before this driver starts.
"""
import argparse
from collections import Counter
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode, urlsplit

import b2_managed_startup as managed
import dev_command_history as history
from b2_dashboard_transport import read, sha, wrapper
from dashboard_live_qualification import (
    DEV, ID, MILESTONES, SHA256, CommandFailed, accept_handoff, checked, deny,
    fixture_status, parent_path, require, request_command, retire, save, verify_issue,
)

SCRIPT = Path(__file__).resolve()
EXCLUDED = (*MILESTONES, "dev-detached-canary-08201642-review")
COMMAND = f"git -c fixture.token={history.MARKER} --version"
REDACTED = "git [redacted]"
QUEUE = managed.QUEUE


@dataclass(frozen=True)
class Target:
    origin: str
    project: str
    child: str

    @property
    def task(self):
        return f"/tasks/{self.child}"

    @property
    def actions(self):
        return self.task + "/actions"


def select_batch(target, route, body, enrolled):
    if route != target.actions:
        return None
    data = json.loads(body)
    if data.get("run_id") != enrolled:
        return None
    events = data["events"]
    selected = [row for row in events if row["type"] == "command_execution"
                and row["payload"]["command"] == REDACTED and row["payload"]["exit_code"] == 0]
    if not selected:
        return None
    require(len(selected) == 1 and events == selected, "ambiguous designated command batch")
    require(history.MARKER.encode() not in body, "synthetic marker escaped redaction")
    return sha(body), [row["event_id"] for row in selected]


def pending_witness(delivery, reason):
    require(delivery == "pending" and (reason or "").startswith("transport"),
            "no pending transport failure for the selected command batch")


def recovery_witness(discarded, received, before, after, run, generation):
    require(discarded == received, "recovered receipt differs")
    require(before == after, "signed history changed after replay")
    ids = [row["event_id"] for row in discarded["receipts"]]
    require(ids and len(set(ids)) == len(ids) and [row["event_id"] for row in before] == ids[::-1],
            "signed history differs from the ordered receipt")
    require(all(row["run_id"] == run and row["generation"] == generation
                and row["command"] == REDACTED and row["exit_code"] == 0 for row in before),
            "signed command differs from the enrolled redacted command")


def private_path(path):
    path = path.absolute()
    directory = path.parent
    st = directory.stat()
    require(directory.resolve() == directory and st.st_uid == os.getuid() and not st.st_mode & 0o077,
            "use an existing private user-owned directory")
    return path


@contextmanager
def new_journal(path, initial):
    path = private_path(path)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise ValueError("journal already exists") from None
    with os.fdopen(fd, "w") as stream:
        json.dump(initial, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    yield initial


@contextmanager
def dev_journal_guard(journal, target, parent):
    """Serialize runs in the reviewed parent's private journal directory."""
    require(journal.name == f"{target.child}.json", "journal filename must identify the reviewed child")
    fd = os.open(journal.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for previous in journal.parent.glob("qa-dash-*-managed.json"):
            info = previous.lstat()
            require(previous.is_file() and not previous.is_symlink() and info.st_uid == os.getuid()
                    and not info.st_mode & 0o077, "prior fixture journal must be a private regular file")
            state = read(previous)
            require(state["target"] == [target.origin, target.project] and state["parent"] == parent,
                    "journal directory must belong to the reviewed parent")
            require(state["phase"] in ("complete", "preflight"), "prior child has an unresolved disposition")
        require(not os.path.lexists(journal) and not os.path.lexists(journal.with_name(journal.name + ".release")),
                "use a fresh single-child journal")
        yield
    finally:
        os.close(fd)


def options(arguments):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--dev", action="store_true")
    for name in ("origin", "project", "scope-sha256"):
        parser.add_argument("--" + name)
    for name in ("scope", "journal", "cli", "fault-cli"):
        parser.add_argument("--" + name, type=Path)
    local = parser.add_mutually_exclusive_group()
    local.add_argument("--native", type=Path)
    local.add_argument("--worker-config", type=Path)
    args = parser.parse_args(arguments)
    pins = (args.origin, args.project, args.scope, args.scope_sha256, args.journal)
    if args.dev:
        if ((args.origin, args.project) != DEV or not all((*pins, args.cli, args.fault_cli))
                or not re.fullmatch(SHA256, args.scope_sha256 or "") or args.native or args.worker_config):
            parser.error("Dev requires the pinned target, reviewed scope and digest, journal and both CLI builds")
    elif any(pins):
        parser.error("Dev scope arguments require --dev")
    return args


def verify_manifest(data, now):
    require(set(data) == {
        "target", "revision", "run_id", "parent", "parent_path", "child", "child_path", "keys", "profiles",
        "expires", "issuer_grant", "operator_grant", "worker_grant", "reviewer_grant", "terminal",
        "quota_available", "cli_sha256", "fault_cli_sha256", "journal_directory",
    }, "scope manifest fields differ from the reviewed public schema")
    run_id, parent, branch = (data[name] for name in ("run_id", "parent", "parent_path"))
    require(re.fullmatch(r"[a-z0-9]{6,24}", run_id) and re.fullmatch(ID, parent)
            and re.fullmatch(r"/task/(?:[a-z0-9_-]+/)+", branch)
            and branch.endswith(f"/{parent}/") and not set(branch.split("/")).intersection(EXCLUDED),
            "invalid disposable parent or run ID")
    child = f"qa-dash-{run_id}-managed"
    require(data["child"] == child and data["child_path"] == branch + child + "/",
            "reviewed child differs from the disposable path")
    require(tuple(data["target"]) == DEV and re.fullmatch(r"[a-f0-9]{40}", data["revision"]),
            "reviewed target or revision differs")
    roles = ("issuer", "operator", "worker", "reviewer")
    for field, pattern in (("keys", SHA256), ("profiles", ID)):
        values = data[field]
        require(set(values) == set(roles) and len(set(values.values())) == len(roles)
                and all(re.fullmatch(pattern, value) for value in values.values()),
                "each role requires a distinct reviewed key and native profile")
    require(all(data["profiles"][role] == f"qa-dash-{run_id}-{role}"
                for role in ("operator", "worker", "reviewer")), "expected disposable profiles for this run")
    issuer_grant, operator, worker, reviewer = (data[name] for name in
                                               ("issuer_grant", "operator_grant", "worker_grant", "reviewer_grant"))
    keys = data["keys"]
    require(type(data["expires"]) is int and now + 900 < data["expires"] <= now + 3600,
            "reviewed leaves must cover the managed lease and closeout")
    require(len({grant["id"] for grant in (issuer_grant, operator, worker, reviewer)}) == 4
            and all(re.fullmatch(ID, grant["id"]) and not grant["id"].startswith(("root-", "deployment-"))
                    for grant in (issuer_grant, operator, worker, reviewer)), "expected distinct non-root grants")
    for role, grant, ancestor, path, permissions in (
        ("operator", operator, issuer_grant, branch, {"read", "write", "claim", "approve"}),
        ("worker", worker, operator, data["child_path"], {"read", "claim"}),
        ("reviewer", reviewer, operator, data["child_path"], {"read", "approve"}),
    ):
        spec = {key: grant[key] for key in ("id", "parent_id", "recipient", "branch",
                                            "actions", "delegable", "expires_at")}
        if role == "operator":
            require(set(grant) == set(spec) | {"issuer", "tree", "depth", "revoked_at"},
                    "operator grant receipt fields differ from the public schema")
        require(all(spec[k] == v for k, v in {"parent_id": ancestor["id"], "recipient": keys[role],
                    "branch": path, "delegable": role == "operator"}.items())
                and set(grant["actions"]) == permissions
                and len(grant["actions"]) == len(permissions)
                and type(grant["expires_at"]) is int and grant["expires_at"] >= data["expires"]
                and (role == "operator" or (grant == spec and grant["expires_at"] == data["expires"])),
                f"reviewed {role} grant differs from the exact scope")
    require(operator["expires_at"] <= now + 3600
            and issuer_grant["recipient"] == keys["issuer"] and issuer_grant["delegable"] is True
            and issuer_grant["tree"] == "task" and issuer_grant["revoked_at"] is None
            and type(issuer_grant["depth"]) is int and 2 <= issuer_grant["depth"] <= 29
            and re.fullmatch(r"/task/(?:[a-z0-9_-]+/)+", issuer_grant["branch"])
            and branch.startswith(issuer_grant["branch"])
            and set(operator["actions"]).issubset(issuer_grant["actions"])
            and (issuer_grant["expires_at"] is None or issuer_grant["expires_at"] >= operator["expires_at"]),
            "reviewed delegable ancestry differs from the fixture subtree")
    verify_issue(operator, {key: operator[key] for key in ("id", "parent_id", "recipient", "branch",
                 "actions", "delegable", "expires_at")}, {"operator": keys["issuer"]})
    require(operator["revoked_at"] is None and operator["depth"] == issuer_grant["depth"] + 1,
            "temporary operator grant is inactive or outside the reviewed ancestry")
    require(data["terminal"] == {"child": child, "pre_release": ["worker", "complete", child],
                                "post_release": ["operator", "closeout", child]}
            and type(data["quota_available"]) is int and data["quota_available"] >= 1,
            "review requires quota and an exact terminal and failure disposition")
    for name in ("cli_sha256", "fault_cli_sha256"):
        require(re.fullmatch(SHA256, data[name]), "review must pin both CLI binaries")
    return Target(*DEV, child)


class Sessions:
    def __init__(self, cli, target, env, profiles, cwd):
        self.cli, self.target, self.env, self.profiles, self.cwd = cli, target, env, profiles, cwd

    def command(self, role, *args):
        target = self.target
        # On Linux the sanctioned store is the disposable Secret Service.
        return [self.cli, "--origin", target.origin, "--project", target.project,
                "--profile", self.profiles[role], *history.session_command(self.cli, *args)[1:]]

    def call(self, role, *command, body=None):
        return checked(self.command(role, *request_command(self.cli, command, body)), self.env,
                       body=body, label=f"{role} {' '.join(command)}", cwd=self.cwd)

    def get(self, role, route):
        return self.call(role, "request", "GET", route)

    def denied(self, role, route):
        deny(self.call, role, route)


def uncertain_write(error):
    if isinstance(error, CommandFailed):
        return error.status is None or error.status in (408, 425, 429) or error.status >= 500
    return True


def intent(path, state, key, route, body):
    record = {"route": route, "input": body,
              "request_sha256": sha(json.dumps(body, sort_keys=True).encode()) if body is not None else sha(b"")}
    require(key not in state["writes"] or state["writes"][key] == record, "write intent changed")
    state["writes"][key] = record
    save(path, state)


def provision(sessions, spec, path, state):
    target = sessions.target
    keys = spec["keys"]
    branch = spec["child_path"]
    worker = spec["worker_grant"]
    marker = f"Assignment marker {target.child}."
    handoff = dict(idempotency_key=target.child, parent_id=spec["parent"], assignee=keys["worker"],
                   task=dict(id=target.child, path=branch, title=f"Disposable qualification {target.child}",
                             priority=0, document={"description": marker}),
                   grants=[{key: value for key, value in worker.items() if key != "recipient"}])
    state["handoffs"][target.child] = {"input": handoff}
    intent(path, state, target.child, "/tasks/handoff", handoff)
    grant_id = accept_handoff(sessions.call, path, state, target.child)
    verify_issue(state["grants"][grant_id]["issued"], worker, keys)
    reviewer = spec["reviewer_grant"]
    intent(path, state, reviewer["id"], "/grants?replay=exact", reviewer)
    def issue_reviewer():
        return sessions.call("operator", "request", "POST", "/grants?replay=exact", body=reviewer)

    try:
        receipt = issue_reviewer()
    except (CommandFailed, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
        if not uncertain_write(error):
            raise
        receipt = issue_reviewer()
    verify_issue(receipt, reviewer, keys)
    for grant in (receipt, state["grants"][grant_id]["issued"]):
        require(grant["depth"] == spec["operator_grant"]["depth"] + 1 and grant["revoked_at"] is None,
                "leaf differs from the active reviewed ancestry")
    state["grants"][reviewer["id"]] = dict(input=reviewer, issued=receipt, role="reviewer", ticket=target.child)
    save(path, state)
    ready = sessions.call("worker", "ready")
    require([(row["id"], row["path"], row["assignee"]) for row in ready] ==
            [(target.child, branch, keys["worker"])], "worker ready lane differs from the exact child")
    require(sessions.get("reviewer", QUEUE)["reviews"] == [], "reviewer already has a review")
    return marker


def outbox(root, run=None):
    [db] = (root / "state/tixology/action-outbox").glob("*.sqlite3")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=1)) as conn:
        if run is None:
            [run] = conn.execute("SELECT id FROM runs").fetchone()
        return conn.execute("SELECT kind,delivery,reason,body FROM queue WHERE run=? ORDER BY sequence",
                            (run,)).fetchall()


def command_rows(sessions):
    start = time.monotonic()
    get = lambda suffix: sessions.get("operator", sessions.target.task + suffix)
    page = get(history.HISTORY)
    rows = page["graph"]["@graph"]
    require(page["next_cursor"] is None and rows, "expected a single signed command page")
    history_ms = history.elapsed_ms(start)
    start = time.monotonic()
    require(get(history.VIEWS[1])["graph"]["@graph"] == rows[:1], "signed latest projection differs")
    latest_ms = history.elapsed_ms(start)
    start = time.monotonic()
    require(get(history.VIEWS[2])["latest_command_execution"]["entry"] == rows[0],
            "signed status projection differs")
    return rows, {"history_ms": history_ms, "latest_ms": latest_ms, "status_ms": history.elapsed_ms(start)}


def signed_batch(sessions, scope, receipt):
    page = sessions.get("operator", sessions.target.actions)
    require(not page["has_more"], "signed action receipt query requires another page")
    rows = [row for row in page["actions"] if row["type"] == "command_execution"]
    actual = {"receipts": [{key: row[key] for key in ("event_id", "cursor")} for row in rows]}
    require(actual == receipt, "signed action cursors differ from the discarded receipt")
    for row in rows:
        managed.exact(row["binding"], {"task": sessions.target.child, "project": sessions.target.project,
                                      "reporter": scope["signer"], "generation": scope["generation"],
                                      "run_id": scope["run_id"]}, "signed action run enrollment")
    return rows


def observe_loss(root, transport, sessions, armed):
    scope = read(managed.until(lambda: (transport / "scope.json") if (transport / "scope.json").exists() else None,
                              limit=12))

    def selected():
        rows = [row for row in outbox(root, scope["run_id"]) if sha(row[-1].encode()) == scope["request_sha256"]]
        require(len(rows) == 1, "no exact batch in the private outbox")
        return rows[0]

    evidence = transport / ("lost.json" if armed else "delivered.json")
    managed.until(evidence.is_file, limit=12)
    if armed:
        managed.until(lambda: selected()[2], limit=6)
        pending_witness(*selected()[1:3])
        lost = read(evidence)
        require(all(lost[k] == scope[k] for k in ("run_id", "generation", "request_sha256")),
                "discarded response did not match the selected scope")
        receipt = lost["receipt"]
    else:
        managed.until(lambda: selected()[1] == "accepted")
        try:
            pending_witness(*selected()[1:3])
        except ValueError as error:
            require("pending transport" in str(error), "unexpected control failure")
        else:
            raise ValueError("fault-off control satisfied the pending transport assertion")
        receipt = read(evidence)
    actions = signed_batch(sessions, scope, receipt)
    before, measurements = command_rows(sessions)
    recovery_witness(receipt, receipt, before, before, scope["run_id"], scope["generation"])
    start = time.monotonic()
    if armed:
        (transport / "released").touch(mode=0o600, exist_ok=False)
        managed.until(lambda: selected()[1] == "accepted" and (transport / "delivered.json").is_file(), limit=8)
    recover_ms = history.elapsed_ms(start)
    require(signed_batch(sessions, scope, receipt) == actions, "signed actions changed after retry")
    if armed:
        require((transport / "delivered.sha256").read_text() == lost["receipt_sha256"],
                "recovered response bytes differ from the discarded receipt")
    after, _ = command_rows(sessions)
    recovery_witness(receipt, read(transport / "delivered.json"), before, after, scope["run_id"], scope["generation"])
    attempts = (transport / "http-attempts").read_text().splitlines()
    require(attempts == ["200"] * (1 + int(armed)), "selected HTTP exchange count or status changed")
    return {"losses": int(armed), "commands": len(after), "recovery_ms": recover_ms, **measurements,
            "selected_successful_http_exchanges": len(attempts),
            "request_sha256": scope["request_sha256"], "receipt": receipt,
            "discarded_receipt_sha256": lost["receipt_sha256"] if armed else None,
            "response_ms": lost["response_ms"] if armed else None}


def isolate_worker(command, keyring):
    """Hide the private bus and native profiles after the signing broker starts."""
    if not keyring:
        return command
    return ["/usr/bin/bwrap", "--unshare-pid", "--die-with-parent", "--bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", keyring["XDG_RUNTIME_DIR"], "--dir", keyring["XDG_RUNTIME_DIR"] + "/home",
            "--tmpfs", "/run", "--unsetenv", "DBUS_SESSION_BUS_ADDRESS", "--unsetenv", "XDG_RUNTIME_DIR", "--", *command]


def managed_child(root, sessions, marker, keys, worker_grant, fault_cli, host, release_intent, *, armed):
    target = sessions.target
    checkout, base, head, codex, plugin, hooks = host
    review_dir = managed.private_dir(root / "review")
    archive = managed.private_dir(root / "checkpoints")
    loop = managed.private_dir(root / "loop")
    transport = managed.private_dir(root / "transport")
    binary = wrapper(transport, sessions.cli, fault_cli, {
        "target": asdict(target), "signer": keys["worker"], "armed": armed,
        "release_intent": str(release_intent),
    })
    tap = managed.tap_host(root, codex, "release", root / "host.pid")
    statements = [COMMAND, (
        f'test "$(git rev-parse HEAD)" = {head} && '
        f'"$TIXOLOGY_TURN_BINARY" status {target.child} >/dev/null && '
        f'python3 "$TIXOLOGY_TURN_HOOK" prepare-review-handoff {head} "Verified the synthetic artifact."'
    )]
    assignments = {target.child: marker, **{key: key for key in EXCLUDED}}
    provider = history.provider(statements, None, None, target.child, assignments)
    report = {"trusted_hooks": hooks}
    errors = []

    class Responses(provider):
        def do_POST(self):
            try:
                if self.calls == 0:
                    binding = managed.claim_path(loop)
                    scope = read(binding)
                    managed.exact(scope, {"origin": target.origin, "project": target.project,
                                          "ticket": target.child, "signer": keys["worker"]}, "managed binding")
                    [thread] = managed.until(lambda: managed.threads(root / "stdout"))
                    report["startup"] = managed.startup_witness(
                        binding, binding.with_name("context.json"), thread,
                        sessions.get("operator", target.task + "/status"),
                        sessions.get("operator", target.task + "/revision/effective"),
                    )
                    managed.exact(read(transport / "acquisition.json"),
                                  {"claim_id": report["startup"]["claim"],
                                   "generation": report["startup"]["generation"],
                                   "revision": report["startup"]["revision"]}, "signed claim enrollment")
                    query = urlencode({"grant": worker_grant["id"], "generation": scope["generation"],
                                       "claim_id": scope["claim"]})
                    enrolled = sessions.get("operator", target.task + "/claim-enrollment?" + query)
                    managed.exact(enrolled, {"task_id": target.child, "generation": scope["generation"],
                                            "claim_id": scope["claim"], "grant": worker_grant},
                                  "signed claim enrollment used another grant")
                    report["startup_ms"] = history.elapsed_ms(started)
                    save(transport / "claim.json", report["startup"])
                elif self.calls == 1:
                    report["dashboard"] = observe_loss(root, transport, sessions, armed)
            except Exception as error:
                errors.append(error)
                self.send_error(422)
                return
            super().do_POST()

    env = sessions.env | {"TIXOLOGY_HANDOFF_CHECKPOINTS": str(archive),
                          "TIXOLOGY_DEBUG_COMMAND_HISTORY": "1"}
    started = time.monotonic()
    with history.serving(Responses) as (_, origin):
        invocation = [sys.executable, "-B", SCRIPT, "_launch", binary,
                      plugin / "scripts/agent-launch.py", loop, keys["worker"], tap, origin, "release"]
        keyring = sessions.env if sys.platform == "linux" and (target.origin, target.project) == DEV else {}
        args = sessions.command("worker", *isolate_worker(invocation, keyring))
        with managed.on_pty(args, env, checkout, root) as process:
            code = process.wait(timeout=85)
    if errors:
        raise errors[0]
    require(code == 0 and Responses.calls == 3 and (root / "host.pid").is_file(),
            f"managed Codex launch failed (exit {code}, provider calls {Responses.calls}); see private fixture")
    require(not list(loop.glob("claim-*/binding.json")), "managed worker retained a binding")
    report["provider_calls"] = Responses.calls
    report["managed_ms"] = history.elapsed_ms(started)
    rows = outbox(root)
    require(rows and all(delivery == "accepted" for _, delivery, _, _ in rows), "activity remains unacknowledged")
    events = [event for _, _, _, body in rows for event in json.loads(body).get("events", [])]
    require(sum(event["type"] == "run_end" for event in events) == 1, "missing final activity")
    for _, _, _, body in rows:
        require(history.MARKER not in body, "synthetic marker escaped into the outbox")
    report["activity_events"] = len(events)
    report["coverage_gaps"] = dict(Counter(event["payload"]["reason"] for event in events
                                          if event["type"] == "coverage_gap"))
    page = sessions.get("worker", target.task + "/turns")
    [turn] = page["updates"]
    require(page["next_cursor"] is None, "informational Stop query is incomplete")
    managed.exact(turn, {"claim_id": report["startup"]["claim"], "owner": keys["worker"], "state": None},
                  "signed informational Stop")
    report["stop_turn"] = turn["turn_id"]
    receipt = read(transport / "release.json")
    require(read(release_intent)["operation_id"] == receipt["operation_id"], "release intent and receipt differ")
    return report, receipt, archive, review_dir, base, head


def review_receipt(sessions, role, route, receipt_route, body):
    """Read the actor-scoped receipt after an uncertain write without replaying it."""
    try:
        result = sessions.call(role, "request", "POST", route, body=body)
    except (CommandFailed, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
        if not uncertain_write(error):
            raise
        return sessions.get(role, receipt_route), True
    require(sessions.get(role, receipt_route) == result, "exact signed review receipt differs")
    return result, False


def review(sessions, keys, journal, state, report, release, archive, checkout, base, head):
    target = sessions.target
    task, route = target.task, target.task + "/detached-review"
    startup = report["startup"]
    operation = release["operation_id"]
    expected = {"task_id": target.child, "owner": keys["worker"], "claim_id": startup["claim"],
                "generation": startup["generation"], "revision": startup["revision"], "artifact_head": head}
    managed.exact(release, expected | {"state": "awaiting_review", "released": True}, "signed release")
    receipt_route = f"{route}/receipts/{operation}"
    require(sessions.get("worker", receipt_route) == release, "signed submit receipt differs")
    require(sessions.get("operator", task + "/status")["status"] == "awaiting_review", "release did not take effect")
    require(sessions.call("worker", "ready") == [], "worker has another ready task")
    require(sessions.get("worker", QUEUE)["reviews"] == [], "worker unexpectedly has review authority")
    [queued] = sessions.get("reviewer", QUEUE)["reviews"]
    for view in (queued, sessions.get("reviewer", route)):
        managed.exact(view, expected | {"handoff_operation_id": operation, "state": "awaiting_review"},
                      "signed independent review view")
    # Submit receipts are actor-scoped. The existing local matrix proves this
    # 404 and verifies exact submit receipt custody with the original actor.
    try:
        require(sessions.get("reviewer", receipt_route) == release, "reviewer read a different submit receipt")
        reviewer_receipt = "verified"
    except CommandFailed as error:
        if error.status != 404:
            raise
        reviewer_receipt = "actor-scoped"
    bundle = archive / target.child / startup["generation"] / f"{head}.bundle"
    checkpoint = sha(bundle.read_bytes())
    require(checkpoint in release["evidence"], "checkpoint digest differs from release evidence")
    env = {key: value for key, value in sessions.env.items()
           if not key.startswith("TIXOLOGY_") and key != "DBUS_SESSION_BUS_ADDRESS"}
    git = lambda *args: managed.git(env, checkout, *args)
    git("init", "-qb", "main", "--template=")
    git("fetch", "--quiet", bundle, f"{managed.REF}:refs/heads/review")
    require(git("rev-parse", "review") == head and git("rev-parse", "review^") == base
            and git("diff", "--name-only", base, head) == "artifact.txt"
            and git("show", f"{head}:artifact.txt") == "Reviewed artifact.", "independent artifact check failed")

    def write(role, action, **fields):
        body = {"handoff_operation_id": operation, "operation_id": f"{target.child}-{action}", **fields}
        verb = route + "/" + action
        intent(journal, state, body["operation_id"], verb, body)
        result, reconciled = review_receipt(
            sessions, role, verb, f"{route}/receipts/{body['operation_id']}", body)
        state["receipts"][body["operation_id"]] = {
            "sha256": sha(json.dumps(result, sort_keys=True).encode()), "reconciled_after_error": reconciled,
        }
        save(journal, state)
        return result

    acquired = write("reviewer", "acquire", lease_seconds=120)
    generation = acquired["review_generation"]
    require(re.fullmatch(SHA256, generation), "review lease is missing its generation")
    managed.exact(acquired, expected | {"state": "reviewing", "reviewer": keys["reviewer"]}, "review lease")
    accepted = write("reviewer", "decision", review_generation=generation, decision="accepted",
                     evidence=f"Verified exact fixture artifact and checkpoint SHA-256 {checkpoint}.")
    managed.exact(accepted, expected | {"state": "accepted", "reviewer": keys["reviewer"],
                                       "review_generation": generation}, "review decision")
    git("switch", "--quiet", "--detach", base)
    git("-c", "user.name=QA fixture", "-c", "user.email=qa@example.invalid",
        "merge", "--quiet", "--no-ff", "--no-edit", head)
    merge = git("rev-parse", "HEAD")
    require(git("rev-parse", "HEAD^2") == head, "integration changed artifact head")
    completed = write("operator", "closeout", artifact_head=head, merge_commit=merge,
                      evidence="Verified the integrated fixture.")
    managed.exact(completed, expected | {"state": "completed", "merge_commit": merge}, "terminal receipt")
    effective = sessions.get("worker", task + "/revision/effective")
    managed.exact(effective, {"revision": startup["revision"]}, "terminal revision")
    managed.exact(effective["completion"], {"owner": keys["worker"], "generation": startup["generation"]},
                  "terminal completion")
    require(sessions.get("operator", task + "/status")["status"] == "completed"
            and sessions.get("reviewer", QUEUE)["reviews"] == []
            and sessions.get("operator", QUEUE)["reviews"] == []
            and sessions.call("worker", "ready") == [], "terminal state or queue is unfinished")
    report["review"] = {"release_operation": operation, "release_receipt_sha256": sha(
        json.dumps(release, sort_keys=True).encode()), "reviewer_submit_receipt": reviewer_receipt,
        "review_generation": generation, "checkpoint_sha256": checkpoint, "artifact_head": head,
        "merge_commit": merge, "terminal": "completed"}


def run_fixture(root, sessions, spec, fault_cli, journal, *, armed):
    target = sessions.target
    path, keys = spec["child_path"], spec["keys"]
    initial = {"target": [target.origin, target.project], "child": target.child, "path": path,
               "keys": keys, "revision": spec["revision"], "terminal_plan": spec["terminal"],
               "profiles": spec.get("profiles", sessions.profiles),
               "created": [], "handoffs": {}, "grants": {}, "retired": {}, "disposition": {}, "writes": {},
               "receipts": {}, "phase": "preflight", "operator_grant": spec["operator_grant"],
               "parent": spec["parent_path"], "private_workspace": str(root)}
    with new_journal(journal, initial) as state:
        plan = argparse.Namespace(parent=spec["parent"])
        require(parent_path(sessions.call, plan) == spec["parent_path"], "signed parent path changed")
        for role, key in keys.items():
            require(sessions.call(role, "pubkey") == key, "native profile differs from the reviewed key")
            issuer_parent = sessions.call("issuer", "read", spec["parent"]) if role == "issuer" else None
            if issuer_parent is not None:
                managed.exact(issuer_parent, {"id": spec["parent"], "path": spec["parent_path"]},
                              "issuer signed parent")
            if (target.origin, target.project) == DEV and role != "issuer":
                for excluded in EXCLUDED:
                    sessions.denied(role, f"/tasks/{excluded}/status")
            if role in ("worker", "reviewer"):
                sessions.denied(role, f"/tasks/{spec['parent']}/status")
                require(sessions.call(role, "ready") == [], "disposable role has other ready work")
        try:
            sessions.get("operator", target.task + "/status")
        except CommandFailed as error:
            require(error.status == 404, "operator did not confirm child absence")
        else:
            raise ValueError("reviewed child already exists")
        checkout, base, head = managed.repository(root, sessions.env)
        codex = shutil.which("codex", path=sessions.env["PATH"])
        require(codex, "Codex is required")
        plugin = managed.install(root, sessions.env, checkout, codex, revision=spec["revision"])
        hooks = managed.trust_installation(codex, sessions.env, checkout, plugin)
        host = checkout, base, head, codex, plugin, hooks
        state["phase"] = "provisioning"
        save(journal, state)
        marker = provision(sessions, spec, journal, state)
        state["phase"] = "managed"
        save(journal, state)
        release_intent = journal.with_name(journal.name + ".release")
        report, released, archive, checkout, base, head = managed_child(
            root, sessions, marker, keys, state["grants"][spec["worker_grant"]["id"]]["issued"],
            fault_cli, host, release_intent, armed=armed)
        state["managed"] = report
        state["phase"] = "review"
        save(journal, state)
        review(sessions, keys, journal, state, report, released, archive, checkout, base, head)
        state["phase"] = "retirement"
        save(journal, state)
        require(fixture_status(sessions.call, target.child, path)["status"] == "completed",
                "child must be completed before retiring its scope")
        for grant_id in state["grants"]:
            intent(journal, state, grant_id + "-revoke", f"/grants/{grant_id}/revoke", None)
            retire(sessions.call, journal, state, grant_id)
        require(fixture_status(sessions.call, target.child, path)["status"] == "completed",
                "child is unfinished after leaf revocation")
        operator = spec["operator_grant"]["id"]
        intent(journal, state, operator + "-revoke", f"/grants/{operator}/revoke", None)
        receipt = sessions.call("issuer", "request", "POST", f"/grants/{operator}/revoke")
        require(receipt["id"] == operator and type(receipt["revoked_at"]) is int,
                "operator revocation did not identify the exact temporary grant")
        state["operator_revocation"] = receipt
        save(journal, state)
        sessions.denied("operator", target.task + "/status")
        sessions.denied("operator", f"/tasks/{spec['parent']}/status")
        state["retired"][operator] = receipt
        final = sessions.get("issuer", target.task + "/status")
        managed.exact(final, {"id": target.child, "path": path, "status": "completed"}, "retired scope status")
        report["review"]["retired_grants"] = len(state["retired"])
        state["phase"] = "complete"
        state.pop("private_workspace")
        save(journal, state)
        return report


def local_spec(sessions, root, revision):
    parent, parent_pathname = "qa-parent", "/task/qa-parent/"
    target = sessions.target
    names = sessions.profiles
    # The known bootstrap scalar is restricted to a new loopback service.
    bootstrap = managed.Role(sessions.cli, sessions.env, root, f"{root.name}-bootstrap", fixture_key=f"{1:064x}\n")
    keys = {role: managed.Role(sessions.cli, sessions.env, root, name).key for role, name in names.items()}
    bootstrap.request("POST", "/bootstrap", {"recipient": bootstrap.key})
    bootstrap.request("POST", "/nodes", {"id": parent, "path": parent_pathname, "title": "QA parent"})
    expires = int(time.time()) + 1800

    def spec(role, ancestor, branch, actions, delegable):
        return {"id": names[role], "parent_id": ancestor, "branch": branch, "recipient": keys[role],
                "actions": actions, "delegable": delegable, "expires_at": expires}

    perms = ["read", "write", "claim", "approve"]
    issuer = bootstrap.request("POST", "/grants?replay=exact",
                               spec("issuer", "root-task", parent_pathname, perms, True))
    operator = sessions.call("issuer", "request", "POST", "/grants?replay=exact",
                             body=spec("operator", issuer["id"], parent_pathname, perms, True))
    branch = parent_pathname + target.child + "/"
    return {"parent": parent, "parent_path": parent_pathname, "child_path": branch, "keys": keys,
            "revision": revision, "issuer_grant": issuer, "operator_grant": operator,
            "worker_grant": spec("worker", operator["id"], branch, ["read", "claim"], False),
            "reviewer_grant": spec("reviewer", operator["id"], branch, ["read", "approve"], False),
            "terminal": {"child": target.child, "pre_release": "dispose-local-service",
                         "post_release": "review-and-closeout"}}


def runtime_env(root):
    env = history.fixture_environment(root)
    env.update(HOME=str(managed.private_dir(root / "home")),
               CODEX_HOME=str(managed.private_dir(root / "codex")))
    env.pop("TIXOLOGY_RECOVERY_BUDGET_MS")
    return env


def local(args):
    require(args.cli and args.fault_cli and (args.native or args.worker_config),
            "loopback requires --cli, --fault-cli and --native or --worker-config")
    if sys.platform == "darwin":
        managed.require_isolated_vm()
    else:
        require(sys.platform == "linux" and os.environ.get("TIX_QA_PRIVATE_SESSION") == "1"
                and os.environ.get("DBUS_SESSION_BUS_ADDRESS")
                and {name for _, name in socket.if_nameindex()} == {"lo"},
                "start a disposable Linux Secret Service in a loopback-only namespace")
    revision = managed.local_revision()
    results = {"revision": revision}
    cli, variant = args.cli.resolve(strict=True), args.fault_cli.resolve(strict=True)
    for armed in (False, True):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="b2-dash-", dir="/tmp"))).resolve()
            env = runtime_env(root)
            if sys.platform == "darwin":
                env.update(stack.enter_context(managed.fixture_keychain(root)))
            else:
                for key in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"):
                    env[key] = os.environ[key]
            storage = managed.private_dir(root / "service")
            backend = managed.native(storage, executable=args.native.resolve(strict=True), environment=env) if args.native else (
                managed.worker(storage, config=args.worker_config.resolve(strict=True)))
            origin = stack.enter_context(backend)
            require(urlsplit(origin).hostname == "127.0.0.1", "local backend must bind loopback")
            target = Target(origin, "b2-dashboard-qualification", "qa-dash-localmanaged-managed")
            env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=target.project)
            profiles = {role: f"{root.name}-{role}" for role in ("issuer", "operator", "worker", "reviewer")}
            sessions = Sessions(cli, target, env, profiles, root)
            spec = local_spec(sessions, root, revision)
            results["armed" if armed else "control"] = run_fixture(
                root, sessions, spec, variant, root / "journal.json", armed=armed)
    results["managed_overhead_ms"] = results["armed"]["managed_ms"] - results["control"]["managed_ms"]
    return results


def dev_keyring():
    """Require a guest-only credential store before the first signed request."""
    if sys.platform == "darwin":
        managed.require_isolated_vm()
        return {}
    env = os.environ
    require(sys.platform == "linux" and env.get("TIX_QA_LINUX_VM") == "1"
            and env.get("TIX_QA_PRIVATE_SESSION") == "1" and not env.get("SSH_AUTH_SOCK"),
            "use a disposable Linux guest and private Secret Service")
    detect = "/usr/bin/systemd-detect-virt"
    try:
        guest = subprocess.check_output([detect, "--vm"], env={}, text=True, timeout=5)
    except subprocess.CalledProcessError as error:
        raise ValueError("unverified virtual machine") from error
    container = subprocess.run([detect, "--container"], env={}, capture_output=True, text=True, timeout=5)
    require(container.returncode == 1 and container.stdout.strip() == "none", "containers are not supported")
    require(guest.strip() in {"apple", "kvm", "qemu"}, "unverified virtual machine")
    shared = {"9p", "virtiofs", "vboxsf", "cifs", "nfs", "nfs4", "fuse.sshfs", "fuse.vmhgfs-fuse", "smb3"}
    require(not any(line.split(" - ", 1)[1].split()[0] in shared
                    for line in Path("/proc/self/mountinfo").read_text().splitlines()),
            "remove host and shared mounts")
    require({name for _, name in socket.if_nameindex()} == {"lo"}, "isolate the guest network namespace")
    # Mount masks cannot hide abstract sockets in this network namespace.
    require(not any(fields[7].startswith("@") for line in Path("/proc/net/unix").read_text(errors="replace").splitlines() if len(fields := line.split(maxsplit=7)) == 8),
        "remove abstract sockets from the guest network namespace")
    answers = socket.getaddrinfo(urlsplit(DEV[0]).hostname, 443, type=socket.SOCK_STREAM)
    require({row[4][0] for row in answers} == {"127.0.0.2"}, "use the fixed Dev TLS relay")
    for key in ("HOME", "XDG_RUNTIME_DIR"):
        directory = Path(env.get(key, ""))
        require(directory.is_absolute() and directory.resolve() == directory and directory.is_dir()
                and directory.stat().st_uid == os.getuid() and not directory.stat().st_mode & 0o077,
                "use private canonical guest directories")
    runtime = Path(env["XDG_RUNTIME_DIR"])
    require(Path(env["HOME"]) == runtime / "home" and runtime.parent == Path("/tmp").resolve()
            and re.fullmatch(r"[a-zA-Z0-9_.-]+", runtime.name)
            and not any(env.get(k) for k in ("XDG_CONFIG_HOME", "XDG_DATA_HOME")),
            "use a disposable home inside the private guest runtime")
    bus = runtime / "bus"
    require(env.get("DBUS_SESSION_BUS_ADDRESS") == "unix:path=" + str(bus)
            and not bus.is_symlink() and bus.is_socket() and bus.stat().st_uid == os.getuid(),
            "use a private session bus socket")
    keyring = {k: env[k] for k in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")}
    probe = ["/bin/sh", "-ec", 'printf x >/dev/null && test ! -e /dev/vda && test ! -e /dev/vsock && '
             'test ! -e /run/user && test ! -e /var/run/user && test -z "${DBUS_SESSION_BUS_ADDRESS+x}" && '
             'test -z "${XDG_RUNTIME_DIR+x}" && test ! -e "$1" && test -d "$2"', "probe", str(bus), env["HOME"]]
    try:
        subprocess.run(isolate_worker(probe, keyring), env=keyring, capture_output=True, check=True, timeout=5)
    except subprocess.CalledProcessError as error:
        raise ValueError("worker credential isolation failed") from error
    return keyring


def dev(args):
    scope = private_path(args.scope)
    info = scope.lstat()
    require(scope.is_file() and not scope.is_symlink() and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "scope manifest must be a private regular file")
    body = scope.read_bytes()
    require(sha(body) == args.scope_sha256, "scope manifest differs from the reviewed digest")
    spec = json.loads(body)
    target = verify_manifest(spec, int(time.time()))
    journal = private_path(args.journal)
    require(str(journal.parent) == spec["journal_directory"], "journal directory differs from the reviewed scope")
    cli, variant = args.cli.resolve(strict=True), args.fault_cli.resolve(strict=True)
    require(sha(cli.read_bytes()) == spec["cli_sha256"] and sha(variant.read_bytes()) == spec["fault_cli_sha256"],
            "CLI builds differ from the reviewed digests")
    require(not any(key.startswith("GIT_") for key in os.environ),
            "clear inherited Git overrides before selecting the reviewed source")
    git_flags = ("--no-replace-objects", "--no-optional-locks", "-c", "core.fsmonitor=false")
    revision = managed.git(None, SCRIPT.parents[1], *git_flags, "rev-parse", "HEAD")
    changes = managed.git(None, SCRIPT.parents[1], *git_flags, "status", "--porcelain", "--untracked-files=all")
    require(revision == spec["revision"] and not changes, "Dev requires the clean reviewed driver revision")
    keyring = dev_keyring()
    with dev_journal_guard(journal, target, spec["parent_path"]):
        return run_dev(target, journal, cli, variant, spec, keyring)


def run_dev(target, journal, cli, variant, spec, keyring):
    # Use the existing native store from this isolated VM. The fixture never
    # imports an identity or copies Keychain items into its work directories.
    root = Path(tempfile.mkdtemp(prefix="b2-dash-dev-", dir="/tmp"))
    try:
        env = runtime_env(root)
        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"):
            env.pop(key)
            if key in os.environ:
                env[key] = os.environ[key]
        env.update(keyring)
        env.update(TIXOLOGY_ORIGIN=target.origin, TIXOLOGY_PROJECT=target.project,
                   NO_PROXY="127.0.0.1,tix.dev.epiphytic.org")
        sessions = Sessions(cli, target, env, spec["profiles"], root)
        result = run_fixture(root, sessions, spec, variant, journal, armed=True)
    except BaseException:
        if journal.is_file() and read(journal)["phase"] != "preflight":
            state = read(journal)
            state["retained_private_workspace"] = str(root)
            save(journal, state)
        else:
            shutil.rmtree(root)
        raise
    shutil.rmtree(root)
    return {"journal": str(journal), **result}


def launch(binary, *args):
    require(os.environ.get("TIXOLOGY_SESSION_SOCKET") and os.environ.get("TIXOLOGY_SESSION_CAPABILITY"),
            "launch requires the existing native broker")
    # session run installs its own normal CLI path. Select the QA dispatcher
    # only in this child, after the broker is running.
    os.environ["TIXOLOGY_TURN_BINARY"] = binary
    managed.host_exec(*args)


if __name__ == "__main__":
    if sys.argv[1:2] == ["_launch"]:
        launch(*sys.argv[2:])
    require(__debug__, "run without Python optimization")
    arguments = options(sys.argv[1:])
    try:
        print(json.dumps(dev(arguments) if arguments.dev else local(arguments), sort_keys=True))
    except (AssertionError, ValueError, KeyError, OSError, RuntimeError) as error:
        raise SystemExit(str(error)) from None
