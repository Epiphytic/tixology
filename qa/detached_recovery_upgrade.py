"""Qualify a retained detached review across a Codex plugin upgrade."""

import argparse
from contextlib import chdir, closing, contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

from run import ROOT, native, worker


PROJECT = "detached-recovery-upgrade"
TASK = "/tasks/reviewed"
REVIEW = TASK + "/detached-review"
REJECTION = "legacy review requires a new artifact head"
FAULT_CASES = {
    1: [None],
    2: [404, 409, None],
    4: [404, 409, 404, 404, 409, None],
}


def execute(args, env, *, body=None, error=None, exact_error=None, cwd=None, timeout=60):
    result = subprocess.run(args, env=env, input=body, capture_output=True,
                            text=True, cwd=cwd, timeout=timeout)
    if exact_error is not None:
        code, line = exact_error
        assert result.returncode == code and result.stderr.splitlines().count(line) == 1, (
            result.returncode, result.stderr)
    elif error is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0 and error in result.stderr, result.stderr
    return result.stdout


def session_command(cli, *command):
    return [cli, "session", "run", "--", *command]


def signed(cli, env, *args, body=None, error=None):
    return execute([cli, *args], env, body=body, error=error)


def request(cli, env, method, route, body=None, *, error=None):
    args = ["request", method, route]
    if body is not None:
        args += ["--json", "-"]
    out = signed(cli, env, *args, body=json.dumps(body) if body is not None else None,
                 error=error)
    return json.loads(out) if error is None else None


def actor(env, number):
    return {**{k: v for k, v in env.items() if not k.startswith("TIXOLOGY_SESSION_")
               and k not in {"TIXOLOGY_TURN_BINDING", "TIXOLOGY_TURN_BINARY"}},
            "TIXOLOGY_PROFILE": f"fixture-{number}"}


class ReceiptFault:
    def __init__(self, route, operation, nth):
        self.route = route
        self.operation = operation
        self.nth = nth
        self.reads = 0
        self.events = []

    def intercept(self, method, route):
        if method != "GET" or route != self.route:
            return False
        self.reads += 1
        if self.reads == self.nth:
            self.events.append(None)
        # Retries of the selected lookup must also have an unknown result.
        return self.reads >= self.nth

    def record(self, method, target, status):
        if (method, target) in (("GET", self.route), ("POST", self.operation)):
            self.events.append(status)


def connect_upstream(connection):
    for attempt in range(3):
        try:
            connection.connect()
            return
        except ConnectionRefusedError:
            if attempt == 2:
                raise
            time.sleep(0.1)


@contextmanager
def relay(fault):
    """Forward signed traffic unchanged and intercept only the selected fixture read."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def forward(self):
            submission = self.command == "POST" and self.path.endswith(REVIEW + "/submit")
            lookup = self.command == "GET" and self.path.startswith(f"/projects/{PROJECT}{REVIEW}/receipts/")
            active = None
            if submission or lookup:
                try:
                    route, operation, nth = json.loads(fault.read_text())
                except FileNotFoundError:
                    pass
                else:
                    with server.fault_lock:
                        if nth not in server.faults:
                            server.faults[nth] = ReceiptFault(route, operation, nth)
                        active = server.faults[nth]
                        if active.intercept(self.command, self.path):
                            self.close_connection = True
                            return
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            with closing(http.client.HTTPConnection("127.0.0.1", server.upstream, timeout=10)) as upstream:
                # A refused connection cannot have sent any of the signed request.
                connect_upstream(upstream)
                upstream.request(self.command, self.path, body, dict(self.headers))
                response = upstream.getresponse()
                data = response.read()
                target = json.loads(body)["operation_id"] if submission else self.path
                with server.fault_lock:
                    if submission:
                        server.submissions.append((target, response.status, data))
                    if lookup:
                        server.receipt_lookups.append((target, response.status, data))
                    if active is not None:
                        active.record(self.command, target, response.status)
                self.send_response(response.status)
                self.send_header("Content-Type", response.getheader("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        do_GET = do_POST = do_PATCH = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.submissions = []
        server.receipt_lookups = []
        server.faults = {}
        server.fault_lock = threading.Lock()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server, f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def extract_snapshot(destination, *, revision=None, snapshot=None, digest=None):
    if revision is not None:
        if re.fullmatch(r"[0-9a-f]{40}", revision) is None:
            raise ValueError("use a full Git commit ID for the plugin revision")
        git = ["git", "--no-replace-objects"]
        if subprocess.check_output([*git, "cat-file", "-t", revision], cwd=ROOT).strip() != b"commit":
            raise ValueError("the plugin revision must identify a Git commit")
        archive = subprocess.check_output(
            [*git, "archive", revision, ".agents/plugins", "integrations/agent-turn"], cwd=ROOT)
    else:
        archive = snapshot.read_bytes()
        if hashlib.sha256(archive).hexdigest() != digest:
            raise ValueError("the current plugin snapshot digest does not match --current-sha256")
    destination.mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        files.extractall(destination, filter="data")


def upgrade_versions(prior, current):
    def version(snapshot):
        plugin = snapshot / "integrations/agent-turn"
        codex = json.loads((plugin / "plugin.json").read_text())["version"]
        claude = json.loads((plugin / ".claude-plugin/plugin.json").read_text())["version"]
        if codex != claude or re.fullmatch(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}", codex) is None:
            raise ValueError("the plugin manifests must have the same release version")
        return codex

    before, after = version(prior), version(current)
    if tuple(map(int, after.split("."))) <= tuple(map(int, before.split("."))):
        raise ValueError("the current plugin version must be newer than the predecessor")
    return before, after


def install(snapshot, market, env):
    def codex(*args):
        return execute(["codex", "plugin", *args], env)

    # Keep the registered local marketplace path and the Codex cache across the update.
    if market.exists():
        shutil.rmtree(market)
    shutil.copytree(snapshot, market)
    codex("marketplace", "add", market)
    installed = Path(json.loads(codex("add", "agent-turn@tixology", "--json"))["installedPath"])
    execute(["diff", "-qr", "-x", "__pycache__", snapshot / "integrations/agent-turn", installed], env)
    return installed


def seed(cli, env, old_head):
    operator, holder, reviewer = [actor(env, n) for n in (1, 2, 3)]
    keys = [signed(cli, a, "key", "import", body=f"{number:064x}\n").strip()
            for number, a in enumerate((operator, holder, reviewer), start=1)]
    request(cli, operator, "POST", "/bootstrap", {"recipient": keys[0]})
    request(cli, operator, "POST", "/nodes",
            {"id": "reviewed", "path": "/task/reviewed/", "title": "Review fixture"})
    for name, key, actions in (("holder", keys[1], ["read", "claim"]),
                               ("reviewer", keys[2], ["read", "approve"])):
        request(cli, operator, "POST", "/grants",
                {"id": name, "parent_id": "root-task", "recipient": key,
                 "branch": "/task/reviewed/", "actions": actions})
    lease = request(cli, holder, "POST", TASK + "/claim", {"lease_seconds": 120})
    proposal = request(cli, operator, "PATCH", "/nodes/reviewed",
                       {"revision": lease["revision"], "title": "Review fixture revision 2"})
    lease["revision"] = proposal["pending_revision"]["revision"]
    request(cli, holder, "POST", TASK + "/ack", {"token": lease["token"], "revision": lease["revision"]})
    target = {"claim_id": lease["claim_id"], "generation": lease["generation"],
              "revision": lease["revision"], "artifact_head": old_head, "owner": keys[1]}
    request(cli, holder, "POST", TASK + "/turn",
            {"token": lease["token"], "claim": lease["claim_id"], "turn_id": "legacy",
             "comment": "Legacy readiness fixture", "state": "in_progress", "revision": lease["revision"],
             "review_ready": {"generation": lease["generation"], "artifact_head": old_head}})
    legacy = TASK + "/review-readiness/legacy"
    acquired = request(cli, reviewer, "POST", legacy + "/acquire",
                       {**target, "operation_id": "legacy-review", "lease_seconds": 4})
    request(cli, reviewer, "POST", legacy,
            {**target, "review_generation": acquired["review_generation"],
             "decision": "changes_requested", "evidence": "Replace the legacy artifact."})
    time.sleep(5)
    hold = {"token": lease["token"], "claim_id": lease["claim_id"], "generation": lease["generation"],
            "revision": lease["revision"], "operation_id": "legacy-hold", "next_owner": keys[0],
            "evidence": "Hold for coordinator action."}
    hold_receipt = request(cli, holder, "POST", REVIEW + "/hold", hold)
    request(cli, operator, "POST", REVIEW + "/resume",
            {"operation_id": "legacy-resume", "handoff_operation_id": "legacy-hold",
             "evidence": "Resume to verify replacement."})
    return hold_receipt


def host(head):
    assert execute(["git", "rev-parse", "HEAD"], os.environ).strip() == head
    hook = os.environ["TIXOLOGY_TURN_HOOK"]
    execute([sys.executable, hook, "prepare-review-handoff", head, "Verified fixture artifact."], os.environ)
    execute([sys.executable, hook, "stop"], os.environ,
            body=json.dumps({"hook_event_name": "Stop", "turn_id": str(os.getpid())}))


def exercise(directory, cli, prior, current, old_head, new_head, red):
    env = dict(os.environ)
    loop = directory / "loop"
    loop.mkdir(mode=0o700)
    checkout = directory / "checkout"
    script = Path(__file__).resolve()
    market = directory / "marketplace"
    previous = install(prior, market, env)

    def launch(plugin, head, options, expected=None, *, scope=env, foreign=False):
        args = [sys.executable, plugin / "scripts/agent-launch.py", "--loop", loop,
                *options, "--", sys.executable, script, "fixture-host", head]
        if foreign:
            args = session_command(cli, *args)
        execute(["git", "switch", "--quiet", "--detach", head], env, cwd=checkout)
        return execute(args, scope, exact_error=expected, cwd=checkout)

    launch(previous, old_head, ["--max-tickets", "1"],
           (1, "tix agent launcher: the service did not acknowledge detached handoff"))
    [binding] = loop.glob("claim-*/binding.json")
    scope = {**env, "TIXOLOGY_TURN_BINDING": str(binding)}

    def armed():
        with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db:
            return db.execute("SELECT payload, armed FROM handoff").fetchone()

    original, flag = armed()
    assert flag == 1
    rejected = json.loads(original)
    operation = rejected["operation_id"]
    missing = REVIEW + "/receipts/" + operation
    assert rejected["artifact_head"] == old_head
    assert json.loads(signed(cli, scope, "status", "reviewed"))["generation"] == rejected["generation"]
    signed(cli, scope, "turn-update", "--stdin", body=original, error="HTTP 409 Conflict\n"
           + json.dumps({"error": REJECTION}, separators=(",", ":")))
    request(cli, scope, "GET", missing, error="HTTP 404 Not Found")
    proposal = request(cli, actor(env, 1), "PATCH", "/nodes/reviewed",
                       {"revision": rejected["revision"], "document": {"artifact_head": new_head}})
    revision = proposal["pending_revision"]["revision"]
    recovery = ["--recover-review-handoff", operation, str(revision), new_head]
    pending = json.loads(signed(cli, scope, "claim-next"))
    assert (pending["task"]["id"], pending["claim_id"], pending["generation"]) == (
        "reviewed", rejected["claim"], rejected["generation"])
    assert pending["pending_revision"]["revision"] == revision
    signed(cli, scope, "ack", "reviewed", "--revision", str(revision))
    effective = request(cli, scope, "GET", TASK + "/revision/effective")
    assert (effective["revision"], effective["proposal_generation"]) == (revision, rejected["generation"])
    assert effective["task"]["document"]["artifact_head"] == new_head

    def still_retained():
        assert armed() == (original, 1)
        assert not list(loop.glob("*/recovery-*.json"))
        status = json.loads(signed(cli, scope, "status", "reviewed"))
        holder = json.loads(binding.read_text())["signer"]
        assert (status["status"], status["claimant"], status["generation"]) == (
            "claimed", holder, rejected["generation"])
        claim = json.loads(signed(cli, scope, "claim-next"))
        assert (claim["view"], claim["task"]["id"], claim["claim_id"], claim["generation"],
                claim["revision"], claim["pending_revision"]) == (
            "bound", "reviewed", rejected["claim"], rejected["generation"], revision, None)

    still_retained()
    if red:
        launch(previous, new_head, recovery, (
            2, "agent-launch.py: error: unrecognized arguments: " + " ".join(recovery)))
        still_retained()
        return

    installed = install(current, market, env)
    assert installed != previous, "the upgrade must use a different versioned cache directory"
    launch(installed, new_head, recovery,
           (1, "tix agent launcher: handoff signer does not match the retained binding"),
           scope=actor(env, 3), foreign=True)
    still_retained()

    fault = directory / "drop-read"
    for nth in FAULT_CASES:
        fault.write_text(json.dumps([f"/projects/{PROJECT}" + missing, operation, nth]))
        try:
            launch(installed, new_head, recovery,
                   (1, "tix agent launcher: the original handoff receipt must be definitively absent"),
                   scope={**env, "TIXOLOGY_RECOVERY_BUDGET_MS": "3000"})
        finally:
            fault.unlink()
        still_retained()
        request(cli, scope, "GET", missing, error="HTTP 404 Not Found")

    launch(installed, new_head, recovery)
    assert not binding.exists()
    [audit] = loop.glob("*/recovery-*.json")
    record = json.loads(audit.read_text())
    proof, replacement = record["proof"], record["replacement"]
    assert record["original"] == rejected
    assert (proof["rejection_status"], proof["rejection"], proof["receipt_status"]) == (409, REJECTION, 404)
    assert proof["proposal_generation"] == rejected["generation"]
    assert proof["author"] == signed(cli, actor(env, 1), "pubkey").strip()
    assert replacement["operation_id"] != operation
    assert (replacement["claim"], replacement["generation"]) == (rejected["claim"], rejected["generation"])
    assert (replacement["revision"], replacement["artifact_head"]) == (revision, new_head)
    encoded = json.dumps(replacement, sort_keys=True, separators=(",", ":"))
    replay = json.loads(signed(cli, env, "turn-update", "--stdin", body=encoded))
    receipt = request(cli, env, "GET", REVIEW + "/receipts/" + replacement["operation_id"])
    assert replay == receipt
    assert receipt["released"] and receipt["state"] == "awaiting_review"
    assert receipt["owner"] == signed(cli, env, "pubkey").strip()
    for key in ("operation_id", "revision", "generation", "artifact_head"):
        assert receipt[key] == replacement[key]
    request(cli, env, "GET", missing, error="HTTP 404 Not Found")
    state = request(cli, env, "GET", REVIEW)
    assert (state["state"], state["handoff_operation_id"]) == ("awaiting_review", replacement["operation_id"])


def verify_relay(server, red):
    assert server.submissions, "expected the original handoff submission"
    original = server.submissions[0][0]
    original_receipt = f"/projects/{PROJECT}{REVIEW}/receipts/{original}"
    lookups = [(status, data) for route, status, data in server.receipt_lookups if route == original_receipt]
    assert len(lookups) >= 2 and all(
        status == 404 and json.loads(data) == {"error": "node not found"} for status, data in lookups), lookups
    submissions = [(op, status) for op, status, _ in server.submissions]
    rejected = [data for _, status, data in server.submissions if status == 409]
    assert all(json.loads(data) == {"error": REJECTION} for data in rejected)
    if red:
        assert submissions == [(original, 409)] * 2, submissions
        assert not server.faults
        return

    assert {nth: fault.events for nth, fault in server.faults.items()} == FAULT_CASES
    [receipt, replay] = [(op, data) for op, status, data in server.submissions if status == 200]
    replacement = receipt[0]
    assert original != replacement
    conflicts = 4 + sum(events.count(409) for events in FAULT_CASES.values())
    assert submissions == [(original, 409)] * conflicts + [(replacement, 200)] * 2, submissions
    assert receipt == replay, "expected a byte-identical receipt and replay"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--prior", required=True, help="full Git commit ID of the predecessor plugin")
    current_source = parser.add_mutually_exclusive_group(required=True)
    current_source.add_argument("--current", help="full Git commit ID of the current plugin")
    current_source.add_argument("--current-snapshot", type=Path, help="tar archive of the current plugin marketplace")
    parser.add_argument("--current-sha256", help="pinned SHA-256 of --current-snapshot")
    parser.add_argument("--red", action="store_true", help="confirm the predecessor rejection and missing recovery option")
    options = parser.parse_args()
    if options.current_snapshot:
        if not re.fullmatch(r"[0-9a-f]{64}", options.current_sha256 or ""):
            parser.error("--current-snapshot requires --current-sha256 with a full lowercase SHA-256")
    elif options.current_sha256 is not None:
        parser.error("--current-sha256 requires --current-snapshot")
    if sys.platform != "linux" or os.environ.get("TIX_QA_PRIVATE_SESSION") != "1":
        parser.error("run in a disposable Linux Secret Service session")
    cli = options.cli.resolve()
    native_executable = options.native.resolve() if options.native else None
    worker_config = options.worker_config.resolve() if options.worker_config else None
    with tempfile.TemporaryDirectory(prefix="detached-upgrade-") as temporary:
        root = Path(temporary).resolve()
        prior, current = root / "prior", root / "current"
        extract_snapshot(prior, revision=options.prior)
        extract_snapshot(current, revision=options.current, snapshot=options.current_snapshot,
                         digest=options.current_sha256)
        versions = upgrade_versions(prior, current)
        env = {k: v for k, v in os.environ.items() if not k.startswith("TIXOLOGY_")}
        env.update(CODEX_HOME=str(root / "codex"), GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_CONFIG_NOSYSTEM="1", XDG_CONFIG_HOME=str(root / "config"),
                   XDG_STATE_HOME=str(root / "state"), PYTHON_COLORS="0",
                   PYTHONDONTWRITEBYTECODE="1")
        (root / "codex").mkdir(mode=0o700)
        checkout = root / "checkout"
        execute(["git", "init", "--quiet", checkout], env)
        heads = []
        for artifact in ("Rejected artifact", "Replacement artifact"):
            (checkout / "artifact.txt").write_text(artifact + "\n")
            execute(["git", "add", "artifact.txt"], env, cwd=checkout)
            execute(["git", "-c", "user.name=QA", "-c", "user.email=qa@example.invalid",
                     "commit", "--quiet", "-m", artifact], env, cwd=checkout)
            heads.append(execute(["git", "rev-parse", "HEAD"], env, cwd=checkout).strip())
        with relay(root / "drop-read") as (server, origin):
            storage = root / "server"
            storage.mkdir()
            backend = (native(storage, executable=native_executable, environment=env, advertised_origin=origin)
                       if options.host == "native" else
                       worker(storage, config=worker_config, advertised_origin=origin))
            with backend as upstream, chdir(checkout):
                server.upstream = int(upstream.rsplit(":", 1)[1])
                env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT)
                hold = seed(cli, env, heads[0])
                command = session_command(cli, sys.executable, Path(__file__).resolve(),
                                          "fixture-session", root, cli, prior, current, *heads,
                                          str(int(options.red)))
                execute(command, actor(env, 2), timeout=150)
                assert request(cli, actor(env, 2), "GET", REVIEW + "/receipts/legacy-hold") == hold
            verify_relay(server, options.red)
    if options.red:
        print(f"{options.host}: RED CONFIRMED ({versions[0]}): exact 409, absent receipt, "
              "signed acknowledgement, unrecognized arguments: --recover-review-handoff")
    else:
        print(f"{options.host}: GREEN CONFIRMED ({versions[0]} to {versions[1]}): exact 409 and absent receipt, "
              "signed acknowledgement, foreign holder and three interrupted lookups preserve the claim, "
              "one replacement receipt and byte-identical replay")


if __name__ == "__main__":
    if sys.argv[1:2] == ["fixture-session"]:
        directory, cli, prior, current = map(Path, sys.argv[2:6])
        exercise(directory, cli, prior, current, *sys.argv[6:8], sys.argv[8] == "1")
    elif sys.argv[1:2] == ["fixture-host"]:
        host(sys.argv[2])
    else:
        main()
