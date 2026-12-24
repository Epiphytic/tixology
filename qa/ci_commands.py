# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Exercise CI commands with a local signed HTTP fixture and public test vectors."""
import base64
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread


def exercise(cli, location):
    vectors = json.loads((Path(__file__).resolve().parents[1] / "docs/checks/examples.json").read_text())
    request = vectors["request"]
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docs/checks"))
    from vectors import canonical, seal
    statement = json.loads(base64.b64decode(vectors["envelopes"][0]["payload"]))
    request.update(ticket="task-1", request_id="a" * 64)
    run = statement["predicate"]
    run.update(ticket=request["ticket"], request_id=request["request_id"],
               request_sha256=sha256(canonical(request)).hexdigest(), run_id="b" * 64)
    envelope = seal(statement)
    case = f"/projects/{request['project']}/tasks/{request['ticket']}/ci/requests"
    detail = f"{case}/{request['request_id']}"
    receipt = f"{detail}/runs/{run['run_id']}"
    attempt = f"{detail}/attempts/{run['run_id']}"
    metadata = {
        "run_id": run["run_id"], "check_id": run["check"]["check_id"], "attempt": run["attempt"],
        "verified_outcome": "passed", "archive_name": run["archive"]["manifest"],
        "archive_sha256": run["archive"]["sha256"], "archive_key_version": 1,
    }
    start = int(datetime.fromisoformat(run["started_at"]).timestamp() * 1000)
    stopped = int(datetime.fromisoformat(run["stopped_at"]).timestamp() * 1000)
    trust = {name: run[name] for name in ("request_sha256", "attempt", "generation", "image", "devcontainer")}
    trust.update(check_id=metadata["check_id"], listener_key=envelope["signatures"][0]["keyid"],
                 issued_at_ms=start, expires_at_ms=stopped + 1000, admitted_at_ms=stopped,
                 independent_reviewer=False, error_tail_limit=20)
    trust_file = location / "trust.json"
    trust_file.write_text(json.dumps(trust))
    queue_telemetry = {
        "observed_at_ms": stopped * 1000,
        "listener_freshness_ms": 60_000,
        "project_capacity": 32,
        "active_leases": 1,
        "leased_checks": 0,
        "running_checks": 1,
        "cancellation_pending": 0,
        "available_capacity": 31,
        "queued_checks": 2,
        "oldest_queued_at_ms": start * 1000,
        "oldest_queued_wait_ms": max(0, (stopped - start) * 1000),
        "unknown_queued_wait_checks": 0,
        "listeners": [{
            "id": "fixture-listener", "generation": 1, "capacity": 2, "lease_seconds": 60,
            "fresh": True, "last_poll_at_ms": stopped * 1000, "active_leases": 1,
            "cancellation_pending": 0, "available_capacity": 1, "platforms": ["linux/amd64"],
        }],
        "platforms": [{
            "platform": "linux/amd64", "queued_checks": 2, "active_leases": 1,
            "leased_checks": 0, "running_checks": 1, "cancellation_pending": 0,
            "enrolled_listeners": 1, "fresh_listeners": 1, "enrolled_capacity": 2,
            "fresh_capacity": 2, "oldest_queued_at_ms": start * 1000,
            "oldest_queued_wait_ms": max(0, (stopped - start) * 1000),
            "unknown_queued_wait_checks": 0,
        }],
    }
    status = {"state": "superseded", "reason": "fixture", "checks": []}
    lookup = {
        f"/projects/{request['project']}/ci/queue": queue_telemetry,
        f"{case}?after=0&limit=1": {"requests": [request], "next_cursor": 8},
        f"{case}?after=8&limit=1": {"requests": [request], "next_cursor": None},
        f"{detail}/runs?after=0&limit=1": {"runs": [metadata], "next_cursor": 9},
        f"{detail}/runs?after=9&limit=1": {"runs": [], "next_cursor": None},
        f"{receipt}/logs?after=0&limit=4": {
            "chunks": [{"position": 0, "stream": "stdout", "data": "YWJj"}],
            "next_cursor": 1, "complete": True,
        },
        f"{receipt}/logs?after=1&limit=4": {
            "chunks": [{"position": 1, "stream": "stderr", "data": "AAE="}],
            "next_cursor": None, "complete": True,
        },
        f"{detail}/dispatch": status,
        detail: request,
        receipt: metadata | {"envelope": envelope},
        attempt: {"generation": 3},
    }
    posted = {
        case: ({"revision": request["revision"], "plan_sha256": request["plan_sha256"],
                "check_ids": ["test"], "operation_key": "fixture"}, request),
        attempt: ({"generation": 3, "state": "cancelled"}, {"state": "cancelled"}),
        f"{detail}/reruns": ({"run_id": run["run_id"]}, metadata),
    }

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status_code, body):
            wire = json.dumps(body).encode()
            self.send_response(status_code)
            self.send_header("Content-Length", str(len(wire)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(wire)

        def do_GET(self):
            assert self.headers["Authorization"].startswith("Nostr ")
            if self.path not in lookup:
                return self.reply(404, {"error": self.path})
            value = lookup[self.path]
            self.reply(200, value.pop(0) if isinstance(value, list) else value)

        def do_POST(self):
            assert self.headers["Authorization"].startswith("Nostr ")
            value, reply = posted[self.path]
            assert json.loads(self.rfile.read(int(self.headers["Content-Length"]))) == value
            self.reply(200, reply)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as host:
        thread = Thread(target=host.serve_forever, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{host.server_port}"
        env = {
            "HOME": str(location), "PATH": os.defpath,
            "TIXOLOGY_SECRET_KEY": f"{1:064x}",
            "XDG_STATE_HOME": str(location / "state"),
            "XDG_CONFIG_HOME": str(location / "config"),
        }

        def cli_ci(*args, expected=0):
            output = subprocess.run([cli, "--origin", origin, "--project", request["project"], "ci", *args],
                                    env=env, cwd=location, capture_output=True, timeout=15)
            assert output.returncode == expected, (args, output.returncode, output.stderr)
            if args[0] == "watch" and expected == 1:
                assert b"timed out" not in output.stderr
            return output.stdout

        try:
            help_text = cli_ci("--help")
            for command in (b"list", b"watch", b"queue", b"supersede", b"request", b"cancel", b"rerun", b"inspect",
                            b"export", b"verify", b"logs", b"sign-assignment", b"sign-receipt"):
                assert command in help_text
            assert json.loads(cli_ci("queue")) == queue_telemetry
            ticket, key, run_key = request["ticket"], request["request_id"], run["run_id"]
            listing = cli_ci("list", ticket, "--all", "--limit", "1")
            assert [json.loads(row)["next_cursor"] for row in listing.splitlines()] == [8, None]
            assert json.loads(listing.splitlines()[0])["requests"][0]["request_state"] == "superseded"
            receipts = cli_ci("list", ticket, key, "--all", "--limit", "1")
            assert [json.loads(row)["next_cursor"] for row in receipts.splitlines()] == [9, None]
            assert json.loads(cli_ci("watch", ticket, key)) == status
            for state in ("failed", "cancelled"):
                lookup[f"{detail}/dispatch"] = {"state": "blocked", "checks": [
                    {"check_id": "unit", "required": True, "state": state, "retry_authorized": False}
                ]}
                assert json.loads(cli_ci("watch", ticket, key, "--timeout-seconds", "1", expected=1)) == lookup[f"{detail}/dispatch"]
            for state in ("timeout", "infrastructure_error", "expired"):
                lookup[f"{detail}/dispatch"] = {"state": "blocked", "checks": [
                    {"check_id": "unit", "required": True, "state": state,
                     "attempt": 3, "retry_exhausted": True}
                ]}
                assert json.loads(cli_ci("watch", ticket, key, "--timeout-seconds", "1", expected=1)) == lookup[f"{detail}/dispatch"]
            auto_retry_wait = {"state": "blocked", "checks": [
                {"check_id": "unit", "required": True, "state": "timeout", "attempt": 2, "retry_exhausted": False}
            ]}
            lookup[f"{detail}/dispatch"] = [auto_retry_wait, {"state": "passed", "checks": []}]
            updates = cli_ci("watch", ticket, key, "--timeout-seconds", "3", "--interval-seconds", "1")
            assert [json.loads(line)["state"] for line in updates.splitlines()] == ["blocked", "passed"]
            rerun_wait = {"state": "blocked", "checks": [
                {"check_id": "unit", "required": 1, "state": "failed", "retry_authorized": 1}
            ]}
            passed = {"state": "passed", "checks": []}
            lookup[f"{detail}/dispatch"] = [rerun_wait, passed]
            updates = cli_ci("watch", ticket, key, "--timeout-seconds", "3", "--interval-seconds", "1")
            assert [json.loads(line) for line in updates.splitlines()] == [rerun_wait, passed]
            lookup[f"{detail}/dispatch"] = status

            inspected = json.loads(cli_ci("inspect", ticket, key, run_key))
            assert inspected["run"] == run
            assert inspected["verification"] == "server_verified"
            assert json.loads(cli_ci("export", ticket, key, run_key)) == envelope
            verified = json.loads(cli_ci("verify", ticket, key, run_key, "--trust", str(trust_file)))
            assert verified["run"] == run
            trust_file.write_text(json.dumps(trust | {"listener_key": "1" * 64}))
            assert not cli_ci("verify", ticket, key, run_key, "--trust", str(trust_file), expected=1)
            assert cli_ci("logs", ticket, key, run_key, "--raw") == b"abc\x00\x01"
            lookup[f"{receipt}/logs?after=1&limit=4"]["complete"] = False
            assert cli_ci("logs", ticket, key, run_key, "--raw") == b"abc\x00\x01"
            assert json.loads(cli_ci("cancel", ticket, key, run_key)) == {"state": "cancelled"}
            assert json.loads(cli_ci("rerun", ticket, key, run_key)) == metadata
            assert json.loads(cli_ci("request", ticket, "--revision", str(request["revision"]), "--plan-sha256",
                                     request["plan_sha256"], "--check", "test", "--operation-key", "fixture")) == request
        finally:
            host.shutdown()
            thread.join(timeout=5)


if __name__ == "__main__":
    cli = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="tix-ci-commands-") as fixture:
        exercise(cli, Path(fixture))
    print("Signed CI commands, pagination, help, receipt authentication and archived output passed.")
