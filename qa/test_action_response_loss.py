"""Qualify one caller-side action receipt loss on disposable signed loopback hosts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from dev_command_history import (
    FIRST, MARKER, PROJECT, ServiceRelay, fixture_environment, history, kill_group, request, serving,
)
from run import native, worker

ROOT = Path(__file__).resolve().parents[1]
ROUTE = f"/tasks/{FIRST}"
ACTIONS = ROUTE + "/actions"
WORKER = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
OPERATOR = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def harness(binary, name):
    return [binary, "--exact", "action_response_loss::" + name, "--ignored", "--quiet", "--nocapture"]


def arm(latch, scope):
    latch.mkdir(mode=0o700)
    (latch / "scope.json").write_text(json.dumps(scope))
    (latch / "latch.lock").touch()


def fixture_cli(binary, args):
    # Only the test executable processes the private latch. The request body goes
    # straight from the product outbox's stdin to the normal CLI request parser.
    origin, project = os.environ["TIXOLOGY_ORIGIN"], os.environ["TIXOLOGY_PROJECT"]
    assert args[:6] == ["--origin", origin, "--project", project, "request", "POST"]
    assert args[7:] == ["--json", "-"]
    result = subprocess.run(harness(binary, "fixture_request"), stdout=subprocess.PIPE,
                            env=os.environ | {"TIX_QA_ACTION_ROUTE": args[6]}, timeout=4)
    prefix = b"\nrunning 1 test\n"
    assert result.stdout.startswith(prefix)
    body = result.stdout[len(prefix):]
    latch = Path(os.environ["TIX_QA_ACTION_LOSS"])
    if result.returncode == 0 and (latch / "released").exists() and args[6] == ACTIONS:
        (latch / "replayed").write_text(digest(body.rstrip(b"\n")))
    sys.stdout.buffer.write(body)
    return result.returncode


def run_broker(cli, binary, root):
    sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
    from activity import Outbox, send_action, uuid7
    from command_activity import redact

    env = dict(os.environ)
    assert "TIXOLOGY_SECRET_KEY" not in env and env["TIXOLOGY_SESSION_SOCKET"]
    origin, project = env["TIXOLOGY_ORIGIN"], env["TIXOLOGY_PROJECT"]
    assert subprocess.check_output([cli, "pubkey"], env=env, text=True, timeout=5).strip() == WORKER
    claim, _ = request(cli, env, "POST", ROUTE + "/claim", json.dumps({"lease_seconds": 120}))
    generation = claim["generation"]
    witness = {k: v for k, v in env.items() if not k.startswith("TIXOLOGY_SESSION_")}
    witness["TIXOLOGY_SECRET_KEY"] = f"{1:064x}"
    assert subprocess.check_output([cli, "pubkey"], env=witness, text=True, timeout=5).strip() == OPERATOR
    status, _ = request(cli, witness, "GET", ROUTE + "/status")
    assert status["generation"] == generation and status["status"] == "claimed"

    outbox = Outbox(root / "outbox", "335e563d22634e43ac41813ef7ef8a72")
    target = (origin, WORKER, project)
    run_id = outbox.begin(*target, FIRST, generation, "codex")
    deadline = time.monotonic() + 30

    def enroll(payload):
        enrolled, _ = request(cli, env, "POST", ACTIONS + "/runs", json.dumps(payload))
        assert enrolled["binding"] == payload | {"reporter": WORKER}

    def send_registration(route, payload):
        if route == ACTIONS + "/runs":
            enroll(payload)
            return "accepted", None
        assert route == ACTIONS
        return send_action(cli, origin, project, env, deadline, route, payload)

    assert outbox.flush(*target, send_registration, run=run_id, deadline=deadline)
    now = int(time.time() * 1000)
    command = redact(f"git -c fixture.token={MARKER} --version")
    assert command == "git [redacted]"
    assert outbox.record(run_id, [("command_execution", {
        "command": command, "completed_at_ms": now + offset, "exit_code": offset,
    }) for offset in (0, 1)], now // 1000)

    with outbox.database() as db:
        body, = db.execute("SELECT body FROM queue WHERE kind='command_execution' AND run=?",
                           (run_id,)).fetchone()
    payload = json.loads(body)
    event_ids = [event["event_id"] for event in payload["events"]]
    assert len(event_ids) == len(set(event_ids)) == 2
    latch = root / "latch"
    scope = {
        "origin": origin, "project": project, "route": ACTIONS, "method": "POST",
        "signer": WORKER, "generation": generation, "run_id": run_id,
        "request_sha256": digest(body.encode()), "event_ids": event_ids,
        "deadline_ms": now + 25_000,
    }
    arm(latch, scope)
    wrapper = root / "fixture-cli"
    wrapper.write_text(
        "#!/bin/sh\nexec " + shlex.join([sys.executable, "-B", __file__, "_cli", str(binary)])
        + ' "$@"\n'
    )
    wrapper.chmod(0o700)

    def deliver(route, data, control=latch, *, executable=wrapper):
        return send_action(executable, origin, project,
                           env | {"TIX_QA_ACTION_LOSS": str(control),
                                  "TIX_QA_VERIFIED_GENERATION": status["generation"]},
                           deadline, route, data)

    # Successful command receipts for a different body and for another enrolled
    # run must pass through while the selected response is still armed.
    other_run = uuid7(time.time())
    enroll({"project": project, "task": FIRST, "generation": generation,
            "run_id": other_run, "worktree_id": outbox.worktree, "host": "codex"})
    other_ids = ["a" * 32, "b" * 32]
    for other_id, run in zip(other_ids, (run_id, other_run)):
        other = {"run_id": run, "events": [{
            **payload["events"][0], "event_id": other_id,
            "payload": {"command": command, "completed_at_ms": now - 1, "exit_code": 0},
        }]}
        assert deliver(ACTIONS, other) == ("accepted", None)
        assert not (latch / "lost.json").exists()

    # This separate exact selector matches a real unsuccessful response. It
    # must forward the server's conflict and leave the once latch unused.
    conflict = root / "conflict"
    other["events"][0]["payload"]["exit_code"] = 9
    arm(conflict, scope | {"run_id": other_run, "event_ids": other_ids[-1:],
                           "request_sha256": digest(json.dumps(other).encode())})
    assert deliver(ACTIONS, other, conflict) == ("undelivered", "action_event_conflict")
    assert not (conflict / "lost.json").exists()

    def flush():
        def send(route, data):
            assert route == ACTIONS and json.dumps(data) == body
            executable = cli if env.get("TIX_QA_ACTION_LOSS_CONTROL") == "1" else wrapper
            return deliver(route, data, executable=executable)
        return outbox.flush(*target, send, run=run_id, deadline=deadline)

    started = time.monotonic()
    delivered = flush()
    loss_ms = round((time.monotonic() - started) * 1000)
    entries = outbox.deliveries(run_id)
    assert not delivered and entries[-1] == (
        "command_execution", "pending", "transport_or_session_unavailable",
    ), f"expected command batch pending after caller response loss, got {entries}"
    loss = json.loads((latch / "lost.json").read_text())
    assert loss["request_sha256"] == scope["request_sha256"]
    assert (loss["generation"], loss["run_id"]) == (generation, run_id)

    # A retry while the witness latch is closed must stay pending without a send.
    assert not flush() and outbox.deliveries(run_id) == entries
    actions, _ = request(cli, witness, "GET", ACTIONS)
    rows = [row for row in actions["actions"] if row["type"] == "command_execution"]
    assert [row["event_id"] for row in rows] == other_ids + event_ids
    rows = rows[-len(event_ids):]
    witnessed_receipt = {"receipts": [{k: row[k] for k in ("event_id", "cursor")} for row in rows]}
    assert loss["receipt"] == witnessed_receipt
    assert all(row["binding"] == {
        "project": project, "task": FIRST, "generation": generation, "run_id": run_id,
        "reporter": WORKER, "worktree_id": outbox.worktree, "host": "codex",
    } for row in rows)
    projected, _ = history(cli, witness, ROUTE)
    assert [row["event_id"] for row in projected] == event_ids[::-1] + other_ids[::-1]
    assert all(row["command"] == command and row["run_id"] == run_id and
               row["generation"] == generation for row in projected[:len(event_ids)])
    latest, _ = request(cli, witness, "GET", ROUTE + "/command-executions/latest")
    assert latest["graph"]["@graph"] == projected[:1]
    enriched, _ = request(cli, witness, "GET", ROUTE + "/status?include=latest-command")
    assert enriched["latest_command_execution"]["entry"] == projected[0]
    witnessed_ms = round((time.monotonic() - started) * 1000)

    (latch / "released").touch(exist_ok=False)
    assert flush(), "exact product outbox retry did not recover the receipt"
    assert (latch / "replayed").read_text() == loss["receipt_sha256"]
    assert json.loads((latch / "lost.json").read_text()) == loss
    assert outbox.deliveries(run_id)[-1] == ("command_execution", "accepted", None)
    assert request(cli, witness, "GET", ACTIONS)[0] == actions
    assert history(cli, witness, ROUTE)[0] == projected
    (root / "report.json").write_text(json.dumps({
        "events": len(rows), "loss_ms": loss_ms, "witnessed_ms": witnessed_ms,
        "recovered_ms": round((time.monotonic() - started) * 1000),
        "scope": {key: scope[key] for key in ("origin", "project", "method", "route", "signer")},
        **loss,
    }))


def qualify(cli, binary, open_host, *, fault_off):
    relay = ServiceRelay()
    with tempfile.TemporaryDirectory(prefix="tix-action-loss-", dir="/tmp") as private:
        root = Path(private).resolve()
        with serving(relay.handler()) as (_, origin):
            env = fixture_environment(root) | {"TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": PROJECT}
            with open_host(root, env, origin) as address:
                relay.upstream = urlsplit(address).port
                operator = env | {"TIXOLOGY_SECRET_KEY": f"{1:064x}"}
                def seed(path, body):
                    request(cli, operator, "POST", path, json.dumps(body))

                seed("/bootstrap", {"recipient": OPERATOR})
                seed("/nodes", {"id": FIRST, "path": f"/task/{FIRST}/", "title": "Action response loss"})
                seed("/grants", {
                    "id": "worker", "parent_id": "root-task", "recipient": WORKER,
                    "branch": f"/task/{FIRST}/", "actions": ["read", "claim"],
                })
                command = [sys.executable, "-B", __file__, "_broker", str(cli), str(binary), str(root)]
                launch = env | {"TIX_QA_BROKER_COMMAND": json.dumps(command),
                                "TIX_QA_ACTION_LOSS_CONTROL": str(int(fault_off))}
                with subprocess.Popen(harness(binary, "fixture_broker"), cwd=root,
                                      start_new_session=True, env=launch) as process:
                    try:
                        assert process.wait(timeout=45) == 0, "signed broker fixture failed"
                    finally:
                        if process.poll() is None:
                            kill_group(process, signal.SIGTERM)
                            try:
                                process.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                kill_group(process, signal.SIGKILL)
                                process.wait()
                action_posts = relay.counts[f"POST /projects/{PROJECT}{ACTIONS}"]
                registration_posts = relay.counts[f"POST /projects/{PROJECT}{ACTIONS}/runs"]
                assert action_posts == 6 and registration_posts == 2
                assert not relay.lost and not relay.recovered
                return json.loads((root / "report.json").read_text()) | {
                    "action_posts": action_posts, "registration_posts": registration_posts,
                    "selected_posts": 2, "blocked_attempts": 1,
                }


if __name__ == "__main__":
    if sys.argv[1:2] == ["_cli"]:
        sys.exit(fixture_cli(Path(sys.argv[2]), sys.argv[3:]))
    if sys.argv[1:2] == ["_broker"]:
        run_broker(*map(Path, sys.argv[2:]))
        sys.exit()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("test_binary", type=Path)
    host = parser.add_mutually_exclusive_group(required=True)
    host.add_argument("--native", type=Path)
    host.add_argument("--workerd", type=Path, help="local Wrangler configuration")
    parser.add_argument("--fault-off", action="store_true",
                        help="use the standard CLI for the target batch and expect the pending assertion to fail")
    args = parser.parse_args()
    if args.workerd and args.workerd.read_bytes() != (ROOT / "crates/worker/wrangler.toml").read_bytes():
        parser.error("the workerd config must match the repository's local fixture")

    def open_local(root, env, origin):
        if args.native:
            return native(root / "service", executable=args.native.resolve(), environment=env,
                          advertised_origin=origin)
        return worker(root / "service", config=args.workerd.resolve(), advertised_origin=origin)

    print(json.dumps(qualify(args.cli.resolve(), args.test_binary.resolve(), open_local,
                             fault_off=args.fault_off)))
