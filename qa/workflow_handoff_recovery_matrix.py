"""Qualify interrupted signed handoffs on disposable SQLite and workerd hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from http.client import HTTPConnection
import json
import os
import select
import signal
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic
import tomllib
import traceback
from unittest.mock import patch
from urllib.parse import urlsplit

from rdf_revision_index import project_db, schema_version
from run import native, worker
from signing import authorize
from test_lifecycle_admission_rollback import project_snapshot
from workflow_approval_enabled_lifecycle import (
    DESIGNATE_TASK_APPROVER, SUCCESSOR, TASK, enabled_technical_approval, signed_approval_decision,
)
from workflow_integrating_holds import CONTROLLER_GRANT
from workflow_lifecycle_first_event import BUILD, PROJECT, request
from workflow_staged_closeout import prepare_closeout

COMMON = (
    "accept-phase", "enroll", "claim-build", "start-build", "submit", "dispatch-artifact",
    "claim-ontology-review", "approve-ontology", "claim-technical-review",
)
TERMINAL = ("integrate", "closeout")
HELD = (
    "integrating-hold-request", "integrating-hold-acknowledge",
    "integrating-hold-resume-confirmed", "claim-integration",
)
CLAIM_ROUTES = ("/leases", "/review-leases", "/integration-leases")
EXPECTED = {
    "disabled": COMMON + ("approve-technical", "claim-integration") + TERMINAL,
    "enabled": COMMON + (
        "approve-technical-with-gate", "request-approval", "approve-task", "claim-integration",
    ) + HELD + TERMINAL,
}


def ungated(send, state):
    _, workflow, body, _, _, _, _ = prepare_closeout(send, state, red=True)
    reply = send("POST", workflow + "/attempts/1/closeout", body, actor=9)
    assert reply["to_state"] == BUILD + "done"


def gated(send, state):
    def approve(send, state, package, technical, review):
        return signed_approval_decision(
            send, state, package, technical, review, outcome="approve",
            designate_route=DESIGNATE_TASK_APPROVER, provider=True, provider_hold=True,
        )

    enabled_technical_approval(send, state, SUCCESSOR, follow=approve)


def kill_actor(operation):
    """Kill a disposable actor after the specified checkpoint, before it can continue."""
    notice, ready = os.pipe()
    try:
        child = os.fork()
    except BaseException:
        os.close(notice)
        os.close(ready)
        raise
    if child == 0:
        os.close(notice)
        try:
            with ExitStack() as resources:
                result = operation(resources)
                os.write(ready, json.dumps(result).encode())
                signal.pause()
        except Exception:
            traceback.print_exc()
        finally:
            os._exit(1)

    os.close(ready)
    try:
        readable, _, _ = select.select([notice], [], [], 15)
        report = os.read(notice, 1024) if readable else b""
        assert report, "actor did not reach the crash checkpoint"
    finally:
        os.close(notice)
        os.kill(child, signal.SIGKILL)
        _, status = os.waitpid(child, 0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
    return json.loads(report)


class RecoveryMatrix:
    def __init__(self, host, state, signer):
        self.host = host
        self.signer = signer
        self.state = state
        self.processes = ExitStack()
        self.completed = {}
        self.records = {}
        self.verified = []

    def restart(self):
        self.processes.close()
        self.origin = self.processes.enter_context(self.host(self.state, crash_on_exit=True))
        self.api = request(self.origin, self.signer)

    def send(self, method, route, body=None, *, actor=1, status=200, raw=False):
        path = route.split("/workflow/", 1)
        if (
            method != "POST" or status != 200 or not isinstance(body, dict)
            or "expected_sequence" not in body or len(path) != 2
            or path[0] != f"{PROJECT}/tasks/{TASK}"
        ):
            return self.api(method, route, body, actor=actor, status=status, raw=raw)
        key = (route, actor, json.dumps(body, separators=(",", ":")))
        if key in self.completed:
            wire_body, receipt = self.completed[key]
            response = self.api(method, route, wire_body, actor=actor, raw=True)
            assert response == receipt, (route, "receipt changed after later handoffs")
        else:
            wire_body, response = self.interrupt(route, path[0] + "/workflow", body, actor)
            self.completed[key] = (wire_body, response)
        return response if raw else json.loads(response)

    def signed_body(self, route, body, actor):
        payload = json.dumps(body, separators=(",", ":")).encode()
        headers = {
            "Authorization": authorize(self.signer, self.origin, "POST", route, payload, f"{actor:064x}"),
            "Content-Type": "application/json",
        }
        return payload, headers

    def race_claims(self, route, body, actor):
        contenders = [body, {**body, "idempotency_key": body["idempotency_key"] + "-competitor"}]
        address = urlsplit(self.origin)

        def start_claims(resources):
            enter = Barrier(2)
            connections = [
                resources.enter_context(closing(HTTPConnection(address.hostname, address.port, timeout=10)))
                for _ in contenders
            ]

            def claim(connection, candidate):
                payload, headers = self.signed_body(route, candidate, actor)
                enter.wait(timeout=5)
                connection.request("POST", route, payload, headers)
                reply = connection.getresponse()
                # Report the conflict, leaving the winning receipt unread.
                error = json.loads(reply.read()) if reply.status == 409 else None
                return reply.status, error

            with ThreadPoolExecutor(max_workers=2) as threads:
                first, second = [
                    threads.submit(claim, connection, candidate)
                    for connection, candidate in zip(connections, contenders)
                ]
                return [first.result(), second.result()]

        results = kill_actor(start_claims)
        statuses = [status for status, _ in results]
        assert sorted(statuses) == [200, 409], (route, results)
        winner = statuses.index(200)
        return contenders[winner], contenders[1 - winner], results[1 - winner][1]

    def interrupt(self, route, workflow, body, actor):
        snapshot = project_snapshot(self.state)

        address = urlsplit(self.origin)

        def open_connection(resources):
            return resources.enter_context(closing(
                HTTPConnection(address.hostname, address.port, timeout=10),
            ))

        if route.endswith("/closeout"):
            _, _, integrator = self.records["integrate"]
            assert integrator != actor
            self.refused(route, body, integrator)

        def partial_delivery(resources):
            connection = open_connection(resources)
            payload, headers = self.signed_body(route, body, actor)
            connection.putrequest("POST", route)
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.putheader("Content-Length", str(len(payload)))
            connection.endheaders(payload[: len(payload) // 2])

        # Kill the actor after it starts transmission, before the signed body
        # reaches the server in full.
        kill_actor(partial_delivery)
        assert project_snapshot(self.state) == snapshot, (route, "incomplete delivery changed durable state")

        def post_without_receipt(resources):
            connection = open_connection(resources)
            payload, headers = self.signed_body(route, body, actor)
            connection.request("POST", route, payload, headers)
            assert connection.getresponse().status == 200

        is_claim = route.endswith(CLAIM_ROUTES)
        if is_claim:
            # Keep the operation key of the winning fresh claim for exact replay.
            body, losing_body, conflict = self.race_claims(route, body, actor)
        else:
            kill_actor(post_without_receipt)
        view = self.api("GET", workflow)
        sequence = body["expected_sequence"]
        event, = [receipt for receipt in view["receipts"] if receipt.get("sequence") == sequence]
        transition = event["transition"].removeprefix(BUILD).removesuffix("-transition")
        assert event["work_revision"] == body["expected_revision"] == view["work_revision"]
        assert view["workflow"]["digest"] == event["workflow_digest"] == body["workflow_digest"]
        assert view["workflow"]["state"] == event["to_state"]
        ready = self.api("GET", PROJECT + "/tasks/ready")
        with closing(sqlite3.connect(project_db(self.state))) as database:
            assert database.execute(
                "SELECT COUNT(*) FROM workflow_handoff_notifications WHERE event_id = ?",
                (event["event_id"],),
            ).fetchone() == (1,), (transition, "missing or repeated notification")
            if is_claim:
                lease = database.execute(
                    "SELECT request_id FROM workflow_working_role_events WHERE event_id = ?",
                    (event["event_id"],),
                ).fetchone()
                assert lease == (body["idempotency_key"],), (transition, lease)
                assert database.execute(
                    "SELECT COUNT(*) FROM workflow_working_role_leases WHERE event_id = ?",
                    (event["event_id"],),
                ).fetchone() == (1,), (transition, "missing or repeated lease")
            if transition in ("integrating-hold-request", "integrating-hold-acknowledge"):
                retired_at, active_until, expiry = database.execute(
                    "SELECT retired_at, active_until, effective_expires_at "
                    "FROM workflow_working_lease_fences WHERE event_id = ?",
                    (body["lease_event_id"],),
                ).fetchone()
                if transition == "integrating-hold-request":
                    assert retired_at is None and active_until == expiry
                else:
                    assert retired_at == active_until == event["recorded_at"]
        stored = project_snapshot(self.state)
        event_table = (
            "workflow_transition_receipts" if transition in ("accept-phase", "enroll")
            else "workflow_working_role_events"
        )
        ledgers = [event_table, "workflow_handoff_notifications"]
        if is_claim:
            ledgers.append("workflow_working_role_leases")
        for table in ledgers:
            assert stored[table].total() == snapshot[table].total() + 1, (transition, table)

        # A standby sees the published handoff then dies before applying a next claim.
        def standby(_):
            assert self.api("GET", workflow) == view

        kill_actor(standby)
        self.restart()
        assert self.api("GET", workflow) == view, transition
        assert self.api("GET", PROJECT + "/tasks/ready") == ready, transition
        if is_claim:
            assert self.api("POST", route, losing_body, actor=actor, status=409) == conflict
        assert project_snapshot(self.state) == stored, transition
        enter = Barrier(2)

        def replay():
            enter.wait(timeout=5)
            return self.api("POST", route, body, actor=actor, raw=True)

        with ThreadPoolExecutor(max_workers=2) as threads:
            first, second = threads.submit(replay), threads.submit(replay)
            response = first.result()
            assert second.result() == response, transition
        assert json.loads(response)["event_id"] == event["event_id"]
        assert project_snapshot(self.state) == stored, (transition, "replay produced changes")
        self.records[transition] = route, body, actor
        self.verified.append(transition)
        return body, response

    def refused(self, route, body, actor):
        snapshot = project_snapshot(self.state)
        address = urlsplit(self.origin)
        payload, headers = self.signed_body(route, body, actor)
        with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as connection:
            connection.request("POST", route, payload, headers)
            with closing(connection.getresponse()) as reply:
                assert reply.status in (403, 404), (route, reply.status, reply.read())
        assert project_snapshot(self.state) == snapshot, (route, "denied actor changed durable state")

    def revoked_replays(self):
        hold_route, hold_body, controller = self.records["integrating-hold-resume-confirmed"]
        close_route, close_body, closer = self.records["closeout"]
        _, _, integrator = self.records["integrate"]
        assert len({controller, closer, integrator}) == 3
        self.api("POST", f"{PROJECT}/grants/{CONTROLLER_GRANT}/revoke")
        self.api("POST", f"{PROJECT}/grants/{close_body['grant_id']}/revoke")
        self.restart()
        self.refused(hold_route, hold_body, controller)
        self.refused(close_route, close_body, closer)


def run(host, state, signer, mode, replay_check=None):
    fixture = RecoveryMatrix(host, state, signer)
    with fixture.processes:
        fixture.restart()
        (gated if mode == "enabled" else ungated)(fixture.send, state)
        if replay_check:
            snapshot = project_snapshot(state)
            replay_check(fixture)
            assert project_snapshot(state) == snapshot, "fresh replay changed stored state"
        if mode == "enabled":
            fixture.revoked_replays()
    assert tuple(fixture.verified) == EXPECTED[mode], (mode, fixture.verified)
    if mode == "disabled":
        snapshot = project_snapshot(state)
        for table in ("workflow_working_task_approval_requests", "workflow_working_task_approval_decisions"):
            assert not snapshot[table], table
    with closing(sqlite3.connect(project_db(state))) as database:
        return schema_version(database)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--gate", choices=("enabled", "disabled", "both"), default="both")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--agent", action="append", choices=("local", "codex", "claude", "agy"))
    args = parser.parse_args()
    if bool(args.cli) != bool(args.agent):
        parser.error("use --agent with --cli")
    agent_env = dict(os.environ)

    def replay_check(fixture):
        from workflow_agent_replay import replay
        for host in args.agent:
            for transition in ("submit", "approve-ontology", "approve-technical-with-gate"
                               if mode == "enabled" else "approve-technical", "integrate", "closeout"):
                route, body, actor = fixture.records[transition]
                key = (route, actor, json.dumps(body, separators=(",", ":")))
                _, expected = fixture.completed[key]
                replay(host, fixture.origin, route, body, actor, expected, args.cli, agent_env)
                print(f"{host_name} {mode} {host} replayed {transition}", flush=True)

    if not (args.native_bin or args.worker_config):
        parser.error("provide a prebuilt preview host")
    signer = args.signer.resolve(strict=True)
    hosts = {}
    if args.native_bin:
        binary = args.native_bin.resolve(strict=True)
        hosts["sqlite"] = lambda state, **options: native(state, executable=binary, **options)
    if args.worker_config:
        config = args.worker_config.resolve(strict=True)
        settings = tomllib.loads(config.read_text())
        if "build" in settings or not (config.parent / settings["main"]).is_file():
            parser.error("Worker config must reference a prebuilt local shim and omit [build]")
        hosts["workerd"] = lambda state, **options: worker(state, config=config, **options)

    for host_name, host in hosts.items():
        for mode in EXPECTED if args.gate == "both" else (args.gate,):
            started = monotonic()
            with TemporaryDirectory(prefix="workflow-handoff-matrix-") as temporary:
                root = Path(temporary)
                env = {
                    "PATH": os.environ["PATH"],
                    "XDG_CONFIG_HOME": temporary,
                    "XDG_STATE_HOME": temporary,
                    "CLOUDFLARE_CF_FETCH_ENABLED": "false",
                    "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
                    "WRANGLER_LOG_PATH": str(root / "wrangler.log"),
                    "npm_config_cache": os.environ.get("npm_config_cache", str(Path.home() / ".npm")),
                    "npm_config_offline": "true",
                }
                with patch.dict(os.environ, env, clear=True):
                    schema = run(host, root / "projects", signer, mode, replay_check if args.agent else None)
            print(f"{host_name} schema {schema} {mode}: {len(EXPECTED[mode])} boundaries "
                  f"({monotonic() - started:.2f}s)", flush=True)


if __name__ == "__main__":
    main()
