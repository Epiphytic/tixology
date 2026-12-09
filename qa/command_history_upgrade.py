"""Check records from a host that accepted far-future command completions."""

import argparse
from functools import partial
import http.client
import json
from pathlib import Path
import sys
import tempfile
import time
from urllib.parse import urlsplit

from run import native, worker

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))
from signing import OPERATOR, authorize, build_signer

PROJECT = "command-history-upgrade"
TASK = "/tasks/clock"
HISTORY = TASK + "/command-executions"
ACTIONS = TASK + "/actions"
STATUS = TASK + "/status"
ENRICHED = STATUS + "?include=latest-command"
REPORTER = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"


def send(origin, signer, route, payload=None, *, key=1, status=200):
    target = f"/projects/{PROJECT}{route}"
    address = urlsplit(origin)
    method = "GET" if payload is None else "POST"
    body = None if payload is None else json.dumps(payload).encode()
    headers = {
        "Authorization": authorize(signer, origin, method, target, body, f"{key:064x}"),
        "Content-Type": "application/json",
    }
    connection = http.client.HTTPConnection(address.hostname, address.port, timeout=10)
    try:
        connection.request(method, target, body, headers)
        response = connection.getresponse()
        result = response.read()
        assert response.status == status, (method, route, response.status, result)
        return json.loads(result)
    finally:
        connection.close()


def record(event_id, completed_at_ms):
    return {
        "event_id": event_id, "observed_at": int(time.time()),
        "type": "command_execution", "version": 1,
        "payload": {"command": "cargo test", "completed_at_ms": completed_at_ms, "exit_code": 0},
    }


def register(send_request, lease, key):
    run_id = f"{int(time.time()) * 1000:012x}7aac8ccddeeff012345{key}"
    send_request(ACTIONS + "/runs", {
        "project": PROJECT, "task": "clock", "generation": lease["generation"],
        "run_id": run_id, "worktree_id": "335e563d22634e43ac41813ef7ef8a72", "host": "codex",
    }, key=key)
    return run_id


def check_upgrade(open_host, previous, current, signer, state):
    with open_host(state, previous) as origin:
        request = partial(send, origin, signer)
        request("/bootstrap", {"recipient": OPERATOR}, status=201)
        request("/nodes", {"id": "clock", "path": "/task/clock/", "title": "Clock"}, status=201)
        request("/grants", {
            "id": "reporter", "parent_id": "root-task", "recipient": REPORTER,
            "branch": "/task/clock/", "actions": ["read", "claim"],
        }, status=201)
        claim = request(TASK + "/claim", {"lease_seconds": 900}, key=2)
        run = register(request, claim, key=2)
        far_future = record("far-future", 2**53 - 1)
        delayed = record("delayed", int(time.time()) * 1000 - 3_600_000)
        original = {"run_id": run, "events": [far_future, delayed]}
        receipt = request(ACTIONS, original, key=2)
        old_rows = request(HISTORY)["graph"]["@graph"]
        assert [row["event_id"] for row in old_rows] == ["far-future", "delayed"]
        assert request(HISTORY + "/latest")["graph"]["@graph"] == old_rows[:1]
        assert request(ENRICHED, key=2) == request(STATUS, key=2)

    with open_host(state, current) as origin:
        request = partial(send, origin, signer)
        assert request(HISTORY)["graph"]["@graph"] == old_rows
        ordinary = request(STATUS, key=2)
        assert request(ENRICHED, key=2) == {
            **ordinary, "latest_command_execution": {"entry": old_rows[1]},
        }
        successor = request(TASK + "/force", {"lease_seconds": 900})
        assert successor["generation"] != claim["generation"]
        assert request(ACTIONS, original, key=2) == receipt
        changed = {**far_future, "payload": {**far_future["payload"], "completed_at_ms": 2**53 - 2}}
        request(ACTIONS, {"run_id": run, "events": [changed]}, key=2, status=409)
        replacement_run = register(request, successor, key=1)
        next_command = record("next", int(time.time()) * 1000)
        request(ACTIONS, {"run_id": replacement_run, "events": [next_command]})
        latest = request(HISTORY + "/latest")["graph"]["@graph"]
        assert [row["event_id"] for row in latest] == ["next"], latest
        assert latest[0]["generation"] == successor["generation"]
        assert request(ENRICHED, key=2) == {
            **request(STATUS, key=2), "latest_command_execution": {"entry": latest[0]},
        }
        first_page = request(HISTORY + "?limit=1")
        assert first_page["graph"]["@graph"] == old_rows[:1]
        assert first_page["next_cursor"] == receipt["receipts"][0]["cursor"]
        remainder = request(HISTORY + "?after=" + first_page["next_cursor"])
        assert remainder["graph"]["@graph"] == latest + old_rows[1:]
        assert remainder["next_cursor"] is None
        request(TASK + "/complete", {"token": successor["token"]})
        ordinary = request(STATUS, key=2)
        assert ordinary["status"] == "completed"
        assert request(ENRICHED, key=2) == {
            **ordinary, "latest_command_execution": {"entry": latest[0]},
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("previous", type=Path, help="native binary or Wrangler config from 7cde178")
    parser.add_argument("current", type=Path, help="candidate native binary or Wrangler config")
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()

    def open_host(state, path):
        return native(state, executable=path) if args.host == "native" else worker(state, config=path)

    with tempfile.TemporaryDirectory(prefix="tix-command-upgrade-") as state:
        check_upgrade(open_host, args.previous, args.current, args.signer or build_signer(), state)
    print(f"{args.host}: successor is latest, history retains the raw record and its receipt")
