"""Qualify managed admission receipts on disposable signed hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from time import time
from uuid import uuid4

from run import native, suite_worker
from signing import OPERATOR, build_signer
from workflow_rework_profile import PHASE_REVIEWER, signed

PROJECT = "/projects/managed-claim-admission"


def exercise(host, signer):
    with TemporaryDirectory(prefix="tix-managed-admission-") as state, host(state) as origin:
        def send(method, path, body=None, **kwargs):
            return signed(origin, signer, method, PROJECT + path, body, **kwargs)

        def operation(offset=120):
            return f"{int(time()) + offset}-{uuid4().hex}"

        def request(id, action, expect=200, actor=1):
            return send("POST", f"/tasks/claim-admission/{id}/{action}",
                        {"lease_seconds": 60} if action == "acquire" else None, expect=expect, actor=actor)

        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        send("POST", "/grants", {"id": "pool", "parent_id": "root-task", "recipient": PHASE_REVIEWER,
                                "branch": "/task/", "actions": ["read", "claim"],
                                "delegable": False}, expect=201)
        assert send("GET", "/tasks/claim-admission") == {"protocol": "managed-claim-admission-v1"}
        request(operation(-86_401), "cancel", 409)
        request(operation(86_403), "acquire", 400)
        request(operation(-1), "acquire", 409)
        cancelled = operation()
        assert request(cancelled, "cancel") == {"operation": cancelled, "outcome": "unassigned"}
        request(cancelled, "acquire", 409)
        assert request(cancelled, "cancel")["outcome"] == "unassigned"
        assert request(operation(), "acquire") is None
        late = operation()
        with ThreadPoolExecutor(max_workers=2) as pool:
            cancel = pool.submit(request, late, "cancel")
            unrelated = pool.submit(request, late, "acquire", 200, 2)
            assert cancel.result()["outcome"] == "unassigned"
            assert unrelated.result() is None
        request(late, "acquire", 409)
        send("POST", "/nodes", {"id": "ticket", "path": "/task/ticket/", "title": "Test"}, expect=201)
        send("POST", "/tasks/ticket/accept", {}, expect=200)
        claimed = operation()
        assert request(claimed, "acquire")["task"]["id"] == "ticket"
        assert request(claimed, "cancel") == {"operation": claimed, "outcome": "assigned"}
        request(claimed, "acquire", 409)
        assert send("GET", "/tasks/ticket/status")["status"] == "claimed"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    args = parser.parse_args()
    exercise(native if args.host == "native" else suite_worker(), build_signer())
