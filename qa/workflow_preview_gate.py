"""Verify that default hosts replay existing preview pins but refuse new ones."""

import argparse
from contextlib import closing
import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from run import native, worker
from signing import OPERATOR, authorize


PROJECT = "/projects/workflow-preview-retention"
BRANCH = "/task/release/"
TASK = PROJECT + "/tasks/archived-preview-pin"
WORKFLOW = TASK + "/workflow"
TREE = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c"
SUGGESTION = "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36"
REVIEWER = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
BUILD = "https://tixology.dev/workflows/reviewed-build#"


def signed(origin, signer, method, route, data=None, *, actor=1, expected=200):
    request = None if data is None else json.dumps(data, separators=(",", ":")).encode()
    headers = {
        "Authorization": authorize(signer, origin, method, route, request, f"{actor:064x}"),
        "Content-Type": "application/json",
    }
    location = urlsplit(origin)
    with closing(http.client.HTTPConnection(location.hostname, location.port, timeout=10)) as conn:
        conn.request(method, route, request, headers)
        response = conn.getresponse()
        reply = json.loads(response.read())
    assert response.status == expected, (method, route, expected, response.status, reply)
    return reply


def qualify(open_preview, open_default, signer):
    with TemporaryDirectory(prefix="workflow-preview-retained-pin-") as state:
        with open_preview(state) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
            send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, expected=201)
            send("POST", PROJECT + "/phases/release/accept", {"tasks": []})
            send("POST", PROJECT + "/grants", {
                "id": "phase-reviewer", "parent_id": "root-task", "recipient": REVIEWER,
                "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
            }, expected=201)
            send("POST", PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, expected=201)
            send("POST", PROJECT + "/nodes", {
                "id": "archived-preview-pin", "path": BRANCH + "archived-preview-pin/",
                "title": "Existing preview-managed work",
            }, expected=201)
            selection = {"workflow_digest": TREE}
            send("POST", TASK + "/accept", selection)
            before = send("GET", WORKFLOW)
            approval = {
                "idempotency_key": "retained-phase-approval", "workflow_digest": TREE,
                "expected_state": BUILD + "phase-dependency-review",
                "expected_revision": before["work_revision"],
                "transition": BUILD + "accept-phase-transition",
            }
            receipt = send("POST", WORKFLOW + "/events", approval, actor=2)
            archived = send("GET", WORKFLOW)
            assert archived["receipts"] == [receipt]

        with open_default(state) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("GET", WORKFLOW) == archived
            reaccepted = send("POST", TASK + "/accept", selection)
            assert reaccepted["workflow"] == archived["workflow"]
            send("POST", TASK + "/accept", {"workflow_digest": SUGGESTION}, expected=409)
            assert send("POST", WORKFLOW + "/events", approval, actor=2) == receipt
            assert send("GET", WORKFLOW) == archived

            send("POST", PROJECT + "/nodes", {
                "id": "ordinary-after-restart", "path": BRANCH + "ordinary-after-restart/",
                "title": "Ordinary work after restart",
            }, expected=201)
            ordinary = PROJECT + "/tasks/ordinary-after-restart"
            send("POST", ordinary + "/accept", selection, expected=409)
            assert send("GET", ordinary + "/workflow")["workflow"] is None
            send("POST", ordinary + "/accept", {})
            assert [row["id"] for row in send("GET", PROJECT + "/tasks/ready")] == ["ordinary-after-restart"]
            send("POST", TASK + "/claim", {"lease_seconds": 30}, expected=409)

    print("Default restart preserved the exact pin and signed phase receipt without admitting a new pin")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("--native-default", type=Path)
    parser.add_argument("--native-preview", type=Path)
    args = parser.parse_args()
    if args.host == "native":
        if not args.native_default or not args.native_preview:
            parser.error("native requires separately built --native-default and --native-preview binaries")
        def preview(state):
            return native(state, executable=args.native_preview.resolve(), crash_on_exit=True)
        def default(state):
            return native(state, executable=args.native_default.resolve())
    else:
        def preview(state):
            return worker(state, workflow_role_preview=True, crash_on_exit=True)
        def default(state):
            return worker(state)
    qualify(preview, default, args.signer.resolve())
