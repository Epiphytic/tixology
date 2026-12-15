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


def signed(origin, signer, method, route, data=None, *, actor=1, expected=200, before_send=None, raw=False):
    request = None if data is None else json.dumps(data, separators=(",", ":")).encode()
    headers = {
        "Authorization": authorize(signer, origin, method, route, request, f"{actor:064x}"),
        "Content-Type": "application/json",
    }
    location = urlsplit(origin)
    with closing(http.client.HTTPConnection(location.hostname, location.port, timeout=10)) as conn:
        if before_send is not None:
            before_send()
        conn.request(method, route, request, headers)
        response = conn.getresponse()
        payload = response.read()
        reply = json.loads(payload)
    assert response.status == expected, (method, route, expected, response.status, reply)
    return payload if raw else reply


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
            request = {"lease_seconds": 30, "execution_brief": "execution-brief-v1"}
            send("POST", TASK + "/claim", request, expected=409)
            send("POST", TASK + "/claim", request | {"exact": {
                "operation_id": "e" * 64, "path": BRANCH + "archived-preview-pin/",
                "signer": OPERATOR, "grant": "root-task", "version": 1,
                "previous_generation": None,
            }}, expected=409)
            send("GET", TASK + "/execution-brief", expected=404)
            assert send("GET", WORKFLOW) == archived

    print("Default restart preserved the exact pin and signed phase receipt without admitting a new pin")


def qualify_role_archives(open_preview, open_default, signer, revisions=(1, 11)):
    from workflow_integration_preview import TARGET
    from workflow_rework_profile import ISSUER, WORKFLOW as TREE_WORKFLOW
    from workflow_role_preview import PHASE_CHILD_PREVIEW_DIGEST, PREVIEW_DIGEST

    digests = {1: PREVIEW_DIGEST, 11: PHASE_CHILD_PREVIEW_DIGEST}
    for revision in revisions:
        digest = digests[revision]
        with TemporaryDirectory(prefix=f"workflow-role-archive-{revision}-") as state:
            with open_preview(state) as origin:
                def send(*parts, **kwargs):
                    return signed(origin, signer, *parts, **kwargs)

                send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
                send("POST", PROJECT + "/grants", {
                    "id": "phase-reviewer", "parent_id": "root-task", "recipient": REVIEWER,
                    "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
                }, expected=201)
                send("POST", PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, expected=201)
                send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, expected=201)
                send("POST", PROJECT + "/phases/release/accept", {"tasks": []})
                send("POST", PROJECT + "/nodes", {
                    "id": "archived-preview-pin", "path": BRANCH + "archived-preview-pin/",
                    "title": "Existing role-managed work",
                }, expected=201)
                activation = {
                    "workflow": TREE_WORKFLOW, "digest": digest, "expected_generation": 0,
                    "idempotency_key": "existing-role-activation",
                }
                activations = PROJECT + "/workflow/activations"
                receipt = send("POST", activations, activation)
                selection = {"workflow_digest": digest, "enrollment_issuer": ISSUER}
                if revision == 11:
                    selection["integration_target"] = TARGET
                    selection["owning_phase_id"] = "release"
                send("POST", TASK + "/accept", selection)
                archive = send("GET", WORKFLOW)

            with open_default(state) as origin:
                def send(*parts, **kwargs):
                    return signed(origin, signer, *parts, **kwargs)

                replay = send("POST", TASK + "/accept", selection)
                assert replay["workflow"]["digest"] == digest
                if revision == 11:
                    assert replay["workflow"]["integration_target"] == TARGET
                    assert replay["workflow"]["owning_phase"] == archive["workflow"]["owning_phase"]
                    send("POST", TASK + "/accept", {
                        **selection, "integration_target": {**TARGET, "ref": "refs/heads/other"},
                    }, expected=409)
                    send("POST", TASK + "/accept", {
                        "workflow_digest": digest, "enrollment_issuer": ISSUER,
                    }, expected=400)
                    send("POST", TASK + "/accept", selection, actor=2, expected=403)
                row, = send("GET", activations)
                assert row["digest"] == digest
                assert row["version"] == archive["workflow"]["version"]
                assert row["unadapted_transitions"]
                readback = send("GET", WORKFLOW)
                for field in ("digest", "version", "state", "enrollment_issuer"):
                    assert readback["workflow"][field] == archive["workflow"][field]
                if revision == 11:
                    assert readback["workflow"]["integration_target"] == TARGET
                    assert readback["workflow"]["owning_phase"] == archive["workflow"]["owning_phase"]
                assert send("POST", activations, activation) == receipt
                assert send("GET", WORKFLOW) == readback
                send("GET", PROJECT + "/workflow/builder-ready", expected=404)
                send("POST", TASK + "/claim", {"lease_seconds": 30}, expected=409)
                if revision == 11:
                    send("POST", PROJECT + "/phases", {
                        "id": "shadow", "path": BRANCH + "archived-preview-pin/",
                    }, expected=409)
                send("POST", PROJECT + "/nodes", {
                    "id": "ordinary-after-restart", "path": BRANCH + "ordinary-after-restart/",
                    "title": "Ordinary work after preview restart",
                }, expected=201)
                ordinary = PROJECT + "/tasks/ordinary-after-restart"
                if revision == 11:
                    send("POST", ordinary + "/accept", selection, expected=400)
                send("POST", ordinary + "/accept", {"workflow_digest": digest}, expected=400)
                send("POST", ordinary + "/accept", {})
                assert [row["id"] for row in send("GET", PROJECT + "/tasks/ready")] == [
                    "ordinary-after-restart",
                ]
        print(f"Default restart preserved role preview .{revision} readback and exact receipts")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("--native-default", type=Path)
    parser.add_argument("--native-preview", type=Path)
    parser.add_argument("--role-archives", action="store_true")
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
    if args.role_archives:
        qualify_role_archives(preview, default, args.signer.resolve())
