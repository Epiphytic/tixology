"""Exercise archived role-preview readback and legacy replay on both local hosts."""

import argparse
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from run import ROOT, native, worker
from signing import OPERATOR
from workflow_preview_gate import signed
from workflow_role_preview import PREVIEW_DIGEST

PROJECT = "/projects/preview-role-downgrade"
TASK = PROJECT + "/tasks/managed"
WORKFLOW = TASK + "/workflow"
EVENTS = WORKFLOW + "/events"
ACTIVATIONS = PROJECT + "/workflow/activations"
ROLE = "https://tixology.dev/workflows/reviewed-build#"
TREE = "https://tixology.dev/workflows/predetermined-tree"
POOL = "https://tixology.dev/workflows/suggestion-pool"
POOL_DIGEST = "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36"
ISSUER = "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556"
REVIEWER = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
BUILDER = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
UNAVAILABLE = {"error": "workflow execution requires a workflow-role-preview host"}


def fixture(send):
    send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
    send("POST", PROJECT + "/phases", {"id": "release", "path": "/task/release/"}, expected=201)
    for grant, principal, actions, delegable in (
        ("phase-reviewer", REVIEWER, ["read", "approve"], False),
        ("issuer", ISSUER, ["read", "write", "claim"], True),
    ):
        send("POST", PROJECT + "/grants", {
            "id": grant, "parent_id": "root-task", "recipient": principal,
            "branch": "/task/release/", "actions": actions, "delegable": delegable,
        }, expected=201)
    send("POST", PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, expected=201)
    activation = {
        "workflow": TREE, "digest": PREVIEW_DIGEST, "expected_generation": 0, "idempotency_key": "tree",
    }
    activation_receipt = send("POST", ACTIVATIONS, activation)
    send("POST", ACTIVATIONS, {
        "workflow": POOL, "digest": POOL_DIGEST, "expected_generation": 0, "idempotency_key": "pool",
    })
    for task in ("managed", "issuer-unset"):
        send("POST", PROJECT + "/nodes", {
            "id": task, "path": f"/task/release/{task}/", "title": task,
        }, expected=201)
    selection = {"workflow_digest": PREVIEW_DIGEST, "enrollment_issuer": ISSUER}
    send("POST", TASK + "/accept", selection)
    send("POST", PROJECT + "/tasks/issuer-unset/accept", {"workflow_digest": PREVIEW_DIGEST})
    return activation, activation_receipt, selection


def build(send):
    revision = send("GET", WORKFLOW)["work_revision"]
    common = {"workflow_digest": PREVIEW_DIGEST, "expected_revision": revision}
    review = {
        **common, "expected_state": ROLE + "phase-dependency-review",
        "transition": ROLE + "accept-phase-transition", "idempotency_key": "review",
    }
    review_receipt = send("POST", EVENTS, review, actor=2)
    grants = send("POST", PROJECT + "/tasks/provision", {
        "idempotency_key": "builder", "assignee": BUILDER, "nogrants": True,
        "grants": [{"action": action, "branch": "/task/release/managed/"} for action in ("claim", "read")],
        "workflow_enrollment": {"task": "managed", "digest": PREVIEW_DIGEST, "revision": revision},
    }, actor=6, expected=201)
    grant = grants["grants"][0]["id"]
    enrollment = {
        **common, "expected_state": ROLE + "enrollment",
        "transition": ROLE + "enroll-transition", "enrollment_grant_id": grant, "idempotency_key": "enroll",
    }
    enrollment_receipt = send("POST", EVENTS, enrollment, actor=3)
    builder = {
        **common, "expected_state": ROLE + "artifact-ready",
        "role": ROLE + "builder", "enrollment_grant_id": grant,
    }
    lease = {**builder, "attempt": 1, "expected_generation": 0, "lease_seconds": 300, "idempotency_key": "claim"}
    lease_receipt = send("POST", WORKFLOW + "/leases", lease, actor=3)
    patch = (ROOT / "qa/fixtures/workflow-builder.patch").read_text()
    submit = {
        **builder, "transition": ROLE + "submit-transition", "lease_generation": lease_receipt["generation"],
        "idempotency_key": "submit",
        "artifact": {"base": "b" * 40, "head": "a" * 40, "sha256": sha256(patch.encode()).hexdigest(), "patch": patch},
    }
    submit_receipt = send("POST", WORKFLOW + "/attempts/1/events", submit, actor=3)
    return review, review_receipt, enrollment, enrollment_receipt, lease, submit, submit_receipt


def qualify(open_preview, open_default, signer):
    with TemporaryDirectory(prefix="workflow-role-downgrade-") as state:
        with open_preview(state) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            activation, activation_receipt, selection = fixture(send)
            review, reviewed, enrollment, enrolled, lease, submit, submitted = build(send)
            prior = send("GET", WORKFLOW)
            assert prior["receipts"] == [reviewed, enrolled]
            assert prior["attempt_receipts"] == [submitted]
            assert prior["steps"] and all("required_host_feature" not in step for step in prior["steps"])
            prior_selections = {row["workflow"]: row for row in send("GET", ACTIVATIONS)}

        with open_default(state) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            selections = {row["workflow"]: row for row in send("GET", ACTIVATIONS)}
            assert selections[POOL] == prior_selections[POOL]
            assert selections[TREE]["version"] == prior_selections[TREE]["version"]
            assert selections[TREE]["digest"] == PREVIEW_DIGEST
            assert ROLE + "submit-transition" in selections[TREE]["unadapted_transitions"]
            assert send("POST", ACTIVATIONS, activation) == activation_receipt
            assert send("POST", ACTIVATIONS, {**activation, "expected_generation": 1, "idempotency_key": "new"},
                        expected=400)
            parked = send("GET", WORKFLOW)
            for field in ("workflow", "work_revision", "receipts", "attempts", "role_leases", "attempt_receipts"):
                assert parked[field] == prior[field], field
            assert parked["steps"] and all(step["unavailable"] == "preview_host_required" for step in parked["steps"])
            assert all(step["required_host_feature"] == "workflow-role-preview" for step in parked["steps"])
            assert send("POST", TASK + "/accept", selection)["workflow"] == parked["workflow"]

            assert send("POST", EVENTS, review, actor=2) == reviewed
            assert send("POST", EVENTS, enrollment, actor=3) == enrolled
            assert send("POST", EVENTS, {**review, "idempotency_key": "new-review"}, actor=2, expected=409) == UNAVAILABLE
            send("POST", EVENTS, {**review, "expected_revision": review["expected_revision"] + 1},
                 actor=2, expected=409)
            send("POST", WORKFLOW + "/leases", lease, actor=3, expected=404)
            send("POST", WORKFLOW + "/attempts/1/events", submit, actor=3, expected=404)
            sha = submit["artifact"]["sha256"]
            send("GET", WORKFLOW + f"/attempts/1/artifact/{sha}", actor=3, expected=404)

            unset = PROJECT + "/tasks/issuer-unset"
            assert send("POST", unset + "/accept", selection, expected=409) == UNAVAILABLE
            assert send("GET", unset + "/workflow")["workflow"]["enrollment_issuer"] is None
            assert send("GET", WORKFLOW) == parked
            send("POST", PROJECT + "/grants/phase-reviewer/revoke")
            send("POST", EVENTS, review, actor=2, expected=404)
    print("Default restart preserved the archived preview pin and authenticated receipts; preview execution stayed off")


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
