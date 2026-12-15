"""Verify policy evidence on managed workflow closeouts with disposable keys."""

from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from workflow_closeout_preview import prepare_closeout as preview_closeout
from workflow_lifecycle_first_event import request
from workflow_rework_profile import bootstrap, signed
from workflow_role_preview import CLOSEOUT_PREVIEW_DIGEST
from workflow_squash_integration_preview import squash_fixture
from workflow_staged_closeout import prepare_closeout as working_closeout
from workflow_staged_integration import PROJECT as WORKING_PROJECT


def governed_review(send, admitted, status_key):
    def call(method, route, body=None, **kwargs):
        technical = (body or {}).get("transition", "").rsplit("#", 1)[-1]
        if (method == "POST" and route.endswith("/reviews") and technical == "approve-technical-transition"
                and kwargs.get(status_key, 200) == 200):
            if "pin" not in admitted:
                task = route.split("/workflow/", 1)[0]
                admitted["ticket"] = task
                project = task.split("/tasks/", 1)[0]
                admitted["rule"] = project + "/rules/closeout-policy"
                policy = {"expected_revision": 0, "selector": {"ticket": task.split("/")[-1]},
                          "lifecycle": {"review_criteria": ["proof"], "completion_outcomes": ["fixed"]}}
                send("POST", admitted["rule"] + "/promote", policy, **{status_key: 201})
                pin = send("POST", task + "/accept", {})["admitted_policy"]
                admitted["pin"] = pin
                send(method, route, body, **(kwargs | {status_key: 409}))
            body = body | {"policy_evidence": {"policy": admitted["pin"], "criteria": {"proof": "Exact reviewed head"}}}
        return send(method, route, body, **kwargs)

    return call


def close_with_policy_recovery(send, route, body, admitted, status_key):
    assert admitted["pin"]
    send("POST", admitted["rule"] + "/revoke", {"expected_revision": 1}, **{status_key: 201})
    send("POST", route, body, actor=9, **{status_key: 409})
    send("POST", admitted["ticket"] + "/accept", {"expected_policy": admitted["pin"]})
    closed = send("POST", route, body, actor=9)
    assert closed["to_state"].endswith("#done")
    assert send("POST", route, body, actor=9) == closed


def exercise(host, signer):
    with TemporaryDirectory(prefix="lifecycle-policy-closeout-") as root:
        with host(str(Path(root) / "preview")) as origin:
            send = partial(signed, origin, signer)
            digest = CLOSEOUT_PREVIEW_DIGEST
            bootstrap(send, digest=digest, phase=False)
            artifact, objects = squash_fixture(Path(root) / "objects")
            admitted = {}
            route, _, _, _, body, _, _ = preview_closeout(
                governed_review(send, admitted, "expect"), "preview-policy", "preview-dependent", digest,
                artifact, objects)
            close_with_policy_recovery(send, route + "/closeout", body, admitted, "expect")
        state = Path(root) / "working"
        with host(str(state)) as origin:
            send = request(origin, signer)
            admitted = {}
            task, workflow, body, _, _, _, _ = working_closeout(
                governed_review(send, admitted, "status"), state, red=True)
            assert admitted["ticket"] == WORKING_PROJECT + "/tasks/" + task
            endpoint = workflow + "/attempts/1/closeout"
            closed = send("POST", endpoint, body, actor=9)
            assert closed["state"].endswith("#done")
            assert send("POST", endpoint, body, actor=9) == closed
