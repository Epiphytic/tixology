"""Signed human approval, rework and follow-up on disposable preview hosts."""

from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep, time
from unittest.mock import patch
import os

from run import ROOT, native, worker
from signing import build_signer
from test_lifecycle_staged_admission import BINDING_ENV, qualification_worker_config
from workflow_lifecycle_first_event import QUALIFICATION
from workflow_integration_preview import TARGET
from workflow_approval_enabled_lifecycle import (
    BRANCH, BUILD, CONTROLLER, DESIGNATE_TASK_APPROVER, PROJECT, SUCCESSOR,
    TASK, WORKFLOW, enabled_technical_approval, run_case, signed_approval_decision,
)


class ExpiryProven(Exception):
    """The exact approval attempt failed after the designated grant expired."""


def exercise(send, state, *, expire=False):
    expiry = None
    decisions = set()
    provider = None

    def check(method, route, payload=None, *, actor=1, status=200, raw=False):
        nonlocal expiry
        if method == "POST" and route == WORKFLOW + "/leases" and actor == 3 and status == 200:
            build = send("GET", WORKFLOW, actor=3)
            step, = (step for step in build["steps"] if step["transition"] == BUILD + "claim-build-transition")
            assert step["grant_id"] == payload["enrollment_grant_id"], step
            assert step["route"] == route.removeprefix(PROJECT), step
            coordinator = send("GET", WORKFLOW, actor=2)
            assert all("route" not in step for step in coordinator["steps"]
                       if step["transition"] == BUILD + "claim-build-transition"), coordinator
        if expire and method == "POST" and route == PROJECT + "/grants" and (
            payload["id"] == "working-approval-approver"
        ):
            expiry = int(time()) + 20
            payload = {**payload, "expires_at": expiry}
        if (method == "POST" and status == 200 and route.endswith("/working-task-approval/decision")
                and actor == 9 and payload["idempotency_key"] not in decisions):
            view = send("GET", WORKFLOW, actor=9)
            assert view["workflow"]["state"] == BUILD + "waiting-for-approval", view
            decision = "approve-task" if payload["decision"] == "approve" else "reject-task"
            waiting, = (step for step in view["steps"] if step["transition"] == BUILD + decision + "-transition")
            assert waiting["grant_id"] == "working-approval-approver", waiting
            for other in (2, 3, 5, 7):
                agent = send("GET", WORKFLOW, actor=other)
                assert all(
                    "route" not in step for step in agent["steps"]
                    if step["transition"] == waiting["transition"]
                ), agent
            before = send("GET", WORKFLOW, raw=True)
            for grant in ("agent-with-normal-approval", "working-approval-requester"):
                send(method, route, {**payload, "grant_id": grant}, actor=7, status=403)
            assert send("GET", WORKFLOW, raw=True) == before
            decisions.add(payload["idempotency_key"])
            if expire:
                assert expiry is not None and time() < expiry
                sleep(max(0, expiry - time()) + .15)
                before = send("GET", WORKFLOW, raw=True)
                send(method, route, payload, actor=actor, status=403)
                expired = send("GET", WORKFLOW, actor=9)
                assert expired["workflow"]["state"] == BUILD + "waiting-for-approval"
                assert all(
                    "route" not in step for step in expired["steps"]
                    if step["transition"] == waiting["transition"]
                ), expired
                send("POST", PROJECT + "/workflow/integration-authority", {
                    "task": TASK, "grant": provider["grant_id"], "kind": "maintainer",
                }, status=409)
                send("POST", WORKFLOW + "/attempts/1/integration-authorizations",
                     provider, actor=10, status=403)
                assert send("GET", WORKFLOW, raw=True) == before
                raise ExpiryProven
        return send(method, route, payload, actor=actor, status=status, raw=raw)

    def follow(api, state, package, technical, review):
        nonlocal provider
        api("POST", PROJECT + "/grants", {
            "id": "agent-with-normal-approval", "parent_id": "root-task",
            "recipient": CONTROLLER, "branch": BRANCH + TASK + "/",
            "actions": ["read", "write", "approve"], "delegable": False,
        }, status=201)
        if expire:
            grant = "expiry-provider-maintainer"
            api("POST", PROJECT + "/grants", {
                "id": grant, "parent_id": "root-task", "branch": BRANCH + TASK + "/",
                "recipient": "a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7",
                "actions": ["read", "approve"], "delegable": False,
            }, status=201)
            artifact = review["review"]
            provider = {
                "workflow_digest": package.digest, "expected_revision": technical["work_revision"],
                "grant_id": grant, "idempotency_key": "provider-after-expired-human-approval",
                "artifact_event_id": artifact["artifact_event_id"], "ontology_event_id": artifact["ontology_event_id"],
                "technical_event_id": technical["event_id"], "integration_target": TARGET,
                "pull_request": {
                    "id": "9007199254740995", "number": "7", "state": "open",
                    "base_repository_id": TARGET["repository_id"], "head_repository_id": TARGET["repository_id"],
                    "target_ref": TARGET["ref"], "base": artifact["base"], "head": artifact["head"],
                },
            }
        return signed_approval_decision(
            api, state, package, technical, review,
            outcome="approve" if expire else "reject",
            designate_route=DESIGNATE_TASK_APPROVER, provider=not expire,
        )

    try:
        report = enabled_technical_approval(check, state, SUCCESSOR, follow=follow)
    except ExpiryProven:
        assert expire
        return "designated human grant expired; decision and graph mutation refused"
    assert not expire and len(decisions) == 2
    return report


def main():
    with TemporaryDirectory(prefix="human-mixed-") as temporary:
        root = Path(temporary)
        env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
        env.update(
            XDG_CONFIG_HOME=temporary, XDG_STATE_HOME=temporary,
            CLOUDFLARE_CF_FETCH_ENABLED="false", CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
            WRANGLER_LOG_PATH=str(root / "wrangler.log"), npm_config_offline="true",
            TIXOLOGY_LIFECYCLE_WORKING_ROLES="1",
            TIXOLOGY_LIFECYCLE_TASK_APPROVAL_SUCCESSOR=SUCCESSOR.digest,
            **{variable: QUALIFICATION[field] for field, variable in BINDING_ENV.items()},
        )
        with patch.dict(os.environ, env, clear=True):
            signer = build_signer()
            config = qualification_worker_config(ROOT, True, root, {}, env, {})
            hosts = (
                ("SQLite", native, {"workflow_role_preview": True}),
                ("workerd", worker, {"config": config}),
            )
            for name, host, options in hosts:
                for expire in (False, True):
                    with TemporaryDirectory(dir=root) as state:
                        result = run_case(
                            host, options, Path(state), signer,
                            lambda send, state: exercise(send, state, expire=expire),
                        )
                        print(f"{name}: {result}", flush=True)


if __name__ == "__main__":
    main()
