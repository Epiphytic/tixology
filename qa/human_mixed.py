"""Signed human approval, rework and follow-up on disposable preview hosts."""

from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep, time
from unittest.mock import patch
import os

from run import ROOT, native, worker
from signing import build_signer
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_staged_admission import BINDING_ENV, qualification_worker_config
from workflow_lifecycle_first_event import QUALIFICATION
from workflow_approval_enabled_lifecycle import (
    BRANCH, BUILD, CONTROLLER, DESIGNATE_TASK_APPROVER, PROJECT, SUCCESSOR,
    TASK, WORKFLOW, enabled_technical_approval, run_case, signed_approval_decision,
)


class ExpiryProven(Exception):
    """The exact approval attempt failed after the designated grant expired."""


def exercise(send, state, *, expire=False):
    expiry = None
    decisions = set()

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
            expiry = int(time()) + 12
            payload = {**payload, "expires_at": expiry}
        if (method == "POST" and status == 200 and route.endswith("/working-task-approval/decision")
                and actor == 9 and payload["idempotency_key"] not in decisions):
            view = send("GET", WORKFLOW, actor=9)
            assert view["workflow"]["state"] == BUILD + "waiting-for-approval", view
            decision = "approve-task" if payload["decision"] == "approve" else "reject-task"
            waiting, = (step for step in view["steps"] if step["transition"] == BUILD + decision + "-transition")
            assert waiting["grant_id"] == "working-approval-approver", waiting
            agent = send("GET", WORKFLOW, actor=7)
            assert all(
                "route" not in step for step in agent["steps"]
                if step["transition"] == waiting["transition"]
            ), agent
            decisions.add(payload["idempotency_key"])
            if expire:
                assert expiry is not None and time() < expiry
                sleep(max(0, expiry - time()) + .15)
                before = project_snapshot(state)
                send(method, route, payload, actor=actor, status=403)
                assert project_snapshot(state) == before
                raise ExpiryProven
        return send(method, route, payload, actor=actor, status=status, raw=raw)

    def follow(api, state, package, technical, review):
        api("POST", PROJECT + "/grants", {
            "id": "agent-with-normal-approval", "parent_id": "root-task",
            "recipient": CONTROLLER, "branch": BRANCH + TASK + "/",
            "actions": ["read", "write", "approve"], "delegable": False,
        }, status=201)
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
