"""Verify staged task coverage and settlement with real signed clients on both local hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from unittest.mock import patch

from run import native, worker
from workflow_covered_by_preview import decision as legacy_decision, discard_closeout_response
from workflow_hold_preview import DELEGATOR
from workflow_lifecycle_first_event import BRANCH, BUILD, PROJECT, request
from workflow_phased_coordinator import (
    CLOSER, INTEGRATOR, PACKAGE, TARGET, claim_request, designate, enroll, seed,
)
from workflow_rework_profile import signed
from workflow_staged_closeout import advance_current_revision
from workflow_staged_integration import approve_and_claim, prepare

COVERED = PROJECT + "/tasks/covered"
COVERAGE = COVERED + "/coverage"



def decision(*args, **kwargs):
    return {**legacy_decision(*args, **kwargs), "workflow_digest": PACKAGE.digest, "owning_phase_id": "release"}


def exercise(host, options, state, signer):
    with host(state, crash_on_exit=True, **options) as origin:
        api = request(origin, signer)
        seed(api)

        def send(method, route, body=None, *, actor=1, **kwargs):
            if method == "POST" and route.endswith("/dispatch") and actor == 2:
                body = {**body, "dispatch_grant_id": "root-task"}
                actor = 1
            return api(method, route, body, actor=actor, **kwargs)

        requirements = ["correct exact counters", "retain recoverable receipt"]
        covered = enroll(send, "covered", document={"coverage_requirements": requirements})
        case = prepare(send, package=PACKAGE, intake_setup=lambda client, package:
                       enroll(client, "covering", package=package))
        task, workflow, _, _, _ = case
        covering_revision = api("GET", workflow)["work_revision"]
        def grant(name, path, recipient, actions):
            api("POST", PROJECT + "/grants", {
                "id": name, "parent_id": "root-task", "recipient": recipient,
                "branch": path, "actions": actions, "delegable": False,
            }, status=201)

        def authority(name, reviewer):
            grant(f"cover-{name}", BRANCH + name + "/", reviewer, ["read", "approve"])
            api("POST", PROJECT + f"/tasks/{name}/coverage-authority", {"grant_id": f"cover-{name}"})

        authority("covered", DELEGATOR)
        approval = decision(task, covered[1], covering_revision, "full-manifest",
                            requirements, grant="cover-covered")
        no_read = api("POST", COVERAGE, approval, actor=9, status=404)
        missing = api("POST", COVERAGE, {**approval, "covering_task_id": "missing"}, actor=9, status=404)
        assert no_read == missing
        grant("coverage-reader", BRANCH + "covering/", DELEGATOR, ["read"])
        api("POST", COVERAGE, {**approval, "covering_revision": covering_revision + 1}, actor=9, status=409)
        api("POST", COVERAGE, {**approval, "workflow_digest": "0" * 64}, actor=9, status=409)
        api("POST", COVERAGE, {**approval, "owning_phase_id": "other"}, actor=9, status=409)
        api("POST", COVERAGE, {**approval, "requirements": requirements[:1]}, actor=9, status=409)
        rejected = api("POST", COVERAGE, {**approval, "decision": "reject", "idempotency_key": "reject"}, actor=9)
        reopened = api("POST", COVERAGE, {
            **approval, "decision": "reopen", "idempotency_key": "reopen",
            "previous_event_id": rejected["event_id"],
        }, actor=9)
        approval["previous_event_id"] = reopened["event_id"]
        receipt = api("POST", COVERAGE, approval, actor=9, raw=True)
        assert api("POST", COVERAGE, approval, actor=9, raw=True) == receipt
        role_route, role_body = claim_request(covered)
        api("POST", role_route, role_body, actor=3, status=409)
        steps = api("GET", COVERED + "/workflow", actor=3)["steps"]
        claim_step, = [step for step in steps if step["event"] == BUILD + "claim-build"]
        assert claim_step["unavailable"] == "task_coverage_approved" and not claim_step.get("route"), claim_step

        api("POST", PROJECT + "/edges", {
            "from_id": "covering", "to_id": "covered", "kind": "depends_on",
        }, status=409)
        api("POST", PROJECT + "/nodes", {
            "id": "after-covered", "path": "/task/after-covered/", "title": "Follow-up",
        }, status=201)
        api("POST", PROJECT + "/edges", {
            "from_id": "after-covered", "to_id": "covered", "kind": "depends_on",
        }, status=201)
        assert "after-covered" not in {row["id"] for row in api("GET", PROJECT + "/tasks/ready")}
        with advance_current_revision(state, "covered", covered[1]):
            view = api("GET", COVERAGE, actor=9)
            assert view["status"] == "stale" and view["settlement"] is None
        assert api("GET", COVERAGE, actor=9)["status"] == "active"

        later = "later-dependent"
        later_context = enroll(send, later, document={"coverage_requirements": requirements})
        later_route = PROJECT + f"/tasks/{later}/coverage"
        authority(later, CLOSER)
        grant("later-covering-reader", BRANCH + "covering/", CLOSER, ["read"])
        api("POST", later_route, decision(task, later_context[1], covering_revision, "later-decision",
            requirements, grant=f"cover-{later}"), actor=12)

        raced = enroll(send, "raced", document={"coverage_requirements": requirements})
        authority("raced", DELEGATOR)
        raced_route, raced_body = claim_request(raced)
        raced_decision = decision(task, raced[1], covering_revision, "claim-race",
                                  requirements, grant="cover-raced")
        with ThreadPoolExecutor(max_workers=2) as pool:
            competing = [
                pool.submit(signed, origin, signer, "POST", raced_route, raced_body, actor=3, expect=(200, 409)),
                pool.submit(signed, origin, signer, "POST", PROJECT + "/tasks/raced/coverage",
                            raced_decision, actor=9, expect=(200, 409)),
            ]
            assert sum("event_id" in job.result() for job in competing) == 1

        integration = approve_and_claim(send, case, state, integrator_recipient=CLOSER, integrator_actor=12)
        merge = integration["merge"]
        sleep(max(0, integration["approval_at"] // 1_000_000 + 1 - time() + 0.02))
        merge["proof"]["reported_merged_at"] = int(time())
        merged = api("POST", integration["merge_route"], merge, actor=12)
        assert api("GET", COVERED + "/status")["status"] == "open"
        grant = designate(send, task, "integrator", INTEGRATOR, "independent-closeout")
        closeout = {
            "workflow_digest": PACKAGE.digest, "expected_revision": merged["work_revision"],
            "expected_sequence": merged["sequence"] + 1, "grant_id": grant,
            "idempotency_key": "exact-closeout", "integration_event_id": merged["event_id"],
            "approval_digest": merged["approval_digest"], "integration_target": TARGET,
            "merge_commit": merged["proof"]["merge_commit"], "reviewed_head": merged["proof"]["head"],
            "lease_event_id": merge["lease_event_id"], "lease_generation": merge["lease_generation"],
        }
        route = workflow + "/attempts/1/closeout"
        api("POST", route, {**closeout, "merge_commit": "0" * 40}, actor=8, status=409)
        assert api("GET", COVERAGE, actor=9)["settlement"] is None
        discard_closeout_response(origin, signer, route, closeout)
        terminal_event = next(row["event_id"] for row in api("GET", workflow)["receipts"]
                              if row["transition"] == BUILD + "closeout-transition")
        settled = api("GET", COVERAGE, actor=9)
        assert settled["status"] == "settled", settled
        assert settled["settlement"]["decision_event_id"] == json.loads(receipt)["event_id"]
        assert settled["decisions"][-1]["workflow_digest"] == PACKAGE.digest
        assert settled["decisions"][-1]["owning_phase_id"] == "release"
        assert settled["settlement"]["covering_closeout_event_id"] == terminal_event
        assert api("GET", later_route, actor=12)["status"] == "stale"
        assert api("GET", PROJECT + f"/tasks/{later}/status")["status"] == "open"

    with host(state, **options) as origin:
        api = request(origin, signer)
        replay = api("POST", route, closeout, actor=8, raw=True)
        assert json.loads(replay)["event_id"] == terminal_event
        assert api("POST", route, closeout, actor=8, raw=True) == replay
        assert api("POST", COVERAGE, approval, actor=9, raw=True) == receipt
        assert api("GET", COVERAGE, actor=9) == settled
        assert api("GET", COVERED + "/status")["status"] == "completed"
        assert "after-covered" in {row["id"] for row in api("GET", PROJECT + "/tasks/ready")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path, required=True)
    options = parser.parse_args()
    hosts = []
    if options.native_bin:
        hosts.append((native, {"executable": options.native_bin.resolve(strict=True)}))
    if options.worker_config:
        hosts.append((worker, {"config": options.worker_config.resolve(strict=True)}))
    if not hosts:
        parser.error("choose at least one local host")
    signer = options.signer.resolve(strict=True)
    with TemporaryDirectory(prefix="staged-covered-by-") as tmp:
        root = Path(tmp)
        with patch.dict(os.environ, {
            "XDG_CONFIG_HOME": tmp, "XDG_STATE_HOME": tmp,
            "CLOUDFLARE_CF_FETCH_ENABLED": "false",
            "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
        }):
            for host, config in hosts:
                started = monotonic()
                exercise(host, config, root / host.__name__, signer)
                print(f"{host.__name__}: staged covered-by, signed closeout and restart in {monotonic() - started:.2f}s")


if __name__ == "__main__":
    main()
