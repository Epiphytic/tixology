"""Attest exact staged child reviews on disposable native and workerd hosts."""

import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

from run import native, worker
from signing import build_signer
from workflow_hold_preview import DELEGATOR
from workflow_lifecycle_first_event import BRANCH, BUILD, PROJECT, request
from workflow_phased_coordinator import PACKAGE, delivery, enroll, rejected_storage_write
from workflow_staged_working_roles import WORKING_ROLE_PACKAGE
from workflow_rework_profile import ONTOLOGY

OWNER = PROJECT + "/phases/release"
WORKFLOW = PROJECT + "/tasks/implementation/workflow"
REVISION = "a" * 40


def designate(send, grant, principal):
    send("POST", PROJECT + "/grants", {
        "id": grant, "parent_id": "root-task", "recipient": principal, "branch": BRANCH,
        "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    send("POST", OWNER + "/coverage-authority", {"grant_id": grant})


def exercise(host, options, state, signer, package):
    delivery(host, options, state, signer, shared=False, package=package)
    with host(state, **options) as origin:
        send = request(origin, signer)
        before = send("GET", WORKFLOW)
        assert before["workflow"]["state"] == BUILD + "done"
        receipts = {entry["transition"]: entry for entry in before["receipts"]}
        child = {
            "task_id": "implementation", "attempt": 1, "work_revision": before["work_revision"],
            "integration_event_id": receipts[BUILD + "integrate-transition"]["event_id"],
            "closeout_event_id": receipts[BUILD + "closeout-transition"]["event_id"],
        }
        send("POST", OWNER + "/progress", {
            "expected_revision": None, "revision": REVISION,
            "stage": "review_approved", "evidence": "Review the exact declared child evidence",
        })
        designate(send, "phase-coverage", DELEGATOR)
        scope = send("GET", OWNER + "/coverage-scope", actor=9)
        body = {"phase_revision": REVISION, "phase_epoch": scope["phase_epoch"], "grant_id": "phase-coverage",
                "idempotency_key": "staged-coverage", "children": [child]}
        receipt = send("POST", OWNER + "/coverage", body, actor=9, raw=True)
        summary, = json.loads(receipt)["children"]
        assert summary["workflow_digest"] == package.digest
        assert all(summary[key] == value for key, value in child.items())
        designate(send, "self-coverage", ONTOLOGY)
        send("POST", OWNER + "/coverage", {**body, "grant_id": "self-coverage",
             "idempotency_key": "self-review"}, actor=4, status=403)
        send("POST", PROJECT + "/grants", {
            "id": "coverage-delegator", "parent_id": "root-task", "recipient": ONTOLOGY,
            "branch": BRANCH, "actions": ["read", "approve"], "delegable": True,
        }, status=201)
        send("POST", PROJECT + "/grants", {
            "id": "coverage-delegate", "parent_id": "coverage-delegator", "recipient": DELEGATOR,
            "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
        }, actor=4, status=201)
        send("POST", OWNER + "/coverage-authority", {"grant_id": "coverage-delegate"})
        send("POST", OWNER + "/coverage", {**body, "grant_id": "coverage-delegate",
             "idempotency_key": "delegated-self-review"}, actor=9, status=403)
        send("POST", OWNER + "/coverage", {**body, "idempotency_key": "wrong-head",
             "children": [{**child, "integration_event_id": "0" * 64}]}, actor=9, status=409)
        enroll(send, "unfinished", package=package)
        send("POST", OWNER + "/coverage", {**body, "idempotency_key": "unfinished-child",
             "children": [{**child, "task_id": "unfinished"}]}, actor=9, status=409)
        rejected_storage_write(state, """
            INSERT INTO workflow_phase_coverage_staged_children
              (phase_id, receipt_event, position, task_id, attempt, digest, work_revision,
               integration_event, closeout_event, repository_id, target_ref, merge_commit)
            SELECT phase_id, receipt_event, 31, task_id, attempt, digest, work_revision,
                   integration_event, closeout_event, repository_id, target_ref, merge_commit
            FROM workflow_phase_coverage_staged_children WHERE receipt_event = ?
        """, (json.loads(receipt)["event_id"],),
            "workflow phase coverage child requires its exact immutable header and terminal proof")
        rejected_storage_write(state, """
            DELETE FROM workflow_staged_phase_coverage_owners WHERE task_id = 'implementation'
        """, (), "staged phase coverage ownership is immutable")
        nested = PROJECT + "/phases/later-nested-phase"
        send("POST", nested + "/accept", {"tasks": []})
        send("POST", nested + "/progress", {
            "expected_revision": None, "revision": REVISION,
            "stage": "review_approved", "evidence": "Review nested phase",
        })
        send("POST", PROJECT + "/grants", {
            "id": "nested-reviewer", "parent_id": "root-task", "recipient": DELEGATOR,
            "branch": BRANCH + "implementation/", "actions": ["read", "approve"], "delegable": False,
        }, status=201)
        send("POST", nested + "/coverage-authority", {"grant_id": "nested-reviewer"})
        nested_scope = send("GET", nested + "/coverage-scope", actor=9)
        send("POST", nested + "/coverage", {**body, "phase_epoch": nested_scope["phase_epoch"],
             "grant_id": "nested-reviewer", "idempotency_key": "wrong-owner"}, actor=9, status=404)
        for stage in ("suspended", "review_approved"):
            send("POST", OWNER + "/progress", {"expected_revision": REVISION, "revision": REVISION,
                 "stage": stage, "evidence": "Advance the phase review epoch"})
        send("POST", OWNER + "/coverage", {**body, "idempotency_key": "obsolete-epoch"}, actor=9, status=409)
        assert send("GET", WORKFLOW) == before
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("POST", OWNER + "/coverage", body, actor=9, raw=True) == receipt
        assert send("GET", OWNER + "/coverage-receipts/phase-coverage/staged-coverage",
                    actor=9, raw=True) == receipt
        assert send("GET", WORKFLOW) == before


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path, required=True)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--phased-only", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="staged-coverage-") as directory:
        root = Path(directory)
        hosts = [(native, {"executable": args.native_bin})]
        if args.worker_config:
            hosts.append((worker, {"config": args.worker_config}))
        with patch.dict(os.environ, {
            "XDG_CONFIG_HOME": directory, "XDG_STATE_HOME": directory,
            "CLOUDFLARE_CF_FETCH_ENABLED": "false", "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
        }):
            for host, options in hosts:
                started = monotonic()
                profiles = (PACKAGE,) if args.phased_only else (PACKAGE, WORKING_ROLE_PACKAGE)
                for profile in profiles:
                    exercise(host, options, root / f"{host.__name__}-{profile.version}", args.signer, profile)
                print(f"{host.__name__}: exact staged coverage and replay for {len(profiles)} profiles "
                      f"in {monotonic() - started:.2f}s",
                      flush=True)


if __name__ == "__main__":
    main()
