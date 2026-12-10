"""Verify signed staged working-role qualification on disposable SQLite and workerd."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from run import ROOT, native, worker
from workflow_lifecycle_first_event import (
    PACKAGES_ROUTE, PROJECT, QUALIFICATION, WORKFLOW, candidate, refused_pin, request,
)
from workflow_staged_builder_claim import retain_previous_pin
from signing import build_signer

DIGEST = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
PACKAGE = ROOT / "crates/workflow/packages/predetermined-tree-lifecycle-working-preview.ttl"


def stage_working_package(send):
    earlier = retain_previous_pin(send)
    name = "working-role-admission-candidate"
    candidate(send, name)
    body = {"digest": DIGEST, "turtle": PACKAGE.read_text(), "staged_qualification": QUALIFICATION}
    staged = send("POST", PACKAGES_ROUTE, body)
    assert staged["status"] == "staged"
    assert staged["digest"] == DIGEST
    assert staged["version"] == "0.5.0-preview"
    assert send("POST", PACKAGES_ROUTE, body) == staged
    assert send("POST", PACKAGES_ROUTE, {
        **body, "turtle": body["turtle"] + "\n# graph-equivalent unqualified source\n",
    }, status=400) == {"error": "unrecognized staged lifecycle package source"}
    refused_pin(send, f"{PROJECT}/tasks/{name}", digest=DIGEST)
    assert send("GET", WORKFLOW) == earlier
    return staged["status"], staged["digest"], staged["version"], earlier["workflow"]["state"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd", "both"], default="both")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    signer = build_signer()
    results = []
    with TemporaryDirectory(prefix="workflow-staged-working-roles-") as temp:
        root = Path(temp)
        if args.host in ("native", "both"):
            with native(root / "sqlite", executable=args.native_bin, workflow_role_preview=True) as origin:
                results.append(stage_working_package(request(origin, signer)))
            print("SQLite signed 0.5 staging and pin fence passed")
        if args.host in ("workerd", "both"):
            with worker(root / "workerd", config=args.worker_config) as origin:
                results.append(stage_working_package(request(origin, signer)))
            print("workerd signed 0.5 staging and pin fence passed")
    if len(results) == 2:
        assert results[0] == results[1]


if __name__ == "__main__":
    main()
