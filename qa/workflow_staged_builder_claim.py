"""Exercise staged builder claim admission on a disposable qualified host."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from run import ROOT, native, worker
from workflow_lifecycle_first_event import (
    DIGEST, PACKAGES_ROUTE, PROJECT, QUALIFICATION, TASK, WORKFLOW, candidate,
    refused_pin, request, seed, stage,
)
from signing import build_signer

from test_lifecycle_staged_admission import CLAIM_DIGEST, CLAIM_SOURCE_FILE

CLAIM_PACKAGE = ROOT / "crates/workflow/packages" / CLAIM_SOURCE_FILE


def stage_claim_package(send):
    seed(send)
    stage(send)
    send("POST", TASK + "/accept", {"workflow_digest": DIGEST})
    previous_pin = send("GET", WORKFLOW)
    candidate(send, "claim-admission-candidate")
    body = {
        "digest": CLAIM_DIGEST,
        "turtle": CLAIM_PACKAGE.read_text(),
        "staged_qualification": QUALIFICATION,
    }
    staged = send("POST", PACKAGES_ROUTE, body)
    assert staged["status"] == "staged"
    assert send("POST", PACKAGES_ROUTE, body) == staged
    assert send("POST", PACKAGES_ROUTE, {
        **body,
        "turtle": body["turtle"] + "\n# graph-equivalent but unreviewed source\n",
    }, status=400) == {"error": "unrecognized staged lifecycle package source"}
    refused_pin(send, PROJECT + "/tasks/claim-admission-candidate", digest=CLAIM_DIGEST)
    assert send("GET", WORKFLOW) == previous_pin
    assert previous_pin["workflow"]["digest"] == DIGEST
    return staged["status"], staged["digest"], previous_pin["workflow"]["state"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd", "both"], default="both")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    options = parser.parse_args()
    signer = build_signer()
    results = []
    with TemporaryDirectory(prefix="workflow-staged-builder-claim-") as temporary:
        root = Path(temporary)
        if options.host in ("native", "both"):
            start = monotonic()
            with native(root / "sqlite", executable=options.native_bin, workflow_role_preview=True) as origin:
                results.append(stage_claim_package(request(origin, signer)))
            print(f"SQLite staged claim package identity and pin refusal passed in {monotonic() - start:.2f}s")
        if options.host in ("workerd", "both"):
            start = monotonic()
            with worker(root / "workerd", config=options.worker_config, workflow_role_preview=True) as origin:
                results.append(stage_claim_package(request(origin, signer)))
            print(f"workerd staged claim package identity and pin refusal passed in {monotonic() - start:.2f}s")
    if len(results) == 2:
        assert results[0] == results[1]


if __name__ == "__main__":
    main()
