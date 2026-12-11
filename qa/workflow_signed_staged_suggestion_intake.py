"""Exercise signed provenance followed by staged suggestion admission on both hosts.

Use local preview builds configured with the existing synthetic QUALIFICATION.
Pass the exact reviewed 0.5 Turtle source and prebuilt Native and Worker paths.
The expected-success probe reports a failure after checking the cold refusal.
"""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import tomllib
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import ROOT, native, worker
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_staged_admission import build_signer, signed
from workflow_lifecycle_first_event import QUALIFICATION
from workflow_staged_suggestion_intake import (
    DIGEST as UNSAFE_PREDECESSOR, SOURCE as UNSAFE_PREDECESSOR_SOURCE,
    SOURCE_SHA256 as UNSAFE_PREDECESSOR_SOURCE_SHA256,
)
from workflow_staged_follow_up_approval import (
    PROJECT, PROPOSER, RECEIPTS, REVIEWER, REVIEWER_GRANT, ISSUER,
    SignedStagedFollowUpApproval,
)

DIGEST = "36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73"
SOURCE_SHA256 = "381fee69fa83e3a53850efe72f8869cd79e29f17f3f9588763d9fca66d52b2f1"
SOURCE = ROOT / "crates/workflow/tests/fixtures/suggestion-pool-lifecycle-working-hold-rework-preview.ttl"
PACKAGES = PROJECT + "/workflow/packages"
UNRECOGNIZED = {"error": "unrecognized staged lifecycle package source"}


def assert_signed_approval(send, state, case, parent, expected_schema):
    task_id, proposal, proposal_route, route, body = case.prepare(send, parent)
    receipt = send("POST", route, body, actor=2, raw=True)
    assert send("POST", route, body, actor=2, raw=True) == receipt
    evidence = json.loads(receipt)
    assert evidence["proposal_id"] == proposal["id"]
    assert evidence["proposal_digest"] == body["proposal_digest"]
    assert evidence["outcome"] == "approved"
    assert evidence["reviewer"] == REVIEWER
    assert evidence["proposer"] == PROPOSER
    assert evidence["enrollment_issuer"] == ISSUER
    assert evidence["grant_id"] == REVIEWER_GRANT
    assert evidence["credential_mechanism"] == "nostr"
    event = evidence["signed_event_id"]
    assert len(event) == 64 and int(event, 16) > 0
    assert evidence["result"] == {"task_id": task_id, "node_version": 1, "work_revision": 1}
    disposition = send("GET", proposal_route, actor=2)
    assert disposition["outcome"] == "approved" and disposition["reviewer"] == REVIEWER
    assert disposition["resulting_revisions"] == [{"id": task_id, "version": 1}]
    with closing(sqlite3.connect(project_db(state))) as store:
        assert schema_version(store) == expected_schema
        assert store.execute(
            "SELECT accepted_at, accepted_by, accepted_implicitly FROM nodes WHERE id = ?",
            (task_id,),
        ).fetchone() == (None, None, 0)
        row = store.execute(
            f"""SELECT proposal_digest, review_event_id, reviewer, proposer, enrollment_issuer,
                       grant_id, authority_lineage, result_task_id, result_work_revision
                FROM {RECEIPTS} WHERE proposal_id = ?""", (proposal["id"],),
        ).fetchone()
        assert row == (
            body["proposal_digest"], event, REVIEWER, PROPOSER, ISSUER, REVIEWER_GRANT,
            json.dumps(evidence["authority_lineage"], separators=(",", ":"), sort_keys=True),
            task_id, 1,
        ), row
    task = f"{PROJECT}/tasks/{task_id}"
    assert send("GET", task + "/workflow", actor=2)["workflow"] is None
    assert task_id not in {entry["id"] for entry in send("GET", PROJECT + "/tasks/ready")}
    send("POST", task + "/claim", {"lease_seconds": 30}, expected=409)
    return task, task_id


def cold_stage(send, state, case, parent, source, label, expected_schema):
    case.seed(send)
    task, task_id = assert_signed_approval(send, state, case, parent, expected_schema)
    snapshot = project_snapshot(state)
    stage = {"digest": DIGEST, "turtle": source, "staged_qualification": QUALIFICATION}
    try:
        receipt = send("POST", PACKAGES, stage)
    except AssertionError as failure:
        assert failure.args == (("POST", PACKAGES, 200, 400, UNRECOGNIZED),), failure
        send("GET", f"{PACKAGES}/{DIGEST}/staged-admission", expected=404)
        assert send("POST", task + "/accept", {"workflow_digest": DIGEST}, expected=400) == {
            "error": "unknown workflow package digest",
        }
        assert send("GET", task + "/workflow", actor=2)["workflow"] is None
        assert project_snapshot(state) == snapshot
        with closing(sqlite3.connect(project_db(state))) as store:
            for table in ("workflow_packages", "workflow_lifecycle_staged_admissions",
                          "workflow_working_profiles", "workflow_activations"):
                assert store.execute(f"SELECT 1 FROM {table} WHERE digest = ?", (DIGEST,)).fetchone() is None
            for table in ("task_workflow_pins", "task_leases", "workflow_working_role_leases"):
                assert store.execute(f"SELECT 1 FROM {table} WHERE task_id = ?", (task_id,)).fetchone() is None
        case.assert_legacy_control(send, state)
        return f"{label}/{parent}: expected signed staging 200, got 400 {UNRECOGNIZED}; exact signed approval and cold state preserved"
    assert_admission_boundary(send, state, task, stage, receipt)
    return None


def assert_admission_boundary(send, state, task, stage, receipt):
    assert receipt["digest"] == DIGEST and receipt["status"] == "staged", receipt
    assert receipt["version"] == "0.5.0-working-preview"
    assert send("POST", PACKAGES, stage) == receipt
    assert send("GET", f"{PACKAGES}/{DIGEST}/staged-admission") == receipt
    before = project_snapshot(state)
    assert send("POST", PACKAGES, {
        **stage, "turtle": stage["turtle"] + "\n# equivalent but unreviewed bytes\n",
    }, expected=400) == UNRECOGNIZED
    old_source = UNSAFE_PREDECESSOR_SOURCE.read_bytes()
    assert sha256(old_source).hexdigest() == UNSAFE_PREDECESSOR_SOURCE_SHA256
    assert send("POST", PACKAGES, {
        **stage, "digest": UNSAFE_PREDECESSOR, "turtle": old_source.decode(),
    }, expected=400) == UNRECOGNIZED
    send("GET", f"{PACKAGES}/{UNSAFE_PREDECESSOR}/staged-admission", expected=404)
    send("POST", task + "/claim", {"lease_seconds": 30}, expected=409)
    assert send("GET", task + "/workflow", actor=2)["workflow"] is None
    assert task.rsplit("/", 1)[-1] not in {
        row["id"] for row in send("GET", PROJECT + "/tasks/ready")
    }
    assert project_snapshot(state) == before


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-bin", "worker-config"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--source", type=Path, default=SOURCE)
    parser.add_argument("--schema-version", type=int, default=latest_schema_version())
    args = parser.parse_args()
    source = args.source.read_bytes()
    if sha256(source).hexdigest() != SOURCE_SHA256:
        parser.error("source does not match the reviewed 0.5 fixture")
    config = args.worker_config.resolve(strict=True)
    settings = tomllib.loads(config.read_text())
    if "build" in settings or not (config.parent / settings["main"]).is_file():
        parser.error("Worker configuration must point to a prebuilt local shim")
    hosts = (
        ("SQLite", native, {"executable": args.native_bin.resolve(strict=True)}),
        ("workerd", worker, {"config": config}),
    )
    failures = []
    with TemporaryDirectory(prefix="signed-staged-suggestion-intake-") as directory:
        environment = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
        environment.update(
            XDG_CONFIG_HOME=directory,
            XDG_STATE_HOME=directory,
            CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(directory) / "registry"),
            WRANGLER_LOG_PATH=str(Path(directory) / "wrangler.log"),
        )
        with patch.dict(os.environ, environment, clear=True):
            signer = build_signer()
            for label, host, options in hosts:
                for parent in ("managed", "standalone"):
                    with TemporaryDirectory(dir=directory) as state, host(state, **options) as origin:
                        def send(*args, **kwargs):
                            return signed(origin, signer, *args, **kwargs)
                        failure = cold_stage(
                            send, state, SignedStagedFollowUpApproval(), parent,
                            source.decode(), label, args.schema_version,
                        )
                        if failure is not None:
                            failures.append(failure)
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
