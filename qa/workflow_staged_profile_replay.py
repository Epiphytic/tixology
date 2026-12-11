"""Retain predecessor signed receipts and verify them against the same databases."""

import argparse
from contextlib import closing
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit

from rdf_revision_index import project_db, schema_version
from run import ROOT, native, worker
from signing import authorize, build_signer
from test_lifecycle_staged_admission import CLAIM_DIGEST, WORKING_DIGEST
from workflow_lifecycle_first_event import (
    DIGEST, PACKAGES_ROUTE, PROJECT, QUALIFICATION, WORKFLOW, candidate, refused_pin, request,
)
from workflow_staged_builder_claim import claim_new_package, retain_previous_pin
from workflow_staged_profile_schema import (
    check_pin_guards, check_schema, check_unregistered_working_ledger,
    copy_before_claim,
)
from workflow_staged_working_roles import WORKING_ROLE_PACKAGE, builder_to_independent_dispatch


ROUTES = (
    WORKFLOW,
    PROJECT + "/tasks/claim-admission-candidate/workflow",
    PROJECT + "/tasks/working-role-admission-candidate/workflow",
)


def canonical_projections(snapshots):
    result = {}
    for route, encoded in snapshots.items():
        projection = json.loads(bytes.fromhex(encoded))
        for receipt in projection["receipts"]:
            del receipt["event_id"], receipt["recorded_at"]
        canonical = json.dumps(projection, sort_keys=True, separators=(",", ":")).encode()
        result[route] = sha256(canonical).hexdigest()
    return result


def record(origin, signer, state):
    send = request(origin, signer)
    calls = {}

    def capture(method, route, body=None, *, actor=1, status=200, raw=False):
        if (method == "POST" and route == ROUTES[-1] + "/leases" and status == 200
                and body["idempotency_key"] == "builder-claim"
                and (route, actor, "builder-claim") not in calls):
            with closing(copy_before_claim(state)) as before:
                data = send(method, route, body, actor=actor, status=status, raw=True)
                check_unregistered_working_ledger(before, state, json.loads(data)["event_id"])
        else:
            data = send(method, route, body, actor=actor, status=status, raw=True)
        if (method == "POST" and status == 200 and body.get("idempotency_key")
                and body.get("workflow_digest") in (DIGEST, CLAIM_DIGEST, WORKING_DIGEST)
                and any(route.startswith(prefix + "/") for prefix in ROUTES)):
            key = (route, actor, body["idempotency_key"])
            request_bytes = json.dumps(body, separators=(",", ":")).encode()
            receipt = {
                "route": route, "body_hex": request_bytes.hex(), "actor": actor,
                "raw_hex": data.hex(), "sha256": sha256(data).hexdigest(),
            }
            assert calls.setdefault(key, receipt) == receipt, key
        return data if raw else json.loads(data)

    earlier = retain_previous_pin(capture)
    claim_new_package(capture, state, previous_pin=earlier)
    builder_to_independent_dispatch(capture, reviews=True, hints=True, keys=True, previous_pin=earlier)
    snapshots = {route: send("GET", route, actor=3, raw=True).hex() for route in ROUTES}
    candidate(send, "unregistered-profile")
    unregistered_pin = PROJECT + "/tasks/unregistered-profile"
    unregistered = "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71"
    source = ROOT / "crates/workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl"
    assert send("POST", PACKAGES_ROUTE, {
        "digest": unregistered, "turtle": source.read_text(), "staged_qualification": QUALIFICATION,
    }, status=400) == {"error": "unrecognized staged lifecycle package source"}
    refused_pin(send, unregistered_pin, unregistered)
    with closing(copy_before_claim(state)) as db:
        schema = check_schema(db)
        check_pin_guards(db, "unregistered-profile")
    return {
        "canonical_projections_sha256": canonical_projections(snapshots),
        "projections_hex": snapshots, "receipts": list(calls.values()), "schema_objects": schema,
    }


def recorded_body(receipt):
    return json.loads(bytes.fromhex(receipt["body_hex"]))


def durable_staged_ledger(state):
    tables = (
        "task_workflow_pins", "workflow_transition_receipts",
        "workflow_staged_builder_leases", "workflow_staged_role_events",
        "workflow_working_role_leases", "workflow_working_role_events",
        "workflow_handoff_notifications",
    )
    path = project_db(state)
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
        return tuple(db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall() for table in tables)


def replay(origin, signer, state, evidence):
    send = request(origin, signer)
    before = durable_staged_ledger(state)
    for receipt in evidence["receipts"]:
        actual = send("POST", receipt["route"], recorded_body(receipt), actor=receipt["actor"], raw=True)
        assert actual.hex() == receipt["raw_hex"], receipt["route"]
        assert sha256(actual).hexdigest() == receipt["sha256"], receipt["route"]
    for receipt in evidence["receipts"]:
        route, body, actor = receipt["route"], recorded_body(receipt), receipt["actor"]
        if route != ROUTES[-1] + "/events":
            continue
        request_bytes = bytes.fromhex(receipt["body_hex"])
        assert_http_replay_refused(origin, route, request_bytes)
        replacement = {**body, "workflow_digest": CLAIM_DIGEST}
        # This replacement is a legitimate signed request for a different
        # recognized profile, using the exact retained working receipt key.
        assert send("POST", route, replacement, actor=actor, status=409) == {
            "error": "workflow transition has no installed adapter",
        }
        missing_sequence = {key: value for key, value in body.items() if key != "expected_sequence"}
        assert send("POST", route, missing_sequence, actor=actor, status=400) == {
            "error": "staged lifecycle event requires expected_sequence",
        }
        # Reuse the original signature with only the body digest changed.
        token = authorize(signer, origin, "POST", route, request_bytes, f"{actor:064x}")
        changed = json.dumps(replacement, separators=(",", ":")).encode()
        assert_http_replay_refused(origin, route, changed, token=token)
    for route, previous in evidence["projections_hex"].items():
        assert send("GET", route, actor=3, raw=True).hex() == previous, route
    assert durable_staged_ledger(state) == before


def assert_http_replay_refused(origin, route, body, *, token=None):
    target = urlsplit(origin)
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = token
    with closing(http.client.HTTPConnection(target.hostname, target.port, timeout=10)) as conn:
        conn.request("POST", route, body, headers)
        reply = conn.getresponse()
        error = json.loads(reply.read())
    assert reply.status == 401 and set(error) == {"error"}, (reply.status, error)


def check_qualification_axis(origin, signer, evidence, axis):
    send = request(origin, signer)
    name = f"profile-{axis}"
    candidate(send, name)
    probe = PROJECT + "/tasks/" + name
    package_body = {
        "digest": WORKING_DIGEST, "turtle": WORKING_ROLE_PACKAGE.source.read_text(),
        "staged_qualification": QUALIFICATION,
    }
    if axis == "default":
        blockers = {"preview_host_required"}
    elif axis == "unbound":
        blockers = {"lifecycle_qualification_required"}
        assert send("POST", PACKAGES_ROUTE, package_body, status=400) == {
            "error": "invalid staged lifecycle qualification binding",
        }
    else:
        blockers = {"lifecycle_qualification_required"}
        assert send("POST", PACKAGES_ROUTE, package_body)["status"] == "staged"
        send("POST", probe + "/accept", {"workflow_digest": DIGEST})
        assert send("GET", probe + "/workflow")["steps"][0]["expected_sequence"] == 1
        candidate(send, name + "-working")
        probe += "-working"
    refused_pin(send, probe, WORKING_DIGEST)
    workflow = send("GET", ROUTES[-1], actor=3)
    assert workflow["receipts"] == json.loads(bytes.fromhex(evidence["projections_hex"][ROUTES[-1]]))["receipts"]
    assert workflow["steps"] and {step["unavailable"] for step in workflow["steps"]} == blockers
    for kept in evidence["receipts"]:
        if kept["route"] == ROUTES[-1] + "/events":
            response = send("POST", kept["route"], recorded_body(kept), actor=kept["actor"], status=409)
            assert set(response) == {"error"}
    assert send("GET", ROUTES[-1], actor=3) == workflow


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("record", "replay", "default", "unbound", "working-off"))
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("executable", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    for name in list(os.environ):
        if name.startswith("TIXOLOGY_"):
            del os.environ[name]
    signer = build_signer()
    start = monotonic()
    with TemporaryDirectory(prefix="staged-profile-host-") as settings:
        os.environ.update(
            XDG_CONFIG_HOME=settings, XDG_STATE_HOME=settings, CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(settings) / "registry"),
        )
        host = (native(args.state, executable=args.executable) if args.host == "native"
                else worker(args.state, config=args.executable))
        with host as origin:
            if args.command == "record":
                evidence = record(origin, signer, args.state)
            else:
                evidence = json.loads(args.evidence.read_text())
                assert evidence["host"] == args.host
                if args.command == "replay":
                    replay(origin, signer, args.state, evidence)
                else:
                    check_qualification_axis(origin, signer, evidence, args.command)
        with closing(sqlite3.connect(project_db(args.state))) as conn:
            schema = schema_version(conn)
            assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
            check_schema(conn)
    if args.command == "record":
        runner = {
            name: sha256((ROOT / name).read_bytes()).hexdigest()
            for name in (
                "qa/run.py", "qa/workflow_preview_gate.py", "qa/workflow_lifecycle_first_event.py",
                "qa/workflow_staged_builder_claim.py", "qa/workflow_staged_working_roles.py",
                "crates/native/scripts/signing.py", "crates/worker/tests/local.py",
                "crates/worker/wrangler.toml",
            )
        }
        evidence.update(revision=args.revision, host=args.host, synthetic_binding=QUALIFICATION,
                        schema=schema, runner_sha256=runner)
        args.evidence.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n")
    print(f"{evidence['revision']} schema {evidence['schema']} -> {args.revision} schema {schema} "
          f"{args.host} {args.command}: {len(evidence['receipts'])} receipts and "
          f"{len(evidence['projections_hex'])} projections in {monotonic() - start:.2f} s")


if __name__ == "__main__":
    main()
