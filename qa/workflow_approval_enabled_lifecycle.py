"""Exercise the signed technical approval split on disposable local hosts.

Supply prebuilt workflow-role-preview hosts with working roles and the
synthetic QUALIFICATION in workflow_lifecycle_first_event. The Worker
config must omit its build command and use a prebuilt local shim. Use the
disposable fixture signer.

The default invocation requires both profile paths to succeed. The opt-in
--expect-unqualified invocation verifies both exact refusals on the selected schema.
Admission fails before lease, storage fence and review adapter behavior can
be observed for the enabled profile.
"""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic
import tomllib
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_approval_enabled_refusal import DIGEST, SOURCE, SOURCE_SHA256, UNKNOWN_DIGEST, VERSION
from test_lifecycle_staged_admission import ACTIVATIONS
from workflow_disabled_approval_fence import TASK, WORKFLOW, approve, signed_snapshot
from workflow_lifecycle_first_event import (
    BUILD, PACKAGES_ROUTE, PROJECT, QUALIFICATION, WORKFLOW as RETAINED_WORKFLOW, candidate, request,
)
from workflow_rework_profile import ISSUER
from workflow_staged_builder_claim import retain_previous_pin
from workflow_staged_working_roles import (
    WORKING_ROLE_PACKAGE, WorkingRolePackage, builder_to_independent_dispatch,
)

REVIEWER = 5
UNGATED = WORKING_ROLE_PACKAGE.technical_transition
GATED = BUILD + "approve-technical-with-gate-transition"
APPROVAL_READY = BUILD + "approval-request-ready"
ENABLED_PACKAGE = WorkingRolePackage(DIGEST, SOURCE, VERSION, GATED)
ADMISSION_ERROR = "unrecognized staged lifecycle package source"
ACCEPT = f"{PROJECT}/tasks/{TASK}/accept"


def readonly_project(state):
    return closing(sqlite3.connect(f"{project_db(state).as_uri()}?mode=ro", uri=True))


def exact_unqualified_refusals(send, state, *, expected_schema=74):
    retain_previous_pin(send)
    candidate(send, TASK)

    def read():
        return (
            send("GET", ACTIVATIONS, raw=True),
            send("GET", RETAINED_WORKFLOW, raw=True),
            send("GET", WORKFLOW, raw=True),
        )

    before = read()
    assert json.loads(before[2])["workflow"] is None
    rows = project_snapshot(state)
    reply = send("POST", PACKAGES_ROUTE, {
        "digest": DIGEST, "turtle": SOURCE.read_text(), "staged_qualification": QUALIFICATION,
    }, status=400)
    assert reply == {"error": ADMISSION_ERROR}, reply
    assert read() == before
    assert project_snapshot(state) == rows
    send("GET", f"{PACKAGES_ROUTE}/{DIGEST}/staged-admission", status=404)
    reply = send("POST", ACCEPT, {"workflow_digest": DIGEST, "enrollment_issuer": ISSUER}, status=400)
    assert reply == {"error": UNKNOWN_DIGEST}, reply
    assert read() == before
    assert project_snapshot(state) == rows

    with readonly_project(state) as db:
        assert schema_version(db) == expected_schema
        for table in ("workflow_packages", "workflow_package_admissions", "workflow_lifecycle_staged_admissions"):
            assert db.execute(f"SELECT 1 FROM {table} WHERE digest = ?", (DIGEST,)).fetchone() is None, table
        for table in ("task_workflow_pins", "workflow_transition_receipts", "workflow_working_role_events"):
            assert db.execute(
                f"SELECT 1 FROM {table} WHERE task_id = ? OR digest = ?", (TASK, DIGEST),
            ).fetchone() is None, table
    return f"schema {expected_schema} signed stage 400 ({ADMISSION_ERROR}), accept 400 ({UNKNOWN_DIGEST}), receipt 404; rows unchanged"


def active_technical_review(send, package):
    route, body = builder_to_independent_dispatch(send, reviews=True, pause_technical=True, package=package)
    view, _ = signed_snapshot(send)
    assert (body["expected_revision"], body["expected_sequence"]) == (1, 10)
    assert view["work_revision"] == 1
    assert view["workflow"]["state"] == BUILD + "technical-in-review"
    assert view["workflow"]["digest"] == package.digest
    assert [row["sequence"] for row in view["receipts"]] == list(range(1, 10))
    steps = {step["transition"]: step for step in view["steps"]}
    actionable = [
        key for key in (UNGATED, GATED)
        if key in steps and steps[key]["unavailable"] is None and "route" in steps[key]
    ]
    assert actionable == [package.technical_transition], steps
    return route, body, view, steps


def disabled_control(send, state):
    route, body, _, _ = active_technical_review(send, WORKING_ROLE_PACKAGE)
    with readonly_project(state) as db:
        schema = schema_version(db)
    approve(send, state, schema, route, body)
    return "ungated technical approval reached ready-to-push; one effect, retired lease and byte-identical replay"


def enabled_technical_approval(send, state):
    route, body, before, steps = active_technical_review(send, ENABLED_PACKAGE)
    assert UNGATED not in steps
    step = steps[GATED]
    assert step["route"] == route.removeprefix(PROJECT)
    assert step["expected_sequence"] == 10
    assert step["lease_event_id"] == body["lease_event_id"]
    assert step["lease_generation"] == body["lease_generation"]
    assert body["transition"] == GATED

    with readonly_project(state) as db:
        lease = db.execute("""
            SELECT effective_expires_at, retired_at
            FROM workflow_working_lease_fences
            WHERE task_id = ? AND role = ? AND generation = ? AND event_id = ? AND digest = ?
        """, (TASK, body["role"], body["lease_generation"], body["lease_event_id"], DIGEST)).fetchone()
    assert lease == (step["lease_expires_at"], None), lease

    stored = project_snapshot(state)
    send("POST", route, {**body, "transition": UNGATED}, actor=REVIEWER, status=409)
    assert signed_snapshot(send)[0] == before
    assert project_snapshot(state) == stored

    raw = send("POST", route, body, actor=REVIEWER, raw=True)
    event = json.loads(raw)
    assert (event["sequence"], event["transition"], event["to_state"]) == (10, GATED, APPROVAL_READY)
    assert event["workflow_digest"] == DIGEST

    after = project_snapshot(state)
    for table in ("workflow_working_reviews", "workflow_working_role_events", "workflow_handoff_notifications"):
        assert after[table].total() == stored[table].total() + 1, table
        with readonly_project(state) as db:
            assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE task_id = ? AND event_id = ?",
                              (TASK, event["event_id"])).fetchone() == (1,), table
    with readonly_project(state) as db:
        assert db.execute("""
            SELECT workflow_digest, transition, to_state
            FROM workflow_handoff_notifications WHERE task_id = ? AND event_id = ?
        """, (TASK, event["event_id"])).fetchone() == (DIGEST, GATED, APPROVAL_READY)
        assert db.execute("""
            SELECT retired_at, active_until FROM workflow_working_lease_fences
            WHERE task_id = ? AND role = ? AND generation = ?
        """, (TASK, body["role"], body["lease_generation"])).fetchone() == (event["recorded_at"],) * 2

    view, _ = signed_snapshot(send)
    assert view["workflow"]["state"] == APPROVAL_READY
    assert [receipt["sequence"] for receipt in view["receipts"]] == list(range(1, 11))
    assert view["receipts"][-1]["event_id"] == event["event_id"]
    (next_step,) = send("GET", WORKFLOW, actor=2)["steps"]
    assert next_step["transition"] == BUILD + "request-approval-transition"
    assert next_step["role"] == BUILD + "phase-reviewer"
    assert all("/integration-leases" not in step.get("route", "") for step in view["steps"])
    assert "/integration-leases" not in next_step.get("route", "")
    assert send("POST", route, body, actor=REVIEWER, raw=True) == raw
    assert project_snapshot(state) == after
    assert signed_snapshot(send)[0] == view
    return "gated technical approval reached approval-request-ready; one effect, retired lease and byte-identical replay"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-bin", "worker-config", "signer"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expect-unqualified", action="store_true",
                        help="verify exact stage and accept refusals on the selected schema")
    parser.add_argument("--schema", type=int, choices=range(74, latest_schema_version() + 1), default=74,
                        help="expected schema for the unqualified probes")
    args = parser.parse_args()
    signer = args.signer.resolve(strict=True)
    config = args.worker_config.resolve(strict=True)
    settings = tomllib.loads(config.read_text())
    if "build" in settings or not (config.parent / settings["main"]).is_file():
        parser.error("Worker config must reference a prebuilt local shim and omit [build]")
    assert sha256(SOURCE.read_bytes()).hexdigest() == SOURCE_SHA256
    hosts = (
        ("sqlite", native, {"executable": args.native_bin.resolve(strict=True)}),
        ("workerd", worker, {"config": config}),
    )
    if args.expect_unqualified:
        def unqualified(send, state):
            return exact_unqualified_refusals(send, state, expected_schema=args.schema)

        cases = (("unqualified", unqualified),)
    else:
        cases = (("disabled-control", disabled_control), ("enabled-positive", enabled_technical_approval))
    failures = []
    for host_name, host, options in hosts:
        for case_name, case in cases:
            label = f"{host_name} {case_name}"
            started = monotonic()
            with TemporaryDirectory(prefix="approval-enabled-lifecycle-") as temporary:
                state = Path(temporary) / "project"
                env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
                env.update(
                    XDG_CONFIG_HOME=temporary,
                    XDG_STATE_HOME=temporary,
                    CLOUDFLARE_CF_FETCH_ENABLED="false",
                    CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(temporary) / "registry"),
                    WRANGLER_LOG_PATH=str(Path(temporary) / "wrangler.log"),
                    npm_config_offline="true",
                )
                try:
                    with patch.dict(os.environ, env, clear=True), host(state, **options) as origin:
                        result = case(request(origin, signer), state)
                except AssertionError as error:
                    print(f"{label}: FAIL {error!r}", flush=True)
                    failures.append(label)
                else:
                    print(f"{label}: {result} ({monotonic() - started:.2f}s)", flush=True)
    if failures:
        raise SystemExit("Failed cases: " + ", ".join(failures))


if __name__ == "__main__":
    main()
