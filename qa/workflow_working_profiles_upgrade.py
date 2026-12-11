"""Verify persisted schema-74 working profiles through the signed local hosts.

Supply prebuilt preview hosts with working roles and the synthetic QUALIFICATION
in workflow_lifecycle_first_event. Supply the schema-74 predecessor and schema-75
candidate for each host. Both Worker configs must use prebuilt local shims and
omit the build command. Use the disposable fixture signer.
"""

import argparse
from collections import Counter
from contextlib import closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic
import tomllib
from unittest.mock import patch
from urllib.parse import urlsplit

from rdf_revision_index import project_db, schema_version
from run import native, worker
from signing import authorize
from test_lifecycle_admission_rollback import project_snapshot
from test_workflow_working_profiles_schema import (
    LEASES, PROFILES, SEALS, lease_triggers, schema_objects,
)
from workflow_approval_enabled_lifecycle import disabled_control, exact_unqualified_refusals
from workflow_disabled_approval_fence import approve
from workflow_lifecycle_first_event import DIGEST as EARLIER_ADMITTED_DIGEST, PROJECT, request
from workflow_staged_builder_hold import automatic_expiry, explicit_hold, prepare as prepare_builder_hold
from workflow_staged_changed_head import observation
from workflow_staged_closeout import prepare_closeout
from workflow_staged_integration import approve_and_claim, prepare as prepare_integration
from workflow_staged_working_roles import DIGEST, builder_to_independent_dispatch

BASE = 74
CANDIDATE = 75
CHILDREN = (
    "workflow_working_role_renewals",
    "workflow_working_role_events",
    "workflow_working_unconfirmed_holds",
    "workflow_working_builder_hold_proofs",
    "workflow_working_integration_proofs",
    "workflow_working_integration_claim_witnesses",
    "workflow_working_integration_invalidations",
)
FAILURE_TABLE = "fixture_reject_working_profile_migration"
FAILURE_TRIGGER = "workflow_working_profile_no_delete"


def seed_signed_case(name, send, state):
    if name == "approved":
        route, body = builder_to_independent_dispatch(send, reviews=True, pause_technical=True)
        workflow = route.removesuffix("/attempts/1/reviews")
        return workflow, [(route, body, 5, approve(send, state, BASE, route, body))]
    if name == "renewed":
        renewals = {}

        def capture_renewals(method, route, body=None, *, actor=1, status=200, raw=False):
            if method == "POST" and route.endswith("/lease-renewals") and status == 200:
                result = send(method, route, body, actor=actor, raw=True)
                previous = renewals.setdefault(body["idempotency_key"], (route, body, actor, result))
                assert previous[-1] == result
                return result if raw else json.loads(result)
            return send(method, route, body, actor=actor, status=status, raw=raw)

        builder_to_independent_dispatch(capture_renewals, reviews=True, renew=True)
        assert set(renewals) == {"builder-renew", "renew-ontology", "renew-technical"}
        return PROJECT + "/tasks/working-role-admission-candidate/workflow", list(renewals.values())
    if name in ("checkpoint", "unconfirmed"):
        case = prepare_builder_hold(send, short=name == "unconfirmed")
        if name == "unconfirmed":
            automatic_expiry(send, case)
        else:
            explicit_hold(send, case, "ack", False, state)
        return case["workflow"], case["hold_replays"]
    if name == "integration":
        _, workflow, _, _, integration, _, _ = prepare_closeout(send, state, red=False)
        route, body = integration["merge_route"], integration["merge"]
        raw = send("POST", route, body, actor=8, raw=True)
        return workflow, [integration["approval"], integration["claim"], (route, body, 8, raw)]
    if name == "invalidated":
        case = prepare_integration(send)
        _, workflow, *_ = case
        integration = approve_and_claim(send, case, state)
        route = workflow + "/attempts/1/integration-invalidations"
        body = observation(integration)
        actor = integration["approval"][2]
        raw = send("POST", route, body, actor=actor, raw=True)
        return workflow, [integration["approval"], integration["claim"], (route, body, actor, raw)]
    raise ValueError(name)


def signed_ledger(send, workflow):
    view = send("GET", workflow)
    return {key: view[key] for key in ("workflow", "work_revision", "receipts")}


def stored(state, version):
    rows = project_snapshot(state)
    rows.pop("tixology_schema", None)
    rows.pop(PROFILES, None)
    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) == version
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        schema = schema_objects(db)
        if version == CANDIDATE:
            assert db.execute(f"SELECT * FROM {PROFILES}").fetchall() == [(DIGEST, 0)]
        else:
            assert ("table", PROFILES) not in schema
        leases = db.execute(f"SELECT rowid, * FROM {LEASES} ORDER BY rowid").fetchall()
        return schema, lease_triggers(db), leases, rows


def check_failed_migration(open_candidate, state, workflow, signer):
    # Fail when the last profile seal is installed, after the lease copy and
    # its trigger restoration. Both actual migrations must roll back together.
    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(f"CREATE TABLE {FAILURE_TABLE}(body TEXT)")
        db.execute(f"CREATE TRIGGER {FAILURE_TRIGGER} BEFORE DELETE ON {FAILURE_TABLE} BEGIN SELECT 1; END")
    before = stored(state, BASE)
    try:
        with open_candidate(state) as origin:
            headers = {"Authorization": authorize(signer, origin, "GET", workflow, None)}
            address = urlsplit(origin)
            with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as conn:
                conn.request("GET", workflow, headers=headers)
                response = conn.getresponse()
                payload = response.read()
                assert response.status == 500, (response.status, payload)
        assert stored(state, BASE) == before
    finally:
        with closing(sqlite3.connect(project_db(state))) as db, db:
            db.execute(f"DROP TABLE {FAILURE_TABLE}")


def upgrade(name, open_base, open_candidate, state, signer):
    with open_base(state) as origin:
        send = request(origin, signer)
        workflow, replays = seed_signed_case(name, send, state)
        ledger = signed_ledger(send, workflow)
        if name == "renewed":
            with closing(sqlite3.connect(project_db(state))) as db:
                assert db.execute(
                    "SELECT 1 FROM workflow_lifecycle_staged_admissions WHERE digest = ?",
                    (EARLIER_ADMITTED_DIGEST,),
                ).fetchone() == (1,)
            denied_route, valid_body, denied_actor, _ = replays[0]
            denied_body = {
                **valid_body, "workflow_digest": EARLIER_ADMITTED_DIGEST, "idempotency_key": "wrong-profile",
            }
            denied_reply = send("POST", denied_route, denied_body, actor=denied_actor, status=409, raw=True)
    old_schema, old_triggers, old_leases, old_rows = stored(state, BASE)
    assert old_leases
    if name == "approved":
        check_failed_migration(open_candidate, state, workflow, signer)
        assert stored(state, BASE) == (old_schema, old_triggers, old_leases, old_rows)
    with open_candidate(state) as origin:
        send = request(origin, signer)
        assert signed_ledger(send, workflow) == ledger
        for route, body, actor, raw in replays:
            assert send("POST", route, body, actor=actor, raw=True) == raw
        if name == "renewed":
            assert send("POST", denied_route, denied_body, actor=denied_actor, status=409, raw=True) == denied_reply
        assert signed_ledger(send, workflow) == ledger

    schema, triggers, leases, rows = stored(state, CANDIDATE)
    allowed = {("table", LEASES), ("table", PROFILES)} | {("trigger", name) for name in SEALS}
    assert {key for key in schema.keys() | old_schema.keys() if schema.get(key) != old_schema.get(key)} == allowed
    assert triggers == old_triggers
    assert rows == old_rows and leases == old_leases
    return len(leases), len(replays), Counter({table: rows[table].total() for table in CHILDREN})


def worker_config(value):
    config = Path(value).resolve(strict=True)
    settings = tomllib.loads(config.read_text())
    if "build" in settings or not (config.parent / settings["main"]).is_file():
        raise argparse.ArgumentTypeError("Worker config requires a prebuilt local shim and no [build]")
    return config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for prefix in ("", "predecessor-"):
        parser.add_argument(f"--{prefix}native-bin", type=Path, required=True)
        parser.add_argument(f"--{prefix}worker-config", type=worker_config, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    args = parser.parse_args()
    signer = args.signer.resolve(strict=True)
    hosts = (
        ("sqlite", native, "executable", args.predecessor_native_bin.resolve(strict=True),
         args.native_bin.resolve(strict=True)),
        ("workerd", worker, "config", args.predecessor_worker_config, args.worker_config),
    )
    with TemporaryDirectory(prefix="workflow-working-profiles-upgrade-") as temporary:
        root = Path(temporary)
        env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
        env.update(
            XDG_CONFIG_HOME=temporary,
            XDG_STATE_HOME=temporary,
            CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
            WRANGLER_LOG_PATH=str(root / "wrangler.log"),
            npm_config_offline="true",
        )
        with patch.dict(os.environ, env, clear=True):
            for label, host, key, previous, current in hosts:
                def open_base(state):
                    return host(state, **{key: previous})

                def open_candidate(state):
                    return host(state, **{key: current})

                started = monotonic()
                fresh = root / label / "fresh"
                with open_candidate(fresh) as origin:
                    control = disabled_control(request(origin, signer), fresh)
                print(f"{label} fresh {CANDIDATE}: {control} ({monotonic() - started:.2f}s)", flush=True)
                with open_candidate(root / label / "refusal") as origin:
                    refused = exact_unqualified_refusals(
                        request(origin, signer), root / label / "refusal", expected_schema=CANDIDATE,
                    )
                print(f"{label} fresh {CANDIDATE}: {refused}", flush=True)
                coverage = Counter()
                for name in ("approved", "renewed", "checkpoint", "unconfirmed", "integration", "invalidated"):
                    started = monotonic()
                    leases, replays, children = upgrade(
                        name, open_base, open_candidate, root / label / name, signer,
                    )
                    coverage.update(children)
                    print(f"{label} 74 -> 75 {name}: {leases} lease rowids, {replays} raw replays, "
                          f"workflow rows and lease triggers unchanged ({monotonic() - started:.2f}s)", flush=True)
                assert all(coverage[table] for table in CHILDREN), coverage
                print(f"{label}: fail-closed rollback/retry and all seven child types verified: {dict(coverage)}",
                      flush=True)


if __name__ == "__main__":
    main()
