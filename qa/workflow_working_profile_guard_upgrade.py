"""Check the working guard upgrade and replay retained signed host receipts."""

import argparse
from collections import defaultdict
from contextlib import closing
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from workflow_lifecycle_first_event import PROJECT, WORKFLOW, request
from workflow_staged_profile_replay import replay
from workflow_working_profile_intakes import inspect_intake, ledger, open_database, schema
from signing import OPERATOR, authorize, build_signer


BASE_SCHEMA = 80
TABLE = "workflow_working_profile_intakes"
DIGEST = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
INTAKE = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition"
GUARDS = {
    "workflow_working_pin_initial_guard",
    "workflow_working_pin_guard",
    "workflow_hold_authority_guard",
    "workflow_working_integration_candidates",
    "workflow_working_integration_authority_guard",
    "workflow_closeout_managed_pins",
    "workflow_working_closeout_apply",
    "workflow_working_event_guard",
    "workflow_working_integration_authorization_guard",
    "workflow_working_closeout_context",
}


def trigger_order(objects):
    order = defaultdict(list)
    for kind, name, table, _ in objects:
        if kind == "trigger":
            order[table].append(name)
    return dict(order)


def compare_schema(old, new):
    previous = {name: (kind, table, sql) for kind, name, table, sql in old}
    current = {name: (kind, table, sql) for kind, name, table, sql in new}
    assert previous.keys() == current.keys()
    changes = {name for name, definition in previous.items() if definition != current[name]}
    assert changes == GUARDS, (GUARDS - changes, changes - GUARDS)
    assert trigger_order(old) == trigger_order(new)
    for name in changes:
        assert current[name][:2] == previous[name][:2]
        sql = current[name][2]
        assert TABLE in sql and DIGEST not in sql and INTAKE not in sql, name
    hold_join = "LEFT JOIN workflow_role_preview_packages package ON package.digest = pin.digest"
    hold_sql = current["workflow_hold_authority_guard"][2]
    assert hold_join in hold_sql and "package.supports_hold OR" in hold_sql
    return {name: sha256(current[name][2].encode()).hexdigest() for name in sorted(changes)}


def pin_query_plan(db, table, trigger):
    # Read SQLite's plan for the named active trigger. This does not insert a row.
    db.setconfig(sqlite3.SQLITE_DBCONFIG_TRIGGER_EQP, True)
    names = [row[1] for row in db.execute(f"PRAGMA table_info({table})")]
    columns = ", ".join(names)
    placeholders = ", ".join("?" for _ in names)
    sql = f"EXPLAIN QUERY PLAN INSERT INTO {table} ({columns}) VALUES ({placeholders})"
    details = [row[-1] for row in db.execute(sql, [None] * len(names))]
    start = details.index(f"-- TRIGGER {trigger}") + 1
    stop = next((i for i in range(start, len(details)) if details[i].startswith("-- TRIGGER ")), len(details))
    pk, = [row[1] for row in db.execute("PRAGMA index_list(task_workflow_pins)") if row[3] == "pk"]
    hits = [line for line in details[start:stop]
            if "SEARCH pin USING" in line and f"{pk} (task_id=?)" in line]
    assert hits, (trigger, details[start:stop])
    return hits


def migration_rollback(open_host, state, faulted, signer):
    # Omit the trigger dropped late in the migration in a separate local copy.
    # Earlier drops must roll back when the host reaches the missing trigger.
    shutil.copytree(state, faulted)
    with closing(sqlite3.connect(project_db(faulted))) as db:
        db.execute("DROP TRIGGER workflow_working_pin_initial_guard")
        db.commit()
        before = schema(db)
        rows = ledger(db, before)
        assert schema_version(db) == BASE_SCHEMA

    with open_host(faulted) as origin:
        target = urlsplit(origin)
        credential = authorize(signer, origin, "GET", WORKFLOW, None, f"{3:064x}")
        with closing(http.client.HTTPConnection(target.hostname, target.port, timeout=10)) as conn:
            conn.request("GET", WORKFLOW, headers={"Authorization": credential})
            response = conn.getresponse()
            body = response.read()
            assert response.status == 500, (response.status, body)

    with closing(open_database(faulted)) as db:
        assert schema_version(db) == BASE_SCHEMA
        assert schema(db) == before
        assert ledger(db, before) == rows


def verify(open_host, state, fresh, faulted, signer, retained):
    latest = latest_schema_version()
    with closing(open_database(state)) as db:
        assert schema_version(db) == retained["schema"] == BASE_SCHEMA
        old = schema(db)
        rows = ledger(db, old)
        assert rows["workflow_working_role_leases"]
    migration_rollback(open_host, state, faulted, signer)

    with open_host(state) as origin:
        send = request(origin, signer)
        # This signed read applies pending migrations in the normal host transaction.
        assert send("GET", WORKFLOW, actor=3, raw=True).hex() == retained["projections_hex"][WORKFLOW]
        with closing(open_database(state)) as db:
            assert schema_version(db) == latest
            new = schema(db)
            fingerprints = compare_schema(old, new)
            inspect_intake(db)
            assert ledger(db, old) == rows
            plans = {
                name: pin_query_plan(db, table, name)
                for table, name in (
                    ("workflow_working_role_events", "workflow_working_event_guard"),
                    ("workflow_working_role_leases", "workflow_working_lease_guard"),
                )
            }
        replay(origin, signer, state, retained)
        with closing(open_database(state)) as db:
            assert ledger(db, old) == rows

    with open_host(fresh) as origin:
        request(origin, signer)("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, status=201)
        with closing(open_database(fresh)) as db:
            assert schema_version(db) == latest
            assert schema(db) == new
            inspect_intake(db)
            assert db.execute("SELECT count(*) FROM workflow_lifecycle_staged_admissions").fetchone() == (0,)

    return {
        "changed_sql_sha256": fingerprints, "pin_plans": plans, "objects": len(old),
        "durable_rows": sum(map(len, rows.values())), "durable_tables": len(rows),
        "schema_before": BASE_SCHEMA, "schema_after": latest,
        "replayed": len(retained["receipts"]), "projections": len(retained["projections_hex"]),
        "migration_fault_rolled_back": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("candidate", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("predecessor_evidence", type=Path)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    retained = json.loads(args.predecessor_evidence.read_text())
    assert retained["host"] == args.host
    for name in list(os.environ):
        if name.startswith("TIXOLOGY_"):
            del os.environ[name]
    signer = build_signer()
    with TemporaryDirectory(prefix="workflow-working-profile-upgrade-") as settings:
        directory = Path(settings)
        os.environ.update(
            XDG_CONFIG_HOME=settings, XDG_STATE_HOME=settings, CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(directory / "registry"),
        )

        def open_host(state):
            if args.host == "native":
                return native(state, executable=args.candidate)
            return worker(state, config=args.candidate)

        outcome = verify(
            open_host, args.state.resolve(), directory / "fresh", directory / "faulted", signer, retained,
        )
    print(json.dumps(dict(outcome, host=args.host, revision=args.revision,
                          predecessor=retained["revision"]), sort_keys=True))


if __name__ == "__main__":
    main()
