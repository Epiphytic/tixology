"""Check the sealed working intake migration on persisted local host data."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from rdf_revision_index import project_db, schema_version
from run import native, worker
from workflow_lifecycle_first_event import BUILD, PROJECT, WORKFLOW, request
from workflow_staged_profile_replay import replay
from workflow_staged_profile_schema import UNREGISTERED_DIGEST, WORKING_DIGEST, rejected_sql
from signing import OPERATOR, build_signer


INTAKES = "workflow_working_profile_intakes"
PROFILES = "workflow_working_profiles"
DECLARATION = (WORKING_DIGEST, BUILD + "design-scoped", BUILD + "accept-phase-transition", 1)
SEALS = tuple(f"workflow_working_profile_intake_no_{verb}" for verb in ("insert", "update", "delete"))
SEALED = "working workflow profile intakes are sealed"
INSERT = f"INSERT INTO {INTAKES} (digest, initial_state, intake_transition, ordinal) VALUES (?, ?, ?, ?)"
PREDECESSOR = 79


def open_database(state):
    path = project_db(state)
    return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)


def schema(db):
    return db.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY rowid"
    ).fetchall()


def ledger(db, objects):
    return {
        name: sorted(db.execute(f'SELECT * FROM "{name}"').fetchall(), key=repr)
        for kind, name, _, _ in objects
        if kind == "table" and (
            name.startswith("workflow_") or name in {
                "grants", "nodes", "task_state", "task_workflow_pins",
                "task_work_state", "task_work_revisions",
            }
        )
    }


def inspect_intake(db):
    assert db.execute(f"SELECT * FROM {INTAKES}").fetchall() == [DECLARATION]
    assert db.execute(f"SELECT digest, approval_gate FROM {PROFILES}").fetchall() == [(WORKING_DIGEST, 0)]
    assert db.execute(
        "SELECT wr, strict FROM pragma_table_list WHERE name = ?", (INTAKES,),
    ).fetchall() == [(1, 1)]
    assert db.execute(f"PRAGMA foreign_key_list({INTAKES})").fetchall() == [
        (0, 0, PROFILES, "digest", "digest", "NO ACTION", "NO ACTION", "NONE"),
    ]
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def check_seals(persisted):
    # Exercise DML on a scratch copy of each host's actual applied schema.
    # Never modify the persisted fixture through the inspection connection.
    with closing(sqlite3.connect(":memory:")) as db:
        persisted.backup(db)
        db.execute("PRAGMA foreign_keys = ON")
        unknown = (UNREGISTERED_DIGEST, *DECLARATION[1:])
        for sql, args in (
            (INSERT, unknown),
            (INSERT.replace("INSERT", "INSERT OR REPLACE", 1), DECLARATION),
            (INSERT + " ON CONFLICT(digest) DO UPDATE SET ordinal = excluded.ordinal", DECLARATION),
            (f"UPDATE {INTAKES} SET initial_state = ?", (BUILD + "ready",)),
            (f"UPDATE {INTAKES} SET intake_transition = ?", (BUILD + "accept-suggestion-transition",)),
            (f"UPDATE {INTAKES} SET ordinal = 2", ()),
            (f"DELETE FROM {INTAKES}", ()),
        ):
            rejected_sql(db, sql, args, SEALED)
        inspect_intake(db)

        # Show that the FK excludes unknown profiles independently of the
        # public insert seal. Roll back the scratch-only trigger change.
        db.execute("SAVEPOINT foreign_key_probe")
        try:
            db.execute(f"DROP TRIGGER {SEALS[0]}")
            rejected_sql(db, INSERT, unknown, "FOREIGN KEY constraint failed")
        finally:
            db.execute("ROLLBACK TO foreign_key_probe")
            db.execute("RELEASE foreign_key_probe")
        inspect_intake(db)


def verify(open_host, state, fresh, signer, recorded, expected_schema):
    with closing(open_database(state)) as db:
        assert schema_version(db) == recorded["schema"] == PREDECESSOR
        original_schema = schema(db)
        original_ledger = ledger(db, original_schema)
        assert not any(name == INTAKES for _, name, _, _ in original_schema)
        assert len(original_ledger["workflow_working_role_leases"]) > 0

    with open_host(state) as origin:
        send = request(origin, signer)
        # A normal read opens the host and applies its pending migrations.
        assert send("GET", WORKFLOW, actor=3, raw=True).hex() == recorded["projections_hex"][WORKFLOW]
        with closing(open_database(state)) as db:
            assert schema_version(db) == expected_schema
            updated = schema(db)
            assert updated[:len(original_schema)] == original_schema
            added = updated[len(original_schema):]
            assert {(kind, name) for kind, name, _, _ in added} == {
                ("table", INTAKES), *(("trigger", name) for name in SEALS),
            }, added
            assert ledger(db, original_schema) == original_ledger
            inspect_intake(db)
            check_seals(db)
        replay(origin, signer, state, recorded)
        with closing(open_database(state)) as db:
            assert ledger(db, original_schema) == original_ledger

    with open_host(fresh) as origin:
        request(origin, signer)("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, status=201)
        with closing(open_database(fresh)) as db:
            assert schema_version(db) == expected_schema
            assert schema(db) == updated
            inspect_intake(db)
            check_seals(db)
            assert db.execute("SELECT count(*) FROM workflow_lifecycle_staged_admissions").fetchone() == (0,)

    return {
        "old_objects": len(original_schema),
        "added_sql_sha256": {name: sha256(sql.encode()).hexdigest() for _, name, _, sql in added},
        "old_ledger_rows": sum(map(len, original_ledger.values())),
        "old_ledger_tables": len(original_ledger),
        "schema_before": PREDECESSOR,
        "schema_after": expected_schema,
        "replayed": len(recorded["receipts"]),
        "projections": len(recorded["projections_hex"]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("candidate", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("predecessor_evidence", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--schema", type=int, required=True)
    args = parser.parse_args()
    recorded = json.loads(args.predecessor_evidence.read_text())
    assert recorded["host"] == args.host
    for name in list(os.environ):
        if name.startswith("TIXOLOGY_"):
            del os.environ[name]
    signer = build_signer()
    with TemporaryDirectory(prefix="workflow-working-intake-test-") as settings:
        root = Path(settings)
        os.environ.update(
            XDG_CONFIG_HOME=settings, XDG_STATE_HOME=settings, CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
        )

        def open_host(state):
            if args.host == "native":
                return native(state, executable=args.candidate)
            return worker(state, config=args.candidate)

        outcome = verify(open_host, args.state.resolve(), root / "fresh", signer, recorded, args.schema)
    print(json.dumps(dict(outcome, host=args.host, revision=args.revision,
                          predecessor=recorded["revision"]), sort_keys=True))


if __name__ == "__main__":
    main()
