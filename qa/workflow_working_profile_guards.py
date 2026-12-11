"""Exercise profile-driven SQL guards using the host's applied schema."""

import argparse
from contextlib import closing, ExitStack
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from rdf_revision_index import project_db
from run import native, worker
from workflow_lifecycle_first_event import BUILD, PROJECT, candidate, request
from workflow_staged_closeout import prepare_closeout
from workflow_staged_profile_schema import WORKING_DIGEST, copy_before_claim, rejected_sql
from signing import OPERATOR, build_signer


TABLE = "workflow_working_profile_intakes"
AUTHORIZATIONS = "workflow_working_integration_authorizations"


def change_fixture_contract(db, field, value):
    # This is a private copy of a disposable project's database. Do not
    # change the profile contract on either running host.
    db.execute("DROP TRIGGER workflow_working_profile_intake_no_update")
    db.execute(f"UPDATE {TABLE} SET {field} = ? WHERE digest = ?", (value, WORKING_DIGEST))


def initial_state(open_host, state, signer):
    with open_host(state) as origin:
        send = request(origin, signer)
        send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, status=201)
        candidate(send, "wrong-initial")
    with closing(copy_before_claim(state)) as db:
        package = (WORKING_DIGEST, "urn:fixture:working", "0", "")
        db.execute("INSERT INTO workflow_packages VALUES (?, ?, ?, ?)", package)
        migrated = BUILD + "phase-dependency-review"
        change_fixture_contract(db, "initial_state", migrated)
        insert = "INSERT INTO task_workflow_pins (task_id, digest, state) VALUES (?, ?, ?)"
        rejected_sql(db, insert, ("wrong-initial", WORKING_DIGEST, BUILD + "design-scoped"),
                     "working workflow pin requires its initial design scope")
        db.execute(insert, ("wrong-initial", WORKING_DIGEST, migrated))
        db.execute("UPDATE task_workflow_pins SET state = ? WHERE task_id = ?",
                   (BUILD + "enrollment", "wrong-initial"))
        rejected_sql(db, "UPDATE task_workflow_pins SET digest = ? WHERE task_id = ?",
                     ("f" * 64, "wrong-initial"), "workflow digest pins are immutable")


def intake(open_host, state, signer):
    with ExitStack() as snapshots:
        copies = {}
        with open_host(state) as origin:
            send = request(origin, signer)

            def observe(method, route, body=None, *, actor=1, status=200, raw=False):
                if method == "POST" and status == 200 and route.endswith("/integration-authorizations"):
                    if "authorization" not in copies:
                        copies["authorization"] = snapshots.enter_context(closing(copy_before_claim(state)))
                data = send(method, route, body, actor=actor, status=status, raw=raw)
                if method == "POST" and status == 200 and route.endswith("/integration-leases"):
                    if "candidate" not in copies:
                        copies["candidate"] = snapshots.enter_context(closing(copy_before_claim(state)))
                return data

            task, _, _, _, integration, _, _ = prepare_closeout(observe, state, red=False)

        wrong_transition = BUILD + "accept-suggestion-transition"
        failures = []
        for connection, view in (
            (copies["candidate"], "workflow_working_integration_candidates"),
            (snapshots.enter_context(closing(copy_before_claim(state))), "workflow_working_closeout_context"),
        ):
            query = f"SELECT count(*) FROM {view} WHERE task_id = ?"
            assert connection.execute(query, (task,)).fetchone()[0] > 0, view
            change_fixture_contract(connection, "intake_transition", wrong_transition)
            count = connection.execute(query, (task,)).fetchone()[0]
            if count:
                failures.append(f"{view} accepted an intake outside the sealed contract")

        approval_event = json.loads(integration["approval"][3])["event_id"]
        with closing(sqlite3.connect(project_db(state))) as persisted:
            persisted.row_factory = sqlite3.Row
            approval = dict(persisted.execute(
                f"SELECT * FROM {AUTHORIZATIONS} WHERE event_id = ?", (approval_event,),
            ).fetchone())
        fields = ", ".join(approval)
        params = ", ".join("?" for _ in approval)
        sql = f"INSERT INTO {AUTHORIZATIONS} ({fields}) VALUES ({params})"
        db = copies["authorization"]
        db.execute("SAVEPOINT known_authorization")
        db.execute(sql, tuple(approval.values()))
        db.execute("ROLLBACK TO known_authorization")
        db.execute("RELEASE known_authorization")
        change_fixture_contract(db, "intake_transition", wrong_transition)
        try:
            db.execute(sql, tuple(approval.values()))
        except sqlite3.IntegrityError as error:
            assert str(error) == "working integration authorization requires the current reviewed artifact and exact authority"
        else:
            failures.append("workflow_working_integration_authorization_guard accepted a mismatched intake")
        assert not failures, failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("executable", type=Path)
    parser.add_argument("--case", choices=("initial", "intake", "all"), default="all")
    args = parser.parse_args()
    for name in list(os.environ):
        if name.startswith("TIXOLOGY_"):
            del os.environ[name]
    signer = build_signer()
    with TemporaryDirectory(prefix="workflow-working-profile-guards-") as settings:
        root = Path(settings)
        os.environ.update(XDG_CONFIG_HOME=settings, XDG_STATE_HOME=settings,
                          CLOUDFLARE_CF_FETCH_ENABLED="false",
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"))

        def open_host(state):
            if args.host == "native":
                return native(state, executable=args.executable)
            return worker(state, config=args.executable)

        if args.case in ("initial", "all"):
            initial_state(open_host, root / "initial", signer)
        if args.case in ("intake", "all"):
            intake(open_host, root / "intake", signer)
    print(f"{args.host} profile guard case {args.case} passed")


if __name__ == "__main__":
    main()
