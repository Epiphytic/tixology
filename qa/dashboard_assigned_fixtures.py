"""Qualify the fixture handoff with public test keys and a disposable SQLite host."""

import argparse
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import tempfile
import time

import dashboard_live_qualification as runner
from run import native


PROJECT = "dashboard-assigned-fixtures"
PARENT = "fixture-parent"
BRANCH = f"/task/{PARENT}/"
ACTORS = dict(root=1, operator=2, worker=3, reader=4, other=5)


def exercise(cli, server):
    with tempfile.TemporaryDirectory(prefix="dashboard-assigned-fixtures-") as directory:
        root = Path(directory).resolve()
        env = runner.history.fixture_environment(root)
        env["HOME"] = directory
        db_dir = root / "db"
        with native(db_dir, executable=server, environment=env) as origin:
            env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT)

            def call(role, *args, body=None, binding=None):
                scope = dict(env, TIXOLOGY_SECRET_KEY=f"{ACTORS[role]:064x}")
                if binding is not None:
                    scope["TIXOLOGY_TURN_BINDING"] = str(binding)
                return runner.checked(runner.request_command(cli, args, body), scope,
                                      body=body, label=f"{role} {' '.join(args)}", cwd=root)

            def post(role, route, body):
                return call(role, "request", "POST", route, body=body)

            def rejected(status, action):
                try:
                    action()
                except runner.CommandFailed as error:
                    assert error.status == status, error
                else:
                    raise AssertionError(f"expected HTTP {status}")

            root_key = call("root", "pubkey")
            keys = runner.identifiers(call)
            other = call("other", "pubkey")
            post("root", "/bootstrap", {"recipient": root_key})
            post("root", "/nodes", dict(id=PARENT, path=BRANCH, title="Fixture parent"))
            untouched = {ticket: post("root", "/nodes", dict(id=ticket, path=f"/task/{ticket}/", title=ticket))
                         for ticket in runner.MILESTONES}
            post("root", "/grants", dict(id="fixture-operator", parent_id="root-task", branch=BRANCH,
                                        recipient=keys["operator"], actions=["read", "write", "claim"],
                                        delegable=True))
            post("root", "/grants", dict(id="other-claimant", parent_id="root-task", branch=BRANCH,
                                        recipient=other, actions=["read", "claim"], delegable=False))
            control = "independent-sibling"
            control_path = BRANCH + control + "/"
            control_marker = "Independently assigned control."
            control_input = dict(idempotency_key=control, parent_id=PARENT, assignee=other,
                                 task=dict(id=control, path=control_path, title=control,
                                           document={"description": control_marker}),
                                 grants=[dict(id="other-control", parent_id="fixture-operator",
                                              branch=control_path, actions=["read", "claim"], delegable=False)])
            control_receipt = call("operator", "handoff", "-", body=control_input)
            assert control_receipt["task"]["assignee"] == other

            def check_bound(role, lease, sibling_marker):
                task = lease["task"]
                binding = dict(ticket=task["id"], origin=origin, project=PROJECT, claim=lease["claim_id"],
                               signer=call(role, "pubkey"), generation=lease["generation"])
                path = root / f'{task["id"]}.binding.json'
                runner.save(path, binding)
                view = call(role, "claim-next", binding=path)
                return runner.verify_bound_claim(view, binding, task["path"], task["document"]["description"],
                                                 sibling_marker)

            def claim(role, ticket):
                return post(role, f"/tasks/{ticket}/claim", {"lease_seconds": 60})

            def complete(role, lease, revision):
                ticket = lease["task"]["id"]
                result = post(role, f"/tasks/{ticket}/complete", dict(token=lease["token"], revision=revision))
                assert (result["id"], result["status"]) == (ticket, "completed")
                return result

            def other_is_denied(ticket):
                ids = [row["id"] for row in call("other", "ready")]
                assert ticket not in ids, "POST /nodes exposed an unassigned fixture to another eligible claimant"
                assert runner.get(call, "other", f"/tasks/{ticket}/status")["status"] == "open"
                rejected(409, lambda: claim("other", ticket))

            plan = runner.Plan(PARENT, "fixture-operator", "signed123")
            attempts = []

            def observe(role, *args, body=None):
                result = call(role, *args, body=body)
                if args == ("request", "POST", "/nodes"):
                    other_is_denied(body["id"])
                if args == ("handoff", "-"):
                    other_is_denied(body["task"]["id"])
                    attempts.append(deepcopy(body))
                    assert result == call(role, *args, body=body)
                    changed = deepcopy(body)
                    changed["task"]["title"] += " changed"
                    rejected(409, lambda: call(role, *args, body=changed))
                return result

            control_lease = None

            def work(ticket, sibling, signer, modes, grant_id, path):
                nonlocal control_lease
                assert [(row["id"], row["assignee"]) for row in call("worker", "ready")] == [(ticket, signer)]
                lease = claim("worker", ticket)
                assert (lease["task"]["path"], lease["claim_grant_id"]) == (path, grant_id)
                revision = check_bound("worker", lease, control_marker)
                assert revision == lease["revision"]
                if control_lease is None:
                    control_lease = claim("other", control)
                    check_bound("other", control_lease, plan.markers[ticket])
                runner.deny(call, "worker", f"/tasks/{control}/intake")
                runner.deny(call, "worker", f"/tasks/{control}/context")
                runner.deny(call, "other", f"/tasks/{ticket}/intake")
                runner.deny(call, "other", f"/tasks/{ticket}/context")
                route = f"/tasks/{ticket}"
                now = time.time_ns() // 1_000_000
                run_id = f"{now:012x}7000800000000000000{1 + plan.tickets.index(ticket)}"
                post("worker", route + "/actions/runs",
                     dict(project=PROJECT, task=ticket, generation=lease["generation"], run_id=run_id,
                          worktree_id="3" * 32, host="codex"))
                post("worker", route + "/actions",
                     dict(run_id=run_id, events=[dict(event_id=ticket, observed_at=now // 1000,
                          type="command_execution", version=1,
                          payload=dict(command="true", completed_at_ms=now, exit_code=0))]))
                records = runner.get(call, "worker", route + runner.history.HISTORY)["graph"]["@graph"]
                completed = complete("worker", lease, revision)
                witness = runner.completion_witness(runner.get(call, "worker", route + f"/revision/{revision}"))
                return dict(ticket=ticket, signer=signer, generation=lease["generation"],
                            revision=revision, completion=completed, completion_witness=witness, records=records)

            revision = "4" * 40
            state = runner.qualify(plan, observe, work, root / "normal.json",
                                   expires=int(time.time()) + 300, revision=revision)
            assert [try_["task"]["id"] for try_ in attempts] == list(plan.tickets)
            assert all(signed["status"] == "completed" for signed in state["disposition"].values())
            complete("other", control_lease, control_lease["revision"])
            assert runner.get(call, "root", f"/tasks/{PARENT}/status")["status"] == "open"

            interrupted = runner.Plan(PARENT, "fixture-operator", "lost123")
            interrupted_ticket = interrupted.tickets[0]
            journal = root / "lost.json"
            dropped = []
            original = []

            def lose_reply(role, *args, body=None):
                receipt = call(role, *args, body=body)
                if args == ("handoff", "-"):
                    dropped.append(json.dumps(body, sort_keys=True))
                    original.append(receipt)
                    raise runner.CommandFailed("fixture discarded the committed handoff reply")
                return receipt

            try:
                runner.qualify(interrupted, lose_reply, work, journal,
                               expires=int(time.time()) + 300, revision=revision)
            except runner.CommandFailed as error:
                assert str(error) == "fixture discarded the committed handoff reply", error
            else:
                raise AssertionError("lost reply did not interrupt the runner")

            def replay(role, *args, body=None):
                receipt = call(role, *args, body=body)
                if args == ("handoff", "-"):
                    assert original == [receipt]
                    dropped.append(json.dumps(body, sort_keys=True))
                return receipt

            other_is_denied(interrupted_ticket)
            rejected(409, lambda: post("worker", f"/tasks/{interrupted_ticket}/complete",
                                       {"token": "0" * 64, "revision": 1}))
            recovered = runner.recover(interrupted, replay, journal, revision=revision)
            assert len(dropped) == 2 and dropped[0] == dropped[1]
            assert recovered["disposition"][interrupted_ticket]["status"] == "open"
            assert len(recovered["retired"]) == 1
            runner.deny(call, "worker", f"/tasks/{interrupted_ticket}/status")
            assert interrupted_ticket not in [row["id"] for row in call("other", "ready")]
            for ticket, before in untouched.items():
                assert call("root", "read", ticket) == before
                assert runner.get(call, "root", f"/tasks/{ticket}/status")["status"] == "open"

            database = next(path for path in db_dir.rglob("*.sqlite*") if path.is_file()
                            and path.name.endswith((".sqlite", ".sqlite3")))
            with closing(sqlite3.connect(database)) as db:
                assert db.execute("SELECT count(*) FROM task_handoffs").fetchone() == (4,)
                assert db.execute("SELECT count(*) FROM task_handoff_grants").fetchone() == (4,)
                assert db.execute("SELECT count(*) FROM task_leases").fetchone() == (0,)
                assert db.execute("SELECT count(*) FROM task_revision_completions").fetchone() == (3,)
                assert db.execute("SELECT assignee FROM task_state WHERE task_id = ?",
                                  (interrupted_ticket,)).fetchone() == (keys["worker"],)

            print(json.dumps(dict(completed=list(plan.tickets), independent_sibling=control,
                                  denied_claimant="eligible signed actor", exact_replays=3,
                                  handoffs=4, grants=4, leases=0,
                                  interrupted=dict(ticket=interrupted_ticket, status="open",
                                                   assignment_retained=True, grant_revoked=True))))


if __name__ == "__main__":
    if not __debug__:
        raise ValueError("run without Python optimization")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--native", required=True, type=Path)
    args = parser.parse_args()
    exercise(args.cli.resolve(strict=True), args.native.resolve(strict=True))
