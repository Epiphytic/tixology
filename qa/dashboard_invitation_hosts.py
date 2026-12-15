"""Exercise invitation persistence and profile pairing on disposable hosts."""

import argparse
from contextlib import closing
import sqlite3
from pathlib import Path
from statistics import median, quantiles
from tempfile import TemporaryDirectory
from time import monotonic, perf_counter, sleep, time

from run import native, suite_worker
from signing import OPERATOR, build_signer
from workflow_rework_profile import signed


PROJECT = "/projects/dashboard-invite-test"
INVITATIONS = "/dashboard/invitations/"


def exercise(host, state, signer, count):
    def send(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

    def invite(action, body, *, actor=1, expect=200):
        return send("POST", INVITATIONS + action, body, actor=actor, expect=expect)

    def issue():
        return invite("issue", {"scope": "/task/example/"}, expect=201)

    def pair(issued):
        body = {key: issued[key] for key in ("invitation_id", "secret")}
        reply = invite("pair", body, actor=2)
        return body, {key: reply[key] for key in ("invitation_id", "browser_key")}

    with host(state) as origin:
        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        send("POST", "/nodes", {"id": "example", "path": "/task/example/", "title": "Example"}, expect=201)
        pair_body, approval = pair(issue())
        # Fresh event retries should acknowledge the existing transition.
        invite("pair", pair_body, actor=2)
        cancelled = issue()
        cancel = {"invitation_id": cancelled["invitation_id"]}
        invite("cancel", cancel)
        invite("cancel", cancel)
        pending = issue()

    with host(state) as origin:
        send("GET", "/nodes/example", actor=2, expect=404)
        receipt = invite("approve", approval)
        assert receipt["browser_key"] == approval["browser_key"]

    with host(state) as origin:
        invite("pair", pair_body, actor=3, expect=403)
        assert invite("approve", approval) == receipt
        lookup = {"invitation_id": approval["invitation_id"]}
        assert invite("receipt", lookup, actor=2) == receipt
        send("GET", "/nodes/example", actor=2)
        send("POST", f"/grants/{receipt['grant_id']}/revoke")
        invite("receipt", lookup, actor=2, expect=403)
        send("GET", "/nodes/example", actor=2, expect=404)

        # Keep this grant live while expiring its lookup receipt.
        surviving = invite("approve", pair(issue())[1])

        durations = []
        for _ in range(count):
            start = perf_counter()
            _, approval = pair(issue())
            invite("approve", approval)
            durations.append((perf_counter() - start) * 1000)
        if durations:
            p95 = quantiles(durations, n=20, method="inclusive")[-1]
            print(f"{host.__name__}: {count} signed issue/pair/approve sequences, "
                  f"median {median(durations):.2f} ms, p95 {p95:.2f} ms")


    database = find_project_database(state, receipt["invitation_id"])
    retired = [
        receipt["invitation_id"], cancelled["invitation_id"],
        pending["invitation_id"], surviving["invitation_id"],
    ]
    with closing(sqlite3.connect(database)) as db, db:
        expected = {
            receipt["invitation_id"]: ["issued", "paired", "approved"],
            cancelled["invitation_id"]: ["issued", "cancelled"],
            pending["invitation_id"]: ["issued"],
            surviving["invitation_id"]: ["issued", "paired", "approved"],
        }
        for id, events in expected.items():
            audit = db.execute(
                "SELECT action, mechanism, grant_id, binding_id FROM pool_audit "
                "WHERE target = ? AND action LIKE 'dashboard-invitation-%' ORDER BY sequence",
                (id,),
            ).fetchall()
            assert [action for action, *_ in audit] == [
                "dashboard-invitation-" + event for event in events
            ]
            assert all(mechanism == "nostr" and grant_id and binding is None
                       for _, mechanism, grant_id, binding in audit)

        # Age only the disposable invitation rows while both servers are stopped.
        # Shift all lifecycle timestamps together to keep their constraints valid.
        for id in retired:
            db.execute(
                "UPDATE dashboard_invitations "
                "SET issued_at = issued_at - 1200, expires_at = expires_at - 1200, "
                "paired_at = paired_at - 1200, approved_at = approved_at - 1200, "
                "cancelled_at = cancelled_at - 1200 WHERE id = ?", (id,),
            )

    with host(state) as origin:
        # Initialize the restarted Durable Object without issuing another invite.
        send("GET", "/nodes/example")
        deadline = monotonic() + 10
        while True:
            with closing(sqlite3.connect(database, timeout=1)) as db:
                remaining = sum(db.execute(
                    "SELECT count(*) FROM dashboard_invitations WHERE id = ?", (id,)
                ).fetchone()[0] for id in retired)
            if remaining == 0:
                break
            assert monotonic() < deadline, "expired invitation state was not reaped"
            sleep(0.1)
        invite("receipt", {"invitation_id": surviving["invitation_id"]}, actor=2, expect=403)
        send("GET", "/nodes/example", actor=2)
        with closing(sqlite3.connect(database, timeout=1)) as db:
            assert db.execute(
                "SELECT expires_at FROM grants WHERE id = ?", (surviving["grant_id"],)
            ).fetchone()[0] > time()
            assert db.execute(
                "SELECT count(*) FROM pool_audit WHERE target = ? "
                "AND action = 'dashboard-invitation-approved'", (surviving["invitation_id"],)
            ).fetchone() == (1,)


def find_project_database(state, id):
    for path in state.rglob("*.sqlite*"):
        if path.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(path)) as db:
            exists = db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name = 'dashboard_invitations'"
            ).fetchone()
            if exists and db.execute(
                "SELECT 1 FROM dashboard_invitations WHERE id = ?", (id,)
            ).fetchone():
                return path
    raise AssertionError("disposable project database was not found")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--profile", type=int, default=0, choices=(0, 20))
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    host = suite_worker() if args.host == "workerd" else native
    if args.native:
        def host(state):
            return native(state, executable=args.native)
    with TemporaryDirectory(prefix=f"tix-invitation-{args.host}-") as state:
        exercise(host, Path(state), args.signer or build_signer(), args.profile)


if __name__ == "__main__":
    main()
