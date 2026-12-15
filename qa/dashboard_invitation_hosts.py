"""Exercise invitation persistence and profile pairing on disposable hosts."""

import argparse
from pathlib import Path
from statistics import median, quantiles
from tempfile import TemporaryDirectory
from time import perf_counter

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
