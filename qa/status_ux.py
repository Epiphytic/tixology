"""Check dependency status and JSON read aliases on disposable local hosts."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from detached_review_disposition import exercise as retained_disposition
from run import native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, signed


def exercise(host, signer, cli):
    with TemporaryDirectory(prefix="tix-status-ux-") as state, host(Path(state) / "server") as origin:
        def send(method, route, body=None, *, actor=1, expect=200):
            return signed(origin, signer, method, "/projects/status-ux" + route,
                          body, actor=actor, expect=expect)

        def create(ticket, path):
            send("POST", "/nodes", {"id": ticket, "path": path, "title": ticket}, expect=201)

        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        create("consumer", "/task/visible/consumer/")
        create("hidden-prerequisite", "/task/private/hidden-prerequisite/")
        send("POST", "/edges", {"from_id": "consumer", "to_id": "hidden-prerequisite",
                               "kind": "depends_on"}, expect=201)
        send("POST", "/grants", {"id": "reader", "parent_id": "root-task", "recipient": BUILDER,
                                "branch": "/task/visible/", "actions": ["read"], "delegable": False}, expect=201)
        assert send("GET", "/tasks/consumer/status", actor=2) == {
            "id": "consumer", "path": "/task/visible/consumer/", "status": "open",
            "dependency_blocked": True,
        }
        lease = send("POST", "/tasks/hidden-prerequisite/claim", {"lease_seconds": 30})
        send("POST", "/tasks/hidden-prerequisite/complete", {"token": lease["token"]})
        assert send("GET", "/tasks/consumer/status", actor=2)["dependency_blocked"] is False

        for phase in ("producer", "delivery"):
            send("POST", "/phases", {"id": phase, "path": f"/task/{phase}/"}, expect=201)
        create("member", "/task/delivery/member/")
        send("POST", "/phases/delivery/accept", {"tasks": ["member"]})
        send("POST", "/phases/delivery/prerequisites", {"phase": "producer"}, expect=201)
        assert send("GET", "/tasks/member/status")["dependency_blocked"] is True
        revision = "a" * 40
        send("POST", "/phases/producer/progress", {"expected_revision": None, "revision": revision,
                                                  "stage": "review_approved", "evidence": "Fixture"})
        send("POST", "/phases/delivery/prerequisites/producer/override",
             {"revision": revision, "reason": "Fixture"})
        assert send("GET", "/tasks/member/status")["dependency_blocked"] is False
        assert "member" in {task["id"] for task in send("GET", "/tasks/ready")}

        with TemporaryDirectory(dir=state) as home:
            env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
            env.update(HOME=home, XDG_CONFIG_HOME=home, XDG_STATE_HOME=home,
                       TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT="status-ux",
                       TIXOLOGY_SECRET_KEY=f"{1:064x}")
            for alias in ("show", "get", "read"):
                output = subprocess.check_output([cli, alias, "consumer", "--json"],
                                                 cwd=home, env=env, text=True, timeout=10)
                assert json.loads(output)["id"] == "consumer"
            help_text = subprocess.check_output([cli, "status", "--help"], env=env, text=True)
            assert "dependency_blocked" in help_text


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--host", choices=("sqlite", "workerd"))
    args = parser.parse_args()
    signer = build_signer()
    workerd = suite_worker()
    for label, host in (("sqlite", native), ("workerd", workerd)):
        if args.host is None or args.host == label:
            exercise(host, signer, args.cli.resolve(strict=True))
            retained_disposition(host, signer)
            print(f"{label}: JSON aliases and signed dependency status passed", flush=True)
