"""Check retained enrollment with independent signed fixture identities."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from run import ROOT, native, worker

sys.path.insert(0, str(ROOT / "integrations/native-pool"))
from retained_admission import AdmissionError, verify_signed


def exercise(url, root, cli):
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    env.update(TIXOLOGY_ORIGIN=url, TIXOLOGY_PROJECT="retained-endorsement",
               XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"))

    def signed(actor, *args, body=None, error=None):
        result = subprocess.run(
            [cli, *args], cwd=root, env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"},
            input=json.dumps(body) if body is not None else None,
            text=True, capture_output=True,
        )
        if error is not None:
            assert result.returncode and str(error) in result.stderr, result.stderr
            return
        result.check_returncode()
        return result.stdout

    def request(actor, method, route, body=None, *, error=None):
        args = ("request", method, route)
        if body is not None:
            args += ("--json", "-")
        result = signed(actor, *args, body=body, error=error)
        return json.loads(result) if error is None else None

    def read(*args):
        return json.loads(signed(3, *args))

    ticket, ancestor = "job", "/task/retained/"
    path = ancestor + ticket + "/"
    route = "/tasks/" + ticket
    operator, claimant, coordinator = (signed(actor, "pubkey").strip() for actor in (1, 2, 3))
    request(1, "POST", "/bootstrap", {"recipient": operator})
    request(1, "POST", "/nodes", {"id": ticket, "path": path, "title": "Retained claim"})
    request(1, "POST", "/grants", {
        "id": "fixture-builder", "parent_id": "root-task", "recipient": claimant,
        "branch": ancestor, "actions": ["read", "claim", "suggest"],
    })
    request(1, "POST", "/grants", {
        "id": "fixture-coordinator", "parent_id": "root-task", "recipient": coordinator,
        "branch": path, "actions": ["read", "write"],
    })
    lease = request(2, "POST", route + "/claim", {"lease_seconds": 300})
    generation = lease["generation"]
    head, digest = "a" * 40, "b" * 64
    turn = "review-ready:" + "c" * 64
    binding = {"claim": lease["claim_id"], "token": lease["token"]}

    def update(actor, turn_id, comment, *, error=None, **fields):
        return request(actor, "POST", route + "/turn",
                       dict(binding, turn_id=turn_id, comment=comment, **fields), error=error)

    update(2, turn, "Ready for independent review.", state="in_progress",
           revision=lease["revision"], review_ready={"generation": generation, "artifact_head": head})
    [marker] = read("comments", ticket)["updates"]
    ready = dict(task_id=ticket, owner=claimant, claim_id=lease["claim_id"], generation=generation,
                 artifact_head=head, revision=lease["revision"], turn_id=turn)
    record = dict(ready=ready, path=path, sequence=marker["sequence"], coordinator=coordinator,
                  source_grant={"branch": ancestor}, approval_sha256=digest, pr=146, branch="fix/fixture")

    def verified():
        return verify_signed(record, read, lambda *_: (146, "fix/fixture", True))

    def rejected(message):
        try:
            verified()
        except AdmissionError as exc:
            assert message in str(exc), str(exc)
        else:
            raise AssertionError("Invalid endorsement was accepted")

    message = f"RETAINED REVIEW ENROLLMENT {digest} {generation} {marker['sequence']}"
    request(2, "POST", route + "/comment", {"comment": message + " confirmed"}, error=403)
    rejected("coordinator approval")
    request(3, "POST", route + "/comment", {"comment": f"RETAINED REVIEW ADMISSION {digest} approved"})
    rejected("original owner")
    status = read("status", ticket)
    readiness_route = route + "/review-readiness/" + turn
    readiness = read("request", "GET", readiness_route)
    update(3, "wrong-signer", message + " confirmed", error=403)
    update(1, "wrong-owner", message + " confirmed", error=409)
    receipt = update(2, "confirm", message + " confirmed")
    assert verified() == marker
    update(2, "withdraw", message + " withdrawn")
    before = read("comments", ticket)
    assert update(2, "confirm", message + " confirmed") == receipt
    assert read("comments", ticket) == before
    rejected("original owner")
    update(2, "confirm-again", message + " confirmed")
    assert verified() == marker
    assert read("status", ticket) == status
    assert read("request", "GET", readiness_route) == readiness
    request(1, "POST", route + "/force", {"lease_seconds": 300})
    update(2, "stale-claim", message + " confirmed", error=409)
    rejected("signed claim")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    host = native if args.host == "native" else worker
    with TemporaryDirectory(prefix="retained-endorsement-") as directory:
        root = Path(directory).resolve()
        with host(root / "server") as url:
            exercise(url, root, args.cli.resolve())
    print(f"Signed retained claimant endorsement passed on {args.host}")
