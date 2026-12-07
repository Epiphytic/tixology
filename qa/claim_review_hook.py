"""Run the installed review hook against a disposable signed host."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from run import native, worker


PROJECT = "claim-review-hook"
ARTIFACT = "a" * 40
SUCCESSOR = "b" * 40


def exercise(url, root, cli, hook):
    # Use fixed fixture identities and isolate CLI enrollment from the developer account.
    cli_env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
    cli_env.update(TIXOLOGY_ORIGIN=url, TIXOLOGY_PROJECT=PROJECT,
                   XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"))

    def call(actor, *args, body=None):
        result = subprocess.run(
            [cli, *args], cwd=root, env={**cli_env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"},
            input=json.dumps(body) if body is not None else None,
            text=True, capture_output=True, check=True,
        )
        return result.stdout

    def send(method, route, *, actor=1, body=None):
        args = ("request", method, route)
        if body is not None:
            args += ("--json", "-")
        return json.loads(call(actor, *args, body=body))

    operator, claimant = (call(actor, "pubkey").strip() for actor in (1, 2))
    send("POST", "/bootstrap", body={"recipient": operator})
    send("POST", "/nodes", body={"id": "job", "path": "/task/job/", "title": "Review fixture"})
    send("POST", "/grants", body={
        "id": "fixture-builder", "parent_id": "root-task", "recipient": claimant,
        "branch": "/task/job/", "actions": ["read", "claim", "suggest"],
    })
    claim = send("POST", "/tasks/job/claim", actor=2, body={"lease_seconds": 60})
    binding = root / "binding.json"
    binding.write_text(json.dumps({
        "project": PROJECT, "ticket": "job", "claim": claim["claim_id"],
        "generation": claim["generation"], "signer": claimant,
    }))
    context = root / "context.json"
    context.write_text(json.dumps({"task": {"id": "job"}, "revision": claim["revision"]}))

    # Substitute lease retrieval only. The CLI still signs every request.
    token = root / "fixture-lease"
    token.write_text(claim["token"])
    token.chmod(0o600)
    bridge = root / "tix-fixture"
    bridge.write_text(f"#!{sys.executable}\n" + """
import json
import os
from pathlib import Path
import subprocess
import sys

env = {key: val for key, val in os.environ.items() if key != "TIXOLOGY_PROFILE"}
args = sys.argv[1:]
cli = env["FIXTURE_CLI"]
if args[:2] != ["turn-update", "--stdin"]:
    os.execve(cli, [cli, *args], env)
body = json.load(sys.stdin)
for key in ("project", "ticket", "generation", "origin", "signer"):
    body.pop(key, None)
body["token"] = Path(env["FIXTURE_LEASE"]).read_text()
result = subprocess.run([cli, "request", "POST", "/tasks/job/turn", "--json", "-", *args[2:]],
                        input=json.dumps(body), text=True, capture_output=True, env=env)
if result.returncode == 0 and env.get("FIXTURE_LOSE_RECEIPT"):
    sys.exit(3)
sys.stdout.write(result.stdout)
sys.exit(result.returncode)
""")
    bridge.chmod(0o700)
    hook_env = {
        **cli_env, "TIXOLOGY_SECRET_KEY": f"{2:064x}", "TIXOLOGY_PROFILE": "fixture",
        "TIXOLOGY_TURN_BINARY": str(bridge), "TIXOLOGY_TURN_BINDING": str(binding),
        "TIXOLOGY_CLAIM_CONTEXT": str(context), "FIXTURE_CLI": str(cli),
        "FIXTURE_LEASE": str(token),
    }

    def invoke(*args, lose=False):
        result = subprocess.run(
            [sys.executable, hook, *args], env={**hook_env, **({"FIXTURE_LOSE_RECEIPT": "1"} if lose else {})},
            cwd=root, capture_output=True, text=True,
        )
        assert (result.returncode != 0) == lose, result.stderr
        return result

    def review(turn, artifact, decision, evidence, **proof):
        route = "/tasks/job/review-readiness/" + turn
        target = {
            "claim_id": claim["claim_id"], "owner": claimant, "generation": claim["generation"],
            "revision": claim["revision"], "artifact_head": artifact,
        }
        acquired = send("POST", route + "/acquire", body={
            **target, "lease_seconds": 30, "operation_id": "fixture-review",
        })
        return send("POST", route, body={
            **target, "review_generation": acquired["review_generation"],
            "decision": decision, "evidence": evidence, **proof,
        })

    invoke("review-ready", ARTIFACT, "Run fixture.", lose=True)
    [recorded] = send("GET", "/tasks/job/turns", actor=2)["updates"]
    first = json.loads(invoke("review-ready", ARTIFACT, "Run fixture.").stdout)
    turn = first["turn_id"]
    assert turn == recorded["turn_id"]
    turns = send("GET", "/tasks/job/turns", actor=2)["updates"]
    assert [row["turn_id"] for row in turns].count(turn) == 1
    review(turn, ARTIFACT, "changes_requested", "Fix the gate fixture.")
    result = json.loads(invoke("review-status", turn).stdout)
    assert result["disposition"]["evidence"] == "Fix the gate fixture."
    successor = json.loads(invoke("review-ready", SUCCESSOR, "Reran the gate fixture.").stdout)
    review(successor["turn_id"], SUCCESSOR, "deferred", "Wait for the final verification run.")
    result = json.loads(invoke("review-status", successor["turn_id"]).stdout)
    assert result["disposition"]["decision"] == "deferred"
    assert result["disposition"]["evidence"] == "Wait for the final verification run."
    final = json.loads(invoke("review-ready", SUCCESSOR, "Verification is now available.").stdout)
    accepted_turn = final["turn_id"]
    assert accepted_turn != successor["turn_id"]
    review(accepted_turn, SUCCESSOR, "accepted", "Verified merged main tree.", merge_commit="d" * 40)
    result = json.loads(invoke("review-status", accepted_turn).stdout)
    assert result["disposition"]["decision"] == "accepted"
    send("POST", "/tasks/job/complete", actor=2, body={"token": claim["token"], "revision": claim["revision"]})
    consumed = send("GET", "/tasks/job/review-readiness/" + accepted_turn, actor=2)
    assert type(consumed["consumed_at"]) is int
    assert not consumed["current"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--hook", type=Path, required=True)
    options = parser.parse_args()
    host = native if options.host == "native" else worker
    with TemporaryDirectory(prefix="claim-review-hook-") as directory:
        root = Path(directory).resolve()
        with host(root / "server") as origin:
            exercise(origin, root, options.cli.resolve(), options.hook.resolve())
    print(f"Signed review hook passed on {options.host}")
