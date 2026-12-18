"""Strict local Tix CLI double for the native host lifecycle exercise."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import assignment
from process_identity import process_start


TICKET = "fixture-build"
PROJECT = "fixture"
SIGNER = "a" * 64
REVIEWER = "b" * 64
GENERATION = "c" * 64
CLAIM = "d" * 64
SCOPE = "e" * 64
BINDING = {"project": PROJECT, "ticket": TICKET, "claim": CLAIM, "generation": GENERATION,
           "origin": "https://fixture.invalid", "signer": SIGNER}
ASSIGNMENT = "MANAGED_RULE_FIXTURE_6a7e"


def append(path, record):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def reply(value):
    print(json.dumps(value))
    return 0


def main(args):
    root = Path(os.environ["FIXTURE_ROOT"])
    lane = os.environ.get("FIXTURE_LANE", "build")
    append(root / "calls.jsonl", [lane, args])
    while args[:1] and args[0] in {"--origin", "--project"}:
        args = args[2:]
    if lane == "ordinary":
        raise ValueError("ordinary host consulted assigned services")
    if args == ["credentials", "gc"]:
        return int((root / "inject-cleanup-failure").exists())
    if args[:2] == ["credentials", "attach"]:
        return 0
    if args in (["session", "check"], ["ready"], ["read", TICKET], ["heartbeat", TICKET, "--lease-seconds", "900"]):
        return 0
    if args == ["pubkey"]:
        print(REVIEWER if lane == "review" else SIGNER)
        return 0
    if args[:1] == ["trace"] and (trace_cli := os.environ.get("FIXTURE_TRACE_CLI")):
        return subprocess.run([trace_cli, "--origin", BINDING["origin"], "--project", PROJECT, *args],
                              check=False, timeout=5).returncode
    if args == ["trace", "inspect"]:
        return reply({"enabled": False})
    if args == ["secrets", "claim-readiness", TICKET, "--generation", GENERATION, "--revision", "1"]:
        return reply({"status": "not_required"})
    if args == ["claim-next", "--help"]:
        print("--linked-intake")
        return 0
    if args == ["claim-next", "--capabilities"]:
        return reply({"protocols": ["bound-claim-next-v1"]})
    if args[:2] == ["claim-next", "--wait"]:
        target = Path(args[args.index("--turn-binding") + 1])
        assert not (root / "claim.json").exists(), "duplicate queue claim"
        target.write_text(json.dumps(BINDING))
        target.chmod(0o600)
        (root / "claim.json").write_text(json.dumps({"path": str(target)}))
        return reply({"task": {"id": TICKET, "title": ASSIGNMENT}, "claim_id": CLAIM,
                      "generation": GENERATION, "revision": 1, "resumed": False,
                      "context_route": f"/tasks/{TICKET}/context/linked",
                      "intake_route": f"/tasks/{TICKET}/intake/linked",
                      "intake": {"format": "rdf-neighborhood-v1", "project": PROJECT,
                                 "ticket": TICKET, "revision": 1, "claim_id": CLAIM,
                                 "generation": GENERATION, "neighborhood": {}, "selection": {}},
                      "context": {"project": PROJECT, "revision": 1, "next_cursor": None,
                                  "rules": [ASSIGNMENT]}})
    if args == ["turn-update", "--capabilities"]:
        return reply({"protocols": ["detached-review-v1"]})
    handoff = root / "handoff.json"
    proof = {"project": PROJECT, "revision": 1, "pending_revision": None}
    if args[:2] == ["request", "GET"]:
        route = args[2]
        assert route.startswith(f"/tasks/{TICKET}/"), route
        match route.removeprefix(f"/tasks/{TICKET}/"):
            case "revision/effective":
                return reply({"revision": 1, "completion": None})
            case "context/linked":
                return reply(proof)
            case "detached-review":
                current = {"protocol": "detached-review-v1", "supported": True,
                           "task_id": TICKET, "state": None}
                if handoff.exists():
                    receipt = json.loads(handoff.read_text())
                    current.update(receipt, handoff_operation_id=receipt["operation_id"])
                return reply(current)
            case _:
                if handoff.exists() and route.endswith(
                        "/receipts/" + json.loads(handoff.read_text())["operation_id"]):
                    return reply(json.loads(handoff.read_text()))
    if args[:2] == ["request", "POST"] and args[2].startswith(f"/tasks/{TICKET}/actions"):
        body = json.load(sys.stdin)
        if args[2].endswith("/runs"):
            return reply({"binding": body})
        return reply({"receipts": [{"event_id": event["event_id"], "cursor": "f" * 32}
                                  for event in body["events"]]})
    if args[0] == "workspace-changes":
        return 2
    if args == ["status", TICKET]:
        return reply({"id": TICKET, "status": "awaiting_review" if handoff.exists() else "claimed",
                      "claimant": SIGNER, "generation": GENERATION})
    if args[:2] == ["comments", TICKET]:
        cursor = int(args[args.index("--after") + 1])
        updates = rows(root / "turns.jsonl")
        if updates and not (root / "reset-checked").exists():
            deadline = monotonic() + 10
            while not (root / "reset-checked").exists() and monotonic() < deadline:
                sleep(0.02)
            if not (root / "reset-checked").exists():
                return 3
        return reply({"updates": updates[cursor:], "cursor": len(updates), "next_cursor": None})
    if args == ["turn-update", "--stdin"]:
        payload = json.load(sys.stdin)
        assert (payload["project"], payload["ticket"], payload["claim"]) == (PROJECT, TICKET, CLAIM)
        if payload.get("protocol") == "detached-review-v1":
            assert payload["generation"] == GENERATION and payload["revision"] == 1
            assert payload["action"] == "submit" and len(rows(root / "turns.jsonl")) == 2
            receipt = {"released": True, "task_id": TICKET, "claim_id": CLAIM, "generation": GENERATION,
                       "revision": 1, "operation_id": payload["operation_id"], "owner": SIGNER,
                       "artifact_head": payload["artifact_head"], "next_owner": None,
                       "state": "awaiting_review"}
            assert not handoff.exists() or json.loads(handoff.read_text()) == receipt
            handoff.write_text(json.dumps(receipt))
            append(root / "submissions.jsonl", receipt)
            return reply(receipt)
        turns = rows(root / "turns.jsonl")
        assert payload["turn_id"] not in {row["turn_id"] for row in turns}, "duplicate Stop"
        receipt = {"kind": "turn_update", "task_id": TICKET, "owner": SIGNER, "claim_id": CLAIM,
                   "turn_id": payload["turn_id"], "comment": payload["comment"], "state": None}
        path = Path(os.environ["TIXOLOGY_TURN_BINDING"])
        host = json.loads(path.with_suffix(".json.exit.json").read_text())
        activation = assignment.load(os.environ)
        assert host["binding"] == BINDING and host["state"] == "running"
        assert activation is not None and activation["binding"] == BINDING
        assert Path(activation["binding_path"]) == path
        assert activation["pid"] == host["pid"] and activation["process_start"] == host["process_start"]
        assert process_start(host["pid"]) == host["process_start"]
        host["attempt"] = activation["attempt"]
        append(root / "turns.jsonl", receipt)
        if not turns:
            assert "[checkpoint " in receipt["comment"]
            (root / "interrupted.json").write_text(json.dumps(host))
            # Commit the fixture's Stop, interrupt the verified descendant
            # and withhold successful CLI delivery from the local outbox.
            os.kill(host["pid"], signal.SIGKILL)
            return 3
        (root / "restarted.json").write_text(json.dumps(host))
        return reply(receipt)
    if args[:2] == ["review", "accept"] and lane == "review":
        current = json.loads(handoff.read_text())
        assert args[2:] == [TICKET, current["operation_id"], current["artifact_head"]]
        evidence = {"reviewer": REVIEWER, "artifact_head": current["artifact_head"],
                    "operation_id": current["operation_id"], "state": "accepted"}
        append(root / "reviews.jsonl", evidence)
        return reply(evidence)
    raise ValueError(f"unexpected fixture operation: {args!r}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
