"""Exercise the PR 350 backlog and an independent simulated human on local hosts."""
from copy import deepcopy
from functools import partial
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter, time
from unittest import TestCase
from tempfile import TemporaryDirectory

from approval_tui import respond
from composable_approval import (
    ACTION, ENVIRONMENT, HeldConflict, InvalidDecision, PROJECT, TARGET,
    ApprovalTrial, DecisionJournal, canonical, digest, require_loopback,
)
from run import ROOT, cargo_target, native, worker
from test_composable_plan import BACKLOG
from test_lifecycle_staged_admission import OPERATOR, build_signer, signed
from workflow_preview_gate import REVIEWER
from workflow_lifecycle_first_event import BUILDER


def exercise(origin, signer):
    require_loopback(origin)
    send = partial(signed, origin, signer)
    project = PROJECT
    send("POST", project + "/bootstrap", {"recipient": OPERATOR}, expected=201)
    batch = {"format": "beads", "source": "composable-v1",
             "destination": "/task/composable/", "content": BACKLOG.read_text()}
    for counter in ("created", "skipped"):
        result = send("POST", project + "/imports", batch)
        assert result[counter] == len(batch["content"].splitlines()), result
    ready = send("GET", project + "/tasks/ready")
    assert sorted(t["title"].split()[0] for t in ready) == ["A1", "D1"], ready
    send("POST", project + "/nodes", {"id": "trial", "path": "/task/trial/", "title": "Trial"}, expected=201)
    for name, key, actions in (("author", BUILDER, ["suggest", "approve"]), ("human", REVIEWER, ["approve"])):
        send("POST", project + "/grants", {
            "id": name, "parent_id": "root-task", "branch": "/task/trial/",
            "recipient": key, "actions": ["read", *actions], "delegable": False,
        }, expected=201)
    for decision in ("reject", "approve"):
        change = {"kind": "follow_up", "parent_id": "trial", "expected_version": 1,
                  "id": "trial-" + decision, "title": "Rehearse " + decision}
        proposal = send("POST", project + "/proposals", change, actor=3, expected=201)
        route = project + "/proposals/" + proposal["id"]
        review = send("GET", route, actor=2)
        assert review["outcome"] == "pending" and review["change"] == change, review
        action = route + "/" + decision
        send("POST", action, actor=3, expected=403)
        receipt = send("POST", action, actor=2)
        assert receipt["reviewer"] == REVIEWER and receipt["proposer"] == BUILDER
        assert receipt["outcome"] == {"approve": "approved", "reject": "rejected"}[decision]
        assert send("POST", action, actor=2) == receipt
        send("GET", project + "/nodes/" + change["id"], expected=200 if decision == "approve" else 404)
    print("Verified backlog replay, A1/D1 eligibility and simulated human Nostr decisions")
    exercise_artifacts(origin, signer)


def build_approval_helper():
    manifest = ROOT / "crates/identity/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest,
                    "--example", "composable-approval"], check=True)
    return cargo_target(manifest) / "debug/examples/composable-approval"


def exercise_artifacts(origin, signer, helper=None):
    require_loopback(origin)
    if helper is None:
        helper = build_approval_helper()
    started = perf_counter()
    send = partial(signed, origin, signer)
    now = int(time())
    checks = TestCase()
    with TemporaryDirectory(prefix="tix-artifact-approval-") as directory:
        root = Path(directory)
        journal = root / "decisions.sqlite"

        def prepare(case):
            node = f"artifact-{case}"
            branch = f"/task/artifact-approval/{node}/"
            artifact = root / f"simulation-{case}.patch"
            artifact.write_bytes(f"simulated patch for {case}\n".encode())
            target = {
                "target": TARGET, "action": ACTION, "artifact_name": artifact.name,
                "artifact_sha256": digest(artifact.read_bytes()),
                "artifact_event": digest(f"simulated event {case}".encode()),
                "workflow_digest": digest(b"artifacts rehearsal workflow v1"),
                "policy_digest": digest(b"independent simulated approval policy v1"),
                "base": digest(b"rehearsal base")[:40], "head": digest(f"head {case}".encode())[:40],
                "valid_from": now - 1, "expires_at": now + 120,
            }
            send("POST", PROJECT + "/nodes", {"id": node, "path": branch, "title": "Artifact rehearsal",
                 "document": {"artifact_approval": target}}, expected=201)
            for name, recipient, actions in (("builder", BUILDER, ["read", "suggest", "approve"]),
                                              ("human", REVIEWER, ["read", "approve"])):
                issued = send("POST", PROJECT + "/grants", {
                    "id": f"artifact-{name}-{case}", "parent_id": "root-task", "branch": branch,
                    "recipient": recipient, "actions": actions, "delegable": False,
                    "expires_at": now + 900,
                }, expected=201)
                if name == "human":
                    grant = issued
            change = {"kind": "follow_up", "parent_id": node, "expected_version": 1,
                      "id": f"receipt-{case}", "title": "Simulated artifact-approval receipt",
                      "description": canonical(target).decode()}
            proposal = send("POST", PROJECT + "/proposals", change, actor=3, expected=201)
            return ApprovalTrial(origin, signer, proposal, target, grant, artifact, journal)

        def signer_file(trial, authority=None):
            authority = trial.authority if authority is None else authority
            path = root / "authority.json"
            path.write_bytes(canonical(authority))
            return path

        def sign_fixture(trial, choice="approve", authority=None, actor="reviewer"):
            return subprocess.check_output([helper, origin, signer_file(trial, authority), choice, str(now), actor],
                                           env={}, timeout=10)

        def terminal_decision(trial, choice):
            trial.current()
            output = root / "signed-envelope.json"
            output.unlink(missing_ok=True)
            fields = (
                f"Simulated decision for {trial.proposal['id']}", f"Action {ACTION}",
                f"Tix {trial.node} revision 1", f"Head {trial.target['head']}",
                f"Artifact SHA-256 {trial.target['artifact_sha256']}",
                f"Policy digest {trial.target['policy_digest']}", f"Environment {ENVIRONMENT}",
                f"Expires {trial.target['expires_at']}",
            )
            respond([sys.executable, "-B", Path(__file__).with_name("composable_approval.py"),
                     origin, helper, signer_file(trial), output, str(now)], {}, fields, choice)
            return output.read_bytes() if output.exists() else None

        def pending(trial):
            assert send("GET", trial.route)["outcome"] == "pending"
            send("GET", f"{PROJECT}/nodes/{trial.proposal['change']['id']}", expected=404)

        approved = prepare("approve")
        pending(approved)
        send("POST", approved.route + "/approve", actor=3, expected=403)
        assert terminal_decision(approved, "q") is None
        pending(approved)
        approval = terminal_decision(approved, "a")
        assert approval is not None
        pending(approved)
        failures = [(sign_fixture(approved, actor="forged"), now), (approval, approved.target["expires_at"]),
                    (approval, approved.target["valid_from"] - 1)]
        for subject in ({"name": "simulation-other.patch", "digest": approved.authority["subject"]["digest"]},
                        {"name": approved.authority["subject"]["name"], "digest": {"sha256": "1" * 64}}):
            altered = deepcopy(approved.authority)
            altered["subject"] = subject
            failures.append((sign_fixture(approved, authority=altered), now))
        for field, changed in (("head", "f" * 40), ("operation_id", "different-rehearsal-operation"),
                               ("action", "rehearse-replace refs/heads/simulation"), ("policy_digest", "c" * 64)):
            altered = deepcopy(approved.authority)
            altered["scope"]["context"][field] = changed
            failures.append((sign_fixture(approved, authority=altered), now))
        for invalid, clock in failures:
            with checks.assertRaises(InvalidDecision):
                approved.apply(invalid, clock)
            pending(approved)
        original = approved.artifact.read_bytes()
        approved.artifact.write_bytes(original + b"changed")
        with checks.assertRaisesRegex(InvalidDecision, "current artifact"):
            approved.apply(approval, now)
        approved.artifact.write_bytes(original)
        pending(approved)

        def lost_reply():
            raise ConnectionError("simulated loss after host commit")

        with checks.assertRaises(ConnectionError):
            approved.apply(approval, now, after_post=lost_reply)
        durable = send("GET", approved.route, actor=2, raw=True)
        assert json.loads(durable)["outcome"] == "approved"
        assert approved.apply(approval, approved.target["expires_at"],
                              after_post=lambda: checks.fail("resubmitted an expired vote")) == durable
        assert approved.apply(approval, now) == durable
        assert send("GET", f"{PROJECT}/nodes/{approved.proposal['change']['id']}")["document"]["description"] == approved.proposal["change"]["description"]
        with checks.assertRaises(HeldConflict):
            approved.apply(sign_fixture(approved, "reject"), now)
        assert send("GET", approved.route, actor=2, raw=True) == durable
        send("POST", approved.route + "/reject", actor=2, expected=409)

        declined = prepare("decline")
        refusal = terminal_decision(declined, "r")
        assert refusal is not None
        receipt = declined.apply(refusal, now)
        assert json.loads(receipt)["outcome"] == "rejected" and declined.apply(refusal, now) == receipt
        send("GET", f"{PROJECT}/nodes/{declined.proposal['change']['id']}", expected=404)

        revoked = prepare("revoked")
        vote = sign_fixture(revoked)
        send("POST", f"{PROJECT}/grants/{revoked.grant['id']}/revoke")
        with checks.assertRaisesRegex(InvalidDecision, "no longer authorized"):
            revoked.apply(vote, now)
        send("POST", revoked.route + "/approve", actor=2, expected=404)
        pending(revoked)

        stale = prepare("stale")
        vote = sign_fixture(stale)
        changed = {**stale.target, "head": "5" * 40}
        send("PUT", f"{PROJECT}/nodes/{stale.node}", {"expected_version": 1, "document": {"artifact_approval": changed}})
        with checks.assertRaisesRegex(InvalidDecision, "current artifact"):
            stale.apply(vote, now)
        pending(stale)
        assert send("POST", stale.route + "/approve", actor=2)["outcome"] == "stale"
        send("GET", f"{PROJECT}/nodes/{stale.proposal['change']['id']}", expected=404)
        contested = prepare("contested")
        first = sign_fixture(contested)

        def lost_before_post():
            raise ConnectionError("simulated disconnect before POST")

        with checks.assertRaises(ConnectionError):
            contested.apply(first, now, before_post=lost_before_post)
        pending(contested)
        with checks.assertRaises(HeldConflict):
            contested.apply(sign_fixture(contested, "reject"), now)
        with checks.assertRaises(HeldConflict):
            contested.apply(first, now, before_post=lambda: checks.fail("posted while conflict held"))
        pending(contested)
        with DecisionJournal(journal) as ledger:
            assert ledger.counts() == (2, 2)
    print(f"Simulated artifact approval: 5 proposals, 2 durable decisions, 2 held conflicts, {perf_counter() - started:.3f}s")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("--artifact-only", action="store_true")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    options = parser.parse_args()
    if (options.host == "native" and options.worker_config) or (options.host == "worker" and options.native_bin):
        parser.error("select configuration for the requested host")
    host = partial(native, executable=options.native_bin) if options.host == "native" else partial(worker, config=options.worker_config)
    signer = build_signer()
    with TemporaryDirectory(prefix="tix-composable-trial-") as state, host(state) as origin:
        if options.artifact_only:
            signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
            exercise_artifacts(origin, signer)
        else:
            exercise(origin, signer)
