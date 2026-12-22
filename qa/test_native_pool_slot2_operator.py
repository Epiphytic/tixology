"""Exercise the supervised Slot 2 start with isolated custody and host fixtures."""

import json
import subprocess
import sys
from pathlib import Path
import unittest

import test_native_pool_slot2_qualification as fixtures
from test_native_pool_slot2_qualification import COORDINATOR, GENERATION, ORIGIN, PATH, SIGNER, TICKET

ROOT = Path(__file__).resolve().parents[1]
OPERATION = {
    "origin": ORIGIN, "project": "tixology", "ticket": TICKET,
    "request": {"lease_seconds": 900, "exact": {
        "operation_id": "4" * 64, "path": PATH, "signer": SIGNER, "grant": "slot2",
        "version": 7, "previous_generation": None,
    }},
}
BINDING = {"origin": ORIGIN, "project": "tixology", "ticket": TICKET, "signer": SIGNER,
           "claim": "5" * 64, "generation": "6" * 64}


class Slot2Operator(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.Slot2Qualification()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.guardian = self.fixture.guardian
        self.state = self.fixture.destination / "exact-start"
        self.request = None
        self.claims = []
        self.launches = []
        self.drop_claim = False
        self.drop_worker = False
        self.missing_receipt = False
        self.missing_startup = False
        self.drift_after_claim = False
        self.withdraw_after_claim = False
        self.change_attempt_on_readback = False
        self.superseding = None
        self.returned_generation = BINDING["generation"]
        self.enrolled = True
        self.revision = 1
        self.fixture.ready = [
            dict(id="earlier", path="/task/earlier/", status="ready", version=1),
            self.fixture.ready[0] | {"version": 7},
        ]
        self.original_marker = self.fixture.marker.read_bytes()
        self.original_journal = self.fixture.journal.read_bytes()
        self.guardian.signed_command = self.read
        self.guardian.signed_status = lambda identity, ticket: self.read(identity, "status", ticket)

    def read(self, identity, *args):
        if args[:2] == ("comments", TICKET):
            rows = [self.fixture.coordinator, self.request, self.superseding]
            return {"updates": [r for r in rows if r and r["sequence"] > int(args[3])],
                    "next_cursor": None}
        if args[:2] == ("request", "GET") and "/claim-enrollment?" in args[2]:
            self.assertEqual(identity["slot"], 6)
            self.assertEqual(args[2], f"/tasks/{TICKET}/claim-enrollment?grant=slot2"
                             f"&generation={BINDING['generation']}&claim_id={BINDING['claim']}")
            return dict(task_id=TICKET, generation=BINDING["generation"], claim_id=BINDING["claim"],
                        grant=dict(id="slot2", recipient=SIGNER))
        if args == ("request", "GET", f"/tasks/{TICKET}/revision/effective"):
            if self.launches and self.change_attempt_on_readback:
                self.fixture.write(self.state / "worker-attempt.json", {"revision": 2})
            return {"task": {"id": TICKET, "path": PATH}, "revision": self.revision}
        return self.fixture.signed(identity, *args)

    def signed(self, *args):
        return self.read({"slot": 6}, *args)

    def confirm_binding(self, path):
        self.assertEqual(json.loads(path.read_bytes()), BINDING)

    def enrollment(self):
        if not self.enrolled:
            raise ValueError("missing checkout enrollment")
        return {"origin": ORIGIN, "project": "tixology", "public_key": SIGNER, "profile": "fixture"}

    def claim(self, operation, state):
        self.assertEqual(operation, OPERATION)
        self.assertEqual(state, self.state)
        self.claims.append(operation)
        if not (state / "operation.json").exists():
            self.fixture.write(state / "operation.json", operation)
        self.fixture.status = dict(id=TICKET, path=PATH, status="claimed", claimant=SIGNER,
                                   generation=BINDING["generation"], expires_at=1900)
        self.fixture.ready = self.fixture.ready[:1]
        if self.drop_claim:
            self.drop_claim = False
            raise subprocess.SubprocessError("committed response dropped")
        self.fixture.write(state / "binding.json", BINDING)
        if self.drift_after_claim:
            self.fixture.marker.write_bytes(self.original_marker + b" ")
        if self.withdraw_after_claim:
            self.superseding = self.request | {"sequence": 101, "comment": "Withdraw the request."}
        return dict(task=dict(id=TICKET, path=PATH), claim_id=BINDING["claim"], revision=1,
                    generation=self.returned_generation, claim_grant_id="slot2", expires_at=1900)

    def launch(self, binding, expected):
        self.assertEqual(binding, self.state / "binding.json")
        self.assertEqual(json.loads(binding.read_bytes()), expected)
        self.launches.append(binding)
        if not self.missing_receipt:
            subprocess.run([sys.executable, "-B", "-c",
                            "import json, os, pathlib, sys\n"
                            "path = pathlib.Path(sys.argv[1])\n"
                            "receipt = path.with_suffix('.json.exit.json')\n"
                            "with os.fdopen(os.open(receipt, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), 'w') as f:\n"
                            " json.dump(dict(state='review_required', binding=json.loads(path.read_text()), "
                            "pid=os.getpid(), supervisor_pid=os.getpid() + 1, process_start='fixture-birth', "
                            "renewal='not_attempted', exit_status=0), f)\n", str(binding)], check=True)
        if not self.missing_receipt and not self.missing_startup:
            self.fixture.write(binding.with_suffix(".json.session.json"), {
                "host": "agy", "session": "01234567-89ab-cdef-0123-456789abcdef", "digest": "7" * 64,
                "binding": {key: BINDING[key] for key in ("project", "claim", "ticket")},
            })
        if self.drop_worker:
            raise subprocess.SubprocessError("host response dropped")

    def authorize(self):
        from slot2_qualification import dry_proof
        proof = dry_proof(self.guardian, 6, TICKET, PATH, 99, GENERATION)
        self.assertEqual(proof["status"], "qualified")
        self.request = dict(task_id=TICKET, owner=COORDINATOR, kind="comment", sequence=100,
                            comment=json.dumps({"protocol": "slot2-exact-start-v1",
                                                "proof": proof["digest"], "operation": OPERATION}))
        return proof["digest"]

    def start(self, proof):
        from slot2_operator import supervise
        return supervise(self.guardian, self, 6, TICKET, PATH, 99, GENERATION,
                         request_sequence=100, expected_proof=proof, now=lambda: 1000)

    def test_supported_one_shot_uses_same_mock_broker_and_acknowledges_intake(self):
        import slot2_operator
        self.assertTrue(hasattr(slot2_operator, "BrokerSession"), "missing one-shot broker transport")
        launcher = ROOT / "integrations/agent-turn/scripts/agent-launch.py"
        state = self.fixture.destination_state
        self.state.mkdir(mode=0o700)
        binding = self.state / "binding.json"
        binary = self.fixture.destination / "fixture-tix"
        binary.write_text("#!" + sys.executable + "\n" + r"""
import json, os, sys
from pathlib import Path

assert os.environ["TIXOLOGY_SESSION_CAPABILITY"] == "fixture-channel"
assert "TIXOLOGY_LEASE_TOKEN" not in os.environ
argv = sys.argv[1:]
binding = os.environ.get("TIXOLOGY_TURN_BINDING")
root = Path(__file__).parent
with (root / "calls").open("a") as stream:
    print(json.dumps(argv), file=stream)
if argv == ["credentials", "workspace"]:
    print(json.dumps(dict(origin="https://tix.dev.epiphytic.org", project="tixology",
                          profile="fixture", public_key="a" * 64)))
elif argv == ["pubkey"]:
    print("a" * 64)
elif argv == ["session", "check"]:
    if binding:
        assert json.loads(Path(binding).read_text())["generation"] == "6" * 64
elif argv[:4] == ["claim-exact", "--operation", "-", "--state-dir"]:
    assert not binding
    operation = json.load(sys.stdin)
    assert operation["ticket"] == "exact-ticket"
    assert operation["request"]["exact"]["operation_id"] == "4" * 64
    directory = Path(argv[4])
    for name, row in (
        ("operation.json", operation),
        ("binding.json", dict(origin=operation["origin"], project=operation["project"],
                              ticket=operation["ticket"], signer="a" * 64,
                              claim="5" * 64, generation="6" * 64)),
    ):
        with os.fdopen(os.open(directory / name, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "w") as stream:
            json.dump(row, stream)
    print(json.dumps({"generation": "6" * 64}))
elif argv == ["claim-next", "--capabilities"]:
    assert binding
    print(json.dumps({"protocols": ["bound-claim-next-v1"]}))
elif argv == ["secrets", "claim-readiness", "exact-ticket", "--generation", "6" * 64, "--revision", "1"]:
    assert binding
    print(json.dumps({"status": "not_required"}))
elif argv == ["read", "exact-ticket"]:
    assert binding
elif argv[:2] == ["request", "GET"]:
    assert binding
    route = argv[2]
    result = dict(project="tixology", revision=1, scope_digest="8" * 64, next_cursor=None)
    if route == "/tasks/exact-ticket/context":
        result.update(rules=[])
    elif route == "/tasks/exact-ticket/intake":
        result.update(ticket="exact-ticket", claim_id="5" * 64, project_ontologies=[],
                      specifications=[], decisions=[])
    elif route == "/tasks/exact-ticket/revision/1":
        result.update(task=dict(id="exact-ticket", path="/task/fixtures/exact-ticket/"))
    else:
        raise AssertionError(argv)
    print(json.dumps(result))
elif argv[:2] in (["credentials", "attach"], ["credentials", "gc"]):
    assert binding
else:
    raise AssertionError(argv)
""")
        binary.chmod(0o700)
        host = self.fixture.destination / "agy"
        host.write_text("#!" + sys.executable + "\n" + r"""
import json, os, subprocess, sys
from pathlib import Path
context = Path(os.environ["TIXOLOGY_CLAIM_CONTEXT"])
assert json.loads(context.read_bytes())["task"]["id"] == "exact-ticket"
assert "TIXOLOGY_LEASE_TOKEN" not in os.environ
hook = Path(os.environ["TIXOLOGY_TURN_HOOK"]).with_name("intake-hook.py")
subprocess.run([sys.executable, "-B", hook], input=json.dumps({
    "hookEventName": "SessionStart", "conversationId": "01234567-89ab-cdef-0123-456789abcdef",
}), text=True, stdout=subprocess.DEVNULL, check=True)
""")
        host.chmod(0o700)
        self.guardian.runtime = lambda _: (str(binary), {"XDG_STATE_HOME": str(state)})
        session = slot2_operator.BrokerSession(self.guardian, 6, launcher, (host,), env={
            "PATH": "/usr/bin:/bin", "XDG_STATE_HOME": str(state),
            "TIXOLOGY_SESSION_SOCKET": str(state / "fixture.sock"),
            "TIXOLOGY_SESSION_CAPABILITY": "fixture-channel", "TIXOLOGY_SESSION_INVENTORY": "9" * 64,
        })
        self.assertEqual(session.enrollment()["public_key"], SIGNER)
        self.assertEqual(session.claim(OPERATION, self.state), {"generation": BINDING["generation"]})
        session.confirm_binding(binding)
        session.launch(binding, BINDING)
        receipt = json.loads(binding.with_suffix(".json.exit.json").read_text())
        startup = json.loads(binding.with_suffix(".json.session.json").read_text())
        self.assertEqual(receipt["binding"], BINDING)
        self.assertEqual(receipt["exit_status"], 0)
        self.assertEqual(startup["binding"]["claim"], BINDING["claim"])
        calls = (self.fixture.destination / "calls").read_text()
        # The local protocol probe cannot acquire another task.
        commands = [json.loads(line) for line in calls.splitlines()]
        self.assertEqual([args for args in commands if "claim-next" in args or "next-task" in args],
                         [["claim-next", "--capabilities"]])
        self.assertEqual(sum("claim-exact" in args for args in commands), 1)
        self.assertNotIn("fixture-channel", calls)

    def test_empty_exact_ready_stays_fenced(self):
        proof = self.authorize()
        self.fixture.ready.pop()
        self.assertEqual(self.start(proof)["status"], "blocked")
        self.assertFalse(self.state.exists())
        self.assertEqual(self.claims, [])

    def test_different_proof_or_superseded_request_cannot_mutate(self):
        proof = self.authorize()
        self.assertEqual(self.start("0" * 64)["status"], "blocked")
        self.superseding = self.request | {"sequence": 101, "comment": "Withdraw the request."}
        self.assertEqual(self.start(proof)["status"], "blocked")
        self.assertFalse(self.state.exists())
        self.assertEqual(self.claims, [])

    def test_unenrolled_destination_or_changed_dry_evidence_blocks(self):
        proof = self.authorize()
        self.enrolled = False
        self.assertEqual(self.start(proof)["status"], "blocked")
        self.enrolled = True
        self.fixture.marker.write_bytes(self.original_marker + b" ")
        self.assertEqual(self.start(proof)["status"], "blocked")
        self.assertFalse(self.state.exists())
        self.assertEqual(self.claims, [])

    def test_recovers_dropped_claim_and_worker_responses_once(self):
        proof = self.authorize()
        self.drop_claim = self.drop_worker = True
        self.assertEqual(self.start(proof)["status"], "acquisition_unconfirmed")
        self.assertFalse((self.state / "binding.json").exists())
        result = self.start(proof)
        self.assertEqual(result["status"], "confirmed")
        self.assertEqual(result["binding"], BINDING)
        self.assertEqual(self.start(proof)["status"], "already_attempted")
        self.assertEqual(self.claims, [OPERATION, OPERATION])
        self.assertEqual(len(self.launches), 1)
        self.assertEqual(self.fixture.ready[0]["id"], "earlier")
        self.assertEqual(self.fixture.marker.read_bytes(), self.original_marker)
        self.assertEqual(self.fixture.journal.read_bytes(), self.original_journal)
        self.assertFalse(any("claim-next" in args for _, args in self.fixture.calls))

    def test_mutable_drift_after_claim_prevents_worker(self):
        proof = self.authorize()
        self.drift_after_claim = True
        self.assertEqual(self.start(proof)["status"], "blocked")
        self.assertEqual(self.launches, [])
        self.assertTrue((self.state / "binding.json").is_file())

    def test_coordinator_withdrawal_after_claim_prevents_worker(self):
        proof = self.authorize()
        self.withdraw_after_claim = True
        self.assertEqual(self.start(proof)["status"], "blocked")
        self.assertEqual(self.claims, [OPERATION])
        self.assertEqual(self.launches, [])

    def test_replaced_operation_journal_cannot_acquire_or_launch_on_retry(self):
        proof = self.authorize()
        self.drop_claim = True
        self.assertEqual(self.start(proof)["status"], "acquisition_unconfirmed")
        journal = self.state / "operation.json"
        self.fixture.write(journal, OPERATION | {"ticket": "earlier"})
        changed = journal.read_bytes()
        self.assertEqual(self.start(proof)["status"], "blocked")
        self.assertEqual(journal.read_bytes(), changed)
        self.assertEqual(self.claims, [OPERATION])
        self.assertEqual(self.launches, [])

    def test_claim_reply_must_match_private_binding(self):
        proof = self.authorize()
        self.returned_generation = "0" * 64
        self.assertEqual(self.start(proof)["status"], "acquisition_unconfirmed")
        self.assertEqual(self.launches, [])

    def test_effective_revision_drift_blocks_launch(self):
        proof = self.authorize()
        self.revision = 2
        self.assertEqual(self.start(proof)["status"], "acquisition_unconfirmed")
        self.assertEqual(len(self.claims), 1)
        self.assertEqual(self.launches, [])

    def test_exit_zero_without_startup_acknowledgment_is_unconfirmed(self):
        proof = self.authorize()
        self.missing_startup = True
        self.assertEqual(self.start(proof)["status"], "worker_unconfirmed")
        self.assertEqual(self.start(proof)["status"], "worker_unconfirmed")
        self.assertEqual(len(self.launches), 1)

    def test_clean_destination_credential_inventory_can_precede_dry_proof(self):
        inventory = self.fixture.destination_state / "tixology/credentials" / ("a" * 64 + ".json")
        self.fixture.write(inventory, {"workers": {"fixture": {
            "public_key": SIGNER, "origin": ORIGIN, "project": "tixology", "processes": {},
        }}, "leases": {}})
        proof = self.authorize()
        self.fixture.write(inventory, {"workers": {}, "leases": {"unrelated": {}}})
        self.assertEqual(self.start(proof)["status"], "blocked")
        self.assertEqual(self.claims, [])

    def test_missing_worker_record_keeps_attempt_and_never_relaunches(self):
        proof = self.authorize()
        self.missing_receipt = self.drop_worker = True
        self.assertEqual(self.start(proof)["status"], "worker_unconfirmed")
        self.assertEqual(self.start(proof)["status"], "worker_unconfirmed")
        self.assertEqual(len(self.launches), 1)
        self.assertEqual(len(self.claims), 1)

    def test_attempt_drift_during_worker_readback_cannot_be_confirmed(self):
        proof = self.authorize()
        self.change_attempt_on_readback = True
        self.assertEqual(self.start(proof)["status"], "worker_unconfirmed")
        self.assertFalse((self.state / "worker-confirmed.json").exists())
        self.assertEqual(len(self.launches), 1)


if __name__ == "__main__":
    unittest.main()
