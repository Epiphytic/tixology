import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

LISTENER = Path(__file__).resolve().parents[1] / "integrations/native-pool/project-routing-listener.py"


sys.path.insert(0, str(LISTENER.parent))


class RoutingTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        root = Path(self.scratch.name)
        project = SimpleNamespace(
            POOL="/task/native-build-pool/", TIX="tix",
            plugin_sources=lambda: {"source"}, task=lambda ticket: json.loads(self.route.read_text()) if self.route.exists() else None,
        )
        spec = importlib.util.spec_from_file_location("routing_listener", LISTENER)
        self.router = r = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"project_routing": project}):
            spec.loader.exec_module(r)
        r.ROOT = root / "review"
        r.DATA = r.ROOT / "project-routing"
        for directory in ("active", "generations"):
            (r.DATA / directory).mkdir(parents=True)
        r.write(r.ROOT / "project-routes.json", {})
        slot = root / "slot-3"
        claim = slot / "loop/claim-fixture"
        claim.mkdir(parents=True)
        self.ticket = "sample-build"
        self.path = "/task/integrations/sample-build/"
        self.owner = "a" * 64
        self.generation = "b" * 64
        self.claim = "c" * 64
        self.operation = "d" * 64
        self.issuer = "e" * 64
        binding = dict(ticket=self.ticket, project="tixology", claim=self.claim,
                       generation=self.generation, signer=self.owner)
        r.write(claim / "binding.json", binding)
        r.write(claim / "native-review-protocol.json",
                dict(binding, path=self.path, mode="structured", source="source",
                     protocol="detached-review-v1"))
        self.binding_path = claim / "binding.json"
        r.write(slot / "active.json", {"ticket": self.ticket})
        r.write(slot / "guardian-identity-selection.json", {"identity": "identity-cli82.json"})
        r.write(slot / "identity-cli82.json", {"public_key": self.owner})
        r.write(slot / "plugin-runtime.json", {"source": "source"})
        self.sidecar = claim / "native-review-protocol.json"
        self.slot = slot
        self.state = dict(id=self.ticket, path=self.path, status="claimed",
                          claimant=self.owner, generation=self.generation)
        self.node = dict(id=self.ticket, path=self.path, tree="task")
        self.current = dict(protocol="detached-review-v1", supported=True,
                            task_id=self.ticket, owner=self.owner, claim_id=self.claim,
                            generation=self.generation, state="awaiting_review",
                            handoff_operation_id=self.operation, artifact_head="f" * 40,
                            revision=1, next_owner=None)
        self.receipt = {key: value for key, value in self.current.items()
                        if key not in {"protocol", "supported", "handoff_operation_id"}}
        self.receipt.update(operation_id=self.operation, released=True)
        self.turn = dict(kind="turn_update", task_id=self.ticket, owner=self.owner,
                         claim_id=self.claim, state="in_progress", comment="Tests passed.")
        self.graph = {"@graph": [{"@id": "urn:tixology:project:tixology"},
                                 {"@id": "urn:tixology:node:tixology:" + self.ticket,
                                  "urn:tixology:vocab:path": [self.path]}]}
        self.grants = {}
        self.calls = []
        self.lose_response = False
        self.fail_before_grant = False
        self.revoked = []
        self.readbacks = []
        self.detached_readbacks = []
        self.route = r.DATA / "active" / (self.ticket + ".json")
        r.signed = self.signed
        r.claimant_receipt = self.claimant_receipt
        r.ensure_identity = lambda directory, *_: (
            directory / "identity.json", ("1" if directory.name == "reviewer" else "2") * 64)
        r.ensure_keeper = lambda *_: None
        r.command = self.readback

    def signed(self, *args, payload=None):
        if args == ("status", self.ticket):
            return self.state
        if args == ("read", self.ticket):
            return self.node
        if args == ("request", "GET", "/tasks/detached-review/queue"):
            reviews = ([dict(self.current, path=self.path)]
                       if self.state["status"] != "claimed" else [])
            return {"reviews": reviews, "next": None}
        if args == ("request", "GET", f"/tasks/{self.ticket}/detached-review"):
            return self.current
        if args == ("comments", self.ticket, "--after", "0"):
            return {"updates": [self.turn]}
        if args == ("export", "jsonld", "-"):
            return self.graph
        if args in (("delegate", "-"), ("request", "POST", "/grants?replay=exact", "--json", "-")):
            if payload["id"] in self.grants and args == ("delegate", "-"):
                raise RuntimeError("grant ID already exists")
            self.calls.append(payload["id"])
            if self.fail_before_grant:
                self.fail_before_grant = False
                raise RuntimeError("connection lost before commit")
            grant = dict(payload, issuer=self.issuer)
            self.assertEqual(self.grants.setdefault(payload["id"], grant), grant)
            if self.lose_response:
                self.lose_response = False
                raise RuntimeError("response lost after commit")
            return grant
        if args[:2] == ("request", "POST") and args[2].endswith("/revoke"):
            grant_id = args[2].split("/")[2]
            self.revoked.append(grant_id)
            return {"id": grant_id, "revoked_at": 123}
        self.fail(f"Unexpected signed call: {args}")

    def claimant_receipt(self, slot, owner, route):
        self.assertEqual((slot, owner, route), (self.slot, self.owner,
                         f"/tasks/{self.ticket}/detached-review/receipts/{self.operation}"))
        return self.receipt

    def readback(self, args, *, cwd):
        if args[-3:] == ["request", "GET", f"/tasks/{self.ticket}/detached-review"]:
            self.detached_readbacks.append(cwd.name)
            return json.dumps(self.current)
        self.assertEqual(args[-2:], ["read", self.ticket])
        self.readbacks.append(cwd.name)
        return json.dumps(self.node)

    def release(self, state="awaiting_review"):
        self.state = dict(id=self.ticket, path=self.path, status=state)
        self.current["state"] = state

    def scan(self):
        self.router.scan(self.issuer, "existing-parent")

    def test_release_between_scans_with_ordinary_progress(self):
        self.scan()
        self.assertEqual(self.grants, {})
        self.release()
        self.binding_path.unlink()
        self.router.write(self.slot / "active.json", {"ticket": "next-task"})
        self.scan()
        self.assertTrue(self.route.exists())
        self.assertEqual(self.readbacks, ["reviewer", "operations"])
        self.assertEqual(self.detached_readbacks, ["reviewer", "operations"])
        self.assertEqual(len(self.grants), 2)
        self.scan()
        self.assertEqual(len(self.calls), 2)
        self.assertEqual({tuple(g["actions"]) for g in self.grants.values()},
                         {("read", "approve"), ("read", "write")})
        self.assertTrue(all(g["parent_id"] == "existing-parent" and g["branch"] == self.path
                            and not g["delegable"] for g in self.grants.values()))


    def test_backfill_original_release_for_registered_route_after_binding_retirement(self):
        self.test_existing_live_generation_marker_still_routes()
        prior = self.route.read_bytes()
        self.release()
        self.binding_path.unlink()
        self.scan()
        record = self.router.DATA / "generations" / self.generation / "detached-submission.json"
        self.assertEqual(self.router.read(record)["receipt"], self.receipt)
        self.assertEqual(self.router.read(record)["scope"], self.router.read(self.sidecar))
        self.assertEqual(self.route.read_bytes(), prior)
        self.assertEqual(len(self.calls), 2)
        self.router.claimant_receipt = lambda *_: self.fail("verified receipt should be retained")
        self.scan()

    def test_replay_after_committed_grant_response_is_lost(self):
        self.release()
        self.lose_response = True
        self.scan()
        self.assertFalse(self.route.exists())
        self.assertEqual(len(self.grants), 1)
        # A separate listener scan resumes from disk, including the expected grant.
        self.scan()
        self.assertTrue(self.route.exists())
        self.assertEqual(self.calls[0], self.calls[1])
        self.assertEqual(len(self.grants), 2)
        self.assertEqual(self.readbacks, ["reviewer", "operations"])
        self.assertEqual(self.detached_readbacks, ["reviewer", "operations"])

    def test_live_claim_recovers_committed_grant_after_response_loss(self):
        self.turn["comment"] += "\nClaim generation: " + self.generation
        self.lose_response = True
        self.scan()
        self.assertFalse(self.route.exists())
        self.assertEqual(len(self.grants), 1)

        self.scan()
        self.assertTrue(self.route.exists())
        self.assertEqual(self.calls[0], self.calls[1])
        self.assertEqual(len(self.grants), 2)
        self.assertEqual(self.readbacks, ["reviewer", "operations"])
        self.assertEqual(self.detached_readbacks, [])

    def test_retained_grant_replay_and_conflicting_request(self):
        admission = {"approval_sha256": "a" * 64}
        scope = dict(ticket=self.ticket, path=self.path, claim=self.claim, generation=self.generation)

        def provision(record):
            self.router.provision(scope, scope, self.owner, self.issuer, "existing-parent",
                                  authorized=lambda: True, admission=record)

        with patch.object(self.router.retained_admission, "verify_signed") as readback:
            self.lose_response = True
            with self.assertRaisesRegex(RuntimeError, "response lost"):
                provision(admission)
            self.assertFalse(self.route.exists())
            self.assertEqual(len(self.grants), 1)
            provision(admission)
            provision(admission)
            self.assertEqual(len(self.grants), 2)
            self.assertEqual(self.calls[0], self.calls[1])
            self.assertEqual(readback.call_count, 4)
            self.assertEqual(self.router.read(self.route)["admission"], admission["approval_sha256"])
            with self.assertRaisesRegex(RuntimeError, "differs"):
                provision({"approval_sha256": "b" * 64})
            self.assertEqual(len(self.calls), 3)

    def test_retained_withdrawal_retires_both_leaf_grants(self):
        scope = dict(ticket=self.ticket, path=self.path, claim=self.claim, generation=self.generation)
        admission = dict(approval_sha256="a" * 64, source="source")
        self.router.provision(scope, scope, self.owner, self.issuer, "existing-parent",
                              authorized=lambda: True)
        directory = self.router.DATA / "generations" / self.generation
        route = self.router.read(self.route)
        route["admission"] = admission["approval_sha256"]
        self.router.write(self.route, route)
        self.router.write(directory / "route.json", route)
        with (patch.object(self.router.retained_admission, "active_record", return_value=admission),
              patch.object(self.router.retained_admission, "verify_signed",
                           side_effect=self.router.retained_admission.AdmissionError("withdrawn"))):
            self.router.retire(directory)
            self.router.retire(directory)

        self.assertTrue((directory / "retired").exists())
        self.assertFalse(self.route.exists())
        self.assertEqual(sorted(self.revoked), sorted(self.grants))

    def test_retry_after_disconnect_before_grant_commit(self):
        self.release()
        self.fail_before_grant = True
        self.scan()
        self.assertFalse(self.route.exists())
        self.assertEqual(self.grants, {})
        self.scan()
        self.assertTrue(self.route.exists())
        self.assertEqual(self.calls[0], self.calls[1])
        self.assertEqual(len(self.grants), 2)

    def test_retire_after_disconnect_before_grant_commit(self):
        self.release()
        self.fail_before_grant = True
        self.scan()
        self.release("open")
        revoke = self.signed

        def signed(*args, payload=None):
            if args[:2] == ("request", "POST") and args[2].endswith("/revoke"):
                raise self.router.GrantNotFound()
            return revoke(*args, payload=payload)

        self.router.signed = signed
        self.scan()
        directory = self.router.DATA / "generations" / self.generation
        self.assertTrue((directory / "retired").exists())
        self.assertTrue((directory / "reviewer" / "stop-keeper").exists())
        self.assertFalse(self.route.exists())

    def test_wrong_operations_readback_keeps_route_unpublished(self):
        self.release()
        def stale_operations_readback(args, *, cwd):
            if cwd.name == "operations" and args[-3:-1] == ["request", "GET"]:
                return json.dumps(dict(self.current, artifact_head="0" * 40))
            return self.readback(args, cwd=cwd)
        self.router.command = stale_operations_readback
        self.scan()
        self.assertFalse(self.route.exists())
        self.assertEqual(len(self.grants), 2)
        self.router.command = self.readback
        self.scan()
        self.assertTrue(self.route.exists())
        self.assertEqual(len(self.calls), 2)

    def test_stale_or_foreign_checkpoint_cannot_enroll(self):
        self.release()
        for field, value in (("generation", "0" * 64), ("claim_id", "0" * 64),
                             ("owner", "0" * 64), ("task_id", "foreign"),
                             ("protocol", "legacy"), ("supported", False)):
            with self.subTest(field=field):
                original = self.current[field]
                self.current[field] = value
                self.scan()
                self.current[field] = original
        self.assertEqual(self.grants, {})

    def test_mismatched_or_missing_receipt_cannot_enroll(self):
        self.release()
        original = self.receipt
        for value in (None, dict(original, artifact_head="0" * 40),
                      dict(original, revision=2), dict(original, generation="0" * 64),
                      dict(original, operation_id="0" * 64), dict(original, released=False),
                      dict(original, state="accepted")):
            self.receipt = value
            self.scan()
        self.assertEqual(self.grants, {})

    def test_wrong_scope_or_protected_ancestor_cannot_enroll(self):
        self.release()
        original = self.router.read(self.sidecar)
        for changes in ({"path": "/task/other/sample-build/"},
                        {"project": "foreign"}, {"source": "unreviewed"},
                        {"protocol": None}):
            self.router.write(self.sidecar, dict(original, **changes))
            self.scan()
        self.router.write(self.sidecar, original)
        self.graph["@graph"].append({"@id": "urn:tixology:node:tixology:child",
                                     "urn:tixology:vocab:path": [self.path + "child/"]})
        self.scan()
        self.assertEqual(self.grants, {})

    def test_terminal_states_and_reassigned_claim_cannot_enroll(self):
        for state in ("held", "accepted", "completed", "changes_requested", "open"):
            self.release(state)
            self.scan()
        self.state.update(status="claimed", claimant="0" * 64, generation="0" * 64)
        self.scan()
        self.assertEqual(self.grants, {})

    def test_reassignment_during_receipt_read_stops_provisioning(self):
        self.release()
        def reassign(*args):
            self.state.update(status="claimed", claimant="0" * 64, generation="0" * 64)
            return self.claimant_receipt(*args)
        self.router.claimant_receipt = reassign
        self.scan()
        self.assertEqual(self.grants, {})

    def test_existing_route_and_decision_are_preserved(self):
        self.release()
        self.scan()
        prior = self.route.read_bytes()
        self.release("accepted")
        self.scan()
        self.assertEqual(self.route.read_bytes(), prior)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.revoked, [])

    def test_existing_live_generation_marker_still_routes(self):
        self.turn["comment"] += "\nClaim generation: " + self.generation
        self.scan()
        self.assertTrue(self.route.exists())
        self.assertEqual(len(self.grants), 2)


if __name__ == "__main__":
    unittest.main()
