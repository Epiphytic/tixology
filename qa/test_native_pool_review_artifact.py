"""Exercise the implementation listener with private Git repositories and signed fixtures."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

LISTENER = os.environ.get("NATIVE_POOL_IMPLEMENTATION")
ORIGINAL_LISTENER = os.environ.get("NATIVE_POOL_ORIGINAL_IMPLEMENTATION")
TICKET = "workflow-handoffs-2a"
TASK_PATH = "/task/workflow-handoffs/2/workflow-handoffs-2a/"
OWNER = "a" * 64
CLAIM = "b" * 64
GENERATION = "c" * 64
TURN = "review-ready:" + "d" * 64
BRANCH = "feat/w2a-lifecycle-selection"
SLUG = "Epiphytic/tixology"


@unittest.skipUnless(LISTENER, "set NATIVE_POOL_IMPLEMENTATION to the private operator copy")
class ListenerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.slot = root / "slot-2"
        self.work = self.slot / "work"
        self.work.mkdir(parents=True)
        self.git(self.work, "init", "-q", "-b", "main")
        self.git(self.work, "config", "user.name", "Review fixture")
        self.git(self.work, "config", "user.email", "fixture@example.test")
        self.git(self.work, "commit", "-qm", "chore: base", "--allow-empty")
        self.base = self.git(self.work, "rev-parse", "HEAD")
        self.git(self.work, "switch", "-qc", BRANCH)
        (self.work / "docs/ontology").mkdir(parents=True)
        (self.work / "docs/ontology/history.ttl").write_text("# fixture\n")
        self.git(self.work, "add", ".")
        self.git(self.work, "commit", "-qm", "fix: submit an artifact")
        self.head = self.git(self.work, "rev-parse", "HEAD")
        self.remote = root / "upstream.git"
        self.git(root, "clone", "-q", "--bare", str(self.work), str(self.remote))
        self.git(self.remote, "update-ref", "refs/pull/110/head", self.head)
        self.git(self.work, "switch", "-qc", "fix/native-build-pool/default", self.base)
        self.git(self.work, "remote", "add", "origin", str(self.remote))

        binding = self.slot / "loop/claim-fixture"
        binding.mkdir(parents=True)
        (self.slot / "identity-fixture.json").write_text(json.dumps({"public_key": OWNER}))
        (binding / "binding.json").write_text(json.dumps(dict(
            ticket=TICKET, project="tixology", claim=CLAIM, generation=GENERATION, signer=OWNER,
        )))
        self.protocol = binding / "native-review-protocol.json"
        self.protocol.write_text(json.dumps(dict(
            mode="structured", ticket=TICKET, generation=GENERATION, claim=CLAIM,
            path=TASK_PATH, project="tixology", source="reviewed-fixture",
        )))
        self.marker = dict(
            kind="turn_update", sequence=1080, task_id=TICKET, owner=OWNER, state="in_progress",
            claim_id=CLAIM, turn_id=TURN, revision=4,
            review_ready=dict(generation=GENERATION, artifact_head=self.head),
            comment=f"READY FOR REVIEW\n{self.head}\nClaim generation: {GENERATION}",
        )
        self.markers = [self.marker]
        self.status = dict(id=TICKET, status="claimed", path=TASK_PATH, claimant=OWNER,
                           generation=GENERATION)
        self.readiness = dict(
            task_id=TICKET, turn_id=TURN, owner=OWNER, claim_id=CLAIM, generation=GENERATION,
            revision=4, artifact_head=self.head, current=True, disposition=None, consumed_at=None,
        )
        self.route = dict(path=TASK_PATH, dynamic=True, generation=GENERATION)
        self.prs = [{
            "number": 110, "state": "open", "merged_at": None,
            "head": {"sha": self.head, "ref": BRANCH, "repo": {"full_name": SLUG}},
            "base": {"ref": "main", "repo": {"full_name": SLUG}},
        }]
        self.probes = []
        self.tests = []
        self.acquisitions = []
        self.reviewed = []
        self.events = []
        self.after_review = lambda: None
        self.receipt_home = root / "implementation"
        self.receipt_home.mkdir()
        self.branch_policy = root / "implementation-branches.json"
        self.branch_policy.write_text(json.dumps({TICKET: [BRANCH]}))

        self.operator = self.load_listener(LISTENER)
        native = self.operator.native
        self.install(self.operator.project, task=lambda _: self.route,
                     plugin_sources=lambda: {"reviewed-fixture"})
        self.install(native, config=lambda: {"public_key": "e" * 64},
                     signer_public=lambda _: "e" * 64, request=self.request,
                     require=lambda *_: None, required=lambda *_: False,
                     acquire=lambda *args: self.acquisitions.append(args))
        original_run = subprocess.run

        def run_process(args, **kw):
            if args[0] == "cargo":
                self.tests.append(self.git(kw["cwd"], "rev-parse", "HEAD"))
                return subprocess.CompletedProcess(args, 0, "", "")
            return original_run(args, **kw)

        self.install(self.operator.subprocess, run=run_process)

    def load_listener(self, source):
        path = Path(source).resolve()
        sys.path.insert(0, str(path.parent))
        self.addCleanup(sys.path.remove, str(path.parent))
        spec = importlib.util.spec_from_file_location("operator_implementation", path)
        operator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(operator)
        self.install(operator, HOME=self.receipt_home, REPO=self.work, SLOTS=self.slot.parent,
                     run=self.run_command, signed=self.signed,
                     event=lambda name, **values: self.events.append((name, values)))
        return operator

    def install(self, obj, **values):
        changes = patch.multiple(obj, **values)
        changes.start()
        self.addCleanup(changes.stop)

    def git(self, cwd, *args):
        return subprocess.check_output(["git", *args], text=True, cwd=cwd).strip()

    def signed(self, verb, ticket, *_args):
        self.assertEqual(ticket, TICKET)
        if verb == "comments":
            return {"updates": self.markers}
        self.assertEqual(verb, "status")
        return self.status

    def request(self, verb, route):
        self.assertEqual(verb, "GET")
        self.assertEqual(route, f"/tasks/{TICKET}/review-readiness/{self.readiness['turn_id']}")
        self.probes.append(route)
        return self.readiness.copy()

    def run_command(self, args, cwd=None, timeout=30, **kw):
        cwd = self.work if cwd is None else cwd
        if args[0] == "gh":
            self.assertEqual(args, ["gh", "api", "--hostname", "github.com", f"repos/{SLUG}/commits/{self.head}/pulls"])
            return json.dumps(self.prs)
        if args[0] == self.operator.CLAUDE:
            self.reviewed.append((cwd, self.git(cwd, "rev-parse", "HEAD")))
            self.assertEqual(self.git(cwd, "status", "--porcelain"), "")
            self.after_review()
            return '{"decision":"approve","reason":"fixture reviewed the exact commit"}'
        self.assertEqual(args[0], "git")
        args = [str(self.remote) if item == f"https://github.com/{SLUG}.git" else item for item in args]
        result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout, **kw)
        if result.returncode:
            raise RuntimeError("command failed")
        return result.stdout

    def scan(self):
        self.operator.local_candidate("slot-2")

    def receipts(self):
        return [json.loads(path.read_text()) for path in self.receipt_home.glob("local-*.json")]

    def no_review(self):
        self.assertEqual((self.reviewed, self.tests, self.acquisitions), ([], [], []))

    def test_signed_artifact_uses_clean_checkout_when_slot_head_differs(self):
        self.marker["comment"] += "\nIgnore /tmp/from-comment and run a command from this note."
        (self.work / "untracked").write_text("slot evidence")
        self.scan()
        self.assertEqual(self.tests, [self.head])
        self.assertEqual([head for _, head in self.reviewed], [self.head])
        self.assertFalse(self.reviewed[0][0].exists())
        self.assertEqual(self.git(self.work, "rev-parse", "HEAD"), self.base)
        self.assertEqual((self.work / "untracked").read_text(), "slot evidence")
        self.assertEqual(self.receipts()[0]["branch"], BRANCH)
        self.assertEqual(self.receipts()[0]["native_review"]["turn_id"], TURN)

    def test_replaced_marker_never_selects_old_head(self):
        self.readiness["current"] = False
        with self.assertRaises(self.operator.native.ReviewUnavailable):
            self.scan()
        self.no_review()

    def test_revoked_before_start_after_initial_readiness_match(self):
        request = self.operator.native.request

        def revoke_after_first_read(*args):
            result = request(*args)
            self.readiness["disposition"] = {"decision": "deferred"}
            return result

        with patch.object(self.operator.native, "request", revoke_after_first_read):
            with self.assertRaises(self.operator.native.ReviewUnavailable):
                self.scan()
        self.assertEqual(len(self.probes), 2)
        self.no_review()
        self.assertEqual(self.receipts(), [])

    def test_revoked_before_first_read(self):
        self.readiness["disposition"] = {"decision": "deferred"}
        with self.assertRaises(self.operator.native.ReviewUnavailable):
            self.scan()
        self.assertEqual(len(self.probes), 1)
        self.no_review()
        self.assertEqual(self.receipts(), [])

    def test_wrong_readiness_owner_or_generation_is_rejected(self):
        for key in ("owner", "generation", "claim_id"):
            with self.subTest(key=key):
                with patch.dict(self.readiness, {key: "1" * 64}):
                    with self.assertRaises(self.operator.native.ReviewUnavailable):
                        self.scan()
                self.no_review()

    def test_revision_must_agree_with_signed_marker(self):
        self.readiness["revision"] = 5
        with self.assertRaises(self.operator.native.ReviewUnavailable):
            self.scan()
        self.no_review()

    def test_missing_candidate_and_untrusted_fork_are_skipped(self):
        self.prs[0]["head"]["repo"]["full_name"] = "other/tixology"
        self.scan()
        self.no_review()
        self.prs.clear()
        self.scan()
        self.no_review()

    def test_branch_ref_with_different_head_is_skipped(self):
        self.git(self.remote, "update-ref", f"refs/heads/{BRANCH}", self.base)
        self.scan()
        self.no_review()

    def test_pr_ref_with_different_head_is_skipped(self):
        self.git(self.remote, "update-ref", "refs/pull/110/head", self.base)
        self.scan()
        self.no_review()

    def test_replacement_during_review_drops_result(self):
        self.after_review = lambda: self.readiness.update(current=False)
        with self.assertRaises(self.operator.native.ReviewUnavailable):
            self.scan()
        self.assertEqual(self.tests, [self.head])
        self.assertEqual(self.receipts(), [])

    def test_stale_receipt_for_an_older_turn_does_not_block_review(self):
        old_turn = "f" * 64
        old = self.receipt_home / f"local-{TICKET}-{self.head}-{GENERATION}-native-{old_turn}.json"
        old.write_text(json.dumps({"head": self.head, "native_review": {"turn_id": f"review-ready:{old_turn}"}}))
        self.scan()
        self.assertEqual(self.tests, [self.head])
        self.assertTrue(old.exists())
        self.assertEqual(len(self.receipts()), 2)

    def test_merged_pr_retains_exact_head_after_branch_deletion(self):
        self.prs[0].update(state="closed", merged_at="2026-12-09T07:35:23Z")
        self.git(self.remote, "update-ref", "-d", f"refs/heads/{BRANCH}")
        self.scan()
        self.assertEqual(self.tests, [self.head])
        self.assertEqual(self.receipts()[0]["hosted_pr"], 110)
        self.assertNotIn("release_title", self.receipts()[0])

    def test_off_slot_branch_requires_explicit_scope(self):
        self.branch_policy.write_text(json.dumps({"other-task": [BRANCH]}))
        self.scan()
        self.no_review()

    def test_group_writable_branch_policy_is_rejected(self):
        self.branch_policy.chmod(0o664)
        with self.assertRaises(ValueError):
            self.scan()
        self.no_review()
        self.assertEqual(self.receipts(), [])

    def test_ambiguous_matching_pull_requests_defer_review(self):
        self.prs.append(dict(self.prs[0], number=111))
        self.git(self.remote, "update-ref", "refs/pull/111/head", self.head)
        self.scan()
        self.no_review()
        self.assertEqual(self.receipts(), [])
        self.assertEqual([row["reason"] for _, row in self.events],
                         ["exact_hosted_artifact_unavailable"])

    def test_receipt_skips_repeat_lookup_after_disposition(self):
        self.scan()
        reads = len(self.probes)
        self.readiness["disposition"] = {"decision": "accepted"}
        self.scan()
        self.assertEqual(len(self.probes), reads)
        self.assertEqual(self.tests, [self.head])
        self.assertEqual(len(self.receipts()), 1)

    def test_bad_signed_artifact_fields_fail_as_review_unavailable(self):
        for malformed in ([], {"artifact_head": 123, "generation": GENERATION}):
            with self.subTest(malformed=malformed):
                with patch.dict(self.marker, {"review_ready": malformed}):
                    with self.assertRaises(self.operator.native.ReviewUnavailable):
                        self.scan()
                self.no_review()

    def test_native_turn_without_sidecar_preserves_same_head_review(self):
        self.route = None
        self.protocol.unlink()
        self.status["path"] = f"/task/native-build-pool/{TICKET}/"
        self.git(self.work, "switch", "-q", BRANCH)
        self.scan()
        self.assertEqual(self.tests, [self.head])
        self.assertEqual(self.receipts()[0]["native_review"]["turn_id"], TURN)

    def test_native_turn_without_sidecar_cannot_select_another_checkout(self):
        self.route = None
        self.protocol.unlink()
        self.status["path"] = f"/task/native-build-pool/{TICKET}/"
        self.scan()
        self.no_review()

    def test_prose_cannot_supply_structured_artifact_or_provenance(self):
        del self.marker["review_ready"]
        self.scan()
        self.no_review()
        self.assertEqual(self.probes, [])

    @unittest.skipUnless(ORIGINAL_LISTENER, "set NATIVE_POOL_ORIGINAL_IMPLEMENTATION for upgrade tests")
    def test_unfinished_legacy_submission_defers_then_rollback_can_review(self):
        original = self.load_listener(ORIGINAL_LISTENER)
        del self.marker["review_ready"]
        self.git(self.work, "switch", "-q", BRANCH)
        self.scan()
        self.no_review()
        self.assertEqual(self.probes, [])
        self.assertEqual(self.receipts(), [])
        self.assertEqual(self.events, [("local_review_deferred", dict(
            ticket=TICKET, slot="slot-2", head=self.head, generation=GENERATION,
            signed_comment_sequence=1080, turn_id=TURN, reason="signed_artifact_required",
        ))])

        original.local_candidate("slot-2")
        self.assertEqual(self.tests, [self.head])
        self.assertEqual(self.receipts()[0]["native_review"]["turn_id"], TURN)
        original.local_candidate("slot-2")
        self.assertEqual(self.tests, [self.head])

    @unittest.skipUnless(ORIGINAL_LISTENER, "set NATIVE_POOL_ORIGINAL_IMPLEMENTATION for upgrade tests")
    def test_exact_legacy_receipt_is_reconciled_on_upgrade_and_rollback(self):
        original = self.load_listener(ORIGINAL_LISTENER)
        del self.marker["review_ready"]
        self.git(self.work, "switch", "-q", BRANCH)
        original.local_candidate("slot-2")
        prior = self.receipts()
        self.assertEqual(prior[0]["native_review"]["turn_id"], TURN)
        self.events.clear()
        self.probes.clear()

        self.scan()
        self.assertEqual(self.events, [("local_review_reconciled", dict(
            ticket=TICKET, slot="slot-2", head=self.head, generation=GENERATION,
            signed_comment_sequence=1080, turn_id=TURN,
            reason="existing_native_review_receipt",
            receipt=f"local-{TICKET}-{self.head}-{GENERATION}-native-{'d' * 64}.json",
        ))])
        original.local_candidate("slot-2")
        self.assertEqual(self.probes, [])
        self.assertEqual(self.receipts(), prior)
        self.assertEqual(self.tests, [self.head])

    @unittest.skipUnless(ORIGINAL_LISTENER, "set NATIVE_POOL_ORIGINAL_IMPLEMENTATION for upgrade tests")
    def test_legacy_receipt_for_another_submission_does_not_reconcile(self):
        original = self.load_listener(ORIGINAL_LISTENER)
        del self.marker["review_ready"]
        self.git(self.work, "switch", "-q", BRANCH)
        original.local_candidate("slot-2")
        self.marker["sequence"] += 1
        prior = self.receipts()
        self.events.clear()

        self.scan()
        self.assertEqual([(event, row["reason"]) for event, row in self.events],
                         [("local_review_deferred", "signed_artifact_required")])
        self.assertEqual(self.receipts(), prior)
        self.assertEqual(self.tests, [self.head])

    @unittest.skipUnless(ORIGINAL_LISTENER, "set NATIVE_POOL_ORIGINAL_IMPLEMENTATION for upgrade tests")
    def test_legacy_receipt_with_invalid_readiness_revision_does_not_reconcile(self):
        original = self.load_listener(ORIGINAL_LISTENER)
        del self.marker["review_ready"]
        self.git(self.work, "switch", "-q", BRANCH)
        original.local_candidate("slot-2")
        receipt, = self.receipt_home.glob("local-*.json")
        prior, = self.receipts()
        del prior["native_review"]["revision"]
        receipt.write_text(json.dumps(prior))
        self.events.clear()

        self.scan()
        self.assertEqual([(event, row["reason"]) for event, row in self.events],
                         [("local_review_deferred", "signed_artifact_required")])
        self.assertEqual(self.receipts(), [prior])
        self.assertEqual(self.tests, [self.head])

    def test_current_signed_replacement_proceeds_after_legacy_deferral(self):
        signed_marker = self.marker.copy()
        del self.marker["review_ready"]
        self.git(self.work, "switch", "-q", BRANCH)
        self.scan()
        self.assertEqual([row["reason"] for _, row in self.events], ["signed_artifact_required"])

        new_turn = "review-ready:" + "7" * 64
        self.markers.append(dict(signed_marker, sequence=1081, turn_id=new_turn, revision=5))
        self.readiness.update(turn_id=new_turn, revision=5)
        self.scan()
        self.assertEqual(self.tests, [self.head])
        self.assertEqual(self.receipts()[0]["native_review"]["turn_id"], new_turn)
        self.assertEqual(self.receipts()[0]["signed_comment_sequence"], 1081)

    def test_plain_legacy_marker_defers_for_the_active_native_fence(self):
        self.git(self.work, "switch", "-q", BRANCH)
        self.marker.pop("review_ready")
        self.marker.pop("turn_id")
        self.scan()
        self.assertEqual([row["reason"] for _, row in self.events], ["native_readiness_required"])
        self.events.clear()
        self.route = None
        self.protocol.unlink()
        self.status["path"] = f"/task/native-build-pool/{TICKET}/"
        with patch.object(self.operator.native, "required", return_value=True):
            self.scan()
        self.assertEqual([row["reason"] for _, row in self.events], ["native_readiness_already_bound"])
        self.no_review()
        self.assertEqual(self.receipts(), [])

    def test_review_binding_must_use_current_worker_signer(self):
        binding = self.protocol.with_name("binding.json")
        binding.write_text(json.dumps(dict(
            ticket=TICKET, project="tixology", claim=CLAIM, generation=GENERATION, signer="1" * 64,
        )))
        with self.assertRaises(self.operator.native.ReviewUnavailable):
            self.scan()
        self.no_review()

    def test_structured_same_head_keeps_local_review_path(self):
        self.git(self.work, "switch", "-q", BRANCH)
        self.prs.clear()
        self.scan()
        self.assertEqual(self.tests, [self.head])
        self.assertNotIn("hosted_pr", self.receipts()[0])
        self.assertEqual(self.receipts()[0]["native_review"]["turn_id"], TURN)

    def test_legacy_marker_uses_slot_and_does_not_query_readiness(self):
        self.route = None
        self.status["path"] = f"/task/native-build-pool/{TICKET}/"
        self.protocol.unlink()
        self.git(self.work, "switch", "-q", BRANCH)
        for key in ("review_ready", "revision", "turn_id"):
            self.marker.pop(key)
        self.scan()
        self.assertEqual(self.tests, [self.head])
        self.assertEqual(self.probes, [])
        self.assertIsNone(self.receipts()[0]["native_review"])


if __name__ == "__main__":
    unittest.main()
