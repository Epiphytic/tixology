"""Exercise the operator rollover against isolated Git and scoped CLI fixtures."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

RUNTIME = Path(os.environ["TIXOLOGY_POOL_TEST_RUNTIME"])
PATCH = Path(__file__).resolve().parents[1] / "integrations/native-pool/rollover-receipt.patch"
EXPIRY_PATCH = PATCH.with_name("expired-reassignment.patch")
GENERIC_PATCH = PATCH.with_name("rollover-receipt-generic.patch")
ISOLATED_PATCH = PATCH.with_name("rollover-isolated-release.patch")
OWNER = "a" * 64
GENERATION = "b" * 64
CLAIM = "c" * 64
OPERATION = "d" * 64
PREDECESSOR = {"ticket": "old", "signer": OWNER, "generation": GENERATION, "claim": CLAIM}
ROUTE = "/tasks/old/detached-review"
DISCOVERY = f"{ROUTE}/receipts/by-claim?claim={CLAIM}&generation={GENERATION}"
DIRECT = f"{ROUTE}/receipts/{OPERATION}"


class Rollover(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for name in ("rollover.py", "detached_release.py", "recovery-common.py", "guardian.py"):
            shutil.copyfile(RUNTIME / name, self.root / name)
        for module in ("builder_roster.py", "provider_capacity.py", "detached_reassignment.py"):
            source = RUNTIME / module
            if source.is_file():
                shutil.copyfile(source, self.root / module)
        expiry = self.root / "expired_reassignment.py"
        if (RUNTIME / expiry.name).is_file():
            shutil.copyfile(RUNTIME / expiry.name, expiry)
        else:
            shutil.copyfile(EXPIRY_PATCH.with_name(expiry.name), expiry)
            self.patch(patch=EXPIRY_PATCH)
        if os.environ.get("TIXOLOGY_POOL_TEST_BASELINE") != "1":
            self.patch()
        self.slot = self.root / "slot-3"
        self.work = self.slot / "work"
        self.slot.mkdir(mode=0o700)
        self.work.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "user.name", "Rollover Fixture")
        self.git("config", "user.email", "fixture@example.test")
        (self.work / "tracked").write_text("reviewed\n")
        self.git("add", "tracked")
        self.git("commit", "-qm", "reviewed")
        self.main = self.git("rev-parse", "HEAD")
        self.git("remote", "add", "origin", str(self.work))
        self.git("switch", "-q", "--detach", "main")
        self.git("commit", "-qm", "candidate", "--allow-empty")
        self.head = self.git("rev-parse", "HEAD")
        self.active = self.slot / "active.json"
        self.save(self.active, PREDECESSOR)
        self.binding = self.slot / "loop" / "claim-next" / "binding.json"
        self.binding.parent.mkdir(parents=True)
        self.successor = {"ticket": "next", "signer": OWNER, "claim": "e" * 64,
                          "generation": "f" * 64}
        self.save_binding(self.binding, self.successor)
        self.current = {"status": "open", "id": "old"}
        self.other_status = {}
        self.save(self.root / "status.json", self.current)
        self.old_binding = self.slot / "loop" / "claim-previous" / "binding.json"
        self.save(self.slot / "plugin-runtime.json", {"source": "reviewed"})
        self.save(self.slot / "detached-review-runtime.json",
                  {"reviewed_deployed_source": "reviewed"})
        self.receipt = {
            "task_id": "old", "owner": OWNER, "generation": GENERATION, "claim_id": CLAIM,
            "operation_id": OPERATION, "handoff_operation_id": OPERATION,
            "state": "awaiting_review", "released": True, "revision": 7,
            "artifact_head": self.head, "next_owner": None,
        }
        self.latest = {"protocol": "detached-review-v1", "owner": "0" * 64,
                       "claim_id": "1" * 64, "generation": "2" * 64}
        self.cli = self.root / "tix-fixture"
        self.cli.write_text(f"""#!{sys.executable}
import json
from pathlib import Path
import sys
root = Path(__file__).parent
with (root / 'requests').open('a') as seen:
    seen.write(json.dumps(sys.argv[1:]) + '\\n')
responses = json.loads((root / 'responses.json').read_text())
if sys.argv[1] == 'status':
    status = json.loads((root / "status.json").read_text())
    others = root / "other-status.json"
    print(json.dumps(json.loads(others.read_text())[sys.argv[2]]
                     if sys.argv[2] != status['id'] and others.exists() else status))
elif sys.argv[1:] == ['pubkey']:
    print({OWNER!r})
elif sys.argv[1:3] == ['request', 'GET'] and sys.argv[3] in responses:
    print(json.dumps(responses[sys.argv[3]]))
else:
    sys.exit('HTTP 404')
""")
        self.cli.chmod(0o700)

    @staticmethod
    def save(path, value):
        path.write_text(json.dumps(value))

    def save_binding(self, path, binding):
        path.parent.mkdir(exist_ok=True)
        self.save(path, {**binding, "project": "tixology", "origin": "https://tix.dev.epiphytic.org"})

    def patch(self, reverse=False, patch=PATCH):
        command = ["git", "apply"]
        if reverse:
            command.append("--reverse")
        subprocess.run([*command, patch], cwd=self.root, check=True)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.work, text=True).strip()

    def run_slot(self, responses=None):
        self.save(self.root / "status.json", self.current)
        if self.other_status:
            self.save(self.root / "other-status.json", self.other_status)
        (self.root / "requests").unlink(missing_ok=True)
        self.save(self.root / "responses.json", responses if responses is not None else {
            ROUTE: self.latest, DISCOVERY: self.receipt, DIRECT: self.receipt,
        })
        return subprocess.run([sys.executable, self.root / "rollover.py", self.slot],
                              env={**os.environ, "TIXOLOGY_TURN_BINDING": str(self.binding),
                                   "TIXOLOGY_TURN_BINARY": str(self.cli),
                                   "XDG_STATE_HOME": str(self.root / "state"),
                                   "TIXOLOGY_CLAIM_CONTEXT": str(self.binding.with_name("context.json"))},
                              capture_output=True, text=True, timeout=15)

    def requests(self):
        log = self.root / "requests"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def assert_preserved(self):
        self.assertEqual(self.git("rev-parse", "HEAD"), self.head)
        self.assertEqual(json.loads(self.active.read_text())["ticket"], "old")
        self.assertFalse((self.slot / "rollovers.ndjson").exists())

    def test_replaced_current_record_and_journal_already_removed(self):
        result = self.run_slot()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.main)
        self.assertEqual(self.git("rev-parse", "refs/native-pool/slot-3/old"), self.head)
        ref = f"refs/native-pool-releases/slot-3/old/{GENERATION}"
        self.assertEqual(self.git("rev-parse", ref), self.head)
        self.assertEqual(json.loads(self.active.read_text())["generation"], self.successor["generation"])
        record = json.loads((self.slot / "rollovers.ndjson").read_text())
        self.assertEqual(record["prior_release"]["operation_id"], OPERATION)
        self.assertIn(["request", "GET", DISCOVERY], self.requests())
        self.assertIn(["request", "GET", DIRECT], self.requests())
        self.assertNotIn(["request", "GET", ROUTE], self.requests())

    def test_reject_mismatched_or_stale_receipt_even_after_discovery(self):
        for field, value in {
            "released": False, "task_id": "other", "owner": "0" * 64,
            "generation": "0" * 64, "claim_id": "0" * 64, "operation_id": "0" * 64,
            "revision": 8, "state": "accepted", "artifact_head": self.main,
        }.items():
            with self.subTest(field=field):
                result = self.run_slot({DISCOVERY: self.receipt,
                                        DIRECT: {**self.receipt, field: value}})
                self.assertNotEqual(result.returncode, 0)
                self.assert_preserved()
                self.assertEqual(json.loads(self.active.read_text()), PREDECESSOR)

    def test_dirty_worktree_does_not_migrate_or_switch(self):
        self.git("config", "status.showUntrackedFiles", "no")
        (self.work / "untracked").write_text("worker changes")
        self.assertNotEqual(self.run_slot().returncode, 0)
        self.assert_preserved()
        self.assertEqual(json.loads(self.active.read_text()), PREDECESSOR)

    def test_duplicate_operator_patch_refuses_without_changing_runtime(self):
        names = ("detached_release.py", "guardian.py", "rollover.py", "expired_reassignment.py")
        before = {name: (self.root / name).read_bytes() for name in names}
        result = subprocess.run(["git", "apply", PATCH], cwd=self.root, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual({name: (self.root / name).read_bytes() for name in names}, before)
        subprocess.run(["git", "apply", "--reverse", "--check", PATCH], cwd=self.root, check=True)
        self.assertEqual(self.run_slot().returncode, 0)

    def test_reassignment_checkpoint_cannot_use_release_as_alternate_authority(self):
        checkpoint = self.slot / f"expired-reassignment-{GENERATION}.json"
        self.save_binding(self.old_binding, PREDECESSOR)
        self.save(checkpoint, {**PREDECESSOR, "owner": "0" * 64, "head": self.head,
                               "binding": str(self.old_binding)})
        context = self.binding.with_name("context.json")
        self.save(context, {"task": {"id": self.successor["ticket"]}, "resumed": False})
        result = self.run_slot()
        self.assertIn("does not match verified predecessor and successor", result.stderr)
        self.assertNotIn(["request", "GET", DIRECT], self.requests())
        self.assert_preserved()
        self.reclaim()
        result = self.run_slot()
        self.assertIn("reclaim conflicts with an expired reassignment checkpoint", result.stderr)
        self.assert_preserved()
        self.assertEqual(json.loads(self.active.read_text()), PREDECESSOR)
        self.assertNotIn(["request", "GET", DIRECT], self.requests())

    def test_pinned_reference_after_upgrade_and_runtime_rollback(self):
        # A failed fetch leaves the predecessor and its verified receipt in place.
        self.git("remote", "set-url", "origin", "/nonexistent")
        self.assertNotEqual(self.run_slot().returncode, 0)
        self.assert_preserved()
        pin = json.loads(self.active.read_text())
        self.assertEqual(pin["operation_id"], OPERATION)
        self.assertEqual(pin["revision"], 7)
        self.assertEqual(pin["release_head"], self.head)
        self.git("remote", "set-url", "origin", str(self.work))
        self.patch(reverse=True)
        result = self.run_slot({DIRECT: self.receipt})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.main)
        self.assertNotIn(["request", "GET", DISCOVERY], self.requests())

    def test_old_service_current_matches_but_pinned_receipt_never_falls_back(self):
        self.save(self.active, {**PREDECESSOR, "operation_id": OPERATION, "revision": 6})
        latest = {**self.receipt, "protocol": "detached-review-v1"}
        self.assertNotEqual(self.run_slot({ROUTE: latest, DIRECT: self.receipt}).returncode, 0)
        self.assert_preserved()
        self.assertNotIn(["request", "GET", ROUTE], self.requests())
        self.save(self.active, PREDECESSOR)
        result = self.run_slot({ROUTE: latest, DIRECT: self.receipt})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_hold_requires_signed_checkpoint_for_the_exact_head(self):
        hold = {**self.receipt, "state": "held", "artifact_head": None, "next_owner": "9" * 64}
        self.assertNotEqual(self.run_slot({DISCOVERY: hold, DIRECT: hold}).returncode, 0)
        self.assert_preserved()
        hold["evidence"] = (f"Verified shared Git checkpoint: /private/archive/old/{GENERATION}/"
                            f"{self.head}.bundle (head {self.head}, SHA-256 {'8' * 64}).")
        misleading = {**hold, "evidence": hold["evidence"] + "\n" +
                      hold["evidence"].replace(self.head, self.main)}
        self.assertNotEqual(self.run_slot({DISCOVERY: misleading, DIRECT: misleading}).returncode, 0)
        self.assert_preserved()
        result = self.run_slot({DISCOVERY: hold, DIRECT: hold})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_guardian_idle_recovery_checks_the_same_exact_release(self):
        self.save(self.root / "responses.json", {DISCOVERY: self.receipt, DIRECT: self.receipt})
        script = """
import json
from pathlib import Path
import subprocess
import sys

import guardian

slot, cli = map(Path, sys.argv[1:])
def signed(_identity, *args):
    return json.loads(subprocess.check_output([cli, *args], text=True))

guardian.signed_command = signed
previous = json.loads((slot / "active.json").read_text())
sys.exit(not guardian.idle_predecessor_settled(slot, {"public_key": previous["signer"]}, previous))
"""
        command = [sys.executable, "-c", script, self.slot, self.cli]
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        checkpoint = self.slot / f"expired-reassignment-{GENERATION}.json"
        self.save(checkpoint, {"generation": GENERATION, "head": self.head})
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.save(self.root / "status.json", {"status": "completed", "id": "old"})
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.save(self.root / "status.json", {"status": "claimed", "id": "old",
                                             "claimant": OWNER, "generation": GENERATION})
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        checkpoint.unlink()
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.save(self.root / "status.json", self.current)
        (self.work / "untracked").touch()
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assert_preserved()

    def test_generic_only_patch_keeps_completion_available_and_refuses_detached_restart(self):
        self.patch(reverse=True)
        for name in ("guardian_013.py", "runtime_013.py"):
            shutil.copyfile(RUNTIME / name, self.root / name)
        self.patch(patch=GENERIC_PATCH)
        self.binding.unlink()
        (self.slot / "supervisor.pid").write_text("123")
        script = """
import json
from pathlib import Path
import sys

from guardian_013 import restart_receipt

slot = Path(sys.argv[1])
predecessor = json.loads((slot / "active.json").read_text())
approval = {"previous_pid": 123, "worktree_head": sys.argv[2],
            "predecessor": {**predecessor, "project": "tixology",
                            "origin": "https://tix.dev.epiphytic.org"}}
def signed(*args):
    if args[0] == "status":
        return {"status": sys.argv[3], "id": predecessor["ticket"]}
    return {"completion": {"owner": predecessor["signer"],
                           "generation": predecessor["generation"]}}
def release(*args):
    raise AssertionError("partial install must not read detached receipts")
restart_receipt(slot, approval, signed, None, None, release)
"""
        command = [sys.executable, "-c", script, self.slot, self.head]
        completed = subprocess.run([*command, "completed"], cwd=self.root, capture_output=True,
                                   text=True, timeout=10)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        detached = subprocess.run([*command, "open"], cwd=self.root, capture_output=True,
                                  text=True, timeout=10)
        self.assertNotEqual(detached.returncode, 0)
        self.assertIn("install the regulated receipt patch before a detached restart", detached.stderr)
        self.assert_preserved()

    def test_generic_upgrade_verifies_receipt_before_restarting_broker(self):
        for name in ("guardian_013.py", "runtime_013.py"):
            shutil.copyfile(RUNTIME / name, self.root / name)
        self.patch(patch=GENERIC_PATCH)
        self.binding.unlink()
        (self.slot / "supervisor.pid").write_text("123")
        self.save(self.slot / "approval.json", {
            "previous_pid": 123, "worktree_head": self.head,
            "predecessor": {**PREDECESSOR, "project": "tixology",
                            "origin": "https://tix.dev.epiphytic.org"},
        })
        self.save(self.root / "responses.json", {DISCOVERY: self.receipt, DIRECT: self.receipt})
        script = """
import json
from pathlib import Path
import subprocess
import sys

from detached_release import signed_release
from guardian_013 import restart_receipt

slot, cli = map(Path, sys.argv[1:3])
def signed(*args):
    return json.loads(subprocess.check_output([cli, *args], text=True))

approval = json.loads((slot / "approval.json").read_text())
if len(sys.argv) > 3:
    approval["worktree_head"] = sys.argv[3]
restart_receipt(slot, approval, signed, None, None,
                lambda exact, read: signed_release(exact, lambda route: read("request", "GET", route)))
"""
        command = [sys.executable, "-c", script, self.slot, self.cli]
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([*command, self.main], cwd=self.root, capture_output=True,
                                text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("detached release does not match", result.stderr)
        self.assert_preserved()

    def test_fresh_install_preserves_same_claim_resume(self):
        self.active.unlink()
        result = self.run_slot({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.active.read_text())["generation"], self.successor["generation"])
        (self.work / "in-progress").touch()
        result = self.run_slot({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.requests(), [])

    def reclaim(self):
        self.successor["ticket"] = "old"
        self.save_binding(self.binding, self.successor)
        self.current = {"id": "old", "status": "claimed", "claimant": OWNER,
                        "generation": self.successor["generation"], "expires_at": int(time.time()) + 600}

    def assert_reclaimed(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_preserved()
        active = json.loads(self.active.read_text())
        self.assertEqual(active["generation"], self.successor["generation"])
        self.assertEqual(active["initial_head"], self.head)
        self.assertNotIn("operation_id", active)

    def test_changes_requested_reclaim_preserves_candidate(self):
        self.reclaim()
        self.assertNotEqual(self.run_slot({}).returncode, 0)
        self.assert_preserved()
        self.assert_reclaimed(self.run_slot())
        active = json.loads(self.active.read_text())
        self.assertEqual(active["prior_release"]["operation_id"], OPERATION)
        release_ref = f"refs/native-pool-releases/slot-3/old/{GENERATION}"
        self.assertEqual(self.git("rev-parse", release_ref), self.head)
        self.assert_reclaimed(self.run_slot({}))
        self.assertEqual(self.requests(), [])

    def isolated_release(self, *, install=True, same_ticket=True):
        if install:
            self.patch(patch=ISOLATED_PATCH)
        if same_ticket:
            self.reclaim()
        self.save(self.active, {**PREDECESSOR, "initial_head": self.main})
        archive = self.root / "archive"
        archive.mkdir(mode=0o700)
        self.save(self.slot / "detached-review-runtime.json", {
            "reviewed_deployed_source": "reviewed", "checkpoint_archive": str(archive),
        })
        isolated = self.root / "isolated"
        self.git("clone", "-q", "--no-local", "--no-checkout", ".", str(isolated))
        # A standalone clone does not copy a detached HEAD as a branch.
        def isolated_git(*args):
            return subprocess.check_output(["git", *args], cwd=isolated, text=True).strip()

        self.git("switch", "-q", "--detach", self.main)
        isolated_git("switch", "-q", "main")
        isolated_git("-c", "user.name=Rollover Fixture", "-c", "user.email=fixture@example.test",
                     "-c", "commit.gpgsign=false", "commit", "-qm", "isolated review", "--allow-empty")
        self.released = isolated_git("rev-parse", "HEAD")
        self.head = self.main
        self.bundle = archive / "old" / GENERATION / f"{self.released}.bundle"
        self.bundle.parent.parent.mkdir(mode=0o700)
        self.bundle.parent.mkdir(mode=0o700)
        isolated_git("bundle", "create", str(self.bundle), "HEAD")
        self.bundle.chmod(0o600)
        self.set_checkpoint_evidence(self.bundle)
        self.assertNotEqual(subprocess.run(
            ["git", "cat-file", "-e", self.released], cwd=self.work, capture_output=True,
        ).returncode, 0)

    def set_checkpoint_evidence(self, filename, *, contents=None, extra=""):
        digest = sha256(self.bundle.read_bytes() if contents is None else contents).hexdigest()
        self.receipt.update(artifact_head=self.released, evidence=(
            f"Verified shared Git checkpoint: {filename} "
            f"(head {self.released}, SHA-256 {digest}).{extra}"
        ))
        self.intake = {
            "project": "tixology", "ticket": "old", "claim_id": self.successor["claim"], "revision": 7,
            "detached_review_feedback": {
                "status": "recorded", "handoff_operation_id": OPERATION, "revision": 7,
                "artifact_head": self.released, "submission_evidence": self.receipt["evidence"],
                "review_generation": "1" * 64, "decision_operation_id": "2" * 64,
                "builder_feedback": "Correct the checked behavior.",
            },
        }

    def isolated_responses(self):
        return {DISCOVERY: self.receipt, DIRECT: self.receipt, "/tasks/old/intake": self.intake}

    def cross_ticket_isolated_release(self, *, install=True):
        self.isolated_release(install=install, same_ticket=False)
        self.other_status["next"] = {
            "id": "next", "status": "claimed", "claimant": OWNER,
            "generation": self.successor["generation"], "expires_at": int(time.time()) + 600,
        }
        self.git("switch", "-q", "main")
        (self.work / "tracked").write_text("new reviewed main\n")
        self.git("commit", "-qam", "new reviewed main")
        self.reviewed_main = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "--detach", self.head)
        return {DISCOVERY: self.receipt, DIRECT: self.receipt}

    def test_cross_ticket_rollover_verifies_isolated_release_without_intake_feedback(self):
        responses = self.cross_ticket_isolated_release()
        result = self.run_slot(responses)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.reviewed_main)
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(json.loads(self.active.read_text()), {
            **self.successor, "initial_head": self.reviewed_main,
        })
        record = json.loads((self.slot / "rollovers.ndjson").read_text())
        self.assertEqual((record["prior_task"], record["prior_head"], record["next_task"],
                          record["reviewed_main"]), ("old", self.head, "next", self.reviewed_main))
        self.assertEqual(record["prior_release"], {
            "operation_id": OPERATION, "revision": 7, "generation": GENERATION,
            "release_head": self.released, "checkpoint": str(self.bundle),
            "sha256": sha256(self.bundle.read_bytes()).hexdigest(),
        })
        self.assertEqual(self.git("rev-parse", "refs/native-pool/slot-3/old"), self.head)
        self.assertEqual(self.git("for-each-ref", "refs/native-pool-releases"), "")
        self.assertNotEqual(subprocess.run(
            ["git", "cat-file", "-e", self.released], cwd=self.work, capture_output=True,
        ).returncode, 0)
        self.assertIn(["request", "GET", DIRECT], self.requests())
        self.assertIn(["status", "next"], self.requests())
        self.assertFalse(any(request[-1].endswith("/intake") for request in self.requests()))
        self.assertEqual(self.run_slot({}).returncode, 0)
        self.assertEqual(self.requests(), [])
        self.assertEqual(len((self.slot / "rollovers.ndjson").read_text().splitlines()), 1)

    def test_cross_ticket_isolated_rollover_requires_the_live_incoming_claim(self):
        responses = self.cross_ticket_isolated_release()
        claimed = self.other_status["next"]
        for field, value in {
            "id": "old", "claimant": "0" * 64, "generation": "0" * 64,
            "status": "open", "expires_at": int(time.time()) - 1,
        }.items():
            with self.subTest(field=field):
                self.other_status["next"] = {**claimed, field: value}
                self.assert_isolated_rejected(responses)
        self.other_status["next"] = claimed
        self.current = {**claimed, "id": "old", "generation": "0" * 64}
        self.assert_isolated_rejected(responses)

    def test_cross_ticket_isolated_rollover_requires_exact_previous_release_and_checkout(self):
        responses = self.cross_ticket_isolated_release()
        self.assert_isolated_rejected({DISCOVERY: self.receipt})
        self.assert_isolated_rejected({**responses, DIRECT: {**self.receipt, "revision": 8}})
        before = json.loads(self.active.read_text())
        for key in ("signer", "generation", "claim", "initial_head"):
            with self.subTest(missing=key):
                self.save(self.active, {name: value for name, value in before.items() if name != key})
                self.save_binding(self.old_binding, PREDECESSOR)
                self.assert_isolated_rejected(responses)
        self.save(self.active, {**before, "release_head": self.main})
        self.assert_isolated_rejected(responses)
        self.save(self.active, before)
        self.git("update-index", "--skip-worktree", "tracked")
        self.assert_isolated_rejected(responses)
        self.git("update-index", "--no-skip-worktree", "tracked")
        self.bundle.write_bytes(self.bundle.read_bytes()[:-1])
        self.assert_isolated_rejected(responses)

    def test_cross_ticket_isolated_rollover_checks_legacy_binding_outbox(self):
        responses = self.cross_ticket_isolated_release()
        self.old_binding.parent.mkdir()
        self.save(self.old_binding, {"project": "tixology", "ticket": "old", "claim": CLAIM})
        journal = self.old_binding.with_suffix(".json.sqlite3")
        with sqlite3.connect(journal) as db:
            db.executescript("CREATE TABLE updates(state, delivery);"
                             "CREATE TABLE completion_request(intent);"
                             "INSERT INTO updates VALUES (NULL, 'pending');")
        self.assert_isolated_rejected(responses)
        with sqlite3.connect(journal) as db:
            db.execute("UPDATE updates SET delivery = 'accepted'")
        result = self.run_slot(responses)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.reviewed_main)

    def test_cross_ticket_isolated_release_patch_rollback(self):
        responses = self.cross_ticket_isolated_release(install=False)
        before = {name: (self.root / name).read_bytes() for name in
                  ("rollover.py", "detached_release.py", "guardian.py", "recovery-common.py")}
        self.assert_isolated_rejected(responses)
        self.patch(patch=ISOLATED_PATCH)
        self.git("remote", "set-url", "origin", "/nonexistent")
        self.assert_isolated_rejected(responses)
        self.patch(reverse=True, patch=ISOLATED_PATCH)
        self.assertEqual({name: (self.root / name).read_bytes() for name in before}, before)
        self.git("remote", "set-url", "origin", str(self.work))
        self.assert_isolated_rejected(responses)
        self.patch(patch=ISOLATED_PATCH)
        result = self.run_slot(responses)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.patch(reverse=True, patch=ISOLATED_PATCH)
        self.assertEqual(self.run_slot({}).returncode, 0)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.reviewed_main)

    def test_reclaim_preserves_clean_initial_checkout_with_verified_isolated_release(self):
        self.isolated_release()
        self.assert_reclaimed(self.run_slot(self.isolated_responses()))
        active = json.loads(self.active.read_text())
        self.assertEqual(active["prior_release"], {
            "operation_id": OPERATION, "revision": 7, "generation": GENERATION,
            "release_head": self.released, "checkpoint": str(self.bundle),
            "sha256": sha256(self.bundle.read_bytes()).hexdigest(),
        })
        self.assertIn(["request", "GET", DIRECT], self.requests())
        self.assertIn(["request", "GET", "/tasks/old/intake"], self.requests())
        self.assertEqual(self.git("for-each-ref", "refs/native-pool-releases"), "")
        self.assertNotEqual(subprocess.run(
            ["git", "cat-file", "-e", self.released], cwd=self.work, capture_output=True,
        ).returncode, 0)
        self.assert_reclaimed(self.run_slot({}))
        self.assertEqual(self.requests(), [])

    def test_isolated_release_patch_install_and_rollback(self):
        self.isolated_release(install=False)
        before = {name: (self.root / name).read_bytes() for name in
                  ("rollover.py", "detached_release.py", "guardian.py", "recovery-common.py")}
        prior = self.active.read_bytes()
        self.assertIn("workspace reclaim has an invalid detached release",
                      self.run_slot(self.isolated_responses()).stderr)
        subprocess.run(["git", "apply", "--check", ISOLATED_PATCH], cwd=self.root, check=True)
        self.patch(patch=ISOLATED_PATCH)
        self.assert_reclaimed(self.run_slot(self.isolated_responses()))
        duplicate = subprocess.run(["git", "apply", "--check", ISOLATED_PATCH],
                                   cwd=self.root, capture_output=True)
        self.assertNotEqual(duplicate.returncode, 0)
        subprocess.run(["git", "apply", "--reverse", "--check", ISOLATED_PATCH],
                       cwd=self.root, check=True)
        self.patch(reverse=True, patch=ISOLATED_PATCH)
        self.assertEqual({name: (self.root / name).read_bytes() for name in before}, before)
        self.assert_reclaimed(self.run_slot({}))
        self.active.write_bytes(prior)
        self.assert_isolated_rejected()

    def assert_isolated_rejected(self, responses=None):
        before = self.active.read_bytes()
        refs = self.git("for-each-ref", "refs/native-pool-releases")
        result = self.run_slot(self.isolated_responses() if responses is None else responses)
        self.assertNotEqual(result.returncode, 0)
        self.assert_preserved()
        self.assertEqual(self.active.read_bytes(), before)
        self.assertEqual(self.git("for-each-ref", "refs/native-pool-releases"), refs)

    def test_isolated_reclaim_requires_exact_direct_receipt_and_bound_feedback(self):
        self.isolated_release()
        responses = self.isolated_responses()
        self.assert_isolated_rejected({DISCOVERY: self.receipt, "/tasks/old/intake": self.intake})
        for field, value in {
            "owner": "9" * 64, "generation": "9" * 64, "claim_id": "9" * 64,
            "artifact_head": None, "state": "held", "next_owner": "9" * 64, "released": False,
        }.items():
            with self.subTest(field=field):
                foreign = {**self.receipt, field: value}
                self.assert_isolated_rejected({**responses, DISCOVERY: foreign, DIRECT: foreign})
        held = {**self.receipt, "state": "held", "artifact_head": None, "next_owner": "9" * 64}
        self.assert_isolated_rejected({**responses, DISCOVERY: held, DIRECT: held})
        self.assert_isolated_rejected({DISCOVERY: self.receipt, DIRECT: self.receipt})
        for field, value in {
            "handoff_operation_id": "9" * 64, "artifact_head": self.main, "revision": 8,
            "submission_evidence": "different evidence",
        }.items():
            with self.subTest(feedback=field):
                bad = {**self.intake["detached_review_feedback"], field: value}
                self.assert_isolated_rejected({**responses, "/tasks/old/intake": {
                    **self.intake, "detached_review_feedback": bad,
                }})
        self.assert_isolated_rejected({**responses, "/tasks/old/intake": {
            **self.intake, "claim_id": CLAIM,
        }})

    def test_isolated_reclaim_rejects_missing_unsafe_or_incorrect_bundle(self):
        self.isolated_release()
        contents = self.bundle.read_bytes()
        self.bundle.unlink()
        self.assert_isolated_rejected()
        self.bundle.write_bytes(contents[:-10])
        self.bundle.chmod(0o600)
        self.assert_isolated_rejected()
        self.set_checkpoint_evidence(self.bundle)
        self.assert_isolated_rejected()  # The signed digest matches an invalid pack.
        self.bundle.unlink()
        external = self.root / self.bundle.name
        external.write_bytes(contents)
        external.chmod(0o600)
        self.bundle.symlink_to(external)
        self.set_checkpoint_evidence(self.bundle, contents=contents)
        self.assert_isolated_rejected()
        self.bundle.unlink()
        self.bundle.write_bytes(contents)
        self.bundle.chmod(0o600)
        folder = self.bundle.parent
        moved = folder.with_name("elsewhere")
        folder.rename(moved)
        folder.symlink_to(moved, target_is_directory=True)
        self.assert_isolated_rejected()
        folder.unlink()
        moved.rename(folder)
        self.set_checkpoint_evidence(f"{folder}/../{GENERATION}/{self.bundle.name}")
        self.assert_isolated_rejected()
        self.set_checkpoint_evidence(external)
        self.assert_isolated_rejected()
        self.set_checkpoint_evidence(self.bundle, extra="\n" + self.receipt["evidence"])
        self.assert_isolated_rejected()
        self.git("bundle", "create", str(external), "HEAD")
        self.bundle.write_bytes(external.read_bytes())
        self.set_checkpoint_evidence(self.bundle)
        self.assert_isolated_rejected()  # A valid bundle advertises a different commit.

    def test_isolated_reclaim_requires_exact_initial_head_and_settled_outboxes(self):
        self.isolated_release()
        self.save(self.active, {**PREDECESSOR, "initial_head": self.released})
        self.assert_isolated_rejected()
        self.save(self.active, {**PREDECESSOR, "initial_head": self.main})
        (self.work / "untracked").touch()
        self.assert_isolated_rejected()
        (self.work / "untracked").unlink()
        self.save_binding(self.old_binding, PREDECESSOR)
        with sqlite3.connect(self.old_binding.with_suffix(".json.sqlite3")) as db:
            db.executescript("CREATE TABLE updates(state, delivery);"
                             "CREATE TABLE completion_request(intent);"
                             "INSERT INTO updates VALUES (NULL, 'pending');")
        self.assert_isolated_rejected()

    def test_isolated_reclaim_rejects_hidden_worktree_edits(self):
        self.isolated_release()
        self.git("update-index", "--assume-unchanged", "tracked")
        (self.work / "tracked").write_text("worker changes")
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assert_isolated_rejected()

    def test_isolated_reclaim_rejects_pending_activity_outbox(self):
        self.isolated_release()
        git_dir = self.work / ".git"
        info = git_dir.stat()
        ident = "3" * 32
        marker = git_dir / "tixology-activity-worktree"
        marker.write_text(f"{ident} {info.st_dev} {info.st_ino}\n")
        marker.chmod(0o600)
        database = self.root / "state" / "tixology" / "action-outbox" / f"{ident}.sqlite3"
        database.parent.mkdir(parents=True)
        with sqlite3.connect(database) as db:
            db.executescript("CREATE TABLE queue(delivery); CREATE TABLE overflow(event);"
                             "INSERT INTO queue VALUES ('pending');")
        database.chmod(0o600)
        self.assert_isolated_rejected()
        with sqlite3.connect(database) as db:
            db.execute("UPDATE queue SET delivery = 'accepted'")
        self.assert_reclaimed(self.run_slot(self.isolated_responses()))

    def test_expired_reclaim_with_marker_preserves_advanced_head(self):
        self.reclaim()
        self.save_binding(self.old_binding, PREDECESSOR)
        self.save(self.active, {**PREDECESSOR, "initial_head": self.main})
        marker = self.slot / "stale-restart.json"
        stale = {
            "ticket": "old", "binding": str(self.old_binding), "owner": OWNER,
            "claim": CLAIM, "generation": GENERATION, "head": self.head,
            "worktree": self.git("rev-parse", "--absolute-git-dir"),
        }
        self.save(marker, {**stale, "owner": "0" * 64})
        self.assertNotEqual(self.run_slot({}).returncode, 0)
        self.assert_preserved()
        self.save(marker, stale)
        self.assert_reclaimed(self.run_slot({}))

    def test_expired_reclaim_without_marker_requires_saved_head(self):
        self.reclaim()
        self.save_binding(self.old_binding, PREDECESSOR)
        self.save(self.active, {**PREDECESSOR, "initial_head": self.main})
        self.assertNotEqual(self.run_slot({}).returncode, 0)
        self.assert_preserved()
        self.save(self.active, {**PREDECESSOR, "initial_head": self.head})
        self.assert_reclaimed(self.run_slot({}))

    def test_legacy_reclaim_requires_unique_retained_binding(self):
        self.reclaim()
        legacy = {"ticket": "old", "initial_head": self.head}
        self.save(self.active, legacy)
        self.assertNotEqual(self.run_slot({}).returncode, 0)
        self.save_binding(self.old_binding, PREDECESSOR)
        other = self.slot / "loop" / "claim-ambiguous" / "binding.json"
        self.save_binding(other, {**PREDECESSOR, "generation": "9" * 64})
        self.assertNotEqual(self.run_slot({}).returncode, 0)
        self.assertEqual(json.loads(self.active.read_text()), legacy)
        other.unlink()
        self.assert_reclaimed(self.run_slot({}))

    def test_same_ticket_reclaim_rejects_dirty_or_mismatched_authority(self):
        self.reclaim()
        self.current["claimant"] = "0" * 64
        self.assertNotEqual(self.run_slot().returncode, 0)
        self.current["claimant"] = OWNER
        self.save_binding(self.old_binding, PREDECESSOR)
        self.save(self.active, {**PREDECESSOR, "initial_head": self.head})
        incorrect = {**self.receipt, "artifact_head": self.main}
        self.assertNotEqual(self.run_slot({DISCOVERY: incorrect, DIRECT: incorrect}).returncode, 0)
        self.assert_preserved()
        (self.work / "dirty").touch()
        self.assertNotEqual(self.run_slot().returncode, 0)
        self.assert_preserved()


if __name__ == "__main__":
    unittest.main()
