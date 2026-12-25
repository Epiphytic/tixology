"""Check Slot 2 dry qualification with local Git, journals and signed-read fixtures."""

from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
OPERATOR = ROOT / "integrations/native-pool/slot2_qualification.py"
sys.path.insert(0, str(OPERATOR.parent))
import slot2_qualification as slot2

SIGNER = "a" * 64
COORDINATOR = "b" * 64
GENERATION = "c" * 64
CLAIM = "d" * 64
CHECKPOINT = "e" * 64
ORIGIN = "https://tix.dev.epiphytic.org"
TICKET = "exact-ticket"
PATH = "/task/fixtures/exact-ticket/"


class Slot2Qualification(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.slot = self.root / "slot-2"
        self.destination = self.root / "slot-6"
        self.historical = self.root / "historical"
        self.loop = self.historical / "loop"
        self.original_state = self.root / "original-state"
        self.destination_state = self.destination / "activity-state"
        for worktree in (self.slot, self.historical, self.destination):
            (worktree / "work").mkdir(parents=True)
            self.git(worktree / "work", "init", "-q")
        self.original_state.mkdir()
        self.destination_state.mkdir(mode=0o700)
        self.marker = self.write(self.slot / "coordinator-reservation.json", dict(
            slot="slot-2", signer=SIGNER, work=str(self.historical / "work"), loop=str(self.loop),
        ))
        self.binding = dict(ticket="historical", origin=ORIGIN, project="tixology",
                            signer=SIGNER, claim=CLAIM, generation=GENERATION)
        self.old = self.write(self.loop / "claim-old/binding.json", self.binding)
        self.write(self.old.with_suffix(".json.exit.json"), dict(
            binding=self.binding, state="review_required", pid=101, supervisor_pid=102,
        ))
        self.write(self.historical / "supervisor.pid", 103)
        self.write(self.slot / "supervisor.pid", 104)
        self.write(self.slot / "loop/claim-checkpoint/binding.json", self.binding | dict(
            ticket="idle-predecessor", generation=CHECKPOINT, claim="f" * 64,
        ))
        review = self.root / "review"
        review.mkdir()
        proposer = review / "repository-proposer"
        proposer.write_text(COORDINATOR + "\n")
        self.journal = self.old.with_suffix(".json.sqlite3")
        with closing(sqlite3.connect(self.journal)) as database, database:
            database.executescript("""
                CREATE TABLE binding(value);
                CREATE TABLE updates(turn_id, payload, state, delivery);
            """)
            # Persist the actual outbox keys used by turn-update.py.
            local = dict(project="tixology", ticket="historical", claim=CLAIM)
            database.execute("INSERT INTO binding VALUES (?)", (json.dumps([
                ["profile", "fixture"], local,
            ]),))
            database.execute("INSERT INTO updates VALUES (?, ?, ?, ?)", (
                "codex:fixture", json.dumps(local | {"turn_id": "codex:fixture"}),
                None, "pending",
            ))
        self.journal.chmod(0o600)
        self.ready = [dict(id=TICKET, path=PATH, status="ready", assignee=SIGNER)]
        self.status = dict(id=TICKET, path=PATH, status="open")
        self.coordinator = dict(task_id=TICKET, owner=COORDINATOR, kind="comment", sequence=99,
                                comment="Retain Slot 2 custody while the isolated start is reviewed.")
        self.release = dict(task_id="idle-predecessor", claim_id="f" * 64, owner=SIGNER,
                            generation=CHECKPOINT, released=True, revision=1,
                            operation_id="1" * 64, handoff_operation_id="1" * 64,
                            state="awaiting_review")
        self.born = {}
        self.groups = set()
        self.signer = SIGNER
        self.calls = []
        self.checkpoint_operation = "1" * 64
        self.guardian = SimpleNamespace(
            root=self.root, selected=self.selected, runtime=self.runtime,
            signed_command=self.signed, signed_status=self.signed_status,
            process_group_clear=lambda pid: pid not in self.groups,
            expiry=SimpleNamespace(process_birth=self.born.get),
            builder_numbers=lambda _: range(1, 6),
        )

    def git(self, worktree, *args):
        return subprocess.check_output(["git", "-C", str(worktree), *args], text=True)

    def write(self, path, value):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return path

    def selected(self, slot, number):
        if slot not in (self.slot, self.destination) or slot.name != f"slot-{number}":
            raise AssertionError("wrong enrollment")
        return {"public_key": SIGNER, "slot": number}

    def runtime(self, identity):
        state = self.original_state if identity["slot"] == 2 else self.destination_state
        return "unused", {"XDG_STATE_HOME": str(state)}

    def signed_status(self, identity, ticket):
        return self.signed(identity, "status", ticket)

    def signed(self, identity, *args):
        self.calls.append((identity["slot"], args))
        if args == ("pubkey",):
            return self.signer if identity["slot"] == 6 else SIGNER
        expected_slot = 6 if args == ("ready",) or TICKET in args else 2
        self.assertEqual(identity["slot"], expected_slot, args)
        if args == ("ready",):
            return self.ready
        if args == ("status", TICKET):
            return self.status.copy()
        if args == ("status", "historical"):
            return dict(id="historical", path="/task/historical/", status="open")
        if args == ("status", "idle-predecessor"):
            return dict(id="idle-predecessor", path="/task/idle-predecessor/", status="awaiting_review")
        if args == ("comments", TICKET, "--after", "98"):
            return {"updates": [self.coordinator], "next_cursor": None}
        if args == ("request", "GET", "/tasks/idle-predecessor/detached-review"):
            return self.release | dict(protocol="detached-review-v1", supported=True,
                                       handoff_operation_id=self.checkpoint_operation)
        if args in [
            ("request", "GET", f"/tasks/idle-predecessor/detached-review/receipts/by-claim?claim={'f' * 64}&generation={CHECKPOINT}"),
            ("request", "GET", f"/tasks/idle-predecessor/detached-review/receipts/{'1' * 64}"),
        ]:
            return self.release.copy()
        raise AssertionError(f"unexpected signed call {args}")

    def check(self, blocker, **kwargs):
        self.assertEqual(slot2.qualification(self.guardian, 6, TICKET, PATH, 99, GENERATION, **kwargs),
                         {"mode": "dry", "status": "blocked", "blocker": blocker})

    def test_missing_runtime_cli_prints_structured_blocker(self):
        result = subprocess.run(
            [sys.executable, "-B", "-c", "import os, pwd, runpy, sys; "
             "from types import SimpleNamespace; "
             "pwd.getpwuid = lambda uid: SimpleNamespace(pw_dir=os.environ['HOME']); "
             "sys.path.insert(0, os.path.dirname(sys.argv[1])); "
             "runpy.run_path(sys.argv.pop(1), run_name='__main__')",
             str(OPERATOR), "6", TICKET, PATH, "99", GENERATION],
            env={**os.environ, "HOME": str(self.root)}, text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout),
                         {"mode": "dry", "status": "blocked", "blocker": "guardian_unavailable"})

    def test_home_override_cannot_supply_the_guardian(self):
        fake = self.root / ".local/state/tixology/native-pool/guardian.py"
        fake.parent.mkdir(parents=True)
        fake.write_text("from pathlib import Path\nroot = Path(__file__).parent\n")
        with patch.dict(os.environ, {"HOME": str(self.root)}), patch(
                "pwd.getpwuid", return_value=SimpleNamespace(pw_dir=str(self.root / "account"))):
            with self.assertRaises(FileNotFoundError):
                slot2.installed_guardian()

    def test_matching_reads_still_block_start_and_leave_custody_unchanged(self):
        marker, journal = self.marker.read_bytes(), self.journal.read_bytes()
        entries = set(self.root.rglob("*"))
        self.check("exact_start_unsupported")
        self.check("exact_start_unsupported")
        self.assertEqual(set(self.root.rglob("*")), entries)
        self.assertEqual(self.marker.read_bytes(), marker)
        self.assertEqual(self.journal.read_bytes(), journal)
        self.assertIn((6, ("ready",)), self.calls)
        self.assertGreaterEqual(self.calls.count((6, ("status", TICKET))), 2)

    def test_missing_marker_blocks_before_signed_reads(self):
        self.marker.unlink()
        self.check("reservation_unverified")
        self.assertEqual(self.calls, [])

    def test_wrong_enrolled_signer_cannot_use_ready(self):
        self.signer = "0" * 64
        self.check("signer_unverified")
        self.assertNotIn((6, ("ready",)), self.calls)

    def test_empty_queue_blocks_without_authority(self):
        self.ready = []
        self.check("no_eligible_ticket")

    def test_exact_ready_path_status_and_assignee(self):
        for change in (dict(path="/task/wrong/"), dict(status="open"), dict(assignee=COORDINATOR)):
            with self.subTest(change=change):
                self.ready = [dict(id=TICKET, path=PATH, status="ready", assignee=SIGNER) | change]
                self.check("ready_unverified")

    def test_coordinator_read_is_bound_to_canonical_ticket_and_actor(self):
        for key, value in (("owner", SIGNER), ("task_id", "other"), ("sequence", 98)):
            with self.subTest(key=key):
                before = self.coordinator[key]
                self.coordinator[key] = value
                self.check("coordinator_turn_unverified")
                self.coordinator[key] = before

    def test_status_cannot_be_borrowed_from_different_path(self):
        self.status["path"] = "/task/other/"
        self.check("status_unverified")

    def test_fresh_readback_rejects_a_status_change(self):
        signed_status = self.signed_status

        def changed(identity, ticket):
            result = signed_status(identity, ticket)
            if ticket == TICKET and self.calls.count((6, ("status", ticket))) > 1:
                return result | {"status": "claimed", "claimant": SIGNER, "generation": "2" * 64}
            return result

        self.guardian.signed_status = changed
        self.check("readback_unverified")

    def test_changed_reservation_during_signed_read_keeps_the_slot_blocked(self):
        signed_status = self.signed_status

        def changed(identity, ticket):
            result = signed_status(identity, ticket)
            if ticket == "historical":
                self.marker.write_bytes(self.marker.read_bytes() + b" ")
            return result

        self.guardian.signed_status = changed
        self.check("readback_unverified")

    def test_wrong_historical_generation_cannot_borrow_the_outbox(self):
        result = slot2.qualification(self.guardian, 6, TICKET, PATH, 99, CHECKPOINT)
        self.assertEqual(result["blocker"], "historical_binding_unverified")

    def test_existing_detached_receipt_must_match_its_own_generation(self):
        self.release["generation"] = GENERATION
        self.check("checkpoint_unverified")

    def test_old_receipt_cannot_prove_a_newer_checkpoint_with_the_same_status(self):
        self.checkpoint_operation = "0" * 64
        self.check("checkpoint_unverified")

    def test_live_historical_pid_or_remaining_process_group_blocks(self):
        self.born[101] = "still running"
        self.check("quiescence_unverified")
        self.born.clear()
        self.groups.add(103)
        self.check("quiescence_unverified")

    def test_visibly_separate_linked_worktree_still_aliases_git(self):
        old = self.historical / "work"
        self.git(old, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "Fixture")
        # A linked checkout can have a distinct Git directory but the same common directory.
        alias = self.destination / "work"
        shutil.rmtree(alias)
        self.git(old, "worktree", "add", "-q", "--detach", str(alias))
        self.check("workspace_unverified")

    def test_outbox_bound_to_different_claim_cannot_prove_custody(self):
        with closing(sqlite3.connect(self.journal)) as database, database:
            database.execute("UPDATE binding SET value=replace(value, ?, ?)", (CLAIM, "0" * 64))
        self.check("outbox_unverified")

    def test_outbox_for_another_workspace_signer_cannot_prove_custody(self):
        with closing(sqlite3.connect(self.journal)) as database, database:
            bound, = database.execute("SELECT value FROM binding").fetchone()
            _, local = json.loads(bound)
            payload = json.dumps([["workspace", ORIGIN, "tixology", "fixture", COORDINATOR], local])
            database.execute("UPDATE binding SET value = ?", (payload,))
        self.check("outbox_unverified")

    def test_expired_observation_blocks(self):
        self.check("readback_unverified", clock=iter((0, 61)).__next__)

    def test_rust_cli_blocks_without_installed_guardian_even_with_home_override(self):
        tix = None
        for key in ("TIX_BIN", "TIXOLOGY_TEST_BIN"):
            value = os.environ.get(key)
            if value:
                path = Path(value).resolve()
                if not path.is_file():
                    raise FileNotFoundError(f"{key} does not exist: {path}")
                tix = str(path)
                break
        if tix is None:
            target_root = Path(os.environ.get("CARGO_TARGET_DIR") or (ROOT / "target"))
            for profile in ("debug", "release"):
                candidate = target_root / profile / "tix"
                if candidate.is_file():
                    tix = str(candidate.resolve())
                    break
        if tix is None:
            raise FileNotFoundError("tix binary not found; set TIX_BIN or build crates/cli --bin tix")
        fake = self.root / ".local/state/tixology/native-pool/guardian.py"
        fake.parent.mkdir(parents=True)
        fake.write_text("from pathlib import Path\nroot = Path(__file__).parent\n")
        result = subprocess.run(
            [tix, "pool", "slot2", "qualify", "6", TICKET, PATH, "99", GENERATION],
            env={**os.environ, "HOME": str(self.root)},
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout),
            {"mode": "dry", "status": "blocked", "blocker": "guardian_unavailable"},
        )


if __name__ == "__main__":
    unittest.main()
