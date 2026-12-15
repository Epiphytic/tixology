"""Exercise the detached successor recovery fences with fixed observations."""
from contextlib import closing
from hashlib import sha256
import importlib.util
from pathlib import Path
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/native-pool"))
import detached_reassignment as recovery


class Recovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.ticket = "old-task"
        self.path = "/task/old-task/"
        self.old = dict(ticket=self.ticket, path=self.path, owner="a" * 64,
                        generation="b" * 64, expires_at=10)
        self.expected = dict(owner="c" * 64, generation="d" * 64, claim_id="e" * 64,
                             operation_id="f" * 64, artifact_head="1" * 40, revision=2)
        self.status = dict(id=self.ticket, path=self.path, status="awaiting_review")
        self.receipt = dict(self.expected, task_id=self.ticket, state="awaiting_review",
                            handoff_operation_id=self.expected["operation_id"], released=True)
        self.body = '{"run_id":"old-run","events":[]}'
        self.database = self.root / "queue.sqlite3"
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executescript("""
                CREATE TABLE runs(id, origin, signer, project, task);
                CREATE TABLE queue(sequence, run, kind, body, observed_at, delivery, reason);
                CREATE TABLE overflow(count);
            """)
            db.execute("INSERT INTO runs VALUES (?,?,?,?,?)",
                       ("old-run", recovery.ORIGIN, self.old["owner"], "tixology", "activity-task"))
            db.executemany("INSERT INTO queue VALUES (?,?,?,?,?,?,?)", [
                (1, "old-run", "run_start", "{}", 7, "accepted", None),
                (2, "old-run", "run_end", self.body, 8, "undelivered", "action_stale_claim"),
            ])

    def check_receipt(self):
        return recovery.exact_release(self.old, self.expected, self.status, self.receipt, 11)

    def test_exact_successor(self):
        self.assertTrue(self.check_receipt())
        for field in ("owner", "generation", "claim_id", "operation_id", "artifact_head", "revision", "released"):
            with self.subTest(field=field):
                before = self.receipt.pop(field)
                self.assertFalse(self.check_receipt())
                self.receipt[field] = before
        self.status["path"] = "/task/other/"
        self.assertFalse(self.check_receipt())

    def test_preserve_exact_row_and_refuse_other_unsettled_activity(self):
        row = (2, "old-run", "run_end", self.body, 8, "undelivered", "action_stale_claim")
        digest = sha256(repr([row]).encode()).hexdigest()
        before = self.database.read_bytes()
        self.assertTrue(recovery.preserved_activity(self.database, self.old["owner"], "activity-task", 2, digest))
        self.assertEqual(self.database.read_bytes(), before)
        self.assertFalse(recovery.preserved_activity(self.database, self.old["owner"], "activity-task", 2, "0" * 64))
        self.assertFalse(recovery.preserved_activity(self.database, self.old["owner"], "wrong-task", 2, digest))
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO queue VALUES (3,'old-run','command','{}',9,'pending',NULL)")
        self.assertFalse(recovery.preserved_activity(self.database, self.old["owner"], "activity-task", 2, digest))

    def test_external_launcher_requires_matching_reservations(self):
        origin = self.root / "slot-2"
        destination = self.root / "slot-6"
        for slot in (origin, destination):
            slot.mkdir()
        evidence = dict(original_slot=2, destination="slot-6", generation="b" * 64,
                        signer="a" * 64, operation="f" * 64)
        with self.assertRaises(ValueError):
            recovery.launch_slot(self.root, destination, range(1, 6))
        for slot in (origin, destination):
            (slot / recovery.RESERVATION).write_text(json.dumps(evidence))
        self.assertEqual(recovery.launch_slot(self.root, destination, range(1, 6)), 6)
        with self.assertRaisesRegex(ValueError, "ordinary launch slot"):
            recovery.launch_slot(self.root, destination, range(1, 7))
        (origin / recovery.RESERVATION).write_text(json.dumps(evidence | {"operation": "e" * 64}))
        with self.assertRaises(ValueError):
            recovery.launch_slot(self.root, destination, range(1, 6))

    def test_one_launch_even_if_response_is_lost(self):
        calls = []
        marker = self.root / "reservation"
        def lost():
            calls.append(1)
            raise OSError("response lost")
        with self.assertRaises(OSError):
            recovery.launch_once(marker, {"generation": "b" * 64}, lost)
        with self.assertRaises(FileExistsError):
            recovery.launch_once(marker, {"generation": "b" * 64}, lost)
        self.assertEqual(calls, [1])

    def test_held_reservations_are_not_launch_authorization(self):
        original = self.root / "slot-3"
        destination = self.root / "slot-6"
        token = "f" * 64
        evidence = dict(original_slot=3, destination=destination.name, generation="a" * 64,
                        operation="b" * 64, signer="c" * 64,
                        held_launch_sha256=sha256(token.encode()).hexdigest())
        for slot in (original, destination):
            slot.mkdir()
            (slot / recovery.RESERVATION).write_text(json.dumps(evidence))
        key = "TIXOLOGY_DETACHED_LAUNCH_TOKEN"
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "launch authorization"):
                recovery.launch_slot(self.root, destination, range(1, 6))
            os.environ[key] = token
            self.assertEqual(recovery.launch_slot(self.root, destination, range(1, 6)), 6)
            self.assertNotIn(key, os.environ)
            os.environ[key] = token
            with self.assertRaises(FileExistsError):
                recovery.launch_slot(self.root, destination, range(1, 6))


    def test_isolated_recovery_and_duplicate_refusal(self):
        self.exercise_isolated_recovery(4)

    def test_review_recovery_refuses_loop_created_after_reservations(self):
        self.exercise_isolated_recovery(4, loop_conflict=True)

    def test_review_recovery_refuses_distinct_live_claim_after_reservations(self):
        self.exercise_isolated_recovery(4, late_claim=True)

    def test_five_builder_roster(self):
        self.exercise_isolated_recovery(6)

    def test_held_recovery_starts_staged_worker_loop_with_exact_evidence(self):
        self.exercise_isolated_recovery(6, held=True)

    def test_held_recovery_fences_lost_receipt_after_reservations(self):
        self.exercise_isolated_recovery(6, held=True, lose_receipt=True)

    def test_held_recovery_refuses_loop_created_after_absence_check(self):
        self.exercise_isolated_recovery(6, held=True, loop_conflict=True)

    def test_operator_check_does_not_create_guardian_lock(self):
        args = ["detached_reassignment.py", "--check"]
        for name in ("original-slot", "destination-slot", "successor-slot", "revision", "generation",
                     "original-head", "successor-generation", "successor-owner", "successor-claim",
                     "operation", "successor-head"):
            args.extend([f"--{name}", "1"])
        guardian = SimpleNamespace(root=self.root, DETACHED_REASSIGNMENT_FENCE=recovery.RESERVATION)
        lock = self.root / "guardian.lock"
        with (
            unittest.mock.patch.dict(sys.modules, guardian=guardian),
            unittest.mock.patch.object(sys, "argv", args),
            unittest.mock.patch.object(recovery, "recover", return_value={}) as check,
            unittest.mock.patch("sys.stderr"),
            unittest.mock.patch("sys.stdout"),
        ):
            with self.assertRaises(SystemExit) as refused:
                recovery.main()
            self.assertEqual(refused.exception.code, 1)
            check.assert_not_called()
            self.assertFalse(lock.exists())
            lock.write_bytes(b"fixture lock")
            recovery.main()
            check.assert_called_once()
            self.assertTrue(check.call_args.args[1].check)
        self.assertEqual(lock.read_bytes(), b"fixture lock")

    def exercise_isolated_recovery(self, destination_number, *, held=False, lose_receipt=False,
                                   loop_conflict=False, late_claim=False):
        guardian = Mock()
        guardian.builder_numbers = None
        if destination_number == 6:
            guardian.builder_numbers = lambda pool: range(
                1, json.loads((pool / "builder-roster.json").read_text())["builder_capacity"] + 1,
            )
            (self.root / "builder-roster.json").write_text('{"builder_capacity": 5}')
        guardian.root = self.root.resolve()
        old_slot, successor, destination = (
            guardian.root / f"slot-{number}" for number in (2, 1, destination_number)
        )
        for directory in (old_slot, successor, destination):
            directory.mkdir()
        for slot in (old_slot, destination):
            subprocess.run(["git", "init", "-q", str(slot / "work")], check=True)
        subprocess.run([
            "git", "-C", str(old_slot / "work"), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
            "commit", "--allow-empty", "-qm", "Fixture checkout",
        ], check=True)
        state = destination / "activity-state"
        state.mkdir(mode=0o700)
        loop = destination / "loop"
        self.old.update(supervisor_pid=123, worktree=str(old_slot / "git"), claim="9" * 64)
        ledger = old_slot / "guardian-slot.json"
        ledger.write_text(json.dumps(self.old))
        (old_slot / "supervisor.pid").write_text("123")
        (old_slot / "active.json").write_text("{}")
        peer_number = 3 if destination_number == 4 else 5
        guardian.selected.side_effect = lambda slot, number: {
            "public_key": self.expected["owner"] if slot == successor or number == peer_number else self.old["owner"],
        }
        guardian.worktree_signature.side_effect = lambda slot: str(slot / "git")
        guardian.clean_checkout.return_value = "2" * 40
        guardian.runtime.return_value = ("tix", {})
        guardian.expiry.activity_database.return_value = self.database
        guardian.expiry.settled.return_value = True
        live_binding = old_slot / "loop" / "distinct-claim" / "binding.json"
        live_ticket = "distinct-slot-occupant"
        live_generation = "3" * 64
        claim_visible = False
        if late_claim:
            live_binding.parent.mkdir(parents=True)
            live_binding.write_text(json.dumps(dict(
                ticket=live_ticket, claim="4" * 64, generation=live_generation,
                signer=self.old["owner"], origin=recovery.ORIGIN, project="tixology",
            )))
            guardian.common.binding_snapshot.side_effect = lambda path: json.loads(path.read_text())
            guardian.common.unsettled.return_value = False
            # This binding has no detached handoff journal.
            release = SimpleNamespace(operation_matches=Mock(side_effect=AssertionError),
                                      signed_release=Mock(side_effect=AssertionError))
            spec = importlib.util.spec_from_file_location(
                "expired_reassignment", ROOT / "integrations/native-pool/expired_reassignment.py",
            )
            expiry = importlib.util.module_from_spec(spec)
            with unittest.mock.patch.dict(sys.modules, detached_release=release):
                spec.loader.exec_module(expiry)
            guardian.expiry.settled.side_effect = expiry.settled

        def signed_status(_, ticket):
            if ticket == self.ticket:
                return self.status
            self.assertEqual(ticket, live_ticket)
            if claim_visible or (destination / recovery.RESERVATION).exists():
                return dict(id=live_ticket, status="claimed", claimant=self.old["owner"],
                            generation=live_generation, expires_at=40)
            return dict(id=live_ticket, status="open")

        guardian.signed_status.side_effect = signed_status

        retired_view_overrides = {}

        def signed(identity, *args):
            if args == ("pubkey",):
                return identity["public_key"]
            if "/receipts/" in args[-1]:
                if lose_receipt and (destination / recovery.RESERVATION).exists():
                    return None
                return self.receipt
            view = dict(self.receipt, protocol="detached-review-v1", supported=True)
            if identity["public_key"] == self.old["owner"]:
                view.update(retired_view_overrides)
            return view

        guardian.signed_command.side_effect = signed
        guardian.start_idle.return_value = 456
        row = (2, "old-run", "run_end", self.body, 8, "undelivered", "action_stale_claim")
        options = SimpleNamespace(
            original_slot=2, destination_slot=destination_number, successor_slot=1,
            original_head="2" * 40, generation=self.old["generation"],
            successor_generation=self.expected["generation"], successor_owner=self.expected["owner"],
            successor_claim=self.expected["claim_id"], successor_head=self.expected["artifact_head"],
            operation=self.expected["operation_id"], revision=2, sequence=2,
            activity_ticket="activity-task", row_sha256=sha256(repr([row]).encode()).hexdigest(),
            check=True,
        )
        if held:
            options.successor_next_owner = "f" * 64
            options.terminal_row_sha256 = ["1" * 64, "2" * 64]
            options.sequence = options.activity_ticket = options.row_sha256 = None
            self.status["status"] = "held"
            self.receipt.update(state="held", next_owner=options.successor_next_owner, artifact_head=None)
            guardian.clean_checkout.side_effect = lambda slot: (
                options.successor_head if slot == destination else options.original_head
            )
            self.enterContext(unittest.mock.patch.object(
                recovery, "retained_terminal_activity",
                return_value=[{"sha256": value} for value in options.terminal_row_sha256],
            ))
            self.enterContext(unittest.mock.patch.object(recovery, "held_checkpoint_matches", return_value=True))
        installed = os.environ.get("DETACHED_RECOVERY_TEST_PLUGIN")
        if installed:
            scripts = Path(installed).resolve(strict=True) / "scripts"
        else:
            scripts = self.root / "staged-agent-turn" / "scripts"
            shutil.copytree(ROOT / "integrations/agent-turn/scripts", scripts,
                            ignore=shutil.ignore_patterns("__pycache__"))

        def start_idle(slot, number, identity):
            launch_env = {recovery.LAUNCH_TOKEN: identity["detached_launch_token"]} if held else {}
            with unittest.mock.patch.dict(os.environ, launch_env, clear=True):
                self.assertEqual(recovery.launch_slot(self.root, slot, recovery.ordinary_slots(guardian)), number)
            opened = subprocess.run([
                sys.executable, "-IB", "-c", """
from pathlib import Path
import json
import os
import stat
import sys
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
import worker_loop

class WaitingForClaim(Exception):
    pass

def read_result(command, *, timeout):
    assert command[1:6] == ['claim-next', '--wait', '--lease-seconds', '900', '--turn-binding']
    assert timeout is None
    assert command[6].parent.parent == directory
    assert command[7:] == ['--execution-brief']
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert directory.stat().st_uid == os.getuid()
    raise WaitingForClaim

calls = []

def run(command, **kwargs):
    assert command[0] == 'fixture-tix'
    calls.append(command[1:])
    if command[1:] == ['claim-next', '--capabilities']:
        return type('Result', (), {'stdout': json.dumps({
            'protocols': ['bound-claim-next-v1', 'execution-brief-v1'],
        })})()
    assert command[1:] == ['credentials', 'attach', '--pid', str(os.getpid())]

directory = Path(sys.argv[2])
with patch.object(worker_loop.subprocess, 'run', run), patch.object(worker_loop, 'read_result', read_result):
    try:
        worker_loop.serve('fixture-tix', directory, 1, lambda: None, None)
    except WaitingForClaim:
        assert calls == [['credentials', 'attach', '--pid', str(os.getpid())],
                         ['claim-next', '--capabilities']]
        assert not list(directory.glob('claim-*'))
    else:
        raise AssertionError('worker did not reach claim-next --wait')
""", str(scripts), str(slot / "loop"),
            ], cwd=self.root, env={}, capture_output=True, text=True, timeout=10)
            self.assertEqual(opened.returncode, 0, opened.stderr)
            return 456

        guardian.start_idle.side_effect = start_idle
        with self.assertRaisesRegex(ValueError, "different repository"):
            recovery.recover(guardian, options, 11)
        shutil.rmtree(destination / "work")
        subprocess.run([
            "git", "-C", str(old_slot / "work"), "worktree", "add", "-q", "--detach",
            str(destination / "work"),
        ], check=True)
        identity = old_slot / "identity-original.json"
        identity.write_text(json.dumps({"public_key": self.old["owner"]}))
        bundle = old_slot / "prior.bundle"
        subprocess.run(["git", "-C", str(old_slot / "work"), "bundle", "create", str(bundle), "HEAD"],
                       check=True)
        preserved = (ledger, old_slot / "active.json", self.database, identity, bundle)
        if late_claim:
            preserved += (live_binding,)
        before = [path.read_bytes() for path in preserved]
        if destination_number == 6:
            for number in (4, 5):
                ordinary = guardian.root / f"slot-{number}"
                (ordinary / "work").mkdir(parents=True)
                options.destination_slot = number
                with self.assertRaisesRegex(ValueError, "outside guardian dispatch"):
                    recovery.recover(guardian, options, 11)
            options.destination_slot = destination_number
            roster = self.root / "builder-roster.json"
            roster.write_text("{")
            with self.assertRaises(ValueError):
                recovery.recover(guardian, options, 11)
            roster.write_text('{"builder_capacity": 5}')
            admitted = guardian.builder_numbers
            guardian.builder_numbers = None
            with self.assertRaises(ValueError):
                recovery.recover(guardian, options, 11)
            guardian.builder_numbers = admitted
            guardian.signed_command.assert_not_called()
        guardian.expiry.retired.return_value = False
        with self.assertRaisesRegex(ValueError, "recovery fences"):
            recovery.recover(guardian, options, 11)
        guardian.expiry.retired.return_value = True
        loop.mkdir(mode=0o700)
        (loop / "sentinel").write_text("pre-existing state")
        for check in (True, False):
            options.check = check
            with self.assertRaisesRegex(ValueError, "recovery fences"):
                recovery.recover(guardian, options, 11)
        options.check = True
        self.assertEqual((loop / "sentinel").read_text(), "pre-existing state")
        (loop / "sentinel").unlink()
        loop.rmdir()
        for busy in (destination / "supervisor.pid", old_slot / "coordinator-reservation.json",
                     destination / "coordinator-reservation.json"):
            busy.write_text("789")
            with self.assertRaisesRegex(ValueError, "recovery fences"):
                recovery.recover(guardian, options, 11)
            busy.unlink()
        peer = guardian.root / ("slot-3" if destination_number == 4 else "slot-5")
        peer.mkdir(exist_ok=True)
        (peer / "supervisor.pid").write_text("190")
        (peer / "guardian-slot.json").write_text(json.dumps({
            "supervisor_pid": 190, "supervisor_birth": "peer birth", "owner": self.old["owner"],
        }))
        guardian.expiry.process_birth.return_value = "peer birth"
        with self.assertRaisesRegex(ValueError, "recovery fences"):
            recovery.recover(guardian, options, 11)
        (peer / "active.json").write_text("{}")
        (peer / "guardian-slot.json").write_text(json.dumps({
            "supervisor_pid": 190, "supervisor_birth": "peer birth", "owner": self.expected["owner"],
        }))
        recovery.recover(guardian, options, 11)
        (peer / "supervisor.pid").unlink()
        (peer / "identity-peer.json").write_text("{}")
        selector = guardian.selected.side_effect
        guardian.selected.side_effect = lambda slot, number: (
            {"public_key": self.old["owner"]} if slot == peer else selector(slot, number)
        )
        with self.assertRaisesRegex(ValueError, "recovery fences"):
            recovery.recover(guardian, options, 11)
        guardian.selected.side_effect = selector
        receipt = self.receipt
        self.receipt = None
        with self.assertRaisesRegex(ValueError, "successor release"):
            recovery.recover(guardian, options, 11)
        self.receipt = receipt
        if held:
            with unittest.mock.patch.dict(retired_view_overrides, {"evidence": "unmatched checkpoint"}):
                with self.assertRaisesRegex(ValueError, "current signed detached view"):
                    recovery.recover(guardian, options, 11)
            for key, wrong in (("released", False), ("next_owner", "0" * 64),
                               ("generation", self.old["generation"]), ("owner", self.old["owner"])):
                with self.subTest(key=key):
                    with unittest.mock.patch.dict(receipt, {key: wrong}):
                        with self.assertRaisesRegex(ValueError, "successor release"):
                            recovery.recover(guardian, options, 11)
            with unittest.mock.patch.object(guardian.expiry, "settled", return_value=False):
                with self.assertRaisesRegex(ValueError, "turn journals"):
                    recovery.recover(guardian, options, 11)
            with unittest.mock.patch.object(recovery, "retained_terminal_activity",
                                            return_value=[{"sha256": options.terminal_row_sha256[0]}]):
                with self.assertRaisesRegex(ValueError, "approved terminal rows"):
                    recovery.recover(guardian, options, 11)
            with unittest.mock.patch.object(recovery, "held_checkpoint_matches", return_value=False):
                with self.assertRaisesRegex(ValueError, "successor release"):
                    recovery.recover(guardian, options, 11)
            options.check = False
            for field, invalid, error in (
                ("generation", "0" * 64, "generation or operation"),
                ("operation", "f" * 64 + "\n", "generation or operation"),
                ("successor_claim", "0" * 64, "successor release"),
                ("successor_generation", "0" * 64, "successor release"),
                ("successor_owner", "0" * 64, "successor enrollment"),
                ("successor_next_owner", "0" * 64, "successor release"),
            ):
                with self.subTest(field=field), unittest.mock.patch.object(options, field, invalid):
                    with self.assertRaisesRegex(ValueError, error):
                        recovery.recover(guardian, options, 11)
                    self.assertFalse(os.path.lexists(loop))
            options.check = True
            guardian.start_idle.assert_not_called()
            self.assertFalse((old_slot / recovery.RESERVATION).exists())
            self.assertFalse((destination / recovery.RESERVATION).exists())
        if late_claim:
            claim_visible = True
            for check in (True, False):
                options.check = check
                with self.assertRaisesRegex(ValueError, "original turn journals are unsettled"):
                    recovery.recover(guardian, options, 11)
                self.assertFalse((old_slot / recovery.RESERVATION).exists())
                self.assertFalse((destination / recovery.RESERVATION).exists())
                self.assertEqual([path.read_bytes() for path in preserved], before)
                guardian.start_idle.assert_not_called()
            options.check = True
            claim_visible = False
        recovery.recover(guardian, options, 11)
        guardian.start_idle.assert_not_called()
        self.assertFalse(os.path.lexists(loop))
        self.assertFalse((old_slot / recovery.RESERVATION).exists())
        self.assertFalse((destination / recovery.RESERVATION).exists())
        self.assertFalse((destination / recovery.ADMISSION).exists())
        self.assertEqual([path.read_bytes() for path in preserved], before)
        options.check = False
        if loop_conflict and held:
            def keeper_alive(slot):
                if (slot / recovery.RESERVATION).exists():
                    loop.mkdir(mode=0o700)
                    (loop / "sentinel").write_text("late conflict")
                return True

            guardian.keeper_alive.side_effect = keeper_alive
            with self.assertRaises(FileExistsError):
                recovery.recover(guardian, options, 11)
            self.assertEqual((loop / "sentinel").read_text(), "late conflict")
        elif loop_conflict:
            launch_once = recovery.launch_once

            def reserve(marker, evidence, launch):
                def after_reservation():
                    if marker.parent == destination:
                        loop.mkdir(mode=0o700)
                        (loop / "sentinel").write_text("late conflict")
                    return launch()

                return launch_once(marker, evidence, after_reservation)

            with unittest.mock.patch.object(recovery, "launch_once", side_effect=reserve):
                with self.assertRaisesRegex(ValueError, "reserved slot evidence changed"):
                    recovery.recover(guardian, options, 11)
            self.assertEqual((loop / "sentinel").read_text(), "late conflict")
        elif late_claim:
            with self.assertRaisesRegex(ValueError, "retained journals or activity changed"):
                recovery.recover(guardian, options, 11)
            self.assertFalse(os.path.lexists(loop))
        elif lose_receipt:
            with self.assertRaisesRegex(ValueError, "signed release evidence changed"):
                recovery.recover(guardian, options, 11)
            self.assertFalse(os.path.lexists(loop))
        else:
            self.assertEqual(recovery.recover(guardian, options, 11)["supervisor_pid"], 456)
        if lose_receipt or loop_conflict or late_claim:
            guardian.start_idle.assert_not_called()
            self.assertEqual((old_slot / recovery.RESERVATION).read_bytes(),
                             (destination / recovery.RESERVATION).read_bytes())
            self.assertFalse((destination / recovery.ADMISSION).exists())
        with self.assertRaisesRegex(ValueError, "recovery fences"):
            recovery.recover(guardian, options, 11)
        self.assertEqual([path.read_bytes() for path in preserved], before)
        if lose_receipt or loop_conflict or late_claim:
            return
        launch_identity = {"public_key": self.old["owner"], "state": str(state)}
        self.assertEqual(stat.S_IMODE(loop.stat().st_mode), 0o700)
        self.assertEqual(loop.stat().st_uid, os.getuid())
        if held:
            self.assertEqual((destination / recovery.ADMISSION).read_bytes(),
                             (destination / recovery.RESERVATION).read_bytes())
            token = guardian.start_idle.call_args.args[2]["detached_launch_token"]
            launch_identity["detached_launch_token"] = token
        guardian.start_idle.assert_called_once_with(destination, destination_number, launch_identity)
        if held:
            self.assertEqual(guardian.expiry.settled.call_args.kwargs, {})
            reservation = json.loads((destination / recovery.RESERVATION).read_text())
            self.assertEqual(reservation["held_launch_sha256"], sha256(token.encode()).hexdigest())
            self.assertEqual(reservation["successor_next_owner"], options.successor_next_owner)
            self.assertEqual([row["sha256"] for row in reservation["terminal_activity"]],
                             options.terminal_row_sha256)
        else:
            self.assertFalse((destination / recovery.ADMISSION).exists())


class Installer(unittest.TestCase):
    def test_install_repeat_separate_slot_fence_and_rollback(self):
        repository = Path(__file__).resolve().parents[1]
        installer = repository / "deploy/native-pool/install-detached-reassignment.py"
        runtime = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        guardian = runtime / "guardian.py"
        baseline = """from pathlib import Path
root = Path(__file__).resolve().parent
visited = []

def tick(n,now):
    slot=root/f'slot-{n}'
    visited.append(slot.name)
"""
        guardian.write_text(baseline)
        launcher = runtime / "launch.py"
        launch_baseline = """from builder_roster import LEGACY_COUNT, admitted_slot, lock_launch
number=admitted_slot(root,slot)
if number>LEGACY_COUNT:
    lock=lock_launch(slot)
"""
        launcher.write_text(launch_baseline)
        shutil.copyfile(repository / "integrations/native-pool/expired_reassignment.py",
                        runtime / "expired_reassignment.py")

        def install(*args, check=True):
            return subprocess.run(
                [sys.executable, "-B", str(installer), str(runtime), *args],
                capture_output=True, check=check,
            )

        install()
        first = guardian.read_bytes()
        first_launcher = launcher.read_bytes()
        self.assertIn(b"number=launch_slot(root,slot,ordinary)", first_launcher)
        self.assertIn(b"detached launch already published a supervisor", first_launcher)
        install()
        self.assertEqual(launcher.read_bytes(), first_launcher)
        self.assertEqual(guardian.read_bytes(), first)
        self.assertTrue((runtime / "detached_reassignment.py").is_file())
        slot = runtime / "slot-2"
        slot.mkdir()
        reservation = slot / recovery.RESERVATION
        reservation.write_text("partial reservation")
        namespace = {"__file__": str(guardian)}
        exec(compile(first, str(guardian), "exec"), namespace)
        for number in (1, 2, 3):
            namespace["tick"](number, 10)
        self.assertEqual(namespace["visited"], ["slot-1", "slot-3"])
        self.assertNotEqual(install("--rollback", check=False).returncode, 0)
        self.assertEqual(guardian.read_bytes(), first)
        reservation.unlink()
        install("--rollback")
        self.assertEqual(guardian.read_text(), baseline)
        self.assertEqual(launcher.read_text(), launch_baseline)
        self.assertFalse((runtime / "detached_reassignment.py").exists())


class SignedRelease(unittest.TestCase):
    def test_exact_receipt_and_next_ordinary_claim(self):
        self.exercise_release(hold=False)

    def test_exact_held_receipt_is_readable_only_by_successor(self):
        self.exercise_release(hold=True)

    def signed_host(self):
        mode = os.environ.get("DETACHED_RECOVERY_TEST_HOST")
        if not mode:
            self.skipTest("select a disposable signed host")
        from qa.run import native, worker

        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        cli = Path(os.environ["DETACHED_RECOVERY_TEST_CLI"]).resolve(strict=True)
        env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
        env.update(HOME=str(root), XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"))
        if mode == "native":
            host = native(root / "server", executable=os.environ["DETACHED_RECOVERY_TEST_NATIVE"], environment=env)
        elif mode == "workerd":
            host = worker(root / "server", config=os.environ.get("DETACHED_RECOVERY_TEST_WORKER_CONFIG"))
        else:
            self.fail("use native or workerd")
        origin = self.enterContext(host)
        env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT="tixology")

        def call(actor, *args, body=None, cwd=root, check=True, isolated_state=None):
            return subprocess.run(
                [str(cli), *args], cwd=cwd,
                env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}",
                     **({"XDG_STATE_HOME": str(isolated_state)} if isolated_state else {})},
                input=json.dumps(body) if body is not None else None,
                capture_output=True, text=True, timeout=12, check=check,
            )

        def request(actor, method, route, body=None):
            args = ("--json", "-") if body is not None else ()
            return json.loads(call(actor, "request", method, route, *args, body=body).stdout)

        return root, cli, origin, env, call, request

    def test_four_historical_activity_rows_have_one_effect(self):
        root, cli, origin, env, call, request = self.signed_host()
        from qa.agent_activity import Outbox, send_action

        signer = call(1, "pubkey").stdout.strip()
        request(1, "POST", "/bootstrap", {"recipient": signer})
        for ticket in ("historical", "slot-occupant"):
            request(1, "POST", "/nodes", {
                "id": ticket, "path": f"/task/recovery/{ticket}/", "title": ticket,
            })
        route = "/tasks/historical"
        status_route = "/tasks/slot-occupant/status"
        actions = f"{route}/actions"
        old = request(1, "POST", f"{route}/claim", {"lease_seconds": 300})
        observed_at = int(time.time())
        scope = (origin, signer, "tixology")
        box = Outbox(root / "outbox", "b" * 32)
        run = box.begin(*scope, "historical", old["generation"], "codex", now=observed_at)

        def send(path, body):
            with unittest.mock.patch.dict(os.environ, TIXOLOGY_TURN_WORKSPACE=str(root)):
                return send_action(str(cli), origin, scope[2], {**env, "TIXOLOGY_SECRET_KEY": f"{1:064x}"},
                                   time.monotonic() + 10, path, body)

        self.assertTrue(box.flush(*scope, send, run=run))
        with box.database() as db:
            db.execute("UPDATE sqlite_sequence SET seq=5893 WHERE name='queue'")
        for command in ("rev_parse", "status", "rev_parse"):
            self.assertTrue(box.record(run, [("git_command", {
                "operation": command, "outcome": "success", "elapsed_ms": 1,
            })], observed_at))
        box.end(run, "success", now=observed_at)
        with box.database() as db:
            rows = db.execute("SELECT sequence, body FROM queue WHERE sequence >= 5894 ORDER BY sequence").fetchall()
            registration, = db.execute("SELECT body FROM queue WHERE kind='registration'").fetchone()
        self.assertEqual([sequence for sequence, _ in rows], [5894, 5895, 5896, 5897])
        bodies = [json.loads(body) for _, body in rows]

        def lose_response(path, body):
            self.assertEqual((path, body), (actions, bodies[0]))
            self.assertEqual(send(path, body), ("accepted", None))
            return "pending", "transport_unavailable"

        self.assertFalse(box.flush(*scope, lose_response, run=run))
        page_route = f"{actions}?run_id={run}&limit=100"
        committed = request(1, "GET", page_route)
        later = request(1, "POST", f"{route}/force", {"lease_seconds": 300})
        occupant = request(1, "POST", "/tasks/slot-occupant/claim", {"lease_seconds": 300})
        self.assertEqual(len({claim["generation"] for claim in (old, later, occupant)}), 3)
        later_status = request(1, "GET", f"{route}/status")
        live_status = request(1, "GET", status_route)
        self.assertEqual((live_status["status"], live_status["generation"]),
                         ("claimed", occupant["generation"]))

        self.assertTrue(box.flush(*scope, send, run=run))
        self.assertEqual(box.deliveries(run)[-4:],
                         [("git_command", "accepted", None),
                          *[(kind, "undelivered", "action_stale_claim")
                            for kind in ("git_command", "git_command", "run_end")]])
        changed_binding = {**json.loads(registration), "generation": later["generation"]}
        self.assertEqual(send(f"{actions}/runs", changed_binding),
                         ("undelivered", "action_registration_conflict"))
        for body in bodies[1:]:
            self.assertEqual(send(actions, body), ("undelivered", "action_stale_claim"))
        before = box.path.read_bytes()
        self.assertTrue(box.flush(*scope, Mock(side_effect=AssertionError("terminal row replay"))))
        self.assertEqual(box.path.read_bytes(), before)
        self.assertEqual(request(1, "GET", f"{route}/status"), later_status)
        self.assertEqual(request(1, "GET", status_route), live_status)
        page = request(1, "GET", page_route)
        self.assertEqual(page, committed)
        self.assertIs(page["has_more"], False)
        self.assertEqual([event["event_id"] for event in page["actions"][1:]],
                         [bodies[0]["events"][0]["event_id"]])
        self.assertTrue(all(event["binding"]["generation"] == old["generation"] for event in page["actions"]))

    def exercise_release(self, *, hold):
        root, _, _, _, call, request = self.signed_host()
        signers = {actor: call(actor, "pubkey").stdout.strip() for actor in (1, 2, 3)}
        request(1, "POST", "/bootstrap", {"recipient": signers[1]})
        for ticket, priority in (("predecessor", 10), ("ordinary", 0)):
            request(1, "POST", "/nodes", {
                "id": ticket, "path": f"/task/recovery/{ticket}/", "title": ticket, "priority": priority,
            })
        for actor in (2, 3):
            request(1, "POST", "/grants", {
                "id": f"builder-{actor}", "parent_id": "root-task", "recipient": signers[actor],
                "branch": "/task/recovery/", "actions": ["read", "claim", "suggest"], "delegable": False,
            })
        first = json.loads(call(2, "claim-next", "--lease-seconds", "2").stdout)
        first_status = json.loads(call(2, "status", "predecessor").stdout)
        time.sleep(max(0, first_status["expires_at"] + 1 - time.time()))
        successor = json.loads(call(3, "claim-next", "--lease-seconds", "60").stdout)
        self.assertEqual(first["task"]["id"], successor["task"]["id"])
        self.assertEqual(successor["task"]["id"], "predecessor")
        expected = dict(owner=signers[3], claim_id=successor["claim_id"],
                        generation=successor["generation"], revision=successor["revision"],
                        operation_id="f" * 64, artifact_head="1" * 40)
        route = "/tasks/predecessor/detached-review"
        evidence = "Disposable recovery test"
        if hold:
            head = expected["artifact_head"]
            expected.update(artifact_head=None, next_owner=signers[1])
            evidence = (f"Verified shared Git checkpoint: /fixture/predecessor/{successor['generation']}/{head}.bundle "
                        f"(head {head}, SHA-256 {'b' * 64}).")
        action = "hold" if hold else "submit"
        submitted = request(3, "POST", f"{route}/{action}", {
            **{key: value for key, value in expected.items() if key != "owner"},
            "token": successor["token"], "evidence": evidence,
        })
        receipt_route = f"{route}/receipts/{expected['operation_id']}"
        receipt = request(3, "GET", receipt_route)
        self.assertEqual(receipt, submitted)
        denied = call(2, "request", "GET", receipt_route, check=False)
        self.assertIn("HTTP 404", denied.stderr)
        status = json.loads(call(2, "status", "predecessor").stdout)
        old = dict(ticket="predecessor", owner=signers[2], generation=first["generation"],
                   path=first_status["path"], expires_at=first_status["expires_at"], claim=first["claim_id"])
        self.assertTrue(recovery.exact_release(old, expected, status, receipt, int(time.time()), hold=hold))
        if hold:
            view = request(3, "GET", route)
            self.assertEqual(request(2, "GET", route), view)
            self.assertFalse(recovery.exact_release(old, expected, status, view, int(time.time()), hold=True))
        checkout = root / "isolated"
        repository = root / "repository"
        subprocess.run(["git", "init", "-q", str(repository)], check=True)
        subprocess.run([
            "git", "-C", str(repository), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
            "commit", "--allow-empty", "-qm", "Fixture checkout",
        ], check=True)
        subprocess.run([
            "git", "-C", str(repository), "worktree", "add", "-q", "--detach", str(checkout),
        ], check=True)
        ordinary = json.loads(call(
            2, "claim-next", "--lease-seconds", "60", cwd=checkout, isolated_state=root / "isolated-state",
        ).stdout)
        self.assertEqual(ordinary["task"]["id"], "ordinary")
        self.assertFalse(ordinary["resumed"])


if __name__ == "__main__":
    unittest.main()
