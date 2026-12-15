"""Exercise durable notification delivery using an isolated plugin cache."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import os
import sqlite3
from statistics import median, quantiles
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
from time import perf_counter
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(os.environ["TIX_NOTIFICATION_TEST_PLUGIN"]) / "scripts"))

from notification_delivery import Audience, Change, DeliveryLedger, LedgerCapacityError


A = "a" * 64
B = "b" * 64
C = "c" * 64
SCOPE = "https://fixture.invalid/projects/example"
AUDIENCE = Audience(SCOPE, A)
PEER = Audience(SCOPE, B)
OTHER = Audience("https://other.invalid/projects/example", A)


def commit(origin, oid="e" * 40):
    return Change("commit", oid, 0, origin)


def memory(creator, editor, revision=1):
    return Change("memory", "memory-fixture", revision, creator, editor)


class NotificationDelivery(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="tix-delivery-test-")
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name) / "state"
        self.now = 1_000
        self.ledger = self.open()

    def open(self):
        return DeliveryLedger(self.directory, clock=lambda: self.now)

    def unexpected_access(self, *_):
        self.fail("a suppressed event reached the access check")

    def test_verified_sessions_sharing_a_signer_do_not_share_delivery(self):
        # A and B are distinct possession-bound handles from a single signer.
        own_commit = commit(A)
        own_creation = memory(A, A)
        own_edit = memory(B, A, 2)
        for event in (own_commit, own_creation, own_edit):
            self.assertIsNone(self.ledger.offer(AUDIENCE, event, self.unexpected_access))
        self.assertIsNotNone(self.ledger.offer(PEER, own_commit, lambda *_: True))
        self.assertIsNotNone(self.ledger.offer(PEER, own_creation, lambda *_: True))
        self.assertIsNone(self.ledger.offer(PEER, own_edit, self.unexpected_access))
        self.assertIsNotNone(self.ledger.offer(AUDIENCE, memory(B, B, 3), lambda *_: True))

    def test_unknown_and_conflicting_origins_do_not_get_ranked_or_authorized(self):
        missing = [commit(None), memory(None, B), memory(B, None)]
        for event in missing:
            self.assertFalse(self.ledger.screen(AUDIENCE, event))
            self.assertIsNone(self.ledger.offer(AUDIENCE, event, self.unexpected_access))
        self.assertFalse(self.ledger.screen(AUDIENCE, commit(A)))
        self.assertFalse(self.open().screen(AUDIENCE, commit(B)))
        self.assertFalse(self.open().screen(PEER, commit(A)))
        self.assertTrue(self.open().screen(OTHER, commit(B)))

    def test_race_receipt_restart_and_ambiguous_handoff(self):
        started = threading.Event()
        finish = threading.Event()
        event = commit(B)

        def authorize(*_):
            started.set()
            return finish.wait(5)

        with ThreadPoolExecutor() as pool:
            first = pool.submit(self.open().offer, AUDIENCE, event, authorize)
            self.assertTrue(started.wait(5))
            self.assertIsNone(self.open().offer(AUDIENCE, event, self.unexpected_access))
            finish.set()
            offer = first.result(timeout=5)
        self.assertEqual(self.open().status(AUDIENCE, offer), "offered")
        self.assertIsNone(self.open().offer(AUDIENCE, event, self.unexpected_access))
        self.assertFalse(self.open().confirm(PEER, offer))
        self.assertTrue(self.open().confirm(AUDIENCE, offer))
        self.assertTrue(self.open().confirm(AUDIENCE, offer))
        self.assertEqual(self.open().status(AUDIENCE, offer), "delivered")
        self.assertIsNone(self.open().offer(AUDIENCE, event, self.unexpected_access))

    def test_access_retry_is_bounded_and_rechecked_after_restart(self):
        event = memory(B, B)
        self.assertIsNone(self.ledger.offer(AUDIENCE, event, lambda *_: False))
        self.assertEqual(self.open().retry_at(AUDIENCE, event), self.now + 5)
        self.assertIsNone(self.open().offer(AUDIENCE, event, self.unexpected_access))
        self.now += 10
        self.assertIsNone(self.open().offer(AUDIENCE, event, lambda *_: None))
        self.now += 10
        self.assertIsNotNone(self.open().offer(AUDIENCE, event, lambda *_: True))
        event = memory(B, B, 2)
        for _ in range(3):
            self.assertIsNone(self.open().offer(AUDIENCE, event, lambda *_: None))
            self.now += 10
        self.assertIsNone(self.open().offer(AUDIENCE, event, self.unexpected_access))
        self.assertIsNone(self.open().retry_at(AUDIENCE, event))

    def test_expired_reservation_never_overrides_new_winner(self):
        event = commit(B)
        offered = []

        def slow(*_):
            self.now += 10
            offered.append(self.open().offer(AUDIENCE, event, lambda *_: True))
            return True

        self.assertIsNone(self.ledger.offer(AUDIENCE, event, slow))
        self.assertIsNotNone(offered[0])
        self.assertEqual(self.open().status(AUDIENCE, offered[0]), "offered")

    def test_cursor_and_receipts_are_session_scoped_and_relay_safe(self):
        self.assertEqual(self.ledger.cursor(AUDIENCE, "commit-feed"), 0)
        self.assertTrue(self.open().checkpoint(AUDIENCE, "commit-feed", 0, 10))
        self.assertFalse(self.ledger.checkpoint(AUDIENCE, "commit-feed", 0, 20))
        self.assertEqual(self.open().cursor(AUDIENCE, "commit-feed"), 10)
        self.assertEqual(self.ledger.cursor(PEER, "commit-feed"), 0)
        with self.assertRaises(ValueError):
            self.ledger.checkpoint(AUDIENCE, "commit-feed", 10, 9)
        event = commit(B)
        first = self.ledger.offer(AUDIENCE, event, lambda *_: True)
        self.assertIsNotNone(first)
        self.assertTrue(self.ledger.confirm(AUDIENCE, first))
        self.now += 31 * 86400
        self.assertIsNone(self.open().offer(AUDIENCE, event, self.unexpected_access))
        self.assertEqual(self.ledger.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        with closing(sqlite3.connect(self.ledger.path)) as db:
            data = "\n".join(db.iterdump())
        self.assertNotIn(event.subject, data)
        self.assertNotIn(A, data)
        self.assertNotIn(SCOPE, data)

    def test_process_exit_after_offer_does_not_reoffer(self):
        program = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from notification_delivery import Audience, Change, DeliveryLedger
ledger = DeliveryLedger(Path(sys.argv[2]), clock=lambda: 1000)
receipt = ledger.offer(Audience(sys.argv[3], 'a' * 64),
                       Change('commit', 'e' * 40, 0, 'b' * 64), lambda *_: True)
print(receipt, flush=True)
os._exit(0)
"""
        receipt = subprocess.check_output(
            [sys.executable, "-B", "-c", program, sys.path[0], str(self.directory), SCOPE],
            text=True, timeout=5,
        ).strip()
        self.assertEqual(self.open().status(AUDIENCE, receipt), "offered")
        self.assertIsNone(self.open().offer(AUDIENCE, commit(B), self.unexpected_access))

    def test_conflicting_relay_cancels_an_in_flight_offer(self):
        def authorize(*_):
            self.assertFalse(self.open().screen(PEER, commit(C)))
            return True

        self.assertIsNone(self.ledger.offer(AUDIENCE, commit(B), authorize))
        self.assertFalse(self.open().screen(AUDIENCE, commit(B)))

    def test_full_state_preserves_existing_deduplication(self):
        receipt = self.ledger.offer(AUDIENCE, commit(B), lambda *_: True)
        self.assertTrue(self.ledger.confirm(AUDIENCE, receipt))
        with patch("notification_delivery.MAX_BYTES", 48 * 1024):
            with self.assertRaises(LedgerCapacityError):
                for sequence in range(1, 1024):
                    self.ledger.offer(AUDIENCE, commit(B, f"{sequence:040x}"), lambda *_: True)
            self.assertLessEqual(self.ledger.path.stat().st_size, 48 * 1024)
            self.assertEqual(self.open().status(AUDIENCE, receipt), "delivered")
            self.assertIsNone(self.open().offer(AUDIENCE, commit(B), self.unexpected_access))
            self.assertTrue(self.open().retire(AUDIENCE))
            self.assertTrue(self.open().is_retired(AUDIENCE))
            fresh = Audience(SCOPE, C)
            self.assertIsNotNone(self.open().offer(fresh, commit(B), lambda *_: True))
            self.assertIsNone(self.open().offer(AUDIENCE, commit(B), self.unexpected_access))

    def test_retirement_reclaims_state_and_fences_old_audiences(self):
        retired = AUDIENCE
        event = commit(B)
        receipt = self.ledger.offer(retired, event, lambda *_: True)
        self.assertTrue(self.ledger.confirm(retired, receipt))
        self.assertTrue(self.ledger.checkpoint(retired, "feed", 0, 20))
        poison = commit(B, "f" * 40)
        self.assertTrue(self.ledger.screen(retired, poison))
        self.assertFalse(self.ledger.screen(PEER, commit(C, poison.subject)))
        self.assertTrue(self.ledger.screen(OTHER, poison))
        self.assertTrue(self.ledger.retire(retired))
        self.now += 31 * 86400
        reopened = self.open()
        self.assertIsNone(reopened.status(retired, receipt))
        self.assertFalse(reopened.confirm(retired, receipt))
        self.assertFalse(reopened.checkpoint(retired, "feed", 0, 50))
        self.assertFalse(reopened.screen(retired, event))
        self.assertIsNone(reopened.offer(retired, event, self.unexpected_access))
        self.assertIsNone(reopened.offer(PEER, poison, self.unexpected_access))
        self.assertIsNotNone(reopened.offer(OTHER, poison, lambda *_: True))
        self.assertIsNotNone(reopened.offer(Audience(SCOPE, C), event, lambda *_: True))

    def test_retirement_cancels_in_flight_offer_and_preserves_active_evidence(self):
        event = commit(B)
        self.assertTrue(self.ledger.screen(AUDIENCE, event))

        def authorize(*_):
            self.assertTrue(self.open().retire(PEER))
            return True

        third = Audience(SCOPE, C)
        other = commit(C, "1" * 40)
        self.assertIsNone(self.ledger.offer(PEER, other, authorize))
        self.assertFalse(self.open().checkpoint(PEER, "feed", 0, 1))
        # A has already seen the original attribution. Retiring B did not
        # remove it, and a conflicting relay still quarantines that change.
        self.assertFalse(self.open().screen(third, commit(C, event.subject)))
        self.assertIsNone(self.open().offer(AUDIENCE, event, self.unexpected_access))

    def test_workspaces_outside_git_and_in_home_dotfile_repo(self):
        home = self.directory.parent / "home"
        home.mkdir()
        workspace = home / "plain"
        workspace.mkdir()
        state = self.directory.parent / "external-state"
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(state), "HOME": str(home)}):
            self.assertEqual(DeliveryLedger.for_workspace(workspace).path.parent.parent.parent, state.resolve())
            subprocess.run(["git", "init", "-q", str(home)], check=True, timeout=5)
            with patch.dict(os.environ, {"XDG_STATE_HOME": str(home / ".local/state")}):
                ledger = DeliveryLedger.for_workspace(workspace)
                self.assertTrue(ledger.path.is_relative_to((home / ".local/state").resolve()))
                repo = home / "repo"
                subprocess.run(["git", "init", "-q", str(repo)], check=True, timeout=5)
                with self.assertRaises(ValueError):
                    DeliveryLedger(repo / "state", workspace=repo)
                with self.assertRaises(ValueError):
                    DeliveryLedger(home / ".git" / "state", workspace=workspace)
                with self.assertRaises(ValueError):
                    DeliveryLedger.for_workspace(home)

    def test_state_cannot_live_in_checkout(self):
        with self.assertRaises(ValueError):
            DeliveryLedger(Path.cwd() / "notification-data")


def profile():
    audiences = [Audience(SCOPE, f"{100 + i:064x}") for i in range(8)]
    durations = []
    with TemporaryDirectory(prefix="tix-notification-profile-") as state:
        directory = Path(state) / "private"
        ledger = DeliveryLedger(directory)
        for i in range(1, 1001):
            change = memory(B, B, i) if i % 2 else commit(B, f"{i:040x}")
            audience = audiences[i % len(audiences)]
            start = perf_counter()
            assert ledger.screen(audience, change)
            receipt = ledger.offer(audience, change, lambda *_: True)
            assert receipt and ledger.confirm(audience, receipt)
            durations.append((perf_counter() - start) * 1000)
        assert not DeliveryLedger(directory).offer(audience, change, lambda *_: True)
        p95 = quantiles(durations, n=20, method="inclusive")[-1]
        print(f"1000 candidates, 8 sessions, local mock access, median {median(durations):.2f} ms, "
              f"p95 {p95:.2f} ms, database {ledger.path.stat().st_size} bytes")


if __name__ == "__main__":
    if "--profile" in sys.argv:
        sys.argv.remove("--profile")
        profile()
    unittest.main()
