"""Exercise simulation receipt uniqueness independently of host startup."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from composable_approval import ClosedWindow, DecisionJournal, HeldConflict, require_loopback


class ArtifactTrialJournal(unittest.TestCase):
    def test_reconciles_the_same_signed_bytes_and_holds_a_conflict(self):
        with TemporaryDirectory(prefix="tix-approval-journal-") as directory:
            journal = Path(directory) / "trial.sqlite"
            host = {"receipt": None, "writes": 0}
            receipt = b'{"outcome":"approved","id":"proposal"}'

            def lost_reply():
                host["writes"] += 1
                host["receipt"] = receipt
                raise ConnectionError("reply lost after host commit")

            def must_not_write():
                self.fail("a durable approval was submitted again")

            with self.assertRaises(ConnectionError):
                with DecisionJournal(journal) as ledger:
                    ledger.apply("proposal", b"exact signed envelope", lambda: host["receipt"], lost_reply)
            with DecisionJournal(journal) as restarted:
                self.assertEqual(restarted.apply("proposal", b"exact signed envelope", lambda: host["receipt"], must_not_write), receipt)
                self.assertEqual(restarted.apply("proposal", b"exact signed envelope", lambda: host["receipt"], must_not_write), receipt)
                with self.assertRaises(HeldConflict):
                    restarted.apply("proposal", b"different valid envelope", lambda: host["receipt"], must_not_write)
                self.assertEqual(restarted.counts(), (1, 1))
            self.assertEqual(host["writes"], 1)

    def test_pending_conflict_remains_held_after_restart(self):
        with TemporaryDirectory(prefix="tix-approval-conflict-") as directory:
            journal = Path(directory) / "trial.sqlite"
            pending = lambda: None

            def unavailable():
                raise ConnectionError("host unavailable before POST")

            def must_not_write():
                self.fail("a pending operation in conflict was posted")

            with DecisionJournal(journal) as ledger:
                with self.assertRaises(ConnectionError):
                    ledger.apply("operation", b"first original envelope", pending, unavailable)
            with DecisionJournal(journal) as restarted:
                with self.assertRaises(HeldConflict):
                    restarted.apply("operation", b"different valid envelope", pending, must_not_write)
            with DecisionJournal(journal) as restarted:
                with self.assertRaises(HeldConflict):
                    restarted.apply("operation", b"first original envelope", pending, must_not_write)
                self.assertEqual(restarted.counts(), (0, 1))

    def test_closed_window_has_no_post_path_or_unknown_intent(self):
        with TemporaryDirectory(prefix="tix-approval-expiry-") as directory:
            journal = Path(directory) / "trial.sqlite"

            def missing():
                raise ConnectionError("host was not reached")

            with DecisionJournal(journal) as ledger:
                with self.assertRaises(ConnectionError):
                    ledger.apply("operation", b"verified bytes", lambda: None, missing,
                                 choice="approve", verified_at=100)
            with DecisionJournal(journal) as restarted:
                def unexpected(choice):
                    self.fail(f"unverified decision reached reconciliation: {choice}")

                with self.assertRaises(ClosedWindow):
                    restarted.recover("operation", b"different envelope", 120, unexpected)
                with self.assertRaises(ClosedWindow):
                    restarted.recover("operation", b"verified bytes", 99, unexpected)
                with self.assertRaises(ClosedWindow):
                    restarted.recover("operation", b"verified bytes", 120, lambda _: None)
                self.assertEqual(restarted.counts(), (0, 0))

    def test_requires_literal_http_loopback(self):
        self.assertEqual(require_loopback("http://127.0.0.1:12345"), "http://127.0.0.1:12345")
        for value in ("https://api.github.com", "http://localhost:3000", "http://127.0.0.1:1234/api",
                      "http://127.0.0.1:1234?key=x", "http://user@127.0.0.1:1234"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                require_loopback(value)


if __name__ == "__main__":
    unittest.main()
