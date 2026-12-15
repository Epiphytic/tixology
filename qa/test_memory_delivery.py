"""Synthetic checks for the live memory adapter."""

from hashlib import sha256
import json
import sys
import tempfile
import unittest
from pathlib import Path
from time import monotonic
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"
sys.path.insert(0, str(SCRIPTS))

from memory_delivery import deliver_page, delivery_policy
from memory_hook import assignment_phase
from notification_delivery import Audience, Change, DeliveryLedger


class MemoryDeliveryTests(unittest.TestCase):
    def test_exact_read_and_recheck_before_delivering_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            ledger = DeliveryLedger(Path(temporary) / "state", workspace=Path(temporary))
            audience = Audience("https://example.test/projects/fixture", "1" * 64)
            candidate = dict(id="fixture-memory", meaningful_revision=2, reason="critical",
                             origin_session="2" * 64, revision_session="3" * 64,
                             criticality="critical", meaningful_at=100)
            record = dict(candidate, format="memory-v1", body="Use the fixture test.",
                          published_at=90, evidence=["fixture evidence"])
            scope = {"tickets": ["fixture-task"], "files": ["src/lib.rs"]}
            calls = []

            def request(*args, body=None):
                calls.append((args, body))
                if args == ("learn", "read", "fixture-memory", "--json"):
                    return record
                return dict(format="memory-delivery-eligibility-v1", session=audience.session,
                            candidates=[candidate], next_cursor=None)

            deadline = monotonic() + 3
            first, cursor = deliver_page(ledger, audience, scope, None, request, deadline=deadline)
            self.assertIsNone(cursor)
            self.assertEqual(first[0]["body"], record["body"])
            self.assertEqual(first[0]["evidence"], record["evidence"])
            self.assertEqual(calls[-1][1], {"scope": scope, "ids": ["fixture-memory"]})
            self.assertEqual(deliver_page(ledger, audience, scope, None, request, deadline=deadline)[0], [])
            self.assertEqual(sum(args[:2] == ("learn", "read") for args, _ in calls), 1)

    def test_threshold_policy_and_capped_attempts(self):
        with tempfile.TemporaryDirectory() as temporary:
            ledger = DeliveryLedger(Path(temporary) / "state", workspace=Path(temporary))
            audience = Audience("https://example.test/projects/fixture", "1" * 64)
            metadata = dict(meaningful_revision=2, reason="score_threshold", origin_session="2" * 64,
                            revision_session="3" * 64, criticality="high", meaningful_at=100)
            first, second = [dict(metadata, id=id_) for id_ in ("first", "second")]
            scope = {"tickets": ["fixture-task"]}
            policy = {"threshold": 52}
            calls = []

            def request(*args, body=None):
                if args[:2] == ("learn", "read"):
                    calls.append(args[2])
                    row = first if args[2] == "first" else second
                    return dict(row, format="memory-v1", body="Run check.", published_at=90, evidence=[])
                self.assertEqual(body["policy"], policy)
                candidates = [first, second] if "ids" not in body else (
                    [] if body["ids"] == ["first"] else [second]
                )
                return dict(format="memory-delivery-eligibility-v1", session=audience.session,
                            candidates=candidates, next_cursor="later" if "ids" not in body else None)

            deadline = monotonic() + 3
            self.assertEqual(deliver_page(ledger, audience, scope, None, request, policy=policy,
                                          deadline=deadline), ([], None))
            self.assertEqual(calls, ["first"])
            notices, cursor = deliver_page(ledger, audience, scope, None, request, policy=policy, deadline=deadline)
            self.assertEqual([notice["id"] for notice in notices], ["second"])
            self.assertIsNone(cursor)
            self.assertEqual(calls, ["first", "second"])

    def test_policy_bounds_and_verified_phase(self):
        self.assertEqual(delivery_policy('{"brand_new_seconds":0,"threshold":100}'),
                         {"brand_new_seconds": 0, "threshold": 100})
        for bad in ('false', '{"threshold":true}', '{"brand_new_seconds":86401}', '{"other":7}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                delivery_policy(bad)

        with tempfile.TemporaryDirectory() as temporary:
            snapshot = Path(temporary) / "context.json"

            def phase(value):
                raw = json.dumps({"task": {"phase_id": value}}).encode()
                snapshot.write_bytes(raw)
                return assignment_phase({"context": str(snapshot), "context_sha256": sha256(raw).hexdigest()})

            self.assertEqual(phase("fixture-phase"), "fixture-phase")
            self.assertIsNone(phase(None))
            with self.assertRaises(ValueError):
                phase("foreign/project")

    def test_metadata_exhausting_hook_deadline_does_not_consume_attempts(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            ledger = DeliveryLedger(directory / "state", workspace=directory, clock=lambda: 1000)
            audience = Audience("https://example.test/projects/fixture", "1" * 64)
            candidate = dict(id="fixture-memory", meaningful_revision=2, reason="critical",
                             origin_session="2" * 64, revision_session="3" * 64,
                             criticality="critical", meaningful_at=100)
            scope = {"tickets": ["fixture-task"]}
            after = "earlier"
            report = dict(format="memory-delivery-eligibility-v1", session=audience.session,
                          candidates=[candidate], next_cursor="fixture-memory")
            elapsed = 0.0
            reads = []

            def request(*args, body=None):
                if args[:2] == ("learn", "read"):
                    reads.append(args[2])
                    return dict(candidate, format="memory-v1", body="Run check.", published_at=90, evidence=[])
                return report

            with patch("memory_delivery.monotonic", side_effect=lambda: elapsed):
                for remaining in (0.0, 0.1, 0.2):
                    elapsed = 1.0 - remaining
                    self.assertEqual(deliver_page(ledger, audience, scope, after, request,
                                                  page=report, deadline=1.0), ([], after))
                self.assertEqual(deliver_page(ledger, audience, scope, after, request,
                                              page=dict(report, candidates=[]), deadline=1.0), ([], after))
                self.assertEqual(reads, [])
                change = Change("memory", candidate["id"], 2, "2" * 64, "3" * 64)
                self.assertIsNone(ledger.retry_at(audience, change))
                elapsed = 0.0
                notices, cursor = deliver_page(ledger, audience, scope, after, request,
                                                page=report, deadline=1.0)
                self.assertEqual([notice["id"] for notice in notices], ["fixture-memory"])
                self.assertEqual(cursor, after)
                self.assertEqual(reads, ["fixture-memory"])
