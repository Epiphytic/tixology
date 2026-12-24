"""Reconcile actual listener output with independent assignment pins."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/".devcontainer/tix-ci"))
import shadow


class Observations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pin = dict(run="q", attempt=1, job="j", repository="repo", head="a"*40,
                        tree="b"*40, plan_sha256="c"*64, ticket="issue", revision=2,
                        platform="linux/arm64", image="sha256:"+"d"*64)
        req = dict(self.pin, request_id="q")
        offer = dict(request=req, attempt=1, assignment=dict(run="j", binding=self.pin))
        marks = {name: (i*10**9, i*10**9) for i, name in
                 enumerate(("assigned", "started", "finished", "released"))}
        shadow.export(self.root, offer, marks, "cancelled")
        self.events = (self.root/"shadow-events.jsonl").read_bytes().splitlines()
        self.costs = (self.root/"shadow-costs.jsonl").read_bytes().splitlines()

    def report(self, pins=None):
        from observations import reconcile
        return reconcile([json.dumps(p).encode() for p in pins or [self.pin]],
                         self.events, self.costs)

    def test_real_export_duplicate_and_missing_retry(self):
        self.events = self.events[::-1]*2
        self.costs *= 2
        result = self.report([self.pin, dict(self.pin, attempt=2, job="retry")])
        self.assertEqual(result["expected"], 2)
        self.assertEqual(result["outcomes"], {"cancelled": 1})
        self.assertEqual(result["known_slot_seconds"], 3)
        self.assertEqual(result["runner_seconds"], 1)
        self.assertEqual(result["reservation_to_runner_seconds"], 1)
        self.assertEqual(result["missing"], 1)
        self.assertNotIn("issue", json.dumps(result))

    def test_invalid_join_cannot_contribute(self):
        for index, change in [(0, dict(head="f"*40)), (1, dict(parents=["j:finished"])),
                              (1, dict(clock="other")), (2, dict(monotonic_ns=1)),
                              (2, dict(outcome="pending")), (0, dict(revision=True))]:
            with self.subTest(change=change):
                original = self.events[index]
                self.events[index] = json.dumps(dict(json.loads(original), **change)).encode()
                self.assertEqual(self.report()["invalid"], 1)
                self.assertEqual(self.report()["known_slot_seconds"], 0)
                self.events[index] = original

    def test_partial_corrupt_and_unmatched(self):
        self.events.pop()
        self.events += [b"secret", b'{"run":"a","run":"q"}', b'[]',
                        json.dumps(dict(json.loads(self.events[0]), job="other")).encode()]
        result = self.report()
        self.assertEqual((result["partial"], result["malformed"], result["unmatched"]), (1,3,1))
        self.assertEqual(result["known_slot_seconds"], 3)
        self.assertEqual(result["outcomes"], {})

    def test_cost_conflict_and_inconsistent_period(self):
        original = self.costs[0]
        for change in [dict(quantity=0), dict(quantity=float("nan")), dict(meter="x"),
                       dict(period=None), dict(quantity=3, unit="other")]:
            self.costs = [json.dumps(dict(json.loads(original), **change)).encode()]
            self.assertEqual(self.report()["known_slot_seconds"], 0)
        self.costs = [original, json.dumps(dict(json.loads(original), quantity=2)).encode()]
        self.assertEqual(self.report()["invalid"], 1)

    def test_conflicting_event_or_inventory(self):
        self.events.append(json.dumps(dict(json.loads(self.events[-1]), outcome="success")).encode())
        self.assertEqual(self.report()["invalid"], 1)
        with self.assertRaises(ValueError):
            self.report([self.pin, dict(self.pin, tree="f"*40)])

    def test_clock_step_and_unknown_cost(self):
        self.costs = [json.dumps(dict(json.loads(self.costs[0]), quantity=None, period=None)).encode()]
        self.assertEqual(self.report()["unknown_slots"], 1)
        self.events[1] = self.events[1].replace(b"01.000000000Z", b"01.100000001Z")
        self.assertEqual(self.report()["invalid"], 1)
        self.events = []
        self.assertEqual(self.report()["partial"], 1)

    def test_cli_pins_inventory_without_echo(self):
        import hashlib
        import subprocess
        pin = self.root/"pins"
        cmd = [sys.executable, "-B", str(Path(__file__).with_name("observations.py")),
               str(pin), str(self.root)]
        for data, ok in [(b"", False), (b"private", False), (json.dumps(self.pin).encode(), True)]:
            pin.write_bytes(data)
            for digest in ("0"*64, hashlib.sha256(data).hexdigest()):
                reply = subprocess.run(cmd+[digest], capture_output=True)
                self.assertEqual(reply.returncode == 0, ok and digest != "0"*64)
                self.assertNotIn(b"private", reply.stderr+reply.stdout)

    def test_missing_schema_fields_invalidate_attempt(self):
        for stream, field in [(self.events,"pool"), (self.events,"gap"), (self.costs,"rate")]:
            with self.subTest(field=field):
                original = stream[0]
                row = json.loads(original)
                del row[field]
                stream[0] = json.dumps(row).encode()
                self.assertEqual(self.report()["invalid"], 1)
                stream[0] = original
