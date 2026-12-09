import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool"))
import slot_capacity
from slot_capacity import observe_slot, observe_slots, queue_alerts


class ReceiptHostTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(callable(getattr(slot_capacity, "host_alive", None)))

    def test_terminal_receipt_does_not_probe_a_reused_pid(self):
        probe = Mock(return_value="501 reused")
        observed = slot_capacity.host_alive({"state": "review_required", "pid": 142}, probe)
        self.assertIs(observed, False)
        probe.assert_not_called()

    def test_running_receipt_requires_a_comparable_identical_process(self):
        start = "501 original"
        running = {"state": "running", "pid": 142, "process_start": start}
        for current, expected in ((start, True), ("501 later", False), ("", False), (None, None)):
            with self.subTest(current=current):
                self.assertIs(slot_capacity.host_alive(running, Mock(return_value=current)), expected)

    def test_legacy_and_missing_receipts_keep_unknown_distinct_from_exit(self):
        legacy = {"state": "running", "pid": 142}
        self.assertIsNone(slot_capacity.host_alive(legacy, Mock(return_value="501 later")))
        self.assertIs(slot_capacity.host_alive(legacy, Mock(return_value="")), False)
        for receipt in (None, {}, {"state": "running", "pid": True}):
            with self.subTest(receipt=receipt):
                probe = Mock()
                self.assertIsNone(slot_capacity.host_alive(receipt, probe))
                probe.assert_not_called()


class ProcessIdentityTests(unittest.TestCase):
    def test_plugin_and_observer_normalize_the_same_process_identity(self):
        scripts = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"
        self.assertTrue((scripts / "process_identity.py").is_file(), "plugin process probe is missing")
        with patch.object(sys, "path", [str(scripts), *sys.path]):
            from process_identity import process_start

        response = subprocess.CompletedProcess([], 0, "S  501 Tue Dec  8 17:16:35 2026\n", "")
        for read in (process_start, slot_capacity.process_start):
            with self.subTest(read=read), patch.dict(os.environ, {"TZ": "America/Vancouver"}), patch(
                "subprocess.run", return_value=response
            ) as run:
                self.assertEqual(read(142), "501 Tue Dec 8 17:16:35 2026")
            args, kwargs = run.call_args
            self.assertEqual(args[0][1:], ["-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", "142"])
            self.assertEqual(kwargs["env"].get("LC_ALL"), "C")
            self.assertEqual(kwargs["env"].get("TZ"), "UTC")

        for read in (process_start, slot_capacity.process_start):
            with self.subTest(read=read), patch("subprocess.run", return_value=response):
                self.assertEqual(read(1), "501 Tue Dec 8 17:16:35 2026")

        for read in (process_start, slot_capacity.process_start):
            for response, expected in (
                (subprocess.CompletedProcess([], 1, "", ""), ""),
                (subprocess.CompletedProcess([], 1, "", "permission denied"), None),
                (subprocess.CompletedProcess([], 0, "Z  501 Tue Dec  8 17:16:35 2026", ""), ""),
            ):
                with self.subTest(read=read, response=response), patch("subprocess.run", return_value=response):
                    self.assertEqual(read(142), expected)


class SlotCapacityTests(unittest.TestCase):
    def setUp(self):
        self.identity = {"public_key": "a" * 64}
        self.binding = {"ticket": "task-outside-subtree", "signer": "a" * 64,
                        "generation": "b" * 64}
        self.status = {"id": self.binding["ticket"], "status": "claimed",
                       "claimant": self.identity["public_key"],
                       "generation": self.binding["generation"], "expires_at": 200}
        self.local = Mock(return_value=(self.identity, self.binding, None))
        self.read = Mock(return_value=self.status)
        self.settled = Mock(return_value=True)
        self.states = {"ready": {"status": "open", "age_s": 180},
                       "foreign": {"status": "claimed", "age_s": 190}}

    def sample(self):
        return observe_slot(self.local, self.read, self.settled, lambda: 100)

    def test_three_occupied_across_branches(self):
        results = []
        for ticket in ("outside-a", "outside-b", "inside-c"):
            self.binding["ticket"] = ticket
            self.status["id"] = ticket
            results.append(self.sample())
        self.assertEqual([row["state"] for row in results], ["occupied"] * 3)
        self.assertEqual(queue_alerts(self.states, results, 100), [])

    def test_signed_settlement_and_unchanged_live_wait_prove_idle(self):
        self.local.return_value = (self.identity, self.binding, (32, "pending"))
        self.status["status"] = "completed"
        idle = self.sample()
        self.assertEqual(idle["state"], "idle")
        self.assertEqual(queue_alerts(self.states, [idle], 100), [])
        idle["ready"] = ["ready"]
        self.assertEqual(queue_alerts(self.states, [idle], 100),
                         [("ready", "open_for_3min_check_eligibility")])
        self.assertEqual(queue_alerts(self.states, [idle], 161), [])
        self.assertEqual(queue_alerts(self.states, [idle], 99), [])
        self.settled.return_value = False
        self.assertEqual(self.sample()["state"], "unknown")

    def test_signed_detached_release_proves_idle_after_handoff(self):
        self.local.return_value = (self.identity, self.binding, (32, "pending"))
        for state in ("awaiting_review", "reviewing", "held", "accepted"):
            with self.subTest(state=state):
                self.status["status"] = state
                self.settled.return_value = True
                self.assertEqual(self.sample()["state"], "idle")
                self.settled.return_value = False
                self.assertEqual(self.sample()["state"], "unknown")

    def test_quarantined_and_foreign_ready_do_not_wake_idle_slot(self):
        self.local.return_value = (self.identity, self.binding, (32, "pending"))
        self.status["status"] = "completed"
        idle = self.sample() | {"ready": ["different-ticket"]}
        ready_elsewhere = {"state": "occupied", "ready": ["ready"]}
        self.assertEqual(queue_alerts(self.states, [idle, ready_elsewhere], 100), [])

    def test_slot_uses_its_own_signed_ready_pages(self):
        with TemporaryDirectory() as tmp:
            pool = Path(tmp)
            slot = pool / "slot-3"
            binding = slot / "loop/claim-sample/binding.json"
            binding.parent.mkdir(parents=True)
            binding.write_text(json.dumps(self.binding))
            (slot / "supervisor.pid").write_text("32")
            guardian = Mock()
            guardian.builder_numbers.return_value = range(1, 4)
            guardian.selected.return_value = self.identity
            guardian.native_idle_path.return_value = "pending"
            guardian.active_native.return_value = True
            guardian.signed_status.return_value = self.status | {"status": "completed"}
            guardian.signed_command.side_effect = [
                [{"id": "different-ticket", "path": "/task/other/", "status": "ready"}],
                [{"id": "ready", "path": "/task/eligible/", "status": "ready"}],
            ]
            rows = observe_slots(pool, guardian, {"ready"}, lambda: 100)
            guardian.signed_command.assert_has_calls([
                call(self.identity, "ready"),
                call(self.identity, "ready", "--after", "/task/other/"),
            ])
            now = rows["slot-3"]["sampled_at"]
            self.assertEqual(queue_alerts(self.states, rows.values(), now),
                             [("ready", "open_for_3min_check_eligibility")])
            self.assertEqual(queue_alerts(self.states, rows.values(), now + 61), [])

            other = [{"id": "different-ticket", "path": "/task/other/", "status": "ready"}]
            for pages in ([other, []], [other, other], [RuntimeError()],
                          [[{"id": "ready", "status": "open"}]]):
                with self.subTest(pages=pages):
                    guardian.signed_command.side_effect = pages
                    rows = observe_slots(pool, guardian, {"ready"}, lambda: 100)
                    self.assertEqual(rows["slot-3"]["state"], "idle")
                    self.assertEqual(queue_alerts(self.states, rows.values(), 100), [])

    def test_slot_turnover_during_ready_read_discards_membership(self):
        self.status["status"] = "completed"
        self.local.return_value = (self.identity, self.binding, (32, "pending"))

        def read_ready(identity, deadline):
            self.local.return_value = (self.identity, self.binding, (33, "replacement"))
            return {"ready"}

        row = observe_slot(self.local, self.read, self.settled, lambda: 100,
                           read_ready=read_ready)
        self.assertEqual(row["state"], "unknown")
        self.assertEqual(queue_alerts(self.states, [row], 100), [])

    def test_unknown_when_status_unavailable_or_wrong(self):
        for change in ({"expires_at": 100}, {"expires_at": True},
                       {"id": "foreign"}, {"claimant": "wrong"},
                       {"generation": "stale"}, {"status": "open"}):
            with self.subTest(change=change):
                self.read.return_value = self.status | change
                self.assertEqual(self.sample()["state"], "unknown")
        self.read.side_effect = TimeoutError
        unknown = self.sample()
        self.assertEqual(unknown["state"], "unknown")
        self.assertEqual(queue_alerts(self.states, [unknown], 100), [])

    def test_signed_read_during_slot_turnover_is_unknown(self):
        self.local.side_effect = [
            (self.identity, self.binding, None),
            (self.identity, self.binding | {"ticket": "next"}, None),
        ]
        self.assertEqual(self.sample()["state"], "unknown")

    def test_unbound_wait_without_a_settled_predecessor_is_unknown(self):
        self.local.return_value = (self.identity, None, (32, "pending"))
        self.assertEqual(self.sample()["state"], "unknown")
        self.read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
