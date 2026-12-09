import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool"))
from slot_capacity import observe_slot, queue_alerts, can_wake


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
        self.assertEqual(queue_alerts(self.states, [idle], 100),
                         [("ready", "open_for_3min_check_eligibility")])
        self.assertFalse(can_wake([idle], 161))
        self.assertFalse(can_wake([idle], 99))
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
