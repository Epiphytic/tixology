"""Test the package restart fixture's evidence checks."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bel_package_restart import classify, registered_idle, update


def state(supervisor, control):
    return {"supervisor": supervisor, "control": control}


class PackageRestartTest(unittest.TestCase):
    def test_baseline_is_red(self):
        self.assertEqual(classify(state("a", "b"), state("c", "d"), 2), "restarted")

    def test_candidate_preserves_supervisor(self):
        self.assertEqual(classify(state("a", "b"), state("a", "d"), 2), "preserved")

    def test_unrelated_service_must_restart(self):
        with self.assertRaises(ValueError):
            classify(state("a", "b"), state("a", "b"), 2)

    def test_package_must_advance(self):
        with self.assertRaises(ValueError):
            classify(state("a", "b"), state("a", "d"), 1)

    def test_inactive_unit_is_not_a_restart(self):
        with self.assertRaises(ValueError):
            classify(state("a", "b"), state("", "d"), 2)

    @patch("bel_package_restart.time.sleep")
    @patch("bel_package_restart.unattended_update")
    @patch("bel_package_restart.package_version", side_effect=("2", "3"))
    @patch("bel_package_restart.snapshot", side_effect=(
        state("old", "control-old"),
        state("", "control-new"),
        state("new", "control-new"),
    ))
    def test_eventual_update_waits_for_an_inactive_supervisor(self, snapshot, version, install, sleep):
        self.assertEqual(update("eventual")["result"], "restarted")
        self.assertEqual(snapshot.call_count, 3)
        sleep.assert_called_once_with(1)

    def test_registered_idle_rejects_an_extra_invocation_between_cycles(self):
        with self.assertRaisesRegex(ValueError, "cycle 2.*between package cycles"):
            self.run_registered_idle(extra_invocation=True, journal_count=21)

    def test_registered_idle_rejects_an_extra_journal_start(self):
        with self.assertRaisesRegex(ValueError, "restart count across the full package run"):
            self.run_registered_idle(extra_invocation=False, journal_count=21)

    def test_registered_idle_returns_twenty_journal_starts(self):
        evidence = self.run_registered_idle(extra_invocation=False, journal_count=20)
        self.assertEqual(len(evidence["supervisor_starts_us"]), 20)
        self.assertEqual(len(evidence["cycles"]), 20)

    def run_registered_idle(self, *, extra_invocation, journal_count):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workload = root / "idle"
            workload.mkdir()
            (workload / "registration.json").write_text(json.dumps({"worker": "worker"}))
            (workload / "listener.json").write_text(json.dumps({"pid": 123, "birth": "birth"}))

            def generation(name, time_us):
                return {"supervisor": name, "boot_id": "boot", "time_us": time_us}

            current = generation("initial", 1)

            def write_status():
                (root / "status.json").write_text(json.dumps({
                    "workers": {"worker": {"phase": "ready", "attempt": "attempt"}},
                    "package_update_restart": {"invocation": current["supervisor"]},
                }))

            def apply_update(expect):
                nonlocal current
                index = apply.call_count
                before = generation(current["supervisor"], 2 * index)
                if index == 2 and extra_invocation:
                    before = generation("unplanned", 2 * index)
                current = generation(f"cycle-{index}", 2 * index + 1)
                write_status()
                (root / "retire-state.json").write_text(json.dumps({
                    "invocation": before["supervisor"],
                    "carried": [{"worker": "worker", "attempt": "attempt"}],
                }))
                return {"before": before, "after": current, "result": "restarted"}

            write_status()
            with (
                patch("bel_offline_supervisor.WORK", root),
                patch("bel_offline_supervisor.STATE", root),
                patch("bel_offline_supervisor.process_birth", return_value="birth"),
                patch("bel_package_restart.snapshot", side_effect=lambda: current),
                patch("bel_package_restart.update", side_effect=apply_update) as apply,
                patch("bel_package_restart.starts_since", side_effect=lambda since: (
                    ["start"] * journal_count if since == 1 else ["start"]
                )),
            ):
                return registered_idle("idle")


if __name__ == "__main__":
    unittest.main()
