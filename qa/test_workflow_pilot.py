"""Check the pilot's stop policy without a host or signing identity."""

import unittest

from workflow_pilot import Progress, PilotStop, observation


class PilotPolicy(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.guard = Progress(start=0, limit=60, now=lambda: self.now, unchanged_limit=2)

    def test_stops_before_third_unproductive_attempt(self):
        self.guard.attempt("blocked", ("same", 1), ("same", 1))
        with self.assertRaisesRegex(PilotStop, "no progress"):
            self.guard.attempt("blocked", ("same", 1), ("same", 1))
        with self.assertRaises(PilotStop):
            self.guard.check()

    def test_changing_attempt_label_cannot_reset_stall_count(self):
        self.guard.attempt("retry key one", ("same", 1), ("same", 1))
        with self.assertRaises(PilotStop):
            self.guard.attempt("retry key two", ("same", 1), ("same", 1))

    def test_durable_progress_resets_unchanged_count(self):
        self.guard.attempt("first", (1,), (1,))
        self.guard.attempt("new artifact", (1,), (2,))
        self.guard.attempt("later retry", (2,), (2,))
        self.guard.check()

    def test_hard_deadline_ignores_productive_activity(self):
        self.now = 59
        self.guard.attempt("last change", (1,), (2,))
        self.now = 60
        with self.assertRaisesRegex(PilotStop, "deadline"):
            self.guard.attempt("too late", (2,), (3,))

    def test_observation_requires_monotonic_full_window_and_no_drift(self):
        calls = []
        def sleep(duration):
            self.now += duration

        history = observation(self.guard, lambda: ("receipt", "artifact"), seconds=30,
                              interval=7, wait=sleep, record=calls.append)
        self.assertEqual(self.now, 30)
        self.assertEqual(len(calls), 6)
        self.assertEqual(history, {"elapsed_seconds": 30, "samples": 6, "stable": True})

        reads = iter([(1,), (2,)])
        with self.assertRaisesRegex(PilotStop, "evidence changed"):
            observation(self.guard, lambda: next(reads), seconds=3, interval=2, wait=sleep)
