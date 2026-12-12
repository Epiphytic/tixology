"""Offline checks for the shared Wrangler cache and concurrent fixture launches."""
from contextlib import contextmanager
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import fixture_overlap as overlap
import local


class FixtureOverlapTest(unittest.TestCase):
    def test_prepare_once_before_concurrent_start_and_restart(self):
        events = []

        @contextmanager
        def launch(config, state):
            events.append(("launch", state.name))
            yield SimpleNamespace(name=state.name, returncode=0)
            events.append(("exit", state.name))

        def prepare(command, **options):
            self.assertEqual(command, local.WRANGLER + ["--version"])
            self.assertEqual(options["cwd"], local.ROOT)
            self.assertTrue(options["check"])
            self.assertGreater(options["timeout"], 0)
            events.append(("prepare",))

        ports = iter([1, 2, 3])

        def ready(process):
            events.append(("ready", process.name))
            return next(ports)

        with (
            patch("builtins.print"),
            patch.object(overlap.subprocess, "run", prepare),
            patch.object(overlap, "launch", launch),
            patch.object(overlap, "start", lambda p: events.append(("start", p.name))),
            patch.object(overlap, "ready", ready),
            patch.object(overlap, "request", return_value=(200, b"ready")),
            patch.object(overlap, "assert_closed", lambda port: events.append(("closed", port))),
        ):
            overlap.main()
        self.assertEqual(events, [
            ("prepare",), ("launch", "first"), ("launch", "second"),
            ("start", "first"), ("start", "second"), ("ready", "first"), ("ready", "second"),
            ("exit", "second"), ("closed", 2),
            ("launch", "second"), ("start", "second"), ("ready", "second"),
            ("exit", "second"), ("closed", 3), ("exit", "first"), ("closed", 1),
        ])

    def test_prepare_error_stops_before_launch(self):
        error = subprocess.CalledProcessError(1, local.WRANGLER)
        with (
            patch.object(overlap.subprocess, "run", side_effect=error) as prepare,
            patch.object(overlap, "launch", side_effect=AssertionError("premature launch")) as launch,
            self.assertRaises(subprocess.CalledProcessError),
        ):
            overlap.main()
        prepare.assert_called_once()
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
