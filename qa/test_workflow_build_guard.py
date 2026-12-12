import copy
import json
import os
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from workflow_build_guard import Dispatch, GuardError, dispatch, tix_client

PREFIX = "https://tixology.dev/workflows/reviewed-build#"
DIGEST = "1" * 64
GRANT = "subagent-" + "2" * 64
ROUTE = "/tasks/task-1/workflow/leases"
NOW = 1_797_060_846_676_000
SCHEDULE = {
    "policy": {"phase_id": "phase-1", "parallelism": 1, "build_limit": 1},
    "occupancy": {"active": 0, "build": 0, "review": 0, "integration": 0},
    "expiry_alerts": [],
    "idle_listeners": [],
    "ready": [],
}
READY = {
    "type": "snapshot",
    "live": [],
    "expiry_alerts": [],
    "tasks": [{
        "task_id": "task-1", "work_revision": 1, "workflow_digest": DIGEST,
        "stage": "build", "expected_state": PREFIX + "ready",
        "claim_role": PREFIX + "builder", "phase_started": False,
        "step": {
            "event": PREFIX + "claim-build", "transition": PREFIX + "claim-build-transition",
            "expected_generation": 0, "expected_sequence": 3, "grant_id": GRANT,
            "role": PREFIX + "builder", "route": ROUTE, "unavailable": None,
            "operation": None, "required_evidence": [],
        },
    }],
}
RECEIPT = {
    "event_id": "3" * 64, "generation": 1, "sequence": 3, "state": PREFIX + "claimed",
    "recorded_at": NOW, "expires_at": NOW + 300_000_000,
}


class GuardTest(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)
        self.spec = Dispatch("https://example.com", "proj", "phase-1", "task-1", 1,
                             DIGEST, "reader", "builder")
        self.schedule = copy.deepcopy(SCHEDULE)
        self.ready = copy.deepcopy(READY)
        self.receipt = RECEIPT
        self.barrier = None
        self.posts = []

    def call(self, profile, args, body=None):
        if args[0:2] == ("request", "GET"):
            self.assertEqual((profile, args), ("reader", ("request", "GET", f"/phases/{self.spec.phase}/schedule")))
            return self.schedule
        if args[0] == "ready":
            self.assertEqual((profile, args), ("builder", (
                "ready", "--phase", self.spec.phase, "--task", self.spec.task, "--stage", "build",
            )))
            if self.barrier:
                self.barrier.wait(timeout=5)
            return self.ready
        self.assertEqual((profile, args), ("builder", ("request", "POST", f"/tasks/{self.spec.task}/workflow/leases", "--json", "-")))
        self.posts.append(body)
        if isinstance(self.receipt, Exception):
            raise self.receipt
        return self.receipt

    def run_guard(self, now=NOW):
        return dispatch(self.spec, self.call, home=self.home, now_us=lambda: now)

    def test_installed_session_binary_can_launch_preview_client(self):
        with patch.dict(os.environ, {"TIXOLOGY_SESSION_SOCKET": "/ambient.sock",
                                     "TIXOLOGY_SECRET_KEY": "ambient", "XDG_CONFIG_HOME": "/config"}), patch(
            "workflow_build_guard.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, "{}", ""),
        ) as run:
            client = tix_client("/preview/tix", self.spec, session_binary="/installed/tix")
            client("builder", ("request", "POST", ROUTE, "--json", "-"), "{}")
        command, = run.call_args.args
        target = ["--origin", "https://example.com", "--project", "proj"]
        self.assertEqual(command, ["/installed/tix", *target, "--profile", "builder", "session", "run",
                                   "--no-prompt", "--", "/preview/tix", *target, "request", "POST", ROUTE,
                                   "--json", "-"])
        self.assertEqual(run.call_args.kwargs["input"], "{}")
        self.assertEqual(run.call_args.kwargs["env"]["XDG_CONFIG_HOME"], "/config")
        self.assertFalse(any(key.startswith("TIXOLOGY_") for key in run.call_args.kwargs["env"]))

    def test_exact_claim_and_restart_fence(self):
        result = self.run_guard()
        self.assertEqual(result, RECEIPT)
        wire, = self.posts
        body = json.loads(wire)
        self.assertTrue(body.pop("idempotency_key"))
        self.assertEqual(body, {
            "workflow_digest": DIGEST, "expected_revision": 1, "expected_state": PREFIX + "ready",
            "expected_sequence": 3, "role": PREFIX + "builder", "attempt": 1,
            "enrollment_grant_id": GRANT, "expected_generation": 0, "lease_seconds": 300,
        })
        with self.assertRaises(GuardError):
            self.run_guard()
        self.assertEqual(len(self.posts), 1)

    def test_independent_phase_and_ticket_fences(self):
        self.run_guard()
        for phase, task in (("phase-1", "task-other"), ("phase-other", "task-1")):
            self.spec = replace(self.spec, phase=phase, task=task)
            self.schedule["policy"]["phase_id"] = phase
            item = self.ready["tasks"][0]
            item["task_id"] = task
            item["step"]["route"] = f"/tasks/{task}/workflow/leases"
            with self.subTest(phase=phase, task=task), self.assertRaisesRegex(GuardError, "already reserved"):
                self.run_guard()
        self.assertEqual(len(self.posts), 1)

    def test_reservation_records_exact_claim_bytes(self):
        self.run_guard()
        directory = self.home / ".local/state/tixology/build-guard"
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        markers = list(directory.iterdir())
        self.assertEqual(len(markers), 2)
        for marker in markers:
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            record = json.loads(marker.read_bytes())
            self.assertEqual(record["profile"], "builder")
            self.assertEqual(record["route"], ROUTE)
            self.assertEqual(record["body"], self.posts[0])

    def test_two_preflights_have_one_claim(self):
        self.barrier = threading.Barrier(2)
        with ThreadPoolExecutor(2) as pool:
            starts = [pool.submit(self.run_guard) for _ in range(2)]
            successes = 0
            for result in starts:
                try:
                    self.assertEqual(result.result(timeout=10), RECEIPT)
                    successes += 1
                except GuardError:
                    pass
        self.assertEqual(successes, 1)
        self.assertEqual(len(self.posts), 1)

    def test_timeout_leaves_restart_fence(self):
        self.receipt = subprocess.TimeoutExpired("tix", 10)
        with self.assertRaises(GuardError):
            self.run_guard()
        self.receipt = RECEIPT
        with self.assertRaises(GuardError):
            self.run_guard()
        self.assertEqual(len(self.posts), 1)

    def test_malformed_receipt_leaves_restart_fence(self):
        self.receipt = {**RECEIPT, "generation": True}
        with self.assertRaises(GuardError):
            self.run_guard()
        self.receipt = RECEIPT
        with self.assertRaises(GuardError):
            self.run_guard()
        self.assertEqual(len(self.posts), 1)

    def test_stale_receipt_leaves_restart_fence(self):
        with self.assertRaises(GuardError):
            self.run_guard(now=NOW + 275_000_000)
        with self.assertRaises(GuardError):
            self.run_guard()
        self.assertEqual(len(self.posts), 1)

    def test_preflight_rejects_unsafe_snapshot(self):
        for key, replacement in (
            ("policy", {"phase_id": "wrong", "parallelism": 1, "build_limit": 1}),
            ("policy", {"phase_id": "phase-1", "parallelism": True, "build_limit": 1}),
            ("occupancy", {**SCHEDULE["occupancy"], "review": 1}),
            ("expiry_alerts", [1]),
            ("idle_listeners", [1]),
        ):
            with self.subTest(key=key, replacement=replacement):
                self.schedule = {**SCHEDULE, key: replacement}
                with self.assertRaises(GuardError):
                    self.run_guard()
        self.schedule = SCHEDULE
        for key, replacement in (("live", [1]), ("expiry_alerts", [1]), ("tasks", [])):
            with self.subTest(key=key):
                self.ready = {**READY, key: replacement}
                with self.assertRaises(GuardError):
                    self.run_guard()
        self.ready = copy.deepcopy(READY)
        for key, replacement in (("route", "/tasks/other/workflow/leases"), ("expected_generation", 1)):
            with self.subTest(key=key):
                self.ready["tasks"][0]["step"] = {**READY["tasks"][0]["step"], key: replacement}
                with self.assertRaises(GuardError):
                    self.run_guard()
        self.assertFalse(self.posts)


if __name__ == "__main__":
    unittest.main()
