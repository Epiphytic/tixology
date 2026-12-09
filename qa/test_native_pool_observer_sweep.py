import argparse
from functools import partial
import importlib.util
import json
import os
import runpy
import shutil
from pathlib import Path
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest
from unittest.mock import Mock, patch
from contextlib import ExitStack, contextmanager

path = Path(__file__).resolve().parents[1] / "integrations/native-pool/observer_sweep.py"
spec = importlib.util.spec_from_file_location("observer_sweep", path)
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)


class ObserverSweepTest(unittest.TestCase):
    def test_failures_are_isolated_and_sanitized(self):
        def read(command, ticket, *args, timeout):
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 5)
            if command == "status":
                if ticket == "broken":
                    raise subprocess.CalledProcessError(2, ["private"], stderr="private")
                return {"id": ticket, "status": "open"}
            if ticket == "slow":
                raise subprocess.TimeoutExpired(["private"], timeout)
            return {"updates": [], "cursor": 0, "next_cursor": None}

        samples, _ = sweep.read_tickets(["broken", "slow", "good"], {}, read, clock=lambda: 0)
        self.assertEqual(samples["broken"], {"status_error": "exit_2"})
        self.assertEqual(samples["slow"]["comments_error"], "timeout")
        self.assertEqual(samples["good"]["status"]["status"], "open")
        self.assertNotIn("private", repr(samples))

    def test_sustained_operation_failures_survive_rotating_sweeps(self):
        tracker = sweep.ReadOutages()
        failures = {"status": "status_loss", "comments": "comments_loss"}
        for command, ticket in failures.items():
            with self.subTest(command=command):
                def samples(fail=True):
                    def read(operation, subject, *args, timeout):
                        if subject == ticket and operation == command and fail:
                            raise subprocess.CalledProcessError(2, ["private"])
                        if operation == "status":
                            return {"id": subject, "status": "open"}
                        return {"updates": [], "cursor": 0, "next_cursor": None}

                    return sweep.read_tickets(["comments_loss", "healthy", "status_loss"],
                                              {}, read, resume=ticket, clock=lambda: 0)[0]

                expected = [(ticket, f"signed_{command}_read_outage")]
                self.assertEqual(tracker.observe(samples(), 0), [])
                self.assertEqual(tracker.observe(samples(False), 60), [])
                self.assertEqual(tracker.observe(samples(), 120), [])
                budget_clock = Mock(side_effect=[0, 0, 90, 90, 90])
                deferred, resume = sweep.read_tickets(
                    ["comments_loss", "healthy", "status_loss"], {},
                    Mock(return_value={"id": "healthy", "status": "open"}),
                    resume="healthy", clock=budget_clock)
                self.assertEqual(resume, "healthy")
                self.assertEqual(deferred[ticket]["status_error"], sweep.SWEEP_DEFERRED)
                self.assertEqual(tracker.observe(deferred, 300), [])
                self.assertEqual(tracker.observe(samples(), 301), expected)
                self.assertEqual(tracker.observe(deferred, 400), expected)
                self.assertEqual(tracker.observe(samples(False), 420), expected)
                self.assertEqual(tracker.observe(samples(False), 480), [])
                self.assertEqual(tracker.observe(samples(), 540), [])
                self.assertEqual(tracker.observe({}, 700), [])
                self.assertEqual(tracker.observe(samples(), 720), [])

    def test_intermittent_read_loss_requires_stable_recovery(self):
        for operation, cycle in (("status", 3), ("status", 4), ("comments", 3)):
            with self.subTest(operation=operation, cycle=cycle):
                tracker = sweep.ReadOutages()
                outage = [("affected", f"signed_{operation}_read_outage")]

                def observe(at, fails):
                    def read(command, ticket, *args, timeout):
                        if ticket == "affected" and command == operation and fails:
                            raise subprocess.CalledProcessError(2, ["private"])
                        if command == "status":
                            return {"id": ticket, "status": "open"}
                        return {"updates": [], "cursor": 0, "next_cursor": None}

                    samples, _ = sweep.read_tickets(
                        ["affected", "healthy"], {}, read, clock=lambda: 0)
                    return tracker.observe(samples, at)

                for index, at in enumerate(range(0, 3600, 65)):
                    fails = index % cycle != cycle - 1
                    first_confirmed = 260 if cycle == 4 else 195
                    self.assertEqual(observe(at, fails), outage if at >= first_confirmed else [])

                # A budget deferral between successful attempts is neutral.
                observe(3640, True)
                self.assertEqual(observe(3705, False), outage)
                self.assertEqual(tracker.observe(
                    {"affected": {"status_error": sweep.SWEEP_DEFERRED}}, 3770), outage)
                self.assertEqual(observe(3835, False), [])
                self.assertEqual(observe(3900, True), [])
                self.assertEqual(observe(3965, False), [])
                self.assertEqual(observe(4030, False), [])
                self.assertEqual(observe(4095, True), [])

    def test_malformed_handoff_fields_are_rejected(self):
        for fields in ({"comment": 3}, {"owner": []}, {"claim_id": {}}, {"recorded_at": "never"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                sweep.comment_page({"updates": [{"sequence": 1, **fields}],
                                    "cursor": 1, "next_cursor": None}, 0)

    def test_budget_resumes_at_first_deferred_ticket(self):
        clock = Mock(side_effect=[0, 0, 90, 90, 90])
        read = Mock(side_effect=[{"id": "a", "status": "completed"}])
        samples, resume = sweep.read_tickets(["a", "b", "c"], {}, read, clock=clock)
        self.assertEqual(resume, "a")
        self.assertEqual(samples["b"], {"status_error": "sweep_budget"})
        self.assertEqual(samples["c"], {"status_error": "sweep_budget"})
        self.assertEqual(read.call_count, 1)

    def test_resume_uses_successor_when_deferred_ticket_disappears(self):
        calls = []

        def read(command, ticket, *args, timeout):
            if command == "status":
                calls.append(ticket)
                return {"id": ticket, "status": "open"}
            return {"updates": [], "cursor": 0, "next_cursor": None}

        sweep.read_tickets(["a", "c", "d"], {}, read, resume="b", clock=lambda: 0)
        self.assertEqual(calls, ["c", "d", "a"])

    def test_malformed_page_is_rejected_and_next_sweep_reuses_cursor(self):
        read = Mock(side_effect=[
            {"id": "a", "status": "claimed", "expires_at": 1000},
            {"updates": [{"sequence": 5}, {"sequence": 4}], "cursor": 5, "next_cursor": None},
            {"id": "a", "status": "claimed", "expires_at": 1000},
            {"updates": [{"sequence": 5}], "cursor": 5, "next_cursor": None},
        ])
        cursors = {"a": 3}
        samples, _ = sweep.read_tickets(["a"], cursors, read, clock=lambda: 0)
        self.assertEqual(samples["a"]["comments_error"], "invalid_response")
        self.assertEqual(cursors["a"], 3)
        samples, _ = sweep.read_tickets(["a"], cursors, read, clock=lambda: 0)
        self.assertEqual(samples["a"]["comments"], [{"sequence": 5}])
        self.assertEqual(read.call_args.args[-1], "3")


@contextmanager
def patched_monitor(monitor):
    with TemporaryDirectory() as directory:
        pool = Path(directory)
        fixture = pool / "monitor"
        fixture.mkdir(mode=0o700)
        for name in ("observe.py", "health_signals.py", "test_health_signals.py",
                     "sentry.py", "slot_capacity.py"):
            shutil.copy2(monitor / name, fixture / name)
        shutil.copyfile(path, fixture / path.name)
        subprocess.run(["git", "-C", str(fixture), "apply",
                        str(path.with_name("observer-sweep.patch"))], check=True)
        with patch.dict(sys.modules), patch.object(sys, "path", [str(fixture), *sys.path]):
            yield fixture


class StopSentry(Exception):
    pass


class PrivateMonitorTest(unittest.TestCase):
    monitor = None
    ticket = "waiting"
    queue_reason = "open_for_3min_check_eligibility"

    def setUp(self):
        if self.monitor is None:
            self.skipTest("supply --monitor-dir to test the private monitor copy")
        self.fixture = self.enterContext(patched_monitor(self.monitor))

    def run_sentry(self, times, published, probe=None, *, publication_during_open=False,
                   capacity=None, run_incident=False):
        current = self.fixture / "latest.json"
        current.unlink(missing_ok=True)
        open_path = Path.open
        locks = []

        def open_fixture(path, *args, **kwargs):
            stream = open_path(path, *args, **kwargs)
            if path.name == "sentry.lock":
                locks.append(stream)
            return stream
        now = times[0]
        written = None
        first_clock_read = True
        starts = []
        incident = None
        popen = subprocess.Popen
        sleep = time.sleep

        def clock():
            nonlocal first_clock_read
            if first_clock_read:
                first_clock_read = False
                if publication_during_open:
                    return now - 0.01
            return now

        def write(when, status, age, reasons, *, degraded=False):
            row = status if isinstance(status, dict) else {
                "status": status, "age_s": 200, "status_sampled_at": when - age,
            }
            tickets = {self.ticket: row}
            alerts = [(self.ticket, reason) for reason in reasons]
            if degraded:
                tickets["other"] = {"status": "unknown", "status_error": "exit_2"}
                alerts.append(("native-build-pool", "signed_ticket_reads_degraded"))
            temporary = current.with_suffix(".tmp")
            temporary.write_text("{invalid json" if status is None else
                                 json.dumps({"tix": tickets, "alerts": alerts,
                                             "slot_capacity": capacity or {}}))
            os.utime(temporary, (when, when))
            temporary.replace(current)

        def advance(when):
            nonlocal now, written, first_clock_read
            now = when
            first_clock_read = True
            latest = next((row for row in reversed(published) if row[0] <= now), None)
            if latest is not None and latest != written:
                when, status, age, reasons, *diagnostics = latest
                write(when, status, age, reasons, degraded=bool(diagnostics))
                written = latest

        def tick(_delay):
            if incident is not None:
                with patch("time.sleep", sleep):
                    self.assertEqual(incident.wait(timeout=5), 0)
            try:
                advance(next(iterator))
            except StopIteration:
                raise StopSentry

        def spawn(command, **kwargs):
            nonlocal incident
            starts.append(now)
            if run_incident:
                self.assertEqual(command[1], "exec")
                # Keep the real child launch and stdin protocol without invoking Codex.
                incident = popen([sys.executable, "-c",
                                  "import sys; print(sys.stdin.read(), end='')"], **kwargs)
                return incident
            return Mock(pid=123, returncode=0, poll=lambda: 0)

        iterator = iter(times[1:])
        advance(now)
        guardian = ModuleType("guardian")
        old_umask = os.umask(0o077)
        with ExitStack() as stack:
            stack.callback(os.umask, old_umask)
            stack.callback(lambda: [lock.close() for lock in locks])
            stack.enter_context(patch.object(Path, "open", open_fixture))
            stack.enter_context(patch.dict(sys.modules, {"guardian": guardian}))
            stack.enter_context(patch("time.time", side_effect=clock))
            stack.enter_context(patch("time.sleep", side_effect=tick))
            stack.enter_context(patch("subprocess.Popen", side_effect=spawn))
            stack.enter_context(patch("subprocess.run", return_value=subprocess.CompletedProcess(
                ["/bin/ps"], 0, "S", "")))
            if probe:
                import slot_capacity
                stack.enter_context(patch.object(
                    slot_capacity, "observe_slots",
                    lambda _pool, _guardian, candidates: probe(now, candidates, write),
                ))
            with self.assertRaises(StopSentry):
                runpy.run_path(str(self.fixture / "sentry.py"), run_name="__main__")
        records = (self.fixture / "investigations.ndjson")
        events = list(map(json.loads, records.read_text().splitlines())) if records.exists() else []
        records.unlink(missing_ok=True)
        if run_incident and starts:
            self.assertEqual([row["event"] for row in events], ["started", "finished"] * len(starts))
            for when, event in zip(starts, events[::2], strict=True):
                prompt = (self.fixture / f"incident-{when}.log").read_text()
                self.assertEqual(json.loads(prompt.split("Wake reason: ")[-1]), event["reasons"])
        return starts, [row["reasons"] for row in events if row["event"] == "started"]

    def waiting(self, when, age=0):
        return when, "open", age, (self.queue_reason,)

    def ready(self, now, candidates, _write):
        return {"slot-1": {"state": "idle", "ready": sorted(candidates), "sampled_at": now}}

    def test_non_queue_alerts_survive_early_ticket_samples(self):
        reasons = ("lease_near_expiry", "no_lease_renewal_8min",
                   "claim_reopened", "review_handoff_pending_15min")
        launches, observed = self.run_sentry(
            [2090, 2150], [(2090, "claimed", 90, reasons)])
        self.assertEqual(launches, [2150])
        self.assertEqual(observed, [sorted(reason + " waiting" for reason in reasons)])

    def test_transient_sentry_read_error_keeps_existing_non_queue_timer(self):
        reasons = ("review_handoff_pending_15min",)
        launches, observed = self.run_sentry(
            [2000, 2060, 2120], [(2000, "claimed", 0, reasons),
                                 (2060, None, 0, ()),
                                 (2120, "claimed", 0, reasons)])
        self.assertEqual(launches, [2120])
        self.assertEqual(observed, [["review_handoff_pending_15min waiting"]])

    def test_transient_degradation_stays_out_of_incident_workers(self):
        launches, _ = self.run_sentry(
            [2000, 2060, 2120],
            [(2000, "unknown", 0, ("signed_ticket_reads_degraded",)),
             (2100, "unknown", 0, ("signed_ticket_reads_degraded",))])
        self.assertEqual(launches, [])
        self.assertNotIn("signed_ticket_reads_degraded",
                         (self.fixture / "supervision.ndjson").read_text())

    def test_dead_host_with_unknown_capacity_escalates_until_lease_expires(self):
        slot = self.fixture.parent / "slot-1"
        binding = slot / "loop/claim-fixture/binding.json"
        binding.parent.mkdir(parents=True)
        binding.write_text(json.dumps({"ticket": self.ticket}))
        binding.with_suffix(".json.exit.json").write_text('{"state":"review_required"}')
        (slot / "supervisor.pid").write_text(str(os.getpid()))
        snapshots = [
            (when, {"status": "claimed", "status_sampled_at": when - 90,
                    "lease_expires_at": 2180}, 0, ())
            for when in (2000, 2150)
        ]
        launches, reasons = self.run_sentry(
            [2000, 2060, 2120, 2180], snapshots,
            capacity={"slot-1": {"state": "unknown"}}, run_incident=True)
        self.assertEqual((launches, reasons), ([2060], [["bound_host_exited slot-1"]]))
        records = [json.loads(line) for line in
                   (self.fixture / "supervision.ndjson").read_text().splitlines()]
        self.assertEqual([row["alerts"] for row in records],
                         [["bound_host_exited slot-1"]] * 3 + [[]])

    def test_sentry_dispatches_each_sustained_operation_once_until_clear(self):
        for operation in ("status", "comments"):
            with self.subTest(operation=operation):
                outage = f"signed_{operation}_read_outage"
                failed = ({"status": "unknown", "status_error": "exit_2"}
                          if operation == "status" else
                          {"status": "open", "age_s": 0, "comments_error": "timeout"})
                diagnostic = ("signed_ticket_reads_degraded",)
                confirmed = (*diagnostic, outage)
                snapshots = [
                    (2000, failed, 0, diagnostic),
                    (2120, failed, 0, diagnostic),
                    (2240, failed, 0, confirmed),
                    (2300, failed, 0, confirmed),
                    (2360, "open", 0, ()),
                    (2420, failed, 0, diagnostic),
                    (2540, failed, 0, diagnostic),
                    (2660, failed, 0, confirmed),
                    (2720, "open", 0, ()),
                ]
                launches, reasons = self.run_sentry(list(range(2000, 2721, 60)), snapshots,
                                                    run_incident=True)
                self.assertEqual((launches, reasons), ([2240, 2660], [[outage + " waiting"]] * 2))
                history = self.fixture / "supervision.ndjson"
                self.assertEqual(json.loads(history.read_text().splitlines()[-1])["alerts"], [])

    def test_intermittent_reads_launch_one_investigation_per_operation(self):
        for operation, cycle in (("status", 3), ("status", 4), ("comments", 3)):
            with self.subTest(operation=operation, cycle=cycle):
                tracker = sweep.ReadOutages()
                snapshots = []
                for index, at in enumerate(range(2000, 5600, 65)):
                    sample = {"status": {"id": self.ticket, "status": "open"}, "comments": []}
                    if index % cycle != cycle - 1:
                        del sample[operation]
                        sample[f"{operation}_error"] = "exit_2"
                        if operation == "status":
                            del sample["comments"]
                    row = {"status": "open", "age_s": 0} if "status" in sample else {"status": "unknown"}
                    row.update({key: value for key, value in sample.items() if key.endswith("_error")})
                    alerts = tracker.observe({self.ticket: sample}, at)
                    snapshots.append((at, row, 0, tuple(reason for _, reason in alerts)))
                launches, reasons = self.run_sentry(
                    range(2000, 5600, 60), snapshots, run_incident=True)
                self.assertEqual(launches, [2300 if cycle == 4 else 2240])
                self.assertEqual(reasons, [[f"signed_{operation}_read_outage {self.ticket}"]])

    def test_partial_or_deferred_only_reads_do_not_report_total_status_loss(self):
        unknown = {"status": "unknown", "status_error": "sweep_budget"}
        for row, extra in (("open", ("degraded",)), (unknown, ())):
            with self.subTest(row=row):
                observations = [(when, row, 0, ("signed_ticket_reads_degraded",), *extra)
                                for when in range(2000, 2301, 100)]
                self.assertEqual(self.run_sentry(list(range(2000, 2301, 60)),
                                                 observations)[0], [])

    def test_one_failed_snapshot_cannot_establish_a_sustained_outage(self):
        failed = {"status": "unknown", "status_error": "exit_2"}
        snapshots = [(2000, failed, 0, ("signed_ticket_reads_degraded",))]
        launches, reasons = self.run_sentry(list(range(2000, 2301, 60)), snapshots)
        self.assertEqual((launches, reasons), ([2300], [["observer_silent"]]))

    def test_mixed_sweeps_dispatch_real_alert_without_read_failure_incident(self):
        # A healthy sweep publishes after 23 seconds. The next sweep takes 50
        # seconds after a 60-second wait and fails to read an unrelated ticket.
        alert = "no_lease_renewal_8min"
        observations = [
            (2023, "claimed", 23, (alert,)),
            (2133, "claimed", 50, (alert,), "degraded"),
            (2243, "unknown", 0, (), "degraded"),
            (2353, "completed", 50, ()),
        ]
        probe = Mock(side_effect=AssertionError("non-queue observations must not probe ready"))
        launches, reasons = self.run_sentry([2080, 2140, 2200, 2260, 2320, 2380],
                                            observations, probe)
        self.assertEqual((launches, reasons), ([2140], [[alert + " waiting"]]))
        probe.assert_not_called()
        records = list(map(json.loads, (self.fixture / "supervision.ndjson").read_text().splitlines()))
        self.assertEqual([row["alerts"] for row in records],
                         [[alert + " waiting"]] * 3 + [[]] * 3)

    def test_queue_reaches_two_observations_across_sweep_lengths_and_tick_phases(self):
        missing = []
        for duration in (23, 25, 50, 59, 60, 61, 90):
            period = 60 + duration
            for age in (0, duration // 2, duration):
                for phase in range(60):
                    launches, observed = self.run_sentry(
                        list(range(2000 + phase, 2480, 60)),
                        [self.waiting(t, age) for t in range(2000, 2480, period)], self.ready)
                    if (len(launches) != 1 or launches[0] < 2000 + period
                            or observed != [[self.queue_reason + " waiting"]]):
                        missing.append((duration, age, phase, launches))
        self.assertEqual(len(missing), 0, missing[:15])

    def test_queue_cannot_reuse_one_snapshot_or_old_positive_capacity(self):
        self.assertEqual(self.run_sentry(
            [2000, 2060, 2120], [self.waiting(2000)], self.ready)[0], [])
        self.assertEqual(self.run_sentry(
            [2000, 2060, 2120], [self.waiting(2000), self.waiting(2060, 60),
                                 self.waiting(2120)], self.ready)[0], [2120])
        self.assertEqual(self.run_sentry(
            [2000, 2060], [self.waiting(2000), self.waiting(2060)],
            lambda _, candidates, write: self.ready(2000, candidates, write))[0], [])

    def test_fresh_probe_recovers_from_negative_and_requires_two_new_observations(self):
        def probe(now, candidates, write):
            return {} if now == 2060 else self.ready(now, candidates, write)

        launches, _ = self.run_sentry(
            [2000, 2060, 2120, 2180, 2240],
            [self.waiting(2000), self.waiting(2120), self.waiting(2240)], probe)
        self.assertEqual(launches, [2240])

    def test_budget_deferral_keeps_pending_queue_only_with_current_signed_evidence(self):
        probes = []
        def probe(now, candidates, write):
            probes.append((now, candidates))
            return self.ready(now, candidates, write)

        deferred = (2150, {"status": "unknown", "status_error": "sweep_budget"}, 0, ())
        snapshots = [self.waiting(2000, 90), deferred, self.waiting(2300, 90),
                     self.waiting(2450, 90)]
        ticks = list(range(2000, 2481, 60))
        launches, _ = self.run_sentry(ticks, snapshots, probe)
        self.assertIn((2180, {self.ticket}), probes)
        self.assertEqual(launches, [2300])

        def readiness_lost(now, candidates, write):
            return {} if now == 2180 else self.ready(now, candidates, write)

        launches, _ = self.run_sentry(ticks, snapshots, readiness_lost)
        self.assertEqual(launches, [2480])

    def test_unknown_or_cleared_status_invalidates_old_alert(self):
        for state in ("unknown", "claimed", "completed", "held"):
            with self.subTest(state=state):
                launches, _ = self.run_sentry(
                    [2000, 2060, 2120, 2180, 2240],
                    [self.waiting(2000), (2060, state, 0, (self.queue_reason,)),
                     self.waiting(2120), self.waiting(2240)], self.ready)
                self.assertEqual(launches, [2240])

    def test_newer_snapshot_clears_candidate_before_escalation(self):
        def probe(now, candidates, write):
            if now == 2060:
                write(now, "unknown", 0, ())
            return self.ready(now, candidates, write)

        launches, _ = self.run_sentry(
            [2000, 2060, 2120, 2180, 2240],
            [self.waiting(2000), self.waiting(2060),
             self.waiting(2120), self.waiting(2240)], probe)
        self.assertEqual(launches, [2240])

    def test_snapshot_published_during_open_is_checked_at_probe_start(self):
        launches, _ = self.run_sentry(
            [2000, 2060], [self.waiting(2000), self.waiting(2060)], self.ready,
            publication_during_open=True)
        self.assertEqual(launches, [2060])

    def test_replacement_does_not_hide_a_negative_signed_check(self):
        failed = False

        def probe(now, candidates, write):
            nonlocal failed
            if now == 2060 and not failed:
                failed = True
                write(*self.waiting(now))
                return {}
            return self.ready(now, candidates, write)

        launches, _ = self.run_sentry(
            [2000, 2060, 2120], [self.waiting(2000), self.waiting(2120)], probe)
        self.assertEqual(launches, [2120])

    def test_sentry_limits_retries_when_every_probe_is_superseded(self):
        calls = []

        def probe(now, candidates, write):
            calls.append(now)
            self.assertLessEqual(calls.count(now), 2, "unbounded signed probe retries")
            write(*self.waiting(now))
            return self.ready(now, candidates, write)

        launches, _ = self.run_sentry(
            [2000, 2060], [self.waiting(2000), self.waiting(2060)], probe)
        self.assertEqual(launches, [])
        self.assertEqual(calls, [2000, 2000, 2060, 2060])

    def test_expired_and_competing_claims_do_not_establish_idle_capacity(self):
        import slot_capacity
        key = "a" * 64
        generation = "b" * 64
        slot = self.fixture.parent / "slot-1"
        binding = slot / "loop/claim-fixture/binding.json"
        binding.parent.mkdir(parents=True)
        binding.write_text(json.dumps({"ticket": "prior", "signer": key, "generation": generation}))
        (slot / "supervisor.pid").write_text(str(os.getpid()))
        reads = []

        def probe(now, candidates, _write):
            guardian = ModuleType("guardian")
            guardian.selected = lambda _, number: {"public_key": key} if number == 1 else {}
            guardian.active_native = lambda pid: pid == os.getpid()
            guardian.native_idle_path = lambda *_: slot
            def signed_status(identity, ticket):
                reads.append((now, identity, ticket))
                if now == 2060:
                    return {"id": ticket, "status": "claimed", "claimant": key,
                            "generation": generation, "expires_at": now}
                if now == 2120:
                    return {"id": ticket, "status": "claimed", "claimant": "c" * 64,
                            "generation": "d" * 64, "expires_at": now + 120}
                return {"id": ticket, "status": "completed"}
            guardian.signed_status = signed_status
            guardian.signed_command = lambda _, command, *args: (
                [{"status": "ready", "id": self.ticket, "path": "/task/waiting"}]
                if command == "ready" and now != 2180 else [])
            return observe_slots(self.fixture.parent, guardian, candidates,
                                               clock=lambda: now)

        # Capture the actual function before run_sentry replaces the entry point.
        observe_slots = slot_capacity.observe_slots
        launches, _ = self.run_sentry(
            list(range(2000, 2361, 60)),
            [self.waiting(t, 90) for t in range(2000, 2361, 60)], probe)
        self.assertEqual(launches, [2300])
        self.assertEqual([row[0] for row in reads], list(range(2000, 2361, 60)))

    def test_observer_publishes_early_alerts_and_keeps_comment_cursor(self):
        import observer_sweep
        import slot_capacity

        pool = self.fixture.parent
        binding = pool / "slot-1/loop/claim-fixture/binding.json"
        binding.parent.mkdir(parents=True)
        binding.write_text('{"ticket":"claim","claim":"lease"}')
        for role in ("implementation", "operations"):
            identity = pool / "review" / role / "identity.json"
            identity.parent.mkdir(parents=True)
            identity.write_text('{"public_key":"reviewer"}')

        snapshots = []
        cursors = []
        now = 2000
        active, wake = Mock(), Mock()
        active.is_set.side_effect = [True] * 4 + [False]

        def publish(_delay):
            nonlocal now
            snapshots.append(json.loads((self.fixture / "latest.json").read_text()))
            now += 60

        wake.wait.side_effect = publish
        def signed_read(args, **options):
            nonlocal now
            command, *rest = args[3:]
            if command == "export":
                value = {"@graph": [{"urn:tixology:vocab:tree": ["task"],
                                     "urn:tixology:vocab:id": [ticket]}
                                    for ticket in ("claim", "waiting")]}
            elif command == "status":
                ticket = rest[0]
                value = {"id": ticket, "status": "open"}
                if ticket == "claim":
                    value.update(status="claimed", claimant="worker", generation="lease",
                                 expires_at=now + 40)
            else:
                after = int(rest[-1])
                if rest[0] == "waiting":
                    now += 90
                    value = {"updates": [], "cursor": 0, "next_cursor": None}
                else:
                    cursors.append(after)
                    if len(snapshots) == 1:
                        raise subprocess.TimeoutExpired(args, options["timeout"])
                    updates, cursor, next_cursor = {
                        0: ([{"sequence": 20, "kind": "turn_update", "claim_id": "lease",
                              "owner": "worker", "recorded_at": 1, "comment": "READY FOR REVIEW"}],
                            20, 20),
                        2: ([{"sequence": 25, "comment": "more"}], 25, None),
                        3: ([{"sequence": 26, "owner": "reviewer", "comment": "REVIEW ACCEPTED"}],
                            26, None),
                    }[len(snapshots)]
                    value = {"updates": updates, "cursor": cursor, "next_cursor": next_cursor}
            return subprocess.CompletedProcess(args, 0, json.dumps(value), "")

        with patch.dict(sys.modules, {"guardian": ModuleType("guardian")}), patch(
            "threading.Event", side_effect=[active, wake]
        ), patch("threading.Thread"), patch("signal.signal"), patch(
            "subprocess.run", side_effect=signed_read
        ), patch("time.time", side_effect=lambda: now), patch.object(
            observer_sweep, "read_tickets",
            partial(observer_sweep.read_tickets, wall_clock=lambda: now)
        ), patch.object(slot_capacity, "observe_slots",
                        lambda _pool, _guardian, candidates: self.ready(now, candidates, None)):
            result = runpy.run_path(str(self.fixture / "observe.py"), run_name="__main__")
            result["lock"].close()

        self.assertEqual(cursors, [0, 20, 20, 25])
        self.assertEqual([snap["tix"]["claim"]["comments_complete"] for snap in snapshots],
                         [False, False, True, True])
        self.assertEqual([snap["tix"]["claim"].get("comments_error") for snap in snapshots],
                         [None, "timeout", None, None])
        for snap in snapshots[:2]:
            self.assertIn(["native-build-pool", "signed_ticket_reads_degraded"], snap["alerts"])
        for snap in snapshots:
            self.assertIn(["claim", "lease_near_expiry"], snap["alerts"])
        self.assertEqual([["claim", "review_handoff_pending_15min"] in snap["alerts"]
                          for snap in snapshots], [False, False, True, False])
        self.assertEqual([[self.ticket, self.queue_reason] in snap["alerts"]
                          for snap in snapshots], [False, False, True, True])

    def test_stale_snapshot_cannot_request_signed_queue_probe(self):
        probe = Mock(side_effect=AssertionError("stale snapshot requested queue probe"))
        launches, observed = self.run_sentry(
            [2200, 2260], [self.waiting(2000)], probe)
        self.assertEqual(launches, [2260])
        self.assertEqual(observed, [["observer_silent"]])


@contextmanager
def registered_monitor(monitor):
    """Use the real public installer and retain the five-slot reservation through rollback."""
    installer = path.with_name("install_observer_sweep.py")
    with TemporaryDirectory() as scratch:
        pool = Path(scratch)
        fixture = pool / "monitor"
        fixture.mkdir()
        names = ("observe.py", "sentry.py", "health_signals.py", "slot_capacity.py", "native_pool.py", "supervision.py")
        for name in names:
            shutil.copy2(monitor / name, fixture / name)
        shutil.copy2(monitor.parent / "builder_roster.py", pool)
        (pool / "builder-roster.json").write_text('{"builder_capacity":5}')
        marker = pool / "slot-5/coordinator-reservation.json"
        marker.parent.mkdir()
        marker.write_text("unverified fixture enrollment")
        before = {name: ((fixture / name).read_bytes(), (fixture / name).stat().st_mode) for name in names}
        result = subprocess.run([sys.executable, "-B", installer, "install", fixture],
                                text=True, capture_output=True, check=True)
        backup = Path(result.stdout.splitlines()[-1])
        assert "18 health classifier checks passed" in result.stdout
        installed = {name: (fixture / name).read_bytes() for name in names}
        roster_bytes = (pool / "builder_roster.py").read_bytes()
        wrong = subprocess.run([sys.executable, "-B", installer, "install", "--previous-patch",
                                path.with_name("observer-sweep.patch"), fixture], capture_output=True)
        assert wrong.returncode and installed == {name: (fixture / name).read_bytes() for name in names}
        with patch.dict(sys.modules), patch.object(sys, "path", [str(fixture), *sys.path]):
            yield fixture
        subprocess.run([sys.executable, "-B", installer, "rollback", "--backup", backup, fixture], check=True)
        assert not (fixture / "observer_sweep.py").exists()
        assert (pool / "slot-5/coordinator-reservation.json").read_text() == "unverified fixture enrollment"
        assert before == {name: ((fixture / name).read_bytes(), (fixture / name).stat().st_mode) for name in names}
        assert (pool / "builder_roster.py").read_bytes() == roster_bytes
        subprocess.run([sys.executable, "-B", installer, "install", fixture], check=True)
        subprocess.run([sys.executable, "-B", installer, "install", "--previous-patch",
                        path.with_name("observer-sweep-roster.patch"), fixture], check=True)
        assert installed == {name: (fixture / name).read_bytes() for name in names}


def check_monitor(monitor, *, registered=False):
    context = registered_monitor if registered else patched_monitor
    with context(monitor) as fixture:
        pool = fixture.parent
        for role in ("implementation", "operations"):
            identity = pool / "review" / role / "identity.json"
            identity.parent.mkdir(parents=True)
            identity.write_text('{"public_key":"fixture"}')

        active, wake = Mock(), Mock()
        active.is_set.side_effect = [True] * 5 + [False]
        snapshots = []
        wake.wait.side_effect = lambda delay: snapshots.append(
            json.loads((fixture / "latest.json").read_text()))
        tickets = ["broken", "healthy", "permanent", "slow"]

        def read(args, **options):
            command, *rest = args[3:]
            if command == "export":
                value = {"@graph": [{"urn:tixology:vocab:tree": ["task"],
                                     "urn:tixology:vocab:id": [ticket]} for ticket in tickets]}
            elif command == "status":
                ticket = rest[0]
                if (len(snapshots) == 1 or (ticket == "broken" and not snapshots)
                        or (ticket == "permanent" and len(snapshots) < 3)):
                    return subprocess.CompletedProcess(args, 2, "", "private stderr")
                value = {"id": ticket, "status": "open"}
            else:
                if rest[0] == "slow" and len(snapshots) < 3:
                    raise subprocess.TimeoutExpired(args, options["timeout"])
                value = {"updates": [], "cursor": 0, "next_cursor": None}
            return subprocess.CompletedProcess(args, 0, json.dumps(value), "")

        guardian = ModuleType("guardian")
        guardian.selected = Mock(side_effect=FileNotFoundError)
        guardian.signed_status = Mock()
        with patch.dict(sys.modules, {"guardian": guardian}), patch.object(
            sys, "path", [str(fixture), *sys.path]
        ), patch("threading.Event", side_effect=[active, wake]), patch(
            "threading.Thread"
        ), patch("signal.signal"), patch("subprocess.run", side_effect=read), patch(
            "time.monotonic", side_effect=lambda: 2000 + len(snapshots) * 120
        ):
            runpy.run_path(str(fixture / "observe.py"), run_name="__main__")["lock"].close()
        first, outage, partial, recovering, recovered = snapshots
        assert first["tix"]["broken"] == {"status": "unknown", "status_error": "exit_2"}
        assert outage["tix"] == {ticket: {"status": "unknown", "status_error": "exit_2"}
                                 for ticket in tickets}
        assert partial["tix"]["broken"]["status"] == "open"
        assert all(row["comments_complete"] for row in recovered["tix"].values())
        assert all(snapshot["tix"]["slow"]["comments_error"] == "timeout"
                   for snapshot in (first, partial))
        assert all(["native-build-pool", "signed_ticket_reads_degraded"] in snapshot["alerts"]
                   for snapshot in (first, outage, partial))
        for outage_alert in (["slow", "signed_comments_read_outage"],
                             ["permanent", "signed_status_read_outage"]):
            assert all(outage_alert not in snapshot["alerts"] for snapshot in (first, outage))
            assert outage_alert in partial["alerts"]
            assert outage_alert in recovering["alerts"]
        assert recovered["alerts"] == []
        count = 5 if registered else 3
        expected = {f"slot-{n}": {"state": "unknown"} for n in range(1, count + 1)}
        if registered:
            expected["slot-5"]["coordinator_reserved"] = True
            assert all(snapshot["roles"]["slot-5"]["alive"] is None for snapshot in snapshots)
            assert all(["slot-5", "role_process_exited"] not in snapshot["alerts"] for snapshot in snapshots)
        assert all(snapshot["slot_capacity"] == expected for snapshot in snapshots)
        assert "private stderr" not in (fixture / "health.ndjson").read_text()
        print("Five private monitor fixture sweeps passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--monitor-dir", type=Path)
    parser.add_argument("--registered-monitor-dir", type=Path)
    options, remaining = parser.parse_known_args()
    if options.registered_monitor_dir is not None:
        check_monitor(options.registered_monitor_dir.resolve(), registered=True)
    if options.monitor_dir is not None:
        PrivateMonitorTest.monitor = options.monitor_dir.resolve()
        check_monitor(PrivateMonitorTest.monitor)
    unittest.main(argv=[sys.argv[0], *remaining])
