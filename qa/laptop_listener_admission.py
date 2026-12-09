"""Offline qualification of the upstream laptop listener pool and admission hook."""

import argparse
from collections import Counter
from contextlib import redirect_stdout
from datetime import datetime
import io
import json
import os
import shlex
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import time
import unittest
from urllib.error import HTTPError
from unittest.mock import patch

BASELINE = "8868a6b02f1ed02054012e6f7f97bde6a894921a"
LOW = "host_pressure (persistent storage free space is low)"
GIB = 1024**3
JOBS = {
    148443362428: "aarch64-apple-darwin",
    148443362477: "aarch64-unknown-linux-gnu",
    148443362588: "x86_64-apple-darwin",
}


def timestamp(line):
    return datetime.fromisoformat(line.split()[0].replace("Z", "+00:00")).timestamp()


class Evidence(unittest.TestCase):
    def test_archived_job_logs(self):
        if LOGS is None:
            self.skipTest("Supply --logs to verify the archived GitHub logs")
        for job, target in JOBS.items():
            with self.subTest(job=job):
                lines = (LOGS / f"{job}.github.log").read_text(encoding="utf-8-sig").splitlines()
                self.assertTrue(any("Runner name: 'laptop-ci-" in line for line in lines))
                self.assertTrue(any("Complete job name:" in line and target in line for line in lines))
                denied = next(line for line in lines if f"Runner admission: {LOW}" in line)
                timeout = next(line for line in lines if f"Runner admission timed out. Last result: {LOW}" in line)
                self.assertAlmostEqual(timestamp(timeout) - timestamp(denied), 900, delta=1)
                self.assertTrue(any("exit code 1" in line for line in lines[lines.index(timeout):]))
                self.assertFalse(any("##[group]Run actions/checkout" in line for line in lines))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.case = PlatformDrainTests()
        self.addCleanup(self.case.doCleanups)
        case = self.case
        case.setUp()
        case.config.update(storage_dir=str(case.root), min_free_bytes=20 * GIB)
        self.life = supervisor.HostLifecycle(case.config, case.client, case.broker, lambda _: None)
        self.addCleanup(self.life.close)
        self.clock = SimpleNamespace(time=lambda: case.now, monotonic=lambda: case.now, sleep=time.sleep)
        self.start_patch("shutil.disk_usage", self.disk_usage)
        for module in (supervisor, transport):
            patcher = patch.object(module, "time", self.clock)
            patcher.start()
            self.addCleanup(patcher.stop)
        case.broker.start(0)
        self.addCleanup(case.broker.close)
        self.power = "AC"
        self.launches = {}
        self.exited = set()
        self.cleaned = []
        self.inventory = {}
        case.client.registration_token.return_value = "registration"
        case.client.list_runners.side_effect = self.list_runners
        case.client.delete_owned.side_effect = self.delete_owned
        for platform in PLATFORMS:
            case.engines[platform] = WorkerTransport(case.config, case.broker, {
                "name": platform,
                "platform": "macos" if platform == "macos" else "linux",
                "worker_config": {"state_dir": "/fixture/state"},
                "worker_script": "/fixture/worker.py",
                "known_hosts_file": "/fixture/known-hosts",
                "ssh_identity_file": "/fixture/key",
                "ssh_host": platform + ".invalid",
                "ssh_user": "fixture",
            })
        self.start_patch("subprocess.Popen", self.launch)
        self.start_patch("subprocess.run", self.command)
        self.life.transports.update(case.engines)
        self.connect_pressure()
        self.sample(24 * GIB)

    def connect_pressure(self):
        case = self.case
        case.broker.registration = case.client.registration_token
        case.broker.platform_blocker = self.life.admission_blocker
        if hasattr(self.life, "storage_intake"):
            case.pool.storage_intake = self.life.storage_intake
            case.broker.registration_open = lambda: self.life.storage_intake()["open"]

    def start_patch(self, target, replacement):
        patcher = patch(target, side_effect=replacement)
        patcher.start()
        self.addCleanup(patcher.stop)

    def sample(self, free):
        self.free = free
        self.life._probe_pressure(self.case.now)

    def disk_usage(self, path):
        self.assertEqual(path, self.case.root)
        if self.free is None:
            raise OSError("Fixture measurement unavailable")
        return SimpleNamespace(free=self.free)

    def tick(self, free, seconds=1):
        self.case.now += seconds
        self.sample(free)
        self.case.pool.tick()

    def launch(self, argv, **kwargs):
        self.assertEqual(argv[0], "ssh")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn(argv[-2], [f"fixture@{platform}.invalid" for platform in PLATFORMS])
        self.assertTrue(argv[-1].endswith("/fixture/worker.py"))
        pid = 100 + len(self.launches)
        stream = io.BytesIO()
        stream.close = lambda: None
        self.launches[pid] = stream
        poll = lambda: 0 if pid in self.exited else None
        return SimpleNamespace(pid=pid, stdin=stream, poll=poll, wait=lambda timeout: poll())

    def list_runners(self, scope):
        self.assertEqual(scope, SCOPE)
        return [row.copy() for row in self.inventory.values()]

    def delete_owned(self, scope, runner_id, name, ledger, only_idle=False):
        self.assertEqual(scope, SCOPE)
        self.assertTrue(only_idle)
        row = self.inventory[name]
        self.assertEqual(row["id"], runner_id)
        self.assertEqual(ledger["runners"][str(runner_id)], {
            "name": name, "scope": SCOPE, "installation": "fixture",
        })
        if row.get("busy") is not False:
            return False
        del self.inventory[name]
        return True

    def command(self, argv, **kwargs):
        if argv == ["/usr/bin/pmset", "-g", "batt"]:
            stdout = f"Now drawing from '{self.power} Power'"
        elif argv == ["/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level"]:
            stdout = "1"
        elif argv[:2] == ["ps", "-p"] and argv[3:] == ["-o", "lstart="]:
            stdout = "fixture-process"
        elif argv[0] == "ssh":
            remote = shlex.split(argv[-1])
            if remote[-1] in ("cleanup", "forget"):
                if remote[-1] == "cleanup":
                    self.cleaned.append(json.loads(kwargs["input"])["worker"])
                stdout = ""
            elif remote[:3] in (["systemctl", "--user", "show"], ["systemctl", "--user", "stop"]):
                self.assertTrue(remote[3].startswith("runner-fixture-"))
                stdout = "inactive" if "--property=ActiveState" in remote else ""
            else:
                raise AssertionError(f"Unexpected SSH command: {remote}")
        else:
            raise AssertionError(f"Unexpected command: {argv}")
        return SimpleNamespace(stdout=stdout, returncode=0)

    def launch_identity(self, platform, index=0):
        case = self.case
        engine = case.engines[platform]
        name = list(engine.workers)[index]
        pid = engine.workers[name]["pid"]
        launch = json.loads(self.launches[pid].getvalue())
        return dict(launch["bootstrap"], broker_url=case.broker.url), pid

    def bootstrap(self, platform, index=0):
        bootstrap, pid = self.launch_identity(platform, index)
        name = bootstrap["worker"]
        worker.request(bootstrap, "agent", {"agent": {"pid": pid, "birth": "fixture-process"}})
        registration = worker.request(bootstrap, "bootstrap")
        self.assertEqual(registration["registration_token"], "registration")
        self.assertEqual(registration["labels"], [
            "self-hosted", "macOS" if platform == "macos" else "Linux", "ARM64", "laptop-ci",
        ])
        worker.request(bootstrap, "heartbeat", {"ready": True})
        self.inventory[name] = {"id": pid, "name": name, "status": "online", "busy": False}
        return bootstrap

    def start_job(self, bootstrap, name):
        identity = bootstrap["worker"]
        self.inventory[identity]["busy"] = True
        return worker.request(bootstrap, "start", {"job": f"fixture/{name}"})

    def report_exit(self, bootstrap):
        name = bootstrap["worker"]
        engine = self.case.engines[bootstrap["platform"]]
        worker.request(bootstrap, "listener_stopped")
        worker.request(bootstrap, "heartbeat", {"cleanup_complete": True})
        self.exited.add(engine.workers[name]["pid"])



class Red(Fixture):
    def test_established_idle_listeners_stay_ready_during_shortage(self):
        self.tick(24 * GIB)
        ready = [self.bootstrap(platform) for platform in PLATFORMS]
        for _ in range(10):
            self.tick(17 * GIB, seconds=50)
            for identity in ready:
                worker.request(identity, "heartbeat")
        for identity in ready:
            status = worker.request(identity, "heartbeat")
            self.assertEqual(status["phase"], "ready")
            self.assertFalse(status["drain_requested"])
        self.assertEqual(len(self.launches), 8)
        self.assertFalse(self.cleaned)

    def test_fresh_low_storage_offers_and_times_out_on_both_platforms(self):
        self.sample(17 * GIB)
        case = self.case
        case.pool.tick()
        self.assertEqual(Counter(row["platform"] for row in case.broker.workers.values()),
                         dict.fromkeys(PLATFORMS, 4))
        self.assertEqual(len(self.launches), 8)
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                bootstrap = self.bootstrap(platform)
                elapsed = 0

                def sleep(seconds):
                    nonlocal elapsed
                    elapsed += seconds

                clock = SimpleNamespace(monotonic=lambda: elapsed, sleep=sleep)
                output = io.StringIO()
                environment = {
                    "RUNNER_ADMISSION_LOCK": str(case.root / "hook.lock"),
                    "GITHUB_REPOSITORY": "fixture/repo", "GITHUB_RUN_ID": "1",
                    "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "rdf-preflight",
                }
                with patch.object(worker, "time", clock), patch.dict(os.environ, environment), redirect_stdout(output):
                    self.assertEqual(worker.hook(bootstrap, "start"), 1)
                self.assertEqual(elapsed, 900)
                self.assertIn(f"Runner admission: {LOW}", output.getvalue())
                self.assertIn(f"Runner admission timed out. Last result: {LOW}", output.getvalue())
                self.assertFalse(case.broker.gate.snapshot()["leases"])
                self.assertEqual(case.broker.workers[bootstrap["worker"]]["phase"], "waiting")


class Qualification(Fixture):
    def test_supervisor_wires_storage_to_pool_and_recovery(self):
        self.free = 17 * GIB
        ticks = []
        status = {}
        startup = supervisor.Pool.tick

        def install_guests(life):
            for vm in life.vms.values():
                life.retry_at[vm["name"]] = float("inf")
                platform = life._platform(vm)
                life.transports[platform] = WorkerTransport(life.config, life.broker, vm)
            life.probe_at = float("inf")
            life._probe_pressure(self.case.now)

            def next_tick(_):
                if len(ticks) in (1, 179):
                    status[len(ticks)] = supervisor.control(life.config, "status")["pool"]
                self.case.now += 1
                if len(ticks) == 90:
                    self.free = 24 * GIB
                life._probe_pressure(self.case.now)

            life.broker.stopping.wait = next_tick

        def check_tick(pool):
            startup(pool)
            ticks.append(len(self.launches))
            if len(ticks) == 180:
                pool.broker.stopping.set()

        config = dict(self.case.config, broker_port=0, vms=[
            self.case.engines[platform].vm for platform in PLATFORMS
        ])
        with patch.object(supervisor.HostLifecycle, "start_pressure_monitor", install_guests), \
                patch.object(supervisor.HostLifecycle, "cleanup_transports", return_value=[]), \
                patch.object(supervisor.Pool, "tick", check_tick), \
                patch.object(supervisor.SupervisorWatchdog, "start"):
            self.assertEqual(supervisor.serve(config, client=self.case.client, vm_factory=lambda _: None), 0)
        self.assertEqual(ticks[:90], [0] * 90)
        self.assertEqual(ticks[-1], 8)
        self.assertEqual(status[1]["storage_intake"], {"state": "low", "open": False, "retire": False})
        self.assertEqual({
            (entry["platform"], entry["reason"]) for entry in status[1]["awaiting_capacity"]
        }, {(platform, "storage_low") for platform in PLATFORMS})
        self.assertEqual(status[179]["storage_intake"], {"state": "healthy", "open": True, "retire": False})

    def test_sustained_shortage_suppresses_offers_and_recovery_restores_them(self):
        for _ in range(36):
            self.tick(17 * GIB)
            self.assertFalse(self.launches, "Low storage still started provider registration")
        self.assertFalse(self.case.client.registration_token.called)
        self.sample(24 * GIB)
        for _ in range(59):
            self.tick(24 * GIB)
            self.assertFalse(self.launches, "Recovery opened intake before 60 continuous seconds")
        self.tick(24 * GIB)
        self.assertEqual(Counter(row["platform"] for row in self.case.broker.workers.values()),
                         dict.fromkeys(PLATFORMS, 4))
        self.assertEqual(len(self.launches), 8)

    def test_unknown_sample_does_not_create_offers(self):
        for _ in range(36):
            self.tick(None)
            self.assertFalse(self.launches, "Unknown storage still started provider registration")

    def test_disk_guard_preserves_separate_power_admission(self):
        self.power = "Battery"
        self.tick(24 * GIB)
        self.assertEqual(len(self.launches), 8)
        for platform in PLATFORMS:
            identity = self.bootstrap(platform)
            verdict = self.start_job(identity, "battery")
            self.assertFalse(verdict["acquired"])
            self.assertEqual(verdict["admission"]["reason"], "host_pressure")
            self.assertIn("power source is unknown or disallowed", verdict["admission"]["pressure_reasons"])

    def test_gap_restarts_low_storage_observation_window(self):
        self.tick(24 * GIB)
        identities = [self.bootstrap(platform) for platform in PLATFORMS]
        self.sample(17 * GIB)
        for _ in range(59):
            self.tick(17 * GIB)
        for identity in identities:
            self.assertFalse(worker.request(identity, "heartbeat")["drain_requested"])
        self.tick(17 * GIB, seconds=5)
        for _ in range(59):
            self.tick(17 * GIB)
        for identity in identities:
            self.assertFalse(worker.request(identity, "heartbeat")["drain_requested"])
        self.tick(17 * GIB)
        self.tick(17 * GIB)
        for identity in identities:
            self.assertTrue(worker.request(identity, "heartbeat")["drain_requested"])

    def test_stale_sample_does_not_create_offers(self):
        self.sample(24 * GIB)
        self.case.now += 6
        self.assertFalse(self.life.pressure_status()["allowed"])
        self.case.pool.tick()
        self.assertFalse(self.launches)

    def test_retires_idle_only_and_preserves_jobs_on_both_platforms(self):
        self.tick(24 * GIB)
        workers = {}
        leases = set()
        for platform in PLATFORMS:
            race, idle, active, post = [self.bootstrap(platform, i) for i in range(4)]
            workers[platform] = (race, idle, active, post)
            for phase, job in (("active", active), ("post", post)):
                self.assertTrue(self.start_job(job, phase)["acquired"])
                leases.add(job["attempt"])
            worker.request(post, "completed")
        retired, assigned = set(), set()
        busy = workers["macos"][1]["worker"]
        for _ in range(90):
            self.tick(17 * GIB)
            for race, idle, active, post in workers.values():
                racing_name = race["worker"]
                idle_name = idle["worker"]
                if racing_name not in assigned and worker.request(race, "heartbeat")["drain_requested"]:
                    verdict = self.start_job(race, "race")
                    self.assertFalse(verdict["acquired"])
                    self.assertFalse(verdict["cancelled"])
                    self.assertEqual(verdict["admission"]["reason"], "host_pressure")
                    self.assertFalse(worker.request(race, "drain_commit")["stop_listener"])
                    assigned.add(racing_name)
                if idle_name not in retired and worker.request(idle, "heartbeat")["drain_requested"]:
                    self.assertTrue(worker.request(idle, "drain_commit")["stop_listener"])
                    verdict = worker.request(idle, "start", {"job": "fixture/late"})
                    self.assertFalse(verdict["acquired"])
                    self.assertEqual(verdict["admission"]["reason"], "listener_draining")
                    if idle_name == busy:
                        self.inventory[busy]["busy"] = True
                    self.report_exit(idle)
                    retired.add(idle_name)
        self.assertEqual(assigned, {race["worker"] for race, *_ in workers.values()})
        self.assertEqual(retired, {idle["worker"] for _, idle, *_ in workers.values()})
        self.assertEqual(set(self.cleaned), retired)
        self.assertEqual(len(self.cleaned), len(retired))
        self.assertEqual(retired.intersection(self.inventory), {busy})
        self.assertFalse(self.case.broker.workers[busy].get("retired", False))
        self.inventory[busy]["busy"] = False
        gate = self.case.broker.gate.snapshot()
        self.assertEqual({job["attempt"] for job in gate["leases"]}, leases)
        self.assertEqual({job["worker"] for job in gate["queue"]}, assigned)
        for race, _, active, post in workers.values():
            self.assertEqual(worker.request(race, "status")["phase"], "waiting")
            self.assertEqual(worker.request(active, "status")["phase"], "active")
            self.assertEqual(worker.request(post, "status")["phase"], "completed")
        self.assertEqual(len(self.launches), 8)
        for _ in range(90):
            self.tick(24 * GIB)
        self.assertEqual(len(self.launches), 10)
        self.assertTrue(retired.isdisjoint(self.inventory))
        self.assertEqual(len(self.cleaned), 2)
        for race, _, _, _ in workers.values():
            self.assertTrue(self.start_job(race, "race")["acquired"])

    def test_low_sample_during_name_intent_does_not_launch(self):
        persist = github_api.persist_name_intent

        def intent_with_sample(*args):
            identity = persist(*args)
            self.sample(17 * GIB)
            return identity

        with patch.object(github_api, "persist_name_intent", side_effect=intent_with_sample) as write:
            self.tick(24 * GIB)
        write.assert_called_once()
        self.assertFalse(self.launches)
        self.assertFalse(self.case.broker.workers)
        self.assertEqual(json.loads(self.case.pool.ledger.read_text())["intents"], {})
        self.case.client.registration_token.assert_not_called()

    def test_late_bootstrap_does_not_issue_registration_under_low_storage(self):
        self.tick(24 * GIB)
        pending = [self.launch_identity(platform)[0] for platform in PLATFORMS]
        self.sample(17 * GIB)
        for identity in pending:
            self.assertEqual(worker.request(identity, "status")["phase"], "registering")
            with self.assertRaises(HTTPError) as error:
                worker.request(identity, "bootstrap")
            self.assertEqual(error.exception.code, 400)
        self.case.client.registration_token.assert_not_called()

    def test_registration_response_racing_shortage_does_not_bootstrap(self):
        self.tick(24 * GIB)
        pending, _ = self.launch_identity("linux-arm64")

        def token_returning_under_low_storage(scope):
            self.assertEqual(scope, SCOPE)
            self.sample(17 * GIB)
            return "fixture-racing-registration-token"

        self.case.client.registration_token.side_effect = token_returning_under_low_storage
        with self.assertRaises(HTTPError) as error:
            worker.request(pending, "bootstrap")
        self.assertEqual(error.exception.code, 400)
        self.case.client.registration_token.assert_called_once_with(SCOPE)
        self.assertFalse(self.case.broker.bootstrap_pending)
        self.assertNotIn("registration_token", self.case.broker.workers[pending["worker"]])

    def test_restart_with_unknown_measurement_preserves_established_custody(self):
        self.tick(24 * GIB)
        idle = self.bootstrap("linux-arm64")
        post = self.bootstrap("macos")
        self.assertTrue(self.start_job(post, "restart-post")["acquired"])
        worker.request(post, "completed")
        case = self.case
        self.case.command(action="pause")
        restarted = case.new_broker()
        case.engines = {
            platform: WorkerTransport(case.config, restarted, engine.vm)
            for platform, engine in case.engines.items()
        }
        self.assertIn(idle["worker"], case.engines["linux-arm64"].workers)
        self.assertIn(post["worker"], case.engines["macos"].workers)
        life = supervisor.HostLifecycle(case.config, case.client, restarted, lambda _: None)
        self.addCleanup(life.close)
        life.transports.update(case.engines)
        self.life = life
        case.broker = restarted
        case.pool = supervisor.Pool(case.config, case.client, restarted, case.engines, clock=lambda: case.now)
        self.connect_pressure()
        for _ in range(90):
            self.tick(None)
        current = restarted.snapshot()
        self.assertTrue(current["admission"]["paused"])
        self.assertEqual([lease["attempt"] for lease in current["admission"]["leases"]], [post["attempt"]])
        self.assertEqual(current["workers"][post["worker"]]["phase"], "completed")
        self.assertFalse(current["workers"][idle["worker"]].get("drain_requested", False))
        self.assertFalse(self.cleaned)
        self.assertEqual(len(self.launches), 8)

    def test_recovery_releases_uncommitted_pressure_requests(self):
        self.tick(24 * GIB)
        identities = [self.bootstrap(platform) for platform in PLATFORMS]
        for _ in range(90):
            self.tick(17 * GIB)
        for identity in identities:
            self.assertTrue(worker.request(identity, "heartbeat")["drain_requested"])
        for _ in range(90):
            self.tick(24 * GIB)
        for identity in identities:
            status = worker.request(identity, "heartbeat")
            self.assertFalse(status["drain_requested"])
            self.assertEqual(status["phase"], "ready")
            self.assertFalse(worker.request(identity, "drain_commit")["stop_listener"])
        self.assertFalse(self.cleaned)
        self.assertEqual(len(self.launches), 8)

    def test_recovery_preserves_manual_drain_and_pause(self):
        self.tick(24 * GIB)
        linux = self.bootstrap("linux-arm64")
        self.case.command(platform="linux-arm64", owner="operator", seconds=600)
        for _ in range(36):
            self.tick(17 * GIB)
        self.case.command(action="pause")
        for _ in range(90):
            self.tick(24 * GIB)
        state = self.case.broker.snapshot()
        self.assertTrue(state["admission"]["paused"])
        self.assertEqual(state["intake_drain"]["owner"], "operator")
        self.assertTrue(worker.request(linux, "heartbeat")["drain_requested"])
        self.assertEqual(len(self.launches), 8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("suite", choices=("red", "qualification"))
    parser.add_argument("--revision", default=BASELINE)
    parser.add_argument("--logs", type=Path)
    args = parser.parse_args()
    upstream = args.upstream.resolve()
    actual = subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD"], text=True).strip()
    if actual != args.revision:
        parser.error(f"Expected upstream {args.revision}, found {actual}")
    if subprocess.check_output(
        ["git", "-C", upstream, "status", "--porcelain", "--untracked-files=all", "--", "scripts/runners"],
        text=True,
    ):
        parser.error("Use a clean upstream scripts/runners directory")
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(upstream / "scripts/runners/tests"), str(upstream / "scripts/runners")]
    global PlatformDrainTests, PLATFORMS, WorkerTransport, supervisor, transport, worker, github_api, SCOPE, LOGS
    from test_platform_drain import PlatformDrainTests, PLATFORMS, SCOPE
    from transport import WorkerTransport
    import github_api
    import supervisor
    import transport
    import worker
    LOGS = args.logs
    loader = unittest.TestLoader()
    scenario = Red if args.suite == "red" else Qualification
    tests = unittest.TestSuite([
        loader.loadTestsFromTestCase(Evidence),
        loader.loadTestsFromTestCase(scenario),
    ])
    return 0 if unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
