"""Exercise package handoffs against the upstream supervisor on loopback."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

from bel_offline_supervisor import process_birth, read
from test_bel_offline_supervisor import UPSTREAM

LAUNCH = """
from pathlib import Path
import os
import sys
import bel_offline_supervisor as fixture
import retire

root, port = Path(sys.argv[1]), int(sys.argv[2])
fixture.WORK = root / "workload"
# Replace the system manager probe for this offline process.
retire.unit_generation = lambda _: (os.environ["INVOCATION_ID"], os.getpid())
raise SystemExit(fixture.serve({
    "mode": "standalone", "state_dir": str(root / "state"), "runtime_dir": sys.argv[3],
    "broker_port": port, "installation": "bel-ci", "worker_user": "beloffline",
    "remote_worker": {"name": "offline"}, "package_update_restart": True,
    "accounts": [], "poll_seconds": .1, "discovery_seconds": .1, "max_ready_listeners": 1,
}, fixture.WORK))
"""


@unittest.skipUnless(UPSTREAM, "Set BEL_UPSTREAM_RUNNERS to the upstream scripts/runners path")
class RegisteredIdleTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.work = self.root / "workload"
        self.work.mkdir()
        self.log = self.root / "supervisor.log"
        self.process = None
        self.addCleanup(self.stop)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]
        (self.state / "remote-owner.json").write_text(json.dumps({
            "state": str(self.state), "runtime": UPSTREAM, "installation": "bel-ci",
            "worker_user": "beloffline", "needrestart_sha256": "0" * 64,
        }))

    def launch(self):
        self.invocation = uuid.uuid4().hex
        qa = str(Path(__file__).resolve().parent)
        env = {**os.environ, "PYTHONPATH": os.pathsep.join((qa, UPSTREAM)),
               "INVOCATION_ID": self.invocation}
        with self.log.open("a") as stream:
            self.process = subprocess.Popen(
                [sys.executable, "-c", LAUNCH, str(self.root), str(self.port), UPSTREAM],
                env=env, stdout=stream, stderr=subprocess.STDOUT,
            )
        self.wait(lambda: self.status().get("package_update_restart", {}).get("invocation")
                  == self.invocation, "current supervisor")

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        for path in self.work.glob("*/agent.json"):
            agent = read(path)
            if agent["birth"] and process_birth(agent["pid"]) == agent["birth"]:
                try:
                    os.killpg(agent["pid"], 15)
                except ProcessLookupError:
                    pass

    def status(self):
        return read(self.state / "status.json")

    def wait(self, check, label, seconds=12, allow_exit=False):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if value := check():
                return value
            if not allow_exit and self.process.poll() is not None:
                break
            time.sleep(.03)
        markers = [str(path.relative_to(self.root)) for path in self.work.rglob("*")]
        self.fail(f"Expected {label}\n{self.status()}\n{markers}\n{self.log.read_text()}")

    def offer(self, name):
        pending = self.work / "offer.tmp"
        pending.write_text(name)
        pending.replace(self.work / "offer")
        return self.work / name

    def request(self):
        subprocess.run(
            [sys.executable, "-c",
             "import pathlib,sys,retire; root,runtime,invocation,pid=sys.argv[1:]; "
             "retire.unit_generation=lambda _: (invocation,int(pid)); "
             "retire.request(pathlib.Path(root),'bel-ci-supervisor.service',pathlib.Path(runtime))",
             str(self.state), UPSTREAM, self.invocation, str(self.process.pid)],
            env={**os.environ, "PYTHONPATH": UPSTREAM}, check=True, timeout=5,
        )
        return read(self.state / "retire-request.json")

    def ready(self, gate):
        def check():
            registration = read(gate / "registration.json")
            listener = read(gate / "listener.json")
            workers = self.status().get("workers", {})
            row = workers.get(registration.get("worker"), {})
            if listener and row.get("phase") == "ready":
                self.assertEqual(list(workers), [registration["worker"]])
                return registration, listener, row["attempt"]
        return self.wait(check, "registered idle listener")

    def test_twenty_handoffs_then_assignment_and_replacement(self):
        gate = self.offer("idle1")
        (self.work / "idle-mode").touch()
        self.launch()
        identity = self.ready(gate)
        registration, listener, attempt = identity
        self.assertTrue(listener["birth"])
        for cycle in range(20):
            pause = gate / "pause-after-ack"
            (gate / "ack.paused").unlink(missing_ok=True)
            pause.touch()
            started = time.monotonic()
            request = self.request()
            self.wait(lambda: self.process.poll() is not None, f"restart cycle {cycle + 1}",
                      seconds=14, allow_exit=True)
            self.assertEqual(self.process.returncode, 75)
            commit = read(self.state / "retire-state.json")
            self.assertEqual({key: commit[key] for key in request}, request)
            self.assertEqual(commit["carried"], [{"worker": registration["worker"], "attempt": attempt}])
            self.wait(lambda: (gate / "ack.paused").exists(), "acknowledgement gate", allow_exit=True)
            if cycle == 19:
                (gate / "assign").touch()
                pause.unlink()
                self.wait(lambda: (gate / "start.disconnected").exists(),
                          "assignment observed closed broker", allow_exit=True)
            successor_started = time.monotonic()
            self.launch()
            if cycle != 19:
                pause.unlink()
                self.assertEqual(self.ready(gate), identity)
                self.wait(
                    lambda: self.status()["workers"][registration["worker"]]["heartbeat"] >= successor_started,
                    "authenticated heartbeat on the successor",
                )
            self.assertEqual(process_birth(listener["pid"]), listener["birth"])
            self.assertLess(time.monotonic() - started, 14)
            self.assertEqual(list(self.work.glob("*/registration.json")), [gate / "registration.json"])

        self.wait(lambda: (gate / "active.entered").exists(), "admitted assignment")
        request = self.request()
        self.wait(lambda: self.status().get("package_update_restart", {}).get("request") == request,
                  "active package request")
        self.assertTrue(self.status()["admission"]["lease"])
        self.assertIsNone(self.process.poll())
        (gate / "active.release").touch()
        self.wait(lambda: (gate / "post.entered").exists(), "post step")
        self.assertTrue(self.status()["admission"]["lease"])
        self.assertIsNone(self.process.poll())
        self.assertFalse((gate / "runner.exit").exists())
        (gate / "post.release").touch()
        self.wait(lambda: (gate / "cleanup.complete").exists(), "cleanup proof")
        self.assertEqual((gate / "runner.exit").read_text(), "0\n")
        self.wait(lambda: self.process.poll() is not None, "restart after cleanup", allow_exit=True)
        self.assertEqual(self.process.returncode, 75)
        self.assertEqual(read(self.state / "retire-state.json")["invocation"], request["invocation"])
        self.assertFalse((gate / "interrupted").exists())
        self.assertFalse((gate / "registration.json").exists())
        replacement = self.offer("idle2")
        self.launch()
        new_registration, _, new_attempt = self.ready(replacement)
        self.assertNotEqual(new_registration["worker"], registration["worker"])
        self.assertNotEqual(new_attempt, attempt)

    def test_ambiguous_inventory_blocks_package_commit(self):
        (self.work / "idle-mode").touch()
        gate = self.offer("ambiguous")
        self.launch()
        identity = self.ready(gate)
        marker = gate / "ambiguous-owner"
        marker.touch()
        self.request()
        self.wait(lambda: (self.status().get("pool", {}).get("error") or {}).get("category") == "ValueError",
                  "inventory rejection")
        self.assertFalse((self.state / "retire-state.json").exists())
        self.assertEqual(self.ready(gate), identity)
        self.assertIsNone(self.process.poll())
        marker.unlink()
        self.wait(lambda: self.process.poll() is not None, "handoff after ownership is confirmed",
                  allow_exit=True)
        self.assertEqual(self.process.returncode, 75)

    def test_idle_repository_rotates_without_package_request(self):
        (self.work / "idle-mode").touch()
        (self.work / "rotation-mode").touch()
        demand = self.work / "demand"
        demand.write_text("rotation")
        gate = self.offer("rotate")
        self.launch()
        registration, listener, _ = self.ready(gate)
        demand.unlink()
        self.wait(lambda: (gate / "rotation.complete").exists(), "authenticated idle drain")
        self.wait(lambda: not (gate / "registration.json").exists(), "registration deletion")
        self.wait(lambda: not self.status().get("workers"), "retirement")
        self.assertIsNone(process_birth(listener["pid"]))
        self.assertFalse((gate / "active.entered").exists())
        self.assertFalse((self.state / "retire-request.json").exists())
        self.assertIsNone(self.process.poll())
        audit = read(self.state / "retired-audit.json")
        self.assertEqual([row["worker"] for row in audit], [registration["worker"]])

    @unittest.skipUnless(os.environ.get("BEL_CHECK_ADOPTED_ROTATION"),
                         "Set BEL_CHECK_ADOPTED_ROTATION=1 for the separate adopted rotation blocker")
    def test_adopted_idle_repository_yields_capacity_to_competing_demand(self):
        (self.work / "idle-mode").touch()
        (self.work / "rotation-mode").touch()
        demand = self.work / "demand"
        demand.write_text("rotation")
        gate = self.offer("parked")
        self.launch()
        prior = self.ready(gate)
        self.request()
        self.wait(lambda: self.process.poll() is not None, "adoptable handoff", allow_exit=True)
        self.assertEqual(self.process.returncode, 75)
        self.launch()
        self.assertEqual(self.ready(gate), prior)
        hold_exit = gate / "hold-drain-exit"
        hold_exit.touch()
        pending = self.work / "demand.tmp"
        pending.write_text("competing")
        pending.replace(demand)
        competing = self.offer("competing")
        self.wait(lambda: (gate / "rotation.complete").exists(), "adopted repository idle drain")
        self.wait(lambda: (gate / "drain-exit-pending").exists(), "guest exit rejected while live")
        registration, listener, attempt = prior
        self.assertEqual(process_birth(listener["pid"]), listener["birth"])
        self.assertEqual(read(gate / "registration.json"), registration)
        self.assertFalse(competing.exists())
        hold_exit.unlink()
        self.wait(lambda: not (gate / "registration.json").exists(), "adopted registration deletion")
        new_registration, _, new_attempt = self.ready(competing)
        self.assertNotEqual(new_registration["worker"], registration["worker"])
        self.assertNotEqual(new_attempt, attempt)
        self.assertIsNone(process_birth(listener["pid"]))
        self.assertEqual((gate / "runner.exit").read_text(), "0\n")
        self.assertFalse((gate / "interrupted").exists())
        self.wait(lambda: any(
            row["worker"] == registration["worker"] and row["attempt"] == attempt
            for row in read(self.state / "retired-audit.json") or []
        ), "exact worker and attempt retired")
        self.assertIsNone(self.process.poll())
