"""Qualify installed observer and guardian control flow for a retained checkout."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


class RetainedCheckout(unittest.TestCase):
    def test_guardian_and_hourly_observer(self):
        self.check_runtime("installed")

    def test_normal_installer_and_upgrade_preserve_retained_custody(self):
        for mode in ("fresh", "upgrade"):
            with self.subTest(mode=mode):
                self.check_runtime(mode)

    def test_guardian_restart_and_retained_host_exit(self):
        self.check_runtime("fresh", restart=True)

    def check_runtime(self, mode, *, restart=False):
        with tempfile.TemporaryDirectory(prefix="retained-checkout-") as directory:
            state = Path(directory).resolve()
            native = state / "native-pool"
            hourly = state / "hourly-build-check"
            native.mkdir()
            hourly.mkdir()
            for name in ("guardian.py", "rollover.py", "expired_reassignment.py",
                         "recovery-common.py", "detached_release.py"):
                shutil.copyfile(options.runtime / name, native / name)
            for name in ("builder_roster.py", "provider_capacity.py"):
                if (options.runtime / name).is_file():
                    shutil.copyfile(options.runtime / name, native / name)
            test = Path(__file__).resolve()
            installer = test.parents[1] / "deploy/hourly-build-check/install.py"
            prior = {}
            if mode != "fresh":
                for name in ("native_pool.py", "supervision.py"):
                    shutil.copyfile(options.observer / name, hourly / name)
                    prior[name] = (hourly / name).read_bytes()
            if mode != "installed":
                install = [sys.executable, "-B", str(installer), str(hourly)]
                backup = subprocess.check_output(install, text=True).strip()
                subprocess.run(install, check=True, stdout=subprocess.DEVNULL)
            command = [sys.executable, str(test), "--isolated", str(state)]
            if restart:
                self.exercise_restart(command, state)
            else:
                subprocess.run(command, check=True, timeout=15)
            if mode != "installed":
                subprocess.run([*install, "--restore", backup], check=True,
                               stdout=subprocess.DEVNULL)
                for name in ("native_pool.py", "supervision.py"):
                    if name in prior:
                        self.assertEqual((hourly / name).read_bytes(), prior[name])
                    else:
                        self.assertFalse((hourly / name).exists())

    def exercise_restart(self, command, state):
        test = Path(__file__).resolve()
        # Keep real process lifetimes across two fresh fixture interpreters.
        # The fixture injects executable and scoped read metadata.
        with subprocess.Popen(
            [sys.executable, str(test), "--broker"], cwd=state,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, start_new_session=True,
        ) as broker:
            worker_pid = int(broker.stdout.readline())
            (state / "processes").write_text(f"{broker.pid} {worker_pid}\n")
            for phase in ("live", "restart"):
                self.assertIsNone(broker.poll())
                subprocess.run([*command, "--phase", phase], check=True, timeout=15)
            broker.stdin.close()
            self.assertEqual(broker.wait(timeout=5), 0)
        subprocess.run([*command, "--phase", "exited"], check=True, timeout=15)


def exercise(state, phase):
    native, hourly = (state / name for name in ("native-pool", "hourly-build-check"))
    sys.path[:0] = [str(native), str(hourly)]
    import guardian
    import native_pool as observer
    import supervision

    slot = native / "slot-2"
    checkout = state / "retained"
    path = slot / "loop" / "claim-display" / "binding.json"
    replay = phase in {"restart", "exited"}
    now = int((state / "clock").read_text()) if replay else int(time.time())
    uid = os.getuid()
    binding = dict(origin=observer.DEV[0], project=observer.DEV[1], ticket="display",
                   claim="1" * 64, signer="2" * 64, generation="3" * 64)
    old = path.parent.parent / "claim-old" / "binding.json"
    broker_pid, host_pid = (map(int, (state / "processes").read_text().split()) if phase else (200, 201))
    host = dict(pid=host_pid, parent=broker_pid, group=broker_pid,
                birth=now - 60, uid=uid, executable="/bin/codex")
    broker = dict(pid=broker_pid, parent=1, group=broker_pid,
                  birth=now - 61, uid=uid, executable="/bin/tix")
    birth = datetime.fromtimestamp(host["birth"], timezone.utc)
    process_start = f"{uid} " + " ".join(birth.strftime("%a %b %d %H:%M:%S %Y").split())
    process_start = " ".join(str(int(field)) if i == 3 else field
                             for i, field in enumerate(process_start.split()))
    receipt = dict(binding=binding, pid=host_pid, supervisor_pid=broker_pid, state="running",
                   process_start=process_start, last_renewed_at=now - 1)
    receipt_path = path.with_suffix(".json.exit.json")
    if not replay:
        checkout.mkdir()
        (slot / "work").mkdir(parents=True)
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(binding))
        old.parent.mkdir()
        old.write_text(json.dumps({"project": binding["project"], "ticket": "old", "claim": "4" * 64}))
        os.utime(old, (now - 100, now - 100))
        (slot / "supervisor.pid").write_text("100")
        receipt_path.write_text(json.dumps(receipt))
        (state / "clock").write_text(str(now))
    actual = dict(binding=str(path), context=True, home=None, run=None, worktree=None)
    status = dict(id="display", path="/task/display/", status="claimed",
                  claimant=binding["signer"], generation=binding["generation"], expires_at=now + 600)
    trace = state / "retained.jsonl"
    if not replay:
        write_activity(checkout, trace, now)
    pool = observer.Pool(hourly, native, executable=host["executable"])
    processes = {broker_pid: broker, host_pid: host}
    scope = ("--identity-file", str(slot / "identity.json"))
    args = [broker["executable"], "--origin", observer.DEV[0], "--project", observer.DEV[1],
            *scope, "session", "run", "--no-prompt", "--", host["executable"]]
    identity = {"public_key": binding["signer"]}
    hosts = {str(path): [host]}
    if phase == "exited":
        hosts.clear()
        processes.clear()
    protected_files = (old, path, receipt_path, trace, checkout / "display.py", checkout / "test_display.py")
    custody = {file: file.read_bytes() for file in protected_files}
    with patch.object(observer, "ENROLLMENT_FILE", state / "missing-enrollment.json"):
        assert pool.retained_occupied(2, path) is False
    # Inject operating-system reads and protected enrollment. Keep the actual
    # observer, transcript parser and guardian control flow in the fixture.
    reads = SimpleNamespace(
        selected=lambda *_: identity, signed_command=lambda identity, *args: dict(status),
        runtime=lambda _: (broker["executable"], {}), scoped_selector=lambda _: list(scope),
        active_native=lambda _: False, signed_status=lambda *_: dict(status),
    )
    with (
        patch.multiple(guardian, **vars(reads)),
        patch.object(guardian, "start_recovery", side_effect=AssertionError("replacement started")),
        patch.object(guardian, "start_idle", side_effect=AssertionError("fresh claim wait started")),
        patch.object(guardian, "worktree_signature",
                     side_effect=AssertionError("guardian fell back to the canonical checkout")),
        patch.object(observer, "enrolled_checkout", lambda name, bound: checkout if bound == binding else None),
        patch.object(observer, "eligible_queue", return_value=[]),
        patch.object(observer.Pool, "check_signer"),
        patch.object(observer.Pool, "hosts", return_value=hosts),
        patch.object(observer, "process_info", processes.get),
        patch.object(observer, "process_arguments", lambda _: (args, [])),
        patch.object(observer, "command_environment", lambda _: actual),
        patch.object(observer, "process_checkout", lambda _: checkout, create=True),
        patch.object(observer, "open_transcript", lambda *_: trace),
        patch.object(observer, "waiting_for_review", return_value=False),
        patch.object(observer.Pool, "__init__",
                     lambda self, *a, **kw: self.__dict__.update(pool.__dict__)),
    ):
        row, _ = pool.observe_slot(2, hosts, {}, [])
        if phase == "exited":
            assert row["host_state"] == "dead" and row["same_generation"], row
            assert row["active_claim"] and not row["host_pids"] and "operation" not in row, row
            assert supervision.classify(row, now, set(), set()) == "claimed_without_host"
            assert pool.retained_occupied(2, path) is False
            with patch.object(observer, "enrolled_checkout", return_value=None):
                assert guardian.retained_custody(2, [path], identity) is False
            guardian.tick(2, now + 10)
            assert not (slot / "guardian-slot.json").exists()
            assert custody == {file: file.read_bytes() for file in protected_files}
            return
        assert row["host_state"] == "live" and row["retained_checkout"], row
        assert row["operation"] == "test" and row["command_at"] == now - 3, row
        assert supervision.classify(row, now, set(), set()) == "productive"
        assert pool.retained_occupied(2, path)
        assert guardian.retained_custody(2, [old], identity) is False
        guardian.tick(2, now)
        with patch.object(observer.Pool, "signed_status", side_effect=RuntimeError("signed read unavailable")):
            assert pool.retained_occupied(2, path) is None
            guardian.tick(2, now)
        assert not (slot / "guardian-slot.json").exists()
        assert old.exists() and path.exists()
        assert custody == {file: file.read_bytes() for file in protected_files}
        if phase:
            return
        with patch.object(observer, "process_checkout", return_value=slot / "work"):
            assert not pool.retained_occupied(2, path)
        with patch.object(observer, "enrolled_checkout", return_value=None):
            assert not pool.retained_occupied(2, path)
        receipt_path.write_text(json.dumps({**receipt, "process_start": "stale birth"}))
        assert pool.retained_occupied(2, path) is None
        receipt_path.write_text(json.dumps(receipt))
        status["generation"] = "8" * 64
        assert not pool.retained_occupied(2, path)


def write_activity(checkout, trace, now):
    stamp = datetime.fromtimestamp(now - 3, timezone.utc).isoformat()
    (checkout / "display.py").write_text("TITLE = 'Retained display'\n")
    (checkout / "test_display.py").write_text(
        "import unittest\nfrom display import TITLE\n"
        "class DisplayTest(unittest.TestCase):\n"
        "    def test_title(self): self.assertEqual(TITLE, 'Retained display')\n"
    )
    command = [sys.executable, "-m", "unittest", "test_display"]
    output = subprocess.run(command, cwd=checkout, text=True, capture_output=True, check=True)
    item = dict(type="CommandExecution", status="completed", exit_code=0, cwd=str(checkout),
                command=shlex.join(["python3", *command[1:]]), aggregated_output=output.stderr)
    trace.write_text(json.dumps(dict(type="event_msg", timestamp=stamp,
                                    payload=dict(type="item_completed", item=item,
                                                 started_at_ms=(now - 5) * 1000,
                                                 completed_at_ms=(now - 4) * 1000))) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--observer", type=Path)
    parser.add_argument("--isolated", type=Path)
    parser.add_argument("--phase", choices=("live", "restart", "exited"))
    parser.add_argument("--broker", action="store_true")
    options = parser.parse_args()
    if options.broker:
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) as worker:
            print(worker.pid, flush=True)
            try:
                sys.stdin.read()
            finally:
                worker.terminate()
    elif options.isolated:
        exercise(options.isolated, options.phase)
    else:
        if not options.runtime or not options.observer:
            parser.error("--runtime and --observer are required")
        unittest.main(argv=[sys.argv[0]])
