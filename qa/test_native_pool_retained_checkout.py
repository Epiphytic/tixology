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

    def check_runtime(self, mode):
        with tempfile.TemporaryDirectory(prefix="retained-checkout-") as directory:
            state = Path(directory).resolve()
            native = state / "native-pool"
            hourly = state / "hourly-build-check"
            native.mkdir()
            hourly.mkdir()
            for name in ("guardian.py", "rollover.py", "expired_reassignment.py",
                         "recovery-common.py", "detached_release.py"):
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
            subprocess.run([sys.executable, str(test), "--isolated", str(state)],
                           check=True, timeout=15)
            if mode != "installed":
                subprocess.run([*install, "--restore", backup], check=True,
                               stdout=subprocess.DEVNULL)
                for name in ("native_pool.py", "supervision.py"):
                    if name in prior:
                        self.assertEqual((hourly / name).read_bytes(), prior[name])
                    else:
                        self.assertFalse((hourly / name).exists())


def exercise(state):
    native, hourly = (state / name for name in ("native-pool", "hourly-build-check"))
    sys.path[:0] = [str(native), str(hourly)]
    import guardian
    import native_pool as observer

    slot = native / "slot-2"
    checkout = state / "retained"
    checkout.mkdir()
    (slot / "work").mkdir(parents=True)
    path = slot / "loop" / "claim-display" / "binding.json"
    path.parent.mkdir(parents=True)
    now = int(time.time())
    uid = os.getuid()
    binding = dict(origin=observer.DEV[0], project=observer.DEV[1], ticket="display",
                   claim="1" * 64, signer="2" * 64, generation="3" * 64)
    path.write_text(json.dumps(binding))
    old = path.parent.parent / "claim-old" / "binding.json"
    old.parent.mkdir()
    old.write_text(json.dumps({"project": binding["project"], "ticket": "old", "claim": "4" * 64}))
    os.utime(old, (now - 100, now - 100))
    (slot / "supervisor.pid").write_text("100")
    host = dict(pid=201, parent=200, group=200, birth=now - 60, uid=uid, executable="/bin/codex")
    broker = dict(pid=200, parent=1, group=200, birth=now - 61, uid=uid, executable="/bin/tix")
    birth = datetime.fromtimestamp(host["birth"], timezone.utc)
    process_start = f"{uid} " + " ".join(birth.strftime("%a %b %d %H:%M:%S %Y").split())
    process_start = " ".join(str(int(field)) if i == 3 else field
                             for i, field in enumerate(process_start.split()))
    receipt = dict(binding=binding, pid=201, supervisor_pid=200, state="running",
                   process_start=process_start, last_renewed_at=now - 1)
    receipt_path = path.with_suffix(".json.exit.json")
    receipt_path.write_text(json.dumps(receipt))
    actual = dict(binding=str(path), context=True, home=None, run=None, worktree=None)
    status = dict(id="display", path="/task/display/", status="claimed",
                  claimant=binding["signer"], generation=binding["generation"], expires_at=now + 600)
    trace = state / "retained.jsonl"
    stamp = datetime.fromtimestamp(now - 3, timezone.utc).isoformat()
    # Run a real test against new bytes in the retained checkout, then put
    # the captured result into the fixture's exact host transcript format.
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
    pool = observer.Pool(hourly, native, executable=host["executable"])
    processes = {200: broker, 201: host}
    scope = ("--identity-file", str(slot / "identity.json"))
    args = [broker["executable"], "--origin", observer.DEV[0], "--project", observer.DEV[1],
            *scope, "session", "run", "--no-prompt", "--", host["executable"]]
    identity = {"public_key": binding["signer"]}
    hosts = {str(path): [host]}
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
        assert row["host_state"] == "live" and row["retained_checkout"], row
        assert row["operation"] == "test" and row["command_at"] == now - 3, row
        assert pool.retained_occupied(2, path)
        assert guardian.retained_occupied(2, [old]) is False
        guardian.tick(2, now)
        with patch.object(observer.Pool, "signed_status", side_effect=RuntimeError("signed read unavailable")):
            assert pool.retained_occupied(2, path) is None
            guardian.tick(2, now)
        assert not (slot / "guardian-slot.json").exists()
        assert old.exists() and path.exists()
        with patch.object(observer, "process_checkout", return_value=slot / "work"):
            assert not pool.retained_occupied(2, path)
        with patch.object(observer, "enrolled_checkout", return_value=None):
            assert not pool.retained_occupied(2, path)
        receipt_path.write_text(json.dumps({**receipt, "process_start": "stale birth"}))
        assert pool.retained_occupied(2, path) is None
        receipt_path.write_text(json.dumps(receipt))
        status["generation"] = "8" * 64
        assert not pool.retained_occupied(2, path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--observer", type=Path)
    parser.add_argument("--isolated", type=Path)
    options = parser.parse_args()
    if options.isolated:
        exercise(options.isolated)
    else:
        if not options.runtime or not options.observer:
            parser.error("--runtime and --observer are required")
        unittest.main(argv=[sys.argv[0]])
