"""Run real slot processes with a disposable queue and no service credentials."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"
sys.path.insert(0, str(SCRIPTS))
import pool_rollout as roll


class AdmissionRecoveryTests(unittest.TestCase):
    def test_legacy_marker_cannot_be_inferred_into_receipt(self):
        from unittest.mock import Mock, patch
        with tempfile.TemporaryDirectory() as tmp:
            loop = Path(tmp).resolve() / "loop"
            loop.mkdir(mode=0o700)
            roll.write(loop, ".pool-claiming", ["generation", 1])
            cmd = Mock()
            with patch.object(roll, "admission_request", cmd):
                with self.assertRaisesRegex(ValueError, "Preserve the existing marker"):
                    roll.recover_admission(loop, "tix")
            cmd.assert_not_called()

    def test_only_matching_unassigned_receipt_retires_the_marker(self):
        from unittest.mock import Mock, patch
        with tempfile.TemporaryDirectory() as tmp:
            loop = Path(tmp).resolve() / "loop"
            loop.mkdir(mode=0o700)
            scope = {"origin": "https://fixture.invalid", "project": "demo", "signer": "a"*64,
                     "workspace": str(Path.cwd().resolve())}
            op = "100-" + "b"*32
            record = {"generation": "g", "count": 1, "operation": op, "scope_digest": roll.scope_digest(scope)}
            roll.write(loop, ".pool-admission-operation", record)
            roll.write(loop, ".pool-claiming", ["g", 1])
            cmd = Mock(return_value={"operation": op, "outcome": "assigned"})
            with patch.object(roll, "public_scope", return_value=scope), patch.object(roll, "admission_request", cmd):
                with self.assertRaisesRegex(ValueError, "assigned"):
                    roll.recover_admission(loop, "tix")
                self.assertEqual(roll.read(loop, ".pool-admission-operation"), record)
                cmd.return_value["outcome"] = "unassigned"
                with patch.object(roll, "public_scope", return_value={**scope, "signer": "c"*64}):
                    with self.assertRaisesRegex(ValueError, "original signer"):
                        roll.recover_admission(loop, "tix")
                with roll.lock(loop, "supervisor"):
                    with self.assertRaisesRegex(ValueError, "slot is busy"):
                        roll.recover_admission(loop, "tix")
                self.assertEqual(cmd.call_count, 1)
                roll.request(loop, "immediate")
                roll.recover_admission(loop, "tix")
                self.assertEqual(roll.taint(loop), "immediate")
                self.assertIsNone(roll.read(loop, ".pool-claiming"))
                self.assertTrue((loop / (".pool-unassigned-" + op)).exists())



def fixture(loop, binary):
    def launch(env):
        with subprocess.Popen([sys.executable, __file__, "child", loop, binary],
                              env=env, process_group=0) as child:
            signal.signal(signal.SIGTERM, lambda sig, frame: child.terminate())
            return roll.watch(child, loop)
    return roll.supervise(loop, binary, launch)


def child(loop, binary):
    gate = roll.Gate(loop, binary)
    def log(event):
        with (loop / "log").open("a") as out:
            print(event, os.getpid(), file=out)
    log("start")
    def claim():
        if (loop / "offer").exists():
            (loop / "offer").unlink()
            log("claim")
            return True
    for count in range(3):
        if gate.claim(claim, count) is None:
            return roll.RESTART
        while not (loop / "finish").exists():
            time.sleep(.03)
        (loop / "finish").unlink()
        log("finished")
    return 0


class PoolRollout(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.binary = self.root / "tix"
        self.update("one")

    def update(self, data):
        candidate = self.root / "download"
        candidate.write_text(data)
        candidate.replace(self.binary)

    def start(self, pool="native-pool", busy=True):
        loop = self.root / pool / "slot-1/loop"
        loop.mkdir(parents=True, mode=0o700)
        if busy:
            (loop / "offer").touch()
        process = subprocess.Popen([sys.executable, __file__, "supervisor", loop, self.binary])
        def stop():
            if process.poll() is None:
                process.terminate()
            process.wait(6)
        self.addCleanup(stop)
        self.wait(loop, "claim" if busy else "start")
        return loop

    def wait(self, loop, event, count=1):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if (loop / "log").exists():
                events = (loop / "log").read_text().splitlines()
                found = [line.split()[1] for line in events if line.startswith(event+" ")]
                if len(found) >= count:
                    return found
            time.sleep(.03)
        self.fail((loop / "log").read_text() if (loop / "log").exists() else "no log")

    def test_atomic_install_drains_both_pools_before_new_claim(self):
        slots = [self.start(pool) for pool in ("native-pool", "build-pool")]
        self.update("two")
        for loop in slots:
            (loop / "offer").touch()
            (loop / "finish").touch()
        for loop in slots:
            ids = self.wait(loop, "claim", 2)
            self.assertNotEqual(*ids)
            self.assertEqual(self.wait(loop, "finished"), ids[:1])
            self.assertEqual(self.wait(loop, "start", 2), ids)

    def test_idle_identical_reinstall_then_manual_drain(self):
        loop = self.start(busy=False)
        self.update("one")
        time.sleep(.65)
        self.assertEqual(len(self.wait(loop, "start")), 1)
        roll.request(loop, "drain")
        self.wait(loop, "start", 2)

    def test_immediate_interrupt_preserves_work_and_blocks_claims(self):
        loop = self.start()
        pending = loop / "claim-old"
        pending.mkdir()
        binding = pending / "binding.json"
        binding.write_text("evidence")
        (loop / "offer").touch()
        roll.request(loop, "immediate")
        self.wait(loop, "start", 2)
        self.assertEqual(binding.read_text(), "evidence")
        self.assertEqual(len(self.wait(loop, "claim")), 1)
        self.assertNotIn("finished", (loop / "log").read_text())
        pending.rename(loop / "settled-old")
        self.wait(loop, "claim", 2)

    def test_stalled_admission_allows_taint_without_second_claim(self):
        loop = self.root
        def launch(env):
            os.environ[roll.GENERATION] = env[roll.GENERATION]
            self.addCleanup(os.environ.pop, roll.GENERATION)
            gate = roll.Gate(loop, self.binary)
            def acquire():
                thread = threading.Thread(target=roll.request, args=(loop, "drain"))
                thread.start()
                thread.join(1)
                self.assertFalse(thread.is_alive())
                return True
            self.assertTrue(gate.claim(acquire, 0))
            self.assertIsNone(gate.claim(self.fail, 1))
            return roll.RESTART
        self.assertEqual(roll.supervise(loop, self.binary, launch, 1), 0)

    def test_immediate_does_not_reset_limit(self):
        budgets = []
        def launch(env):
            budgets.append(env["TIXOLOGY_POOL_REMAINING"])
            if len(budgets) == 2:
                return 0
            os.environ[roll.GENERATION] = env[roll.GENERATION]
            self.addCleanup(os.environ.pop, roll.GENERATION)
            roll.Gate(self.root, self.binary).claim(lambda: True, 0)
            roll.request(self.root, "immediate")
            return roll.RESTART
        self.assertEqual(roll.supervise(self.root, self.binary, launch, 2), 0)
        self.assertEqual(budgets, ["2", "1"])

    def test_staged_plugin_triggers_restart(self):
        state = self.root / "tixology-releases"
        state.mkdir()
        from unittest.mock import patch
        with patch.dict(os.environ, CODEX_HOME=str(self.root)):
            loop = self.start(busy=False)
            (state / "pending.json").write_text("fixture")
            self.wait(loop, "start", 2)

    def test_invalid_taint_stops_group(self):
        roll.write(self.root, ".pool-taint", "invalid")
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"],
                                 process_group=0)
        try:
            with self.assertRaises(ValueError):
                roll.watch(child, self.root)
            self.assertIsNotNone(child.poll())
        finally:
            child.kill()
            child.wait()

    def test_resume_authority_only_on_first_start(self):
        def launch(env):
            with unittest.mock.patch.dict(os.environ, env):
                gate = roll.Gate(self.root, self.binary)
                if not hasattr(self, "restarted"):
                    self.assertTrue(gate.allow_recovery)
                    self.restarted = True
                    roll.request(self.root, "immediate")
                    return roll.RESTART
                self.assertFalse(gate.allow_recovery)
                return 0
        import unittest.mock
        self.assertEqual(roll.supervise(self.root, self.binary, launch), 0)

    def test_invalid_record_fails_closed(self):
        roll.write(self.root, ".pool-taint", None)
        with self.assertRaises(ValueError):
            roll.taint(self.root)

    def test_refuses_insecure_loop(self):
        loop = self.root / "loop"
        loop.mkdir()
        loop.chmod(0o755)
        with self.assertRaises(ValueError):
            roll.request(loop, "immediate")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] in ("supervisor", "child"):
        fn = fixture if sys.argv[1] == "supervisor" else child
        raise SystemExit(fn(*map(Path, sys.argv[2:])))
    unittest.main()
