"""Run real slot processes with a disposable queue and no service credentials."""
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"
sys.path.insert(0, str(SCRIPTS))
import pool_rollout as roll


class SlotInspectionTests(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, "-I", "-B", SCRIPTS / "pool_rollout.py", *args],
            capture_output=True, text=True, timeout=5, env={"PATH": ""},
        )

    def test_pool_path_without_rollout_gate_uses_normal_preflight(self):
        from unittest.mock import Mock, patch
        import worker_loop

        with tempfile.TemporaryDirectory() as tmp:
            loop = Path(tmp).resolve() / "native-pool" / "slot-1" / "loop"
            loop.mkdir(parents=True, mode=0o700)
            admission = Mock(side_effect=AssertionError("unexpected managed admission"))
            normal = Mock(side_effect=ValueError("ordinary preflight"))
            with (patch.dict(os.environ, {}, clear=True),
                  patch.object(worker_loop.signal, "signal"),
                  patch.object(worker_loop.subprocess, "run"),
                  patch.object(worker_loop, "supports_linked_intake", return_value=False),
                  self.assertRaisesRegex(ValueError, "ordinary preflight")):
                worker_loop.run_worker("fixture", loop, 1, normal, Mock(), protocols=set(),
                                       admission_preflight=admission)
            admission.assert_not_called()

    def test_pending_adoption_admission_for_both_pools(self):
        from unittest.mock import Mock, patch
        import worker_loop
        from codex_release_launch import PendingHookReview

        for pool in ("native-pool", "build-pool"):
            for outcome in ("trusted", "signer lost", "unresolved assignment", "unrelated", "drain"):
                with self.subTest(pool=pool, outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                    loop = Path(tmp).resolve() / pool / "slot-1" / "loop"
                    loop.mkdir(parents=True, mode=0o700)
                    self.assertTrue(roll.managed(loop))
                    acquire = Mock(side_effect=ValueError("fixture stopped after admission"))
                    launch = Mock()
                    second = {
                        "signer lost": ValueError("signer lost"),
                        "unrelated": ValueError("unrelated preflight error"),
                    }.get(outcome)
                    pending = PendingHookReview("fixture alias")
                    probes = [pending, pending, None] if outcome == "trusted" else [pending, second]
                    preflight = Mock(side_effect=probes)

                    def wait(_):
                        acquire.assert_not_called()
                        launch.assert_not_called()
                        with roll.lock(loop):
                            if outcome == "unresolved assignment":
                                (loop / ".pool-claiming").touch()
                            if outcome == "drain":
                                roll.write(loop, ".pool-taint", "drain")

                    env = {"TIXOLOGY_POOL_LOOP": str(loop), roll.GENERATION: "generation:fingerprint"}
                    with (patch.dict(os.environ, env, clear=True),
                          patch.object(worker_loop.signal, "signal"),
                          patch.object(worker_loop.subprocess, "run") as register,
                          patch.object(worker_loop, "read_result", acquire),
                          patch.object(worker_loop, "supports_linked_intake", return_value=False),
                          patch.object(roll.Fingerprint, "current", return_value="fingerprint"),
                          patch.object(worker_loop.time, "sleep", side_effect=wait)):
                        if outcome == "drain":
                            self.assertEqual(worker_loop.run_worker(
                                "fixture-tix", loop, None, Mock(), launch, protocols=set(),
                                admission_preflight=preflight), roll.RESTART)
                        else:
                            with self.assertRaisesRegex(ValueError, {
                                "trusted": "fixture stopped after admission",
                                "signer lost": "signer lost",
                                "unresolved assignment": "unresolved assignment",
                                "unrelated": "unrelated preflight error",
                            }[outcome]):
                                worker_loop.run_worker("fixture-tix", loop, None, Mock(), launch, protocols=set(),
                                                       admission_preflight=preflight)
                    self.assertEqual(acquire.call_count, int(outcome == "trusted"))
                    expected_probes = {"trusted": 3, "unresolved assignment": 1, "drain": 1}
                    self.assertEqual(preflight.call_count, expected_probes.get(outcome, 2))
                    register.assert_called_once()

    def test_verified_launcher_imports_leave_no_bytecode(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"HOME": tmp, "PATH": os.defpath, "TIXOLOGY_TURN_BINARY": sys.executable,
                   "TIXOLOGY_PROFILE": "fixture",
                   "TIXOLOGY_SESSION_SOCKET": "/fixture/slot.sock", "TIXOLOGY_SESSION_CAPABILITY": "fixture"}
            for args in (["pool_rollout.py"], ["agent-launch.py", "--supervised-loop"]):
                with self.subTest(entry=args[0]):
                    scripts = Path(tmp) / args[0] / "scripts"
                    shutil.copytree(SCRIPTS, scripts, ignore=shutil.ignore_patterns("__pycache__"))
                    result = subprocess.run([sys.executable, "-E", scripts / args[0], *args[1:], "--help"],
                                            cwd=tmp, env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertFalse((scripts / "__pycache__").exists())

    def test_help_describes_session_and_inspection(self):
        result = self.invoke("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("run-session", result.stdout)
        self.assertIn("status", result.stdout)

    def test_local_status_preserves_slots_and_hides_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            pool = Path(tmp).resolve() / "native-pool"
            loops = [pool / f"slot-{n}" / "loop" for n in (1, 2)]
            for loop in loops:
                loop.mkdir(parents=True, mode=0o700)
            roll.write(loops[1], ".pool-taint", "drain")
            roll.write(loops[1], ".pool-claiming", ["private-generation", 1])
            claim = loops[1] / "claim-xyz"
            claim.mkdir(mode=0o700)
            (claim / "binding.json").write_text("private-lease")

            def snapshot():
                return {p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                        for p in pool.rglob("*")}

            before = snapshot()
            result = self.invoke("status", pool)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(snapshot(), before)
            self.assertNotIn("private-", result.stdout + result.stderr)
            empty, fenced = json.loads(result.stdout)["slots"]
            self.assertFalse(empty["claiming"])
            self.assertFalse(empty["binding"])
            self.assertIsNone(empty["taint"])
            self.assertTrue(fenced["claiming"])
            self.assertTrue(fenced["binding"])
            self.assertFalse(fenced["operation_record"])
            self.assertEqual(fenced["taint"], "drain")
            self.assertEqual(json.loads(self.invoke("status", loops[1]).stdout)["slots"], [fenced])
            self.assertNotEqual(self.invoke("status", pool, "--binary", "tix").returncode, 0)

    def test_partial_or_unsafe_pool_does_not_hide_a_slot(self):
        with tempfile.TemporaryDirectory() as tmp:
            pool = Path(tmp).resolve() / "build-pool"
            loop = pool / "slot-1" / "loop"
            loop.mkdir(parents=True, mode=0o700)
            (loop / "claim-empty").mkdir(mode=0o700)
            roll.write(loop, ".pool-admission-operation", {"operation": "private-id"})
            result = self.invoke("status", pool)
            self.assertEqual(result.returncode, 0, result.stderr)
            slot, = json.loads(result.stdout)["slots"]
            self.assertTrue(slot["operation_record"])
            self.assertFalse(slot["binding"])
            self.assertNotIn("private-id", result.stdout)
            second = pool / "slot-2"
            second.mkdir()
            for invalid in ("missing", "link", "bad-taint"):
                with self.subTest(invalid=invalid):
                    if invalid == "link":
                        (second / "loop").symlink_to(loop)
                    if invalid == "bad-taint":
                        (second / "loop").unlink()
                        (second / "loop").mkdir(mode=0o700)
                        roll.write(second / "loop", ".pool-taint", "unknown")
                    result = self.invoke("status", pool)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")

    def test_unsafe_loop_is_never_reported_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            loop = Path(tmp).resolve() / "loop"
            loop.mkdir(mode=0o700)
            (loop / "claim-link").symlink_to(loop.parent)
            result = self.invoke("status", loop)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsafe", result.stderr)
            self.assertEqual(result.stdout, "")


class AdmissionRecoveryTests(unittest.TestCase):
    def test_session_wrapper_restarts_once_only_after_unassigned_proof(self):
        from unittest.mock import patch
        for outcome in ("unassigned", "assigned", "signer-failed", "taint", "retained", "second-failure",
                        "no-receipt", "wrong-run"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                loop = Path(tmp).resolve() / "native-pool" / "slot-1" / "loop"
                loop.mkdir(parents=True, mode=0o700)
                operation = "100-" + "b" * 32
                calls = []
                def broker(binary, command, env):
                    calls.append(command)
                    if len(calls) == 1:
                        if outcome == "signer-failed":
                            return 1
                        marker = {"generation": "g", "count": 1, "operation": operation,
                                  "scope_digest": "a"*64,
                                  "run": "wrong" if outcome == "wrong-run" else env[roll.SESSION_RUN]}
                        roll.write(loop, ".pool-admission-operation", marker)
                        roll.write(loop, ".pool-claiming", ["g", 1])
                        if outcome == "taint":
                            roll.request(loop, "drain")
                        if outcome == "retained":
                            retained = loop / "claim-active"
                            retained.mkdir()
                            (retained / "binding.json").touch()
                        return roll.ADMISSION_INTERRUPTED
                    if len(calls) == 2 and outcome in ("unassigned", "second-failure"):
                        marker = roll.read(loop, ".pool-admission-operation")
                        roll.write(loop, ".pool-unassigned-" + operation,
                                   {"admission": marker, "response": {"operation": operation, "outcome": "unassigned"}})
                        (loop / ".pool-claiming").unlink()
                        (loop / ".pool-admission-operation").unlink()
                        return 0
                    return 0 if outcome in ("unassigned", "no-receipt") else 1
                with patch.object(roll, "broker_run", broker):
                    self.assertEqual(roll.run_session(loop, sys.executable, ["launch"]),
                                     0 if outcome == "unassigned" else
                                     (1 if outcome in ("signer-failed", "second-failure") else roll.ADMISSION_INTERRUPTED))
                expected = 3 if outcome in ("unassigned", "second-failure") else (2 if outcome in ("assigned", "no-receipt") else 1)
                self.assertEqual(len(calls), expected)
                if expected == 3:
                    self.assertIn("recover-admission", calls[1])
                    self.assertEqual(calls[2], ["launch"])

    def test_startup_waits_for_operator_and_respects_new_taints(self):
        from unittest.mock import Mock, patch

        with tempfile.TemporaryDirectory() as tmp:
            loop = Path(tmp).resolve() / "build-pool" / "slot-1" / "loop"
            loop.mkdir(parents=True, mode=0o700)
            broker = Mock()
            with patch.object(roll, "broker_run", broker):
                with self.assertRaisesRegex(ValueError, "managed build-pool or native-pool"):
                    roll.run_session(Path(tmp).resolve(), sys.executable, ["launch"])
                with patch.dict(os.environ, {"TIXOLOGY_SESSION_SOCKET": "/fixture"}):
                    with self.assertRaisesRegex(ValueError, "outside any signing session"):
                        roll.run_session(loop, sys.executable, ["launch"])
                roll.write(loop, ".pool-claiming", ["g", 1])
                with self.assertRaisesRegex(ValueError, "reconcile the retained"):
                    roll.run_session(loop, sys.executable, ["launch"])
                (loop / ".pool-claiming").unlink()
                retained = loop / "claim-retained"
                retained.mkdir()
                binding = retained / "binding.json"
                binding.touch()
                with self.assertRaisesRegex(ValueError, "reconcile the retained"):
                    roll.run_session(loop, sys.executable, ["launch"])
                binding.unlink()
                retained.rmdir()
                broker.assert_not_called()
            roll.request(loop, "immediate")
            launch = Mock()
            with patch.dict(os.environ, {roll.SESSION_RESPAWN: "1"}):
                self.assertEqual(roll.supervise(loop, sys.executable, launch, 1),
                                 roll.ADMISSION_INTERRUPTED)
            launch.assert_not_called()
            self.assertEqual(roll.taint(loop), "immediate")

    def test_fresh_broker_subprocess_recovers_both_pool_layouts(self):
        import textwrap

        for pool in ("native-pool", "build-pool"):
            with self.subTest(pool=pool), tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp).resolve()
                root = state / pool / "slot-1"
                loop = root / "loop"
                loop.mkdir(parents=True, mode=0o700)
                broker = state / "tix"
                broker.write_text(f"#!{sys.executable}\n" + textwrap.dedent("""
                    import json, os, sys
                    from pathlib import Path
                    args = sys.argv[1:]
                    if args[:3] == ["credentials", "attach", "--pid"] and args[4:] == ["--require-worker"]:
                        assert os.environ["TIXOLOGY_SESSION_SOCKET"] == "/fixture/slot.sock"
                        assert args[3] == Path("supervisor.pid").read_text()
                        if os.environ.get("DENY_ATTACH"):
                            raise SystemExit(1)
                        Path("attached").touch(exist_ok=False)
                        raise SystemExit(0)
                    if args[:2] == ["session", "run"]:
                        if Path("supervisor.pid").exists():
                            assert Path("attached").exists()
                        Path("supervisor.pid").write_text(str(os.getppid()))
                        log = Path("broker.log")
                        with log.open("a") as out:
                            print(os.getpid(), file=out)
                        target, *rest = args[args.index("--") + 1:]
                        env = dict(os.environ, TIXOLOGY_SESSION_SOCKET="/fixture/slot.sock",
                                   TIXOLOGY_SESSION_CAPABILITY="fixture")
                        os.execvpe(target, [target, *rest], env)
                    if args == ["pubkey"]:
                        print("a" * 64)
                    elif args[:2] == ["request", "POST"]:
                        operation = args[2].split("/")[-2]
                        print(json.dumps({"operation": operation, "outcome": "unassigned"}))
                    else:
                        raise SystemExit(1)
                """))
                broker.chmod(0o700)
                worker = root / "worker.py"
                worker.write_text(textwrap.dedent("""
                    import os, subprocess, sys
                    from pathlib import Path
                    assert sys.dont_write_bytecode
                    sys.path.insert(0, sys.argv[1])
                    import pool_rollout as roll
                    loop, binary = Path(sys.argv[2]), sys.argv[3]
                    if (len(Path("broker.log").read_text().splitlines()) == 3
                            and os.environ.get(roll.SESSION_RESPAWN) == "1"):
                        assert roll.read(loop, ".pool-claiming") is None
                        raise SystemExit(0)
                    os.environ[roll.GENERATION] = "b" * 32 + ":" + roll.Fingerprint(binary).current()
                    os.environ.update(TIXOLOGY_POOL_INITIAL="1", TIXOLOGY_POOL_REMAINING="1")
                    def interrupted(operation):
                        Path("attempted").touch()
                        assert roll.OPERATION.fullmatch(operation)
                        raise subprocess.CalledProcessError(2, ["fixture-claim"])
                    gate = roll.Gate(loop, binary)
                    try:
                        gate.claim(interrupted, 0, roll.public_scope(binary, os.environ))
                    except roll.AdmissionInterrupted:
                        raise SystemExit(roll.ADMISSION_INTERRUPTED)
                    raise SystemExit(1)
                """))
                env = {**os.environ, "TIXOLOGY_ORIGIN": "https://fixture.invalid",
                       "TIXOLOGY_PROJECT": "fixture"}
                for key in ("TIXOLOGY_SESSION_SOCKET", "TIXOLOGY_SESSION_CAPABILITY", "PYTHONDONTWRITEBYTECODE"):
                    env.pop(key, None)
                command = [sys.executable, "-B", SCRIPTS / "pool_rollout.py", "run-session",
                           "--binary", broker, loop, "--", sys.executable, worker,
                           SCRIPTS, loop, broker]
                refused = subprocess.run(command, cwd=root, env={**env, "DENY_ATTACH": "1"},
                                         capture_output=True, timeout=15)
                self.assertNotEqual(refused.returncode, 0)
                self.assertFalse((root / "attempted").exists())
                self.assertFalse((loop / ".pool-claiming").exists())
                (root / "supervisor.pid").unlink()
                (root / "broker.log").unlink()
                subprocess.run(command, cwd=root, env=env, check=True, timeout=15)
                self.assertTrue((root / "attached").exists())
                pids = (root / "broker.log").read_text().splitlines()
                self.assertEqual(len(pids), 3)
                self.assertEqual(len(set(pids)), 3)
                self.assertEqual(len(list(loop.glob(".pool-unassigned-*"))), 1)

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
                with self.assertRaisesRegex(ValueError, "own first attempt"):
                    roll.recover_admission(loop, "tix", expected_run="missing")
                roll.write(loop, ".pool-claiming", ["g", 2])
                roll.write(loop, ".pool-admission-operation", {**record, "count": 2, "run": "fixture"})
                with self.assertRaisesRegex(ValueError, "own first attempt"):
                    roll.recover_admission(loop, "tix", expected_run="fixture")
                roll.write(loop, ".pool-claiming", ["g", 1])
                roll.write(loop, ".pool-admission-operation", record)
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
