"""Exercise provider capacity recovery on a verified private supervisor copy."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import os
import runpy
import shutil
import sqlite3
import sys
from unittest.mock import Mock, patch
import subprocess
import tempfile
import textwrap
import unittest

REPO = Path(__file__).resolve().parents[1]
INTEGRATION = REPO / "integrations/native-pool"
SOURCE = None
BASELINE = False


class CapacityRecovery(unittest.TestCase):
    def load(self, directory=INTEGRATION):
        spec = importlib.util.spec_from_file_location(
            "provider_capacity", directory / "provider_capacity.py")
        capacity = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(capacity)
        return capacity

    def test_authoritative_permission_and_conflicting_evidence(self):
        module = self.load()
        account = "fixture-account"
        snapshot = {"limitId": "codex", "rateLimitReachedType": None,
                    "spendControlReached": False,
                    "primary": {"usedPercent": 22, "resetsAt": 600},
                    "secondary": None}
        result = {"accountId": account, "ordinaryUsageAllowed": True,
                  "rateLimits": snapshot, "rateLimitsByLimitId": {"codex": snapshot}}
        expected = module.digest(account.encode())
        self.assertTrue(module.permitted(result, expected, 100))
        for update in ({"ordinaryUsageAllowed": False}, {"ordinaryUsageAllowed": None},
                       {"accountId": "different"},
                       {"rateLimitsByLimitId": {"codex": {**snapshot,
                         "rateLimitReachedType": "rateLimitReached"}}}):
            with self.subTest(update=update):
                self.assertFalse(module.permitted({**result, **update}, expected, 100))

    def test_denial_stays_parked_and_approval_is_consumed_once(self):
        module = self.load()
        with tempfile.TemporaryDirectory() as scratch:
            slot = Path(scratch)
            now = [300]
            generation = "a" * 64
            observe = Mock(return_value=("exact",))
            probe = Mock(side_effect=[False, True])
            resume = Mock()
            args = (slot, generation, observe, probe, resume)
            module.recheck(*args, clock=lambda: now[0])
            module.recheck(*args, clock=lambda: now[0])
            self.assertEqual(probe.call_count, 1)
            resume.assert_not_called()
            now[0] += module.PROBE_INTERVAL
            module.recheck(*args, clock=lambda: now[0])
            module.recheck(*args, clock=lambda: now[0] + module.PROBE_INTERVAL)
            self.assertEqual(probe.call_count, 2)
            resume.assert_called_once()

    def test_app_server_subprocess_sends_only_readback(self):
        module = self.load()
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            binary = root / "codex"
            binary.write_text("#!" + sys.executable + "\n" + textwrap.dedent("""
                import json, os, pathlib, sys, time
                assert sys.argv[1:] == ["app-server"]
                assert pathlib.Path(os.environ["CODEX_HOME"]) == pathlib.Path.cwd()
                received = []
                for line in sys.stdin:
                    request = json.loads(line)
                    method = request["method"]
                    received.append(method)
                    if method == "initialize":
                        print(json.dumps({"id": 1, "result": {}}), flush=True)
                    if method == "account/rateLimits/read":
                        pathlib.Path("methods.json").write_text(json.dumps(received))
                        bucket = {"limitId": "codex", "rateLimitReachedType": None,
                                  "spendControlReached": False, "secondary": None,
                                  "primary": {"usedPercent": 22,
                                              "resetsAt": int(time.time()) + 300}}
                        print(json.dumps({"id": 2, "result": {
                            "ordinaryUsageAllowed": True, "accountId": "fixture",
                            "rateLimits": bucket}}), flush=True)
                """))
            binary.chmod(0o700)
            config = {"binary": str(binary), "home": str(root),
                      "account_sha256": module.digest(b"fixture")}
            self.assertTrue(module.probe(config, root))
            self.assertEqual(json.loads((root / "methods.json").read_text()),
                             ["initialize", "initialized", "account/rateLimits/read"])

    def test_attestation_requires_exact_private_host_configuration(self):
        module = self.load()
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            slot = root / "slot"
            slot.mkdir()
            files = {}
            for field, name in (("binary", "codex"), ("config", "config.toml"),
                                ("launcher", "launch.py"), ("context", "context.json")):
                files[field] = root / name
                files[field].write_text("fixture")
            files["binary"].chmod(0o700)
            exact = {"ticket": "fixture", "claim": "claim",
                     "generation": "generation", "owner": "owner"}
            attestation = {
                **exact, "schema": 1, "reason": "usage_limit_reached",
                "profile": "registered-codex-nonproject",
                "home": str(root), "binary": str(files["binary"]),
                "account_sha256": module.digest(b"account"),
                **{key + "_sha256": module.file_digest(value) for key, value in files.items()},
            }
            record = slot / "provider-capacity.json"
            record.write_text(json.dumps(attestation))
            record.chmod(0o600)
            self.assertEqual(module.selected_host(slot, exact, files["context"]), attestation)
            self.assertIsNone(module.selected_host(slot, {**exact, "claim": "changed"}, files["context"]))
            for source in files.values():
                with self.subTest(source=source.name):
                    source.write_text("changed")
                    self.assertIsNone(module.selected_host(slot, exact, files["context"]))
                    source.write_text("fixture")

    def test_changed_fence_stays_parked(self):
        module = self.load()
        with tempfile.TemporaryDirectory() as scratch:
            observe = Mock(side_effect=[("before",), ("after",)])
            resume = Mock()
            module.recheck(Path(scratch), "b" * 64, observe, Mock(return_value=True),
                           resume, clock=lambda: 300)
            resume.assert_not_called()

    def copy_supervisor(self, root):
        for line in (SOURCE / "SHA256SUMS").read_text().splitlines():
            expected, name = line.split()
            self.assertEqual(hashlib.sha256((SOURCE / name).read_bytes()).hexdigest(), expected)
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SOURCE / name, target)
        if BASELINE:
            return
        if (root / "bin/codex").is_file():
            (root / "guardian.lock").touch(mode=0o600)
            with tempfile.TemporaryDirectory() as backups:
                subprocess.run([sys.executable, "-B", REPO / "deploy/native-pool/install-provider-capacity.py",
                                root, Path(backups) / "operator"], check=True)
        else:
            # Historical supervisor component snapshots predate the registered wrapper.
            shutil.copy2(INTEGRATION / "provider_capacity.py", root)
            subprocess.run(["git", "apply", str(INTEGRATION / "provider-capacity.patch")],
                           cwd=root, check=True)

    def test_supervisor_parks_then_resumes_exact_claim_once(self):
        self.run_supervisor("short")

    def test_supervisor_refreshes_lease_after_long_resume(self):
        for outcome in ("renewed", "expired", "wrong_owner", "wrong_generation",
                        "released", "completed", "wrong_completion"):
            with self.subTest(outcome=outcome):
                self.run_supervisor(outcome)

    def test_supervisor_rejects_invalid_launch_fences(self):
        for blocked in ("dirty", "handoff", "scope", "short_lease", "home"):
            with self.subTest(blocked=blocked):
                self.run_supervisor("short", blocked=blocked)

    def run_supervisor(self, outcome, *, blocked=None):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            self.copy_supervisor(root)
            slot = root / "slot-2"
            previous = slot / "loop/claim-fixture/binding.json"
            previous.parent.mkdir(parents=True)
            (slot / "work").mkdir()
            original = {"ticket": "fixture", "claim": "a" * 64, "generation": "b" * 64,
                        "signer": "c" * 64, "project": "tixology",
                        "origin": "https://tix.dev.epiphytic.org"}
            previous.write_text(json.dumps(original))
            if blocked == "handoff":
                with sqlite3.connect(previous.with_suffix(".json.sqlite3")) as database:
                    database.executescript("""
                        CREATE TABLE updates (state, delivery);
                        CREATE TABLE completion_request (comment);
                        CREATE TABLE handoff (armed);
                        INSERT INTO handoff VALUES (0);
                    """)
            documents = {"decisions": [], "project_ontologies": [], "specifications": []}
            previous.with_name("context.json").write_text(json.dumps({
                "task": {"id": "fixture"}, "revision": 1, "context": {"revision": 1, "rules": []},
                "intake": {"revision": 1, **documents},
            }))
            previous.with_name("context.started").touch()
            (slot / "provider-capacity.json").touch()
            exact = {**original, "owner": original["signer"], "attempt": 3,
                     "binding": str(previous), "worktree": "git-dir", "path": "/task/fixture/"}
            (slot / "guardian-recovery.json").write_text(json.dumps(exact))
            intake = {**documents, "ticket": "fixture", "project": "tixology",
                      "claim_id": original["claim"], "revision": 1, "pending_revision": None,
                      "next_cursor": None,
                      "scope_digest": "changed" if blocked == "scope" else "scope"}
            now = [1000]
            events = []
            sleeps = [0]
            launched = [False]
            observations = iter([False, True])

            def output(command, **kwargs):
                if command[0] == "git":
                    if command[-1] == "HEAD":
                        return "git-dir\nhead\n"
                    return b" M changed.py" if blocked == "dirty" else b""
                action = command[1]
                if action == "pubkey":
                    return original["signer"]
                if action == "claim-next":
                    Path(command[3]).write_text(json.dumps(original))
                    return json.dumps({"resumed": True, "revision": 1})
                if action == "status":
                    state = {"status": "claimed", "id": "fixture", "path": exact["path"],
                             "claimant": original["signer"], "generation": exact["generation"],
                             "expires_at": now[0] + 90 if blocked == "short_lease" else 2600}
                    if launched[0] and outcome != "short":
                        events.append("post_launch_status")
                        state["expires_at"] = now[0] + 900
                        if outcome == "expired":
                            state["expires_at"] = now[0] - 1
                        if outcome == "wrong_owner":
                            state["claimant"] = "different"
                        if outcome == "wrong_generation":
                            state["generation"] = "different"
                        if outcome == "released":
                            state["status"] = "awaiting_review"
                        if outcome in ("completed", "wrong_completion"):
                            state["status"] = "completed"
                    return json.dumps(state)
                if action == "request":
                    if command[-1].endswith("/revision/effective"):
                        return json.dumps({"revision": 1, "completion": {
                            "generation": exact["generation"], "owner": (
                                exact["owner"] if outcome != "wrong_completion" else "different"),
                        }})
                    return json.dumps({**intake, "rules": []})
                if action in {"heartbeat", "turn-update"}:
                    events.append(action)
                    return "{}"
                raise AssertionError(command)

            def sleep(_seconds):
                now[0] += 40 if blocked == "short_lease" else 301
                sleeps[0] += 1
                if sleeps[0] > 3:
                    raise SystemExit("fixture finished")

            def probe(config, worktree):
                events.append("probe")
                return next(observations)

            def launch(command, **kwargs):
                self.assertEqual(command[-2:], [str(root / "launch.py"), "2"])
                events.append("launch")
                launched[0] = True
                if outcome != "short":
                    now[0] += 3600
                return subprocess.CompletedProcess(command, 1)

            def successor(_executable, _arguments):
                events.append("successor")
                raise SystemExit("verified successor")

            if outcome in ("expired", "wrong_owner", "wrong_generation", "released", "wrong_completion"):
                end = "signed claim ceased to match after provider-capacity host"
            elif outcome == "completed":
                end = "verified successor"
            else:
                end = "fixture finished"

            sys.path.insert(0, str(root))
            try:
                expiry = __import__("expired_reassignment")
                with patch.dict(os.environ, {"TIXOLOGY_TURN_BINARY": "fixture-tix"}), \
                        patch.object(sys, "argv", ["recover-slot.py", "2", "hold"]), \
                        patch.dict(sys.modules, {"provider_capacity": self.load(root) if not BASELINE else None}), \
                        patch.object(expiry, "retired", return_value=True), \
                        patch.object(subprocess, "check_output", side_effect=output), \
                        patch.object(subprocess, "run", side_effect=launch), \
                        patch.object(os, "execv", side_effect=successor), \
                        patch("time.sleep", side_effect=sleep), patch("time.time", side_effect=lambda: now[0]):
                    if BASELINE:
                        with self.assertRaisesRegex(SystemExit, end):
                            runpy.run_path(str(root / "recover-slot.py"))
                    else:
                        module = sys.modules["provider_capacity"]
                        recheck = module.recheck
                        with patch.object(module, "selected_host", return_value={
                                    "head": "head", "scope_digest": "scope",
                                    "home": str(root / ("wrong-home" if blocked == "home" else "codex-home")),
                                }), \
                                patch.object(module, "sole_recovery_process", return_value={1: "broker", 2: "child"}), \
                                patch.object(module, "probe", side_effect=probe), \
                                patch.object(module, "recheck", side_effect=lambda *args: recheck(
                                    *args, clock=lambda: now[0])):
                            with self.assertRaisesRegex(SystemExit, end):
                                runpy.run_path(str(root / "recover-slot.py"))
            finally:
                sys.path.remove(str(root))
            if blocked:
                self.assertEqual(events, ["turn-update", "heartbeat", "heartbeat",
                                          "heartbeat", "heartbeat"])
                return
            prefix = ["turn-update", "heartbeat", "probe", "heartbeat", "probe", "launch"]
            suffix = {
                "short": ["heartbeat", "heartbeat"],
                "renewed": ["post_launch_status", "heartbeat", "post_launch_status", "heartbeat"],
                "completed": ["post_launch_status", "successor"],
            }.get(outcome, ["post_launch_status"])
            self.assertEqual(events, prefix + suffix)

    def test_guardian_parks_a_confirmed_denial_before_retry(self):
        self.run_guardian()

    def test_registered_wrapper_produces_a_denial_before_retry(self):
        if not (SOURCE / "incident-shapes.json").is_file():
            self.skipTest("the legacy snapshot has no registered Codex wrapper")
        for case in ("denial", "missing_account", "changed_account", "old_pair", "model_payload", "wrong_pid", "wrong_claim",
                     "success_exit", "mismatched_error", "truncated"):
            with self.subTest(case=case):
                self.run_guardian(case=case)

    def run_guardian(self, case=None):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            self.copy_supervisor(root)
            slot = root / "slot-2"
            previous = slot / "loop/claim-fixture/binding.json"
            previous.parent.mkdir(parents=True)
            binding = {"ticket": "fixture", "claim": "a" * 64, "generation": "b" * 64,
                       "signer": "c" * 64, "project": "tixology",
                       "origin": "https://tix.dev.epiphytic.org"}
            previous.write_text(json.dumps(binding))
            previous.chmod(0o600)
            (slot / "supervisor.pid").write_text("9001")
            (slot / "keeper.pid").write_text("9002")
            denial = slot / "provider-capacity.json"
            if case is None:
                denial.write_text(json.dumps({**binding, "owner": binding["signer"],
                                              "schema": 1, "reason": "usage_limit_reached"}))
                denial.chmod(0o600)
            else:
                self.exit_registered_host(root, slot, previous, binding, case)
            launcher = Mock(return_value=9003)
            status = {"id": "fixture", "status": "claimed", "generation": binding["generation"],
                      "claimant": binding["signer"], "expires_at": 9000, "path": "/task/fixture/"}
            sys.path.insert(0, str(root))
            try:
                tick = runpy.run_path(str(root / "guardian.py"))["tick"]
                with patch.object(subprocess, "check_output", return_value="head"), patch.dict(tick.__globals__, {
                    "selected": Mock(return_value={"public_key": binding["signer"]}),
                    "active_native": Mock(return_value=False),
                    "retained_custody": Mock(return_value=False),
                    "stage_idle_recovery": Mock(return_value=False),
                    "detached_enabled": Mock(return_value=False),
                    "restart_reassigned": Mock(return_value=False),
                    "restart_expired": Mock(return_value=False),
                    "signed_status": Mock(return_value=status),
                    "signed_command": Mock(return_value={"ticket": "fixture", "project": "tixology",
                        "claim_id": binding["claim"], "revision": 1, "scope_digest": "e" * 64,
                        "pending_revision": None}),
                    "worktree_signature": Mock(return_value="git-dir"),
                    "pid_state": Mock(return_value="S"),
                    "start_recovery": launcher,
                }):
                    tick(2, 1000)
                    if case in (None, "denial", "missing_account", "changed_account"):
                        self.assertTrue(launcher.called, "guardian did not park the confirmed denial")
                        self.assertEqual(launcher.call_args.args[-1], "hold")
                        if case:
                            report = json.loads(denial.read_text())
                            self.assertEqual(report["claim"], binding["claim"])
                            self.assertEqual(report["generation"], binding["generation"])
                            self.assertEqual(report["host_pid"], 9010)
                            self.assertNotIn("message", report)
                            if case in ("missing_account", "changed_account"):
                                self.assertNotIn("account_sha256", report)
                            else:
                                self.assertEqual(report["scope_digest"], "e" * 64)
                                capacity = self.load(root)
                                self.assertEqual(capacity.selected_host(
                                    slot, {**binding, "owner": binding["signer"]},
                                    previous.with_name("context.json")), report)
                                observe = Mock(return_value=(report,))
                                provider = Mock(side_effect=[False, True])
                                resume = Mock()
                                args = (slot, binding["generation"], observe, provider, resume)
                                capacity.recheck(*args, clock=lambda: 1000)
                                resume.assert_not_called()
                                self.load(root).recheck(*args, clock=lambda: 1300)
                                self.load(root).recheck(*args, clock=lambda: 1600)
                                resume.assert_called_once()
                                self.assertEqual(provider.call_count, 2)
                    else:
                        launcher.assert_not_called()
                        self.assertFalse(denial.exists())
            finally:
                sys.path.remove(str(root))

    def exit_registered_host(self, root, slot, previous, binding, case):
        import contextlib

        host = root / "stub-host"
        host.write_text("fixture")
        host.chmod(0o700)
        home = root / "codex-home"
        home.mkdir()
        (home / "config.toml").touch()
        (slot / "work").mkdir()
        context = previous.with_name("context.json")
        context.write_text(json.dumps({"task": {"id": binding["ticket"]}, "revision": 1}))
        context.chmod(0o600)
        context.with_suffix(".started").touch()
        account = slot / "provider-capacity-profile.json"
        if case != "missing_account":
            account.write_text(json.dumps({"account_sha256": hashlib.sha256(b"fixture").hexdigest()}))
            account.chmod(0o600)
        wire = json.loads((root / "incident-shapes.json").read_text())
        message = wire[0]["prefix"] + " Fixture."
        error = {"type": wire[0]["type"], "message": message}
        failed = {"type": wire[1]["type"], "error": {"message": message}}
        events = slot / "events.jsonl"
        events.touch(mode=0o600)
        if case == "old_pair":
            events.write_text(json.dumps(error) + "\n" + json.dumps(failed) + "\n")

        def exec_fixture(binary, arguments):
            self.assertEqual(binary, str(host))
            raise SystemExit(1)

        # Run the operator wrapper's actual entry point. Replace its fixed host
        # binary only in the disposable copy and intercept exec before inference.
        wrapper = root / "bin/codex"
        wrapper.write_text(wrapper.read_text().replace("'/opt/homebrew/bin/codex'", repr(str(host))))
        git_dir = "/Users/newuser/repos/tixology/.git/worktrees/fixture"
        sys.path.insert(0, str(root))
        with events.open("a") as stream, contextlib.ExitStack() as stack:
            stack.callback(sys.path.remove, str(root))
            stack.enter_context(patch.dict(os.environ, {
                "TIXOLOGY_TURN_BINDING": str(previous), "TIXOLOGY_CLAIM_CONTEXT": str(context),
                "CODEX_HOME": str(home),
            }))
            stack.enter_context(patch.object(Path, "cwd", return_value=slot / "work"))
            stack.enter_context(patch.object(sys, "argv", [str(wrapper), "-a", "never", "exec", "--json", "fixture"]))
            stack.enter_context(patch.object(sys, "stdout", stream))
            stack.enter_context(patch("os.getpid", return_value=9010))
            stack.enter_context(patch("os.getpgrp", return_value=9001))
            stack.enter_context(patch("os.execv", side_effect=exec_fixture))
            stack.enter_context(patch.object(subprocess, "run"))
            stack.enter_context(patch.object(subprocess, "check_output", return_value=git_dir))
            roster = __import__("builder_roster")
            stack.enter_context(patch.object(roster, "admitted_slot", return_value=2))
            with self.assertRaisesRegex(SystemExit, "1"):
                runpy.run_path(str(wrapper))
        if case == "changed_account":
            account.write_text(json.dumps({"account_sha256": "d" * 64}))
        session = "a1b2c3d4-a1b2-0123-4567-012345abcdef"
        fields = {key: binding[key] for key in ("project", "ticket", "claim")}
        session_receipt = previous.with_suffix(".json.session.json")
        session_receipt.write_text(json.dumps({"host": "codex", "binding": fields,
                                               "session": session, "digest": "f" * 64}))
        session_receipt.chmod(0o600)
        exit_receipt = previous.with_suffix(".json.exit.json")
        exit_receipt.write_text(json.dumps({
            "state": "review_required", "binding": {**binding, "claim": "wrong"} if case == "wrong_claim" else binding,
            "exit_status": 0 if case == "success_exit" else 1,
            "pid": 9011 if case == "wrong_pid" else 9010, "supervisor_pid": 9012,
        }))
        exit_receipt.chmod(0o600)
        with events.open("a") as stream:
            for row in ({"type": "thread.started", "thread_id": session}, {"type": "turn.started"}):
                stream.write(json.dumps(row) + "\n")
            if case == "model_payload":
                stream.write(json.dumps({"type": "item.completed", "item": error}) + "\n")
            elif case != "old_pair":
                stream.write(json.dumps(error) + "\n")
                if case == "mismatched_error":
                    failed["error"]["message"] += " Different."
                stream.write(json.dumps(failed) + ("" if case == "truncated" else "\n"))

    def test_patch_upgrade_and_rollback(self):
        if BASELINE:
            self.skipTest("baseline fixture has no patch")
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            self.copy_supervisor(root)
            patch_file = INTEGRATION / "provider-capacity.patch"
            self.assertNotEqual((root / "recover-slot.py").read_bytes(),
                                (SOURCE / "recover-slot.py").read_bytes())
            patches = [str(patch_file)]
            files = ["recover-slot.py", "guardian.py"]
            if (root / "bin/codex").is_file():
                patches.append(str(INTEGRATION / "provider-denial-capture.patch"))
                files.append("bin/codex")
            subprocess.run(["git", "apply", "-R", *patches], cwd=root, check=True)
            for name in files:
                self.assertEqual((root / name).read_bytes(), (SOURCE / name).read_bytes())
            subprocess.run(["git", "apply", *patches], cwd=root, check=True)
            for name in ("recover-slot.py", "provider_capacity.py"):
                source = root / name
                compile(source.read_bytes(), str(source), "exec")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("--baseline", action="store_true")
    args, remaining = parser.parse_known_args()
    SOURCE = args.source.resolve()
    BASELINE = args.baseline
    unittest.main(argv=[__file__, *remaining])
