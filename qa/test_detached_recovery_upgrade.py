"""Deterministic checks for the detached recovery upgrade fixture."""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import detached_recovery_upgrade as fixture


class FixtureTests(unittest.TestCase):
    def test_linux_session_uses_private_cargo_and_npm_homes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commands = root / "bin"
            commands.mkdir()
            # Inspect the environment at the real wrapper's Secret Service boundary.
            for name, body in {
                "uname": "echo Linux",
                "dbus-run-session": 'printf "%s\\n" "$HOME" "${CARGO_HOME:-$HOME/.cargo}" '
                                    '"${npm_config_cache:-$HOME/.npm}"',
            }.items():
                script = commands / name
                script.write_text("#!/bin/sh\n" + body + "\n")
                script.chmod(0o755)
            caller = root / "caller"
            cases = {"detached-recovery-upgrade.sh": ["native"],
                     "ordinary-handoff.sh": ["/bin/sh", "/bin/sh", "native"]}
            for name, args in cases.items():
                wrapper = Path(__file__).with_name(name)
                for inherited in ({}, {"CARGO_HOME": str(root / "ambient-cargo"),
                                       "npm_config_cache": str(root / "ambient-npm")}):
                    with self.subTest(wrapper=name, inherited=inherited):
                        env = {"PATH": f"{commands}:{os.defpath}", "HOME": str(caller), **inherited}
                        output = subprocess.check_output(["bash", str(wrapper), *args], env=env, text=True)
                        home, cargo, npm = map(Path, output.splitlines())
                        self.assertNotEqual(home, caller)
                        self.assertEqual(cargo, home / ".cargo")
                        self.assertEqual(npm, home / ".npm")
                        self.assertFalse(home.exists())

    def test_linux_sessions_use_the_normal_command(self):
        self.assertEqual(fixture.session_command("tix", "python3", "fixture"),
                         ["tix", "session", "run", "--", "python3", "fixture"])

    def test_predecessor_requires_exact_argparse_failure(self):
        recovery = ["--recover-review-handoff", "operation", "3", "head"]
        line = "agent-launch.py: error: unrecognized arguments: " + " ".join(recovery)
        for code, stderr, accepted in (
            (2, "usage: agent-launch.py ...\n" + line + "\n", True),
            (2, line + "\ntix: signing session command exited with exit status: 2\n", True),
            (1, line + "\n", False),
            (2, line + " extra\n", False),
            (2, "other error\n", False),
            (0, line + "\n", False),
        ):
            with self.subTest(code=code, stderr=stderr):
                result = subprocess.CompletedProcess([], code, "", stderr)
                with patch.object(fixture.subprocess, "run", return_value=result):
                    if accepted:
                        fixture.execute([], {}, exact_error=(2, line))
                    else:
                        with self.assertRaises(AssertionError):
                            fixture.execute([], {}, exact_error=(2, line))

    def test_predecessor_relay_requires_the_exact_conflict_and_absent_receipt(self):
        route = f"/projects/{fixture.PROJECT}{fixture.REVIEW}/receipts/old"
        rejected = ("old", 409, json.dumps({"error": fixture.REJECTION}).encode())
        absent = (route, 404, b'{"error":"node not found"}')
        server = SimpleNamespace(submissions=[rejected] * 2, receipt_lookups=[absent] * 2, faults={})
        fixture.verify_relay(server, red=True)
        for change in (
            {"submissions": []},
            {"submissions": [rejected]},
            {"submissions": [rejected, ("old", 409, b'{"error":"different conflict"}')]},
            {"receipt_lookups": [absent, (route, 404, b'{"error":"project not found"}')]},
        ):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                fixture.verify_relay(SimpleNamespace(**{**vars(server), **change}), red=True)

    def test_upgrade_reuses_marketplace_and_home_without_removal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            market = root / "market"
            env = {"CODEX_HOME": str(root / "codex")}
            for name, filename in (("prior", "retired"), ("current", "added")):
                snapshot = root / name
                plugin = snapshot / "integrations/agent-turn"
                plugin.mkdir(parents=True)
                (plugin / filename).touch()
                (snapshot / ".agents").mkdir()

            actions = []

            def command(args, scope):
                self.assertEqual(scope, env)
                actions.append(args[:3])
                if args[:3] == ["codex", "plugin", "marketplace"]:
                    self.assertEqual(args[3:], ["add", market])
                if args[:3] == ["codex", "plugin", "add"]:
                    return json.dumps({"installedPath": str(root / "installed")})
                if args[0] == "diff":
                    expected = "retired" if len(actions) == 3 else "added"
                    self.assertEqual([path.name for path in (market / "integrations/agent-turn").iterdir()],
                                     [expected])

            with patch.object(fixture, "execute", side_effect=command):
                fixture.install(root / "prior", market, env)
                fixture.install(root / "current", market, env)
            self.assertEqual(actions, [
                ["codex", "plugin", "marketplace"], ["codex", "plugin", "add"], ["diff", "-qr", "-x"],
            ] * 2)

    def test_upgrade_rejects_a_stale_installed_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot = root / "current"
            plugin = snapshot / "integrations/agent-turn"
            plugin.mkdir(parents=True)
            (plugin / "launcher").write_text("current")
            (snapshot / ".agents").mkdir()
            cached = root / "cache"
            cached.mkdir()
            (cached / "launcher").write_text("prior")

            def command(args, env):
                if args[0] == "codex":
                    return json.dumps({"installedPath": str(cached)})
                return execute(args, env)

            execute = fixture.execute
            with patch.object(fixture, "execute", side_effect=command), self.assertRaises(AssertionError):
                fixture.install(snapshot, root / "market", {})

    def test_snapshot_must_match_pinned_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "plugin.tar"
            member = tarfile.TarInfo("integrations/agent-turn/plugin.json")
            content = b'{"version":"1.2.3"}'
            member.size = len(content)
            with tarfile.open(archive, "w") as files:
                files.addfile(member, io.BytesIO(content))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "digest"):
                fixture.extract_snapshot(root / "mismatch", snapshot=archive, digest="0" * 64)
            self.assertFalse((root / "mismatch").exists())
            dest = root / "verified"
            fixture.extract_snapshot(dest, snapshot=archive, digest=digest)
            self.assertEqual((dest / member.name).read_bytes(), content)

    def test_git_snapshot_rejects_mutable_refs_and_abbreviations(self):
        with patch.object(fixture.subprocess, "check_output") as git:
            for revision in ("HEAD", "221bb5b6", "branch"):
                with self.subTest(revision=revision), self.assertRaisesRegex(ValueError, "full Git commit"):
                    fixture.extract_snapshot(Path("unused"), revision=revision)
            git.assert_not_called()

    def test_versions_require_consistent_manifests_and_a_forward_update(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, version in (("prior", "1.2.3"), ("current", "1.2.4")):
                plugin = root / name / "integrations/agent-turn"
                (plugin / ".claude-plugin").mkdir(parents=True)
                for manifest in (plugin / "plugin.json", plugin / ".claude-plugin/plugin.json"):
                    manifest.write_text(json.dumps({"version": version}))
            self.assertEqual(fixture.upgrade_versions(root / "prior", root / "current"),
                             ("1.2.3", "1.2.4"))
            for prior, current in (("prior", "prior"), ("current", "prior")):
                with self.assertRaisesRegex(ValueError, "newer"):
                    fixture.upgrade_versions(root / prior, root / current)
            manifest.write_text('{"version":"1.2.5"}')
            with self.assertRaisesRegex(ValueError, "manifests"):
                fixture.upgrade_versions(root / "prior", root / "current")

    def test_second_read_interrupts_only_after_the_original_conflict(self):
        fault = fixture.ReceiptFault("/receipts/original", "original", 2)
        self.assertFalse(fault.intercept("GET", "/receipts/other"))
        self.assertFalse(fault.intercept("GET", "/receipts/original"))
        fault.record("GET", "/receipts/original", 404)
        fault.record("POST", "other", 409)
        fault.record("POST", "original", 409)
        self.assertTrue(fault.intercept("GET", "/receipts/original"))
        self.assertTrue(fault.intercept("GET", "/receipts/original"))
        self.assertEqual(fault.events, [404, 409, None])

    def test_retry_connect_is_bounded_and_requires_pre_send_refusal(self):
        with patch.object(fixture.time, "sleep"):
            connection = Mock()
            connection.connect.side_effect = [ConnectionRefusedError, None]
            fixture.connect_upstream(connection)
            self.assertEqual(connection.connect.call_count, 2)
            connection.reset_mock()
            connection.connect.side_effect = ConnectionRefusedError
            with self.assertRaises(ConnectionRefusedError):
                fixture.connect_upstream(connection)
            self.assertEqual(connection.connect.call_count, 3)
            connection.reset_mock()
            connection.connect.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                fixture.connect_upstream(connection)
            connection.connect.assert_called_once()


if __name__ == "__main__":
    unittest.main()
