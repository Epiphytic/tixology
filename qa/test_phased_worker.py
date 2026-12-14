"""Exercise the installed script's CLI contract with a recording tix process."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts/phased-worker.sh"


class PhasedWorker(unittest.TestCase):
    def test_provision_and_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            cli = Path(directory, "tix")
            cli.write_text("#!/usr/bin/env python3\nimport json,os,sys\n"
                           "print(json.dumps(sys.argv[1:]))\nsys.exit(int(os.getenv('RESULT', '0')))\n")
            cli.chmod(0o700)
            pointer = str(Path(directory, "slot one.json"))
            env = dict(PATH=directory + os.pathsep + os.environ["PATH"], TIXOLOGY_TURN_BINARY=str(cli))
            command = [SCRIPT, "slot-1", pointer]
            args = json.loads(subprocess.check_output(command, env=env))
            self.assertEqual(args, ["subagent", "new", "--operation", "slot-1", "--identity-out",
                                    pointer, "--nogrants", "--grant", "read:/task/", "--grant",
                                    "claim:/task/", "--grant", "suggest:/task/", "--grant",
                                    "read:/spec/", "--grant", "suggest:/spec/"])
            retry = subprocess.run(command, env=dict(env, RESULT="9"), capture_output=True)
            self.assertEqual(retry.returncode, 9)
            self.assertEqual(json.loads(retry.stdout), args)
            for invalid in ([], ["slot"], ["slot", pointer, "extra"], ["", pointer],
                            ["slot", ""], ["slot", "relative/path"]):
                with self.subTest(invalid=invalid):
                    result = subprocess.run([SCRIPT, *invalid], env=env, capture_output=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(result.stdout)

            for key, value in (("TIXOLOGY_PROFILE", "worker"), ("TIXOLOGY_IDENTITY_FILE", pointer),
                               ("TIXOLOGY_TURN_BINARY", "relative/tix")):
                result = subprocess.run(command, env={**env, key: value}, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(result.stdout)


class WorkerCredentialIsolation(unittest.TestCase):
    def probe(self, expected, actual, *, available=True, pointer_loop=False):
        scripts = Path(os.environ.get("TEST_AGENT_TURN_INSTALL", SCRIPT.parent.parent)) / "scripts"
        with tempfile.TemporaryDirectory() as directory, patch.object(sys, "path", [str(scripts), *sys.path]):
            spec = importlib.util.spec_from_file_location("worker_launcher", scripts / "agent-launch.py")
            launcher = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(launcher)
            cli = Path(directory, "tix")
            calls = Path(directory, "calls")
            cli.write_text(
                "#!/bin/sh\n"
                'echo "$*" >> "$CALLS"\n'
                'case "$*" in "session check") test "$AVAILABLE" = yes;; '
                'pubkey) echo "$ACTUAL";; ready) echo "[]";; *) exit 4;; esac\n'
            )
            cli.chmod(0o700)
            pointer = Path(directory, "identity.json")
            pointer.write_text(json.dumps({"profile": "worker", "public_key": actual}))
            selection = ({"TIXOLOGY_IDENTITY_FILE": str(pointer)} if pointer_loop else
                         {"TIXOLOGY_PROFILE": "fixture"})
            with patch.dict(os.environ, {
                "TIXOLOGY_TURN_BINARY": str(cli), "TIXOLOGY_SESSION_SOCKET": "/fixture/socket",
                "TIXOLOGY_SESSION_CAPABILITY": "fixture", "ACTUAL": actual,
                **selection, "AVAILABLE": "yes" if available else "no", "CALLS": str(calls),
            }, clear=True), patch.object(launcher, "launch", return_value=0) as start:
                try:
                    options = ["--loop", str(Path(directory, "loop"))] if pointer_loop else []
                    if expected is not None:
                        options.extend(["--expected-signer", expected])
                    launcher.main(["--in-session", *options, "--", "/bin/true"])
                except ValueError as error:
                    self.assertIn("signer", str(error))
                return start.called, calls.read_text().splitlines() if calls.exists() else []

    def test_pointer_loop_requires_original_signer_even_with_a_live_session(self):
        self.assertEqual(self.probe(None, "a" * 64, pointer_loop=True), (False, []))

    def test_unpinned_one_shot_remains_available(self):
        self.assertEqual(self.probe(None, "a" * 64), (True, []))

    def test_matching_slot_sessions_launch_and_read_their_own_queue(self):
        for signer in ("a" * 64, "b" * 64):
            with self.subTest(signer=signer):
                self.assertEqual(self.probe(signer, signer), (True, ["session check", "pubkey", "ready"]))

    def test_other_valid_slot_session_is_rejected_before_read_or_launch(self):
        self.assertEqual(self.probe("a" * 64, "b" * 64), (False, ["session check", "pubkey"]))

    def test_local_matching_key_cannot_replace_unavailable_session(self):
        self.assertEqual(self.probe("a" * 64, "a" * 64, available=False), (False, ["session check"]))

    def test_codex_executor_cannot_substitute_another_valid_signer(self):
        scripts = Path(os.environ.get("TEST_AGENT_TURN_INSTALL", SCRIPT.parent.parent)) / "scripts"
        with tempfile.TemporaryDirectory() as directory, patch.object(sys, "path", [str(scripts), *sys.path]):
            import codex_preflight

            log = Path(directory, "calls")
            binary = Path(directory, "tix")
            binary.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\n'
                              f'if [ "$1" = pubkey ]; then echo {"b" * 64}; fi\n')
            binary.chmod(0o700)

            def exchange(process, method, params=None, request_id=None):
                if method == "command/exec":
                    result = subprocess.run(params["command"], capture_output=True, env=probe_env)
                    return {"exitCode": result.returncode}
                return {}

            binding = Path(directory, "binding.json")
            binding.write_text(json.dumps({"project": "fixture", "ticket": "assigned", "claim": "lease"}))
            binding.chmod(0o600)
            for bound in (False, True):
                probe_env = dict(os.environ, TIXOLOGY_TURN_BINDING=str(binding)) if bound else None
                log.unlink(missing_ok=True)
                with self.subTest(bound=bound), patch.object(codex_preflight, "exchange", exchange), \
                     patch.object(codex_preflight, "probe_command", return_value=["cat"]):
                    with self.assertRaisesRegex(codex_preflight.SigningPreflightBlocked, "enrolled signer"):
                        codex_preflight.signing_preflight(str(binary), ["codex"], env=probe_env,
                                                         expected_signer="a" * 64)
                self.assertEqual(log.read_text().splitlines(), ["session check", "pubkey"])
