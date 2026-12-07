"""Exercise the installed script's CLI contract with a recording tix process."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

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
