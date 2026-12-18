"""Run the supervisor guide's offline shell examples without a project."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


class Guide(unittest.TestCase):
    def test_offline_examples(self):
        path = Path(__file__).resolve().parents[1] / "docs/supervisor-setup.md"
        script, = re.findall(r"```sh\n# Offline examples\n(.*?)```", path.read_text(), re.S)
        with tempfile.TemporaryDirectory() as root:
            env = {"HOME": root, "PATH": os.environ["PATH"], "XDG_CONFIG_HOME": root,
                   "XDG_STATE_HOME": root, "CODEX_HOME": root}
            result = subprocess.run(["bash", "-eu", "-c", script], cwd=root, env=env,
                                    capture_output=True, text=True, check=True, timeout=15)
            plain, constrained, labels = map(json.loads, result.stdout.splitlines())
            self.assertNotIn("execution_requirements", plain)
            self.assertEqual(constrained["execution_requirements"], labels)
            self.assertEqual(set(labels), {"host.os", "host.arch", "harness", "llm", "network",
                                           "sandbox", "custom.cpu"})
            self.assertFalse(list(Path(root).rglob("auth.json")))

    @unittest.skipUnless(os.getenv("TIX_GUIDE_NATIVE"), "requires a local native server and CLI")
    def test_project_defaults(self):
        from contextlib import ExitStack
        import secrets
        path = Path(__file__).resolve().parents[1] / "docs/supervisor-setup.md"
        offline, parent, create, grant, selection, _ = re.findall(r"```sh\n(.*?)```", path.read_text(), re.S)
        policy, = re.findall(r"```json\n(.*?)```", path.read_text(), re.S)
        with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
            env = {"HOME": root, "PATH": os.environ["PATH"], "XDG_CONFIG_HOME": root,
                   "XDG_STATE_HOME": root, "CODEX_HOME": root, "TIXOLOGY_PROJECT": "guide"}
            signer = dict(env, TIXOLOGY_SECRET_KEY=secrets.token_hex(32))
            operator = subprocess.check_output(["tixology-sign", "pubkey"], text=True,
                                               env=signer, cwd=root).strip()
            server = stack.enter_context(subprocess.Popen(
                [os.environ["TIX_GUIDE_NATIVE"], "--port", "0"], cwd=root,
                env=dict(env, TIXOLOGY_OPERATOR=operator), stdout=subprocess.PIPE, text=True))
            stack.callback(server.terminate)
            line = server.stdout.readline()
            origin = "http://" + re.search(r"127\.0\.0\.1:\d+", line).group()
            signer["TIXOLOGY_ORIGIN"] = origin
            Path(root, "authoring.json").write_text(policy)
            worker = dict(signer, TIXOLOGY_SECRET_KEY=secrets.token_hex(32))
            signer["worker_public_key"] = subprocess.check_output(
                ["tixology-sign", "pubkey"], text=True, env=worker, cwd=root).strip()
            script = ("set -eo pipefail\ntix bootstrap\n" + offline + parent + create
                      + grant + 'tix read "$ticket" | jq -c .\n')
            result = subprocess.run(["bash", "-uc", script], cwd=root, env=signer,
                                    capture_output=True, text=True, timeout=40)
            self.assertEqual(result.returncode, 0, result.stderr)
            record = json.loads(result.stdout.splitlines()[-1])
            stored = record["document"]
            self.assertEqual(stored["execution_requirements"]["custom.cpu"], "fast")
            refs = stored["secret_references"]
            self.assertEqual(len(refs["effective"]), 1)
            self.assertIn("registry-read", refs["effective"][0].values())

            worker["ticket"] = record["id"]
            ready = subprocess.run(["bash", "-euc", offline + selection], cwd=root, env=worker,
                                   capture_output=True, text=True, timeout=40)
            self.assertEqual(ready.returncode, 0, ready.stderr)
            self.assertIn("worker_requirements", ready.stdout)
            self.assertIn(record["id"], ready.stdout)
