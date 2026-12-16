"""Execute the published pool quick start with Git and synthetic service boundaries."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SKILLS = Path(__file__).resolve().parents[1] / "integrations/agent-turn/skills"


class QuickStart(unittest.TestCase):
    def test_fresh_and_retained(self):
        phase = (SKILLS / "phase-dependency-review/SKILL.md").read_text()
        setup = (SKILLS / "worktree-setup/SKILL.md").read_text()
        self.assertIn("#start-a-build-pool", setup[:800])
        self.assertIn("## Start a build pool", phase[:800])
        script = phase.split("```bash\n", 1)[1].split("\n```", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            repo = root / "project"
            subprocess.run(["git", "init", "-q", repo], check=True)
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                            "commit", "--allow-empty", "--no-gpg-sign", "-qm", "base"], cwd=repo, check=True)
            plugin = root / "test plugin"
            (plugin / "scripts").mkdir(parents=True)
            (plugin / "scripts/agent-launch.py").write_text(
                'import os, sys, json\nfrom pathlib import Path\n'
                'Path(os.environ["TRACE"]).write_text(json.dumps([os.getcwd(), *sys.argv[1:]]))\n')
            provision = plugin / "scripts/phased-worker.sh"
            provision.write_text("""#!/bin/sh
test "$1" = op-1 || exit 1
touch "$2"
printf '{"identity":{"public_key":"%s"}}' "$KEY"
""")
            provision.chmod(0o700)
            cli = root / "tix"
            cli.write_text("""#!/bin/sh
case "$*" in
  "init --worktree --task $TASK") touch ../enrolled ;;
  'credentials workspace') test -f ../enrolled || exit 1; printf '{"public_key":"%s","origin":"https://example.org"}' "$KEY" ;;
  'session run --no-prompt -- '*) shift 4; export TIXOLOGY_SESSION_SOCKET="/tmp/fake socket"; exec "$@" ;;
  pubkey) echo "$KEY" ;;
  'ready') echo "$READY" ;;
  "comment $TASK "*) : ;;
  *) echo "unexpected $*" >&2; exit 1 ;;
esac
""")
            cli.chmod(0o700)
            trace = root / "trace"
            env = {k: v for k, v in os.environ.items() if not k.startswith(("TIXOLOGY_", "GIT_"))}
            env.update(HOME=str(root), PATH=f"{root}:{env['PATH']}", TASK="demo", BASE="HEAD",
                       PLUGIN=str(plugin), TRACE=str(trace), KEY="a" * 64, READY='[{"id":"demo"}]')

            def run():
                return subprocess.run(["bash", "-c", script], cwd=repo, env=env,
                                      capture_output=True, text=True, timeout=15)

            result = run()
            self.assertEqual(result.returncode, 0, result.stderr)
            work, *args = json.loads(trace.read_text())
            self.assertTrue((Path(work).parent / "enrolled").exists())
            self.assertEqual(args[args.index("--expected-signer")+1], env["KEY"])
            self.assertEqual(args[args.index("--max-tickets")+1], "1")
            self.assertEqual(args[args.index("--")+1], "codex")
            self.assertIn('permissions.builder.network.unix_sockets={ "/tmp/fake socket" = "allow" }', args)
            self.assertIn('permissions.builder.network.domains={ "example.org" = "allow" }', args)
            self.assertIn("prepare-review-handoff", args[-1])
            self.assertIn("prepare-completion", args[-1])
            loop = Path(args[args.index("--loop")+1])
            retained = loop / "retained"
            retained.write_text("held")
            trace.unlink()
            self.assertNotEqual(run().returncode, 0)
            self.assertEqual(retained.read_text(), "held")
            self.assertFalse(trace.exists())
            env["POOL_MODE"] = "retry-preflight"
            self.assertNotEqual(run().returncode, 0)
            self.assertFalse(trace.exists())
            retained.unlink()
            env["KEY"] = "b" * 64
            self.assertNotEqual(run().returncode, 0)
            self.assertFalse(trace.exists())
            env["KEY"] = "a" * 64
            retry = run()
            self.assertEqual(retry.returncode, 0, retry.stderr)
            self.assertEqual(json.loads(trace.read_text()), [work, *args])
            trace.unlink()
            del env["POOL_MODE"]
            env["TASK"] = "other"
            self.assertNotEqual(run().returncode, 0)
            self.assertTrue((loop.parent.parent / "other/enrolled").exists())
            self.assertFalse(trace.exists())

            env.update(TASK="phase", POOL_MODE="shared", OPERATION="op-1",
                       PROJECT_HOST="example.org")
            shared = run()
            self.assertEqual(shared.returncode, 0, shared.stderr)
            shared_work, *shared_args = json.loads(trace.read_text())
            self.assertTrue((Path(shared_work).parent / "identity.json").is_file())
            self.assertFalse((Path(shared_work).parent / "enrolled").exists())
            self.assertEqual(shared_args[shared_args.index("--expected-signer")+1], env["KEY"])


if __name__ == "__main__":
    unittest.main()
