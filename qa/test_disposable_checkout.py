"""Check exact Git inputs and disposal with real temporary repositories."""
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest

RUNNER = Path(__file__).with_name("disposable_checkout.py")


class DisposableCheckoutTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.source = self.root / "source"
        self.scratch = self.root / "scratch"
        self.source.mkdir()
        self.scratch.mkdir()
        self.env = dict(os.environ, TMPDIR=str(self.scratch))
        self.git("init", "-q", "--template=")
        self.git("config", "user.name", "Checkout fixture")
        self.git("config", "user.email", "checkout@example.test")
        self.git("config", "core.hooksPath", str(self.root / "private-hooks"))
        (self.source / "file").write_text("exact\n")
        self.git("add", "file")
        self.git("commit", "-qm", "exact")
        self.exact = self.git("rev-parse", "HEAD").strip()
        (self.source / "file").write_text("next\n")
        self.git("commit", "-qam", "next")
        (self.source / "file").write_text("private draft\n")
        (self.source / "credentials.fixture").write_text("private fixture\n")
        self.before = self.source_state()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.source, text=True)

    def source_state(self):
        return (
            self.git("worktree", "list", "--porcelain"),
            self.git("show-ref"),
            self.git("status", "--porcelain=v1"),
            *((self.source / ".git" / name).read_bytes() for name in ("HEAD", "index", "config")),
        )

    def command(self, script, *args, ref=None):
        return [
            sys.executable, RUNNER, ref or self.exact, "--",
            sys.executable, "-c", script, *map(str, args),
        ]

    def run_child(self, script, *args, ref=None):
        return subprocess.run(
            self.command(script, *args, ref=ref), cwd=self.source, env=self.env,
            capture_output=True, text=True, timeout=15,
        )

    def assert_clean(self):
        self.assertEqual(list(self.scratch.iterdir()), [])
        self.assertEqual(self.source_state(), self.before)
        self.assertFalse((self.source / ".git" / "FETCH_HEAD").exists())

    def test_exact_commit_ignores_dirty_source_and_local_config(self):
        child = self.run_child(
            r"""
from pathlib import Path
import os, subprocess, sys
assert Path('file').read_text() == 'exact\n'
assert not Path('credentials.fixture').exists()
assert not os.path.exists('.git/objects/info/alternates')
assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() == sys.argv[1]
assert not subprocess.check_output(['git', 'remote'], text=True)
assert subprocess.run(['git', 'config', '--local', '--get', 'core.hooksPath']).returncode == 1
Path('film.tmp').write_text('generated')
""",
            self.exact,
        )
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assert_clean()

    def test_failed_command_is_disposed_and_status_is_returned(self):
        child = self.run_child(
            "from pathlib import Path; Path('leftover').touch(); raise SystemExit(23)"
        )
        self.assertEqual(child.returncode, 23, child.stderr)
        self.assert_clean()

    def test_invalid_ref_never_runs_command(self):
        marker = self.root / "unexpected"
        child = self.run_child(
            "from pathlib import Path; import sys; Path(sys.argv[1]).touch()",
            marker, ref="missing-ref",
        )
        self.assertNotEqual(child.returncode, 0)
        self.assertIn("missing-ref", child.stderr)
        self.assertFalse(marker.exists())
        self.assert_clean()

    def test_background_descendant_ends_before_cleanup(self):
        child = self.run_child(
            "import subprocess, sys; "
            "subprocess.Popen([sys.executable, '-c', 'import signal; signal.pause()'])"
        )
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assert_clean()

    def test_term_stops_child_and_removes_tree(self):
        run = subprocess.Popen(
            self.command("import signal; print('ready', flush=True); signal.pause()"),
            cwd=self.source, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            self.assertEqual(select.select([run.stdout], [], [], 10)[0], [run.stdout])
            self.assertEqual(run.stdout.readline(), b"ready\n")
            run.send_signal(signal.SIGTERM)
            _, stderr = run.communicate(timeout=10)
            self.assertEqual(run.returncode, 143, stderr.decode())
        finally:
            if run.poll() is None:
                run.kill()
            run.communicate()
        self.assert_clean()


if __name__ == "__main__":
    unittest.main()
