"""Check exact Git inputs and disposal with real temporary repositories."""
from contextlib import redirect_stderr
import errno
from io import StringIO
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import disposable_checkout
else:
    import disposable_checkout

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

    def run_in_process(self, script, *, final_rmdir=None, after_command=None, retry_sleep=None):
        counter = self.root / "invocations"
        argv = self.command(
            "from pathlib import Path; import sys; "
            "with_counter = Path(sys.argv[1]); "
            "with_counter.write_bytes(with_counter.read_bytes() + b'x' "
            "if with_counter.exists() else b'x'); " + script, counter,
        )[1:]
        stderr = StringIO()
        handlers = {}
        attempts = []
        real_rmdir = os.rmdir
        real_run = disposable_checkout.Commands.run

        def rmdir(path, *args, **kwargs):
            root = Path(os.fsdecode(path))
            if root.parent == self.scratch:
                attempts.append(root)
                if final_rmdir is not None:
                    final_rmdir(root, len(attempts), handlers)
            return real_rmdir(path, *args, **kwargs)

        def run(commands, args, **options):
            result = real_run(commands, args, **options)
            if options.get("check") is False and after_command is not None:
                after_command(Path(options["cwd"]).parent, handlers)
            return result

        def sleep(delay):
            if retry_sleep is not None:
                retry_sleep(delay, handlers)

        with (
            patch.object(sys, "argv", argv),
            patch.object(Path, "cwd", return_value=self.source),
            patch.dict(os.environ, self.env, clear=True),
            patch.object(tempfile, "tempdir", str(self.scratch)),
            patch.object(signal, "signal", side_effect=handlers.__setitem__),
            redirect_stderr(stderr),
            patch.object(os, "rmdir", side_effect=rmdir),
            patch.object(disposable_checkout.Commands, "run", run),
            patch("time.sleep", side_effect=sleep),
        ):
            status = disposable_checkout.main()
        return status, stderr.getvalue(), attempts, counter.read_bytes()

    def test_late_six_byte_file_is_removed_without_rerunning_command(self):
        def inject(root, attempt, _handlers):
            if attempt == 1:
                scratch = root / "tmp"
                scratch.mkdir()
                (scratch / "offset").write_bytes(b"123456")

        status, stderr, attempts, counter = self.run_in_process("pass", final_rmdir=inject)
        self.assertEqual(status, 0, stderr)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(counter, b"x")
        self.assert_clean()

    def test_term_during_retry_still_removes_checkout(self):
        def inject(root, attempt, _handlers):
            if attempt == 1:
                (root / "offset").write_bytes(b"123456")

        def interrupt(_delay, handlers):
            handlers[signal.SIGTERM](signal.SIGTERM, None)

        status, stderr, attempts, counter = self.run_in_process(
            "pass", final_rmdir=inject, retry_sleep=interrupt,
        )
        self.assertEqual(status, 143, stderr)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(counter, b"x")
        self.assert_clean()

    def test_cleanup_failure_reports_root_and_preserves_status(self):
        for error, command, signum, expected, attempt_count in (
            (errno.ENOTEMPTY, "pass", None, 1, 3),
            (errno.EACCES, "pass", None, 1, 1),
            (errno.EBUSY, "pass", None, 1, 1),
            (errno.ENOENT, "pass", None, 1, 1),
            (errno.EACCES, "raise SystemExit(23)", None, 23, 1),
            (errno.EACCES, "pass", signal.SIGTERM, 143, 1),
        ):
            with self.subTest(error=error, expected=expected):
                (self.root / "invocations").unlink(missing_ok=True)

                def fail(root, _attempt, handlers):
                    if signum:
                        handlers[signum](signum, None)
                    raise OSError(error, "injected cleanup failure")

                status, stderr, attempts, counter = self.run_in_process(command, final_rmdir=fail)
                try:
                    self.assertEqual(status, expected, stderr)
                    self.assertEqual(len(attempts), attempt_count, stderr)
                    self.assertIn(str(attempts[0]), stderr)
                    self.assertEqual(counter, b"x")
                finally:
                    for leaked in set(attempts):
                        if leaked.exists():
                            shutil.rmtree(leaked)
                self.assert_clean()

    def test_absent_root_is_already_disposed(self):
        status, stderr, _, counter = self.run_in_process(
            "pass", after_command=lambda root, _: shutil.rmtree(root),
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(counter, b"x")
        self.assert_clean()

    def test_replaced_root_is_preserved_even_on_retry(self):
        target = self.root / "protected"
        target.mkdir()
        (target / "marker").touch()
        for symlink in (True, False):
            with self.subTest(symlink=symlink):
                (self.root / "invocations").unlink(missing_ok=True)
                displaced = self.root / "displaced"
                roots = []

                def swap(root):
                    roots.append(root)
                    root.rename(displaced)
                    if symlink:
                        root.symlink_to(target)
                    else:
                        root.mkdir()
                        (root / "marker").touch()

                def block(_root, _attempt, _handlers):
                    raise OSError(errno.ENOTEMPTY, "injected cleanup failure")

                try:
                    if symlink:
                        result = self.run_in_process("pass", after_command=lambda root, _: swap(root))
                    else:
                        result = self.run_in_process(
                            "pass", final_rmdir=block,
                            retry_sleep=lambda *_: swap(next(self.scratch.iterdir())),
                        )
                    status, stderr, _, counter = result
                    self.assertEqual(status, 1, stderr)
                    self.assertEqual(len(roots), 1, stderr)
                    self.assertIn(str(roots[0]), stderr)
                    self.assertIn("identity changed", stderr)
                    self.assertTrue((roots[0] / "marker").exists())
                    self.assertTrue((target / "marker").exists())
                    self.assertEqual(counter, b"x")
                finally:
                    for root in roots:
                        if root.is_symlink():
                            root.unlink()
                        elif root.exists():
                            shutil.rmtree(root)
                    if displaced.exists():
                        shutil.rmtree(displaced)
                self.assert_clean()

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

    def test_read_only_checkout_directory_is_removed_without_following_links(self):
        protected = self.root / "external"
        protected.mkdir()
        marker = protected / "marker"
        marker.write_text("keep")
        marker.chmod(0o400)
        child = self.run_child(
            r"""
from pathlib import Path
import os, sys
target = Path(sys.argv[1])
inner = Path('cache/nested')
inner.mkdir(parents=True)
(inner / 'package').write_text('generated')
(inner / 'external-directory').symlink_to(target)
os.link(target / 'marker', inner / 'external-file')
inner.chmod(0o555)
inner.parent.chmod(0o555)
""",
            protected,
        )
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertEqual(marker.read_text(), "keep")
        self.assertEqual(marker.stat().st_mode & 0o777, 0o400)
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
