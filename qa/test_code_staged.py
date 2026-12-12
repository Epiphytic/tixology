"""Run staged code-index checks with TIX_CODE_STAGED_CLI=/abs/tix."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


CLI = os.environ.get("TIX_CODE_STAGED_CLI")
HOOK = Path(__file__).resolve().parents[1] / ".beads/hooks/pre-commit"
OUTPUT = Path("docs/ontology/code")


class Repository(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name).resolve()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "TIXOLOGY_"))}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q", "--template=")
        self.env.update(GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
                        GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_EMAIL="fixture@example.invalid")

    def invoke(self, args, *, data=None, env=None, cwd=None, ok=True):
        proc = subprocess.run(args, cwd=cwd or self.root, env=env or self.env, input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if ok:
            self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        return proc

    def git(self, *args, **kwargs):
        return self.invoke(["git", *args], **kwargs).stdout

    def code(self, *args, **kwargs):
        return self.invoke([CLI, "code", "index", *args], **kwargs)

    def staged(self, *args, **kwargs):
        return self.code("check", "--staged", *args, **kwargs)

    def write(self, path, text):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


class GitIndexProbe(Repository):
    def test_intent_to_add_and_staged_empty_have_identical_stage_rows(self):
        self.write("empty.py", "")
        self.git("add", "--intent-to-add", "empty.py")
        intent_rows = self.git("ls-files", "--stage", "-z")
        empty_tree = self.git("hash-object", "-t", "tree", "--stdin", data=b"").strip().decode()
        def probe(setting):
            return self.git("diff-index", "--cached", "--raw", "-z", setting, empty_tree)
        self.assertIn(b"empty.py", probe("--ita-visible-in-index"))
        self.assertNotIn(b"empty.py", probe("--ita-invisible-in-index"))
        self.git("add", "empty.py")
        self.assertEqual(intent_rows, self.git("ls-files", "--stage", "-z"))
        self.assertEqual(probe("--ita-visible-in-index"), probe("--ita-invisible-in-index"))


@unittest.skipUnless(CLI, "set TIX_CODE_STAGED_CLI to an absolute CLI path")
class StagedCli(Repository):

    def prepare(self):
        for path, source in [("pkg/sample.py", "def first(): pass\n"), ("guide.md", "# Guide\n"), ("empty.py", "")]:
            self.write(path, source)
        self.git("add", "--all")
        self.code("refresh")
        self.git("add", OUTPUT.as_posix())

    def state(self, index=".git/index"):
        return ((self.root / index).read_bytes(),
                {p.relative_to(self.root): (p.readlink() if p.is_symlink() else p.read_bytes())
                 for p in self.root.rglob("*") if ".git" not in p.relative_to(self.root).parts
                 and (p.is_file() or p.is_symlink())})

    def rejects(self, pattern, *args):
        result = self.staged(*args, ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(pattern, result.stderr.decode())

    def test_staged_bytes_ignore_worktree_and_do_not_mutate_either(self):
        self.prepare()
        module = (OUTPUT / "index.ttl").as_posix()
        self.git("rm", "--cached", "-q", module)
        self.rejects("code index differs")
        self.git("add", module)
        self.write("pkg/sample.py", "def second(): pass\n")
        self.write("untracked.md", "# Untracked\n")
        (self.root / OUTPUT / "index.ttl").unlink()
        self.write(OUTPUT / "index.ttl", "unstaged replacement")
        before = self.state()
        self.staged()
        self.assertEqual(before, self.state())
        self.git("add", "pkg/sample.py")
        before = self.state()
        self.rejects("code index differs")
        self.assertEqual(before, self.state())
        self.write("later.py", "")
        self.git("add", "-N", "later.py")
        self.rejects("intent-to-add")

    def test_subdirectory_and_relative_alternate_index(self):
        self.prepare()
        alternate = self.root / "alternate-index"
        shutil.copyfile(self.root / ".git/index", alternate)
        self.write("pkg/sample.py", "def current(): pass\n")
        self.git("add", "pkg/sample.py")
        self.rejects("code index differs")
        env = {**self.env, "GIT_INDEX_FILE": "../alternate-index", "GIT_DIR": "../.git",
               "GIT_WORK_TREE": ".."}
        before = self.state("alternate-index")
        self.staged(cwd=self.root / "pkg", env=env)
        self.assertEqual(before, self.state("alternate-index"))

    def test_missing_conflicted_symlink_and_gitlink_index_entries(self):
        self.prepare()
        self.git("commit", "-qm", "base")
        oid = self.git("rev-parse", ":pkg/sample.py").strip().decode()
        self.git("update-index", "--add", "--cacheinfo", f"100644,{'f' * 40},missing.py")
        self.rejects("missing or non-blob staged object")
        self.git("update-index", "--force-remove", "missing.py")
        for mode, target in [("120000", oid), ("160000", self.git("rev-parse", "HEAD").strip().decode())]:
            self.git("update-index", "--add", "--cacheinfo", f"{mode},{target},unsafe.py")
            self.rejects("non-regular staged entry unsafe.py")
            self.git("update-index", "--force-remove", "unsafe.py")
        self.git("update-index", "--index-info", data=f"100644 {oid} 1\tconflict.txt\n".encode())
        self.staged()
        self.git("update-index", "--index-info", data=f"100644 {oid} 1\tconflict.py\n".encode())
        self.rejects("conflicted staged entry conflict.py")

    def test_missing_analyzer_leaves_index_and_checkout_untouched(self):
        self.prepare()
        self.write("src/lib.rs", "pub fn staged() {}\n")
        self.git("add", "src/lib.rs")
        before = self.state()
        self.rejects("rust-analyzer", "--rust-analyzer", self.root / "missing")
        self.assertEqual(before, self.state())

    def test_staged_git_hook_handles_beads_and_partial_commit(self):
        self.prepare()
        self.write("note.txt", "baseline\n")
        self.git("add", "note.txt")
        self.git("commit", "-qm", "base")
        hook = self.root / ".git/hooks/pre-commit"
        hook.parent.mkdir(exist_ok=True)
        shutil.copy(HOOK, hook)
        bin_dir = hook.parent
        (bin_dir / "tix").symlink_to(Path(CLI).resolve())
        for name, text in {"bd": 'exit "$BEADS_STATUS"', "timeout": 'shift; exec "$@"'}.items():
            tool = bin_dir / name
            tool.write_text("#!/bin/sh\n" + text + "\n")
            tool.chmod(0o700)
        base_env = {**self.env, "PATH": str(bin_dir) + os.pathsep + self.env["PATH"],
                    "TIX_CODE_INDEX_STAGED": "1", "BEADS_STATUS": "0"}
        self.write("pkg/sample.py", "def unstaged(): pass\n")
        self.write("note.txt", "selected\n")
        failed = self.invoke(["git", "commit", "-qam", "invalid"], env=base_env, ok=False)
        self.assertIn(b"code index differs", failed.stderr)
        self.git("add", "pkg/sample.py")
        self.git("commit", "-qm", "partial", "--", "note.txt", env=base_env)
        self.assertEqual(self.git("show", "HEAD:pkg/sample.py"), b"def first(): pass\n")
        self.assertEqual(self.git("show", ":pkg/sample.py"), b"def unstaged(): pass\n")
        for status in ("1", "3", "124"):
            env = {**base_env, "BEADS_STATUS": status}
            failed = self.invoke(["git", "commit", "-qm", "stale"], env=env, ok=False)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(b"code index differs" in failed.stderr, status != "1")
        self.git("commit", "--no-verify", "-qm", "explicit override", env=base_env)
        self.git("commit", "--allow-empty", "-qm", "opt out", env={**base_env, "TIX_CODE_INDEX_STAGED": "0"})


if __name__ == "__main__":
    unittest.main()
