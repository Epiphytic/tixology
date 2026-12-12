"""Offline tests. Set TIX_CODE_REPRO_CLI to run the real-CLI fixture."""
from argparse import Namespace
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import code_reproducibility as repro
    from . import test_code_staged as staged_fixture
else:
    import code_reproducibility as repro
    import test_code_staged as staged_fixture


class ReproducibilityTests(unittest.TestCase):
    def test_compare_reports_specific_root_membership_and_byte_drift(self):
        base = {"root": "a", "files": {"index.ttl": "x", "manifest/root.json": "y"}}
        cases = [
            ({"root": "b", "files": base["files"]}, "root digest"),
            ({"root": "a", "files": {"index.ttl": "x"}}, "membership.*manifest/root.json"),
            ({"root": "a", "files": {**base["files"], "index.ttl": "z"}}, "bytes.*index.ttl"),
        ]
        repro.compare(base, base)
        for changed, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(repro.VerificationError, message):
                repro.compare(base, changed)

    def test_snapshot_authenticates_root_and_rejects_symlinked_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            manifest = output / "manifest"
            manifest.mkdir()
            data = b'{"format":"tix-code-manifest-v1"}\n'
            (manifest / "root.json").write_bytes(data)
            (output / "index.ttl").write_text("# graph\n")
            domain = b"tix-code-manifest/root/v1"
            trusted = hashlib.sha256(b"".join(len(x).to_bytes(8, "big") + x for x in (domain, data))).hexdigest()
            self.assertEqual(set(repro.snapshot(output, trusted)["files"]), {"manifest/root.json", "index.ttl"})
            with self.assertRaisesRegex(repro.VerificationError, "root digest"):
                repro.snapshot(output, "0" * 64)
            (output / "index.ttl").unlink()
            (output / "index.ttl").symlink_to(manifest / "root.json")
            with self.assertRaisesRegex(repro.VerificationError, "unsafe.*index.ttl"):
                repro.snapshot(output, trusted)

    def test_profile_list_and_coverage_are_both_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            (output / "manifest").mkdir()
            (output / "rust").mkdir()
            profile = '{"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}'
            row = f"Cargo.toml {profile}"
            crate = hashlib.sha256(b"Cargo.toml").hexdigest()
            module = output / "rust" / f"{crate}.ttl"
            manifest = output / "manifest/root.json"

            def write(profile_list, count):
                settings = {**repro.SETTINGS, "profiles": profile_list}
                manifest.write_text(json.dumps({"input": {"settings": settings}}))
                module.write_text(f'<{repro.CODE}/rust/{crate}> code:profile {json.dumps(profile)} ; '
                                  f'code:coverageIssueCount {count} .\n')

            with patch.object(repro, "PINNED_PROFILES", ((row, 7),)):
                write([row], 7)
                repro.check_settings(output)
                write([], 7)
                with self.assertRaisesRegex(repro.VerificationError, "profile settings"):
                    repro.check_settings(output)
                write([row], 8)
                with self.assertRaisesRegex(repro.VerificationError, "coverage.*Cargo.toml"):
                    repro.check_settings(output)

    def test_preflight_names_offline_cache_failure(self):
        with patch.object(repro, "execute", side_effect=repro.VerificationError("offline crate missing")):
            with self.assertRaisesRegex(repro.VerificationError, r"Cargo.toml.*warm.*cache"):
                repro.preflight(Path("."), ["Cargo.toml"])

    def test_reports_cleanup_failure_and_never_launches_b(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            cli = directory / "cli"
            cli.write_bytes(b"pinned")
            cli.chmod(0o700)
            args = Namespace(cli=cli, cli_sha256=hashlib.sha256(b"pinned").hexdigest(),
                             rust_analyzer=cli, commit="0" * 40)

            def incomplete_cleanup(_, __, argv):
                report = Path(argv[argv.index("--report") + 1])
                report.write_text(json.dumps({"checkout": str(directory / "source")}))
                return 1

            with patch.object(repro.disposable_checkout, "verify", side_effect=incomplete_cleanup) as verify:
                with self.assertRaisesRegex(repro.VerificationError, "checkout was not cleaned"):
                    repro.reproduce(args, repro.disposable_checkout.Commands())
                verify.assert_called_once()

    def test_preserves_analyzer_library_path(self):
        with patch.dict(os.environ, DYLD_LIBRARY_PATH="/pinned/sysroot/lib"):
            self.assertEqual(repro.local_env()["DYLD_LIBRARY_PATH"], "/pinned/sysroot/lib")

    def test_wrong_cli_digest_fails_before_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "cli"
            binary.write_text("untrusted\n")
            binary.chmod(0o700)
            with self.assertRaisesRegex(repro.VerificationError, "CLI SHA-256"):
                repro.pin_cli(binary, "0" * 64)


class PrTreeTests(staged_fixture.Repository):
    def commit(self):
        self.git("commit", "--allow-empty", "--no-verify", "-qm", "fixture")
        return self.git("rev-parse", "HEAD").decode().strip()

    def corpus(self):
        for file in ("index.ttl", repro.ROOT):
            self.write(repro.OUTPUT / file, "{}\n")
        self.git("add", "--", str(repro.OUTPUT))
        return self.commit()

    def test_bootstrap_and_deletion(self):
        empty = self.commit()
        with self.assertRaisesRegex(repro.VerificationError, "--allow-bootstrap"):
            repro.pr_state(self.root, empty, empty, False)
        self.assertIsNone(repro.pr_state(self.root, empty, empty, True))
        complete = self.corpus()
        self.git("rm", "-r", "--", str(repro.OUTPUT))
        deleted = self.commit()
        for allow in (False, True):
            with self.assertRaisesRegex(repro.VerificationError, "deleted.*corpus"):
                repro.pr_state(self.root, deleted, complete, allow)

    def test_raw_committed_bytes_and_partial_membership(self):
        commit = self.corpus()
        report = repro.pr_state(self.root, commit, commit, False)
        self.write(repro.OUTPUT / "index.ttl", "ignored working edit")
        self.assertEqual(repro.pr_state(self.root, commit, commit, False), report)
        self.git("rm", "--cached", "--", str(repro.OUTPUT / "index.ttl"))
        with self.assertRaisesRegex(repro.VerificationError, "missing.*index.ttl"):
            repro.pr_state(self.root, self.commit(), commit, True)

    def test_invalid_base_and_case_collision(self):
        commit = self.corpus()
        unrelated = self.git("commit-tree", "-m", "unrelated", f"{commit}^{{tree}}").decode().strip()
        for base in (unrelated, "nonexistent"):
            with self.assertRaisesRegex(repro.VerificationError, "merge base"):
                repro.pr_state(self.root, commit, base, True)
        oid = self.git("rev-parse", f"HEAD:{repro.OUTPUT}/index.ttl").strip().decode()
        self.git("-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo",
                 f"100644,{oid},{repro.OUTPUT}/INDEX.TTL")
        with self.assertRaisesRegex(repro.VerificationError, "case-colliding"):
            repro.pr_state(self.root, self.commit(), commit, False)

    def test_foreign_and_non_regular_committed_output(self):
        base = self.corpus()
        foreign = self.root / repro.OUTPUT / "foreign.ttl"
        foreign.write_text("unexpected")
        for expected in ("foreign", "non-regular"):
            self.git("add", "--", str(repro.OUTPUT))
            with self.assertRaisesRegex(repro.VerificationError, expected):
                repro.pr_state(self.root, self.commit(), base, False)
            if expected == "foreign":
                foreign.unlink()
                index = foreign.with_name("index.ttl")
                index.unlink()
                index.symlink_to(repro.ROOT)

    @unittest.skipUnless(os.environ.get("TIX_CODE_REPRO_CLI"), "set TIX_CODE_REPRO_CLI")
    def test_stale_pr_bypasses_hook_but_fails_gate(self):
        binary = os.environ["TIX_CODE_REPRO_CLI"]
        command = [binary, "code", "index"]
        self.write("sample.py", "def initial(): pass\n")
        self.git("add", "--", "sample.py")
        self.invoke([*command, "refresh"])
        self.git("add", "--", str(repro.OUTPUT))
        base = self.commit()
        repro.check_committed(command, self.root, repro.pr_state(self.root, base, base, False))
        hook = self.root / ".git/hooks/pre-commit"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f'#!/bin/sh\nexec "{binary}" code index check --staged\n')
        hook.chmod(0o700)
        self.write("sample.py", "def new(): pass\n")
        self.git("add", "--", "sample.py")
        refused = self.invoke(["git", "commit", "-qm", "blocked"], ok=False)
        self.assertIn(b"code index differs", refused.stderr)
        head = self.commit()
        with self.assertRaisesRegex(repro.VerificationError, "code index differs"):
            repro.check_committed(command, self.root, repro.pr_state(self.root, head, base, False))


CLI = os.environ.get("TIX_CODE_REPRO_CLI")


@unittest.skipUnless(CLI, "set TIX_CODE_REPRO_CLI to the absolute release CLI path")
class RealCliTest(unittest.TestCase):
    def test_order_edits_line_shift_rename_and_stale_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = (root / name for name in ("ordered", "reversed"))
            sources = {"sample.py": "def demo(): pass\n", "guide.md": "# Guide\n"}
            for tree, names in [(a, list(sources)), (b, list(reversed(sources)))]:
                tree.mkdir()
                self.git(tree, "init", "-q", "--template=")
                for name in names:
                    (tree / name).write_text(sources[name])
                    self.git(tree, "add", "--", name)
            first = self.refresh(a)
            repro.compare(first, self.refresh(b))
            id_before, offset_before = self.symbol(b, "demo")

            (b / "sample.py").write_text("\n" + sources["sample.py"] + "\ndef added(): pass\n")
            self.drift(b, "code index differs")
            edited = self.refresh(b)
            self.assertNotEqual(first["root"], edited["root"])
            self.assertEqual(self.symbol(b, "demo"), (id_before, offset_before + 1))
            self.assertTrue(self.symbol(b, "added"))

            (b / "sample.py").write_text(sources["sample.py"])
            self.drift(b, "code index differs")
            repro.compare(first, self.refresh(b))
            self.git(b, "mv", "sample.py", "renamed.py")
            self.git(b, "rm", "-f", "guide.md")
            self.drift(b, "code index differs")
            renamed = self.refresh(b)
            self.assertNotEqual(self.symbol(b, "demo")[0], id_before)
            stale = set(first["files"]) - set(renamed["files"])
            self.assertEqual(sum(path.endswith(".ttl") for path in stale), 2)
            self.assertTrue(all(not (b / repro.OUTPUT / path).exists() for path in stale))

            root_path = b / repro.OUTPUT / "index.ttl"
            original = root_path.read_bytes()
            verify = ("verify", "--root-sha256", renamed["root"], "index.ttl")
            self.assertEqual(self.cli(b, *verify).returncode, 0)
            wrong = self.cli(b, "verify", "--root-sha256", "0" * 64, "index.ttl")
            self.assertIn("root digest mismatch", wrong.stderr)
            root_path.write_bytes(original + b"\n")
            self.assertIn("file digest mismatch", self.cli(b, *verify).stderr)
            self.drift(b, "code index differs")
            root_path.write_bytes(original)
            extra = root_path.parent / "markdown" / ("f" * 64 + ".ttl")
            extra.write_bytes(original)
            self.drift(b, "code index differs")
            repro.compare(renamed, self.refresh(b))
            self.assertFalse(extra.exists())

    @staticmethod
    def git(tree, *args):
        repro.execute(["git", *args], tree)

    @staticmethod
    def cli(tree, *args):
        return subprocess.run([CLI, "code", "index", *args], cwd=tree,
                              env=repro.local_env(), stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, check=False)

    def refresh(self, tree):
        result = self.cli(tree, "refresh", "--rust-analyzer", "/missing-unused-analyzer")
        self.assertEqual(result.returncode, 0, result.stderr)
        check = self.cli(tree, "check")
        self.assertEqual((check.returncode, check.stdout), (0, result.stdout), check.stderr)
        return repro.snapshot(tree / repro.OUTPUT, result.stdout.strip())

    def drift(self, tree, reason):
        result = self.cli(tree, "check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(reason, result.stderr)

    def symbol(self, tree, label):
        rows = "\n".join(p.read_text() for p in (tree / repro.OUTPUT / "python").glob("*.ttl"))
        match = re.search(rf"<[^>]+/symbol/([0-9a-f]{{64}})> a code:Symbol[^\n]*"
                          rf'code:label "{label}" ; code:startByte (\d+)', rows)
        self.assertIsNotNone(match, label)
        return match[1], int(match[2])


if __name__ == "__main__":
    unittest.main()
