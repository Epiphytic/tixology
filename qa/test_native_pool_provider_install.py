"""Exercise the public provider-capacity operator command on a source-only pool."""
import argparse
import ast
import json
import importlib.util
import os
import fcntl
from pathlib import Path
import shutil
import select
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


INSTALL = Path(__file__).resolve().parents[1] / "deploy/native-pool/install-provider-capacity.py"
TARGETS = ("guardian.py", "recover-slot.py", "bin/codex", "provider_capacity.py")


class ProviderInstall(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        subprocess.run(["git", "init", "-q", root], check=True)
        self.pool = root / "nested/pool"
        self.backup = root / "source-backup"
        (self.pool / "bin").mkdir(parents=True)
        for name in (*TARGETS[:3], "expired_reassignment.py"):
            shutil.copy2(SOURCE / name, self.pool / name)
        (self.pool / "guardian.lock").touch(mode=0o600)
        self.state_files = []
        for number in range(1, 6):
            directory = self.pool / f"slot-{number}"
            directory.mkdir()
            state = directory / "provider-capacity.sqlite3"
            state.write_bytes(b"existing state")
            self.state_files.append((state, state.stat().st_mtime_ns))
        (self.pool / "operator-owned.txt").write_text("preserve unrelated source")
        self.before = self.state()

    def state(self):
        files = {}
        for name in TARGETS:
            path = self.pool / name
            files[name] = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) if path.exists() else None
        return files

    def command(self, *args, succeeds=True):
        result = subprocess.run(
            [sys.executable, "-B", INSTALL, self.pool, self.backup, *args],
            text=True, capture_output=True,
        )
        self.assertEqual(result.returncode == 0, succeeds, result.stderr)
        return result

    def test_nested_install_retry_and_rollback(self):
        self.command()
        installed = self.state()
        for name in TARGETS:
            self.assertNotEqual(self.before[name], installed[name], name)
        self.assertEqual(self.before["bin/codex"][1], installed["bin/codex"][1])
        self.command()
        self.assertEqual(installed, self.state())
        self.command("--restore")
        self.assertEqual(self.before, self.state())
        self.command("--restore")
        self.assertEqual(self.before, self.state())
        self.assertEqual((self.pool / "operator-owned.txt").read_text(), "preserve unrelated source")
        for state, stamp in self.state_files:
            self.assertEqual((state.read_bytes(), state.stat().st_mtime_ns), (b"existing state", stamp))

    def test_active_guardian_and_missing_wrapper_prevent_any_change(self):
        with (self.pool / "guardian.lock").open("rb") as active:
            fcntl.flock(active, fcntl.LOCK_EX)
            result = self.command(succeeds=False)
            self.assertIn("guardian is running", result.stderr)
        self.assertFalse(self.backup.exists())
        self.assertEqual(self.before, self.state())
        (self.pool / "bin/codex").unlink()
        expected = self.state()
        result = self.command(succeeds=False)
        self.assertIn("bin/codex", result.stderr)
        self.assertFalse(self.backup.exists())
        self.assertEqual(expected, self.state())

    def test_installed_wrapper_imports_helper_before_transferring_to_host(self):
        root = Path(self.temp.name).resolve()
        slot = self.pool.resolve() / "slot-1"
        work = slot / "work"
        def git(*args):
            subprocess.run(["git", "-C", root, *args], check=True, capture_output=True)
        git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "fixture")
        git("worktree", "add", "--detach", work, "HEAD")
        binary = root / "fixture-host"
        binary.write_text("#!/bin/sh\nprintf 'fixture host ran\\n'\n")
        binary.chmod(0o700)
        wrapper = self.pool / "bin/codex"
        text = wrapper.read_text()
        # Replace only the site-specific executable and shared Git object directory.
        replacements = {"host": "host = " + repr(str(binary)),
                        "shared_objects": "shared_objects = Path(" + repr(str(root / ".git/objects")) + ")"}
        for node in ast.parse(text).body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in replacements:
                    text = text.replace(ast.get_source_segment(text, node), replacements.pop(node.targets[0].id), 1)
        self.assertFalse(replacements)
        wrapper.write_text(text)
        for name in ("builder_roster.py", "launch.py"):
            shutil.copy2(SOURCE / name, self.pool)
        (self.pool / "rollover.py").write_text("# Fixture leaves the existing binding current.\n")
        files = slot / "loop/claim-fixture"
        files.mkdir(parents=True)
        binding = files / "binding.json"
        context = files / "context.json"
        for path, value in ((binding, {"project": "fixture", "ticket": "one", "claim": "a" * 64,
                                       "generation": "b" * 64, "signer": "c" * 64}), (context, {})):
            path.write_text(json.dumps(value))
            path.chmod(0o600)
        config = root / "config.toml"
        config.write_text("")
        events = slot / "events.jsonl"
        events.touch(mode=0o600)
        env = {"PATH": os.environ["PATH"], "HOME": str(root), "CODEX_HOME": str(root),
               "TIXOLOGY_TURN_BINDING": str(binding), "TIXOLOGY_CLAIM_CONTEXT": str(context)}
        def launch():
            with events.open("ab") as stream:
                subprocess.run([str(wrapper.resolve()), "-a", "never", "exec", "fixture"],
                               cwd=work, env=env, stdout=stream, check=True, stderr=subprocess.PIPE)
        launch()
        evidence = slot / "provider-capacity-launch.json"
        self.assertFalse(evidence.exists())
        self.command()
        launch()
        self.assertEqual(json.loads(evidence.read_text())["ticket"], "one")
        self.assertEqual(events.read_text().splitlines(), ["fixture host ran"] * 2)

        # Hold a real wrapper inside rollover while the operator restores its sources.
        # The interpreter has loaded the installed wrapper but has not imported capture.
        # The original wrapper closes inherited descriptors on the rollover subprocess.
        # Use two named pipes so both processes can synchronize through paths.
        (self.pool / "rollover.py").write_text(
            "import os\nwith open(os.environ['FIXTURE_READY'], 'wb', buffering=0) as f: f.write(b'1')\n"
            "with open(os.environ['FIXTURE_RELEASE'], 'rb', buffering=0) as f: f.read(1)\n")
        ready, release = root / "ready", root / "release"
        os.mkfifo(ready)
        os.mkfifo(release)
        env.update(FIXTURE_READY=str(ready), FIXTURE_RELEASE=str(release))
        with ready.open("r+b", buffering=0) as ack, release.open("r+b", buffering=0) as gate, events.open("ab") as stream:
            with subprocess.Popen([str(wrapper.resolve()), "-a", "never", "exec", "fixture"],
                                  cwd=work, env=env, stdout=stream, stderr=subprocess.PIPE) as process:
                try:
                    self.assertTrue(select.select([ack], [], [], 8)[0], "wrapper failed to reach rollover")
                    self.assertEqual(ack.read(1), b"1")
                    self.command("--restore")
                finally:
                    gate.write(b"1")
                _, stderr = process.communicate(timeout=8)
                self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(events.read_text().splitlines(), ["fixture host ran"] * 3)

    def test_installed_consumer_modes_match_source_modes(self):
        for name in TARGETS[:3]:
            (self.pool / name).chmod(0o750)
        self.command()
        for name in TARGETS[:3]:
            self.assertEqual(stat.S_IMODE((self.pool / name).stat().st_mode), 0o750)

    def test_symlink_and_missing_dependency_preserve_sources(self):
        prior = self.pool / "expired_reassignment.py"
        prior.unlink()
        self.assertIn("expired_reassignment.py", self.command(succeeds=False).stderr)
        self.assertEqual(self.before, self.state())
        shutil.copy2(SOURCE / prior.name, prior)
        wrapper = self.pool / "bin/codex"
        wrapper.rename(self.pool / "real-wrapper")
        wrapper.symlink_to(self.pool / "real-wrapper")
        self.assertIn("bin/codex", self.command(succeeds=False).stderr)
        self.assertTrue(wrapper.is_symlink())
        self.assertFalse(self.backup.exists())

    def test_io_error_after_replacing_first_consumer_restores_entry_state(self):
        spec = importlib.util.spec_from_file_location("provider_install", INSTALL)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        replace = module.replace
        interrupted = False
        def interrupt(source, destination):
            nonlocal interrupted
            replace(source, destination)
            if destination.name == "recover-slot.py" and not interrupted:
                interrupted = True
                raise OSError("injected after replacement")
        with patch.object(module, "replace", side_effect=interrupt), self.assertRaises(OSError):
            module.update(self.pool, self.backup, False)
        self.assertEqual(self.state(), self.before)
        self.command()
        self.command("--restore")
        self.assertEqual(self.state(), self.before)

    def test_changed_patch_release_cannot_reuse_previous_install_backup(self):
        self.command()
        installed = self.state()
        spec = importlib.util.spec_from_file_location("provider_install", INSTALL)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        release = self.backup.parent / "other-release"
        release.mkdir()
        for name in (*module.PATCHES, module.HELPER):
            shutil.copy2(module.SOURCE / name, release / name)
        with (release / module.PATCHES[0]).open("ab") as out:
            out.write(b"\n")
        with patch.object(module, "SOURCE", release):
            with self.assertRaisesRegex(ValueError, "different provider"):
                module.update(self.pool, self.backup, False)
            self.assertEqual(self.state(), installed)
            module.update(self.pool, self.backup, True)
        self.assertEqual(self.state(), self.before)

    def test_retry_from_partial_publication(self):
        self.command()
        installed = self.state()
        original = self.before["recover-slot.py"]
        (self.pool / "recover-slot.py").write_bytes(original[0])
        self.command()
        self.assertEqual(self.state(), installed)
        (self.pool / "guardian.py").write_bytes(self.before["guardian.py"][0])
        self.command("--restore")
        self.assertEqual(self.state(), self.before)

    def test_restore_preserves_later_unrelated_changes(self):
        self.command()
        (self.pool / "recover-slot.py").write_text("later operator update")
        expected = self.state()
        self.command("--restore", succeeds=False)
        self.assertEqual(expected, self.state())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    args, extra = parser.parse_known_args()
    SOURCE = args.source.resolve()
    unittest.main(argv=[__file__, *extra])
