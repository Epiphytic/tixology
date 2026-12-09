"""Test five-slot admission and rollback without the live pool."""
import importlib.util
import json
import os
import runpy
from types import SimpleNamespace
from pathlib import Path
import sys
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool"))
from builder_roster import admitted_slot, builder_numbers, bootstrap, lock_launch


class BuilderRosterTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.pool = Path(directory.name).resolve()
        for number in range(1, 7):
            (self.pool / f"slot-{number}" / "work").mkdir(parents=True)

    def roster(self, capacity):
        (self.pool / "builder-roster.json").write_text(json.dumps({"builder_capacity": capacity}))

    def test_upgrade_and_rollback(self):
        self.assertEqual(tuple(builder_numbers(self.pool)), (1, 2, 3))
        self.roster(5)
        self.assertEqual(tuple(builder_numbers(self.pool)), (1, 2, 3, 4, 5))
        for number in (4, 5):
            self.assertEqual(admitted_slot(self.pool, self.pool / f"slot-{number}"), number)
        for name in ("slot-6", "slot-04"):
            with self.assertRaises(ValueError):
                admitted_slot(self.pool, self.pool / name)
        self.roster(3)
        self.assertEqual(tuple(builder_numbers(self.pool)), (1, 2, 3))
        for number in (4, 5):
            self.assertTrue((self.pool / f"slot-{number}" / "work").is_dir())

    def test_invalid_roster_is_rejected(self):
        for capacity in (True, 4, 6, "5"):
            with self.subTest(capacity=capacity):
                self.roster(capacity)
                with self.assertRaises(ValueError):
                    builder_numbers(self.pool)

    def test_single_owner_of_launch_lock(self):
        slot = self.pool / "slot-4"
        with lock_launch(slot):
            with self.assertRaises(BlockingIOError):
                lock_launch(slot)
        with lock_launch(slot):
            pass

    def test_bootstrap_does_not_replace_active_or_bound_worker(self):
        slot = self.pool / "slot-4"
        self.assertTrue(bootstrap(slot, None, lambda _: False, lambda _: True))
        self.assertFalse(bootstrap(slot, 42, lambda _: True, lambda _: True))
        self.assertFalse(bootstrap(slot, 42, lambda _: False, lambda _: False))
        binding = slot / "loop/claim-test/binding.json"
        binding.parent.mkdir(parents=True)
        binding.touch()
        self.assertFalse(bootstrap(slot, 42, lambda _: False, lambda _: True))


SOURCE = os.environ.get("NATIVE_POOL_ROSTER_SOURCE")
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "installer", ROOT / "deploy/native-pool/install-builder-roster.py",
)
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


@unittest.skipUnless(SOURCE, "set NATIVE_POOL_ROSTER_SOURCE to the source-only pool fixture")
class InstallerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        self.pool = root / "pool"
        shutil.copytree(SOURCE, self.pool)
        self.archives = root / "archives"
        self.archives.mkdir(mode=0o700)
        for name in installer.LOCKS:
            (self.pool / name).parent.mkdir(parents=True, exist_ok=True)
        self.repo = root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("-c", "commit.gpgsign=false", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org",
                 "commit", "--allow-empty", "-qm", "Base")
        for number in range(1, 6):
            slot = self.pool / f"slot-{number}"
            slot.mkdir()
            self.git("worktree", "add", "-qd", str(slot / "work"), "HEAD")
            name = "identity-five.json" if number > 3 else "identity-d.json" if number == 1 else "identity-c.json"
            signer = {"public_key": str(number) * 64, "profile": f"worker-{number}"}
            installer.write(slot / name, signer)
            (slot / "keeper.pid").write_text(str(40 + number))
            if number > 3:
                grants = [dict(tree=tree, branch=branch, actions=actions, recipient=signer["public_key"],
                               delegable=False, revoked_at=None)
                          for tree, branch, actions in installer.SCOPES]
                installer.write(slot / "provision-five.json", {
                    "identity": signer, "operation": f"fixture-{number}", "result": {"grants": grants},
                })
            else:
                installer.write(slot / "active.json", {"generation": f"existing-{number}"})
        for number in (4, 5):
            slot = self.pool / f"slot-{number}"
            archive = self.archives / slot.name
            archive.mkdir(mode=0o700)
            installer.write(slot / "plugin-runtime.json", {"version": "0.12.0", "source": "fixture"})
            installer.write(slot / "detached-review-runtime.json", {
                "reviewed_deployed_source": "fixture", "checkpoint_archive": str(archive),
            })
        self.template = self.pool / "slot-3"
        installer.write(self.template / "guardian-runtime.json", {"binary": "fixture"})
        installer.write(self.template / "plugin-runtime.json", {"version": "0.12.0", "source": "fixture"})
        installer.write(self.template / "detached-review-runtime.json", {"reviewed_deployed_source": "fixture", "checkpoint_archive": str(self.archives)})

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, env=installer.GIT_ENV, text=True,
        ).strip()

    def install(self, restore=False):
        installer.install(self.pool, restore)

    def test_interrupted_upgrade_retries_and_restores(self):
        sources = installer.SOURCES
        before = {name: installer.content(self.pool / name) for name in sources}
        old = {(slot.name, "active.json"): (slot / "active.json").read_bytes()
               for slot in (self.pool / f"slot-{n}" for n in range(1, 4))}
        replace = Path.replace

        def interrupt(path, target):
            if target == self.pool / "rollover.py":
                raise OSError("interrupted publish")
            return replace(path, target)

        with patch.object(Path, "replace", interrupt), self.assertRaisesRegex(OSError, "interrupted"):
            self.install()
        self.assertEqual(tuple(builder_numbers(self.pool)), (1, 2, 3))
        self.install()
        self.install()
        self.assertEqual(tuple(builder_numbers(self.pool)), (1, 2, 3, 4, 5))
        for number in (4, 5):
            slot = self.pool / f"slot-{number}"
            self.assertEqual(installer.read(slot / "guardian-identity-selection.json"),
                             {"identity": "identity-five.json"})
            self.assertEqual(installer.read(slot / "detached-review-runtime.json")["checkpoint_archive"],
                             str(self.archives / slot.name))
            self.assertTrue((slot / "loop").is_dir())
            self.assertFalse((slot / "guardian-runtime.json").exists())
        slot = self.pool / "slot-4"
        with lock_launch(slot), self.assertRaises(BlockingIOError):
            self.install(restore=True)
        self.install(restore=True)
        self.install(restore=True)
        self.assertEqual(tuple(builder_numbers(self.pool)), (1, 2, 3))
        self.assertEqual(before, {name: installer.content(self.pool / name) for name in sources})
        for parts, value in old.items():
            self.assertEqual(self.pool.joinpath(*parts).read_bytes(), value)
        self.assertTrue((slot / "identity-five.json").is_file())
        self.assertTrue((slot / "work").is_dir())

    def test_patch_backup_is_neither_published_nor_saved_as_an_input(self):
        run = subprocess.run

        def with_patch_backup(command, **kwargs):
            if command[0] == "patch":
                command = [command[0], "-b", *command[1:]]
            return run(command, **kwargs)

        with patch.object(subprocess, "run", with_patch_backup):
            self.install()
        self.assertFalse((self.pool / "guardian.py.orig").exists())
        after = self.pool / ".builder-roster-transaction/after"
        self.assertFalse(list(after.rglob("*.orig")))

    def test_retry_and_restore_preserve_unrelated_file_with_legacy_journal(self):
        transaction = self.pool / ".builder-roster-transaction"
        installer.create_transaction(self.pool, transaction)
        extra = Path("monitor/observe.py.orig")
        (transaction / "after" / extra).write_text("old patch sidecar")
        (self.pool / extra).write_text("independent operator backup")
        for restore in (False, True):
            self.install(restore=restore)
            self.assertEqual((self.pool / extra).read_text(), "independent operator backup")

    def test_missing_declared_input_refuses_before_publishing(self):
        transaction = self.pool / ".builder-roster-transaction"
        installer.create_transaction(self.pool, transaction)
        (transaction / "after/guardian.py").unlink()
        with self.assertRaisesRegex(ValueError, "guardian.py"):
            self.install()
        self.assertFalse((self.pool / installer.HELPER).exists())
        self.assertFalse((self.pool / installer.ROSTER).exists())

    def test_missing_original_prevents_restore_before_any_unlink(self):
        self.install()
        transaction = self.pool / ".builder-roster-transaction"
        (transaction / "before/guardian.py").unlink()
        with self.assertRaisesRegex(ValueError, "guardian.py"):
            self.install(restore=True)
        self.assertEqual(tuple(builder_numbers(self.pool)), (1, 2, 3, 4, 5))
        self.assertTrue((self.pool / "guardian.py").is_file())

    def test_installed_routing_identity_requires_slot_specific_selection(self):
        self.install()
        with patch.dict(sys.modules, {"project_routing": SimpleNamespace()}):
            routes = runpy.run_path(str(self.pool / "review/project-routing-listener.py"))
        for number in (1, 3, 4, 5):
            slot = self.pool / f"slot-{number}"
            selection = slot / "guardian-identity-selection.json"
            selection.unlink(missing_ok=True)
            self.assertIsNone(routes["routing_identity"](slot))
            expected = "identity-five.json" if number > 3 else "identity-cli82.json"
            other = "identity-cli82.json" if number > 3 else "identity-five.json"
            for name in (expected, other):
                installer.write(slot / name, {"public_key": str(number) * 64})
                installer.write(selection, {"identity": name})
                self.assertEqual(routes["routing_identity"](slot),
                                 str(number) * 64 if name == expected else None)

    def test_installed_observer_uses_five_slots_and_legacy_guardian_fallback(self):
        self.install()
        observe = runpy.run_path(str(self.pool / "monitor/slot_capacity.py"))["observe_slots"]
        guardian = SimpleNamespace(signed_status=None, builder_numbers=builder_numbers)
        with patch.dict(observe.__globals__, {"observe_slot": lambda *args, **kwargs: {}}):
            for count in (5, 3):
                slots = observe(self.pool, guardian, set())
                self.assertEqual(list(slots), [f"slot-{n}" for n in range(1, count + 1)])
                if count == 5:
                    del guardian.builder_numbers

    def test_guardian_dispatches_both_pristine_slots_once_per_backoff(self):
        self.install()
        (self.pool / "recovery-common.py").touch()
        (self.pool / "detached_release.py").write_text("armed = signed_release = None\n")
        (self.pool / "expired_reassignment.py").touch()
        code = """
import guardian
from pathlib import Path
from unittest.mock import Mock

guardian.keeper_alive = Mock(return_value=True)
guardian.start_idle = Mock()
for number in (4, 5):
    guardian.tick(number, 100)
    guardian.tick(number, 101)
assert [call.args[1] for call in guardian.start_idle.call_args_list] == [4, 5]
assert [call.args[2]["public_key"] for call in guardian.start_idle.call_args_list] == [
    "4" * 64, "5" * 64,
]
"""
        subprocess.run([sys.executable, "-c", code], cwd=self.pool, check=True)

    def test_fresh_launch_and_rollover_in_both_new_slots(self):
        self.install()
        (self.pool / "recovery-common.py").touch()
        (self.pool / "detached_release.py").write_text("signed_release = None\n")
        (self.pool / "expired_reassignment.py").touch()
        (self.pool / "plugin_runtime.py").write_text(
            "def resolve(root, slot): return root, root, True\n"
            "def detached_archive(root, slot, installed): return None\n"
        )
        for number in (4, 5):
            slot = self.pool / f"slot-{number}"
            binding = slot / "loop/claim-fixture/binding.json"
            installer.write(binding, {
                "ticket": f"fixture-{number}", "claim": "fixture",
                "generation": f"generation-{number}", "signer": str(number) * 64,
            })
            env = {**os.environ, "TIXOLOGY_TURN_BINDING": str(binding),
                   "TIXOLOGY_SESSION_SOCKET": str(slot / "fixture.sock")}
            self.launch(number, env)
            self.assertGreater(int((slot / "supervisor.pid").read_text()), 1)
            subprocess.run([sys.executable, str(self.pool / "rollover.py"), str(slot)],
                           env=env, check=True)
            self.assertEqual(installer.read(slot / "active.json")["generation"], f"generation-{number}")

    def launch(self, number, env):
        stub_exec = """
import os
from pathlib import Path
import runpy
import sys
from builder_roster import lock_launch

def check_exec(binary, command, env):
    assert command[3] == str(slot / "loop")
    assert command[5] == str(pool / "bin/codex")
    assert Path(env["CODEX_HOME"]) == pool
    try:
        lock_launch(slot)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("launcher did not hold the slot lock")
    raise SystemExit(0)

pool = Path(sys.argv[1])
number = sys.argv[2]
slot = pool / f"slot-{number}"
os.execve = check_exec
sys.argv = [str(pool / "launch.py"), number]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        subprocess.run([sys.executable, "-c", stub_exec, str(self.pool), str(number)],
                       cwd=self.pool, env=env, start_new_session=True, check=True)

    def test_duplicate_signer_is_rejected_before_install(self):
        slot4 = self.pool / "slot-4"
        slot5 = self.pool / "slot-5"
        for name in ("identity-five.json", "provision-five.json"):
            shutil.copyfile(slot4 / name, slot5 / name)
        with self.assertRaisesRegex(ValueError, "duplicate builder signer"):
            self.install()
        self.assertFalse((self.pool / ".builder-roster-transaction").exists())


if __name__ == "__main__":
    unittest.main()
