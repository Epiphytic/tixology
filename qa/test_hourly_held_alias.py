"""Exercise hourly attribution for the isolated held provider alias."""

from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy/hourly-build-check"), str(ROOT / "integrations/native-pool")]
import held_alias_policy as policy
import native_pool as native
from hourly_strict_occupancy import NOW, worker
from supervision import assess, utc

SLOTS = [f"slot-{number}" for number in range(1, 6)]
OWNER = "1" * 64


class HeldAliasObservation(unittest.TestCase):
    def save(self, path, value):
        path.write_text(json.dumps(value))
        path.chmod(0o600)

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(TemporaryDirectory())).resolve()
        self.logical = logical = root / "slot-3"
        self.physical = slot = root / "slot-6"
        logical.mkdir(mode=0o700)
        slot.mkdir(mode=0o700)
        work = slot / "work"
        subprocess.run(["git", "init", "-q", str(work)], check=True, capture_output=True)
        git_dir = work / ".git"

        for name in policy.SHARED:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# shared fixture\n")
        for name, mode in policy.ALIAS_MODES.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# held fixture\n")
            path.chmod(mode)
        shutil.copyfile(Path(policy.__file__), root / "held_alias_policy.py")
        home = slot / "held-codex-home"
        plugin = home / "plugins/cache/tixology/agent-turn/0.12.0"
        home.mkdir(mode=0o700)
        for name in ("scripts/agent-launch.py", "scripts/codex_preflight.py", "hooks/hooks.json", "plugin.json"):
            target = plugin / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('{"version":"0.12.0"}')
        self.save(slot / "plugin-runtime.json", {"source": "reviewed", "version": "0.12.0"})
        binary = root / "tix"
        binary.touch()
        fields = dict(original_slot=3, destination="slot-6", ticket="held-ticket",
                      generation="2" * 64, signer=OWNER, operation="3" * 64)
        self.approval = dict(fields, binary=str(binary), plugin=policy.plugin_digest(plugin),
                             plugin_path=str(plugin), plugin_source="reviewed", worktree=str(git_dir),
                             checkpoint="4" * 40,
                             shared={name: policy.digest(root / name) for name in policy.SHARED},
                             aliases={name: policy.digest(root / name) for name in policy.ALIAS_MODES})
        self.authorization = slot / policy.AUTHORIZATION
        self.save(self.authorization, self.approval)
        self.save(root / policy.LEDGER, dict(approval=policy.digest(self.authorization), phase="installed"))
        self.reservation = dict(fields, successor_head=self.approval["checkpoint"],
                                original_claim="5" * 64, held_launch_sha256="6" * 64)
        self.fence = "detached-reassignment-reservation.json"
        for path in (logical / self.fence, slot / self.fence, slot / "detached-reassignment-launch.json"):
            self.save(path, self.reservation)

        self.binding = dict(origin=native.DEV[0], project=native.DEV[1], ticket="current-build",
                            generation="7" * 64, signer=OWNER, claim="8" * 64)
        self.bound = slot / "loop/claim-current/binding.json"
        self.bound.parent.mkdir(parents=True)
        self.save(self.bound, self.binding)
        self.signed = dict(id="current-build", path="/task/current-build/", status="claimed",
                           claimant=OWNER, generation=self.binding["generation"], expires_at=NOW + 300)
        self.save(slot / "held-provider-probe.json", self.reservation)
        self.save(slot / "held-provider-bound-probe.json", self.binding)
        self.save(slot / "held-provider-rollover.json", dict(binding=self.binding, wrapper=156))

        registry = root / "enrollments.json"
        self.registry = registry
        self.enrollment = dict(slot="slot-3", binding=self.binding, checkout=str(work), git_dir=str(git_dir),
                               git_device=git_dir.stat().st_dev, git_inode=git_dir.stat().st_ino)
        registry.write_text(json.dumps([self.enrollment]))
        self.broker = dict(pid=153, parent=1, group=153, uid=os.getuid(),
                           birth=NOW - 100, executable=str(binary))
        supervisor = dict(self.broker, pid=154, parent=153, birth=NOW - 90, executable=sys.executable)
        launcher = dict(supervisor, pid=155, parent=154, birth=NOW - 70)
        self.host = dict(launcher, pid=156, parent=155, birth=NOW - 60, executable="/fixture/bin/codex")
        self.processes = {item["pid"]: item for item in (self.broker, supervisor, launcher, self.host)}
        self.processes.update({worker(n)["host"]["pid"]: worker(n)["host"] for n in (1, 2, 4, 5)})
        def started(process):
            stamp = datetime.fromtimestamp(process["birth"], timezone.utc)
            return stamp.strftime(f"%a %b {stamp.day} %H:%M:%S %Y")

        marker = dict(pid=154, started=started(supervisor))
        for name in ("held-alias-ready.json", "held-alias-confirmed.json"):
            self.save(slot / name, marker)
        self.save(slot / "held-provider-supervisor.json",
                  dict(marker, reservation=self.reservation, group=153, lock=7))
        (slot / "supervisor.pid").write_text("153\n")
        (slot / "supervisor.pid").chmod(0o600)
        self.receipt = self.bound.with_suffix(".json.exit.json")
        self.running = dict(binding=self.binding, pid=156, supervisor_pid=155, state="running",
                            process_start=f"{os.getuid()} {started(self.host)}", last_renewed_at=NOW - 1)
        self.save(self.receipt, self.running)

        self.args = {153: [str(binary), "--origin", native.DEV[0], "--project", native.DEV[1],
                           "--identity-file", "/fixture/identity", "session", "run", "--no-prompt", "--",
                           sys.executable, "-B", str(root / "launch-held.py"), "6"],
                     154: [sys.executable, str(plugin / "scripts/agent-launch.py"), "--loop", str(slot / "loop"),
                           "--max-tickets", "1", "--expected-signer", OWNER, "--",
                           str(root / "held-bin/codex"), "-a", "never", "exec"],
                     156: [self.host["executable"], "-a", "never", "exec"]}
        self.context = dict(binding=str(self.bound), context=True, home=str(home))
        self.trace = root / "rollout.jsonl"
        (work / "fixture_test.py").write_text(
            "import unittest\n\nclass BuildTest(unittest.TestCase):\n"
            "    def test_build(self):\n        self.assertEqual(2 + 2, 4)\n"
        )
        command = ["python3", "-B", "-m", "unittest", "fixture_test"]
        output = subprocess.run(command, executable=sys.executable, cwd=work, check=True,
                                capture_output=True, text=True).stderr
        self.item = dict(type="CommandExecution", status="completed", exit_code=0, cwd=str(work),
                         command=command, aggregated_output=output)
        self.write_trace(self.item)

        self.pool = pool = object.__new__(native.Pool)
        pool.root = pool.state = root
        pool.config = {"builder_capacity": 5}
        pool.executable = self.host["executable"]
        pool.guardian = Mock()
        pool.guardian.selected.return_value = {"public_key": OWNER}
        pool.guardian.builder_numbers.return_value = range(1, 6)
        pool.guardian.runtime.return_value = (str(binary), {})
        pool.guardian.scoped_selector.return_value = ["--identity-file", "/fixture/identity"]
        pool.guardian.signed_command.side_effect = self.read
        pool.check_signer = Mock()
        pool.roles = lambda: ([], [])
        self.hosts = {str(self.bound): [self.host]}
        pool.hosts = lambda: self.hosts
        self.ordinary = {n: worker(n) for n in (1, 2, 4, 5)}
        self.ordinary[3] = dict(slot="slot-3", owner=OWNER, scope_verified=True, host_state="idle", ready=[])
        pool.observe_slot = lambda number, *_: (dict(self.ordinary[number]), [])
        for name, value in {
            "process_info": dict(side_effect=self.processes.get),
            "process_arguments": dict(side_effect=lambda pid: (self.args[pid], [])),
            "process_checkout": dict(return_value=work),
            "command_environment": dict(return_value=self.context),
            "open_transcript": dict(return_value=self.trace),
            "queue_readback": dict(return_value={"state": "unknown"}),
        }.items():
            stack.enter_context(patch.object(native, name, **value))
        stack.enter_context(patch.object(native, "ENROLLMENT_FILE", registry))
        # The fixture is created by the test user. Keep registry, Git path and
        # inode validation and substitute only the system owner/ACL boundary.
        stack.enter_context(patch.object(native, "operator_owned", return_value=True))
        stack.enter_context(patch.object(native.os, "getsid", return_value=153))
        stack.enter_context(patch.object(native.time, "time", return_value=NOW))
        run = native.run
        stack.enter_context(patch.object(
            native, "run", side_effect=lambda args, **kwargs: (
                marker["started"] if args == ["/bin/ps", "-o", "lstart=", "-p", "154"]
                else run(args, **kwargs)
            ),
        ))

    def read(self, identity, *args):
        if args == ("status", "current-build"):
            return dict(self.signed)
        if args == ("ready",):
            return []
        if args == ("comments", "current-build", "--after", "0"):
            return {"updates": [], "next_cursor": None}
        self.fail(f"unexpected signed fixture read: {args}")

    def write_trace(self, item):
        self.trace.write_text(json.dumps(dict(
            type="event_msg", timestamp=utc(NOW - 1),
            payload=dict(type="item_completed", item=item,
                         started_at_ms=(NOW - 2) * 1000, completed_at_ms=(NOW - 1) * 1000),
        )) + "\n")

    def sample(self):
        observed = self.pool.observe()
        self.assertEqual(observed["configured_slots"], SLOTS)
        self.assertEqual([row["slot"] for row in observed["slots"]], SLOTS)
        return assess(observed)

    def test_current_held_provider_build_fills_only_logical_slot_three(self):
        result = self.sample()
        self.assertEqual(result["productivity"], 5)
        evidence = next(row for row in result["evidence"] if row["slot"] == "slot-3")
        self.assertEqual((evidence["ticket"], evidence["host"]["pid"], evidence["operation"]),
                         ("current-build", 156, "test"))

    def test_hourly_installer_packages_policy_with_legacy_restore(self):
        with TemporaryDirectory() as directory:
            state = Path(directory)
            installer = ROOT / "deploy/hourly-build-check/install.py"
            command = [sys.executable, "-B", str(installer), str(state)]
            backup = Path(subprocess.check_output(command, text=True).strip())
            installed = state / "held_alias_policy.py"
            self.assertTrue(installed.is_file())
            self.assertEqual(installed.read_bytes(), Path(policy.__file__).read_bytes())
            with patch.object(native, "__file__", str(state / "native_pool.py")):
                self.assertEqual(self.sample()["productivity"], 5)
            manifest = backup / "manifest.json"
            previous = json.loads(manifest.read_text())
            previous.pop(installed.name)
            manifest.write_text(json.dumps(previous))
            subprocess.run([*command, "--restore", str(backup)], check=True, capture_output=True)
            self.assertFalse(installed.exists())

    def assert_alias_uncredited(self):
        result = self.sample()
        self.assertFalse(any(row["slot"] == "slot-3" for row in result["evidence"]))
        return result

    def test_completed_expired_and_replaced_claims_have_no_credit(self):
        original = self.signed
        for change in ({"status": "completed"}, {"status": "awaiting_review"}, {"expires_at": NOW - 1},
                       {"expires_at": NOW + 1}, {"claimant": "9" * 64}, {"generation": "9" * 64}):
            with self.subTest(change=change):
                self.signed = original | change
                self.assert_alias_uncredited()

    def test_current_signed_activity_cannot_belong_to_the_predecessor(self):
        signed = self.signed
        for field in ("ticket", "generation", "claim"):
            prior = self.reservation["original_claim" if field == "claim" else field]
            with self.subTest(field=field):
                binding = self.binding | {field: prior}
                self.save(self.bound, binding)
                self.save(self.receipt, self.running | {"binding": binding})
                self.save(self.registry, [self.enrollment | {"binding": binding}])
                self.save(self.physical / "held-provider-bound-probe.json", binding)
                self.save(self.physical / "held-provider-rollover.json", dict(binding=binding, wrapper=156))
                self.signed = signed | {"id": binding["ticket"], "generation": binding["generation"]}
                self.pool.guardian.signed_command.side_effect = lambda _, *args: (
                    self.signed if args == ("status", binding["ticket"]) else self.read(_, *args)
                )
                self.assert_alias_uncredited()

    def test_waiting_idle_and_synthetic_commands_have_no_credit(self):
        for command in (["echo", "Ran 1 test"], ["tix", "claim-next", "--wait"], ["cargo", "--version"]):
            with self.subTest(command=command):
                self.write_trace(self.item | {"command": command})
                self.assertEqual(self.assert_alias_uncredited()["slot_states"]["slot-3"], "no_recent_command")
        self.write_trace(self.item | {"cwd": str(self.logical)})
        self.assert_alias_uncredited()
        self.write_trace(self.item | {"aggregated_output": ""})
        self.assert_alias_uncredited()
        self.trace.write_text("")
        self.assert_alias_uncredited()
        self.write_trace(self.item)
        self.receipt.unlink()
        self.assert_alias_uncredited()

    def test_provider_linkage_and_checkout_enrollment_are_required(self):
        slot = self.physical
        for path, change in (
            (self.authorization, {"checkpoint": "a" * 40}),
            (self.logical / self.fence, {"operation": "a" * 64}),
            (slot / self.fence, {"held_launch_sha256": "a" * 64}),
            (slot / "detached-reassignment-launch.json", {"signer": "a" * 64}),
            (slot / "held-provider-supervisor.json", {"started": "stale"}),
            (slot / "held-alias-confirmed.json", {"pid": 999}),
            (slot / "held-provider-bound-probe.json", {"claim": "a" * 64}),
            (slot / "held-provider-rollover.json", {"wrapper": 999}),
            (self.receipt, {"process_start": "stale"}),
        ):
            with self.subTest(path=path.name, change=change):
                original = json.loads(path.read_text())
                self.save(path, original | change)
                self.assert_alias_uncredited()
                self.save(path, original)
        self.save(self.registry, [self.enrollment | {"git_inode": self.enrollment["git_inode"] + 1}])
        self.assert_alias_uncredited()
        self.save(self.registry, [self.enrollment | {"slot": "slot-6"}])
        self.assert_alias_uncredited()

    def test_rejects_duplicate_logical_worker_or_claim(self):
        idle = self.ordinary[3]
        self.ordinary[3] = worker(3)
        self.assert_alias_uncredited()
        self.ordinary[3] = idle
        self.hosts[str(self.logical / "loop/claim-other/binding.json")] = [worker(3)["host"]]
        self.assert_alias_uncredited()
        self.hosts.pop(str(self.logical / "loop/claim-other/binding.json"))
        (self.logical / "supervisor.pid").write_text("139\n")
        self.hosts[""] = [{"pid": 149, "group": 139}]
        self.assert_alias_uncredited()
        del self.hosts[""]
        self.hosts[str(self.bound)].append(dict(self.host, pid=999))
        self.assert_alias_uncredited()
        self.hosts[str(self.bound)].pop()
        self.ordinary[2].update(binding=self.binding, signed=self.signed, owner=OWNER)
        self.assertEqual(self.assert_alias_uncredited()["slot_states"]["slot-3"], "duplicate_claim")

    def test_process_must_be_the_confirmed_exec_in_the_held_session(self):
        original = self.args[156]
        self.args[156] = [original[0], "app-server", "--listen", "stdio://"]
        self.assert_alias_uncredited()
        self.args[156] = original
        with patch.object(native.os, "getsid", side_effect=lambda pid: 999 if pid == 156 else 153):
            self.assert_alias_uncredited()
        with patch.object(native, "process_checkout", return_value=self.logical):
            self.assert_alias_uncredited()

    def test_supervisor_reexec_into_another_launcher_has_no_credit(self):
        self.args[154][1] = "/fixture/other-agent-launch.py"
        self.assert_alias_uncredited()

    def test_resamples_authorization_and_process_after_reading_activity(self):
        cases = {
            "signed claim completed": lambda: self.signed.update(status="completed"),
            "provider source changed": lambda: (self.pool.root / "held-bin/codex").write_text("drift"),
            "host was replaced": lambda: self.processes.update({156: dict(self.host, birth=NOW - 1)}),
        }
        for kind, mutate in cases.items():
            with self.subTest(kind=kind):
                def drift(*_):
                    mutate()
                    return {"command_at": NOW - 1, "operation": "test"}

                path = self.pool.root / "held-bin/codex"
                original = path.read_text()
                with patch.object(self.pool, "activity", side_effect=drift):
                    self.assert_alias_uncredited()
                self.signed["status"] = "claimed"
                self.processes[156] = self.host
                path.write_text(original)


if __name__ == "__main__":
    unittest.main()
