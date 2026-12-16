"""Qualify cutover against source-only copies of the installed native launchers."""
from contextlib import closing
import importlib.util
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

REPO = Path(__file__).resolve().parents[1]
OPERATOR = REPO / "deploy/native-pool/install-plugin-cutover.py"
PUBLISHED_0137 = "5fc8d3200718d8938e942b946839820b61c4b617"
PUBLISHED_0138 = "1196526e705e0b33478c5815a09cd543889f4c00"
# PR 400 introduced the capability probe and execution brief together.
BRIEF_VERSION = (0, 23, 0)
REVISION = os.getenv("NATIVE_POOL_REVIEWED_PLUGIN", PUBLISHED_0138)
LEGACY_REVISION = "3e9041e2c0cb5aacbc15941ac00ba99dced5a0af"
SOURCES = (
    "launch.py", "recover-slot.py", "plugin_runtime.py", "guardian.py", "bin/codex",
    "builder_roster.py", "detached_release.py", "expired_reassignment.py", "recovery-common.py",
)
BROKER = '''#!{python}
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if "run" in args and "session" in args:
    if "--identity-file" in args:
        key = json.loads(Path(args[args.index("--identity-file")+1]).read_text())["public_key"]
    else:
        key = args[args.index("--profile")+1]
    env = {{**os.environ, "TIXOLOGY_FIXTURE_OWNER":key, "TIXOLOGY_SESSION_SOCKET":"/tmp/synthetic-socket",
            "TIXOLOGY_SESSION_CAPABILITY":"synthetic", "TIXOLOGY_TURN_BINARY":sys.argv[0],
            "TIXOLOGY_PROJECT":"tixology"}}
    if "--identity-file" in args:
        env["TIXOLOGY_IDENTITY_FILE"] = args[args.index("--identity-file")+1]
    else:
        env["TIXOLOGY_PROFILE"] = key
    command = args[args.index("--")+1:]
    os.execvpe(command[0], command, env)
if args == ["pubkey"]:
    print(os.environ["TIXOLOGY_FIXTURE_OWNER"])
elif args[:2] == ["request", "GET"]:
    print("HTTP 404", file=sys.stderr)
    sys.exit(1)
elif args[:1] == ["read"]:
    print(json.dumps(dict(id=args[1], path="/task/fixture/")))
elif args[:1] == ["status"]:
    print(Path(os.environ["FIXTURE_STATUS"]).read_text())
elif args == ["claim-next", "--capabilities"]:
    with Path(os.environ["FIXTURE_PROBES"]).open("a") as output:
        output.write(json.dumps([os.environ["TIXOLOGY_FIXTURE_OWNER"], os.environ.get("XDG_STATE_HOME")])+"\\n")
    print('{{"protocols":["bound-claim-next-v1","execution-brief-v1"]}}')
elif args[:1] == ["claim-next"]:
    with Path(os.environ["FIXTURE_TRACE"]).open("a") as output:
        output.write(json.dumps([args, os.environ["TIXOLOGY_FIXTURE_OWNER"], os.environ.get("XDG_STATE_HOME")])+"\\n")
    if "--wait" in args:
        sys.exit(23)
    destination = Path(args[args.index("--turn-binding")+1])
    destination.write_bytes(Path(os.environ["FIXTURE_BINDING"]).read_bytes())
    print('{{"resumed":true}}')
'''
HOST = '''#!{python}
import json, os, subprocess, sys
from pathlib import Path
home = Path(os.environ["CODEX_HOME"])
if sys.argv[1:4] == ["-a", "never", "exec"]:
    print(json.dumps(dict(home=str(home), hook=os.environ.get("TIXOLOGY_TURN_HOOK"),
                          prompt=sys.argv[-1])))
    sys.exit(0)
assert sys.argv[1] == "app-server"
[alias] = [arg.split("@", 1)[1].split(".enabled=", 1)[0] for arg in sys.argv
           if arg.startswith("plugins.agent-turn@tixology-cutover-")]
[package] = (home/"plugins/cache"/alias/"agent-turn").iterdir()
metadata = json.loads((package/"native-pool-hook-trust.json").read_text())
manifest = package/"hooks/hooks.json"
events = json.loads(manifest.read_text())["hooks"]
for line in sys.stdin:
    query = json.loads(line)
    if "id" not in query:
        continue
    params = query.get("params", {{}})
    method = query["method"]
    result = {{}}
    if method == "command/exec":
        result["exitCode"] = subprocess.run(params["command"], stdout=subprocess.DEVNULL).returncode
    if method == "hooks/list":
        hooks = [dict(enabled=True, trustStatus="trusted", sourcePath=str(manifest), source="plugin",
                      pluginId="agent-turn@"+alias, eventName=event, key=key, currentHash=metadata[key])
                 for event, groups in events.items() for group_index, group in enumerate(groups)
                 for index, _ in enumerate(group["hooks"])
                 for key in [next(key for key in metadata if key.split(":")[2].replace("_","")==event.lower()
                                  and key.endswith(f":{{group_index}}:{{index}}"))]]
        result["data"] = [dict(cwd=params["cwds"][0], hooks=hooks, errors=[])]
    print(json.dumps(dict(id=query["id"], result=result)), flush=True)
'''


NATIVE_HOOK_PROBE = """
import sys
from pathlib import Path
import subprocess

sys.path.insert(0, sys.argv[1])
from codex_preflight import exchange, verify_worker_hooks

with subprocess.Popen([sys.argv[2], "app-server", *sys.argv[3:]], text=True,
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL) as host:
    try:
        exchange(host, "initialize", {"clientInfo": {"name": "fixture", "version": "1"}}, 0)
        exchange(host, "initialized")
        verify_worker_hooks(host, Path.cwd())
    finally:
        host.kill()
"""


def write_json(path, data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)


class CutoverTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = os.getenv("NATIVE_POOL_CUTOVER_SOURCE")
        if not source:
            raise unittest.SkipTest("set NATIVE_POOL_CUTOVER_SOURCE to the installed operator source directory")
        cls.source = Path(source)
        cls.codex = shutil.which("codex")
        spec = importlib.util.spec_from_file_location("operator_cutover", OPERATOR)
        cls.operator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.operator)
        for revision in {REVISION, LEGACY_REVISION, PUBLISHED_0137, PUBLISHED_0138}:
            probe = subprocess.run(["git", "cat-file", "-e", f"{revision}:integrations/agent-turn/plugin.json"],
                                   cwd=REPO, capture_output=True)
            if probe.returncode:
                raise RuntimeError(f"Fetch the exact plugin source {revision} before qualification")
        manifest = subprocess.check_output(
            ["git", "show", f"{REVISION}:integrations/agent-turn/plugin.json"], cwd=REPO,
        )
        cls.expects_brief = tuple(map(int, json.loads(manifest)["version"].split("."))) >= BRIEF_VERSION
        cls.hook_trust = cls.operator.inspect_hooks(REVISION, cls.codex)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.pool = self.root / "pool"
        self.pool.mkdir()
        for name in SOURCES:
            target = self.pool / name
            target.parent.mkdir(exist_ok=True)
            shutil.copy2(self.source / name, target)
        for name in ("detached_reassignment.py", "provider_capacity.py"):
            source = self.source / name
            if source.is_file():
                shutil.copy2(source, self.pool / name)
        self.home = self.root / "home"
        self.binary = self.home / ".local/bin/tix"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_text(BROKER.format(python=sys.executable))
        self.binary.chmod(0o700)
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("TIXOLOGY_", "XDG_", "GIT_", "CODEX_", "OPENAI_"))}
        self.trace = self.root / "trace"
        self.probes = self.root / "probes"
        self.env.update(HOME=str(self.home), FIXTURE_TRACE=str(self.trace), FIXTURE_PROBES=str(self.probes),
                        PYTHONDONTWRITEBYTECODE="1")
        self.trust = self.root / "hook-trust.json"
        write_json(self.trust, self.hook_trust)
        codex = self.pool / "codex-home"
        codex.mkdir()
        (codex / "auth.json").write_text("synthetic authentication")
        (codex / "config.toml").write_text("# synthetic configuration")
        stage = self.pool / "plugin-89" / "codex-home"
        stage.parent.mkdir()
        shutil.copytree(codex, stage)
        package = stage / "plugins/cache/tixology/agent-turn/0.12.0"
        package.mkdir(parents=True)
        (package / "scripts").mkdir()
        (package / "scripts/agent-launch.py").write_text("print('legacy package')\n")
        write_json(stage.parent / "plugin-evidence.json",
                   dict(source="legacy", installed_path=str(package), checksums={}))
        # The installed detached launcher uses this compatible binary path with the same broker.
        detached_binary = self.pool / "recovery-89/tix"
        detached_binary.parent.mkdir()
        detached_binary.symlink_to(self.binary)

    def call(self, command, *, env=None, cwd=None, success=True):
        result = subprocess.run(command, env=env or self.env, cwd=cwd, capture_output=True,
                                text=True, timeout=25, start_new_session=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def operate(self, *args, success=True):
        return self.call([sys.executable, OPERATOR, self.pool, *map(str, args)], success=success)

    def create_slot(self, number, *, detached):
        path = self.pool / f"slot-{number}"
        (path / "work").mkdir(parents=True)
        (path / "loop").mkdir(mode=0o700)
        key = f"{number:064x}"
        identity_name = "identity-five.json" if number > 3 else ("identity-d.json" if number == 1 else "identity-c.json")
        write_json(path / identity_name, dict(public_key=key, profile=key))
        if number > 3:
            write_json(path / "guardian-identity-selection.json", dict(identity=identity_name))
        write_json(path / "provision.json",
                   dict(operation=f"issued-{number}", identity=dict(public_key=key),
                        result=dict(grants=[dict(recipient=key)])))
        if detached:
            archive = path / "private-checkpoints"
            archive.mkdir(mode=0o700)
            write_json(path / "plugin-runtime.json", dict(version="0.12.0", source="legacy"))
            write_json(path / "detached-review-runtime.json",
                       dict(reviewed_deployed_source="legacy", checkpoint_archive=str(archive)))
        return path, key, path / identity_name

    def worker_env(self, key, identity=None, state=None):
        data = dict(self.env, TIXOLOGY_FIXTURE_OWNER=key, TIXOLOGY_SESSION_SOCKET=str(self.root / "socket"),
                    TIXOLOGY_SESSION_CAPABILITY="synthetic", TIXOLOGY_TURN_BINARY=str(self.binary))
        if identity:
            data["TIXOLOGY_IDENTITY_FILE"] = str(identity)
        else:
            data["TIXOLOGY_PROFILE"] = key
        if state is not None:
            data["XDG_STATE_HOME"] = str(state)
        return data

    def include_host_fixture(self, *, native_preflight=False):
        host = self.root / "codex-fixture"
        source = HOST.format(python=sys.executable)
        if native_preflight:
            source = source.replace('assert sys.argv[1] == "app-server"',
                                    f'os.execv({self.codex!r}, [{self.codex!r}, *sys.argv[1:]])')
        host.write_text(source)
        host.chmod(0o700)
        # Use the real wrapper with a disposable host and linked Git directory.
        wrapper = self.pool / "bin/codex"
        shared = self.root / "git"
        (shared / "worktrees").mkdir(parents=True)
        fake_git = self.root / "git-command/bin/git"
        fake_git.parent.mkdir(parents=True)
        git = shlex.quote(shutil.which("git"))
        git_dir = shlex.quote(str(shared / "worktrees/fixture"))
        fake_git.write_text(
            f'#!/bin/sh\nif [ "$*" = "rev-parse --absolute-git-dir" ]; then\n'
            f"  printf '%s\\n' {git_dir}\nelse\n  exec {git} \"$@\"\nfi\n"
        )
        fake_git.chmod(0o700)
        self.env["PATH"] = f"{fake_git.parent}:{self.env['PATH']}"
        source = wrapper.read_text()
        self.assertIn("/opt/homebrew/bin/codex", source)
        self.assertIn("/Users/newuser/repos/tixology/.git/objects", source)
        wrapper.write_text(source.replace("/opt/homebrew/bin/codex", str(host)).replace(
            "/Users/newuser/repos/tixology/.git/objects", str(shared / "objects")))
        (self.pool / "rollover.py").write_text("")

    def launch(self, path, env, *options, success=False):
        return self.call([sys.executable, self.pool / "launch.py", path.name.removeprefix("slot-"), *options],
                         env=env, cwd=path / "work", success=success)

    def assert_wait_claim(self, row, slot, owner, state=None):
        args, signer, xdg_state = row
        self.assertEqual((signer, xdg_state), (owner, state))
        self.assertEqual(args[:5], ["claim-next", "--wait", "--lease-seconds", "900", "--turn-binding"])
        binding = Path(args[5])
        self.assertEqual(binding.parent.parent, slot / "loop")
        self.assertTrue(binding.parent.name.startswith("claim-"))
        self.assertEqual(binding.name, "binding.json")
        self.assertEqual(args[6:], ["--execution-brief"] if self.expects_brief else [])

    def assert_capability_probes(self, *workers):
        actual = list(map(json.loads, self.probes.read_text().splitlines())) if self.probes.exists() else []
        self.assertEqual(actual, [list(worker) for worker in workers] if self.expects_brief else [])

    def protected(self, slot):
        files = ("plugin-runtime.json", "guardian-identity-selection.json", "provision.json",
                 "guardian-runtime.json", "detached-review-runtime.json", "identity-c.json",
                 "identity-d.json", "identity-five.json", "private-checkpoints/canary")
        paths = [slot / name for name in files]
        paths += [home / name for home in (self.pool / "codex-home", self.pool / "plugin-89/codex-home")
                  for name in ("auth.json", "config.toml", "fixture.config.toml")]
        return {path: (path.lstat().st_ino, path.read_bytes()) if path.exists() else None for path in paths}

    def test_original_home_preserves_absent_authentication(self):
        slot, _, _ = self.create_slot(1, detached=True)
        home = self.pool / "plugin-89/codex-home"
        (home / "auth.json").unlink()
        (home / "config.toml").write_text('cli_auth_credentials_store = "keyring"\n')
        before = self.protected(slot)
        files = set(home.rglob("*"))
        self.operate("install-operator")
        self.operate("activate", 1, REVISION, "provision.json", self.trust)
        alias_link = home / "plugins/cache" / self.operator.alias(REVISION)
        self.assertEqual(set(home.rglob("*")) - files, {alias_link})
        self.assertTrue(alias_link.is_symlink())
        self.assertEqual(alias_link.resolve().parent.parent, self.pool / "plugin-cutover-releases")
        self.operate("restore", 1)
        self.assertEqual(self.protected(slot), before)
        self.assertFalse(os.path.lexists(home / "auth.json"))

    def test_ordinary_launcher_regression_and_three_slot_named_profile(self):
        path, key, identity = self.create_slot(1, detached=False)
        original = self.pool / "codex-home/plugins/cache/tixology/agent-turn/0.8.2"
        script = original / "scripts/agent-launch.py"
        # Keep the ordinary launcher and substitute only the installer's package input.
        script.parent.mkdir(parents=True)
        archive = subprocess.check_output(["git", "archive", REVISION, "integrations/agent-turn"], cwd=REPO)
        subprocess.run(["tar", "-xf", "-", "--strip-components=2", "-C", original], input=archive, check=True)
        result = self.launch(path, self.worker_env(key, identity))
        self.assertIn("requires --expected-signer", result.stderr)
        self.assertFalse(self.trace.exists())
        script.write_text("print('legacy package')\n")
        self.operate("install-operator")
        before = self.protected(path)
        self.operate("activate", 1, REVISION, "provision.json", self.trust)
        self.include_host_fixture()
        self.launch(path, self.worker_env(key))
        [row] = map(json.loads, self.trace.read_text().splitlines())
        self.assert_wait_claim(row, path, key)
        self.assert_capability_probes((key, None))
        self.operate("restore", 1)
        self.operate("restore", 1)
        self.assertEqual(self.protected(path), before)
        restored = self.launch(path, self.worker_env(key), success=True)
        self.assertIn("legacy package", restored.stdout)

    def test_published_release_upgrade_and_operator_restore(self):
        slot, owner, _ = self.create_slot(4, detached=True)
        write_json(self.pool / "builder-roster.json", dict(builder_capacity=5))
        before = self.protected(slot)
        self.operate("install-operator")
        marker = slot / self.operator.MARKER
        for revision, version in ((PUBLISHED_0137, "0.13.7"), (PUBLISHED_0138, "0.13.8")):
            write_json(self.trust, self.operator.inspect_hooks(revision, self.codex))
            args = ("activate", 4, revision, "provision.json", self.trust)
            if marker.exists():
                prior = marker.read_bytes()
                self.operate(*args, success=False)
                self.assertEqual(marker.read_bytes(), prior)
                self.operate("restore", 4)
            self.operate(*args)
            selected = json.loads(marker.read_text())
            self.assertEqual((selected["revision"], selected["version"], selected["owner"]),
                             (revision, version, owner))
            from plugin_cutover import hook_config
            flags = [arg for line in hook_config(slot) for arg in ("-c", line)]
            hooks = self.operator.hook_listing(self.codex, Path(selected["original_home"]), flags)
            self.assertEqual(len(hooks), 6)
            self.assertTrue(all(hook["enabled"] and hook["trustStatus"] == "trusted" and
                                hook["pluginId"] == "agent-turn@" + self.operator.alias(revision)
                                for hook in hooks))
            self.assertEqual(self.protected(slot), before)
        self.operate("restore", 4)
        self.operate("restore-operator")
        self.assertEqual(self.protected(slot), before)

    def test_install_and_retry_preserve_runtime_modes(self):
        expected = {}
        for index, name in enumerate(self.operator.SCRIPTS):
            path = self.pool / name
            mode = 0o700 if index % 2 else 0o600
            path.chmod(mode)
            expected[name] = mode
        for _ in range(2):
            subprocess.run([sys.executable, OPERATOR, self.pool, "install-operator"],
                           env=self.env, umask=0o022, check=True)
            for name, mode in expected.items():
                self.assertEqual((self.pool / name).stat().st_mode & 0o777, mode, name)
            state = self.pool / self.operator.STATE
            self.assertEqual((self.pool / "plugin_cutover.py").stat().st_mode & 0o777, 0o600)
            for directory in (state, state / "before", state / "after", state / "before/bin", state / "after/bin"):
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual((state / "patch.sha256").stat().st_mode & 0o777, 0o600)

    def test_operator_restore_preserves_foreign_changes_and_recovers_interruption(self):
        sources = {name: (self.pool / name).read_bytes() for name in self.operator.SCRIPTS}
        self.operate("install-operator")
        path = self.pool / "launch.py"
        patched = path.read_bytes()
        path.write_bytes(patched + b"# later change\n")
        self.operate("restore-operator", success=False)
        self.assertEqual(path.read_bytes(), patched + b"# later change\n")
        path.write_bytes(patched)
        slot, _, _ = self.create_slot(1, detached=True)
        self.operate("activate", 1, REVISION, "provision.json", self.trust)
        self.operate("restore-operator", success=False)
        self.operate("restore", 1)
        path.write_bytes(sources["launch.py"])
        for _ in range(2):
            self.operate("restore-operator")
            self.assertEqual(sources, {n: (self.pool / n).read_bytes() for n in sources})
            self.assertFalse((self.pool / "plugin_cutover.py").exists())
        self.operate("install-operator")
        self.assertEqual(path.read_bytes(), patched)

    def test_claimed_provider_launch_or_denial_preserves_original_runtime(self):
        slot, key, _ = self.create_slot(1, detached=True)
        status = self.root / "status"
        self.env["FIXTURE_STATUS"] = str(status)
        generation = "b" * 64
        status_row = dict(id="fixture", status="claimed", claimant=key, generation=generation)
        write_json(status, status_row)
        original = (self.pool / "launch.py").read_bytes()
        for name, field in (("provider-capacity-launch.json", "signer"), ("provider-capacity.json", "owner")):
            record = slot / name
            write_json(record, dict(ticket="fixture", generation=generation, **{field:key}))
            self.operate("install-operator", success=False)
            self.assertEqual((self.pool / "launch.py").read_bytes(), original)
            self.assertFalse((self.pool / self.operator.STATE).exists())
            record.unlink()
        write_json(record, dict(ticket="fixture", generation=generation, owner=key))
        write_json(status, dict(status_row, status="completed"))
        self.operate("install-operator")

    def test_five_slots_repeat_interruption_and_wrong_live_broker(self):
        write_json(self.pool / "builder-roster.json", dict(builder_capacity=5))
        slots = [self.create_slot(number, detached=number != 1) for number in range(1, 6)]
        self.operate("install-operator")
        # Simulate a stopped publication after writing some operator sources.
        shutil.copy2(self.source / "guardian.py", self.pool / "guardian.py")
        self.operate("install-operator")
        selected, _, _ = slots[-1]
        _, other_key, _ = slots[-2]
        selection = selected / "guardian-identity-selection.json"
        write_json(selected / "identity-copied.json", dict(public_key=other_key, profile=other_key))
        write_json(selection, dict(identity="identity-copied.json"))
        self.operate("activate", 5, REVISION, "provision.json", self.trust, success=False)
        self.assertFalse((selected / "plugin-cutover.json").exists())
        write_json(selection, dict(identity="identity-five.json"))
        before = {slot: self.protected(slot) for slot, _, _ in slots}
        for number, (slot, _, _) in enumerate(slots, 1):
            self.operate("activate", number, REVISION, "provision.json", self.trust)
            if number == 3:
                # The verified package survives a crash before marker publication.
                (slot / "plugin-cutover.json").unlink()
            self.operate("activate", number, REVISION, "provision.json", self.trust)
        self.include_host_fixture()
        slot, key, identity = slots[-1]
        other_slot, other_key, other_identity = slots[-2]
        result = self.launch(slot, self.worker_env(other_key, other_identity))
        self.assertIn("differs from the original enrollment receipt", result.stderr)
        receipt = slot / "provision.json"
        held_receipt = receipt.with_suffix(".held")
        receipt.rename(held_receipt)
        self.launch(slot, self.worker_env(key, identity))
        self.assertFalse(self.trace.exists())
        held_receipt.rename(receipt)
        self.launch(slot, self.worker_env(key, identity, state=self.root / "xdg"))
        self.launch(other_slot, self.worker_env(other_key, other_identity))
        scoped, ordinary = map(json.loads, self.trace.read_text().splitlines())
        self.assert_wait_claim(scoped, slot, key, str(self.root / "xdg"))
        self.assert_wait_claim(ordinary, other_slot, other_key)
        self.assert_capability_probes((key, str(self.root / "xdg")), (other_key, None))
        for number, (slot, _, _) in enumerate(slots, 1):
            self.operate("restore", number)
            self.assertEqual(self.protected(slot), before[slot])

    def test_returned_ticket_checks_current_claim_separately(self):
        slot, owner, identity = self.create_slot(1, detached=True)
        prior = dict(ticket="returned", signer=owner, generation="a" * 64, claim="b" * 64)
        current = dict(prior, generation="c" * 64, claim="d" * 64)
        binding = slot / "loop" / "claim-prior" / "binding.json"
        binding.parent.mkdir()
        write_json(binding, prior)
        write_json(slot / "active.json", current)
        guardian = Mock()
        guardian.common.unsettled.return_value = False
        guardian.common.binding_snapshot.return_value = prior
        guardian.armed.return_value = None
        guardian.idle_predecessor_settled.side_effect = lambda slot, identity, record: record == prior
        with self.assertRaisesRegex(ValueError, "signed clean handoff"):
            self.operator.verify_clean_handoff(slot, guardian, identity)
        self.assertEqual([call.args[-1] for call in guardian.idle_predecessor_settled.call_args_list],
                         [prior, current])

    def test_cutover_requires_settled_binding(self):
        slot, key, _ = self.create_slot(1, detached=True)
        self.operate("install-operator")
        binding = slot / "loop/claim-fixture/binding.json"
        binding.parent.mkdir()
        write_json(binding, dict(ticket="fixture", claim="a" * 64, generation="b" * 64,
                                 signer=key, project="tixology", origin="https://tix.dev.epiphytic.org"))
        status = self.root / "status"
        self.env["FIXTURE_STATUS"] = str(status)
        write_json(status, dict(id="fixture", status="claimed", claimant=key,
                                generation="b" * 64, expires_at=int(time.time()) + 900))
        command = ("activate", 1, REVISION, "provision.json", self.trust)
        refused = self.operate(*command, success=False)
        self.assertIn("verify a signed clean handoff", refused.stderr)
        self.assertFalse((slot / "plugin-cutover.json").exists())
        write_json(status, dict(id="fixture", status="completed"))
        with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db, db:
            db.executescript("""
                create table updates (state text, delivery text);
                create table completion_request (payload text);
                insert into updates values ('completed', 'pending');
            """)
        self.assertIn("settle the worker's retained binding",
                      self.operate(*command, success=False).stderr)
        with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as db, db:
            db.execute("update updates set delivery='accepted'")
        self.operate(*command)
        write_json(status, dict(id="fixture", status="claimed"))
        self.operate("restore", 1, success=False)
        self.assertTrue((slot / "plugin-cutover.json").exists())
        write_json(status, dict(id="fixture", status="completed"))
        self.operate("restore", 1)

    def test_shared_home_real_codex_and_fresh_claim_wrapper(self):
        codex, operator = self.codex, self.operator
        slots = [self.create_slot(number, detached=True) for number in (1, 2)]
        original = self.pool / "plugin-89/codex-home"
        original_package = original / operator.PACKAGE / "0.12.0"
        shutil.rmtree(original_package)
        operator.archive_plugin(LEGACY_REVISION, original_package)
        (original / "config.toml").write_text(
            'cli_auth_credentials_store = "file"\n[plugins."agent-turn@tixology"]\nenabled = true\n')
        old_hooks = operator.hook_listing(codex, original)
        self.operate("install-operator")
        before = [self.protected(slot) for slot, _, _ in slots]
        missing = dict(self.hook_trust)
        missing.pop(next(iter(missing)))
        extra = dict(self.hook_trust)
        extra["agent-turn@tixology:hooks/hooks.json:stop:0:999"] = next(iter(extra.values()))
        for invalid in (missing, extra):
            write_json(self.trust, invalid)
            denied = self.operate("activate", 1, REVISION, "provision.json", self.trust, success=False)
            self.assertIn("trust entries differ from the reviewed hook manifest", denied.stderr)
            self.assertFalse((slots[0][0] / operator.MARKER).exists())
        write_json(self.trust, self.hook_trust)
        self.operate("activate", 1, REVISION, "provision.json", self.trust)
        import plugin_cutover
        options = plugin_cutover.hook_config(slots[0][0])
        flags = [arg for option in options for arg in ("-c", option)]
        with ThreadPoolExecutor(max_workers=2) as workers:
            legacy = workers.submit(operator.hook_listing, codex, original)
            upgraded = workers.submit(operator.hook_listing, codex, original, flags)
            new_hooks = upgraded.result()
            self.assertEqual(legacy.result(), old_hooks)
        expected = self.hook_trust
        alias = operator.alias(REVISION)
        actual = {hook["key"].replace(f"agent-turn@{alias}:", "agent-turn@tixology:", 1):
                  hook["currentHash"].split("/")[0] for hook in new_hooks}
        self.assertEqual(len(new_hooks), len(expected))
        self.assertEqual(actual, expected)
        marker_contents = json.loads((slots[0][0] / "plugin-cutover.json").read_text())
        release, _, installed = operator.release_paths(slots[0][0], original, REVISION, marker_contents["version"])
        adapter = [sys.executable, "-c", NATIVE_HOOK_PROBE, installed / "scripts", codex]
        probe_env = dict(self.env, CODEX_HOME=str(original))
        self.call([*adapter, *flags], env=probe_env, cwd=slots[0][0] / "work")
        rejected = self.call(adapter, env=probe_env, cwd=slots[0][0] / "work", success=False)
        self.assertIn("worker hooks are unavailable", rejected.stderr)
        for hook in new_hooks:
            self.assertEqual(hook["pluginId"], f"agent-turn@{release.name}")
            self.assertEqual(Path(hook["sourcePath"]).resolve(), installed / "hooks/hooks.json")
            self.assertEqual(hook["trustStatus"], "trusted")
            self.assertTrue(hook["enabled"])
        self.operate("activate", 2, REVISION, "provision.json", self.trust)
        native_preflight = os.getenv("NATIVE_POOL_CUTOVER_NATIVE_EXECUTOR") == "1"
        self.include_host_fixture(native_preflight=native_preflight)
        slot, key, identity = slots[0]
        verified = self.launch(slot, self.worker_env(key, identity), "--preflight-only", success=True)
        self.assertIn("signed readiness verified", verified.stdout)
        marker = slot / "plugin-cutover.json"
        selected = json.loads(marker.read_text())
        altered = json.loads(marker.read_text())
        first = next(iter(altered["hook_trust"]))
        altered["hook_trust"][first] = "sha256:" + "0" * 64
        write_json(marker, altered)
        untrusted_options = plugin_cutover.hook_config(slot)
        untrusted_flags = [arg for option in untrusted_options for arg in ("-c", option)]
        self.assertEqual(sum(hook["trustStatus"] == "trusted"
                             for hook in operator.hook_listing(codex, original, untrusted_flags)),
                         len(expected) - 1)
        rejected = self.call([*adapter, *untrusted_flags], env=probe_env, cwd=slot / "work", success=False)
        self.assertIn("worker hooks are unavailable", rejected.stderr)
        if native_preflight:
            refused = self.launch(slot, self.worker_env(key, identity), "--preflight-only")
            self.assertIn("worker hooks are unavailable", refused.stderr)
        write_json(marker, selected)
        stale_cache = installed / "scripts/__pycache__"
        stale_cache.mkdir()
        (stale_cache / "codex_preflight.pyc").write_bytes(b"unreviewed bytecode")
        refused = self.launch(slot, self.worker_env(key, identity), "--preflight-only")
        self.assertIn("installed cutover package differs", refused.stderr)
        shutil.rmtree(stale_cache)
        _, alias_link, _ = operator.release_paths(slot, original, REVISION, installed.name)
        alias_link.unlink()
        alias_link.symlink_to(original_package.parent.parent, target_is_directory=True)
        refused = self.launch(slot, self.worker_env(key, identity), "--preflight-only")
        self.assertIn("installed cutover package differs", refused.stderr)
        # Restore must also work if a staged package or alias has gone away.
        self.operate("restore", 1)
        alias_link.unlink()
        self.operate("activate", 1, REVISION, "provision.json", self.trust)
        self.assertFalse(self.trace.exists())
        for slot, key, identity in slots:
            binding = slot / "loop/claim-fresh/binding.json"
            binding.parent.mkdir()
            write_json(binding, dict(ticket="fixture", claim="a" * 64, generation="b" * 64,
                                     signer=key, project="tixology", origin="https://tix.dev.epiphytic.org"))
            env = self.worker_env(key, identity)
            env.update(TIXOLOGY_TURN_BINDING=str(binding), TIXOLOGY_PROJECT="tixology")
            command = [self.pool / "bin/codex", "-a", "never", "exec", "initial prompt"]
            result = self.call(command, env=env, cwd=slot / "work")
            launch = json.loads(result.stdout)
            self.assertEqual(Path(launch["home"]), original)
            self.assertEqual(Path(launch["hook"]), installed / "scripts/turn-update.py")
            self.assertIn("Your assigned tix is fixture.", launch["prompt"])
        write_json(self.root / "settled", dict(id="fixture", status="completed"))
        self.env["FIXTURE_STATUS"] = str(self.root / "settled")
        self.operate("restore", 1)
        self.assertEqual(operator.hook_listing(codex, original), old_hooks)
        self.assertTrue((slots[1][0] / "plugin-cutover.json").is_file())
        self.assertEqual([self.protected(slot) for slot, _, _ in slots], before)

    def test_guardian_starts_pointer_worker_and_legacy_worker(self):
        write_json(self.pool / "builder-roster.json", dict(builder_capacity=5))
        legacy, _, _ = self.create_slot(1, detached=True)
        _, owner, _ = self.create_slot(4, detached=True)
        self.operate("install-operator")
        self.operate("activate", 4, REVISION, "provision.json", self.trust)
        self.include_host_fixture()
        fixture = """
import os, time, guardian
from pathlib import Path
guardian.keeper_alive = lambda slot: True
guardian.tick(4, int(time.time()))
slot = guardian.root / "slot-1"
pid = guardian.start_idle(slot, 1, guardian.selected(slot, 1))
os.waitpid(pid, 0)
"""
        self.call([sys.executable, "-c", fixture], cwd=self.pool)
        for _ in range(80):
            if self.trace.exists() and "legacy package" in (legacy / "events.jsonl").read_text():
                break
            time.sleep(0.05)
        self.assertIn("legacy package", (legacy / "events.jsonl").read_text())
        [row] = map(json.loads, self.trace.read_text().splitlines())
        self.assert_wait_claim(row, self.pool / "slot-4", owner)
        self.assert_capability_probes((owner, None))

    def test_same_generation_recovery_and_rejected_enrollment(self):
        path, key, identity = self.create_slot(1, detached=True)
        self.operate("install-operator")
        self.operate("activate", 1, REVISION, "provision.json", self.trust)
        self.include_host_fixture()
        prior = path / "loop/claim-original/binding.json"
        prior.parent.mkdir(mode=0o700)
        binding = dict(ticket="fixture", claim="a" * 64, generation="b" * 64, signer=key,
                       project="tixology", origin="https://tix.dev.epiphytic.org")
        write_json(prior, binding)
        write_json(path / "guardian-recovery.json", dict(binding=str(prior), owner=key, attempt=1, path="/task/fixture/", **binding))
        status = self.root / "status"
        write_json(status, dict(id="fixture", path="/task/fixture/", status="claimed", claimant=key,
                                generation=binding["generation"], expires_at=int(time.time()) + 900))
        command = [sys.executable, self.pool / "recover-slot.py", "1", "restart"]
        env = self.worker_env(key, identity)
        env.update(FIXTURE_STATUS=str(status), FIXTURE_BINDING=str(prior))
        self.call(command, env=dict(env, TIXOLOGY_FIXTURE_OWNER="f" * 64), cwd=path / "work", success=False)
        self.assertFalse(self.trace.exists())
        if "status_scope_matches" in (self.pool / "recover-slot.py").read_text():
            status_data = json.loads(status.read_text())
            write_json(status, {name: value for name, value in status_data.items() if name != "path"})
            missing = self.call(command, env=env, cwd=path / "work", success=False)
            self.assertIn("recovery task scope", missing.stderr)
            self.assertFalse(self.trace.exists())
            write_json(status, status_data)
        fixture = """
import os, guardian
slot = guardian.root / "slot-1"
exact = guardian.json.loads((slot / "guardian-recovery.json").read_text())
pid = guardian.start_recovery(slot, 1, guardian.selected(slot, 1), exact, "restart")
os.waitpid(pid, 0)
"""
        self.call([sys.executable, "-c", fixture], env=env, cwd=self.pool)
        self.assertIn("same_claim_recovered", (path / "events.jsonl").read_text())
        renewed, wait = map(json.loads, self.trace.read_text().splitlines())
        args, signer, state = renewed
        self.assertEqual((signer, state), (key, None))
        self.assertEqual(args[:2], ["claim-next", "--turn-binding"])
        retained = Path(args[2])
        self.assertEqual(retained.parent.parent, path / "loop")
        self.assertTrue(retained.parent.name.startswith("guard-recovery-"))
        self.assertEqual(retained.name, "binding.json")
        self.assertEqual(args[3:], ["--lease-seconds", "900"])
        self.assert_wait_claim(wait, path, key)
        self.assert_capability_probes((key, None))
        self.assertEqual(prior.read_text(), json.dumps(binding))


if __name__ == "__main__":
    unittest.main()
