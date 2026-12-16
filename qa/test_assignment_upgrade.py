"""Qualify revision-staged agent-turn upgrades with synthetic worker state."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import importlib.util
import json
import os
import runpy
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "deploy/native-pool/install-plugin-cutover.py"
spec = importlib.util.spec_from_file_location("assignment_upgrade_operator", SOURCE)
operator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(operator)
PLUGIN = ROOT / "integrations/agent-turn"
REVISION = "a" * 40
SCRIPTS = PLUGIN / "scripts"
sys.path.insert(0, str(SCRIPTS))
import detached_handoff
bind_outbox = runpy.run_path(str(SCRIPTS / "turn-update.py"))["bind_outbox"]


def fixture_trust(path, manifest=None):
    if manifest is None:
        manifest = json.loads((PLUGIN / "hooks/hooks.json").read_text())
    commands = manifest["hooks"]
    events = ("session_start", "user_prompt_submit", "subagent_start", "pre_tool_use", "post_tool_use", "stop")
    by_name = {event.replace("_", ""): event for event in events}
    trust = {
        f"agent-turn@tixology:hooks/hooks.json:{by_name[event.lower()]}:{group}:{index}": "sha256:" + "a" * 64
        for event, groups in commands.items()
        for group, value in enumerate(groups)
        for index, _ in enumerate(value["hooks"])
    }
    path.write_text(json.dumps(trust))


class AssignmentUpgrade(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="tix-assignment-upgrade-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.pool = self.root / "pool"
        self.slot = self.pool / "slot-4"
        (self.slot / "work").mkdir(parents=True)
        self.home = self.root / "codex"
        self.home.mkdir()
        self.config = self.home / "config.toml"
        self.auth = self.home / "auth.json"
        self.config.write_bytes(b"# original fixture configuration\n")
        self.auth.write_bytes(b'{"fixture": true}\n')
        self.receipt = self.slot / "provision.json"
        self.owner = "b" * 64
        self.receipt.write_text(json.dumps({
            "identity": {"profile": "fixture", "public_key": self.owner},
            "operation": "fixture-enrollment", "result": {"grants": [{"recipient": self.owner}]},
        }))
        self.receipt.chmod(0o600)
        self.trust = self.root / "reviewed.json"
        fixture_trust(self.trust)
        self.guardian = Mock()
        self.guardian.builder_numbers.return_value = [4]
        self.runtime = Mock()
        self.runtime.original_runtime.return_value = (self.home, None, None)

    def command(self, *arguments):
        def archive(_revision, path):
            shutil.copytree(PLUGIN, path, ignore=shutil.ignore_patterns("__pycache__"))
        with (patch.object(operator, "load_operator", return_value=(self.guardian, self.runtime)),
              patch.object(operator, "archive_plugin", side_effect=archive),
              patch.object(sys, "argv", [str(SOURCE), str(self.pool), *arguments])):
            operator.main()

    def test_stage_explains_when_cutover_operator_is_absent(self):
        self.runtime = object()
        with self.assertRaisesRegex(ValueError, "Install the native pool cutover operator before staging"):
            self.command("stage", "4", REVISION, str(self.trust))
        self.assertFalse((self.pool / "plugin-cutover-releases").exists())

    def test_live_slot_can_stage_reviewed_code_without_switching_or_touching_identity(self):
        (self.slot / "supervisor.pid").write_text(str(os.getpgrp()))
        original = [path.read_bytes() for path in (self.config, self.auth, self.receipt)]
        self.command("stage", "4", REVISION, str(self.trust))
        self.command("stage", "4", REVISION, str(self.trust))
        name = operator.alias(REVISION)
        link = self.home / "plugins/cache" / name
        self.assertTrue(link.is_symlink())
        [package] = (link / "agent-turn").iterdir()
        self.assertEqual((package / "hooks/hooks.json").read_bytes(), (PLUGIN / "hooks/hooks.json").read_bytes())
        self.assertFalse((self.slot / operator.MARKER).exists())
        self.assertEqual(original, [path.read_bytes() for path in (self.config, self.auth, self.receipt)])
        self.assertEqual(self.guardian.signed_command.call_count, 0)
        self.assertEqual(self.guardian.selected.call_count, 0)

    def test_stage_rejects_a_trust_map_that_differs_from_the_reviewed_hook_manifest(self):
        values = json.loads(self.trust.read_text())
        [first, second, *_] = sorted(values)
        unexpected = first.rsplit(":", 2)[0] + ":37:0"
        for keys in (
            {key: value for key, value in values.items() if key not in {first, second}},
            {**values, unexpected: values[first]},
            {key if key != first else unexpected: value for key, value in values.items()},
        ):
            with self.subTest(keys=len(keys)):
                self.trust.write_text(json.dumps(keys))
                with self.assertRaisesRegex(ValueError, "reviewed hook manifest"):
                    self.command("stage", "4", REVISION, str(self.trust))
                self.assertFalse((self.pool / "plugin-cutover-releases").exists())

    def test_recovery_signer_fence_preserves_old_and_new_status_call(self):
        legacy = (
            "from detached_release import armed, signed_release\n"
            "assert subprocess.check_output([tix,'pubkey'],text=True,stdin=subprocess.DEVNULL,timeout=6).strip()==exact['owner']\n"
        )
        for status in ("initial=call('status',exact['ticket'])", "initial=call('status',exact['ticket'],run_env=env)"):
            with self.subTest(status=status):
                source = self.root / "recover-slot.py"
                source.write_text(legacy + status + "\n")
                operator.patch_recovery(source)
                transformed = source.read_text()
                self.assertIn("from plugin_cutover import verify_broker", transformed)
                self.assertIn("expected=verify_broker(slot,tix)", transformed)
                self.assertIn(status, transformed)
                with self.assertRaisesRegex(ValueError, "unsupported native recovery source"):
                    operator.patch_recovery(source)
                self.assertEqual(source.read_text(), transformed)

    def test_alias_patch_accepts_historical_and_a2_plugin_archives(self):
        for revision in ("5fc8d3200718d8938e942b946839820b61c4b617",
                         "1196526e705e0b33478c5815a09cd543889f4c00",
                         "10247beeb266fd92b7ea3f2f0149a25bda3bb1f3"):
            with self.subTest(revision=revision):
                available = subprocess.run(
                    ["git", "cat-file", "-e", f"{revision}:integrations/agent-turn/plugin.json"],
                    cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
                )
                if available.returncode:
                    shallow = subprocess.check_output(["git", "rev-parse", "--is-shallow-repository"],
                                                      cwd=ROOT, text=True).strip()
                    if shallow == "true":
                        self.skipTest(f"full Git history needed to read reviewed release {revision}")
                    self.fail(f"missing reviewed release {revision}")
                manifest = subprocess.check_output(
                    ["git", "show", f"{revision}:integrations/agent-turn/hooks/hooks.json"], cwd=ROOT,
                )
                fixture_trust(self.trust, json.loads(manifest))
                trust = operator.reviewed_hooks(json.loads(self.trust.read_text()))
                version, files = operator.stage_release(self.slot, self.home, revision, trust)
                release, link, installed = operator.release_paths(self.slot, self.home, revision, version)
                operator.verify_release(release, installed, version, files)
                self.assertEqual(link.resolve(), release / "cache")

    def test_restore_keeps_one_pending_handoff_and_package_until_exact_receipt(self):
        broker = self.root / "tix"
        broker.write_text(f"#!{sys.executable}\n" + """import json, os, sqlite3, sys, time
from contextlib import closing
from pathlib import Path
root = Path(__file__).parent
args = sys.argv[1:]
signer = json.loads(Path(os.environ['FIXTURE_ENROLLMENT']).read_text())['identity']['public_key']
if args == ['pubkey']:
    print(signer)
    sys.exit(0)
if args == ['turn-update', '--capabilities']:
    print(json.dumps({'protocols': ['detached-review-v1']}))
    sys.exit(0)
if args[:2] == ['request', 'GET']:
    database = root / 'receipts.sqlite3'
    if not database.exists():
        print('tix: HTTP 404 Not Found', file=sys.stderr)
        sys.exit(1)
    with closing(sqlite3.connect(database)) as db:
        row = db.execute('SELECT receipt FROM handoffs WHERE id = ?', (args[2].split('/')[-1],)).fetchone()
    if row is None:
        print('tix: HTTP 404 Not Found', file=sys.stderr)
        sys.exit(1)
    print(row[0])
    sys.exit(0)
assert args == ['turn-update', '--stdin'], args
payload = json.load(sys.stdin)
(root / 'submission-pending').touch()
deadline = time.monotonic() + 10
while not (root / 'submission-approved').exists() and time.monotonic() < deadline:
    time.sleep(.01)
assert (root / 'submission-approved').exists()
receipt = dict(released=True, task_id=payload['ticket'], claim_id=payload['claim'],
               generation=payload['generation'], revision=payload['revision'], operation_id=payload['operation_id'],
               owner=signer, artifact_head=payload['artifact_head'], next_owner=None, state='awaiting_review')
with closing(sqlite3.connect(root / 'receipts.sqlite3')) as db, db:
    db.execute('CREATE TABLE IF NOT EXISTS handoffs (id TEXT PRIMARY KEY, receipt TEXT NOT NULL)')
    db.execute('INSERT INTO handoffs VALUES (?, ?)', (payload['operation_id'], json.dumps(receipt)))
print(json.dumps(receipt))
""")
        broker.chmod(0o700)
        env = {"PATH": os.defpath, "HOME": str(self.root), "CODEX_HOME": str(self.home),
               "FIXTURE_ENROLLMENT": str(self.receipt)}
        self.guardian.selected.return_value = {"public_key": self.owner}
        self.guardian.signed_command.side_effect = lambda _identity, *args: subprocess.check_output(
            [broker, *args], text=True, env=env, stderr=subprocess.PIPE, timeout=5,
        ).strip()
        self.guardian.common.inspect_outbox.side_effect = lambda path: path
        self.guardian.common.unsettled.return_value = False
        self.guardian.common.binding_snapshot.side_effect = lambda path: json.loads(path.read_text())
        self.guardian.armed.side_effect = lambda path, _binding: detached_handoff.load(path, armed=True)
        def settled(_slot, _identity, retained):
            route = f"/tasks/{retained['ticket']}/detached-review/receipts/{retained['operation_id']}"
            try:
                receipt = json.loads(self.guardian.signed_command(None, "request", "GET", route))
            except subprocess.CalledProcessError:
                return False
            expected = dict(task_id=retained["ticket"], claim_id=retained["claim"],
                            generation=retained["generation"], owner=retained["signer"],
                            operation_id=retained["operation_id"], revision=retained["revision"],
                            released=True, state="awaiting_review")
            return all(receipt.get(key) == value for key, value in expected.items())

        self.guardian.idle_predecessor_settled.side_effect = settled
        self.command("activate", "4", REVISION, self.receipt.name, str(self.trust))
        selection = operator.selection(self.slot)
        _, link, package = operator.release_paths(self.slot, self.home, REVISION, selection["version"])
        before = operator.package_files(package)
        original = [path.read_bytes() for path in (self.config, self.auth, self.receipt)]
        loop = self.slot / "loop/claim-a2"
        loop.mkdir(parents=True, mode=0o700)
        binding_path = loop / "binding.json"
        binding = dict(origin="https://fixture.invalid", project="fixture", ticket="work", claim="c" * 64,
                       generation="d" * 64, signer=self.owner)
        binding_path.write_text(json.dumps(binding))
        binding_path.chmod(0o600)
        with closing(sqlite3.connect(binding_path.with_suffix(".json.sqlite3"))) as db:
            bind_outbox(db, {key: binding[key] for key in ("project", "ticket", "claim")}, ["profile", "fixture"])
        operation = detached_handoff.prepare(binding_path, binding, {"task": {"id": "work"}, "revision": 2},
                                             "prepare-review-handoff", "e" * 40, "Fixture artifact", None)
        payload = detached_handoff.load(binding_path)
        detached_handoff.arm(binding_path, payload)
        with ThreadPoolExecutor(max_workers=1) as pool:
            submission = pool.submit(detached_handoff.settle, broker, binding, payload, env)
            try:
                pending = self.root / "submission-pending"
                deadline = time.monotonic() + 5
                while not pending.exists() and not submission.done() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(pending.exists(), "review submission did not reach the acknowledgement barrier")
                with self.assertRaisesRegex(ValueError, "verify a signed clean handoff"):
                    self.command("restore", "4")
                self.assertEqual(operator.selection(self.slot), selection)
                self.assertEqual(operator.package_files(package), before)
                self.assertTrue(link.is_symlink())
                self.assertEqual(detached_handoff.load(binding_path, armed=True), payload)
            finally:
                (self.root / "submission-approved").touch()
            receipt = submission.result(timeout=10)
        self.assertEqual((receipt["owner"], receipt["operation_id"], receipt["generation"], receipt["state"]),
                         (self.owner, operation, binding["generation"], "awaiting_review"))
        with closing(sqlite3.connect(self.root / "receipts.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT id FROM handoffs").fetchall(), [(operation,)])
        self.command("restore", "4")
        self.assertIsNone(operator.selection(self.slot))
        self.assertEqual(operator.package_files(package), before)
        self.assertTrue(link.is_symlink())
        self.assertEqual(original, [path.read_bytes() for path in (self.config, self.auth, self.receipt)])
        self.assertEqual(self.guardian.signed_command(None, "pubkey"), self.owner)


@unittest.skipUnless(os.environ.get("TIX_QA_NATIVE_ASSIGNMENT_UPGRADE") == "1",
                     "set TIX_QA_NATIVE_ASSIGNMENT_UPGRADE=1 for disposable native Codex")
class NativeAssignmentUpgrade(unittest.TestCase):
    @staticmethod
    def new_fixture(directory):
        from codex_hook_upgrade import Fixture

        fixture = Fixture(Path(directory))
        (fixture.home / "config.toml").write_text(
            'cli_auth_credentials_store = "file"\ncheck_for_update_on_startup = false\n'
            '\n[analytics]\nenabled = false\n'
        )
        return fixture

    def assert_native_hooks(self, codex, home, manifest, plugin_id, count, *, flags=(), status="trusted"):
        hooks = operator.hook_listing(codex, home, flags)
        self.assertEqual(len(hooks), count)
        self.assertEqual({hook["pluginId"] for hook in hooks}, {plugin_id})
        self.assertEqual({Path(hook["sourcePath"]).resolve() for hook in hooks}, {manifest})
        self.assertTrue(all(hook["enabled"] and hook["trustStatus"] == status for hook in hooks))

    def test_clean_current_native_install(self):
        from codex_hook_upgrade import native_host
        from codex_release_launch_native import require_turn
        from codex_startup_receipt import trust_fixture_hooks

        codex = shutil.which("codex")
        self.assertIsNotNone(codex, "install Codex to qualify the native lane")
        with tempfile.TemporaryDirectory(prefix="tix-clean-assignment-install-") as temporary:
            fixture = self.new_fixture(temporary)
            manifest = fixture.install("HEAD")
            fixture.command(["diff", "-qr", "-x", "__pycache__", PLUGIN, manifest.parent.parent])
            groups = json.loads(manifest.read_text())["hooks"]
            count = sum(len(group["hooks"]) for event in groups.values() for group in event)
            self.assert_native_hooks(codex, fixture.home, manifest, "agent-turn@tixology", count, status="untrusted")
            trust_fixture_hooks(codex, fixture.workspace, fixture.env, fixture.home / "config.toml")
            self.assert_native_hooks(codex, fixture.home, manifest, "agent-turn@tixology", count)
            with native_host(fixture) as turn:
                require_turn(turn(), manifest)
            self.assertFalse((fixture.home / "auth.json").exists())

    def test_live_a2_turn_spans_native_stage_then_new_alias_and_original_run(self):
        self.exercise_native_assignment_upgrade("10247beeb266fd92b7ea3f2f0149a25bda3bb1f3", "0.16.0", 6)

    def test_native_assignment_upgrade_from_0_24_and_rollback(self):
        self.exercise_native_assignment_upgrade("c5f418fa868b4f01da1d2e477749b2df3284a180", "0.24.0", 8)

    def test_install_during_live_assignment_on_0_15(self):
        self.exercise_native_assignment_upgrade("3d5eacc6ab71eb102ec13bbaef35fa31fd1db5e9",
                                                "0.15.0", 6, standard_setup=True)

    def test_install_during_live_assignment_on_v1_38(self):
        self.exercise_native_assignment_upgrade("14d395a2a02cf292c60337071bf94c9d01997f98",
                                                "0.25.0", 8, standard_setup=True)

    def exercise_native_assignment_upgrade(self, previous_revision, previous_version, previous_count,
                                           *, standard_setup=False):
        from codex_startup_receipt import (PROMPT, TASK, assigned_host, fake_turn_service,
                                           fixture_provider, run_assigned_host, trust_fixture_hooks)
        from intake import CONTEXT, launch_environment, require_startup, save_payload
        from plugin_cutover import hook_config, resolve_cutover

        codex = shutil.which("codex")
        self.assertIsNotNone(codex, "install Codex to qualify the native lane")
        entered, release_model = threading.Event(), threading.Event()

        def at_provider():
            entered.set()
            if not release_model.wait(20):
                raise TimeoutError("fixture did not release the held A2 model turn")

        with tempfile.TemporaryDirectory(prefix="tix-live-assignment-upgrade-") as temporary:
            if standard_setup:
                import codex_hook_upgrade
                from codex_release_launch_native import HostedFixture

                with patch.object(codex_hook_upgrade, "PREVIOUS", previous_revision):
                    fixture = HostedFixture(Path(temporary) / "fixture")
                previous = fixture.old
            else:
                fixture = self.new_fixture(temporary)
                previous = fixture.install(previous_revision)
            root = fixture.root
            self.assertEqual(previous.parent.parent.name, previous_version)
            before = fixture.inventory(previous.parent.parent)
            revision = fixture.command(["git", "-C", ROOT, "rev-parse", "HEAD"]).stdout.strip()
            next_version = json.loads((PLUGIN / "plugin.json").read_text())["version"]
            self.assertNotEqual(next_version, previous_version)
            self.assertEqual(fixture.command(["git", "-C", ROOT, "diff", "HEAD", "--", PLUGIN]).stdout, "")
            pool = root / "pool"
            slot = pool / "slot-4"
            slot.mkdir(parents=True, mode=0o700)
            (slot / "work").mkdir()
            owner = "b" * 64
            receipt = slot / "provision.json"
            receipt.write_text(json.dumps({
                "identity": {"public_key": owner}, "operation": "fixture-enrollment",
                "result": {"grants": [{"recipient": owner}]},
            }))
            receipt.chmod(0o600)
            trust_file = root / "reviewed-hooks.json"
            guardian = Mock()
            guardian.builder_numbers.return_value = [4]
            guardian.selected.return_value = {"public_key": owner}
            guardian.signed_command.return_value = owner
            runtime = Mock()
            runtime.original_runtime.return_value = (fixture.home, None, None)

            def cutover_command(*arguments):
                with (patch.object(operator, "load_operator", return_value=(guardian, runtime)),
                      patch.object(sys, "argv", [str(SOURCE), str(pool), *arguments])):
                    operator.main()

            def worker(name, extra=()):
                state = root / name
                state.mkdir(mode=0o700)
                binding = state / "binding.json"
                binding.write_text(json.dumps({
                    "project": "fixture", "ticket": "worker", "claim": "c" * 64, "generation": "a" * 64,
                    "signer": owner, "origin": "https://fixture.invalid",
                }))
                binding.chmod(0o600)
                context = state / "context.json"
                save_payload(context, {"task": {"id": "worker", "title": TASK}, "revision": 1,
                                       "context": {}, "intake": {}})
                binary, database = fake_turn_service(state)
                command = [codex, "-a", "never", "exec", "--ephemeral", "--json", "--skip-git-repo-check",
                           "--disable", "apps", "-c", 'model_provider="fixture"', *extra, "-m", "gpt-5.4", PROMPT]
                env = {**fixture.env, CONTEXT: str(context), "TIXOLOGY_TURN_BINDING": str(binding),
                       "TIXOLOGY_PROFILE": "same-enrolled-fixture", "TIXOLOGY_TURN_BINARY": str(binary)}
                return command, launch_environment(command, binding, managed=True, env=env), binding, database

            def accepted_once(package, env, binding, database, *, authority=True):
                hook = package / "scripts/turn-update.py"
                for _ in range(2):
                    result = subprocess.run([sys.executable, "-B", hook, "retry"], env=env, cwd=fixture.workspace,
                                            check=False, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                with closing(sqlite3.connect(database)) as db:
                    self.assertEqual(db.execute("SELECT attempts FROM receipts").fetchall(), [(2,)])
                with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as outbox:
                    self.assertEqual(outbox.execute("SELECT delivery FROM updates").fetchall(), [("accepted",)])
                    table = outbox.execute(
                        "SELECT name FROM sqlite_schema WHERE name = 'update_authority'"
                    ).fetchone()
                    self.assertEqual(table is not None, authority)
                    if authority:
                        self.assertEqual(outbox.execute("SELECT count(*) FROM update_authority").fetchone(), (1,))

            def run_worker(*arguments):
                try:
                    run_assigned_host(*arguments)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                    stdout, stderr = error.stdout or b"", error.stderr or b""
                    self.fail(f"{error}\n{stdout.decode(errors='replace')[-4000:]}\n{stderr.decode(errors='replace')[-4000:]}")

            with fixture_provider(at_provider) as server:
                config = fixture.home / "config.toml"
                with config.open("a") as stream:
                    stream.write(f'\n[model_providers.fixture]\nname="fixture"\n'
                                 f'base_url="http://127.0.0.1:{server.server_port}/v1"\n'
                                 'wire_api="responses"\nrequest_max_retries=0\nstream_max_retries=0\n')
                if not standard_setup:
                    trust_fixture_hooks(codex, fixture.workspace, fixture.env, config)
                self.assert_native_hooks(codex, fixture.home, previous, "agent-turn@tixology", previous_count)
                auth = fixture.home / "auth.json"
                self.assertFalse(auth.exists())
                state_before = (config.read_bytes(), receipt.read_bytes())
                first, first_env, first_binding, first_db = worker("original")
                with assigned_host(first, fixture.workspace, first_env, first_binding) as live:
                    try:
                        deadline = time.monotonic() + 30
                        while not entered.wait(.05) and live.poll() is None and time.monotonic() < deadline:
                            pass
                        if not entered.is_set():
                            if live.poll() is None:
                                live.kill()
                            stdout, stderr = live.communicate(timeout=5)
                            self.fail(f"The assigned host did not reach loopback: {stderr} {stdout}")
                        require_startup(first_env)
                        self.assertIsNone(live.poll())
                        if standard_setup:
                            from codex_release_launch_native import install_bundle

                            install_bundle(fixture, "v1.39.0", revision)
                            pending = json.loads((fixture.home / "tixology-releases/pending.json").read_bytes())
                            self.assertEqual(pending["commit"], revision)
                            self.assertEqual(pending["plugin_version"], next_version)
                            self.assertIsNone(live.poll())
                            self.assertEqual(fixture.inventory(previous.parent.parent), before)
                            self.assertEqual(config.read_bytes(), state_before[0])
                        trust = operator.inspect_hooks(revision, codex)
                        trust_file.write_text(json.dumps(trust))
                        version, files = operator.stage_release(slot, fixture.home, revision, trust)
                        self.assertEqual(version, next_version)
                        self.assertIsNone(live.poll())
                        self.assertIsNone(operator.selection(slot))
                        guardian.signed_command.assert_not_called()
                        self.assertEqual(fixture.inventory(previous.parent.parent), before)
                        name = operator.alias(revision)
                        staged, link, installed = operator.release_paths(slot, fixture.home, revision, version)
                        operator.verify_release(staged, installed, version, files)
                        self.assertEqual(link.resolve(), staged / "cache")
                    finally:
                        release_model.set()
                    stdout, stderr = live.communicate(timeout=30)
                    self.assertEqual(live.returncode, 0, stderr + stdout)
                accepted_once(previous.parent.parent, first_env, first_binding, first_db,
                              authority=previous_version != "0.15.0")

                cutover_command("activate", "4", revision, receipt.name, str(trust_file))
                self.assertEqual(operator.selection(slot)["owner"], owner)
                self.assertEqual(resolve_cutover(slot, fixture.home), (fixture.home, installed, True))
                flags = [field for override in hook_config(slot) for field in ("-c", override)]
                self.assert_native_hooks(codex, fixture.home, installed / "hooks/hooks.json",
                                         f"agent-turn@{name}", len(trust), flags=flags)
                current, current_env, current_binding, current_db = worker("candidate", flags)
                run_worker(current, fixture.workspace, current_env, current_binding)
                require_startup(current_env)
                accepted_once(installed, current_env, current_binding, current_db)
                cutover_command("restore", "4")
                self.assertIsNone(resolve_cutover(slot, fixture.home))
                self.assertEqual(hook_config(slot), [])
                self.assert_native_hooks(codex, fixture.home, previous, "agent-turn@tixology", previous_count)
                restored, restored_env, restored_binding, restored_db = worker("restored")
                run_worker(restored, fixture.workspace, restored_env, restored_binding)
                require_startup(restored_env)
                accepted_once(previous.parent.parent, restored_env, restored_binding, restored_db,
                              authority=previous_version != "0.15.0")
                self.assertEqual(state_before, (config.read_bytes(), receipt.read_bytes()))
                self.assertFalse(auth.exists())
                self.assertEqual(guardian.signed_command.call_count, 2)
                self.assertEqual(fixture.inventory(previous.parent.parent), before)
                self.assertEqual(server.observations, [(True, 1)] * 3)
                # Every fixture host and receipt retry has exited. Retire only
                # the disposable alias and its staged package.
                link.unlink()
                shutil.rmtree(staged)
                self.assertFalse(staged.exists())
                self.assertTrue(previous.is_file())


if __name__ == "__main__":
    if "--require-no-skips" in sys.argv:
        sys.argv.remove("--require-no-skips")
        result = unittest.main(exit=False).result
        if result.skipped:
            print("Required assignment qualification skipped a test", file=sys.stderr)
        sys.exit(not result.wasSuccessful() or bool(result.skipped))
    unittest.main()
