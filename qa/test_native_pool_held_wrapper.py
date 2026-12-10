"""Exercise the held provider entry points with source-only pool copies."""
import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
OPERATOR = ROOT / "integrations/native-pool"
INSTALLER = ROOT / "deploy/native-pool/install-held-provider.py"
ALIAS_INSTALLER = INSTALLER.with_name("install-held-provider-alias.py")
SCRIPTS = ROOT / "integrations/agent-turn/scripts"
SIGNER = "a" * 64
TOKEN = "f" * 64
ORIGIN = "https://tix.dev.epiphytic.org"
REQUIRED_SOURCES = (
    "bin/codex", "rollover.py", "recovery-common.py", "detached_release.py",
    "expired_reassignment.py", "plugin_runtime.py", "launch.py",
)
OPTIONAL_SOURCES = ("provider_capacity.py", "plugin_cutover.py")
SOURCE = PLUGIN = None
PATCHED = True

EXECUTOR = """\
import json, os, subprocess, sys
from pathlib import Path

def inherited_lock():
    lock = Path('../launch.lock').stat()
    for fd in range(3, 256):
        try:
            if os.path.samestat(os.fstat(fd), lock):
                return True
        except OSError:
            pass
    return False

with Path(os.environ['FIXTURE_TRACE']).open('a') as trace:
    print(json.dumps(dict(args=sys.argv[1:3], pid=os.getpid(), parent=os.getppid(),
                          group=os.getpgrp(), session=os.getsid(0), inherited=inherited_lock(),
                          lock_env='TIXOLOGY_NATIVE_HELD_LAUNCH_FD' in os.environ,
                          token_present='TIXOLOGY_DETACHED_LAUNCH_TOKEN' in os.environ)),
          file=trace)
if sys.argv[1] == 'app-server':
    if os.environ.get('FIXTURE_FAIL_PROBE'):
        sys.exit(19)
    for line in sys.stdin:
        request = json.loads(line)
        if 'id' not in request:
            continue
        result = {}
        if request['method'] == 'command/exec':
            result['exitCode'] = subprocess.run(
                request['params']['command'], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, timeout=5).returncode
        elif request['method'] == 'hooks/list':
            source = Path(os.environ['FIXTURE_PLUGIN']) / 'hooks/hooks.json'
            definitions = json.loads(source.read_text())
            hooks = [dict(source='plugin', pluginId='agent-turn@tixology', enabled=True,
                          trustStatus='trusted', eventName=event, sourcePath=str(source))
                     for event, groups in definitions['hooks'].items()
                     for group in groups for hook in group['hooks']]
            result['data'] = [dict(cwd=os.getcwd(), errors=[], hooks=hooks)]
        print(json.dumps(dict(id=request['id'], result=result)), flush=True)
elif os.environ.get('FIXTURE_ALIAS_CLAIM'):
    sys.exit(19)
"""

SUPERVISOR = r"""\
import json, os, pathlib, subprocess, sys

pool, slot, phase = pathlib.Path(sys.argv[1]), pathlib.Path.cwd().parent, sys.argv[2]
sys.path[:0] = [str(pool), sys.argv[3]]
from builder_roster import builder_numbers, lock_launch
from codex_preflight import signing_preflight
from detached_reassignment import launch_slot

ordinary = phase.startswith('ordinary')
if phase == 'relaunch':
    token = os.environ['TIXOLOGY_DETACHED_LAUNCH_TOKEN']
    launch_slot(pool, slot, builder_numbers(pool))
    os.environ['TIXOLOGY_DETACHED_LAUNCH_TOKEN'] = token
launch_slot(pool, slot, builder_numbers(pool))
with lock_launch(slot) as lock:
    os.set_inheritable(lock.fileno(), True)
    os.environ['FIXTURE_LAUNCH_FD'] = str(lock.fileno())
    (slot / 'supervisor.pid').write_text(str(os.getpgrp()) + '\n')
    (slot / 'supervisor.pid').chmod(0o600)
    if not ordinary and (pool / 'held_provider.py').exists():
        from held_provider import LOCK_FD, publish_supervisor
        evidence = json.loads((slot / 'detached-reassignment-launch.json').read_text())
        os.environ[LOCK_FD] = publish_supervisor(slot, evidence, lock)
    wrapper = str(pool / 'bin/codex')
    binary = os.environ['TIXOLOGY_TURN_BINARY']
    command = [wrapper, '-a', 'never', 'exec', 'fixture']
    if phase.startswith('deny-'):
        kind = phase.removeprefix('deny-')
        marker = slot / 'detached-reassignment-launch.json'
        if kind == 'absent':
            marker.unlink()
        elif kind == 'malformed':
            marker.write_text('[')
        elif kind == 'mismatch':
            marker.write_text(json.dumps(evidence | {'signer': '0' * 64}))
        elif kind == 'missing-reservation':
            (slot / 'detached-reassignment-reservation.json').unlink()
        elif kind == 'duplicate':
            marker.write_text(marker.read_text().rstrip()[:-1] + ', "original_slot": 3}')
        elif kind == 'wrong-mode':
            marker.chmod(0o644)
        elif kind == 'bad-parent':
            record = slot / 'held-provider-supervisor.json'
            record.write_text(json.dumps(json.loads(record.read_text()) | {'pid': 2147483647}))
        elif kind == 'dead-group':
            (slot / 'supervisor.pid').write_text('2147483647\n')
        elif kind == 'wrong-lock':
            original_lock = os.dup(lock.fileno())
            other = os.open(slot / 'launch.lock', os.O_RDWR)
            os.dup2(other, lock.fileno())
            os.close(other)
        elif kind == 'wrong-start':
            record = slot / 'held-provider-supervisor.json'
            record.write_text(json.dumps(json.loads(record.read_text()) | {'started': 'stale'}))
        elif kind == 'no-lock':
            os.environ.pop(LOCK_FD)
        subprocess.run([wrapper, 'app-server', '--listen', 'stdio://'],
                       pass_fds=(lock.fileno(),), check=True, stdin=subprocess.DEVNULL, timeout=8)
    elif phase in ('preflight', 'second-probe', 'unrelated-group', 'cross-slot'):
        signing_preflight(binary, command, expected_signer=os.environ['FIXTURE_EXPECTED_SIGNER'])
        if phase == 'second-probe':
            signing_preflight(binary, command)
        elif phase == 'unrelated-group':
            subprocess.run([wrapper, 'app-server', '--listen', 'stdio://'],
                           pass_fds=(lock.fileno(),), start_new_session=True,
                           check=True, stdin=subprocess.DEVNULL, timeout=8)
        elif phase == 'cross-slot':
            other = pool / 'slot-7'
            other.mkdir(mode=0o700)
            (other / 'work').mkdir()
            for marker in ('held-provider-authorization.json', 'detached-reassignment-reservation.json',
                           'detached-reassignment-launch.json', 'held-provider-supervisor.json',
                           'supervisor.pid', 'launch.lock'):
                (other / marker).write_bytes((slot / marker).read_bytes())
                (other / marker).chmod(0o600)
            subprocess.run([wrapper, 'app-server', '--listen', 'stdio://'], cwd=other / 'work',
                           pass_fds=(lock.fileno(),), check=True, stdin=subprocess.DEVNULL, timeout=8)
    elif phase == 'direct-rollover':
        subprocess.run([sys.executable, '-B', pool / 'rollover.py', slot],
                       pass_fds=(lock.fileno(),), check=True, timeout=10)
    else:
        if phase in ('rollover', 'second-rollover') and (pool / 'held_provider.py').exists():
            bound_env = dict(os.environ)
            os.environ.pop('TIXOLOGY_TURN_BINDING')
            signing_preflight(binary, command)
            os.environ.update(bound_env)
            signing_preflight(binary, command, bound_env)
        if phase in ('rollover', 'second-rollover') and (pool / 'held_provider.py').exists():
            # Exercise the actual subprocess and exec path into the provider.
            from runpy import run_path
            launcher = run_path(str(pathlib.Path(sys.argv[3]) / 'agent-launch.py'))
            status = launcher['launch_host'](binary, '--attached-host', command, dict(os.environ), None, None)
            if status:
                raise SystemExit(status)
            if phase == 'second-rollover':
                raise SystemExit(launcher['launch_host'](binary, '--attached-host', command, None, None, None))
        else:
            subprocess.run(command, check=True, timeout=10)
"""


def executable(path, content):
    path.write_text(f"#!{sys.executable}\n" + content)
    path.chmod(0o700)


class PreflightProcessIdentity(unittest.TestCase):
    def test_supervisor_lock_is_closed_on_the_wrapper_child(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT))).resolve()
        work = root / "work"
        work.mkdir()
        executable(root / "codex", EXECUTOR)
        executable(root / "fixture-signer", "pass\n")
        probe = """
import fcntl, os, pathlib, subprocess, sys

with open('../launch.lock', 'a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.set_inheritable(lock.fileno(), True)
    os.environ['FIXTURE_LAUNCH_FD'] = str(lock.fileno())
    pathlib.Path('../supervisor.pid').write_text(str(os.getpid()))
    command = 'from codex_preflight import signing_preflight; import sys; signing_preflight(sys.argv[1], [sys.argv[2], "exec", "fixture"])'
    subprocess.run([sys.executable, '-B', '-c', command, '../fixture-signer', '../codex'],
                   check=True, timeout=20)
"""
        trace = root / "executor.jsonl"
        result = subprocess.run(
            [sys.executable, "-B", "-c", probe], cwd=work, start_new_session=True,
            env={"HOME": str(root), "CODEX_HOME": str(root), "PATH": os.defpath,
                 "PYTHONPATH": str(SCRIPTS), "PYTHONDONTWRITEBYTECODE": "1",
                 "FIXTURE_TRACE": str(trace)},
            capture_output=True, text=True, timeout=25,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        [call] = [json.loads(line) for line in trace.read_text().splitlines()]
        supervisor = int((root / "supervisor.pid").read_text())
        self.assertEqual((call["group"], call["session"]), (supervisor,) * 2)
        self.assertNotIn(call["parent"], (supervisor, call["pid"]))
        self.assertFalse(call["inherited"])


class HeldWrapper(unittest.TestCase):
    def setUp(self):
        if SOURCE is None:
            self.skipTest("supply the source-only wrapper and rollover preimages")
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT))).resolve()
        self.pool = self.root / "pool"
        (self.pool / "bin").mkdir(parents=True)
        for name in (*REQUIRED_SOURCES, *OPTIONAL_SOURCES):
            if (SOURCE / name).is_file():
                shutil.copy2(SOURCE / name, self.pool / name)
        (self.pool / "bin/codex").chmod(0o700)
        for name in ("builder_roster.py", "detached_reassignment.py"):
            shutil.copy2(OPERATOR / name, self.pool / name)
        self.env = {
            "HOME": str(self.root), "CODEX_HOME": str(self.root / "codex-home"),
            "PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1", "XDG_STATE_HOME": str(self.root / "state"),
            "TIXOLOGY_PROJECT": "tixology", "TIXOLOGY_ORIGIN": ORIGIN,
            "FIXTURE_EXPECTED_SIGNER": SIGNER, "FIXTURE_SIGNER": SIGNER,
            "FIXTURE_TRACE": str(self.root / "executor.jsonl"),
        }
        Path(self.env["CODEX_HOME"]).mkdir(mode=0o700)
        self.trace = Path(self.env["FIXTURE_TRACE"])
        self.shared = self.root / "repository"
        self.git("init", "-q", "-b", "main", str(self.shared), cwd=self.root)
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "fixture")
        self.origin = self.pool / "slot-3"
        self.origin.mkdir(mode=0o700)
        self.slot = self.pool / "slot-6"
        self.slot.mkdir(mode=0o700)
        self.work = self.slot / "work"
        self.git("worktree", "add", "-q", "--detach", str(self.work), "HEAD")
        self.save(self.pool / "builder-roster.json", {"builder_capacity": 5})
        evidence = dict(original_slot=3, destination=self.slot.name, generation="b" * 64,
                        signer=SIGNER, operation="c" * 64, ticket="held-incident",
                        held_launch_sha256=sha256(TOKEN.encode()).hexdigest())
        self.evidence = evidence
        self.env["TIXOLOGY_DETACHED_LAUNCH_TOKEN"] = TOKEN
        self.loop = self.slot / "loop"
        self.loop.mkdir(mode=0o700)
        self.cli = self.root / "scoped-fixture"
        executable(self.cli, """
import json, os, subprocess, sys, tempfile, time
from pathlib import Path
args = sys.argv[1:]
if args[:1] == ['--origin']:
    assert args[:4] == ['--origin', 'https://tix.dev.epiphytic.org', '--project', 'tixology']
    args = args[4:]
if args[:2] == ['--profile', 'fixture-alias']:
    assert args[2:6] == ['session', 'run', '--no-prompt', '--']
    assert Path(args[8]).name == 'launch-held.py'
    with tempfile.TemporaryDirectory(dir=Path.home()) as session:
        exposed = Path(session) / 'tix'
        exposed.symlink_to(Path(sys.argv[0]).resolve())
        sys.exit(subprocess.call(args[6:], env={**os.environ, 'TIXOLOGY_TURN_BINARY': str(exposed)}))
elif args == ['pubkey']:
    print(os.environ['FIXTURE_SIGNER'])
elif args == ['status', 'completed-ticket']:
    print(json.dumps(dict(id='completed-ticket', status='completed')))
elif args[:1] == ['status']:
    bound = json.loads(Path(os.environ['TIXOLOGY_TURN_BINDING']).read_text())
    print(json.dumps(dict(id=bound['ticket'], status='claimed', claimant=bound['signer'],
                          generation=bound['generation'], expires_at=2147483647)))
elif args[:1] == ['read']:
    if os.environ.get('FIXTURE_ALIAS_CLAIM'):
        print(json.dumps(dict(id=args[1], path='/task/fixture/')))
elif args == ['credentials', 'workspace']:
    print(json.dumps(dict(project='tixology', profile='fixture',
                          origin='https://tix.dev.epiphytic.org',
                          public_key=os.environ['FIXTURE_SIGNER'])))
elif args == ['claim-next', '--capabilities']:
    print(json.dumps(dict(protocols=[])))
elif args == ['claim-next', '--help']:
    print('--linked-intake fixture' if os.environ.get('FIXTURE_ALIAS_CLAIM') else 'fixture')
elif args[:2] == ['claim-next', '--wait']:
    Path(os.environ['FIXTURE_TRACE'] + '.claim').touch()
    if stop := os.environ.get('FIXTURE_BROKER_STOP'):
        until = time.monotonic() + 10
        while not Path(stop).exists() and time.monotonic() < until:
            time.sleep(0.02)
    if not os.environ.get('FIXTURE_ALIAS_CLAIM'):
        sys.exit(19)
    path = Path(args[args.index('--turn-binding') + 1])
    ticket = os.environ.get('FIXTURE_CLAIM_TICKET', 'new-ticket')
    generation = os.environ.get('FIXTURE_CLAIM_GENERATION', 'e' * 64)
    signer = os.environ.get('FIXTURE_BOUND_SIGNER', os.environ['FIXTURE_SIGNER'])
    fields = dict(project='tixology', ticket=ticket, claim='d' * 64, generation=generation,
                  origin='https://tix.dev.epiphytic.org', signer=signer)
    path.write_text(json.dumps(fields))
    path.chmod(0o600)
    print(json.dumps(dict(task=dict(id=ticket), claim_id=fields['claim'], generation=generation,
                          revision=1, resumed=False, context_route=f'/tasks/{ticket}/context/linked',
                          intake_route=f'/tasks/{ticket}/intake/linked',
                          context=dict(project='tixology', revision=1, next_cursor=None, rules=[]),
                          intake=dict(format='rdf-neighborhood-v1', **{
                              key: fields[key] for key in ('project', 'ticket', 'generation')
                          }, revision=1, claim_id=fields['claim'], neighborhood={}))))
elif args == ['detached-review', '--capabilities']:
    print(json.dumps(dict(protocols=[])))
elif (args not in (['session', 'check'], ['ready'], ['credentials', 'gc'])
      and args[:2] != ['credentials', 'attach']):
    sys.exit(19)
""")
        self.env["TIXOLOGY_TURN_BINARY"] = str(self.cli)
        self.env.update(TIXOLOGY_SESSION_SOCKET=str(self.root / "fake-session.sock"),
                        TIXOLOGY_SESSION_CAPABILITY="fixture-session")
        self.staged_scripts = (PLUGIN or SCRIPTS.parent) / "scripts"
        self.env.update(FIXTURE_PLUGIN=str(self.staged_scripts.parent),
                        PYTHONPATH=str(self.staged_scripts))
        self.auth = self.root / "authorization.json"
        self.preimages = self.root / "preimages.json"
        self.files = ("launch.py", "rollover.py", "bin/codex")
        self.save(self.preimages, {name: sha256((self.pool / name).read_bytes()).hexdigest()
                                   for name in self.files})
        self.approval = {key: evidence[key] for key in ("destination", "original_slot", "ticket",
                                                        "generation", "signer", "operation")}
        self.approval["binary"] = str(self.cli)
        self.approval["transport"] = {name: sha256((self.staged_scripts / name).read_bytes()).hexdigest()
                                      for name in ("agent-launch.py", "codex_preflight.py")}
        self.save(self.auth, self.approval)
        (self.pool / "guardian.lock").touch()

    def stage_runtime(self):
        if PATCHED:
            result = self.install()
            self.assertEqual(result.returncode, 0, result.stderr)
        for slot in (self.origin, self.slot):
            self.save(slot / "detached-reassignment-reservation.json", self.evidence)
        executor = self.root / "fake-executor"
        executable(executor, EXECUTOR)
        wrapper = self.pool / "bin/codex"
        content = wrapper.read_text()
        replacements = {"host": f"host={str(executor)!r}",
                        "shared_objects": f"shared_objects=Path({str(self.shared / '.git/objects')!r})"}
        for node in ast.parse(content).body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                if replacement := replacements.pop(node.targets[0].id, None):
                    content = content.replace(ast.get_source_segment(content, node), replacement, 1)
        self.assertEqual(replacements, {}, "expected the staged wrapper's two site paths")
        wrapper.write_text(content)
        wrapper.chmod(0o700)

    @staticmethod
    def save(path, value):
        path.write_text(json.dumps(value))
        path.chmod(0o600)

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.shared, env=self.env, check=True,
                              text=True, capture_output=True, timeout=8).stdout.strip()

    def install(self, *options):
        return subprocess.run(
            [sys.executable, "-B", INSTALLER, self.pool, "--authorization", self.auth,
             "--preimages", self.preimages, *options],
            env=self.env, text=True, capture_output=True, timeout=15,
        )

    def run_supervisor(self, phase):
        return subprocess.run(
            [sys.executable, "-B", "-c", SUPERVISOR, self.pool, phase, self.staged_scripts],
            cwd=self.work, env=self.env, start_new_session=True,
            text=True, capture_output=True, timeout=25,
        )

    def test_held_preflight_reaches_provider_executor(self):
        self.stage_runtime()
        result = self.run_supervisor("preflight")
        self.assertEqual(result.returncode, 0, result.stderr)
        [call] = [json.loads(line) for line in self.trace.read_text().splitlines()]
        supervisor = int((self.slot / "supervisor.pid").read_text())
        self.assertEqual(call["args"][0], "app-server")
        self.assertEqual((call["parent"], call["group"], call["session"]), (supervisor,) * 3)
        self.assertFalse(call["inherited"])

    def prepare_binding(self):
        binding = self.loop / "claim-fixture/binding.json"
        binding.parent.mkdir(mode=0o700)
        self.save(binding, dict(ticket="new-ticket", signer=SIGNER, claim="d" * 64,
                                generation="e" * 64, project="tixology",
                                origin=ORIGIN))
        self.save(binding.with_name("context.json"), {})
        self.env.update(TIXOLOGY_TURN_BINDING=str(binding),
                        TIXOLOGY_CLAIM_CONTEXT=str(binding.with_name("context.json")))

    def test_held_wrapper_runs_rollover_for_first_binding(self):
        self.stage_runtime()
        self.prepare_binding()
        result = self.run_supervisor("rollover")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((self.slot / "active.json").read_text())["ticket"], "new-ticket")

    def test_held_direct_rollover_cannot_write_active_state(self):
        self.stage_runtime()
        self.prepare_binding()
        result = self.run_supervisor("direct-rollover")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.slot / "active.json").exists())

    def run_launcher(self, scripts=None):
        plugin = self.pool / "codex-home/plugins/cache/tixology/agent-turn/0.8.2"
        plugin.parent.mkdir(parents=True)
        plugin.symlink_to(scripts or self.staged_scripts.parent, target_is_directory=True)
        # The scoped broker owns the process group. The launcher is its child
        # and keeps its own PID when it execs the installed agent-launch.
        broker = "import subprocess,sys; sys.exit(subprocess.call(sys.argv[1:]))"
        return subprocess.run(
            [sys.executable, "-B", "-c", broker, sys.executable, "-B", self.pool / "launch.py", "6"],
            cwd=self.work, env=self.env, start_new_session=True,
            text=True, capture_output=True, timeout=25,
        )
    def test_actual_launcher_enters_claim_wait_after_preflight(self):
        if not PATCHED:
            self.skipTest("requires the held provider installation")
        self.stage_runtime()
        result = self.run_launcher()
        # The fixture stops at the first claim wait and returns error 19.
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(Path(str(self.trace) + ".claim").exists(), result.stderr)
        [call] = [json.loads(entry) for entry in self.trace.read_text().splitlines()]
        proof = json.loads((self.slot / "held-provider-supervisor.json").read_text())
        self.assertEqual((call["group"], call["session"]), (proof["group"],) * 2)
        self.assertNotEqual(proof["pid"], proof["group"])
        self.assertNotIn(call["parent"], (proof["pid"], proof["group"], call["pid"]))
        self.assertFalse(call["inherited"])
        self.assertFalse(call["token_present"])

    def test_launcher_preserves_one_use_admission_if_transport_drifted(self):
        if not PATCHED:
            self.skipTest("requires the held provider installation")
        self.stage_runtime()
        stale = self.root / "stale-plugin"
        scripts = stale / "scripts"
        scripts.mkdir(parents=True)
        for name in self.approval["transport"]:
            shutil.copyfile(self.staged_scripts / name, scripts / name)
        with (scripts / "codex_preflight.py").open("a") as drift:
            drift.write("# stale transport\n")
        result = self.run_launcher(stale)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("transport does not match the reviewed plugin", result.stderr)
        self.assertFalse((self.slot / "detached-reassignment-launch.json").exists())
        self.assertFalse(self.trace.exists())

    def test_denied_provider_entries(self):
        if not PATCHED:
            self.skipTest("requires the held provider installation")
        cases = {
            "absent": "detached-reassignment-launch.json",
            "malformed": "JSONDecodeError",
            "mismatch": "admission differs",
            "missing-reservation": "detached-reassignment-reservation.json",
            "duplicate": "duplicate held provider record field",
            "wrong-mode": "record must be private",
            "dead-group": "supervisor differs",
            "bad-parent": "outside its live supervisor ancestry",
            "wrong-lock": "BlockingIOError",
            "wrong-start": "supervisor start differs",
            "no-lock": "missing held provider lock descriptor",
            "unrelated-group": "supervisor differs",
            "cross-slot": "invalid held provider authorization",
            "second-probe": "Codex command executor did not respond",
            "relaunch": "FileExistsError",
        }
        for case, diagnostic in cases.items():
            with self.subTest(case=case):
                fixture = HeldWrapper()
                with fixture._outcome_context():
                    fixture.stage_runtime()
                    phase = case if case in ("unrelated-group", "cross-slot", "second-probe", "relaunch") else f"deny-{case}"
                    result = fixture.run_supervisor(phase)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(diagnostic, result.stderr)
                    calls = fixture.trace.read_text().splitlines() if fixture.trace.exists() else []
                    self.assertEqual(len(calls), int(case in ("unrelated-group", "cross-slot", "second-probe")))
                    self.assertFalse((fixture.slot / "active.json").exists())

    @contextmanager
    def _outcome_context(self):
        try:
            self.setUp()
            yield
        finally:
            self.doCleanups()

    def test_wrong_scoped_signer_cannot_enter_provider(self):
        self.stage_runtime()
        self.env["FIXTURE_SIGNER"] = "1" * 64
        result = self.run_supervisor("preflight")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.trace.exists(), result.stderr)

    def test_rollover_cannot_replay(self):
        if not PATCHED:
            self.skipTest("requires the held provider installation")
        self.stage_runtime()
        self.prepare_binding()
        result = self.run_supervisor("second-rollover")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FileExistsError", result.stderr)
        self.assertEqual(json.loads((self.slot / "active.json").read_text())["ticket"], "new-ticket")
        calls = [json.loads(entry) for entry in self.trace.read_text().splitlines()]
        self.assertEqual([entry["args"][0] for entry in calls], ["app-server", "app-server", "-a"])

    def test_roster_slot_rollover_keeps_original_behavior(self):
        self.stage_runtime()
        # A normal roster slot needs no authorization, descriptor or probe.
        self.slot = self.pool / "slot-5"
        self.slot.mkdir(mode=0o700)
        self.git("worktree", "add", "-q", "--detach", str(self.slot / "work"), "HEAD")
        self.work = self.slot / "work"
        self.loop = self.slot / "loop"
        self.loop.mkdir(mode=0o700)
        self.prepare_binding()
        result = self.run_supervisor("ordinary-rollover")
        self.assertEqual(result.returncode, 0, result.stderr)
        active = self.slot / "active.json"
        self.assertEqual(json.loads(active.read_text())["ticket"], "new-ticket")
        baseline = self.git("rev-parse", "HEAD", cwd=self.work)
        self.git("remote", "add", "origin", str(self.shared), cwd=self.work)
        self.save(active, dict(ticket="completed-ticket", signer=SIGNER, generation="1" * 64,
                               claim="2" * 64, initial_head=baseline))
        result = self.run_supervisor("ordinary-rollover")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(active.read_text())["ticket"], "new-ticket")
        self.assertEqual(self.git("rev-parse", "refs/native-pool/slot-5/completed-ticket",
                                  cwd=self.work), baseline)
        self.assertFalse((self.slot / "held-provider-rollover.json").exists())

    def test_install_and_rollback_restore_bytes_and_modes(self):
        before = {name: ((self.pool / name).read_bytes(), (self.pool / name).stat().st_mode)
                  for name in self.files}
        for options in ((), (), ("--rollback",)):
            result = self.install(*options)
            self.assertEqual(result.returncode, 0, result.stderr)
            if not options:
                self.assertEqual((self.pool / "bin/codex").stat().st_mode & 0o777, 0o700)
                self.assertEqual((self.pool / "held_provider.py").stat().st_mode & 0o777, 0o600)
                marker = self.slot / "held-provider-authorization.json"
                self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(marker.read_text()), self.approval)
        self.assertEqual(before, {name: ((self.pool / name).read_bytes(), (self.pool / name).stat().st_mode)
                                  for name in self.files})
        for path in (self.pool / "held_provider.py", self.pool / ".held-provider-rollback", marker):
            self.assertFalse(path.exists())

    def stage_alias(self, *, old_transport=None):
        if not PATCHED or not (SOURCE / "guardian.py").is_file():
            self.skipTest("requires source-only guardian and held alias transport")
        shutil.copy2(SOURCE / "guardian.py", self.pool / "guardian.py")
        executor = self.root / "fake-executor"
        executable(executor, EXECUTOR)
        wrapper = self.pool / "bin/codex"
        original = wrapper.read_text()
        replacements = {"host": f"host={str(executor)!r}",
                        "shared_objects": f"shared_objects=Path({str(self.shared / '.git/objects')!r})"}
        for node in ast.parse(original).body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                if replacement := replacements.pop(node.targets[0].id, None):
                    original = original.replace(ast.get_source_segment(original, node), replacement, 1)
        self.assertFalse(replacements)
        wrapper.write_text(original)
        self.alias_stage = self.root / "stage"
        self.alias_stage.mkdir(mode=0o700)
        home = self.slot / "held-codex-home"
        home.mkdir(mode=0o700)
        version = json.loads((self.staged_scripts.parent / "plugin.json").read_text())["version"]
        self.installed = home / "plugins/cache/tixology/agent-turn" / version
        shutil.copytree(self.staged_scripts.parent, self.installed,
                        ignore=shutil.ignore_patterns("__pycache__"))
        if old_transport:
            source = self.installed / "scripts/codex_preflight.py"
            source.write_text(source.read_text().replace(
                "(not held_alias_wrapper(work, wrapper) and wrapper != work.parent.parent / \"bin/codex\")",
                'wrapper != work.parent.parent / "bin/codex"',
            ))
        self.env["FIXTURE_PLUGIN"] = str(self.installed)
        self.env["PYTHONPATH"] = str(self.installed / "scripts")
        self.save(self.slot / "plugin-runtime.json", {"version": "0.12.0", "source": "fixture"})
        archive = self.slot / "checkpoints"
        archive.mkdir(mode=0o700)
        self.save(self.slot / "detached-review-runtime.json", {
            "reviewed_deployed_source": "fixture", "checkpoint_archive": str(archive),
        })
        self.approval.pop("transport")
        self.approval.update(worktree=self.git("rev-parse", "--absolute-git-dir", cwd=self.work),
                             checkpoint=self.git("rev-parse", "HEAD", cwd=self.work))
        self.save(self.auth, self.approval)
        self.evidence["successor_head"] = self.approval["checkpoint"]
        result = self.alias_install("--stage", "--plugin", self.installed)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.auth = self.alias_stage / "approval.json"

    def pin_slot5(self):
        slot5 = self.pool / "slot-5"
        slot5.mkdir(mode=0o700)
        context = slot5 / "fixture-context.json"
        self.save(context, {"fixture": True})
        home = self.root / "fixture-provider-home"
        home.mkdir(mode=0o700)
        config = home / "config.toml"
        config.write_bytes(b"# fixture\n")
        exact = dict(ticket="slot-five-incident", claim="1" * 64, generation="2" * 64, owner="3" * 64)
        receipt = exact | dict(schema=1, reason="usage_limit_reached", profile="registered-codex-nonproject",
                               home=str(home), binary=str(self.cli), account_sha256="4" * 64)
        receipt.update({field: sha256(path.read_bytes()).hexdigest() for field, path in (
            ("launcher_sha256", self.pool / "launch.py"), ("wrapper_sha256", self.pool / "bin/codex"),
            ("context_sha256", context), ("config_sha256", config), ("binary_sha256", self.cli),
        )})
        self.save(slot5 / "provider-capacity.json", receipt)
        return slot5, exact, context

    def install_alias_and_reserve(self, **stage_options):
        self.stage_alias(**stage_options)
        self.pin_slot5()
        result = self.alias_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        for slot in (self.origin, self.slot):
            self.save(slot / "detached-reassignment-reservation.json", self.evidence)

    def alias_install(self, *options):
        return subprocess.run(
            [sys.executable, "-B", ALIAS_INSTALLER, self.pool, self.alias_stage,
             "--authorization", self.auth, *options],
            env=self.env, text=True, capture_output=True, timeout=15,
        )

    def test_staged_alias_launch_keeps_slot5_sources_pinned(self):
        self.stage_alias()
        slot5, exact, context = self.pin_slot5()
        from runpy import run_path
        selected_host = run_path(str(self.pool / "provider_capacity.py"))["selected_host"]
        pinned = tuple(json.loads(self.auth.read_text())["shared"])

        def snapshot():
            return {name: ((self.pool / name).read_bytes(), (self.pool / name).stat().st_mode,
                           (self.pool / name).stat().st_ino) for name in pinned}

        before = snapshot()
        self.assertIsNotNone(selected_host(slot5, exact, context))
        pin = """
import fcntl, pathlib, sys
with pathlib.Path('launch.lock').open('a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    print('pinned', flush=True)
    sys.stdin.read()
"""
        with subprocess.Popen([sys.executable, "-B", "-c", pin], cwd=slot5, env=self.env,
                              start_new_session=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as running:
            try:
                self.assertEqual(running.stdout.readline(), "pinned\n")
                (slot5 / "supervisor.pid").write_text(f"{running.pid}\n")
                for _ in range(2):
                    installed = self.alias_install()
                    self.assertEqual(installed.returncode, 0, installed.stderr)
                    self.assertEqual(snapshot(), before)
                    self.assertIsNotNone(selected_host(slot5, exact, context))
                for slot in (self.origin, self.slot):
                    self.save(slot / "detached-reassignment-reservation.json", self.evidence)
                ordinary = subprocess.run([self.pool / "bin/codex", "app-server", "--listen", "stdio://"],
                                          cwd=self.work, env=self.env, text=True, capture_output=True,
                                          timeout=5)
                self.assertIn("invalid native builder slot", ordinary.stderr)
                self.assertFalse((self.slot / "detached-reassignment-launch.json").exists())
                result = self.run_alias_operator_start(FIXTURE_BROKER_STOP=str(self.root / "stop"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.wait_for_alias_exit()
                self.assertTrue(Path(str(self.trace) + ".claim").exists(), result.stderr)
                [call] = [json.loads(line) for line in self.trace.read_text().splitlines()]
                self.assertEqual(call["args"][0], "app-server")
                self.assertFalse(call["inherited"])
                self.assertFalse(call["lock_env"])
                self.assertFalse(call["token_present"])
                self.assertFalse((self.slot / "provider-capacity-launch.json").exists())
                replay = self.run_alias_launcher()
                self.assertNotEqual(replay.returncode, 0)
                self.assertEqual(self.trace.read_text().count("\n"), 1)
                rolled_back = self.alias_install("--rollback")
                self.assertEqual(rolled_back.returncode, 0, rolled_back.stderr)
                self.assertTrue((self.slot / "detached-reassignment-launch.json").is_file())
                self.assertFalse((self.pool / "held-bin/codex").exists())
                self.assertEqual(snapshot(), before)
                self.assertIsNotNone(selected_host(slot5, exact, context))
            finally:
                running.stdin.close()

    def run_alias_launcher(self, **overrides):
        broker = "import subprocess,sys; sys.exit(subprocess.call(sys.argv[1:]))"
        return subprocess.run(
            [sys.executable, "-B", "-c", broker, sys.executable, "-B", self.pool / "launch-held.py", "6"],
            cwd=self.work, env={**self.env, **overrides}, start_new_session=True,
            text=True, capture_output=True, timeout=25,
        )

    def run_alias_operator_start(self, **overrides):
        fixture = """
import argparse,json,os,runpy,sys,time
from pathlib import Path
pool=Path(sys.argv[1])
sys.path.insert(0,str(pool))
import guardian
from held_alias_policy import verify_route
route=runpy.run_path(str(pool/'recover-held.py'))
slot=pool/'slot-6'
approval=verify_route(pool,slot)
identity=dict(binary=approval['binary'], public_key=approval['signer'], profile='fixture-alias',
              detached_launch_token=os.environ['TIXOLOGY_DETACHED_LAUNCH_TOKEN'])
guardian.base_env.update({name: os.environ[name] for name in
                          ('TIXOLOGY_SESSION_SOCKET','TIXOLOGY_SESSION_CAPABILITY','TIXOLOGY_ORIGIN',
                           'TIXOLOGY_PROJECT')})
try:
    if os.environ.get('FIXTURE_SIGNED_RECOVERY'):
        import detached_reassignment as recovery
        origin=pool/'slot-3'
        signing_slot=pool/'slot-1'
        head=approval['checkpoint']
        prior=json.loads((origin/'guardian-slot.json').read_text())
        checkpoint_owner='1'*64
        generation='2'*64
        receipt=dict(task_id=prior['ticket'], owner=checkpoint_owner, claim_id='3'*64,
                     operation_id=approval['operation'], handoff_operation_id=approval['operation'],
                     generation=generation, revision=2, state='held', released=True, artifact_head=None,
                     next_owner='4'*64,
                     evidence=f"Verified shared Git checkpoint: /fixture/{prior['ticket']}/{generation}/{head}.bundle (head {head}, SHA-256 {'5'*64}).")
        terminal='6'*64
        guardian.selected=lambda directory, number: dict(
            binary=approval['binary'], profile='fixture-alias',
            public_key=checkpoint_owner if directory == signing_slot else prior['owner'],
        )
        def signed(actor,*args):
            if args == ('pubkey',):
                if race := os.environ.pop('FIXTURE_OPERATOR_RACE', None):
                    Path(race).touch()
                    deadline=time.monotonic()+10
                    while not Path(race+'.go').exists() and time.monotonic()<deadline:
                        time.sleep(0.02)
                    assert Path(race+'.go').exists(), 'fixture did not release the operator'
                return actor['public_key']
            if '/receipts/' in args[-1]:
                return receipt
            return dict(receipt,protocol='detached-review-v1',supported=True)
        guardian.signed_command=signed
        guardian.signed_status=lambda *args: dict(id=prior['ticket'],path=prior['path'],status='held')
        guardian.keeper_alive=lambda *args: True
        guardian.expiry.retired=lambda *args: True
        guardian.expiry.prior_binding=lambda *args: True
        guardian.expiry.settled=lambda *args: True
        recovery.retained_terminal_activity=lambda *args: [{'sha256': terminal}]
        options=argparse.Namespace(original_slot=3,destination_slot=6,successor_slot=1,
                                   original_head=head,generation=prior['generation'],operation=approval['operation'],
                                   successor_generation=generation,successor_owner=checkpoint_owner,
                                   successor_claim=receipt['claim_id'],successor_head=head,revision=2,
                                   successor_next_owner=receipt['next_owner'],terminal_row_sha256=[terminal],
                                   check=bool(os.environ.get('FIXTURE_RECOVERY_CHECK')),
                                   activity_ticket=None,sequence=None,row_sha256=None)
        print(json.dumps(route['recover_alias'](pool,options,11)))
    else:
        print(route['start_alias'](guardian,slot,6,identity,approval))
finally:
    if stop := os.environ.get('FIXTURE_BROKER_STOP'):
        Path(stop).touch()
"""
        return subprocess.run(
            [sys.executable, "-B", "-c", fixture, self.pool], cwd=self.work,
            env={**self.env, **overrides}, text=True, capture_output=True, timeout=30,
        )

    def test_alias_operator_start_and_bound_rollover(self):
        self.stage_alias()
        self.pin_slot5()
        self.loop.rmdir()
        (self.slot / "activity-state").mkdir(mode=0o700)
        (self.pool / "slot-1").mkdir(mode=0o700)
        self.git("worktree", "add", "-q", "--detach", str(self.origin / "work"), "HEAD")
        self.save(self.origin / "guardian-slot.json", dict(
            ticket=self.approval["ticket"], path="/task/fixture/", owner=SIGNER,
            generation=self.approval["generation"], expires_at=1, claim="9" * 64, supervisor_pid=123,
            worktree=self.git("rev-parse", "--absolute-git-dir", cwd=self.origin / "work"),
        ))
        (self.origin / "supervisor.pid").write_text("123\n")
        self.save(self.origin / "active.json", {})
        installed = self.alias_install()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        check = self.run_alias_operator_start(FIXTURE_SIGNED_RECOVERY="1", FIXTURE_RECOVERY_CHECK="1")
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(json.loads(check.stdout)["successor_head"], self.approval["checkpoint"])
        self.assertFalse((self.slot / "detached-reassignment-reservation.json").exists())
        race = self.root / "operator-signed-check"
        with ThreadPoolExecutor(max_workers=1) as executor:
            first = executor.submit(self.run_alias_operator_start, FIXTURE_SIGNED_RECOVERY="1",
                                    FIXTURE_ALIAS_CLAIM="1", FIXTURE_OPERATOR_RACE=str(race))
            try:
                deadline = time.monotonic() + 10
                while not race.exists() and not first.done():
                    self.assertLess(time.monotonic(), deadline, "first operator did not reach signed checks")
                    time.sleep(0.02)
                self.assertTrue(race.exists(), first.result().stderr if first.done() else "")
                competing = self.run_alias_operator_start(FIXTURE_SIGNED_RECOVERY="1")
                self.assertNotEqual(competing.returncode, 0)
                self.assertIn("BlockingIOError", competing.stderr)
                self.assertFalse((self.slot / "detached-reassignment-reservation.json").exists())
            finally:
                race.with_suffix(".go").touch()
            result = first.result()
        self.assertEqual(result.returncode, 0, result.stderr + (self.slot / "worker.err").read_text())
        pid = json.loads(result.stdout)["supervisor_pid"]
        self.assertEqual(pid, int((self.slot / "supervisor.pid").read_text()))
        self.assertEqual((self.origin / "detached-reassignment-reservation.json").read_bytes(),
                         (self.slot / "detached-reassignment-launch.json").read_bytes())
        self.wait_for_alias_exit()
        calls = [json.loads(line) for line in self.trace.read_text().splitlines()]
        self.assertEqual([line["args"][0] for line in calls], ["app-server", "app-server", "-a"],
                         (self.slot / "worker.err").read_text())
        self.assertTrue(all(line["group"] == pid for line in calls))
        self.assertTrue(all(not (line["inherited"] or line["lock_env"] or line["token_present"])
                            for line in calls))
        self.assertEqual(json.loads((self.slot / "active.json").read_text())["ticket"], "new-ticket")
        self.assertFalse((self.slot / "provider-capacity-launch.json").exists())
        self.assertFalse((self.slot / "provider-capacity.json").exists())

    def wait_for_alias_exit(self):
        deadline = time.monotonic() + 10
        with (self.slot / "launch.lock").open("r") as held:
            while True:
                try:
                    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    self.assertLess(time.monotonic(), deadline, (self.slot / "worker.err").read_text())
                    time.sleep(0.03)
                else:
                    break
        group = int((self.slot / "supervisor.pid").read_text())
        while True:
            try:
                os.killpg(group, 0)
            except ProcessLookupError:
                break
            self.assertLess(time.monotonic(), deadline, "fixture broker has not exited")
            time.sleep(0.03)

    def test_alias_operator_refuses_missing_readback_and_preserves_admission(self):
        self.install_alias_and_reserve()
        result = self.run_alias_operator_start(FIXTURE_FAIL_PROBE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("held provider start was not confirmed", result.stderr)
        self.assertFalse((self.slot / "held-alias-ready.json").exists())
        self.assertEqual(json.loads((self.slot / "detached-reassignment-launch.json").read_text()),
                         self.evidence)
        self.assertEqual(json.loads((self.slot / "detached-reassignment-reservation.json").read_text()),
                         self.evidence)
        self.assertNotEqual(self.run_alias_launcher().returncode, 0)

    def test_alias_waits_for_operator_confirmation_before_claiming(self):
        self.install_alias_and_reserve()
        result = self.run_alias_launcher()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("alias startup confirmation is missing", result.stderr)
        self.assertTrue((self.slot / "held-alias-ready.json").is_file())
        self.assertFalse((self.slot / "held-alias-confirmed.json").exists())
        self.assertFalse(Path(str(self.trace) + ".claim").exists())
        self.assertEqual(json.loads((self.slot / "detached-reassignment-launch.json").read_text()),
                         self.evidence)

    def test_alias_old_transport_refuses_before_admission(self):
        self.install_alias_and_reserve(old_transport=True)
        result = self.run_alias_launcher()
        self.assertIn("invalid native held provider descriptor", result.stderr)
        self.assertFalse((self.slot / "detached-reassignment-launch.json").exists())
        self.assertFalse(self.trace.exists())

    def test_alias_refuses_drift_busy_slot_and_wrong_signer_before_admission(self):
        self.install_alias_and_reserve()
        admission = self.slot / "detached-reassignment-launch.json"
        wrapper = self.pool / "held-bin/codex"
        hook = self.installed / "scripts/turn-update.py"
        for path, error in ((hook, "plugin differs"), (wrapper, "source digests differ")):
            with self.subTest(path=path.name):
                data = path.read_bytes()
                path.write_bytes(data + b"\n# fixture drift\n")
                self.assertIn(error, self.run_alias_launcher().stderr)
                self.assertFalse(admission.exists())
                path.write_bytes(data)
        wrapper.rename(wrapper.with_name("saved-codex"))
        wrapper.symlink_to("saved-codex")
        self.assertNotEqual(self.run_alias_launcher().returncode, 0)
        self.assertFalse(admission.exists())
        wrapper.unlink()
        wrapper.with_name("saved-codex").rename(wrapper)
        with (self.slot / "launch.lock").open("a") as locked:
            fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIn("BlockingIOError", self.run_alias_launcher().stderr)
            self.assertNotEqual(self.alias_install("--rollback").returncode, 0)
            self.assertFalse(admission.exists())
        pid = self.slot / "supervisor.pid"
        pid.write_text(f"{os.getpid()}\n")
        self.assertIn("already has supervisor", self.run_alias_launcher().stderr)
        self.assertFalse(admission.exists())
        pid.unlink()
        self.assertIn("signer differs", self.run_alias_launcher(FIXTURE_SIGNER="1" * 64).stderr)
        self.assertFalse(admission.exists())
        wrong_cli = self.root / "wrong-cli"
        wrong_cli.symlink_to(self.root / "fake-executor")
        self.assertIn("broker binary differs",
                      self.run_alias_launcher(TIXOLOGY_TURN_BINARY=str(wrong_cli)).stderr)
        self.assertFalse(admission.exists())
        (self.work / "fixture-untracked").touch()
        self.assertIn("differs from its approved checkpoint", self.run_alias_launcher().stderr)
        self.assertFalse(admission.exists())
        self.assertFalse(self.trace.exists())

    def test_alias_refuses_missing_or_different_checkpoint_evidence(self):
        self.install_alias_and_reserve()
        admission = self.slot / "detached-reassignment-launch.json"
        reservation = self.origin / "detached-reassignment-reservation.json"
        reservation.unlink()
        self.assertIn("detached-reassignment-reservation.json", self.run_alias_launcher().stderr)
        self.assertFalse(admission.exists())
        for slot in (self.origin, self.slot):
            self.save(slot / reservation.name, self.evidence | {"successor_head": "0" * 40})
        self.assertIn("reservations differ", self.run_alias_launcher().stderr)
        self.assertFalse(admission.exists())
        self.assertFalse(self.trace.exists())

    def test_shared_upgrade_requires_completed_alias_rollback(self):
        self.stage_alias()
        self.pin_slot5()
        installed = self.alias_install()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        alias_auth = self.auth
        self.auth = self.root / "shared-approval.json"
        self.save(self.auth, {key: self.approval[key] for key in (
            "original_slot", "destination", "ticket", "generation", "signer", "operation", "binary",
        )} | {"transport": {
            name: sha256((SCRIPTS / name).read_bytes()).hexdigest()
            for name in ("agent-launch.py", "codex_preflight.py")
        }})
        self.save(self.preimages, {name: sha256((self.pool / name).read_bytes()).hexdigest()
                                   for name in self.files})
        refused = self.install()
        self.assertIn("finish the held alias rollback", refused.stderr)
        self.auth, shared_auth = alias_auth, self.auth
        rolled_back = self.alias_install("--rollback")
        self.assertEqual(rolled_back.returncode, 0, rolled_back.stderr)
        self.auth = shared_auth
        installed = self.install()
        self.assertEqual(installed.returncode, 0, installed.stderr)

    def test_alias_install_and_rollback_resume_and_refuse_drift(self):
        self.stage_alias()
        self.pin_slot5()
        existing = self.pool / "held-bin"
        existing.mkdir(mode=0o700)
        refused = self.alias_install()
        self.assertIn("already exists outside the transaction", refused.stderr)
        self.assertTrue(existing.is_dir())
        existing.rmdir()
        interrupted = """
from pathlib import Path
from runpy import run_path
import sys
code = run_path(sys.argv[1])
update = code['update']
pool, bundle, approval = map(Path, sys.argv[2:5])
rollback = sys.argv[5] == 'rollback'
publish = code['publish']
sync = code['sync']
def interrupt_after_publish(path, data, mode, **options):
    publish(path, data, mode, **options)
    if path == pool / 'launch-held.py':
        raise InterruptedError('fixture interrupted after publication')
def interrupt_after_unlink(path):
    sync(path)
    if path == pool / 'slot-6':
        raise InterruptedError('fixture interrupted after unlink')
if rollback:
    update.__globals__['sync'] = interrupt_after_unlink
else:
    update.__globals__['publish'] = interrupt_after_publish
update(pool, bundle, approval, rollback)
"""
        def interrupt(phase):
            result = subprocess.run(
                [sys.executable, "-B", "-c", interrupted, ALIAS_INSTALLER, self.pool,
                 self.alias_stage, self.auth, phase],
                env=self.env, text=True, capture_output=True, timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("fixture interrupted after", result.stderr)

        interrupt("install")
        ledger = self.pool / ".held-alias-rollback"
        self.assertEqual(json.loads(ledger.read_text())["phase"], "installing")
        approval_digest = sha256(self.auth.read_bytes()).hexdigest()
        pending = self.pool / f".rollover-held.py.{approval_digest}.pending"
        pending.write_bytes(b"fixture partial write")
        pending.chmod(0o600)
        installed = self.alias_install()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        self.assertFalse(pending.exists())
        launch = self.pool / "launch-held.py"
        data = launch.read_bytes()
        launch.write_bytes(data + b"\n# unapproved\n")
        refused = self.alias_install("--rollback")
        self.assertIn("unapproved held alias file", refused.stderr)
        self.assertTrue(launch.exists())
        launch.write_bytes(data)
        interrupt("rollback")
        self.assertEqual(json.loads(ledger.read_text())["phase"], "rolling-back")
        self.assertNotEqual(self.alias_install().returncode, 0)
        (self.pool / "slot-5/provider-capacity.json").unlink()
        rolled_back = self.alias_install("--rollback")
        self.assertEqual(rolled_back.returncode, 0, rolled_back.stderr)
        self.assertFalse(ledger.exists())
        self.assertFalse(launch.exists())

    def test_install_rejects_live_slot5_and_source_drift(self):
        slot5 = self.pool / "slot-5"
        slot5.mkdir()
        with subprocess.Popen([sys.executable, "-B", "-c", "import sys; sys.stdin.read()"],
                              start_new_session=True, stdin=subprocess.PIPE) as running:
            try:
                pid = slot5 / "supervisor.pid"
                pid.write_text(f"{running.pid}\n")
                result = self.install()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("slot-5 still pins", result.stderr)
            finally:
                running.stdin.close()
        pid.unlink()
        original = self.pool / "bin/codex"
        original.write_bytes(original.read_bytes() + b"# drift\n")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unapproved held provider preimage", result.stderr)
        self.assertFalse((self.pool / "held_provider.py").exists())

    def test_install_rejects_launch_lock_before_pid_publication(self):
        slot5 = self.pool / "slot-5"
        slot5.mkdir()
        with (slot5 / "launch.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("slot-5 launch lock is held", result.stderr)
        self.assertFalse((self.pool / "held_provider.py").exists())

    def test_rollback_does_not_require_the_old_scoped_binary(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.cli.unlink()
        result = self.install("--rollback")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.slot / "held-provider-authorization.json").exists())

    def test_interrupted_install_and_rollback_resume(self):
        from runpy import run_path
        from unittest.mock import patch

        namespace = run_path(str(INSTALLER))
        update = namespace["update"]
        installer = namespace["installer"]
        replace = installer.replace
        hashes = json.loads(self.preimages.read_text())
        original = {name: installer.source_file(self.pool / name) for name in self.files}
        for rollback in (False, True):
            with self.subTest(rollback=rollback):
                def interrupt_after_write(path, content, mode):
                    replace(path, content, mode)
                    if path.name == "rollover.py":
                        raise InterruptedError("fixture interrupted after publishing rollover")

                with patch.object(installer, "replace", side_effect=interrupt_after_write):
                    with self.assertRaises(InterruptedError):
                        update(self.pool, self.approval, hashes, rollback)
                result = self.install(*(["--rollback"] if rollback else []))
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(original, {name: installer.source_file(self.pool / name)
                                    for name in self.files})
        self.assertFalse((self.pool / ".held-provider-rollback").exists())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--plugin", type=Path)
    parser.add_argument("--unpatched", action="store_true")
    args, extra = parser.parse_known_args()
    PATCHED = not args.unpatched
    if args.plugin:
        PLUGIN = args.plugin.resolve(strict=True)
        if not PLUGIN.is_relative_to(ROOT) or not (PLUGIN / "scripts/agent-launch.py").is_file():
            parser.error("supply the fresh source-only agent-turn installation in this worktree")
    if args.source is not None:
        SOURCE = args.source.resolve(strict=True)
        if not SOURCE.is_relative_to(ROOT):
            parser.error("supply a source-only fixture within this worktree")
        for name in (*REQUIRED_SOURCES, *OPTIONAL_SOURCES):
            path = SOURCE / name
            if name in OPTIONAL_SOURCES and not os.path.lexists(path):
                continue
            if not path.is_file() or path.resolve() != path:
                parser.error(f"missing regular source-only fixture file: {name}")
    unittest.main(argv=[__file__, *extra])
