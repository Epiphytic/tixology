"""Exercise scoped queue admission and restart with an isolated process tree."""
from hashlib import sha256
import json
import os
import pty
from pathlib import Path
import subprocess
import signal
import sys
import time
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts/role_standby.py"


class Standby(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.plan = self.root / "plan.json"
        self.roles = []
        for i, stage in enumerate(("build", "review", "integration", "proposal"), 1):
            cwd = self.root / stage
            cwd.mkdir()
            self.roles.append(dict(stage=stage, workspace=str(cwd), signer=f"{i:064x}"))
        self.config = dict(phase="sprint", roles=self.roles, age_seconds=60)
        self.tix = self.root / "tix"
        self.host = self.root / "claude"
        self.executable(self.tix, """
import json, os, pathlib, sys
p = pathlib.Path.cwd()
stage = p.name
role = 'https://tixology.dev/workflows/reviewed-build#' + {
    'build':'builder', 'review':'technical-reviewer', 'integration':'integrator', 'proposal':'proposal',
}[stage]
args = sys.argv[1:]
assert not os.getenv("TIXOLOGY_PROFILE") and not os.getenv("TIXOLOGY_LEASE_TOKEN")
with (p / 'calls').open('a') as log:
    print(json.dumps(args), file=log)
if args[:2] == ['session','run']:
    os.execv(sys.executable,[sys.executable,*args[args.index('--')+2:]])
elif args == ['session','check']:
    pass
elif args == ['pubkey']:
    print(f"{['build','review','integration','proposal'].index(stage)+1:064x}")
elif args[:2] == ['approvals','list']:
    print(json.dumps({'proposals': [] if (p/'done').exists() else [{'id':'change'}], 'next':None}))
elif args[:2] == ['approvals','show']:
    print(json.dumps(dict(id=args[-1],reviewer=f'{4:064x}',outcome='approved')))
elif args == ['request','GET','/tasks/intake-capabilities']:
    capabilities = {'execution_brief':'execution-brief-v1'}
    if (p / 'execution_brief').exists():
        capabilities.update(managed_execution_brief='execution-brief-v1', project='fixture')
    print(json.dumps(capabilities))
elif args[:2] == ['request','GET'] and args[2].endswith('/execution-brief'):
    print((p / 'execution_brief').read_text())
elif args[:2] == ['request','POST'] and args[2].endswith('/dispatch-repair'):
    body=json.load(sys.stdin)
    assert body['role']==role and body['lease_event_id']=='b'*64 and body['lease_generation']==1
    assert body['work_revision']==7 and body['workflow_digest']=='a'*64
    assert body['reason'] in {'worker_exited','artifact_delivery_failed','stale_workflow_step','expired'}
    with (p/'repairs').open("a") as log:
        print(json.dumps(body), file=log)
    print(json.dumps(body))
elif args[:2] == ['request','POST']:
    assert args[2]=='/phases/sprint/schedule/listeners'
    assert json.load(sys.stdin)==dict(stage=stage,seconds=90)
    print(json.dumps(dict(stage=stage,expires_at=4102444800000000)))
elif args[0]=='comment':
    print('{}')
elif args[0] == 'ready':
    assert args[args.index('--phase')+1] == 'sprint'
    assert args[args.index('--stage')+1] == stage
    print(json.dumps({'tasks':[] if (p/'done').exists() else [
        dict(task_id=k,stage=stage,queued_at=1,step=dict(expected_generation=0),work_revision=7,workflow_digest='a'*64)
        for k in ('blocked','current')], 'cursor':'42'}))
elif args[0] == 'claim-next':
    if '--task' not in args:
        assert args[args.index('--phase')+1]=='sprint'
        assert args[args.index('--stage')+1]==stage
        if not (p/'arrival').exists():
            print(json.dumps(dict(task_id=None,lease=None)))
            sys.exit(0)
        task='just-arrived'
    else:
        task = args[args.index('--task')+1]
    assert int(args[args.index('--lease-seconds')+1]) <= 300
    if task=='blocked':
        sys.exit(1)
    print(json.dumps(dict(task_id=task,work_revision=7,workflow_digest='a'*64,stage=stage,role=role,lease={'generation':1,'event_id':'b'*64})))
elif args[:2] == ['workflow','status']:
    finished = (p/'done').exists()
    step = {'lease_generation':1,'lease_event_id':'b'*64,'lease_expires_at':4102444800000000,'role':role,
            'route':'/tasks/current/workflow/attempts/1/submit','unavailable':None}
    transitions = dict(build='submit',review='approve-technical',integration='integrate')
    receipts = [dict(event_id='b'*64, sequence=1)]
    if finished:
        receipts.append(dict(event_id='c'*64,sequence=2,transition=transitions[stage]+'-transition',work_revision=7,workflow_digest='a'*64))
    print(json.dumps({'receipts':receipts,'task_id':args[-1], 'workflow':{'digest':'a'*64},'work_revision':7,
                      'state':'done' if finished else 'building','steps':[] if finished else [step]}))
else:
    sys.exit(2)
""")
        self.executable(self.host, """
from pathlib import Path
import sys
assert '-p' in sys.argv
assert not Path('done').exists()
Path('done').write_text(sys.argv[-1])
""")

    def executable(self, path, body):
        path.write_text('#!' + sys.executable + '\n' + body)
        path.chmod(0o700)

    def invoke(self, *flags, stdin=subprocess.DEVNULL, **extra):
        self.plan.write_text(json.dumps(self.config))
        return subprocess.run(
            [sys.executable, SCRIPT, self.plan, '--once', *flags],
            capture_output=True, text=True, timeout=15, stdin=stdin,
            env=dict(PATH=str(self.root)+':'+os.environ['PATH'], HOME=str(self.root),
                     TIXOLOGY_PROFILE='operator', TIXOLOGY_LEASE_TOKEN='not-for-workers', **extra),
        )

    def multi_builder(self):
        second = self.root / "second" / "build"
        second.mkdir(parents=True)
        self.roles.append(dict(stage="build", workspace=str(second), signer=f"{5:064x}"))
        self.executable(self.tix, """
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
root = Path(os.environ['HOME'])
if not os.getenv('TIXOLOGY_PROFILE'):
    assert not any(name.startswith('TIXOLOGY_SESSION_') for name in os.environ)
    assert str(root / 'operator-bin') not in os.environ['PATH'].split(os.pathsep)
    assert 'TIXOLOGY_LEASE_TOKEN' not in os.environ
    prompt = ['--no-prompt'] if sys.platform == 'darwin' else []
    assert args[:args.index('--')] == ['session', 'run', *prompt]
    Path('launched').touch()
    sys.exit(0)
with (root / 'operator').open('a') as stream:
    print(json.dumps(args[:3]), file=stream)
if args[:2] == ['session', 'run']:
    if sys.stdin.isatty() or sys.platform != 'darwin':
        assert args[2] == '--'
    else:
        assert args[2:4] == ['--no-prompt', '--']
    assert not os.getenv('TIXOLOGY_SESSION_SOCKET')
    if (root / 'deny').exists():
        sys.exit(1)
    for name in ('SOCKET', 'CAPABILITY', 'INVENTORY'):
        os.environ['TIXOLOGY_SESSION_' + name] = 'fixture'
    bindir = root / 'operator-bin'
    bindir.mkdir(exist_ok=True)
    (bindir / 'tix').symlink_to(root / 'tix')
    os.environ['TIXOLOGY_SESSION_SOCKET'] = str(bindir / 'sock')
    os.environ['PATH'] = str(bindir) + os.pathsep + os.environ['PATH']
    os.execv(sys.executable, [sys.executable, *args[args.index('--')+2:]])
if args == ['session','check']:
    sys.exit(0 if os.getenv('TIXOLOGY_SESSION_SOCKET') in ('fixture', str(root/'operator-bin/sock')) else 1)
assert os.getenv('TIXOLOGY_SESSION_SOCKET') in ('fixture', str(root/'operator-bin/sock'))
if (root / 'fail').exists():
    sys.exit(1)
if args == ['request','GET','/phases/sprint/schedule']:
    print(json.dumps(dict(scaling=dict(active_scopes=[]))))
else:
    assert args[:3] == ['request','POST','/phases/sprint/schedule/scaling']
    print(json.dumps(dict(at=1, next=2, limit=1, active=0, productive=0, reason='hold')))
""")

    def test_multiple_builders_wait_for_signed_scaling_before_dispatch(self):
        self.multi_builder()
        (self.root/'fail').touch()
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("scaling_unavailable", result.stdout)
        self.assertFalse(any((Path(role["workspace"]) / "launched").exists() for role in self.roles))

    def test_multi_builder_preflights_once_and_isolates_role_signers(self):
        self.multi_builder()
        for inherited in (False, True):
            with self.subTest(inherited=inherited):
                session = {"TIXOLOGY_SESSION_" + name: "fixture"
                           for name in ("SOCKET", "CAPABILITY", "INVENTORY")} if inherited else {}
                result = self.invoke(**session)
                self.assertEqual(result.returncode, 0, result.stderr)
                log = self.root / 'operator'
                calls = [json.loads(line) for line in log.read_text().splitlines()]
                flag = "--no-prompt" if sys.platform == "darwin" else "--"
                self.assertEqual(calls, ([] if inherited else [["session", "run", flag]]) +
                                 [["session", "check"], ["request", "GET", "/phases/sprint/schedule"],
                                  ["request", "POST", "/phases/sprint/schedule/scaling"]])
                log.unlink()
                for role in self.roles:
                    (Path(role["workspace"]) / "launched").unlink()

    def test_attended_operator_can_approve_once_in_a_terminal(self):
        self.multi_builder()
        master, slave = pty.openpty()
        try:
            result = self.invoke(stdin=slave)
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root / 'operator').read_text().splitlines()
        self.assertEqual(json.loads(calls[0]), ["session", "run", "--"])
        for role in self.roles:
            self.assertTrue((Path(role["workspace"]) / "launched").exists())

    def test_incomplete_or_expired_session_never_falls_back(self):
        self.multi_builder()
        for session in (dict(TIXOLOGY_SESSION_INVENTORY="orphan"),
                        dict(TIXOLOGY_SESSION_SOCKET="expired", TIXOLOGY_SESSION_CAPABILITY="fixture",
                             TIXOLOGY_SESSION_INVENTORY="fixture")):
            result = self.invoke(**session)
            self.assertNotEqual(result.returncode, 0)
            log = self.root / 'operator'
            if log.exists():
                self.assertNotIn('"run"', log.read_text())
                self.assertNotIn('"request"', log.read_text())
                log.unlink()
        (self.root / "deny").touch()
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertFalse(any((Path(role["workspace"]) / "launched").exists() for role in self.roles))

    def test_roles_start_separately_and_never_reclaim_finished_work(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        authorized = [row for line in result.stdout.splitlines()
                      if (row := json.loads(line))["state"] == "assignment_authorized"]
        self.assertEqual({row["stage"] for row in authorized}, {"build", "review", "integration"})
        self.assertTrue(all(len(row["attempt"]) == 32 for row in authorized))
        for role in self.roles:
            path = Path(role['workspace'])
            prompt = (path/'done').read_text()
            self.assertIn('change' if role['stage']=='proposal' else 'current',prompt)
            if role['stage'] != 'proposal':
                self.assertIn('blocked', (path/'calls').read_text())
                self.assertIn('7', prompt)
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('idle', result.stdout)

    def write_brief(self, *, event="b" * 64):
        work = self.root / "build"
        role = "https://tixology.dev/workflows/reviewed-build#builder"
        step = dict(role=role, lease_generation=1, lease_event_id=event, unavailable=None,
                    route="/tasks/current/workflow/attempts/1/start", lease_expires_at=4102444800000000)
        document = {"description": "requirement starts " + "λ" * (255 * 1024) + " complete required source"}
        payload = dict(format="execution-brief-v1", project="fixture", generation=1, revision=7,
                       task=dict(id="current", document=document, status="claimed"), progress={},
                       rules=[], policy=dict(ready=True, requirements=[], conflicts=[], missing_permissions=[]),
                       references=[], dependencies=[], pending_changes=[], blockers=[], verification=[],
                       state=None, review="pending", input_revisions={"pinned": 7},
                       workflow=dict(authority="managed-workflow", workflow_digest="a" * 64,
                                     role=role, lease_generation=1, lease_event_id=event,
                                     lease_expires_at=step["lease_expires_at"], steps=[step]))
        wire = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        envelope = {"payload": payload, "sha256": sha256(wire.encode()).hexdigest()}
        (work / "execution_brief").write_text(json.dumps(envelope))
        return work, wire

    def test_managed_brief_arrives_once_before_planning(self):
        self.config["roles"] = self.roles[:1]
        work, wire = self.write_brief()
        self.executable(self.host, """
from pathlib import Path
import sys
assert sys.argv[-1] == '-p'
Path('done').write_text(sys.stdin.read())
""")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((work / "done").read_text().count(wire), 1)
        self.assertNotIn("Read the current signed state first", (work / "done").read_text())
        calls = [json.loads(line) for line in (work / "calls").read_text().splitlines()]
        self.assertEqual(calls.count(["request", "GET", "/tasks/current/execution-brief"]), 1)

    def test_managed_brief_with_changed_fence_retains_claim_without_launch_or_retry(self):
        self.config["roles"] = self.roles[:1]
        work, _ = self.write_brief(event="e" * 64)
        for _ in range(2):
            result = self.invoke()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("brief_held", result.stdout)
            self.assertFalse((work / "done").exists())
        self.assertEqual(len(list(self.root.glob("*.claim"))), 1)
        calls = [json.loads(line) for line in (work / "calls").read_text().splitlines()]
        self.assertEqual(calls.count(["request", "GET", "/tasks/current/execution-brief"]), 1)
        self.assertEqual(sum("--task" in call and call[-3] == "current" for call in calls), 1)

    def test_proposal_needs_signed_outcome_after_disappearing(self):
        self.config['roles'] = self.roles[3:]
        self.tix.write_text(self.tix.read_text().replace("outcome='approved'", "outcome=None"))
        result = self.invoke()
        self.assertIn("missing_decision", result.stdout)
        self.assertNotIn("settled", result.stdout)
        self.assertEqual(len(list(self.root.glob("*.pending"))), 1)
        self.tix.write_text(self.tix.read_text().replace("outcome=None", "outcome='stale'"))
        result = self.invoke("--recover-only")
        self.assertIn('"outcome": "stale"', result.stdout)
        self.assertIn(f"{4:064x}", result.stdout)
        self.assertFalse(list(self.root.glob("*.pending")))

    def test_missing_role_and_unstarted_ticket_are_visible(self):
        self.config['roles'] = self.roles[:1]
        result = self.invoke()
        self.assertIn('"never_started"', result.stdout)
        self.assertIn('"listener_missing"', result.stdout)
        self.assertIn('"stage": "review"', result.stdout)

    def test_recovery_reattaches_exact_claim_without_reclaiming(self):
        self.config['roles'] = self.roles[:1]
        self.executable(self.host, "raise SystemExit(7)")
        initial = self.invoke()
        self.assertIn("stalled", initial.stdout)
        calls = self.root / "build/calls"
        self.assertIn("dispatch-repair", calls.read_text())
        calls.unlink()
        self.executable(self.host, "from pathlib import Path;Path('done').touch()")
        resumed = self.invoke('--recover-only')
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertTrue((self.root/'build/done').exists())
        self.assertNotIn('claim-next', calls.read_text())

    def test_signed_claim_for_the_wrong_role_never_starts_a_host(self):
        self.config["roles"] = self.roles[:1]
        source = self.tix.read_text().replace("role=role,lease=", "role='https://tixology.dev/workflows/reviewed-build#technical-reviewer',lease=")
        source = source.replace("'role':role,", "'role':'https://tixology.dev/workflows/reviewed-build#technical-reviewer',")
        self.tix.write_text(source)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("role", result.stderr)
        self.assertFalse((self.root / "build/done").exists())
        self.assertNotIn("assignment_authorized", result.stdout)

    def test_recovery_fences_changed_generation(self):
        self.config['roles'] = self.roles[:1]
        self.executable(self.host, "raise SystemExit(7)")
        self.invoke()
        self.tix.write_text(self.tix.read_text().replace("'lease_generation':1", "'lease_generation':2"))
        self.executable(self.host, "from pathlib import Path;Path('done').touch()")
        resumed = self.invoke('--recover-only')
        self.assertIn('stranded', resumed.stdout)
        self.assertFalse((self.root/'build/done').exists())

    def test_restarts_lost_listener_and_rechecks_backlog(self):
        self.config['roles'] = self.roles[3:]
        self.plan.write_text(json.dumps(self.config))
        self.tix.write_text(self.tix.read_text().replace("    pass", """    if not (p/'disconnect').exists():
        (p/'disconnect').touch()
        sys.exit(2)"""))
        process = subprocess.Popen(
            [sys.executable, SCRIPT, self.plan], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=dict(PATH=str(self.root)+':'+os.environ['PATH'], HOME=str(self.root)),
        )
        try:
            limit = time.monotonic() + 5
            while not (self.root/'proposal/done').exists() and process.poll() is None and time.monotonic()<limit:
                time.sleep(.05)
            self.assertTrue((self.root/'proposal/done').exists())
        finally:
            if process.poll() is None:
                process.terminate()
            out, err = process.communicate(timeout=10)
        self.assertIn("listener_exited", out)
        self.assertEqual(process.returncode, 0, err)

    def test_stall_does_not_launch_again_on_ordinary_poll(self):
        self.config['roles'] = self.roles[:1]
        self.executable(self.host, """
from pathlib import Path
with Path('starts').open('a') as stream:
    print('called', file=stream)
raise SystemExit(7)
""")
        self.invoke()
        self.invoke()
        self.assertEqual((self.root/'build/starts').read_text().count('called'),1)

    def test_stranded_claim_is_preserved_and_another_ticket_can_start(self):
        self.config['roles'] = self.roles[:1]
        self.executable(self.host, "raise SystemExit(7)")
        self.invoke()
        self.tix.write_text(self.tix.read_text().replace("'lease_generation':1",
            "'lease_generation':2 if args[-1]=='current' else 1").replace("('blocked','current')","('other',)"))
        self.executable(self.host, "from pathlib import Path; Path('done').touch()")
        self.invoke()
        self.invoke()
        self.assertTrue((self.root/'build/done').exists())
        self.assertEqual(len(list(self.root.glob("*.stranded"))),1)

    def test_listener_and_expiry_alert_do_not_count_as_work(self):
        self.config["roles"] = self.roles[:1]
        (self.root/'build/done').touch()
        self.tix.write_text(self.tix.read_text().replace("'cursor':'42'",
            "'cursor':'42','expiry_alerts':[dict(task_id='stuck',role=stage,expired_leases=3)]"))
        for _ in range(2):
            result = self.invoke()
            self.assertIn('"expiry_limit"', result.stdout)
            self.assertIn('"idle"', result.stdout)
            self.assertNotIn('"active"', result.stdout)
        calls = (self.root/'build/calls').read_text()
        self.assertIn("schedule/listeners", calls)
        self.assertEqual(calls.count('"comment"'), 1)

    def test_missing_integration_observation_does_not_starve_next_task(self):
        self.config["roles"] = self.roles[2:3]
        self.tix.write_text(self.tix.read_text().replace("queued_at=1,",
            "queued_at=1,requires_provider_observation=k=='blocked',"))
        result = self.invoke()
        self.assertIn("provider_observation_required", result.stdout)
        self.assertTrue((self.root/'integration/done').exists())

    def test_lost_repair_response_retries_exact_operation_without_relaunch(self):
        self.config['roles'] = self.roles[:1]
        self.executable(self.host, "raise SystemExit(7)")
        self.tix.write_text(self.tix.read_text().replace("    print(json.dumps(body))",
            "    if not (p/'lost').exists(): (p/'lost').touch();sys.exit(1)\n    print(json.dumps(body))"))
        self.assertIn("report_failed", self.invoke().stdout)
        self.assertIn("stalled", self.invoke().stdout)
        first, second = map(json.loads, (self.root/'build/repairs').read_text().splitlines())
        self.assertEqual(first, second)
        self.assertTrue(first["operation_key"])
        self.assertEqual(first["reason"], "worker_exited")

    def test_no_steps_is_not_a_handoff(self):
        self.config["roles"] = self.roles[:1]
        self.tix.write_text(self.tix.read_text().replace("'receipts':receipts", "'receipts':receipts[:1]"))
        result = self.invoke()
        self.assertIn('"stranded"', result.stdout)
        self.assertNotIn('"advanced"', result.stdout)
        self.assertIn('dispatch-repair', (self.root/'build/calls').read_text())

    def test_builder_exits_with_artifact_receipt(self):
        self.config["roles"] = self.roles[:1]
        result = self.invoke()
        self.assertIn('"exited_with_artifact"', result.stdout)
        self.assertFalse(list(self.root.glob("*.claim")))

    def test_listener_exits_when_supervisor_is_lost(self):
        self.config["roles"] = self.roles[:1]
        self.plan.write_text(json.dumps(self.config))
        self.executable(self.host, """
import os, time
from pathlib import Path
Path("group").write_text(str(os.getpgrp()))
time.sleep(15)
""")
        group = self.root / "build/group"
        for sig in (signal.SIGKILL, signal.SIGHUP):
            with self.subTest(signal=sig):
                group.unlink(missing_ok=True)
                for claim in self.root.glob("*.claim"):
                    claim.unlink()
                supervisor = subprocess.Popen([sys.executable, SCRIPT, self.plan],
                    env=dict(PATH=str(self.root)+':'+os.environ['PATH'], HOME=str(self.root)),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    deadline = time.monotonic() + 5
                    while not group.exists() and time.monotonic() < deadline:
                        time.sleep(.05)
                    pgid = int(group.read_text())
                    self.assertNotEqual(pgid, os.getpgrp())
                    supervisor.send_signal(sig)
                    supervisor.wait(timeout=6)
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        rows = subprocess.check_output(
                            ["ps", "-axo", "pgid=,stat="], text=True).splitlines()
                        if not any(int(group_id) == pgid and "Z" not in status
                                   for group_id, status in (row.split() for row in rows)):
                            break
                        time.sleep(.05)
                    else:
                        os.killpg(pgid, signal.SIGKILL)
                        self.fail("orphaned worker group")
                finally:
                    if supervisor.poll() is None:
                        supervisor.terminate()
                        supervisor.wait(timeout=6)

    def test_replacement_claim_is_not_never_started(self):
        self.config["roles"] = self.roles[:1]
        self.tix.write_text(self.tix.read_text().replace("expected_generation=0", "expected_generation=1"))
        result = self.invoke()
        self.assertIn('"retry_eligible"', result.stdout)
        self.assertNotIn('"never_started"', result.stdout)

    def test_local_clock_cannot_expire_live_claim(self):
        self.config["roles"] = self.roles[:1]
        self.executable(self.host, "raise SystemExit(7)")
        self.invoke()
        self.tix.write_text(self.tix.read_text().replace("'lease_expires_at':4102444800000000",
            "'lease_expires_at':1").replace("'cursor':'42'", """'cursor':'42', 'live':[dict(
            task_id='current',stage=stage,role=stage,work_revision=7,
            workflow_digest='a'*64,generation=1,event_id='b'*64)]"""))
        result = self.invoke()
        self.assertIn('"clock_skew"', result.stdout)
        self.assertTrue(list(self.root.glob("*.claim")))

    def test_empty_snapshot_registers_demand_and_takes_racing_arrival(self):
        self.config["roles"] = self.roles[1:2]
        self.tix.write_text(self.tix.read_text().replace("('blocked','current')", "()"))
        result = self.invoke()
        self.assertIn('"idle"', result.stdout)
        calls = (self.root/'review/calls').read_text()
        self.assertIn('"claim-next", "--stage", "review", "--phase", "sprint"', calls)
        self.assertNotIn('"--task"', calls)
        (self.root/'review/arrival').touch()
        result = self.invoke()
        self.assertIn('just-arrived', (self.root/'review/done').read_text())
        self.assertIn('"advanced"', result.stdout)

    def test_failed_empty_poll_does_not_report_idle(self):
        self.config["roles"] = self.roles[:1]
        self.tix.write_text(self.tix.read_text().replace("('blocked','current')", "()")
            .replace("if '--task' not in args:", "if '--task' not in args:\n        sys.exit(2)"))
        result = self.invoke()
        self.assertIn('"poll_failed"', result.stdout)
        self.assertNotIn('"idle"', result.stdout)

    def test_null_queue_is_idle(self):
        self.config["roles"] = self.roles[:1]
        self.tix.write_text(self.tix.read_text().replace("('blocked','current')", "()")
            .replace("dict(task_id=None,lease=None)", "None"))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"idle"', result.stdout)

    def test_scoped_host_options(self):
        self.config['roles'] = self.roles[:1]
        self.executable(self.host, """
import sys
from pathlib import Path
assert '--strict-mcp-config' in sys.argv
assert sys.argv[sys.argv.index('--setting-sources')+1] == ''
assert sys.argv[sys.argv.index('--permission-mode')+1] == 'auto'
Path('done').touch()
""")
        self.invoke()
        self.assertTrue((self.root/'build/done').exists())

    def test_live_server_claim_replaces_missing_local_receipt(self):
        self.config['roles'] = self.roles[:1]
        self.tix.write_text(self.tix.read_text().replace(
            "'cursor':'42'", """'cursor':'42', 'live':[dict(task_id='current',stage=stage,role=role,
            work_revision=7,workflow_digest='a'*64,generation=1,event_id='b'*64)]"""))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("current",(self.root/'build/done').read_text())
        self.assertNotIn("claim-next",(self.root/'build/calls').read_text())

    def test_concurrent_claim_loser_is_idle(self):
        self.config['roles'] = self.roles[:1]
        self.tix.write_text(self.tix.read_text().replace("    if task=='blocked':",
            "    print(json.dumps(dict(task_id=None,lease=None)))\n    sys.exit(0)\n    if task=='blocked':"))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"idle"', result.stdout)
        self.assertFalse((self.root/'build/done').exists())

    def test_listener_rejects_changed_signer(self):
        self.config["roles"] = [dict(self.roles[0], signer="a"*64)]
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root/'build/done').exists())

    def test_reject_shared_signer_before_dispatch(self):
        self.roles[1]['signer'] = self.roles[0]['signer']
        result = self.invoke()
        self.assertIn('distinct', result.stderr)
        self.assertFalse(any(self.root.glob('*/calls')))

    def test_recovery_never_claims_generic_work(self):
        result = self.invoke('--recover-only')
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in self.root.glob('*/calls'):
            self.assertNotIn('claim-next', path.read_text())
        self.assertFalse(any(self.root.glob('*/done')))


if __name__ == '__main__':
    unittest.main()
