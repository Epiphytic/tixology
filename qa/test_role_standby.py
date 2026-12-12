"""Exercise scoped queue admission and restart with an isolated process tree."""
import json
import os
from pathlib import Path
import subprocess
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
        dict(task_id=k,stage=stage,queued_at=1,work_revision=7,workflow_digest='a'*64)
        for k in ('blocked','current')], 'cursor':'42'}))
elif args[0] == 'claim-next':
    task = args[args.index('--task')+1]
    assert int(args[args.index('--lease-seconds')+1]) <= 300
    if task=='blocked':
        sys.exit(1)
    print(json.dumps(dict(task_id=task,work_revision=7,workflow_digest='a'*64,stage=stage,role=stage,lease={'generation':1,'event_id':'b'*64})))
elif args[:2] == ['workflow','status']:
    finished = (p/'done').exists()
    step = {'lease_generation':1,'lease_event_id':'b'*64,'lease_expires_at':4102444800000000,'role':stage,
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

    def invoke(self, *flags):
        self.plan.write_text(json.dumps(self.config))
        return subprocess.run(
            [sys.executable, SCRIPT, self.plan, '--once', *flags],
            capture_output=True, text=True, timeout=15,
            env=dict(PATH=str(self.root)+':'+os.environ['PATH'], HOME=str(self.root),
                     TIXOLOGY_PROFILE='operator', TIXOLOGY_LEASE_TOKEN='not-for-workers'),
        )

    def test_roles_start_separately_and_never_reclaim_finished_work(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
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

    def test_proposal_needs_signed_outcome_after_disappearing(self):
        self.config['roles'] = self.roles[3:]
        self.tix.write_text(self.tix.read_text().replace("outcome='approved'", "outcome=None"))
        result = self.invoke()
        self.assertIn("missing_decision", result.stdout)
        self.assertNotIn("settled", result.stdout)
        self.assertEqual(len(list(self.root.glob("*.pending"))), 1)
        self.tix.write_text(self.tix.read_text().replace("outcome=None", "outcome='stale'"))
        result = self.invoke()
        self.assertIn('"outcome": "stale"', result.stdout)
        self.assertIn(f"{4:064x}", result.stdout)
        self.assertFalse(list(self.root.glob("*.pending")))

    def test_recovery_reattaches_exact_claim_without_reclaiming(self):
        self.config['roles'] = self.roles[:1]
        self.executable(self.host, "raise SystemExit(7)")
        initial = self.invoke()
        self.assertIn("stalled", initial.stdout)
        calls = self.root / "build/calls"
        self.assertIn("comment", calls.read_text())
        calls.unlink()
        self.executable(self.host, "from pathlib import Path;Path('done').touch()")
        resumed = self.invoke('--recover-only')
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertTrue((self.root/'build/done').exists())
        self.assertNotIn('claim-next', calls.read_text())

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

    def test_no_steps_is_not_a_handoff(self):
        self.config["roles"] = self.roles[:1]
        self.tix.write_text(self.tix.read_text().replace("'receipts':receipts", "'receipts':receipts[:1]"))
        result = self.invoke()
        self.assertIn('"stranded"', result.stdout)
        self.assertNotIn('"advanced"', result.stdout)
        self.assertIn('comment', (self.root/'build/calls').read_text())

    def test_builder_exits_with_artifact_receipt(self):
        self.config["roles"] = self.roles[:1]
        result = self.invoke()
        self.assertIn('"exited_with_artifact"', result.stdout)
        self.assertFalse(list(self.root.glob("*.claim")))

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
            "'cursor':'42'", """'cursor':'42', 'live':[dict(task_id='current',stage=stage,role=stage,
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
