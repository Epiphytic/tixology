"""Exercise the public projection of managed assignment evidence."""
import json
from hashlib import sha256
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'integrations/agent-turn/scripts'))
import attempt_telemetry as subject

A, B, C, D, E = [letter * 64 for letter in 'abcde']
PR_OPERATION = 'pr-369-smoke'
ATTEMPT, NEXT = '1' * 32, '2' * 32
SCOPE = dict(project='preview', ticket='build', root_task='root', phase='release', role='builder',
             generation=A, claim_id=B, revision=3, lock_digest=C, workflow_digest=D, operation_ids=[E, PR_OPERATION])
LOCK = dict(verified=True, lock_digest=C, execution_authorized=False)
ACTIVATION = {'attempt': ATTEMPT, 'binding': {'project': 'preview', 'ticket': 'build', 'generation': A, 'claim': B},
              'revision': 3, 'host': 'codex', 'workflow': {'workflow_digest': D}, 'context': 'PRIVATE'}
HANDOFF = dict(task_id='build', generation=A, claim_id=B, revision=3, operation_id=E, artifact_head='f' * 40,
               state='awaiting_review', released=True, evidence='PRIVATE')
PROVIDER = dict(format_version=1, operation_id=PR_OPERATION, execution_authorized=False, eligible=True,
                assignment={'generation': A, 'lock_digest': C},
                context=dict(project='preview', ticket='build', revision=3, workflow_digest=D, repository='PRIVATE'),
                providers=[dict(outcome='positive', cache_hit=False, summary={'raw': 'PRIVATE'})])
TRACE = {'events': [dict(run_id=ATTEMPT, ticket_id='build', claim_generation=B, kind='plugin_delivery',
                         host='codex', outcome='accepted', prompt='PRIVATE'),
                    dict(run_id=NEXT, ticket_id='build', claim_generation=B, kind='plugin_delivery', host='codex')]}


class AssignmentTelemetry(unittest.TestCase):
    def test_telemetry_package_has_its_own_install_version(self):
        plugin = Path(subject.__file__).resolve().parent.parent
        versions = [json.loads((plugin / manifest).read_text())['version']
                    for manifest in ('plugin.json', '.claude-plugin/plugin.json')]
        self.assertEqual(versions, ['0.35.7', '0.35.7'])

    def test_trace_gaps_ignore_other_assignments_but_keep_same_run_mismatches(self):
        with tempfile.TemporaryDirectory() as root:
            journal = Path(root)
            subject.observe(journal, ACTIVATION, 'prepared', now=100, lock_digest=C)
            rows = [json.loads(line) for line in (journal / (ATTEMPT + '.jsonl')).read_text().splitlines()]
        trace = {'events': [*TRACE['events'],
            dict(TRACE['events'][0], ticket_id='another-ticket'),
            dict(TRACE['events'][0], run_id=NEXT, ticket_id='another-ticket'),
            dict(TRACE['events'][0], run_id=NEXT, claim_generation=C),
        ]}
        report = subject.correlate(SCOPE, LOCK, rows, trace, [], [], {})
        self.assertEqual(report['gaps']['unlinked_host_events'], 2)
        self.assertTrue(report['attempts'][0]['host_observed'])

    def test_resolves_replay_cancellation_cleanup_and_unknown_usage(self):
        with tempfile.TemporaryDirectory() as root:
            journal = Path(root)
            subject.observe(journal, ACTIVATION, 'prepared', now=100, lock_digest=C)
            subject.observe(journal, ACTIVATION, 'finished', now=150, lock_digest=C,
                            outcome='cancelled', cleanup='failed')
            rows = [json.loads(line) for line in (journal / (ATTEMPT + '.jsonl')).read_text().splitlines()]
            report = subject.correlate(SCOPE, LOCK, rows, TRACE, [HANDOFF, HANDOFF], [PROVIDER, PROVIDER], {})
        self.assertEqual(report['accepted_operations'], 1)
        self.assertEqual(report['replayed_receipts'], 1)
        self.assertEqual(report['provider_operations'], 1)
        self.assertEqual(report['gaps']['unlinked_host_events'], 1)
        self.assertEqual(report['attempts'], [{'attempt': ATTEMPT, 'host': 'codex', 'start_ms': 100, 'end_ms': 150,
                                               'outcome': 'cancelled', 'cleanup': 'failed', 'host_observed': True,
                                               'usage': None}])
        self.assertNotIn('PRIVATE', json.dumps(report))
        self.assertNotIn(PR_OPERATION, json.dumps(report))

    def test_rejects_lock_and_ignores_unjoined_or_conflicting_receipts(self):
        args = ([], TRACE, [HANDOFF, dict(HANDOFF, state='held'), dict(HANDOFF, generation='f' * 64)],
                [dict(PROVIDER, operation_id=C)], {})
        with self.assertRaises(ValueError):
            subject.correlate(SCOPE, dict(LOCK, lock_digest=A), *args)
        report = subject.correlate(SCOPE, LOCK, *args)
        self.assertIsNone(report['accepted_operations'])
        self.assertEqual(report['gaps']['conflicting_receipts'], 1)
        self.assertEqual(report['gaps']['unlinked_receipts'], 1)
        self.assertEqual(report['gaps']['unlinked_provider_reports'], 1)

    def test_native_usage_needs_exact_session_and_preserves_input_basis(self):
        session = 'test-session'
        session_ref = sha256(f'codex:session_id:{session}'.encode()).hexdigest()
        codex = [{'type': 'thread.started', 'thread_id': session},
                 {'type': 'turn.completed', 'usage': {'input_tokens': 12, 'cached_input_tokens': 5,
                                                        'output_tokens': 3}}]
        self.assertIsNone(subject.native_usage('codex', codex, {'0' * 64}))
        self.assertEqual(subject.native_usage('codex', codex, {session_ref})['input_basis'], 'includes_cache')
        claude = [{'type': 'result', 'session_id': session, 'usage': {'input_tokens': 7,
                   'cache_read_input_tokens': 5, 'cache_creation_input_tokens': 4, 'output_tokens': 3}}]
        claude_ref = sha256(f'claude:session_id:{session}'.encode()).hexdigest()
        self.assertEqual(subject.native_usage('claude', claude, {claude_ref})['input_basis'], 'excludes_cache')

    def test_dispatch_receipt_needs_the_exact_workflow_lease(self):
        event = 'f' * 64
        scope = dict(SCOPE, workflow_lease_generation=2, workflow_lease_event_id=event)
        dispatch = dict(task_id='build', stage='build', role='https://tixology.dev/workflows/reviewed-build#builder',
                        work_revision=3, workflow_digest=D, lease={'generation': 2, 'event_id': event})
        stale = dict(dispatch, lease={'generation': 1, 'event_id': event})
        report = subject.correlate(scope, LOCK, [], {}, [dispatch, dict(dispatch, resumed=True), stale], [], {})
        self.assertEqual(report['accepted_operations'], 1)
        self.assertEqual(report['replayed_receipts'], 1)
        self.assertEqual(report['gaps']['unlinked_receipts'], 1)

    def test_conflicting_finish_never_selects_a_winner(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            subject.observe(path, ACTIVATION, 'prepared', now=100, lock_digest=C)
            subject.observe(path, ACTIVATION, 'finished', now=150, lock_digest=C, outcome='cancelled', cleanup='failed')
            subject.observe(path, ACTIVATION, 'finished', now=151, lock_digest=C, outcome='exited', cleanup='ok')
            rows = [json.loads(line) for line in (path / (ATTEMPT + '.jsonl')).read_text().splitlines()]
        report = subject.correlate(SCOPE, LOCK, rows, {}, [], [], {})
        self.assertEqual(report['gaps']['conflicting_finished_events'], 1)
        self.assertIsNone(report['attempts'][0]['outcome'])


if __name__ == '__main__':
    unittest.main()
