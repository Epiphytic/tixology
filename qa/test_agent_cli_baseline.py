import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import agent_cli_baseline as baseline


class AgentCliBaseline(unittest.TestCase):
    def test_fixture_and_reference(self):
        cases = baseline.load_cases()
        self.assertEqual(set(cases), {'discovery', 'capture', 'diagnosis', 'recovery'})
        for name, case in cases.items():
            with self.subTest(name=name):
                report = baseline.reference(case)
                self.assertTrue(report['success'])
                self.assertEqual(report['duplicates'], 0)
                self.assertEqual(report['tools'], len(case['steps']))
                self.assertIsNone(report['total_tokens'])
                self.assertIsNone(report['cached_input_tokens'])

    def test_replay_has_one_effect(self):
        case = baseline.load_cases()['capture']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline.prepare(case, root)
            argv = baseline.command(case['steps'][-1])
            first = subprocess.run(argv, cwd=root, capture_output=True, check=True)
            second = subprocess.run(argv, cwd=root, capture_output=True, check=True)
            self.assertEqual(first.stdout, second.stdout)
            state = json.loads((root / 'state.json').read_text())
            self.assertEqual(state['receipts'], 1)
            self.assertEqual(state['writes'], 2)
            self.assertEqual(baseline.duplicates(state), 1)

    def test_recovery_requires_readback_and_detects_extra_commands(self):
        case = baseline.load_cases()['recovery']
        answer = json.dumps(case['answer'])
        self.assertFalse(baseline.accepted(case, [], answer))
        self.assertFalse(baseline.accepted(case, case['steps'] * 2, answer))
        self.assertTrue(baseline.accepted(case, case['steps'], answer))

    def test_discovery_supports_local_help_before_scope_lookup(self):
        case = baseline.load_cases()['discovery']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline.prepare(case, root)
            help_result = subprocess.run(baseline.command(['--help']), cwd=root, capture_output=True, check=True)
            self.assertIn(b'learn', help_result.stdout)
        answer = json.dumps(case['answer'])
        self.assertTrue(baseline.accepted(case, [['--help'], ['learn', '--help'], *case['steps']], answer))
        self.assertFalse(baseline.accepted(case, [['--help'], ['--help'], *case['steps']], answer))
        self.assertFalse(baseline.accepted(case, [*case['steps'], ['--help']], answer))

    def test_counts_only_tool_ids_and_requires_current_completed_turn(self):
        trial = baseline.TrialEvents()
        events = [
            {'type': 'turn.started'},
            {'type': 'item.started', 'item': {'id': '0', 'type': 'command_execution'}},
            {'type': 'item.updated', 'item': {'id': '0', 'type': 'command_execution'}},
            {'type': 'item.completed', 'item': {'id': '0', 'type': 'command_execution', 'exit_code': 0}},
            {'type': 'item.completed', 'item': {'id': '1', 'type': 'error'}},
            {'type': 'item.completed', 'item': {'id': '2', 'type': 'future_type'}},
            {'type': 'turn.completed', 'usage': {'input_tokens': 10, 'output_tokens': 4, 'cached_input_tokens': 2}},
        ]
        for event in events:
            trial.consume(json.dumps(event))
        self.assertEqual(len(trial.tools), 1)
        self.assertEqual(trial.tools['0']['exit_code'], 0)
        self.assertEqual(baseline.usage_metrics(trial.completed_usage('completed')), (14, 2))
        self.assertIsNone(trial.completed_usage('timeout'))
        trial.consume('{"type":"turn.started"}')
        self.assertIsNone(trial.completed_usage('completed'))

    def test_stops_a_process_at_the_unique_tool_attempt_cap(self):
        code = """
import json
import time
for i in range(3):
    item = {'id': str(i), 'type': 'command_execution'}
    for kind in ('item.started', 'item.updated'):
        print(json.dumps({'type': kind, 'item': item}), flush=True)
time.sleep(10)
"""
        with subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE,
                              start_new_session=True) as child:
            try:
                trial, status = baseline.read_trial(child, timeout=3, max_tools=3)
                self.assertEqual(status, 'tool_limit')
                self.assertEqual(len(trial.tools), 3)
            finally:
                if child.poll() is None:
                    child.kill()

    def test_sanitized_command_failure_categories(self):
        self.assertEqual(baseline.command_failure({'exit_code': 2,
                         'aggregated_output': '{"code":"unsupported_fixture_command"}'}), 'fixture_rejected')
        self.assertEqual(baseline.command_failure({'exit_code': 126,
                         'aggregated_output': '/private/example: Permission denied'}), 'permission_denied')
        self.assertEqual(baseline.command_failure({'exit_code': 1,
                         'aggregated_output': 'arbitrary private error text'}), 'other_exit')
        self.assertEqual(baseline.command_failure({}), 'uncompleted')
        self.assertIsNone(baseline.command_failure({'exit_code': 0}))

    def test_native_contract_checks_protocol_and_options(self):
        baseline.check_native_output(['claim-next', '--capabilities'],
                                     '{"protocols":["bound-claim-next-v1","execution-brief-v1"]}')
        with self.assertRaises(ValueError):
            baseline.check_native_output(['claim-next', '--capabilities'],
                                         '{"protocols":["bound-claim-next-v1"]}')
        with self.assertRaises(ValueError):
            baseline.check_native_output(['search', '--help'], '--offset <OFFSET>')

    def test_counts_cached_input_as_subset_and_requires_complete_usage(self):
        usage = {'input_tokens': 10, 'cached_input_tokens': 7, 'output_tokens': 3}
        self.assertEqual(baseline.usage_metrics(usage), (13, 7))
        self.assertEqual(baseline.usage_metrics({}), (None, None))


if __name__ == '__main__':
    unittest.main()
