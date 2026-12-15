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
