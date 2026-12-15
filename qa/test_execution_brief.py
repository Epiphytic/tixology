"""Check the reviewed AK01 vectors before any host implements them."""
import copy
import hashlib
import json
from pathlib import Path
import unittest

QA = Path(__file__).resolve().parent


class ExecutionBrief(unittest.TestCase):
    def setUp(self):
        self.vectors = json.loads((QA / 'fixtures/execution-brief-v1.json').read_text())

    def test_first_action_and_cost(self):
        from brief_baseline import measure
        for case, action in [('fresh', 'add a failing newline test'),
                             ('resume', 'run the newline test on the saved commit')]:
            report = measure(self.vectors[case])
            self.assertEqual(report['first_action'], action)
            self.assertEqual(report['worker_reads'], 1)
            self.assertEqual(report['inline_reads'], 0)
            self.assertEqual(report['brief_reads'], 0)

    def test_frozen_digest_and_missing_inputs(self):
        from brief_baseline import measure
        for case in ('fresh', 'resume'):
            vector = self.vectors[case]
            wire = json.dumps(vector['payload'], sort_keys=True, separators=(',', ':'), ensure_ascii=False)
            self.assertEqual(vector['sha256'], hashlib.sha256(wire.encode()).hexdigest())
            for key in ('rules', 'task', 'progress', 'workflow', 'references'):
                broken = copy.deepcopy(vector)
                del broken['payload'][key]
                broken['sha256'] = hashlib.sha256(json.dumps(
                    broken['payload'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                with self.assertRaises(ValueError):
                    measure(broken)

    def test_larger_worker_prompt_cannot_raise_the_limit(self):
        from brief_baseline import measure
        vector = self.vectors['fresh']
        def count(text):
            return range(727 if text.startswith('{"payload"') else 1000)
        with self.assertRaisesRegex(ValueError, 'cost'):
            measure(vector, count)

    def test_discretionary_knowledge_stays_out(self):
        for case in ('fresh', 'resume'):
            self.assertNotIn(self.vectors['memory']['body'], json.dumps(self.vectors[case]))
        self.assertEqual(self.vectors['memory']['lifetime']['seconds'], 2592000)
        self.assertEqual(self.vectors['query']['argv'][:2], ['tix', 'knowledge'])


if __name__ == '__main__':
    unittest.main()
