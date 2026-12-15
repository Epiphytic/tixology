"""Check the reviewed AK01 vectors before any host implements them."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

QA = Path(__file__).resolve().parent
sys.path.insert(0, str(QA.parent / 'integrations/agent-turn/scripts'))
from execution_brief import canonical, verify_envelope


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

    def test_host_accepts_signed_document_values_and_rejects_omission(self):
        payload = copy.deepcopy(self.vectors['fresh']['payload'])
        payload['generation'] = 1
        payload['policy'] = dict(ready=True, requirements=[], conflicts=[], missing_permissions=[])

        def verify():
            wire = canonical(payload)
            return verify_envelope(
                dict(payload=payload, sha256=hashlib.sha256(wire).hexdigest()),
                project=payload['project'], ticket=payload['task']['id'],
                generation=1, revision=payload['revision'],
            )

        del payload['task']['document']
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            verify()
        for document in (None, {}, [1], 'work', False, 1):
            with self.subTest(document=document):
                payload['task']['document'] = document
                self.assertEqual(verify(), canonical(payload))

    def test_discretionary_knowledge_stays_out(self):
        for case in ('fresh', 'resume'):
            self.assertNotIn(self.vectors['memory']['body'], json.dumps(self.vectors[case]))
        self.assertEqual(self.vectors['memory']['lifetime']['seconds'], 2592000)
        self.assertEqual(self.vectors['query']['argv'][:2], ['tix', 'knowledge'])


if __name__ == '__main__':
    unittest.main()
