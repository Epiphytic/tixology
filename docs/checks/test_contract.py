# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Offline interoperability vectors, never an admission service."""
import base64
import json
import unittest
from copy import deepcopy
from pathlib import Path

from coincurve import PrivateKey
from jsonschema import ValidationError

from hashlib import sha256
from vectors import canonical, npub, verify, seal, fixtures

ROOT = Path(__file__).parent


class Contract(unittest.TestCase):
    def setUp(self):
        self.request, self.runs = fixtures()

    def test_vectors(self):
        expected = json.loads((ROOT / 'examples.json').read_text())
        self.assertEqual(expected, dict(request=self.request, envelopes=self.runs))
        for signed in self.runs:
            verify(self.request, signed)

    def test_signature_or_context_substitution(self):
        for signed in self.runs:
            other = deepcopy(self.request)
            other['head'] = 'b' * 40
            with self.assertRaises(ValueError):
                verify(other, signed)
            modified = deepcopy(signed)
            content = base64.b64decode(signed['payload'])
            modified['payload'] = base64.b64encode(content.replace(b'passed', b'failed')).decode()
            with self.assertRaises(ValueError):
                verify(self.request, modified)
            with self.assertRaises(ValueError):
                verify(self.request, seal(json.loads(content), PrivateKey.from_int(2)))

    def test_invalid_results(self):
        for signed in self.runs:
            statement = json.loads(base64.b64decode(signed['payload']))
            for change in json.loads((ROOT / 'invalid.json').read_text()):
                with self.subTest(change=change):
                    bad = deepcopy(statement)
                    bad['predicate'].update(change)
                    with self.assertRaises((ValueError, ValidationError)):
                        verify(self.request, seal(bad))

    def test_review_requires_explicit_matching_verdict(self):
        statement = json.loads(base64.b64decode(self.runs[1]['payload']))
        for verdict in [None, 'changes_requested', 'inconclusive', 'unknown']:
            bad = deepcopy(statement)
            bad['predicate']['review']['verdict'] = verdict
            with self.assertRaises((ValueError, ValidationError)):
                verify(self.request, seal(bad))


    def test_nonpassing_attempts(self):
        for signed in self.runs:
            statement = json.loads(base64.b64decode(signed["payload"]))
            run = statement["predicate"]
            for code in ("timeout", "cancelled", "infrastructure_error", "failed"):
                run.update(result_code=code, exit_code=None)
                if run["review"]:
                    run["review"]["verdict"] = "execution_failure"
                if code == "failed":
                    run["exit_code"] = 1
                    if run["review"]:
                        run["exit_code"] = 0
                        run["review"]["verdict"] = "changes_requested"
                verify(self.request, seal(statement))

    def test_unstarted_cannot_pass(self):
        for signed in self.runs:
            statement = json.loads(base64.b64decode(signed["payload"]))
            statement["predicate"]["container"] = "unstarted"
            with self.assertRaises(ValueError):
                verify(self.request, seal(statement))


    def test_invalid_signed_fields(self):
        for change in ({"attempt": 1.0}, {"exit_code": -0.0}, {"run_id": "run-0\n"},
                       {"exit_code": 1, "result_code": "infrastructure_error"},
                       {"stopped_at": "2026-99-99T99:99:99Z"},
                       {"archive": {"manifest": "archive/run-0", "sha256": "0"*64, "complete": False}}):
            with self.subTest(change=change):
                statement = json.loads(base64.b64decode(self.runs[0]["payload"]))
                statement["predicate"].update(change)
                with self.assertRaises((ValueError, ValidationError)):
                    verify(self.request, seal(statement))

    def test_review_identity_and_findings(self):
        for case in ("checksum", "self", "wrong_reviewer", "blocking", "duplicate"):
            with self.subTest(case=case):
                request = deepcopy(self.request)
                statement = json.loads(base64.b64decode(self.runs[1]["payload"]))
                run = statement["predicate"]
                check = request["checks"][1]
                if case == "checksum":
                    check["author"] = check["author"][:-1] + ("q" if check["author"][-1] != "q" else "p")
                elif case == "self":
                    check["author"] = check["reviewer"]
                elif case == "wrong_reviewer":
                    check["reviewer"] = npub(PrivateKey.from_int(3))
                elif case == "blocking":
                    run["review"]["blocking"] = 1
                else:
                    request["checks"].append(check)
                run["check"] = check
                run["request_sha256"] = sha256(canonical(request)).hexdigest()
                with self.assertRaises((ValueError, ValidationError)):
                    verify(request, seal(statement))


    def test_observed_mismatch_only_records_failure(self):
        statement = json.loads(base64.b64decode(self.runs[1]["payload"]))
        run = statement["predicate"]
        run["review"]["observed"] = dict(harness="claude-code", harness_version="2.1.356",
                                         model="unexpected")
        with self.assertRaises((ValueError, ValidationError)):
            verify(self.request, seal(statement))
        run["result_code"] = "infrastructure_error"
        run["review"]["verdict"] = "execution_failure"
        verify(self.request, seal(statement))


if __name__ == '__main__':
    unittest.main()
