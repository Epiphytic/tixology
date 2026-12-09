"""Check the incident evidence classifier with synthetic GitHub job records."""

import copy
import unittest

from bel_handoff_rerun import assess


def job(attempt, outcome, cleanup):
    return {
        "id": {1: 148307604785, 2: 148325371060}[attempt],
        "run_id": 48305185804,
        "run_attempt": attempt,
        "head_sha": "2ce0253e594954abd88a54e89bab1063a27a3f40",
        "labels": ["self-hosted", "Linux", "X64", "bel-ci"],
        "runner_name": f"bel-ci-fixture-{attempt}",
        "status": "completed",
        "conclusion": outcome,
        "steps": [
            {
                "number": 9,
                "name": "Exercise worker handoffs on SQLite and local workerd",
                "conclusion": "success",
            },
            *[
                {"number": number, "name": name, "conclusion": cleanup}
                for number, name in enumerate(
                    (
                        "Post Run actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020",
                        "Post Run actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
                        "Stop containers",
                        "Complete runner",
                    ),
                    start=15,
                )
            ],
        ],
    }


class BelHandoffRerunTest(unittest.TestCase):
    def setUp(self):
        self.original = job(1, "failure", "skipped")
        self.rerun = job(2, "success", "success")

    def test_success_requires_the_exact_bel_job_and_all_cleanup(self):
        self.assertEqual(assess(self.original, self.rerun), "passed")

    def test_queued_job_is_pending(self):
        self.rerun.update(status="queued", conclusion=None, runner_name="", steps=[])
        self.assertEqual(assess(self.original, self.rerun), "pending")

    def test_reject_undefined_job_state(self):
        self.rerun.update(status="unknown", conclusion=None)
        with self.assertRaises(ValueError):
            assess(self.original, self.rerun)

    def test_failed_retry_remains_failed(self):
        self.rerun.update(conclusion="failure")
        self.assertEqual(assess(self.original, self.rerun), "failed")

    def test_reject_mismatched_evidence(self):
        for key, value in (
            ("head_sha", "a" * 40),
            ("run_attempt", 1),
            ("labels", ["self-hosted", "Linux", "X64"]),
            ("runner_name", "laptop-ci-fixture"),
        ):
            with self.subTest(key=key):
                rerun = {**self.rerun, key: value}
                with self.assertRaises(ValueError):
                    assess(self.original, rerun)

    def test_reject_success_with_incomplete_cleanup(self):
        rerun = copy.deepcopy(self.rerun)
        rerun["steps"][-1]["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            assess(self.original, rerun)

    def test_reject_an_original_failure_during_handoff_tests(self):
        self.original["steps"][0]["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            assess(self.original, self.rerun)


if __name__ == "__main__":
    unittest.main()
