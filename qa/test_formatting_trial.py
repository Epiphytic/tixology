"""Qualify the deterministic, disposable trial for earlier formatting."""

from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from formatting_trial import Trial, DIGEST, PLAN, verify_adoption


class FormattingTrial(unittest.TestCase):
    def run_trial(self, scenario):
        directory = TemporaryDirectory(prefix="tix-formatting-trial-test-")
        self.addCleanup(directory.cleanup)
        workspace = Path(directory.name)
        trial = Trial(workspace, scenario)
        return trial, trial.run()

    def test_paired_real_formatter_leaves_final_gates_and_measures_clean_overhead(self):
        trial, report = self.run_trial("normal")
        self.assertEqual(report["plan_sha256"], DIGEST)
        self.assertEqual(report["outcome"], "eligible_for_review")
        self.assertTrue(report["mandatory_gates"]["unchanged"])
        self.assertEqual(report["mandatory_gates"]["candidate"]["tests"]["passes"], 12)
        self.assertEqual(report["mandatory_gates"]["baseline"]["tests"]["passes"], 12)
        baseline, candidate = (report["groups"][group] for group in ("baseline", "candidate"))
        self.assertEqual(baseline["all"]["review_cycles"]["observed_total"], 18)
        self.assertEqual(candidate["all"]["review_cycles"]["observed_total"], 12)
        self.assertEqual(baseline["all"]["format_rework"]["observed_total"], 6)
        self.assertEqual(candidate["all"]["format_rework"]["observed_total"], 6)
        self.assertEqual(candidate["initially_clean"]["early_checks"]["observed_total"], 6)
        self.assertGreater(candidate["initially_clean"]["modeled_cost"]["all_attempts"]["compute_ms"]["observed_total"],
                           baseline["initially_clean"]["modeled_cost"]["all_attempts"]["compute_ms"]["observed_total"])
        self.assertGreater(candidate["all"]["modeled_cost"]["optimizer"]["compute_ms"]["observed_total"], 0)
        self.assertGreater(candidate["all"]["modeled_cost"]["optimizer"]["reviewer_ms"]["observed_total"], 0)
        self.assertEqual(trial.active_lock(), report["locks"]["prior"])
        self.assertFalse(report["live_execution_authorized"])
        for private in ("fixture-source", '"scope":', '"attempt":', "private-source", str(trial.root)):
            self.assertNotIn(private, json.dumps(report))

    def test_more_expensive_early_check_keeps_negative_evidence(self):
        trial, report = self.run_trial("overhead")
        self.assertEqual(report["outcome"], "no_improvement")
        self.assertLess(report["comparison"]["modeled_compute_ms_saved"], 0)
        self.assertEqual(report["comparison"]["review_cycles_saved"], 6)
        self.assertEqual(trial.active_lock(), report["locks"]["prior"])
        self.assertIsNone(trial.admitted_adoption())

    def test_dropped_usage_does_not_turn_into_savings_or_adoption(self):
        trial, report = self.run_trial("drop-usage")
        self.assertEqual(report["outcome"], "insufficient_evidence")
        usage = report["groups"]["candidate"]["all"]["modeled_usage"]["all"]["output_tokens"]
        self.assertEqual(usage["unknown"], 1)
        self.assertEqual(usage["observed"] + usage["unknown"], usage["denominator"])
        self.assertIsNone(report["comparison"])
        self.assertEqual(trial.active_lock(), report["locks"]["prior"])
        with self.assertRaises(ValueError):
            verify_adoption(report, b"", trial.signer(), 120)

    def test_budget_and_test_stops_preserve_observations_and_restore_lock(self):
        for scenario, reason in (("budget-stop", "cost_cap"), ("gate-failure", "mandatory_gate")):
            with self.subTest(scenario=scenario):
                trial, report = self.run_trial(scenario)
                self.assertEqual(report["outcome"], "stopped")
                self.assertEqual(report["stop_reason"], reason)
                self.assertEqual(trial.active_lock(), report["locks"]["prior"])
                self.assertEqual(report["groups"]["candidate"]["all"]["review_cycles"]["denominator"], 12)
                self.assertGreater(report["groups"]["candidate"]["all"]["review_cycles"]["unknown"], 0)
                self.assertIsNone(report["comparison"])
                self.assertLessEqual(report["budget"]["modeled_compute_ms"], report["budget"]["cap_compute_ms"])

    def test_modeled_rows_do_not_claim_host_observation_or_unrun_repairs(self):
        _, report = self.run_trial("budget-stop")
        self.assertEqual(report["budget"]["modeled_compute_ms"], 41)
        self.assertEqual(report["budget"]["cost_basis"], "modeled")
        candidate = report["groups"]["candidate"]["all"]
        self.assertEqual(candidate["outcomes"]["host_observed"], 0)
        self.assertEqual(candidate["cost_basis"], "modeled")
        self.assertEqual(candidate["partial"]["format_rework"], 0)
        self.assertEqual(candidate["partial"]["early_checks"], 1)
        self.assertNotIn('"attempt":', json.dumps(report))

    def test_unsupported_gates_and_disabled_preregistered_stop_are_rejected(self):
        with TemporaryDirectory() as directory:
            for changes in (
                {"prior_lock": {**PLAN["prior_lock"], "required_gates": ["unsupported"]},
                 "candidate_lock": {**PLAN["candidate_lock"], "required_gates": ["unsupported"]}},
                {"rules": {**PLAN["rules"], "stop_mandatory_gate_failure": False}},
            ):
                with self.subTest(changes=changes), patch.dict(PLAN, changes), self.assertRaises(ValueError):
                    Trial(directory, "normal")

    def test_report_replay_is_deterministic_and_requires_exact_independent_adoption(self):
        trial, report = self.run_trial("normal")
        _, repeat = self.run_trial("normal")
        self.assertEqual(report, repeat)
        approval = trial.sign_adoption(report)
        self.assertIsNone(trial.admitted_adoption())
        with self.assertRaises(ValueError):
            trial.adopt(report, trial.sign_adoption(report, actor="forged"))
        bad = deepcopy(report)
        bad["h2_aggregate_sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            trial.adopt(bad, approval)
        with self.assertRaises(ValueError):
            trial.adopt(report, trial.sign_adoption(report, choice="reject"))
        receipt = trial.adopt(report, approval)
        self.assertEqual(trial.admitted_adoption(), receipt)
        self.assertEqual(trial.adopt(report, approval), receipt)
        self.assertFalse(receipt["live_execution_authorized"])
        self.assertEqual(trial.active_lock(), report["locks"]["prior"])


if __name__ == "__main__":
    unittest.main()
