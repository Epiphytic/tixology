"""K1 release coverage for typed redaction and exact DSSE export approval."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from composable_approval import ClosedWindow, InvalidDecision, canonical, digest
from finding_export import Destination, prepare_finding, verify_export
from formatting_trial import Trial, adoption_authority, verify_adoption

ROOT = Path(__file__).resolve().parents[1]
POLICY = Path(__file__).with_name("fixtures") / "finding-export-policy.json"
DESTINATION = Destination("https://finding-a.invalid", "findings/formatting")
EXPIRY = 140
NOW = 120


class ReviewedFinding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory(prefix="tix-finding-export-test-")
        cls.addClassCleanup(scratch.cleanup)
        cls.root = Path(scratch.name)
        trial = Trial(cls.root, "normal")
        cls.source = canonical(trial.run())
        cls.policy = POLICY.read_bytes()
        cls.signer = trial.signer()
        cls.helper = cls.signer.with_name("examples") / "composable-approval"

    def prepare(self, source=None, policy=None, target=DESTINATION, expiry=EXPIRY):
        return prepare_finding(self.source if source is None else source,
                               self.policy if policy is None else policy, target, expiry)

    def sign(self, prepared, choice="approve", actor="export-reviewer", *, authority=None, now=NOW):
        path = self.root / "finding-authority.json"
        path.write_bytes(canonical(prepared.authority() if authority is None else authority))
        return subprocess.check_output(
            [self.helper, "http://127.0.0.1:1", path, choice, str(now), actor],
            env={}, timeout=10, stderr=subprocess.PIPE,
        )

    def verify(self, prepared, envelope, *, source=None, policy=None, artifact=None,
               destination=DESTINATION, expiry=EXPIRY, now=NOW):
        return verify_export(
            self.signer, report_bytes=self.source if source is None else source,
            policy_bytes=self.policy if policy is None else policy,
            artifact=prepared.artifact if artifact is None else artifact, envelope=envelope,
            destination=destination, expires_at=expiry, now=now,
        )

    def test_publishes_only_allowlisted_synthetic_cells_with_distinct_consent(self):
        prepared = self.prepare()
        finding = json.loads(prepared.artifact)
        self.assertEqual(finding["kind"], "optimization_finding")
        self.assertEqual(finding["license"]["scope"], "synthetic fixture only")
        self.assertEqual(finding["outcome"], "eligible_for_review")
        self.assertEqual(finding["groups"]["baseline"]["all"]["review_cycles"]["observed"], 12)
        self.assertEqual(finding["groups"]["candidate"]["initially_clean"]["review_cycles"]["observed"], 6)
        self.assertNotIn(b"optimizer", prepared.artifact)
        self.assertNotIn(b'"modeled_compute_ms":', prepared.artifact)
        self.assertNotIn(b"host_observed", prepared.artifact)
        self.assertNotIn(b".invalid", prepared.artifact)
        for private in ("h2_aggregate_sha256", "trial_sha256", "plan_sha256", "lock_digest", "operation_id"):
            self.assertNotIn(private.encode(), prepared.artifact)
        self.assertNotIn(str(self.root).encode(), prepared.artifact)
        self.assertIn(b"No estimate of real savings", prepared.artifact)
        envelope = self.sign(prepared)
        receipt = self.verify(prepared, envelope)
        self.assertEqual(receipt["artifact_sha256"], digest(prepared.artifact))
        self.assertEqual(receipt["trial_sha256"], digest(self.source))
        self.assertEqual(receipt["destination"], {"origin": DESTINATION.origin, "namespace": DESTINATION.namespace})
        self.assertFalse(receipt["live_execution_authorized"])
        self.assertEqual(self.verify(prepared, envelope), receipt)

    def test_policy_opt_in_and_minimum_cells(self):
        policy = json.loads(self.policy)
        with self.assertRaises(ValueError):
            self.prepare(policy=canonical({**policy, "opt_in": False}))
        with self.assertRaises(ValueError):
            self.prepare(policy=canonical({**policy, "min_cell": 4}))
        with self.assertRaises(ValueError):
            self.prepare(policy=canonical({**policy, "min_cell": 7}))
        with self.assertRaises(ValueError):
            self.prepare(target=Destination("https://example.com", DESTINATION.namespace))
        raw = json.loads(self.source)
        raw["groups"]["candidate"]["initially_clean"]["review_cycles"] = {
            "denominator": 4, "observed": 4, "unknown": 0, "observed_total": 4,
        }
        with self.assertRaises(ValueError):
            self.prepare(source=canonical(raw))

    def test_private_nested_input_and_malformed_report_are_rejected(self):
        for field in ("prompts", "graph_link", "attempt", "source"):
            report = json.loads(self.source)
            report["groups"]["baseline"]["initially_clean"]["modeled_cost"]["review"][field] = "PRIVATE"
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.prepare(source=canonical(report))
        for key, value in (("rustc", "rustc 1.96.1 https://secret.invalid"), ("rustfmt", ["1.9.0"])):
            report = json.loads(self.source)
            report["environment"][key] = value
            with self.assertRaises(ValueError):
                self.prepare(source=canonical(report))
        with self.assertRaises(ValueError):
            self.prepare(source=self.source.replace(b'"budget":', b'"outcome":"overwritten","budget":', 1))
        with self.assertRaises(ValueError):
            self.prepare(source=b"\n" + self.source)

    def test_dropped_usage_and_inconsistent_outcomes_are_rejected(self):
        with TemporaryDirectory(prefix="tix-finding-missing-usage-") as directory:
            dropped = Trial(directory, "drop-usage").run()
        self.assertEqual(dropped["outcome"], "insufficient_evidence")
        with self.assertRaises(ValueError):
            self.prepare(source=canonical(dropped))
        report = json.loads(self.source)
        report["comparison"]["review_cycles_saved"] += 1
        with self.assertRaises(ValueError):
            self.prepare(source=canonical(report))

    def test_masked_missing_measurements_and_untyped_window_are_rejected(self):
        report = json.loads(self.source)
        report["groups"]["candidate"]["all"]["modeled_usage"]["review"]["input_tokens"] = {
            "denominator": 0, "observed": 0, "unknown": 0, "observed_total": None,
        }
        with self.assertRaises(ValueError):
            self.prepare(source=canonical(report))
        report = json.loads(self.source)
        report["observation_window"]["start_ms"] = float(report["observation_window"]["start_ms"])
        with self.assertRaises(ValueError):
            self.prepare(source=canonical(report))

    def test_complete_adverse_result_can_receive_export_approval(self):
        with TemporaryDirectory(prefix="tix-finding-adverse-") as directory:
            source = canonical(Trial(directory, "overhead").run())
        prepared = self.prepare(source=source)
        finding = json.loads(prepared.artifact)
        self.assertEqual(finding["outcome"], "no_improvement")
        self.assertLess(finding["results"]["modeled_compute_ms_saved"], 0)
        receipt = self.verify(prepared, self.sign(prepared), source=source)
        self.assertEqual(receipt["trial_sha256"], digest(source))

    def test_changed_bytes_origin_namespace_expiry_and_trial_digest_require_new_consent(self):
        prepared = self.prepare()
        envelope = self.sign(prepared)
        for options in ({"artifact": prepared.artifact + b"\n"}, {"source": self.source + b"\n"},
                        {"destination": Destination("https://finding-b.invalid", DESTINATION.namespace)},
                        {"destination": Destination(DESTINATION.origin, "findings/alternate")},
                        {"expiry": EXPIRY + 1},
                        {"policy": canonical({**json.loads(self.policy), "min_cell": 6})}):
            with self.subTest(options=list(options)), self.assertRaises(ValueError):
                self.verify(prepared, envelope, **options)
        with self.assertRaises(ClosedWindow):
            self.verify(prepared, envelope, now=EXPIRY)
        for bad in (self.sign(prepared, "reject"), self.sign(prepared, actor="forged"),
                    self.sign(prepared, actor="reviewer", authority=adoption_authority(json.loads(self.source)))):
            with self.assertRaises(InvalidDecision):
                self.verify(prepared, bad)

    def test_adoption_identity_and_export_identity_cannot_substitute(self):
        prepared = self.prepare()
        with self.assertRaises(subprocess.CalledProcessError) as refusal:
            self.sign(prepared, actor="reviewer")
        self.assertIn(b"unsupported simulation signer", refusal.exception.stderr)
        with self.assertRaises(InvalidDecision):
            verify_adoption(json.loads(self.source), self.sign(prepared), self.signer, NOW)

    def test_cli_emits_exact_reusable_finding_bytes(self):
        source = self.root / "aggregate.json"
        source.write_bytes(self.source + b"\n")
        expected = self.prepare(source=source.read_bytes())
        completed = subprocess.check_output(
            [sys.executable, "-B", ROOT / "qa/finding_export.py", source, POLICY,
             "--origin", DESTINATION.origin, "--namespace", DESTINATION.namespace, "--expires-at", str(EXPIRY)],
            timeout=10,
        )
        self.assertEqual(completed, expected.artifact)


if __name__ == "__main__":
    unittest.main()
