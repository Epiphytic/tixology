"""Test deployment approval and recovery on a disposable HTTP target."""

from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase, main

from composable_approval import (
    ClosedWindow, HeldConflict, InvalidDecision, canonical, digest, verified_vote,
)
from composable_deployment import DeploymentTrial, Plan, disposable_target

ROOT = Path(__file__).resolve().parents[1]
NOW = 120
INITIAL = b"healthy: previous approved artifact"
UNHEALTHY = b"unhealthy: candidate"
HEALTHY = b"healthy: candidate"


class DeploymentRehearsal(TestCase):
    @classmethod
    def setUpClass(cls):
        from run import cargo_target
        manifest = ROOT / "crates/identity/Cargo.toml"
        subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest,
                        "--bin", "tixology-sign", "--example", "composable-approval"], check=True)
        target = cargo_target(manifest) / "debug"
        cls.helper = target / "examples/composable-approval"
        cls.signer = target / "tixology-sign"

    def setUp(self):
        temporary = TemporaryDirectory(prefix="tix-disposable-deployment-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.client = self.root / "intent.sqlite"
        self.provider = self.root / "target.sqlite"

    def plan(self, candidate=UNHEALTHY):
        return Plan("ship", "deploy", "disposable-target-1", "simulation-candidate.bin",
                    digest(candidate), digest(INITIAL), 0, digest(INITIAL), None)

    def rollback(self, deploy):
        return Plan("restore", "rollback", deploy.target, "simulation-previous.bin",
                    digest(INITIAL), deploy.artifact_sha256, 1, digest(INITIAL), deploy.operation)

    def sign(self, trial, plan, *, choice="approve", actor="reviewer", now=NOW):
        authority = self.root / "fixture-authority.json"
        authority.write_bytes(canonical(plan.authority()))
        return subprocess.check_output([self.helper, trial.origin, authority, choice, str(now), actor],
                                       env={}, timeout=10)

    def target(self, *plans, now=NOW, drop=(), allow_submit=None, **policy):
        return disposable_target(self.provider, self.signer, INITIAL, plans,
                                 now=now, lose_reply=drop, before_effect=allow_submit, **policy)

    def trial(self, origin):
        return DeploymentTrial(origin, self.signer, self.client)

    def test_release_rejection_and_forgery_cannot_deploy(self):
        plan = self.plan(HEALTHY)
        with self.target(plan) as origin:
            trial = self.trial(origin)
            release = replace(plan, kind="release")
            release_vote = self.sign(trial, release, actor="publisher")
            self.assertEqual(verified_vote(self.signer, release.authority(), release_vote, NOW)["decision"],
                             "approve")
            for vote in (b"", release_vote, self.sign(trial, plan, actor="forged"),
                         self.sign(trial, plan, choice="reject")):
                with self.subTest(vote=vote[:12]), self.assertRaises(InvalidDecision):
                    trial.apply(plan, HEALTHY, vote, NOW)
                with self.assertRaises(InvalidDecision):
                    trial.submit(plan, HEALTHY, vote)
            self.assertFalse(self.client.exists())
            self.assertEqual(trial.health(), {"generation": 0, "artifact_sha256": digest(INITIAL), "healthy": True})
            self.assertIsNone(trial.observe(plan.operation))

    def test_exact_plan_scopes_target_executor_health_and_prior_bytes(self):
        plan = self.plan(HEALTHY)
        with self.target(plan) as origin:
            trial = self.trial(origin)
            for altered in (replace(plan, target="other-disposable-target"),
                            replace(plan, executor="substituted-executor"),
                            replace(plan, checks=("other-check",)),
                            replace(plan, previous_sha256="1" * 64),
                            replace(plan, rollback_sha256="2" * 64),
                            replace(plan, environment="qa-deployment-other"),
                            replace(plan, operation="other-operation"),
                            replace(plan, artifact_name="simulation-other.bin")):
                with self.subTest(plan=altered), self.assertRaises(InvalidDecision):
                    trial.apply(plan, HEALTHY, self.sign(trial, altered), NOW)
            vote = self.sign(trial, plan)
            with self.assertRaises(InvalidDecision):
                trial.apply(plan, UNHEALTHY, vote, NOW)
            self.assertIsNone(trial.observe(plan.operation))
            receipt, observed = trial.apply(plan, HEALTHY, vote, NOW)
            self.assertTrue(observed["healthy"])
            self.assertEqual(observed["outcome"], "healthy")
            self.assertEqual(receipt["generation"], 1)
            self.assertEqual(observed["artifact_sha256"], digest(HEALTHY))

    def test_lost_deploy_and_rollback_replies_reconcile_after_target_restart(self):
        deploy = self.plan()
        rollback = self.rollback(deploy)

        def intent_exists(operation):
            with closing(sqlite3.connect(f"{self.client.as_uri()}?mode=ro", uri=True)) as db:
                self.assertEqual(db.execute("SELECT receipt FROM decisions WHERE operation=?", (operation,))
                                 .fetchone(), (None,))

        with self.target(deploy, rollback, drop=("ship",), allow_submit=intent_exists) as origin:
            trial = self.trial(origin)
            approval = self.sign(trial, deploy)
            with self.assertRaises(ConnectionError):
                trial.apply(deploy, UNHEALTHY, approval, NOW)
            self.assertEqual(trial.health()["generation"], 1)
            self.assertFalse(trial.health()["healthy"])
        with self.target(deploy, rollback, now=150, drop=("restore",), allow_submit=intent_exists) as origin:
            trial = self.trial(origin)
            receipt, observed = trial.apply(deploy, UNHEALTHY, approval, 150)
            self.assertEqual(receipt, trial.observe("ship"))
            self.assertFalse(observed["healthy"])
            self.assertEqual(observed["outcome"], "operator_hold")
            with self.assertRaises(InvalidDecision):
                trial.apply(rollback, INITIAL, approval, 150)
            with self.assertRaises(InvalidDecision):
                trial.apply(rollback, INITIAL, self.sign(trial, rollback, choice="reject", now=150), 150)
            self.assertIsNone(trial.observe("restore"))
            approved_rollback = self.sign(trial, rollback, now=150)
            with self.assertRaises(ConnectionError):
                trial.apply(rollback, INITIAL, approved_rollback, 150)
        with self.target(deploy, rollback, now=200) as origin:
            trial = self.trial(origin)
            result, health = trial.apply(rollback, INITIAL, approved_rollback, 200)
            self.assertEqual(trial.apply(rollback, INITIAL, approved_rollback, 200), (result, health))
            self.assertEqual(result, trial.observe("restore"))
            self.assertEqual(health, {"generation": 2, "artifact_sha256": digest(INITIAL),
                                      "healthy": True, "outcome": "rolled_back"})
            with self.assertRaises(HeldConflict):
                trial.apply(deploy, UNHEALTHY, approval, 200)

    def test_expired_unsubmitted_intent_and_changed_target_generation_hold(self):
        plan = self.plan(HEALTHY)
        other = replace(plan, operation="old-generation")
        with self.target(plan, other, now=200) as origin:
            trial = self.trial(origin)
            with self.assertRaises(ClosedWindow):
                trial.apply(plan, HEALTHY, self.sign(trial, plan), 200)
            self.assertIsNone(trial.observe(plan.operation))
            self.assertEqual(trial.health()["generation"], 0)
        with self.target(plan, other) as origin:
            trial = self.trial(origin)
            trial.apply(plan, HEALTHY, self.sign(trial, plan), NOW)
            with self.assertRaises(HeldConflict):
                trial.apply(other, HEALTHY, self.sign(trial, other), NOW)
            self.assertIsNone(trial.observe(other.operation))
            self.assertEqual(trial.health()["generation"], 1)

    def test_revocation_and_unknown_observation_block_effect(self):
        plan = self.plan(HEALTHY)
        with self.target(plan, unobservable=(plan.operation,)) as origin:
            trial = self.trial(origin)
            approval = self.sign(trial, plan)
            with self.assertRaises(HeldConflict):
                trial.apply(plan, HEALTHY, approval, NOW)
            self.assertEqual(trial.health()["generation"], 0)
        with self.target(plan, revoked=(plan.operation,)) as origin:
            trial = self.trial(origin)
            with self.assertRaises(InvalidDecision):
                trial.apply(plan, HEALTHY, approval, NOW)
            with self.assertRaises(InvalidDecision):
                trial.submit(plan, HEALTHY, approval)
            self.assertEqual(trial.health()["generation"], 0)
        with self.target(plan, now=140) as origin:
            trial = self.trial(origin)
            with self.assertRaises(InvalidDecision):
                trial.submit(plan, HEALTHY, approval)
            with self.assertRaises(ClosedWindow):
                trial.apply(plan, HEALTHY, approval, 140)
            self.assertIsNone(trial.observe(plan.operation))

    def test_completed_local_receipt_does_not_mask_unknown_or_revoked_readback(self):
        plan = self.plan(HEALTHY)
        with self.target(plan) as origin:
            trial = self.trial(origin)
            approval = self.sign(trial, plan)
            receipt, _ = trial.apply(plan, HEALTHY, approval, NOW)
        with self.target(plan, unobservable=(plan.operation,)) as origin:
            trial = self.trial(origin)
            with self.assertRaises(HeldConflict):
                trial.apply(plan, HEALTHY, approval, NOW)
            self.assertEqual(trial.health()["generation"], receipt["generation"])
        with self.target(plan, revoked=(plan.operation,)) as origin:
            trial = self.trial(origin)
            with self.assertRaises(InvalidDecision):
                trial.apply(plan, HEALTHY, approval, NOW)

    def test_restart_refuses_to_rebind_a_target_plan(self):
        plan = self.plan(HEALTHY)
        with self.target(plan) as origin:
            self.assertEqual(self.trial(origin).health()["generation"], 0)
        with self.assertRaisesRegex(HeldConflict, "fixture target or plan changed"):
            with self.target(replace(plan, target="other-disposable-target")):
                self.fail("restarted another target on the existing fixture state")

    def test_refuses_non_loopback_target(self):
        with self.assertRaises(ValueError):
            DeploymentTrial("https://example.invalid", self.signer, self.client)


if __name__ == "__main__":
    main()
