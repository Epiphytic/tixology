"""Tests for MCI-11 8-workflow conversion parity, drills, sample repo, and rollback."""
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[1]
SCRIPTS_DIR = ROOT / ".github/scripts"
for _p in (str(SCRIPT_DIR), str(SCRIPTS_DIR), str(ROOT / ".devcontainer/tix-ci/release")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import images as mci06_images  # noqa: E402
import parity  # noqa: E402
import statement as stmt_mod  # noqa: E402
import test_prepare_preview as prep_tests  # noqa: E402
import test_publish_migration as pub_tests  # noqa: E402
import tix_event  # noqa: E402
import tix_release_prepare as prepare_mod  # noqa: E402
import tix_release_publish as publish_mod  # noqa: E402
import tix_shadow_gate as shadow_gate  # noqa: E402
from tix_shadow import Refused  # noqa: E402


def _canon_digest(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def _make_private_dir(test_case, prefix="mci11-state-"):
    tmp = tempfile.TemporaryDirectory(prefix=prefix)
    test_case.addCleanup(tmp.cleanup)
    path = Path(tmp.name)
    path.chmod(0o700)
    return path


class Mci11CoverageAndSampleTests(unittest.TestCase):
    def test_all_eight_workflows_conversion_coverage(self):
        report = parity.verify_all_workflows(ROOT)
        self.assertFalse(report["active"])
        self.assertEqual(len(report["workflows"]), 8)
        self.assertEqual(report["jobs_count"], 16)
        self.assertEqual(report["rows_total"], 33)
        self.assertEqual(report["reusable_rows"], 3)
        self.assertEqual(len(report["rendered_rows"]), 7)
        self.assertEqual(len(report["missing_rows"]), 23)
        self.assertTrue(report["waves_valid"])
        self.assertTrue(report["tamper_rejected"])
        self.assertEqual(
            report["missing_by_status"],
            {
                "MCI-07:missing_container_options_and_history": 1,
                "MCI-07:missing_driver": 3,
                "MCI-07:missing_macos_native": 5,
                "MCI-07:missing_prebuilt_image": 2,
                "MCI-07:missing_workspace_input_snapshot": 8,
                "MCI-09:missing": 4,
            },
        )

    def test_side_by_side_event_privilege_and_check_parity(self):
        report = parity.evaluate_side_by_side(ROOT)
        self.assertEqual(report["mismatches"], [])
        self.assertTrue(report["shadow_checks_disjoint"])
        self.assertTrue(report["preview_check_disjoint"])
        self.assertEqual(report["external_trigger_workflows"], 6)
        self.assertEqual(report["workflow_call_only_workflows"], 2)
        self.assertGreaterEqual(report["events_tested"], 16)
        self.assertEqual(report["comparisons"], report["events_tested"] * 8)
        self.assertIn("internal_pr_rust_labeled", report["rejected_by_default_pr_types"])
        self.assertIn("internal_pr_rust_attempt_2", report["concurrency_checked_events"])
        # Ensure packages/contents write scopes enforce shadow isolation.
        for wf, priv in report["privilege_boundaries"].items():
            self.assertFalse(priv["guest_tokens"], wf)
            if priv["write_scopes"]:
                self.assertTrue(priv["shadow_isolation"], wf)

    def test_phase_checks_converted_concurrency_controller(self):
        phase_adm = parity.WORKFLOW_ADMISSION_SPECS[".github/workflows/phase-checks.yml"]
        ctrl = mci06_images.ConcurrencyController()
        pr_attempt_1_a = {
            "event": "pull_request",
            "pr_number": 42,
            "run_id": 100,
            "run_attempt": 1,
        }
        pr_attempt_1_b = {
            "event": "pull_request",
            "pr_number": 42,
            "run_id": 101,
            "run_attempt": 1,
        }
        pr_attempt_2_a = {
            "event": "pull_request",
            "pr_number": 42,
            "run_id": 102,
            "run_attempt": 2,
        }
        pr_attempt_2_b = {
            "event": "pull_request",
            "pr_number": 42,
            "run_id": 102,
            "run_attempt": 2,
        }
        g1, c1 = parity._eval_converted_concurrency(phase_adm, pr_attempt_1_a)
        self.assertEqual((g1, c1), ("phase-trial-42", True))
        first = ctrl.submit(g1, "run-1", cancel_in_progress=c1)
        self.assertEqual(first["status"], "running")

        g1b, c1b = parity._eval_converted_concurrency(phase_adm, pr_attempt_1_b)
        self.assertEqual((g1b, c1b), ("phase-trial-42", True))
        second = ctrl.submit(g1b, "run-2", cancel_in_progress=c1b)
        self.assertEqual(second["status"], "running")
        self.assertEqual(second["cancelled"], "run-1")

        g2, c2 = parity._eval_converted_concurrency(phase_adm, pr_attempt_2_a)
        self.assertEqual((g2, c2), ("phase-suite-102-2", False))
        rerun1 = ctrl.submit(g2, "rerun-1", cancel_in_progress=c2)
        self.assertEqual(rerun1["status"], "running")
        g2b, c2b = parity._eval_converted_concurrency(phase_adm, pr_attempt_2_b)
        rerun2 = ctrl.submit(g2b, "rerun-2", cancel_in_progress=c2b)
        self.assertEqual(rerun2["status"], "queued")
        self.assertIsNone(rerun2["cancelled"])

    def test_separate_sample_repo_and_bundle_rollback(self):
        report = parity.verify_sample_repo()
        self.assertEqual(report["files_count"], 4)
        self.assertEqual(report["jobs_count"], 4)
        self.assertEqual(report["missing"], [])
        self.assertNotEqual(report["source_v1"], report["source_v2"])
        self.assertNotEqual(report["digest_v1"], report["digest_v2"])
        self.assertFalse(report["canary_leaked"])
        self.assertTrue(report["rollback_v2_to_v1_verified"])
        self.assertTrue(report["tamper_rejected"])


class Mci11EventAndFailureDrills(unittest.TestCase):
    def _pr_fixture(self, *, same_repo=True, base_sha="b" * 40, head_sha="a" * 40, state="open", base_ref="main"):
        base_repo = {"id": 20, "full_name": "example/code"}
        head_repo = base_repo if same_repo else {"id": 999, "full_name": "fork/code"}
        pull = {
            "number": 7,
            "state": state,
            "labels": [{"name": "phase-release"}],
            "base": {"sha": base_sha, "ref": base_ref, "repo": base_repo},
            "head": {"sha": head_sha, "ref": "release/v1.2.0", "repo": head_repo},
        }
        plan = {
            "repository": "example/code",
            "head": "a" * 40,
            "tree": "c" * 40,
            "policy_sha256": "d" * 64,
            "execution_sha256": "e" * 64,
            "execution": {"approval": "f" * 64, "image": "sha256:" + "a" * 64},
            "checks": [{"check_id": "unit", "kind": "command", "argv": ["true"], "version": "1"}],
        }
        pin = {
            "project": "example",
            "ticket": "shadow-7",
            "revision": 1,
            "pr": 7,
            "repository_id": 20,
            "base": "b" * 40,
            "expires_at": 200,
            "plan_sha256": _canon_digest(plan),
        }
        return base_repo, pull, plan, pin

    def _signed_delivery(self, secret, payload):
        raw = json.dumps(payload).encode("utf-8")
        sig = "sha256=" + hmac.digest(secret, raw, "sha256").hex()
        return raw, sig

    def test_untrusted_fork_pr_refused_across_adapters(self):
        repo, fork_pull, plan, pin = self._pr_fixture(same_repo=False)
        secret = b"s" * 32
        raw, sig = self._signed_delivery(
            secret,
            {"action": "opened", "number": 7, "repository": repo, "pull_request": fork_pull},
        )
        tix_calls = []
        with self.assertRaises(Refused):
            tix_event.admit(pin, plan, secret, sig, raw, lambda p: None, lambda *a: tix_calls.append(a), now=lambda: 100)
        self.assertEqual(tix_calls, [])

        # Preview adapter also refuses fork PR before any Tix submission.
        prev_plan = {
            **plan,
            "checks": [{"check_id": "preview", "kind": "command", "argv": ["fixture", "--phase-release-label", "true"], "version": "1"}],
        }
        prev_pin = {**pin, "has_phase_release_label": True, "plan_sha256": _canon_digest(prev_plan)}
        with self.assertRaises(Refused):
            prepare_mod.admit_preview(
                prev_pin, prev_plan, secret, sig, raw, lambda p: None, lambda *a: tix_calls.append(a), now=lambda: 100
            )
        self.assertEqual(tix_calls, [])

    def test_duplicate_delivery_and_stale_head_supersession_drills(self):
        repo, pull, plan, pin = self._pr_fixture()
        secret = b"k" * 32
        raw, sig = self._signed_delivery(
            secret,
            {"action": "opened", "number": 7, "repository": repo, "pull_request": pull},
        )
        frozen = tix_event.snapshot(pin, plan)
        op = frozen["request_id"] + ".0"
        run_id = sha256(f'ci-run:"{op}":1'.encode()).hexdigest()
        state = {"dispatch": "waiting_for_listener", "superseded_at": None, "requests": 0, "live": pull}

        def gh(path):
            if path == "git/ref/heads/main":
                return {"object": {"type": "commit", "sha": "b" * 40}}
            if path == "pulls/7":
                return state["live"]
            if path == "git/commits/" + "a" * 40:
                return {"sha": "a" * 40, "tree": {"sha": "c" * 40}}
            raise AssertionError(path)

        def tix(*args):
            if args[0] == "request":
                state["requests"] += 1
                return frozen
            if args[0] == "supersede":
                state["dispatch"] = "superseded"
                state["superseded_at"] = 150
                return {"request_id": frozen["request_id"], "superseded_at": 150}
            dispatch = {
                "state": state["dispatch"],
                "checks": [{
                    "check_id": "unit",
                    "operation_id": op,
                    "run_id": run_id,
                    "attempt": 1,
                    "state": "cancelled" if state["dispatch"] == "superseded" else "running",
                    "required": 1,
                    "retry_authorized": 0,
                }],
            }
            if state["superseded_at"] is not None:
                dispatch["superseded_at"] = state["superseded_at"]
            return {"request": frozen, "dispatch": dispatch}

        req1 = tix_event.admit(pin, plan, secret, sig, raw, gh, tix, now=lambda: 100)
        req2 = tix_event.admit(pin, plan, secret, sig, raw, gh, tix, now=lambda: 100)
        self.assertEqual(req1, req2)

        # Move PR head -> stale head triggers awaiting plan and durable supersession.
        stale_pull = {**pull, "head": {**pull["head"], "sha": "9" * 40}}
        state["live"] = stale_pull
        stale_raw, stale_sig = self._signed_delivery(
            secret,
            {"action": "synchronize", "number": 7, "repository": repo, "pull_request": stale_pull},
        )
        with self.assertRaises(tix_event.AwaitingPlan):
            tix_event.admit(pin, plan, secret, stale_sig, stale_raw, gh, tix, now=lambda: 100)

        cancelled = tix_event.supersede_stale(pin, plan, req1, gh, tix, now=lambda: 100)
        self.assertEqual(cancelled, [run_id])
        # Replay after supersession stays idempotent.
        self.assertEqual(tix_event.supersede_stale(pin, plan, req1, gh, tix, now=lambda: 100), [run_id])
        # Resubmitting same delivery against superseded request is rejected (even if PR reverts to original head).
        state["live"] = pull
        with self.assertRaises(tix_event.Superseded):
            tix_event.admit(pin, plan, secret, sig, raw, gh, tix, now=lambda: 100)

    def test_failed_checks_optional_summary_and_retry_gate_refusal(self):
        state_dir = _make_private_dir(self)
        pool = {
            "pool_id": "phase-linux-amd64",
            "project": "tixology",
            "ticket": "shadow-amd",
            "revision": 1,
            "request_id": "3" * 64,
            "plan_sha256": "4" * 64,
            "checks": ["quality/lean", "quality/profile"],
        }
        gate_pin = {
            "repository": "example/repo",
            "repository_id": 42,
            "app": 18,
            "target_kind": "pull_request",
            "gate_name": "Tix shadow / phase-checks",
            "pr": 7,
            "base": "b" * 40,
            "head": "a" * 40,
            "tree": "c" * 40,
            "project": "tixology",
            "enforce_head_current": True,
            "pools": [pool],
            "upstream_dependencies": {"release/select": "passed"},
            "protected_contexts": ["Phase checks / smoke"],
        }
        repo = {"full_name": "example/repo", "id": 42}
        created = []

        def gh(path, body=None):
            if path == "pulls/7":
                return {"state": "open", "number": 7, "head": {"repo": repo, "sha": "a" * 40}, "base": {"repo": repo, "sha": "b" * 40, "ref": "main"}}
            if path == "git/commits/" + "a" * 40:
                return {"sha": "a" * 40, "tree": {"sha": "c" * 40}}
            if path == "git/ref/heads/main":
                return {"object": {"type": "commit", "sha": "a" * 40}}
            if path.startswith("commits/" + "a" * 40 + "/check-runs?"):
                return {"total_count": len(created), "check_runs": list(created)}
            row = {**body, "app": {"id": 18}, "id": 200 + len(created)}
            created.append(row)
            return row

        # Pending retry refuses publication with zero GitHub writes.
        retry_res = {
            "pool_id": pool["pool_id"],
            "request_id": pool["request_id"],
            "repository": "example/repo",
            "head": "a" * 40,
            "tree": "c" * 40,
            "dispatch_state": "blocked",
            "checks": {
                "quality/lean": {"state": "timeout", "archive_complete": True, "retry_authorized": 1, "required": True},
                "quality/profile": {"state": "passed", "archive_complete": True, "retry_authorized": 0, "required": False},
            },
        }
        with self.assertRaises(Refused):
            shadow_gate.publish_gate(gate_pin, {pool["pool_id"]: lambda: retry_res}, gh, state_dir)
        self.assertEqual(created, [])

        # Required failure + optional failure publishes neutral Shadow gate failed with optional count.
        fail_res = {
            **retry_res,
            "checks": {
                "quality/lean": {"state": "failed", "archive_complete": True, "retry_authorized": 0, "required": True},
                "quality/profile": {"state": "failed", "archive_complete": True, "retry_authorized": 0, "required": False},
            },
        }
        shadow_gate.publish_gate(gate_pin, {pool["pool_id"]: lambda: fail_res}, gh, state_dir)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0]["conclusion"], "neutral")
        self.assertEqual(created[0]["output"]["title"], "Shadow gate failed")
        self.assertIn("1 optional failed", created[0]["output"]["summary"])

    def test_image_matrix_rerun_rejects_stale_recipe_digest(self):
        recipe_dir = _make_private_dir(self, prefix="mci11-recipe-")
        recipe = recipe_dir / "Dockerfile"
        recipe.write_text("FROM ubuntu:24.04@sha256:" + "a" * 64 + "\n", encoding="utf-8")
        sha_v1 = mci06_images.validate_dockerfile_pins(recipe)

        def fake_runner(*, arch, recipe, shadow_repo, runner_temp, actor, token, cancelled):
            return {
                "arch": arch,
                "phase": "all",
                "target": f"{shadow_repo}:{arch}-{sha_v1}",
                "recipe_sha256": sha_v1,
                "outcome": "passed" if arch == "amd64" else "failed",
                "reason": None if arch == "amd64" else "offline_verify_failed",
                "digest": "sha256:" + "1" * 64 if arch == "amd64" else None,
                "cleaned": True,
            }

        first = mci06_images.run_image_matrix(
            recipe=recipe, runner_temp=recipe_dir, actor="shadow-ci", token="tok", runner=fake_runner
        )
        self.assertEqual(first["outcome"], "failed")
        self.assertEqual(first["rows"]["amd64"]["outcome"], "passed")
        self.assertTrue(first["rows"]["arm64"]["cleaned"])

        # Change Dockerfile -> selective rerun referencing old amd64 row must refuse stale digest.
        recipe.write_text("FROM ubuntu:24.04@sha256:" + "b" * 64 + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "stale matrix row"):
            mci06_images.run_image_matrix(
                recipe=recipe,
                runner_temp=recipe_dir,
                actor="shadow-ci",
                token="tok",
                only_arches=["arm64"],
                previous=first,
                runner=fake_runner,
            )

    def test_interrupted_prepare_and_publish_recovery(self):
        # 1. Interrupted prepare-release branch creation reconciles via reservation marker.
        prep_fx = prep_tests.PrepareReleaseAdapterTests()
        prep_fx.setUp()
        prep_fx._setup(create_pr=False)
        self.addCleanup(prep_fx.doCleanups)
        notes = prepare_mod.compute_notes("x/y", prep_fx.work, prep_fx.releases, repo_dir=prep_fx.repo)
        _, expected_tree = prepare_mod.compute_tree_sha(
            prep_fx.repo, prep_fx.work, notes["notes_path"], notes["notes"].encode("utf-8")
        )
        orig_gh = prep_fx.gh.__call__
        lose = True

        def gh_lose(path, body=None, method="GET", **kw):
            nonlocal lose
            if method == "POST" and path == "git/trees":
                prep_fx.gh.trees[expected_tree] = body
                return {"sha": expected_tree}
            result = orig_gh(path, body=body, method=method, **kw)
            if method == "POST" and path == "git/refs" and lose:
                lose = False
                raise TimeoutError("lost branch ref reply")
            return result

        with self.assertRaises(TimeoutError):
            prepare_mod.prepare_release(prep_fx.pin, prep_fx.repo, gh_lose, prep_fx.state, now=lambda: 100)
        res = prepare_mod.prepare_release(prep_fx.pin, prep_fx.repo, gh_lose, prep_fx.state, now=lambda: 100)
        self.assertEqual(res["branch"], "release/" + res["tag"])
        self.assertEqual(len(prep_fx.gh.branches), 1)

        # 2. Interrupted release publication (mid-upload) resumes missing assets and preserves tag/bytes.
        work = _make_private_dir(self, prefix="mci11-pub-")
        fx = pub_tests._prepare_release_fixture(work)
        pub_tests._sign_approval(fx, {"drill": "mci11-interrupted-publish", "tag": fx["tag"]})
        publish_mod.export_public_statement(
            fx["tag"],
            fx["commit"],
            fx["repository"],
            fx["assets_dir"],
            fx["pin_path"],
            fx["stmt_dir"],
            fx["archive_dir"],
            fx["issuer_pub"],
            fx["release_priv"],
        )
        gh_state = pub_tests.LoopbackGitHubState()
        server, base_url = pub_tests.start_loopback_github(gh_state)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        client = publish_mod.GitHubReleaseClient(
            fx["repository"],
            "disposable-token",
            api_base=base_url,
            upload_base=base_url,
        )
        common = dict(
            repository=fx["repository"],
            repository_id=pub_tests.DISP_REPO_ID,
            tag=fx["tag"],
            commit=fx["commit"],
            pull=42,
            notes_path=fx["notes_path"],
            assets_dir=fx["assets_dir"],
            statement_dir=fx["stmt_dir"],
            pin_path=fx["pin_path"],
            state_dir=fx["state_dir"],
            client=client,
            expected_publisher_id=pub_tests.BOT_ID,
            expected_publisher_login=pub_tests.BOT_LOGIN,
            tag_key_path=fx["tag_key"],
            allowed_signers_path=fx["allowed_signers"],
            tag_principal=fx["principal"],
            tag_timestamp=1798000000,
            mode="shadow",
        )
        with self.assertRaises(Refused):
            publish_mod.publish_release(**common, interrupt_after="upload:2")
        published = publish_mod.publish_release(**common)
        self.assertEqual(published["status"], "published")
        replay = publish_mod.publish_release(**common)
        self.assertEqual(replay["status"], "already_published")
        self.assertEqual(replay["tag_sha"], published["tag_sha"])
        self.assertEqual(len(gh_state.releases), 1)
        self.assertEqual(len(gh_state.refs), 1)
        upload_names = [name for kind, name in gh_state.writes if kind == "upload"]
        self.assertEqual(len(upload_names), 6)
        self.assertEqual(set(upload_names), set(publish_mod.ALL_PUBLISHED_ASSETS))


class Mci11RollbackRehearsalTests(unittest.TestCase):
    def test_zero_gap_rollback_happy_path(self):
        summary = parity.rehearse_rollback(ROOT)
        self.assertGreaterEqual(summary["min_required_checks_seen"], 1)
        self.assertEqual(summary["publisher_lock_holder"], "github-actions")
        self.assertEqual(summary["duplicate_publications"], 0)
        self.assertEqual(summary["duplicate_tags"], 0)
        self.assertTrue(summary["install_verified"])
        self.assertEqual(
            summary["steps_completed"],
            [
                "freeze_native",
                "drain_or_revoke_leases",
                "reconcile_writes",
                "restore_actions_workflows",
                "add_original_required_checks",
                "validate_original_app_checks",
                "retire_native_required_check",
                "transfer_publisher_lock",
                "resume_missing_release_work",
                "verify_install",
            ],
        )

    def test_rollback_refuses_protection_gap_unsafe_lock_transfer_and_tampered_workflows(self):
        digests = {rel: sha256((ROOT / rel).read_bytes()).hexdigest() for rel in parity.ORIGINAL_WORKFLOWS}

        # 1. Cannot retire native required check before adding and validating Actions checks.
        r1 = parity.RollbackRehearsal(
            expected_workflow_digests=digests,
            native_required_check="Tix CI / phase-checks",
            original_required_checks=["smoke"],
            expected_app_id=15368,
        )
        r1.freeze_native()
        with self.assertRaises(parity.RollbackRefused):
            r1.retire_native_required_check()
        self.assertEqual(r1.required_checks, ["Tix CI / phase-checks"])

        # 2. Cannot transfer publisher lock while leases remain or writer stop is unproven.
        r2 = parity.RollbackRehearsal(
            expected_workflow_digests=digests,
            native_required_check="Tix CI / phase-checks",
            original_required_checks=["smoke"],
            expected_app_id=15368,
            active_leases=1,
        )
        r2.freeze_native()
        with self.assertRaises(parity.RollbackRefused):
            r2.transfer_publisher_lock("github-actions")
        r2.drain_or_revoke_leases(prove_writer_stopped=False)
        with self.assertRaises(parity.RollbackRefused):
            r2.transfer_publisher_lock("github-actions")

        # 3. Ambiguous remote state escalates and keeps writes frozen with old lock holder.
        r3 = parity.RollbackRehearsal(
            expected_workflow_digests=digests,
            native_required_check="Tix CI / phase-checks",
            original_required_checks=["smoke"],
            expected_app_id=15368,
            ambiguous_remote=True,
        )
        r3.freeze_native()
        r3.drain_or_revoke_leases(prove_writer_stopped=True)
        with self.assertRaises(parity.RollbackEscalationRequired):
            r3.reconcile_writes()
        with self.assertRaises(parity.RollbackRefused):
            r3.transfer_publisher_lock("github-actions")
        self.assertEqual(r3.publisher_lock_holder, "tix-ci")
        self.assertTrue(r3.native_frozen)

        # 4. Tampered workflow SHA-256 refuses restoration.
        r4 = parity.RollbackRehearsal(
            expected_workflow_digests=digests,
            native_required_check="Tix CI / phase-checks",
            original_required_checks=["smoke"],
            expected_app_id=15368,
        )
        r4.freeze_native()
        bad_digests = dict(digests)
        bad_digests[parity.ORIGINAL_WORKFLOWS[0]] = "0" * 64
        with self.assertRaises(parity.RollbackRefused):
            r4.restore_actions_workflows(bad_digests)

        # 5. Wrong head_sha on original App check refuses validation.
        r5 = parity.RollbackRehearsal(
            expected_workflow_digests=digests,
            native_required_check="Tix CI / phase-checks",
            original_required_checks=["smoke"],
            expected_app_id=15368,
        )
        r5.freeze_native()
        r5.drain_or_revoke_leases(prove_writer_stopped=True)
        r5.reconcile_writes()
        r5.restore_actions_workflows(digests)
        r5.add_original_required_checks()
        with self.assertRaises(parity.RollbackRefused):
            r5.validate_original_app_checks(
                [{"name": "smoke", "app_id": 15368, "head_sha": "f" * 40, "status": "completed", "conclusion": "success"}],
                expected_sha="a" * 40,
            )

        # 6. Duplicate resume (already-uploaded asset or already published) increments duplicate_publications and refuses.
        r6 = parity.RollbackRehearsal(
            expected_workflow_digests=digests,
            native_required_check="Tix CI / phase-checks",
            original_required_checks=["smoke"],
            expected_app_id=15368,
            already_uploaded=["tix-aarch64-apple-darwin"],
        )
        r6.freeze_native()
        r6.drain_or_revoke_leases(prove_writer_stopped=True)
        r6.reconcile_writes()
        r6.restore_actions_workflows(digests)
        r6.add_original_required_checks()
        r6.validate_original_app_checks(
            [{"name": "smoke", "app_id": 15368, "head_sha": "a" * 40, "status": "completed", "conclusion": "success"}],
            expected_sha="a" * 40,
        )
        r6.retire_native_required_check()
        r6.transfer_publisher_lock("github-actions")
        with self.assertRaises(parity.RollbackRefused):
            r6.resume_missing_release_work(missing_assets=["tix-aarch64-apple-darwin"])
        self.assertEqual(r6.duplicate_publications, 1)
        r6.resume_missing_release_work(missing_assets=["tix-agent-turn.zip"])
        with self.assertRaises(parity.RollbackRefused):
            r6.resume_missing_release_work(missing_assets=["statement.json"])
        self.assertEqual(r6.duplicate_publications, 2)


if __name__ == "__main__":
    unittest.main()
