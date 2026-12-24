"""Offline tests for fail-closed shadow gate identity and status delivery."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/scripts"))
import tix_shadow_gate as gate  # noqa: E402
from tix_shadow import Refused  # noqa: E402


def make_pin(target_kind="pull_request", pools=None, deps=None,
             gate_name="Tix shadow / phase-checks", protected_contexts=None):
    if pools is None:
        pools = [
            {
                "pool_id": "quality-linux-arm64",
                "project": "tixology",
                "ticket": "shadow-arm",
                "revision": 1,
                "request_id": "1" * 64,
                "plan_sha256": "2" * 64,
                "checks": ["quality/lint", "quality/conformance-native"],
            },
            {
                "pool_id": "phase-linux-amd64",
                "project": "tixology",
                "ticket": "shadow-amd",
                "revision": 1,
                "request_id": "3" * 64,
                "plan_sha256": "4" * 64,
                "checks": ["quality/lean", "quality/profile"],
            },
        ]
    if deps is None:
        deps = {"release/select": "passed"}
    if protected_contexts is None:
        protected_contexts = ["Phase checks / smoke"]
    return {
        "repository": "example/repo",
        "repository_id": 42,
        "app": 18,
        "target_kind": target_kind,
        "gate_name": gate_name,
        "pr": 7 if target_kind == "pull_request" else None,
        "base": "b" * 40,
        "head": "a" * 40,
        "tree": "c" * 40,
        "project": "tixology",
        "enforce_head_current": True,
        "pools": pools,
        "upstream_dependencies": deps,
        "protected_contexts": list(protected_contexts),
    }


def make_pool_result(pool, check_states, *, dispatch_state="passed", superseded_at=None,
                     head="a" * 40, tree="c" * 40, repository="example/repo"):
    res = {
        "pool_id": pool["pool_id"],
        "request_id": pool["request_id"],
        "repository": repository,
        "head": head,
        "tree": tree,
        "dispatch_state": dispatch_state,
        "checks": check_states,
    }
    if superseded_at is not None:
        res["superseded_at"] = superseded_at
    return res


def all_passed(pool):
    return make_pool_result(
        pool,
        {
            cid: {"state": "passed", "archive_complete": True, "retry_authorized": 0}
            for cid in pool["checks"]
        },
    )


class ShadowGate(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.state.chmod(0o700)
        self.repo = {"full_name": "example/repo", "id": 42}
        self.pull = {
            "state": "open",
            "number": 7,
            "head": {"repo": self.repo, "sha": "a" * 40},
            "base": {"repo": self.repo, "sha": "b" * 40, "ref": "main"},
        }
        self.tip = "b" * 40
        self.main_tip = "a" * 40
        self.tree = "c" * 40
        self.existing_runs = [
            {
                "name": "Phase checks / smoke",
                "app": {"id": 15368},
                "status": "completed",
                "conclusion": "success",
            }
        ]
        self.created_runs = []
        self.writes = 0
        self.lost_reply = False
        self.protected_contexts = ["Phase checks / smoke"]

    def github(self, path, body=None):
        if path == "pulls/7":
            return self.pull
        if path == "git/commits/" + "a" * 40:
            return {"sha": "a" * 40, "tree": {"sha": self.tree}}
        if path == "git/ref/heads/main":
            return {"object": {"type": "commit", "sha": self.main_tip}}
        if path.startswith("commits/" + "a" * 40 + "/check-runs?"):
            rows = self.existing_runs + self.created_runs
            return {"total_count": len(rows), "check_runs": list(rows)}
        self.assertEqual(path, "check-runs")
        self.writes += 1
        row = dict(body, app={"id": 18}, id=100 + self.writes)
        self.created_runs.append(row)
        if self.lost_reply:
            raise TimeoutError("lost reply")
        return row

    def test_identity_validation_rejects_collisions_and_bad_prefix(self):
        checks = [
            {
                "check_id": "quality/lint",
                "github_check_name": "Phase checks / quality (lint)",
                "shadow_check_name": "Tix shadow / quality (lint)",
            }
        ]
        # Disjoint succeeds
        gate.validate_identities(checks, ["Phase checks / quality (lint)"], ["Phase checks / quality (lint)"])
        # Collides with existing Actions check name
        with self.assertRaises(Refused):
            gate.validate_identities(
                checks, ["Tix shadow / quality (lint)"], []
            )
        # Collides with protected context
        with self.assertRaises(Refused):
            gate.validate_identities(
                checks, [], ["Tix shadow / quality (lint)"]
            )
        # Missing shadow prefix
        bad = [dict(checks[0], shadow_check_name="quality (lint)")]
        with self.assertRaises(Refused):
            gate.validate_identities(bad, [], [])
        # Duplicate shadow name
        dup = checks + [dict(checks[0], check_id="quality/other", github_check_name="other")]
        with self.assertRaises(Refused):
            gate.validate_identities(dup, [], [])

    def test_pass_publishes_neutral_gate_and_preserves_existing_checks(self):
        pin = make_pin()
        verifiers = {p["pool_id"]: (lambda p=p: all_passed(p)) for p in pin["pools"]}
        check_id = gate.publish_gate(
            pin, verifiers, self.github, self.state, protected_contexts=self.protected_contexts
        )
        self.assertEqual(check_id, 101)
        self.assertEqual(self.writes, 1)
        # Existing Actions check untouched
        self.assertEqual(len(self.existing_runs), 1)
        self.assertEqual(self.existing_runs[0]["conclusion"], "success")
        posted = self.created_runs[0]
        self.assertEqual(posted["name"], "Tix shadow / phase-checks")
        self.assertEqual(posted["conclusion"], "neutral")
        self.assertEqual(posted["output"]["title"], "Shadow gate passed")
        self.assertNotIn("optional failed", posted["output"]["summary"])
        self.assertNotIn("shadow-arm", json.dumps(posted))
        self.assertNotIn("shadow-amd", json.dumps(posted))

    def test_failed_check_publishes_neutral_failed_gate(self):
        pin = make_pin()
        def verify(pool):
            res = all_passed(pool)
            if pool["pool_id"] == "phase-linux-amd64":
                res["dispatch_state"] = "blocked"
                res["checks"]["quality/lean"]["state"] = "failed"
            return res
        verifiers = {p["pool_id"]: (lambda p=p: verify(p)) for p in pin["pools"]}
        gate.publish_gate(pin, verifiers, self.github, self.state, protected_contexts=self.protected_contexts)
        self.assertEqual(self.writes, 1)
        self.assertEqual(self.created_runs[0]["conclusion"], "neutral")
        self.assertEqual(self.created_runs[0]["output"]["title"], "Shadow gate failed")

    def test_failed_upstream_dependency_blocks_pass(self):
        for bad_dep in ("failed", "cancelled", "skipped", "missing", "expired"):
            with self.subTest(dep=bad_dep):
                state = Path(self.state) / f"dep-{bad_dep}"
                state.mkdir(mode=0o700)
                self.created_runs.clear()
                self.writes = 0
                pin = make_pin(deps={"release/select": bad_dep})
                verifiers = {p["pool_id"]: (lambda p=p: all_passed(p)) for p in pin["pools"]}
                gate.publish_gate(pin, verifiers, self.github, state, protected_contexts=self.protected_contexts)
                self.assertEqual(self.writes, 1)
                self.assertEqual(self.created_runs[0]["output"]["title"], "Shadow gate failed")
                self.assertIn("dependency", self.created_runs[0]["output"]["summary"].lower())

    def test_stale_head_and_superseded_refuse_with_zero_writes(self):
        pin = make_pin()
        verifiers = {p["pool_id"]: (lambda p=p: all_passed(p)) for p in pin["pools"]}
        # PR head moved
        orig = self.pull
        for edit in (
            {"state": "closed"},
            {"head": {"repo": self.repo, "sha": "f" * 40}},
            {"base": {"repo": self.repo, "sha": "e" * 40, "ref": "main"}},
            {"base": {"repo": self.repo, "sha": "b" * 40, "ref": "develop"}},
            {"head": {"repo": {"full_name": "fork/repo", "id": 99}, "sha": "a" * 40}},
        ):
            with self.subTest(edit=edit):
                self.pull = orig | edit
                with self.assertRaises(Refused):
                    gate.publish_gate(pin, verifiers, self.github, self.state)
        self.pull = orig
        # Head moved during pool verification
        def moving_verify(pool):
            self.pull = dict(orig, head={"repo": self.repo, "sha": "d" * 40})
            return all_passed(pool)
        with self.assertRaises(Refused):
            gate.publish_gate(
                pin, {p["pool_id"]: (lambda p=p: moving_verify(p)) for p in pin["pools"]},
                self.github, self.state,
            )
        self.pull = orig
        # Tree mismatch
        self.tree = "9" * 40
        with self.assertRaises(Refused):
            gate.publish_gate(pin, verifiers, self.github, self.state)
        self.tree = "c" * 40
        # Superseded Tix dispatch
        sup_verifiers = {
            p["pool_id"]: (
                lambda p=p: make_pool_result(
                    p, {c: {"state": "cancelled", "archive_complete": False, "retry_authorized": 0} for c in p["checks"]},
                    dispatch_state="superseded", superseded_at=1700000001,
                )
            )
            for p in pin["pools"]
        }
        with self.assertRaises(Refused):
            gate.publish_gate(pin, sup_verifiers, self.github, self.state)
        self.assertEqual(self.writes, 0)

    def test_main_push_stale_ref_refused(self):
        pin = make_pin(target_kind="main_push")
        verifiers = {p["pool_id"]: (lambda p=p: all_passed(p)) for p in pin["pools"]}
        self.main_tip = "f" * 40
        with self.assertRaises(Refused):
            gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(self.writes, 0)
        self.main_tip = "a" * 40
        gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(self.writes, 1)

    def test_lost_listener_and_incomplete_archive_fail_closed(self):
        pin = make_pin()
        for bad_state in (
            {"state": "queued", "archive_complete": False, "retry_authorized": 0},
            {"state": "leased", "archive_complete": False, "retry_authorized": 0},
            {"state": "running", "archive_complete": False, "retry_authorized": 0},
            {"state": "expired", "archive_complete": False, "retry_authorized": 0},
            {"state": "cancelled", "archive_complete": False, "retry_authorized": 0},
            {"state": "timeout", "archive_complete": False, "retry_authorized": 0},
            {"state": "infrastructure_error", "archive_complete": False, "retry_authorized": 0},
            {"state": "passed", "archive_complete": False, "retry_authorized": 0},
            {"state": "passed", "archive_complete": True, "retry_authorized": 1},
        ):
            with self.subTest(bad_state=bad_state):
                def verify(pool):
                    res = all_passed(pool)
                    if pool["pool_id"] == "phase-linux-amd64":
                        res["checks"]["quality/profile"] = dict(bad_state)
                    return res
                verifiers = {p["pool_id"]: (lambda p=p: verify(p)) for p in pin["pools"]}
                with self.assertRaises(Refused):
                    gate.publish_gate(pin, verifiers, self.github, self.state)
        # Missing pool verifier
        with self.assertRaises(Refused):
            gate.publish_gate(pin, {"quality-linux-arm64": lambda: all_passed(pin["pools"][0])}, self.github, self.state)
        # Cross-pool revision mismatch
        def mismatched(pool):
            res = all_passed(pool)
            if pool["pool_id"] == "phase-linux-amd64":
                res["head"] = "f" * 40
            return res
        with self.assertRaises(Refused):
            gate.publish_gate(
                pin, {p["pool_id"]: (lambda p=p: mismatched(p)) for p in pin["pools"]},
                self.github, self.state,
            )
        self.assertEqual(self.writes, 0)

    def test_empty_protected_contexts_rejected(self):
        pin = make_pin(protected_contexts=[])
        with self.assertRaises(Refused):
            gate.validate_gate_pin(pin)
        verifiers = {p["pool_id"]: (lambda p=p: all_passed(p)) for p in pin["pools"]}
        with self.assertRaises(Refused):
            gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(self.writes, 0)

    def test_gate_name_collision_with_existing_check_or_protected_context_refused(self):
        pin = make_pin(gate_name="Tix shadow / phase-checks")
        verifiers = {p["pool_id"]: (lambda p=p: all_passed(p)) for p in pin["pools"]}
        with self.assertRaises(Refused):
            gate.publish_gate(
                pin, verifiers, self.github, self.state,
                protected_contexts=["Tix shadow / phase-checks"],
            )
        colliding_pin = make_pin(
            gate_name="Tix shadow / phase-checks",
            protected_contexts=["Tix shadow / phase-checks"],
        )
        with self.assertRaises(Refused):
            gate.validate_gate_pin(colliding_pin)
        self.existing_runs.append(
            {"name": "Tix shadow / phase-checks", "app": {"id": 15368}, "status": "completed", "conclusion": "success"}
        )
        with self.assertRaises(Refused):
            gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(self.writes, 0)

    def test_paginated_check_runs_detects_collision_on_second_page(self):
        filler = [
            {
                "name": f"Actions / check-{i}",
                "app": {"id": 15368},
                "status": "completed",
                "conclusion": "success",
            }
            for i in range(105)
        ]
        self.existing_runs = filler + [
            {
                "name": "Tix shadow / phase-checks",
                "app": {"id": 15368},
                "status": "completed",
                "conclusion": "success",
            }
        ]
        def paginated_github(path, body=None):
            if path.startswith("commits/" + "a" * 40 + "/check-runs?"):
                page = int(path.split("page=")[1].split("&")[0])
                rows = self.existing_runs + self.created_runs
                start = (page - 1) * 100
                return {"total_count": len(rows), "check_runs": rows[start:start + 100]}
            return self.github(path, body)

        pin = make_pin()
        verifiers = {p["pool_id"]: (lambda p=p: all_passed(p)) for p in pin["pools"]}
        with self.assertRaises(Refused):
            gate.publish_gate(pin, verifiers, paginated_github, self.state)
        self.assertEqual(self.writes, 0)

    def test_blocked_dispatch_with_all_checks_passed_refused(self):
        pin = make_pin()
        def blocked_all_passed(pool):
            return make_pool_result(
                pool,
                {
                    cid: {"state": "passed", "archive_complete": True, "retry_authorized": 0}
                    for cid in pool["checks"]
                },
                dispatch_state="blocked",
            )
        verifiers = {p["pool_id"]: (lambda p=p: blocked_all_passed(p)) for p in pin["pools"]}
        with self.assertRaises(Refused):
            gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(self.writes, 0)

    def test_passed_dispatch_with_failed_required_check_refused(self):
        pin = make_pin()
        def passed_with_failure(pool):
            res = all_passed(pool)
            if pool["pool_id"] == "phase-linux-amd64":
                res["checks"]["quality/lean"]["state"] = "failed"
            return res
        verifiers = {p["pool_id"]: (lambda p=p: passed_with_failure(p)) for p in pin["pools"]}
        with self.assertRaises(Refused):
            gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(self.writes, 0)

    def test_optional_failed_check_allows_passed_dispatch(self):
        pin = make_pin()
        def with_optional_failure(pool):
            res = all_passed(pool)
            if pool["pool_id"] == "phase-linux-amd64":
                res["checks"]["quality/lean"] = {
                    "state": "failed",
                    "archive_complete": True,
                    "retry_authorized": 0,
                    "required": False,
                }
            return res
        verifiers = {p["pool_id"]: (lambda p=p: with_optional_failure(p)) for p in pin["pools"]}
        gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(self.writes, 1)
        self.assertEqual(self.created_runs[0]["output"]["title"], "Shadow gate passed")
        self.assertIn("3 passed, 0 failed (1 optional failed)", self.created_runs[0]["output"]["summary"])

    def test_verify_pool_rejects_unlisted_checks_and_pinned_mismatches(self):
        pool = {
            "pool_id": "quality-linux-arm64",
            "project": "tixology",
            "ticket": "shadow-arm",
            "revision": 2,
            "request_id": "1" * 64,
            "plan_sha256": "2" * 64,
            "checks": ["quality/lint"],
        }
        base_req = {
            "project": "tixology",
            "ticket": "shadow-arm",
            "revision": 2,
            "repository": "example/repo",
            "head": "a" * 40,
            "tree": "c" * 40,
            "request_id": "1" * 64,
            "plan_sha256": "2" * 64,
        }
        base_checks = [
            {
                "check_id": "quality/lint",
                "run_id": "run-lint",
                "state": "passed",
                "retry_authorized": 0,
                "required": 1,
            }
        ]

        def run_with(req, dispatch, outcome="passed"):
            payload = json.dumps({"request": req, "dispatch": dispatch}).encode()
            proc = type("Proc", (), {"returncode": 0, "stdout": payload, "stderr": b""})()
            with patch("tix_shadow_gate.subprocess.run", return_value=proc), \
                    patch("tix_shadow_gate.verify_attempt", return_value=outcome):
                return gate.verify_pool(pool, ["/trusted/tix"], self.state, {})

        # Happy path returns server-verified request_id and required bool
        res = run_with(base_req, {"state": "passed", "checks": base_checks})
        self.assertEqual(res["request_id"], "1" * 64)
        self.assertEqual(res["checks"]["quality/lint"]["required"], True)

        # Unlisted failed/expired checks fail closed
        for extra_state in ("failed", "expired"):
            with self.subTest(unlisted=extra_state):
                extra = {
                    "check_id": "quality/unlisted",
                    "run_id": "run-extra",
                    "state": extra_state,
                    "retry_authorized": 0,
                    "required": 1,
                }
                with self.assertRaises(Refused):
                    run_with(base_req, {"state": "blocked", "checks": base_checks + [extra]})

        # Duplicate check_id in dispatch fails closed
        with self.assertRaises(Refused):
            run_with(base_req, {"state": "passed", "checks": base_checks + list(base_checks)})

        # Mismatched project, ticket, revision, request_id, plan_sha256 fail closed
        for field, bad_val in (
            ("project", "other-project"),
            ("ticket", "other-ticket"),
            ("revision", 1),
            ("request_id", "9" * 64),
            ("plan_sha256", "8" * 64),
        ):
            with self.subTest(mismatch=field):
                bad_req = dict(base_req, **{field: bad_val})
                with self.assertRaises(Refused):
                    run_with(bad_req, {"state": "passed", "checks": base_checks})

        # Missing project in pool pin fails closed
        pool_no_project = {k: v for k, v in pool.items() if k != "project"}
        with self.assertRaises(Refused):
            gate.verify_pool(pool_no_project, ["/trusted/tix"], self.state, {})

        # Pool pin project mismatching top-level pin fails closed
        bad_pin = make_pin()
        bad_pin["pools"][0]["project"] = "other-project"
        with self.assertRaises(Refused):
            gate.validate_gate_pin(bad_pin)

    def test_lost_reply_reconciles_without_duplicate_write(self):
        pin = make_pin()
        verifiers = {p["pool_id"]: (lambda p=p: all_passed(p)) for p in pin["pools"]}
        self.lost_reply = True
        with self.assertRaises(TimeoutError):
            gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(self.writes, 1)
        # Replay reconciles via GET with zero extra POSTs
        check_id = gate.publish_gate(pin, verifiers, self.github, self.state)
        self.assertEqual(check_id, 101)
        self.assertEqual(self.writes, 1)

    def test_cli_private_files_and_no_token_leak(self):
        pin = make_pin()
        pin_file = self.state / "gate.json"
        pin_file.write_text(json.dumps(pin))
        pin_file.chmod(0o600)
        token_file = self.state / "token"
        token_file.write_text("secret-token-value")
        token_file.chmod(0o600)
        argv = [
            "tix_shadow_gate", str(self.state), "--tix", "/trusted/tix",
            "--profile", "reader", "--origin", "https://example.org",
            "--publish", str(token_file),
        ]

        def fake_verify(pool, command, trust_dir, env):
            self.assertNotIn("secret-token-value", str((command, env)))
            self.assertNotIn(str(token_file), str((command, env)))
            return all_passed(pool)

        with patch.object(sys, "argv", argv), \
                patch("tix_shadow_gate.verify_pool", fake_verify), \
                patch("tix_shadow_gate.github_client", return_value=self.github), \
                patch("builtins.print"):
            gate.main()
        self.assertEqual(self.writes, 1)
        # Protected context collision rejected through CLI main()
        colliding_pin = make_pin(
            gate_name="Tix shadow / phase-checks",
            protected_contexts=["Tix shadow / phase-checks"],
        )
        pin_file.write_text(json.dumps(colliding_pin))
        pin_file.chmod(0o600)
        token_file.chmod(0o600)
        self.writes = 0
        with patch.object(sys, "argv", argv), \
                patch("tix_shadow_gate.verify_pool", fake_verify), \
                patch("tix_shadow_gate.github_client", return_value=self.github), \
                self.assertRaises(Refused):
            gate.main()
        self.assertEqual(self.writes, 0)

        # Local mode (no --publish) catches head/tree mismatch across pools
        local_argv = [
            "tix_shadow_gate", str(self.state), "--tix", "/trusted/tix",
            "--profile", "reader", "--origin", "https://example.org",
        ]
        pin_file.write_text(json.dumps(make_pin()))
        pin_file.chmod(0o600)
        def mismatched_verify(pool, command, trust_dir, env):
            res = all_passed(pool)
            res["tree"] = "0" * 40
            return res
        with patch.object(sys, "argv", local_argv), \
                patch("tix_shadow_gate.verify_pool", mismatched_verify), \
                self.assertRaises(Refused):
            gate.main()

        # Insecure permissions rejected
        token_file.chmod(0o644)
        with patch.object(sys, "argv", argv), self.assertRaises(Refused):
            gate.main()


if __name__ == "__main__":
    unittest.main()
