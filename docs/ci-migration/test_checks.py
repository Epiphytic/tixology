"""Offline tests for MCI-07 workflow conversion and matched-revision parity."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks  # noqa: E402

IMAGE_AMD64 = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8"
IMAGE_ARM64 = "ghcr.io/epiphytic/tixology-ci@sha256:c9b2a8f2074224c8808e58552d40485631021f225555e9a773bb7f0f5874158f"
UBUNTU_2204_DIGEST = "sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb"

EXPECTED_GATES = {
    "pr-smoke",
    "lint",
    "unit",
    "lean",
    "conformance-native",
    "conformance-worker",
    "preview-native",
    "preview-worker",
    "parity",
    "profile",
    "handoffs",
    "install",
    "rdf-preflight",
    "codex-native",
}


class ChecksCatalog(unittest.TestCase):
    def test_catalog_covers_all_workflows_calls_rows_and_pools(self):
        catalog = checks.build_catalog(ROOT)
        self.assertEqual(
            sorted(catalog["workflows"]),
            ["phase-checks", "release-checks", "workflow-handoffs"],
        )
        self.assertEqual(catalog["composite_actions"], [".github/actions/rust-cache/action.yml"])
        self.assertEqual(
            sorted(c["id"] for c in catalog["reusable_calls"]),
            ["phase-checks/release-checks", "phase-checks/workflow-handoffs"],
        )
        rows = catalog["rows"]
        self.assertEqual(len(rows), 19)
        self.assertEqual(len({r["check_id"] for r in rows}), 19)
        self.assertEqual(len({r["github_check_name"] for r in rows}), 19)
        self.assertEqual(len({r["shadow_check_name"] for r in rows}), 19)
        self.assertTrue(all(r["shadow_check_name"].startswith("Tix shadow / ") for r in rows))
        self.assertTrue(
            {r["shadow_check_name"] for r in rows}.isdisjoint(
                {r["github_check_name"] for r in rows}
            )
        )
        self.assertEqual({r["gate_family"] for r in rows}, EXPECTED_GATES)
        linux_rows = [r for r in rows if r["platform"].startswith("linux/")]
        macos_rows = [r for r in rows if r["platform"] == "darwin/arm64"]
        self.assertEqual(len(linux_rows), 14)
        self.assertEqual(len(macos_rows), 5)
        self.assertEqual(catalog["converted_linux_check_ids"], [])
        self.assertEqual(sorted(catalog["deferred_driver_check_ids"]), ["handoffs", "install", "smoke"])
        self.assertEqual(len(catalog["macos_native_check_ids"]), 5)
        self.assertEqual(
            {k: len(v) for k, v in catalog["missing_by_reason"].items()},
            {
                "missing_macos_native": 5,
                "missing_driver": 3,
                "missing_prebuilt_image": 2,
                "missing_container_options_and_history": 1,
                "missing_workspace_input_snapshot": 8,
            },
        )
        self.assertEqual(sum(len(v) for v in catalog["missing_by_reason"].values()), 19)
        self.assertTrue(all(r["conversion_status"] != "converted" for r in rows))
        self.assertTrue(all(r.get("blocking_reasons") for r in rows))

        pools = catalog["pools"]
        self.assertEqual(
            set(pools),
            {
                "pr-smoke-linux-arm64",
                "quality-linux-arm64",
                "quality-unit-tests-linux-arm64-tmpfs",
                "phase-linux-amd64",
                "rdf-ubuntu2204-linux-amd64",
                "rdf-ubuntu2204-linux-arm64",
                "release-darwin-arm64-native",
            },
        )
        for pool_id, pool in pools.items():
            with self.subTest(pool=pool_id):
                self.assertGreaterEqual(len(pool["check_ids"]), 1)
                self.assertLessEqual(len(pool["check_ids"]), 32)
        for row in rows:
            with self.subTest(row=row["check_id"]):
                self.assertIn(row["pool_id"], pools)
                self.assertEqual(row["permissions_ceiling"], {"contents": "read", "packages": "read"})
                self.assertLessEqual(len(row["checkpoints"]), 32)
                for cp in row["checkpoints"]:
                    self.assertGreaterEqual(cp["timeout"], 1)
                    self.assertLessEqual(cp["timeout"], 900)
                if row["check_id"] == "quality/unit-tests":
                    self.assertEqual(
                        row["container_options"],
                        "--tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777",
                    )
                    self.assertEqual(row["fetch_depth"], 0)
                    self.assertIn("private_home_root", row["host_prerequisites"])
                elif row["job"] == "quality":
                    self.assertIsNone(row["container_options"])
                    self.assertEqual(row["fetch_depth"], 1)
                if row["check_id"] == "codex-native/0.179.0":
                    self.assertTrue(row["step_conditions"]["codex_hook_marketplace_native"])
                elif row["job"] == "codex-native":
                    self.assertFalse(row["step_conditions"]["codex_hook_marketplace_native"])
                if row["job"] == "codex-native":
                    reqs = row["checkpoint_requirements"]
                    ver = row["matrix_variant"]["codex"]
                    self.assertEqual(reqs[f"codex-upgrade-{ver}"]["env"]["TIX_QA_NATIVE_ASSIGNMENT_UPGRADE"], "1")
                    self.assertEqual(reqs[f"codex-launch-{ver}"]["env"]["PYTHONPATH"], "qa")
                    self.assertEqual(reqs[f"codex-registry-{ver}"]["env"]["PYTHONPATH"], "qa")
                    self.assertEqual(row["conversion_status"], "missing_macos_native")
                if row["job"] in ("smoke", "install", "handoffs"):
                    self.assertEqual(row["conversion_status"], "missing_driver")
                    self.assertTrue(row["blocking_reasons"])
                if row["check_id"] == "quality/unit-tests":
                    self.assertEqual(row["conversion_status"], "missing_container_options_and_history")
                elif row["job"] == "quality":
                    self.assertEqual(row["conversion_status"], "missing_workspace_input_snapshot")
                if row["check_id"].startswith("rdf-preflight/") and row["platform"].startswith("linux/"):
                    self.assertEqual(row["conversion_status"], "missing_prebuilt_image")
                if row["check_id"] == "rdf-preflight/x86_64-apple-darwin":
                    self.assertTrue(row["step_conditions"]["rosetta_required"])
                elif row["job"] == "rdf-preflight":
                    self.assertFalse(row["step_conditions"]["rosetta_required"])
                if row["rust_cache"] is not None:
                    self.assertEqual(row["rust_cache"]["sccache_cache_size"], "256M")
                    self.assertEqual(
                        row["rust_cache"]["key_dimensions"],
                        ["event_name", "ref", "arch", "image", "suite", "cargo_locks"],
                    )
                    self.assertEqual(row["rust_cache"]["image"], row["image"])

    def test_convert_skill_keeps_all_19_mci07_rows_missing_with_zero_unrunnable_locks(self):
        report = checks.verify_conversion(ROOT)
        self.assertFalse(report["active"])
        self.assertEqual(report["rendered_mci07_rows"], [])
        self.assertEqual(
            {k: len(v) for k, v in report["missing_by_reason"].items()},
            {
                "missing_macos_native": 5,
                "missing_driver": 3,
                "missing_prebuilt_image": 2,
                "missing_container_options_and_history": 1,
                "missing_workspace_input_snapshot": 8,
            },
        )
        mci07_missing = set().union(*report["missing_by_reason"].values())
        self.assertEqual(len(mci07_missing), 19)
        self.assertTrue(set(report["rendered_mci07_rows"]).isdisjoint(mci07_missing))
        self.assertTrue(mci07_missing.issubset(report["missing"]))
        self.assertEqual(len(report["digest"]), 64)
        self.assertTrue(report["verified"])
        self.assertTrue(report["tamper_rejected"])
        self.assertEqual(report["waves_valid"], True)

    def test_no_python_c_wrappers_or_unexpanded_vars_in_rendered_or_catalog_argv(self):
        var_re = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]*\}|\()")
        catalog = checks.build_catalog(ROOT)
        for row in catalog["rows"]:
            for cp in row["checkpoints"]:
                argv = cp["argv"]
                with self.subTest(row=row["check_id"], cp=cp["check_id"]):
                    self.assertFalse(
                        len(argv) >= 2 and Path(argv[0]).name.startswith("python") and "-c" in argv[1:]
                    )
                    for arg in argv:
                        self.assertIsNone(var_re.search(arg))

        # Guard helper rejects python -c, $VAR, ${VAR}, and $(...) substitutions.
        for bad_argv in (
            ["python3", "-c", "print(1)"],
            ["echo", "$FOO"],
            ["echo", "${FOO}"],
            ["echo", "$(id)"],
        ):
            with self.subTest(bad_argv=bad_argv):
                with self.assertRaises(ValueError):
                    checks._check_rendered_argv(
                        "row/bad", {"plan": {"checks": [{"check_id": "bad", "argv": bad_argv}]}}
                    )

        # Also inspect any rendered ci.lock.json files and verify declared inputs suffice when staged.
        converter = ROOT / ".agents/skills/actions-to-tix/scripts/convert.py"
        with tempfile.TemporaryDirectory(prefix="tix-mci07-argv-") as tmp:
            work = Path(tmp)
            preview = json.loads(
                subprocess.check_output([sys.executable, "-I", "-B", str(converter), str(ROOT)], cwd=work, text=True)
            )
            built = checks.build_convert_policy(ROOT, preview)
            self.assertEqual(built["policy"]["profiles"], {})
            self.assertEqual(built["rendered_mci07_rows"], [])
            policy_path = work / "policy.json"
            out_dir = work / "candidate"
            policy_path.write_text(json.dumps(built["policy"], sort_keys=True))
            subprocess.check_output(
                [sys.executable, "-I", "-B", str(converter), str(ROOT), "--policy", str(policy_path), "--out", str(out_dir)],
                cwd=work, text=True,
            )
            for row_key in built["rendered_mci07_rows"]:
                lock_doc = json.loads((out_dir / row_key / "ci.lock.json").read_text())
                checks._check_rendered_argv(row_key, lock_doc)
                declared_inputs = [entry["path"] for entry in lock_doc["inputs"]]
                stage = work / f"stage-{row_key.replace('/', '_')}"
                stage.mkdir(parents=True, exist_ok=True)
                for rel in declared_inputs:
                    dst = stage / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes((ROOT / rel).read_bytes())
                for check in lock_doc["plan"]["checks"]:
                    subprocess.run(check["argv"], cwd=stage / check.get("cwd", "."), check=True)

    def test_drift_detection_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            clone = Path(tmp)
            for rel in (
                ".github/workflows/phase-checks.yml",
                ".github/workflows/release-checks.yml",
                ".github/workflows/workflow-handoffs.yml",
                ".github/actions/rust-cache/action.yml",
            ):
                dst = clone / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((ROOT / rel).read_bytes())
            # 1. Escalated permissions
            wf = clone / ".github/workflows/workflow-handoffs.yml"
            orig = wf.read_text()
            wf.write_text(orig.replace("contents: read", "contents: write"))
            with self.assertRaises(ValueError):
                checks.load_sources(clone)
            wf.write_text(orig)
            # 2. Image digest drift
            pc = clone / ".github/workflows/phase-checks.yml"
            pc_orig = pc.read_text()
            pc.write_text(pc_orig.replace(IMAGE_AMD64.split("@")[1], "sha256:" + "0" * 64))
            with self.assertRaises(ValueError):
                checks.load_sources(clone)
            pc.write_text(pc_orig)
            # 3. Unexpected extra job
            rc = clone / ".github/workflows/release-checks.yml"
            rc_orig = rc.read_text()
            rc.write_text(rc_orig + "\n  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo x\n")
            with self.assertRaises(ValueError):
                checks.build_catalog(clone)
            rc.write_text(rc_orig)
            # 4. Step command mutation (make "$SUITE" -> true)
            pc.write_text(pc_orig.replace('make "$SUITE"', "true"))
            with self.assertRaises(ValueError):
                checks.build_catalog(clone)
            pc.write_text(pc_orig)
            # 5. Concurrency mutation (cancel-in-progress: true)
            wf.write_text(orig.replace("cancel-in-progress: false", "cancel-in-progress: true"))
            with self.assertRaises(ValueError):
                checks.build_catalog(clone)
            wf.write_text(orig)
            # 6. Deleting ordinary-handoff.sh step command
            lines = [ln for ln in orig.splitlines(keepends=True) if "ordinary-handoff.sh" not in ln]
            wf.write_text("".join(lines))
            with self.assertRaises(ValueError):
                checks.build_catalog(clone)

    def test_no_silently_dropped_workflow_commands(self):
        catalog = checks.build_catalog(ROOT)
        by_id = {r["check_id"]: r for r in catalog["rows"]}
        def all_text(cid):
            return "\n".join(" ".join(cp["argv"]) for cp in by_id[cid]["checkpoints"])

        smoke_text = all_text("smoke")
        for token in (
            "test_workflows",
            "test_apple_release",
            "qa/plugin_discovery.py",
            "test_phased_worker.py",
            "qa/test_stop_supervisor.py",
            "qa/test_host_lifecycle.py",
            "qa/test_other_host_lifecycle.py",
            "qa/agent_turn.py",
            ".github/scripts/pr_smoke.py check-rust",
        ):
            with self.subTest(row="smoke", token=token):
                self.assertIn(token, smoke_text)

        install_text = all_text("install")
        for token in (
            "test_phased_worker.py",
            "qa/agent_turn.py",
            "qa/agent_activity.py",
            "qa/test_command_activity.py",
            "qa/installer.sh",
            "cargo install --locked --path crates/cli",
            "cargo build --locked --release --manifest-path crates/cli/Cargo.toml --bin tix",
            "--verify-dep-info",
            "tixology",
            "qa/secret-service.sh",
            "dbus-run-session",
        ):
            with self.subTest(row="install", token=token):
                self.assertIn(token, install_text)

        handoffs_text = all_text("handoffs")
        for token in (
            "qa/ordinary-handoff.sh",
            "qa/test_native_pool_observer_restartability.py native",
            "qa/test_native_pool_observer_restartability.py workerd",
        ):
            with self.subTest(row="handoffs", token=token):
                self.assertIn(token, handoffs_text)

        # Ensure all rows stay within checkpoint count limit (<= 32)
        for row in catalog["rows"]:
            self.assertLessEqual(len(row["checkpoints"]), 32)

        # Verify complete env requirement metadata on deferred driver rows
        smoke_reqs = by_id["smoke"]["checkpoint_requirements"]
        for cp in by_id["smoke"]["checkpoints"]:
            self.assertEqual(smoke_reqs[cp["check_id"]]["env"]["CARGO_BUILD_JOBS"], "2")
            self.assertEqual(smoke_reqs[cp["check_id"]]["env"]["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertEqual(smoke_reqs["smoke-release-scripts"]["env"]["PYTHONPATH"], ".github/scripts")
        self.assertEqual(smoke_reqs["smoke-release-scripts"]["umask"], "0002")
        self.assertEqual(smoke_reqs["smoke-check-rust"]["env"]["RUST_MANIFESTS"], "steps.changed.outputs.rust")
        self.assertIn("CARGO_TARGET_DIR", smoke_reqs["smoke-check-rust"]["env"])

        install_reqs = by_id["install"]["checkpoint_requirements"]
        self.assertIn("GIT_CONFIG_VALUE_0", install_reqs["install-ci-scripts"]["env"])
        self.assertIn("GIT_CONFIG_VALUE_0", install_reqs["install-verify-dep-info"]["env"])
        self.assertEqual(install_reqs["install-verify-dep-info"]["env"]["GIT_CONFIG_KEY_0"], "safe.directory")
        for cp_id in (
            "install-ci-scripts",
            "install-cloudflare-tests",
            "install-keychain-fixture",
            "install-phased-worker",
            "install-agent-turn",
            "install-agent-activity",
            "install-command-activity",
        ):
            self.assertEqual(install_reqs[cp_id]["env"]["PYTHONDONTWRITEBYTECODE"], "1")
        for cp_id in ("install-workflow-tests", "install-cli-workflow-tests", "install-cargo-install", "install-build-release-cli"):
            self.assertEqual(install_reqs[cp_id]["env"]["TIX_RELEASE_VERSION"], "9.8.7")
            self.assertIn("CARGO_TARGET_DIR", install_reqs[cp_id]["env"])
        for cp_id in ("install-cli-tix-version", "install-cli-tixology-version", "install-cli-init-help", "install-build-native", "install-secret-service"):
            self.assertEqual(install_reqs[cp_id]["env"]["TIX_RELEASE_VERSION"], "9.8.7")
            self.assertIn("RUNNER_TEMP", install_reqs[cp_id]["env"])
        self.assertIn("RUNNER_TEMP", install_reqs["install-double-tix-init"]["env"])

        handoffs_reqs = by_id["handoffs"]["checkpoint_requirements"]
        for cp in by_id["handoffs"]["checkpoints"]:
            self.assertEqual(handoffs_reqs[cp["check_id"]]["env"]["CARGO_TARGET_DIR"], "<RUNNER_TEMP>/handoff-target")
            self.assertEqual(handoffs_reqs[cp["check_id"]]["env"]["RUNNER_TEMP"], "<RUNNER_TEMP>")

    def test_cli_catalog_and_verify_conversion(self):
        script = Path(__file__).with_name("checks.py")
        out = subprocess.check_output([sys.executable, "-B", str(script), "catalog"], text=True)
        data = json.loads(out)
        self.assertEqual(len(data["rows"]), 19)
        self.assertEqual(len(data["pools"]), 7)
        out2 = subprocess.check_output([sys.executable, "-B", str(script), "verify-conversion"], text=True)
        report = json.loads(out2)
        self.assertTrue(report["verified"])
        self.assertTrue(report["tamper_rejected"])


class MatchedRevisionParity(unittest.TestCase):
    def setUp(self):
        self.catalog = checks.build_catalog(ROOT)
        self.base_event = {
            "event_name": "pull_request",
            "ref": "refs/pull/42/merge",
            "base_sha": "b" * 40,
            "head_sha": "a" * 40,
            "tree_sha": "c" * 40,
            "head_repo_id": 123,
            "base_repo_id": 123,
            "pr_number": 42,
            "run_id": 9001,
            "run_attempt": 1,
            "changed_paths": [".github/workflows/phase-checks.yml", "crates/cli/src/main.rs"],
            "upstream_dependencies": {"release/select": "passed"},
        }

    def test_pr_attempt_1_selects_exact_smoke_checks_and_cancels(self):
        gh = checks.evaluate_github(ROOT, self.base_event)
        tx = checks.evaluate_tix(self.catalog, self.base_event)
        self.assertEqual(gh["admitted_checks"], ["smoke"])
        self.assertEqual(tx["admitted_checks"], ["smoke"])
        self.assertEqual(gh["concurrency_group"], "phase-trial-42")
        self.assertEqual(tx["concurrency_group"], "phase-trial-42")
        self.assertTrue(gh["cancel_in_progress"])
        self.assertTrue(tx["cancel_in_progress"])
        self.assertEqual(gh["selected_smoke_checks"], tx["selected_smoke_checks"])
        self.assertEqual(tx["selected_smoke_checks"]["release"], "true")
        self.assertEqual(tx["selected_smoke_checks"]["plugin"], "false")
        self.assertIn("crates/cli/Cargo.toml", tx["selected_smoke_checks"]["rust"])
        report = checks.compare_outcomes(gh, tx, {"smoke": "passed"})
        self.assertEqual(report["verdict"], "passed")
        self.assertEqual(report["mismatches"], [])

    def test_pr_retry_attempt_2_disables_cancellation(self):
        ev = dict(self.base_event, run_attempt=2)
        gh = checks.evaluate_github(ROOT, ev)
        tx = checks.evaluate_tix(self.catalog, ev)
        self.assertEqual(gh["concurrency_group"], "phase-suite-9001-2")
        self.assertEqual(tx["concurrency_group"], "phase-suite-9001-2")
        self.assertFalse(gh["cancel_in_progress"])
        self.assertFalse(tx["cancel_in_progress"])
        report = checks.compare_outcomes(gh, tx, {"smoke": "passed"})
        self.assertEqual(report["verdict"], "passed")

    def test_non_matching_paths_and_fork_and_non_main_push_skip(self):
        cases = [
            dict(self.base_event, changed_paths=["README.md", "releases/v1.51.0.md"]),
            dict(self.base_event, head_repo_id=999),
            dict(self.base_event, event_name="push", ref="refs/heads/feature", changed_paths=["src/lib.rs"]),
        ]
        for ev in cases:
            with self.subTest(ev=ev["event_name"], ref=ev["ref"], head_repo=ev["head_repo_id"]):
                gh = checks.evaluate_github(ROOT, ev)
                tx = checks.evaluate_tix(self.catalog, ev)
                self.assertEqual(gh["admitted_checks"], [])
                self.assertEqual(tx["admitted_checks"], [])
                report = checks.compare_outcomes(gh, tx, {})
                self.assertEqual(report["verdict"], "skipped")

    def test_main_push_expands_all_18_checks_without_fail_fast(self):
        ev = dict(
            self.base_event,
            event_name="push",
            ref="refs/heads/main",
            changed_paths=["releases/v1.51.0.md"],
        )
        gh = checks.evaluate_github(ROOT, ev)
        tx = checks.evaluate_tix(self.catalog, ev)
        self.assertEqual(len(gh["admitted_checks"]), 18)
        self.assertEqual(gh["admitted_checks"], tx["admitted_checks"])
        self.assertNotIn("smoke", tx["admitted_checks"])
        self.assertIn("smoke", tx["skipped_jobs"])
        self.assertFalse(gh["cancel_in_progress"])
        self.assertFalse(tx["cancel_in_progress"])
        self.assertFalse(gh["fail_fast"])
        self.assertFalse(tx["fail_fast"])
        # Single failure does NOT cancel siblings (fail-fast: false)
        results = {cid: "passed" for cid in tx["admitted_checks"]}
        results["quality/lean"] = "failed"
        report = checks.compare_outcomes(gh, tx, results)
        self.assertEqual(report["verdict"], "failed")
        self.assertEqual(report["cancelled_siblings"], [])
        self.assertEqual(report["failed_checks"], ["quality/lean"])

    def test_failed_upstream_dependency_blocks_downstream(self):
        for dep_state in ("failed", "cancelled", "skipped"):
            with self.subTest(dep_state=dep_state):
                ev = dict(
                    self.base_event,
                    event_name="push",
                    ref="refs/heads/main",
                    upstream_dependencies={"release/select": dep_state},
                )
                gh = checks.evaluate_github(ROOT, ev)
                tx = checks.evaluate_tix(self.catalog, ev)
                self.assertEqual(gh["admitted_checks"], [])
                self.assertEqual(tx["admitted_checks"], [])
                self.assertEqual(gh["blocked_reason"], f"upstream release/select {dep_state}")
                self.assertEqual(tx["blocked_reason"], f"upstream release/select {dep_state}")
                report = checks.compare_outcomes(gh, tx, {})
                self.assertEqual(report["verdict"], "blocked")

    def test_compare_outcomes_rejects_mismatch(self):
        gh = checks.evaluate_github(ROOT, self.base_event)
        tx = dict(checks.evaluate_tix(self.catalog, self.base_event), cancel_in_progress=False)
        with self.assertRaises(ValueError):
            checks.compare_outcomes(gh, tx, {"smoke": "passed"})

    def test_logs_and_artifacts_parity(self):
        log = b"Tree deadbeef, image ghcr.io/epiphytic/tixology-ci@sha256:00, suite profile\nnative signed read n=100 p95=2 ms\nworker signed read n=100 p95=9 ms\n"
        result_md = (
            "### profile at `" + "a" * 40 + "` — success\n\n"
            "    native signed read n=100 p95=2 ms\n"
            "    worker signed read n=100 p95=9 ms\n"
        ).encode()
        artifacts = {
            "name": "phase-profile-1",
            "retention_days": 30,
            "files": {"suite.log": log, "result.md": result_md},
        }
        tix_archive = {
            "complete": True,
            "sha256": sha256(log).hexdigest(),
            "bytes": log,
            "error_tail": [],
        }
        report = checks.compare_logs_and_artifacts(
            "profile", "a" * 40, 1, "success", log, result_md, artifacts, tix_archive
        )
        self.assertTrue(report["matched"])
        self.assertEqual(len(report["measurements"]), 2)

        # Failure outcome still retains suite.log, result.md, and error_tail
        fail_log = b"error: assertion failed\n"
        fail_md = ("### lint at `" + "a" * 40 + "` — failure\n\n").encode()
        fail_artifacts = {
            "name": "phase-lint-1",
            "retention_days": 30,
            "files": {"suite.log": fail_log, "result.md": fail_md},
        }
        fail_archive = {
            "complete": True,
            "sha256": sha256(fail_log).hexdigest(),
            "bytes": fail_log,
            "error_tail": ["error: assertion failed"],
        }
        fail_report = checks.compare_logs_and_artifacts(
            "lint", "a" * 40, 1, "failure", fail_log, fail_md, fail_artifacts, fail_archive
        )
        self.assertTrue(fail_report["matched"])

        # Incomplete archive rejected
        with self.assertRaises(ValueError):
            checks.compare_logs_and_artifacts(
                "lint", "a" * 40, 1, "failure", fail_log, fail_md, fail_artifacts,
                dict(fail_archive, complete=False),
            )
        # Missing artifact file (if-no-files-found: error) rejected
        with self.assertRaises(ValueError):
            checks.compare_logs_and_artifacts(
                "lint", "a" * 40, 1, "failure", fail_log, fail_md,
                dict(fail_artifacts, files={"suite.log": fail_log}), fail_archive,
            )
        # Digest mismatch rejected
        with self.assertRaises(ValueError):
            checks.compare_logs_and_artifacts(
                "lint", "a" * 40, 1, "failure", fail_log, fail_md, fail_artifacts,
                dict(fail_archive, sha256="0" * 64),
            )


if __name__ == "__main__":
    unittest.main()
