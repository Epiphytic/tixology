"""Regression checks for the stack integration evidence verifier."""
import copy
import unittest
from pathlib import Path

from stack_integration_evidence import (
    EVIDENCE, TEST_NAME, check_export, check_host, check_review, local_environment, matching_paths, read_json,
    release_checks_paths, release_jobs, worker_build_command,
)


class StackIntegrationEvidence(unittest.TestCase):
    def test_local_environment_discards_credentials_and_uses_writable_npm_cache(self):
        scratch = Path("/tmp/stack-qualification")
        ambient = {"PATH": "/bin", "HOME": "/home/example", "GH_TOKEN": "secret",
                   "TIXOLOGY_TEST_URL": "https://remote.example", "npm_config_cache": "/read-only"}
        env = local_environment(ambient, scratch)
        self.assertEqual(env["npm_config_cache"], str(scratch / "npm"))
        self.assertEqual(env["PATH"], "/bin")
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("TIXOLOGY_TEST_URL", env)

    def test_worker_prebuild_uses_the_default_command_in_the_pinned_config(self):
        self.assertEqual(worker_build_command('[build]\ncommand = "worker-build --release --locked"'),
                         ["worker-build", "--release", "--locked"])
        with self.assertRaisesRegex(ValueError, "default Workerd build"):
            worker_build_command('[build]\ncommand = "worker-build --features workflow-role-preview"')

    def test_release_filters_use_only_pull_request_paths_and_match_whole_paths(self):
        workflow = """
name: Release checks
on:
  push:
    paths: ['qa/**']
  pull_request:
    branches: [main]
    paths: ['.github/workflows/release*.yml', 'crates/workflow/**', 'migrations/0001_initial.sql']
"""
        rules = release_checks_paths(workflow)
        paths = [
            ".github/workflows/release-checks.yml",
            ".github/workflows/release/sub.yml",
            "crates/workflow/src/lib.rs",
            "crates/workflow-other/src/lib.rs",
            "migrations/0039_workflow_builder_direct_wake.sql",
            "qa/run.py",
        ]
        self.assertEqual(matching_paths(rules, paths), [paths[0], paths[2]])

    def test_missing_build_job_cannot_count_as_skipped(self):
        jobs = [{"name": "select", "conclusion": "success"},
                {"name": "publish", "conclusion": "skipped"}]
        with self.assertRaisesRegex(ValueError, "jobs"):
            release_jobs(jobs, historical=False)

    def test_historical_failure_requires_all_four_build_conclusions(self):
        jobs = [{"name": "select", "conclusion": "success"},
                {"name": "publish", "conclusion": "skipped"},
                {"name": "build (x86_64-unknown-linux-gnu, runner)", "conclusion": "success"},
                {"name": "build (aarch64-unknown-linux-gnu, runner)", "conclusion": "failure"},
                {"name": "build (x86_64-apple-darwin, runner)", "conclusion": "failure"},
                {"name": "build (aarch64-apple-darwin, runner)", "conclusion": "failure"}]
        release_jobs(jobs, historical=True)
        jobs[-1]["conclusion"] = "cancelled"
        with self.assertRaisesRegex(ValueError, "jobs"):
            release_jobs(jobs, historical=True)

    def test_retained_review_cannot_be_replaced_by_an_approval(self):
        provenance = read_json(EVIDENCE / "tix-provenance.json")
        check_review(provenance)
        provenance["retained_review_readback"]["disposition"]["decision"] = "approve"
        with self.assertRaisesRegex(ValueError, "retained service review"):
            check_review(provenance)

    def test_export_rejects_changed_bytes(self):
        approval = read_json(EVIDENCE / "dev-approval.json")
        export = (EVIDENCE / "dev-readback.ttl").read_bytes()
        self.assertEqual(check_export(export, approval), 27)
        with self.assertRaisesRegex(ValueError, "readback digest"):
            check_export(export + b"\n", approval)

    def test_export_requires_the_approved_graph(self):
        approval = copy.deepcopy(read_json(EVIDENCE / "dev-approval.json"))
        export = (EVIDENCE / "dev-readback.ttl").read_bytes()
        approval["change"]["edits"][0]["content"] += '<urn:s> <urn:p> <urn:o> .\n'
        with self.assertRaisesRegex(ValueError, "approved"):
            check_export(export, approval)

    def test_both_signed_default_logs_match_the_recorded_digests(self):
        for host in ("native", "worker"):
            with self.subTest(host=host):
                receipt = read_json(EVIDENCE / f"default-{host}.json")
                check_host(host, receipt, (EVIDENCE / f"default-{host}.log").read_bytes())

    def test_wrong_checkout_and_zero_tests_are_rejected(self):
        receipt = read_json(EVIDENCE / "default-native.json")
        log = (EVIDENCE / "default-native.log").read_bytes()
        check_host("native", receipt, log)
        with self.assertRaisesRegex(ValueError, "checkout"):
            check_host("native", {**receipt, "sha": "0" * 40}, log)
        with self.assertRaisesRegex(ValueError, "one passing test"):
            check_host("native", receipt, log.replace(TEST_NAME.encode(), b"other_case"))


if __name__ == "__main__":
    unittest.main()
