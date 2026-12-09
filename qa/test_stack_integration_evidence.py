"""Regression checks for the stack integration evidence verifier."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import stack_integration_evidence as evidence

from stack_integration_evidence import (
    EVIDENCE, TEST_NAME, check_export, check_host, check_review, local_environment, matching_paths, read_json,
    release_checks_paths, release_jobs, worker_build_command,
)


class StackIntegrationEvidence(unittest.TestCase):
    def test_github_rejects_omitted_release_runs(self):
        pins = read_json(EVIDENCE / "pins.json")
        receipts = read_json(EVIDENCE / "github.json")
        for omitted in (
            ("47875666696/1",),
            ("47867404617/2",),
            ("47867404617/1", "47867404617/2", "47871283000/1", "47873668930/1", "47875666696/1"),
        ):
            with self.subTest(omitted=omitted):
                changed_pins = copy.deepcopy(pins)
                changed_receipts = copy.deepcopy(receipts)
                for key in omitted:
                    del changed_pins["runs"][key]
                    del changed_receipts["runs"][key]
                versions = {pin["version"] for pin in changed_pins["runs"].values()
                            if "version" in pin}
                changed_receipts["historical_tag_refs"] = {
                    version: refs for version, refs in receipts["historical_tag_refs"].items()
                    if version in versions
                }
                with self.assertRaisesRegex(ValueError, "unexpected main release run set"):
                    evidence.check_github(changed_pins, changed_receipts)

    def test_historical_versions_match_each_attempt_and_exact_tag_must_be_absent(self):
        pins = {"runs": {
            "1/1": {"version": "v0.22.0"}, "1/2": {"version": "v0.22.0"},
            "2/1": {"version": "v0.23.0"}, "3/1": {"version": "v0.24.0"},
            "4/1": {"version": "v0.25.0"},
        }}
        receipts = {
            "runs": {key: pin.copy() for key, pin in pins["runs"].items()},
            "historical_tag_refs": {pin["version"]: [] for pin in pins["runs"].values()},
        }
        evidence.check_historical_versions(pins, receipts)
        receipts["runs"]["1/2"]["version"] = "v0.23.0"
        with self.assertRaisesRegex(ValueError, "1/2.*version"):
            evidence.check_historical_versions(pins, receipts)
        receipts["runs"]["1/2"]["version"] = "v0.22.0"
        receipts["historical_tag_refs"]["v0.25.0"] = ["refs/tags/v0.25.0"]
        with self.assertRaisesRegex(ValueError, "v0.25.0.*tag"):
            evidence.check_historical_versions(pins, receipts)

    def test_github_build_version_uses_only_the_successful_linux_job(self):
        jobs = [
            {"id": 17, "name": "select", "conclusion": "success"},
            {"id": 18, "name": "build (x86_64-unknown-linux-gnu, runner)", "conclusion": "success"},
        ]
        with patch.object(evidence, "github_job_log", return_value=b"date  TAG: v0.22.0\n") as log:
            self.assertEqual(evidence.github_build_version(jobs), "v0.22.0")
            log.assert_called_once_with(18)
        with patch.object(evidence, "github_job_log", return_value=b"date  TAG: v0.22.0\ndate  TAG: v0.23.0\n"):
            with self.assertRaisesRegex(ValueError, "version"):
                evidence.github_build_version(jobs)

    def test_private_archive_hashes_cover_original_bytes_and_require_each_file(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory)
            files = {number: {"source": f"{number}.jsonl", "sha256": evidence.digest(b"{}\n")}
                     for number in ("78", "79")}
            for entry in files.values():
                (archive / entry["source"]).write_bytes(b"{}\n")
            self.assertEqual(evidence.check_transcripts(files, archive), 2)
            (archive / "78.jsonl").write_bytes(b"{}\r\n")
            with self.assertRaisesRegex(ValueError, "PR 78.*digest"):
                evidence.check_transcripts(files, archive)
            (archive / "78.jsonl").write_bytes(b"{}\n")
            (archive / "79.jsonl").unlink()
            with self.assertRaisesRegex(OSError, "79.jsonl"):
                evidence.check_transcripts(files, archive)

    def test_coordinator_attribution_is_required_for_both_comments(self):
        provenance = read_json(EVIDENCE / "tix-provenance.json")
        check_review(provenance)
        for sequence, field in ((831, "owner"), (838, "kind")):
            with self.subTest(sequence=sequence):
                changed = copy.deepcopy(provenance)
                comment = next(row for row in changed["comment_readbacks"] if row["sequence"] == sequence)
                del comment[field]
                with self.assertRaisesRegex(ValueError, f"comment {sequence}.*signer or kind"):
                    check_review(changed)

    def test_fresh_receipts_round_trip_without_replacing_canonical_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for host, name in (("native", "tixology-native"), ("worker", "index_bg.wasm")):
                with self.subTest(host=host):
                    binary = output / name
                    binary.write_bytes(b"local build")
                    log = (EVIDENCE / f"default-{host}.log").read_bytes() + b"local result\n"
                    receipt = evidence.host_receipt(host, 1.0, 2.0, binary, log)
                    evidence.write_host_receipt(output, receipt, log)
                    saved = read_json(output / f"default-{host}.json")
                    self.assertEqual(saved["binary_sha256"], {name: evidence.digest(b"local build")})
                    self.assertIs(saved["clean_tree"], True)
                    evidence.check_host(host, saved, log)
                    with self.assertRaisesRegex(ValueError, "canonical log digest"):
                        evidence.check_host(host, saved, log, canonical=True)
                    with self.assertRaisesRegex(ValueError, "log digest"):
                        evidence.check_host(host, saved, log + b"changed")
            evidence.verify_host_receipts(output)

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

    def test_retained_review_and_hold_must_match_the_original_generation_and_revision(self):
        provenance = read_json(EVIDENCE / "tix-provenance.json")
        for fields in ({"generation": "0" * 64, "revision": 9},
                       {"generation": "0" * 64}, {"revision": 9}):
            with self.subTest(fields=fields):
                changed = copy.deepcopy(provenance)
                changed["retained_review_readback"].update(fields)
                changed["hold_readback"].update(fields)
                with self.assertRaisesRegex(ValueError, "original generation and revision"):
                    check_review(changed)

    def test_export_rejects_changed_bytes(self):
        approval = read_json(EVIDENCE / "dev-approval.json")
        export = (EVIDENCE / "dev-readback.ttl").read_bytes()
        self.assertEqual(check_export(export, approval), 27)
        with self.assertRaisesRegex(ValueError, "readback digest"):
            check_export(export + b"\n", approval)

    def test_export_rejects_approval_by_the_proposer(self):
        approval = read_json(EVIDENCE / "dev-approval.json")
        export = (EVIDENCE / "dev-readback.ttl").read_bytes()
        approval["reviewer"] = approval["proposer"]
        with self.assertRaisesRegex(ValueError, "DEV approval is not independent"):
            check_export(export, approval)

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
                check_host(host, receipt, (EVIDENCE / f"default-{host}.log").read_bytes(), canonical=True)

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
