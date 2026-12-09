"""Validate release runner routing, build baselines, and checkout trust."""

from fnmatch import fnmatchcase
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

import yaml

from release import RELEASE_INPUTS

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
BEL = ["self-hosted", "Linux", "X64", "bel-ci"]
LINUX_ARM = ["self-hosted", "Linux", "ARM64", "laptop-ci"]
MAC = ["self-hosted", "macOS", "ARM64", "laptop-ci"]


def workflow(name):
    return yaml.load((WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader)


class HandoffWorkflow(unittest.TestCase):
    def test_ordinary_runs_coalesce_per_pr_and_reruns_keep_their_own_group(self):
        handoffs = workflow("workflow-handoffs.yml")
        self.assertEqual(handoffs["concurrency"], {
            "group": "${{ github.run_attempt == '1' && "
                     "format('workflow-handoffs-pr-{0}', github.event.pull_request.number) || "
                     "format('workflow-handoffs-rerun-{0}', github.run_id) }}",
            "cancel-in-progress": "${{ github.run_attempt == '1' }}",
        })
        for name in ("release.yml", "release-checks.yml"):
            release = workflow(name)
            for config in (release, *release["jobs"].values()):
                self.assertNotIn("workflow-handoffs-", str(config.get("concurrency", "")))

    def test_required_handoffs_job_checks_the_same_repository_pr_head(self):
        handoffs = workflow("workflow-handoffs.yml")
        self.assertEqual(handoffs["name"], "Workflow handoffs")
        self.assertEqual(handoffs["on"], {"pull_request": {"branches": ["main"]}})
        self.assertEqual(handoffs["permissions"], {"contents": "read"})
        job = handoffs["jobs"]["handoffs"]
        self.assertEqual(job["if"], "github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id")
        self.assertEqual(job["runs-on"], {"group": "epiphytic-ci", "labels": BEL})
        checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], "${{ github.event.pull_request.head.sha }}")


class ReleaseWorkflows(unittest.TestCase):
    def test_release_checks_coalesce_first_attempts_per_pr_and_isolate_reruns(self):
        self.assertEqual(workflow("release-checks.yml").get("concurrency"), {
            "group": (
                "${{ github.run_attempt == 1 "
                "&& format('release-checks-pr-{0}', github.event.pull_request.number) "
                "|| format('release-checks-rerun-{0}-{1}', github.run_id, github.run_attempt) }}"
            ),
            "cancel-in-progress": "${{ github.run_attempt == 1 }}",
        })

    def test_release_checks_run_trusted_same_repository_heads_on_bel(self):
        checks = workflow("release-checks.yml")
        self.assertEqual(set(checks["on"]), {"pull_request"})
        self.assertEqual(checks["on"]["pull_request"]["branches"], ["main"])
        job = checks["jobs"]["install"]
        self.assertEqual(job["runs-on"], {"group": "epiphytic-ci", "labels": BEL})
        self.assertEqual(job["if"], "github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id")
        self.assertEqual(checks["permissions"], {"contents": "read"})
        checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], "${{ github.event.pull_request.head.sha }}")
        self.assertEqual(checkout["with"]["persist-credentials"], "false")

    def test_bel_jobs_share_the_ubuntu_dependency_setup(self):
        for filename, name in (("release-checks.yml", "install"), ("workflow-handoffs.yml", "handoffs")):
            with self.subTest(job=name):
                steps = workflow(filename)["jobs"][name]["steps"]
                checkout = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/checkout@"))
                self.assertIn("git ca-certificates", steps[0]["run"])
                self.assertTrue(any(
                    step.get("run", "").startswith("bash .github/scripts/install-ci-deps.sh ")
                    for step in steps[checkout + 1:]
                ))

    def test_handoff_workflow_changes_trigger_the_shared_dependency_check(self):
        paths = workflow("release-checks.yml")["on"]["pull_request"]["paths"]
        self.assertIn(".github/workflows/workflow-handoffs.yml", paths)

    def test_ci_dependency_download_uses_bounded_retries_and_time(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = root / "ubuntu.sources"
            sources.write_text("URIs: http://security.ubuntu.com/ubuntu/\n")
            (root / "apt-get").write_text("#!/bin/bash\nexit 0\n")
            (root / "timeout").write_text(
                '#!/bin/bash\nprintf "%s\\n" "$@" > "$TIMEOUT_ARGS"\n'
            )
            for command in ("apt-get", "timeout"):
                (root / command).chmod(0o755)
            receipt = root / "timeout-args"
            subprocess.run(
                ["bash", str(WORKFLOWS.parent / "scripts/install-ci-deps.sh"), "fixture"],
                env={
                    **os.environ,
                    "CI_APT_SOURCES": str(sources),
                    "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                    "TIMEOUT_ARGS": str(receipt),
                },
                check=True,
            )
            args = receipt.read_text().splitlines()
            with self.subTest("retry budget"):
                self.assertIn("Acquire::Retries=2", args)
            with self.subTest("download deadline"):
                self.assertEqual(args[:3], ["--kill-after=5s", "15m", "apt-get"])
                self.assertIn("--download-only", args)

    def test_compiled_inputs_trigger_the_dependency_check(self):
        paths = workflow("release-checks.yml")["on"]["pull_request"]["paths"]
        for source in RELEASE_INPUTS:
            if source.startswith(":(exclude)"):
                continue
            candidate = source + "/new_module.rs" if source.endswith("src") else source
            with self.subTest(path=candidate):
                parts = candidate.split("/")
                self.assertTrue(any(
                    candidate.startswith(pattern[:-2]) if pattern.endswith("/**") else
                    len(parts) == len(pattern.split("/")) and all(
                        fnmatchcase(part, glob) for part, glob in zip(parts, pattern.split("/"))
                    ) for pattern in paths
                ))

    def test_release_selector_allows_its_checked_out_workspace_in_the_container(self):
        select = workflow("release.yml")["jobs"]["select"]
        version = next(step for step in select["steps"] if step.get("id") == "version")
        self.assertEqual(version["env"]["GIT_CONFIG_COUNT"], "1")
        self.assertEqual(version["env"]["GIT_CONFIG_KEY_0"], "safe.directory")
        self.assertIn('GIT_CONFIG_VALUE_0="$GITHUB_WORKSPACE"', version["run"])

    def test_release_builds_for_four_targets_on_the_organization_runners(self):
        release = workflow("release.yml")
        self.assertEqual(release["on"], {"push": {"branches": ["main"]}})
        self.assertEqual(release["concurrency"], {
            "group": "release-${{ github.sha }}",
            "cancel-in-progress": "false",
        })
        jobs = release["jobs"]
        for name in ("select", "publish"):
            with self.subTest(job=name):
                self.assertEqual(jobs[name]["runs-on"], {"group": "epiphytic-ci", "labels": BEL})
        build = jobs["build"]
        self.assertEqual(build["if"], "needs.select.outputs.tag != ''")
        self.assertEqual(jobs["publish"]["needs"], ["select", "build"])
        self.assertNotIn("if", jobs["publish"])
        self.assertEqual(build["runs-on"], {
            "group": "epiphytic-ci", "labels": "${{ matrix.labels }}",
        })
        self.assertEqual({
            row["target"]: (row["labels"], row.get("image"))
            for row in build["strategy"]["matrix"]["include"]
        }, {
            "x86_64-unknown-linux-gnu": (BEL, "ubuntu:22.04"),
            "aarch64-unknown-linux-gnu": (LINUX_ARM, "ubuntu:22.04"),
            "x86_64-apple-darwin": (MAC, None),
            "aarch64-apple-darwin": (MAC, None),
        })
        for job in jobs.values():
            checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
            self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
            self.assertEqual(checkout["with"]["persist-credentials"], "false")

    def test_release_publishes_the_cli_without_a_cloud_deployment(self):
        release = workflow("release.yml")
        self.assertEqual(set(release["jobs"]), {"select", "build", "publish"})
        for file in WORKFLOWS.glob("*.yml"):
            for name, job in workflow(file.name)["jobs"].items():
                with self.subTest(workflow=file.name, job=name):
                    self.assertNotIn(job.get("environment"), ("dev", "prod"))
                    self.assertNotIn("secrets.CLOUDFLARE", str(job))
