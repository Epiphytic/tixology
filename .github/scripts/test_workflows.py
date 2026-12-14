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


TRUSTED = (
    "(github.event_name == 'push' && github.ref == 'refs/heads/main') || "
    "(github.event_name == 'pull_request' && github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id)"
)
HEAD = "${{ github.event.pull_request.head.sha || github.sha }}"


class PhaseWorkflow(unittest.TestCase):
    def test_composable_plan_and_signed_trial_run_on_pr(self):
        phase = workflow("phase-checks.yml")
        plan = "docs/superpowers/plans/2026-12-13-composable-workflows-and-federation"
        for path in (plan + ".md", plan + "/tickets.jsonl", "qa/test_composable_plan.py", "qa/composable_trial.py"):
            self.assertTrue(any(fnmatchcase(path, pattern) for pattern in phase["on"]["pull_request"]["paths"]), path)
        commands = phase["jobs"]["smoke"]["steps"][-1]["run"]
        self.assertIn("test_composable_plan.py", commands)
        for host in ("native", "worker"):
            self.assertIn("python3 qa/composable_trial.py " + host, commands)


    def test_assignment_inventory_runs_in_split_pr_smoke(self):
        phase = workflow("phase-checks.yml")
        patterns = phase["on"]["pull_request"]["paths"]
        for path in ("qa/test_assignment_inventory.py", "crates/workflow/operating-inventory.md"):
            with self.subTest(path=path):
                self.assertTrue(any(fnmatchcase(path, pattern) for pattern in patterns), path)
        commands = phase["jobs"]["smoke"]["steps"][-1]["run"]
        split = commands.partition("split)")[2].partition(";;")[0]
        self.assertIn("python3 -B qa/test_assignment_inventory.py", [line.strip() for line in split.splitlines()])

    def test_reuses_all_release_checks_at_the_main_commit(self):
        phase = workflow("phase-checks.yml")
        self.assertEqual(phase["permissions"], {"contents": "read", "packages": "read"})
        self.assertIn("workflow_call", phase["on"])
        self.assertIn("github.run_id", phase["concurrency"]["group"])
        self.assertEqual(phase["concurrency"]["cancel-in-progress"],
                         "${{ github.event_name == 'pull_request' && github.run_attempt == 1 }}")
        self.assertIn(".github/workflows/phase-checks.yml", phase["on"]["pull_request"]["paths"])
        for name in ("release-checks", "workflow-handoffs"):
            job = phase["jobs"][name]
            self.assertEqual(job["if"], "github.event_name == 'push'")
            self.assertEqual(job["uses"], f"./.github/workflows/{name}.yml")
            for child in workflow(name + ".yml")["jobs"].values():
                self.assertEqual(child["if"], TRUSTED)
                checkout = next(step for step in child["steps"] if step.get("uses", "").startswith("actions/checkout@"))
                self.assertEqual(checkout["with"]["ref"], HEAD)
        changes = next(step for step in workflow("workflow-handoffs.yml")["jobs"]["handoffs"]["steps"]
                       if step.get("id") == "changes")
        self.assertIn('if [[ "$GITHUB_EVENT_NAME" == push ]]', changes["run"])
        self.assertLess(changes["run"].index("run=true"), changes["run"].index("git diff"))

    def test_quality_suite_uses_checked_compiler_and_publishes_failures(self):
        job = workflow("phase-checks.yml")["jobs"]["quality"]
        self.assertEqual(job["if"], "github.event_name == 'push' && github.ref == 'refs/heads/main'")
        self.assertEqual(job["runs-on"]["group"], "epiphytic-ci")
        self.assertEqual(job["runs-on"]["labels"], "${{ matrix.labels }}")
        self.assertEqual(job["strategy"]["fail-fast"], "false")
        rows = job["strategy"]["matrix"]["include"]
        self.assertCountEqual([row["suite"] for row in rows], [
            "unit-tests", "lint", "conformance-native", "conformance-worker", "preview-native",
            "preview-worker", "parity", "lean", "profile"])
        self.assertGreaterEqual(sum(row["labels"] == LINUX_ARM for row in rows), 3)
        for row in rows:
            if row["suite"] in ("lean", "profile"):
                self.assertEqual(row["labels"], BEL)
            self.assertIn(row["labels"], [BEL, LINUX_ARM])
            self.assertRegex(row["image"], r"^ghcr.io/epiphytic/tixology-ci@sha256:[0-9a-f]{64}$")
        self.assertEqual(job["container"]["image"], "${{ matrix.image }}")
        steps = job["steps"]
        checkout = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
        self.assertEqual(checkout["with"]["persist-credentials"], "false")
        run = next(step for step in steps if step.get("id") == "suite")
        self.assertIn('make "$SUITE"', run["run"])
        self.assertIn("cargo test --locked --manifest-path crates/workflow-lean/Cargo.toml", run["run"])
        self.assertIn("pipefail", run["run"])
        self.assertIn("HEAD^{tree}", run["run"])
        self.assertIn("matrix.image", job["env"]["IMAGE"])
        self.assertIn("packages", workflow("release.yml")["jobs"]["checks"]["permissions"])
        smoke = workflow("phase-checks.yml")["jobs"]["smoke"]
        self.assertIn("github.event_name == 'pull_request'", smoke["if"])
        self.assertEqual(len(smoke["strategy"]["matrix"]["include"]), 4)
        self.assertNotIn("make check", str(smoke))
        self.assertNotIn("apt-get", str(job))
        for step in steps[-2:]:
            self.assertEqual(step["if"], "always()")
        self.assertIn("GITHUB_STEP_SUMMARY", steps[-2]["run"])
        self.assertTrue(steps[-1]["uses"].startswith("actions/upload-artifact@"))
        self.assertTrue(steps[-1]["with"]["name"].startswith("phase-"))
        self.assertIn("matrix.suite", steps[-1]["with"]["name"])
        self.assertIn("github.run_attempt", steps[-1]["with"]["name"])
        self.assertEqual(steps[-1]["with"]["path"], "${{ runner.temp }}/phase-results")

    def test_toolchain_download_survives_a_negative_dns_cache_interval(self):
        script = (WORKFLOWS.parent / "scripts/runner-rust.sh").read_text()
        self.assertIn("--retry 6 --retry-max-time 180", script)
        self.assertIn("--connect-timeout 15", script)
        self.assertIn("--default-toolchain 1.100.1", script)
        for name, job in (("release.yml", "build"), ("release-checks.yml", "rdf-preflight")):
            for row in workflow(name)["jobs"][job]["strategy"]["matrix"]["include"]:
                if row["labels"][1] == "Linux":
                    self.assertRegex(row["image"], r"^ubuntu:22\.04@sha256:[a-f0-9]{64}$")


    def test_quality_keeps_logs_and_results_and_releases_the_toolchain(self):
        steps = workflow("phase-checks.yml")["jobs"]["quality"]["steps"]
        command = next(step["run"] for step in steps if step.get("id") == "suite")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for tool in ("git", "cargo", "make", "sccache"):
                path = root / tool
                path.write_text("""#!/bin/bash
echo "${0##*/} ${1:-}" >> "$RUNNER_TEMP/calls"
case "${0##*/}" in
  git) echo "$REVISION";;
  make) if [[ "$1" == profile ]]; then echo "native signed read n=100 p95=2 ms"; fi;;
esac
if [[ "${0##*/} $1" == "$FAIL" ]]; then echo 'fixture failed'; exit 17; fi
""")
                path.chmod(0o700)
            for suite, failure, blocked in [
                ("unit-tests", "make unit-tests", "make profile"),
                ("profile", "make profile", ""),
                ("lean", "cargo clippy", "cargo test"),
                ("lean", "cargo test", ""),
                ("profile", "", ""),
            ]:
                with self.subTest(failure=failure):
                    (root / "calls").write_text("")
                    results = root / "phase-results"
                    for file in results.glob("*"):
                        file.unlink()
                    outcome = "failure" if failure else "success"
                    env = dict(PATH=f"{tmp}:/usr/bin:/bin", GITHUB_WORKSPACE=tmp, RUNNER_TEMP=tmp,
                               SUITE=suite, FAIL=failure, REVISION="abc", OUTCOME=outcome, IMAGE="test@sha256:digest",
                               GITHUB_STEP_SUMMARY=str(root / "summary"))

                    def run(script):
                        return subprocess.run(["bash", "-eo", "pipefail", "-c", script],
                                              cwd=tmp, env=env, capture_output=True, text=True)

                    result = run(command)
                    self.assertEqual(result.returncode, 17 if failure else 0, result)
                    self.assertFalse(list(root.glob("rust.*")))
                    if blocked:
                        self.assertNotIn(blocked, (root / "calls").read_text())
                    self.assertEqual(run(steps[-2]["run"]).returncode, 0)
                    self.assertEqual({file.name for file in results.iterdir()}, {"suite.log", "result.md"})
                    report = (results / "result.md").read_text()
                    self.assertIn(outcome, report)
                    if failure:
                        self.assertIn("fixture failed", (results / "suite.log").read_text())
                    else:
                        self.assertIn("native signed read n=100 p95=2 ms", report)


class HandoffWorkflow(unittest.TestCase):
    def test_private_session_bounds_parallel_requests_to_one_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp, "dbus-run-session")
            stub.write_text('#!/bin/bash\nprintf "%s" "$RUST_TEST_THREADS"\n')
            stub.chmod(0o700)
            result = subprocess.check_output(
                ["bash", WORKFLOWS.parents[1] / "qa/ordinary-handoff.sh", "/bin/sh", "/bin/sh"],
                env=dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"],
                         RUST_TEST_THREADS="32"), text=True)
            self.assertEqual(result, "2")


    def test_ordinary_runs_coalesce_per_pr_and_reruns_keep_their_own_group(self):
        handoffs = workflow("workflow-handoffs.yml")
        self.assertEqual(handoffs["concurrency"], {
            "group": "${{ github.event_name == 'pull_request' && github.run_attempt == '1' && "
                     "format('workflow-handoffs-pr-{0}', github.event.pull_request.number) || "
                     "format('workflow-handoffs-rerun-{0}', github.run_id) }}",
            "cancel-in-progress": "${{ github.event_name == 'pull_request' && github.run_attempt == '1' }}",
        })
        for name in ("release.yml", "release-checks.yml"):
            release = workflow(name)
            for config in (release, *release["jobs"].values()):
                self.assertNotIn("workflow-handoffs-", str(config.get("concurrency", "")))

    def test_required_handoffs_job_checks_the_same_repository_pr_head(self):
        handoffs = workflow("workflow-handoffs.yml")
        self.assertEqual(handoffs["name"], "Workflow handoffs")
        self.assertEqual(handoffs["on"], {"workflow_call": "", "pull_request": {"branches": ["main"]}})
        self.assertEqual(handoffs["permissions"], {"contents": "read", "packages": "read"})
        job = handoffs["jobs"]["handoffs"]
        self.assertEqual(job["if"], TRUSTED)
        self.assertEqual(job["runs-on"], {"group": "epiphytic-ci", "labels": BEL})
        checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], HEAD)


class ReleaseWorkflows(unittest.TestCase):
    def test_release_checks_coalesce_first_attempts_per_pr_and_isolate_reruns(self):
        self.assertEqual(workflow("release-checks.yml").get("concurrency"), {
            "group": (
                "${{ github.event_name == 'pull_request' && github.run_attempt == 1 "
                "&& format('release-checks-pr-{0}', github.event.pull_request.number) "
                "|| format('release-checks-rerun-{0}-{1}', github.run_id, github.run_attempt) }}"
            ),
            "cancel-in-progress": "${{ github.event_name == 'pull_request' && github.run_attempt == 1 }}",
        })

    def test_release_checks_run_trusted_same_repository_heads_on_bel(self):
        checks = workflow("release-checks.yml")
        self.assertEqual(set(checks["on"]), {"workflow_call", "pull_request"})
        self.assertEqual(checks["on"]["pull_request"]["branches"], ["main"])
        job = checks["jobs"]["install"]
        self.assertEqual(job["runs-on"], {"group": "epiphytic-ci", "labels": BEL})
        self.assertEqual(job["if"], TRUSTED)
        self.assertEqual(checks["permissions"], {"contents": "read", "packages": "read"})
        checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], HEAD)
        self.assertEqual(checkout["with"]["persist-credentials"], "false")

    def test_prebuilt_jobs_use_scoped_registry_and_compiler_caches(self):
        for filename, name in (("release-checks.yml", "install"), ("workflow-handoffs.yml", "handoffs"),
                               ("phase-checks.yml", "quality"), ("phase-checks.yml", "smoke")):
            job = workflow(filename)["jobs"][name]
            self.assertIn("credentials", job["container"])
            self.assertNotIn("runner-rust.sh", str(job))
            self.assertNotIn("apt-get", str(job))
            self.assertTrue(any(s.get("uses") == "./.github/actions/rust-cache" for s in job["steps"]))
        action = workflow("../actions/rust-cache/action.yml")
        cache = next(s for s in action["runs"]["steps"] if s.get("uses","").startswith("actions/cache@"))
        self.assertRegex(cache["uses"], r"@[a-f0-9]{40}$")
        key = cache["with"]["key"]
        for term in ("github.event_name", "github.ref", "runner.arch", "inputs.image",
                     "inputs.suite", "Cargo.lock", "Cargo.toml"):
            self.assertIn(term, key)
        self.assertNotIn("github.sha", key)
        self.assertNotIn("restore-keys", cache["with"])
        self.assertNotIn("github.run", key)
        self.assertEqual(set(cache["with"]["path"].splitlines()),
                         {"/opt/cargo/registry", "/opt/cargo/git", "/opt/ci-cache/sccache"})
        self.assertIn("RUSTC_WRAPPER=sccache", str(action))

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
        self.assertEqual(release["on"], {"push": {"branches": ["main"], "paths": ["releases/v*.md"]}})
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
            "x86_64-unknown-linux-gnu": (BEL, "ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb"),
            "aarch64-unknown-linux-gnu": (LINUX_ARM, "ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb"),
            "x86_64-apple-darwin": (MAC, None),
            "aarch64-apple-darwin": (MAC, None),
        })
        for job in (jobs["select"], build, jobs["publish"]):
            checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
            self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
            self.assertEqual(checkout["with"]["persist-credentials"], "false")

    def test_release_publishes_the_cli_without_a_cloud_deployment(self):
        release = workflow("release.yml")
        self.assertEqual(set(release["jobs"]), {"select", "checks", "build", "publish"})
        for file in WORKFLOWS.glob("*.yml"):
            for name, job in workflow(file.name)["jobs"].items():
                with self.subTest(workflow=file.name, job=name):
                    self.assertNotIn(job.get("environment"), ("dev", "prod"))
                    self.assertNotIn("secrets.CLOUDFLARE", str(job))
