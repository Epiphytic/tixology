"""Validate release runner routing, build baselines, and checkout trust."""

import json
from pathlib import Path
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

import yaml

from pr_smoke import rust_command, select
from release import RELEASE_INPUTS

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
BEL = ["self-hosted", "Linux", "X64", "bel-ci"]
LINUX_ANY = ["self-hosted", "Linux"]
LINUX_ARM = ["self-hosted", "Linux", "ARM64", "laptop-ci"]
MAC = ["self-hosted", "macOS", "ARM64", "laptop-ci"]
MULTI_IMAGE = "ghcr.io/epiphytic/tixology-ci@sha256:542b9d241a234e67b09d0f28868fdf0196952365c497a0be8013aa86a79be129"


def workflow(name):
    return yaml.load((WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader)


MAIN_PUSH = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
INTERNAL_PR = (
    "github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id"
)
PR_HEAD = "${{ github.event.pull_request.head.sha }}"
MAIN_SHA = "${{ github.sha }}"


def triggers_pr(path):
    return any(
        re.fullmatch(re.escape(pattern).replace(r"\*\*/", "(?:.*/)?")
                     .replace(r"\*\*", ".*").replace(r"\*", "[^/]*"), path)
        for pattern in workflow("phase-checks.yml")["on"]["pull_request"]["paths"]
    )


class PhaseWorkflow(unittest.TestCase):
    def test_ordinary_pr_starts_only_one_phase_job(self):
        phase = workflow("phase-checks.yml")
        smoke = phase["jobs"]["smoke"]
        self.assertNotIn("strategy", smoke)
        self.assertEqual(smoke["runs-on"], {"group": "epiphytic-ci", "labels": LINUX_ANY})
        self.assertEqual(smoke["if"], INTERNAL_PR)
        checkout = smoke["steps"][0]
        self.assertEqual(checkout["with"]["ref"], PR_HEAD)
        self.assertEqual(checkout["with"]["persist-credentials"], "false")
        for name in ("release-checks.yml", "workflow-handoffs.yml"):
            with self.subTest(workflow=name):
                self.assertEqual(workflow(name)["on"], {"workflow_call": ""})

    def test_pr_paths_include_plan_assignment_and_code_and_skip_unrelated_docs(self):
        plan = "docs/superpowers/plans/2026-12-13-composable-workflows-and-federation"
        for path in (
            plan + ".md", plan + "/tickets.jsonl", "qa/test_composable_plan.py", "qa/composable_trial.py",
            "qa/test_assignment_inventory.py", "crates/workflow/operating-inventory.md",
            ".github/workflows/workflow-handoffs.yml", "src/rdf.rs", "crates/cli/src/main.rs",
            "crates/worker/Cargo.toml", "qa/tests/imports.rs", "migrations/0001_initial.sql",
            "integrations/agent-turn/hooks/hooks.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(triggers_pr(path))
        for path in ("README.md", "crates/cli/README.md", "docs/task-loop.md", "releases/v1.2.3.md"):
            with self.subTest(path=path):
                self.assertFalse(triggers_pr(path))

    def test_pr_checks_only_the_selected_inputs(self):
        steps = workflow("phase-checks.yml")["jobs"]["smoke"]["steps"]
        commands = [step.get("run", "") for step in steps]
        for target in ("test_split_qa.py", "test_composable_plan.py", "python3 -B qa/test_assignment_inventory.py",
                       "python3 -B qa/test_assignment_telemetry.py"):
            self.assertTrue(any(target in command for command in commands), target)
        for target in ("cargo build", "make check", "composable_trial.py", "worker-build", "apt-get"):
            self.assertTrue(all(target not in command for command in commands), target)
        cache = next(step for step in steps if step.get("uses") == "./.github/actions/rust-cache")
        rust = next(step for step in steps if "check-rust" in step.get("run", ""))
        self.assertEqual(cache["if"], "steps.changed.outputs.rust != ''")
        self.assertEqual(rust["if"], cache["if"])
        self.assertEqual(cache["with"]["image"], workflow("phase-checks.yml")["jobs"]["smoke"]["container"]["image"])

    def test_pr_rust_checks_share_only_a_job_local_target(self):
        steps = workflow("phase-checks.yml")["jobs"]["smoke"]["steps"]
        rust = next(step for step in steps if "check-rust" in step.get("run", ""))
        self.assertEqual(rust["env"].get("CARGO_TARGET_DIR"), "${{ runner.temp }}/pr-smoke-target")

    def test_pr_manifest_selection_is_relative_to_the_checkout(self):
        selected = subprocess.run(
            [sys.executable, "-B", "pr_smoke.py", "select"], cwd=Path(__file__).parent,
            input="src/rdf.rs\0crates/worker/src/lib.rs\0", text=True, capture_output=True, check=True,
        )
        self.assertIn("rust=Cargo.toml crates/worker/Cargo.toml", selected.stdout.splitlines())

    def test_pr_selection_uses_the_three_dot_diff_and_preserves_failures(self):
        steps = workflow("phase-checks.yml")["jobs"]["smoke"]["steps"]
        step = next(step for step in steps if step.get("id") == "changed")
        self.assertEqual(step["env"], {"BASE_SHA": "${{ github.event.pull_request.base.sha }}", "HEAD_SHA": PR_HEAD})
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory, "git")
            fake.write_text(r"""#!/bin/bash
case "$1" in
  config) exit 0 ;;
  rev-parse) echo head ;;
  diff)
    test "$*" = "diff --no-renames --name-only -z base...head" || exit 17
    if [[ "$FAIL" == yes ]]; then exit 23; fi
    printf 'crates/worker/src/lib.rs\0src/rdf.rs\0'
    ;;
  *) exit 18 ;;
esac
""")
            fake.chmod(0o700)
            env = dict(os.environ, PATH=f"{directory}{os.pathsep}{os.environ['PATH']}",
                       GITHUB_WORKSPACE=str(WORKFLOWS.parents[1]), BASE_SHA="base", HEAD_SHA="head",
                       GITHUB_OUTPUT=str(Path(directory, "output")), PYTHONDONTWRITEBYTECODE="1")
            for fail, code in (("no", 0), ("yes", 23)):
                result = subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]],
                                        env=dict(env, FAIL=fail), cwd=WORKFLOWS.parents[1], check=False)
                self.assertEqual(result.returncode, code)
            self.assertEqual(Path(env["GITHUB_OUTPUT"]).read_text(),
                             "rust=Cargo.toml crates/worker/Cargo.toml\nrelease=false\nplugin=false\n")

    def test_pr_selection_checks_only_changed_crates_and_plugin_fixtures(self):
        representative_documents = [
            ".github/scripts/test_workflows.py", "Makefile", "qa/composable_trial.py",
            "qa/test_assignment_inventory.py", "crates/workflow/operating-inventory.md",
        ]
        self.assertEqual(select(representative_documents), {"rust": "", "release": "true", "plugin": "false"})
        self.assertEqual(select(["docs/ontology/specification/workflows.ttl"]),
                         {"rust": "crates/workflow-lean/Cargo.toml", "release": "false", "plugin": "false"})
        self.assertEqual(select(["integrations/agent-turn/hooks/hooks.json"]),
                         {"rust": "crates/workflow-lean/Cargo.toml", "release": "false", "plugin": "true"})
        self.assertEqual(select(["crates/cli/src/main.rs", "qa/tests/cli.rs", "crates/worker/src/lib.rs",
                                 "crates/cli/Cargo.lock", "crates/workflow/packages/test.ttl"])["rust"],
                         "crates/cli/Cargo.toml crates/worker/Cargo.toml crates/workflow/Cargo.toml qa/Cargo.toml")
        self.assertEqual(select(["crates/removed/Cargo.toml", "crates/removed/src/lib.rs"])["rust"], "")
        with self.assertRaisesRegex(ValueError, "invalid crate directory"):
            select(["crates/invalid\nplugin=true/src/lib.rs"])
        self.assertEqual(rust_command("crates/worker/Cargo.toml"),
                         ["cargo", "check", "--locked", "--manifest-path", "crates/worker/Cargo.toml",
                          "--target", "wasm32-unknown-unknown"])
        self.assertEqual(rust_command("Cargo.toml"),
                         ["cargo", "check", "--locked", "--manifest-path", "Cargo.toml",
                          "--all-targets", "--features", "rdf"])

    def test_pr_smoke_selects_ontology_drift_gate_without_lean_binary(self):
        for path in (
            "crates/workflow-lean/lean/OntologyDrift.lean",
            "plugins/_template/plugin.toml",
            ".tixology/config.toml",
            "docs/ontology/code-links.json",
            "schemas/central-config/v1/schema.json",
            "schemas/plugin-manifest/v1/schema.json",
            "integrations/agent-turn/hooks.json",
            "integrations/agent-turn/scripts/turn-update.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(triggers_pr(path))
                self.assertIn("crates/workflow-lean/Cargo.toml", select([path])["rust"].split())
        # Deleting an ontology-evidence file must trigger the drift gate even when
        # modifying an existing representative doc does not.
        import pr_smoke
        evidence_sample = next(iter(sorted(p for p in pr_smoke._ontology_evidence_paths() if p.startswith("qa/") and p.endswith(".py"))))
        orig_is_file = Path.is_file
        def fake_is_file(self):
            if self == pr_smoke.REPO_ROOT / evidence_sample:
                return False
            return orig_is_file(self)
        from unittest.mock import patch
        with patch.object(Path, "is_file", fake_is_file):
            self.assertIn("crates/workflow-lean/Cargo.toml", select([evidence_sample])["rust"].split())
        for crate in ("config-core", "plugin-sdk"):
            with self.subTest(crate=crate):
                self.assertEqual(
                    select([f"crates/{crate}/src/lib.rs"])["rust"].split(),
                    [f"crates/{crate}/Cargo.toml", "crates/workflow-lean/Cargo.toml"],
                )
        self.assertIn(
            "crates/workflow-lean/Cargo.toml",
            select(["crates/plugin-harness-demo/src/lib.rs"])["rust"].split(),
        )
        # Modifying (not only deleting) a plugin/hook-linked Rust evidence file selects the drift gate.
        self.assertIn(
            "crates/workflow-lean/Cargo.toml",
            select(["crates/domain/src/tasks.rs"])["rust"].split(),
        )
        steps = workflow("phase-checks.yml")["jobs"]["smoke"]["steps"]
        drift = next(step for step in steps if step.get("name") == "Check ontology-to-code drift IR without Lean")
        self.assertEqual(drift["if"], "contains(steps.changed.outputs.rust, 'crates/workflow-lean/Cargo.toml')")
        self.assertEqual(drift["env"].get("CARGO_TARGET_DIR"), "${{ runner.temp }}/pr-smoke-target")
        self.assertIn("cargo test --locked --manifest-path crates/workflow-lean/Cargo.toml --bin workflow-lean", drift["run"])

    def test_conformance_runs_two_host_gate_recovery_on_each_runtime(self):
        for host in ("native", "worker"):
            with self.subTest(host=host):
                commands = subprocess.check_output(
                    ["make", "-n", f"conformance-{host}"], cwd=WORKFLOWS.parents[1], text=True
                ).splitlines()
                self.assertIn(f"python3 -B qa/human_gates.py --host {host}", commands)

    def test_archive_smoke_runs_recovery_tests(self):
        manifest = "qa/r2-archive/Cargo.toml"
        self.assertEqual(select(["qa/r2-archive/src/tests.rs"])["rust"], manifest)
        self.assertEqual(rust_command(manifest),
                         ["cargo", "test", "--locked", "--manifest-path", manifest, "--all-targets"])

    def test_pr_smoke_checks_nested_qa_and_provider_consumers(self):
        for package in ("provider-conformance", "managed-supervision", "managed-workflows"):
            manifest = f"qa/{package}/Cargo.toml"
            for path in (manifest, f"qa/{package}/Cargo.lock", f"qa/{package}/tests/check.rs"):
                self.assertEqual(select([path])["rust"], manifest)
        for provider in ("cloud", "kubernetes", "localvm", "terraform", "provider"):
            manifest = f"crates/agent-{provider}/Cargo.toml"
            self.assertEqual(select([manifest])["rust"].split(),
                             [manifest, "qa/provider-conformance/Cargo.toml"])
        self.assertIn("qa/provider-conformance/Cargo.toml",
                      select(["crates/identity/Cargo.toml"])["rust"].split())
        self.assertIn("--all-features", rust_command("qa/provider-conformance/Cargo.toml"))
        for path in ("crates/agent-cloud/src/lib.rs", "crates/agent-cloud/Cargo.lock"):
            self.assertEqual(select([path])["rust"].split(),
                             ["crates/agent-cloud/Cargo.toml", "qa/provider-conformance/Cargo.toml"])
        workflow = (WORKFLOWS / "phase-checks.yml").read_text()
        for filename in ("Cargo.toml", "Cargo.lock"):
            self.assertIn(f"'qa/**/{filename}'", workflow)

    def test_pr_smoke_checks_preview_workflow_and_cli_targets(self):
        for crate in ("workflow", "cli"):
            with self.subTest(crate=crate):
                manifest = f"crates/{crate}/Cargo.toml"
                self.assertEqual(rust_command(manifest), [
                    "cargo", "check", "--locked", "--manifest-path", manifest,
                    "--all-targets", "--features", "workflow-role-preview",
                ])

    def test_release_lint_covers_default_and_preview_profiles(self):
        result = subprocess.run(
            ["make", "-n", "lint"], cwd=WORKFLOWS.parents[1],
            text=True, capture_output=True, check=True,
        )
        self.assertIn("cargo clippy --locked --manifest-path $crate/Cargo.toml --all-targets", result.stdout)
        for crate, features in (
            (
                "workflow",
                "workflow-role-preview,governance-signatures,managed-events,managed-authority,"
                "managed-workflows,managed-templates",
            ),
            ("cli", "workflow-role-preview"),
        ):
            command = f"cargo clippy --locked --manifest-path crates/{crate}/Cargo.toml"
            self.assertIn(f"{command} --features {features} --all-targets -- -D warnings", result.stdout)

    def test_release_smoke_covers_adoption_under_runner_umask(self):
        steps = workflow("phase-checks.yml")["jobs"]["smoke"]["steps"]
        check = next(step for step in steps if step.get("name") == "Check CI and release scripts")
        self.assertIn("umask 0002", check["run"])
        self.assertIn("test_post_release_codex_adoption", check["run"].split())

    def test_reuses_all_release_checks_at_the_main_commit(self):
        phase = workflow("phase-checks.yml")
        self.assertEqual(phase["permissions"], {"contents": "read", "packages": "read"})
        self.assertIn("workflow_call", phase["on"])
        self.assertIn("github.run_id", phase["concurrency"]["group"])
        self.assertEqual(phase["concurrency"]["cancel-in-progress"],
                         "${{ github.event_name == 'pull_request' && github.run_attempt == 1 }}")
        self.assertTrue(triggers_pr(".github/workflows/phase-checks.yml"))
        for name in ("release-checks", "workflow-handoffs"):
            job = phase["jobs"][name]
            self.assertEqual(job["if"], "github.event_name == 'push'")
            self.assertEqual(job["uses"], f"./.github/workflows/{name}.yml")
            for child in workflow(name + ".yml")["jobs"].values():
                self.assertEqual(child["if"], MAIN_PUSH)
                checkout = next(step for step in child["steps"] if step.get("uses", "").startswith("actions/checkout@"))
                self.assertEqual(checkout["with"]["ref"], MAIN_SHA)

    def test_worker_images_match_each_quality_runner(self):
        jobs = workflow("phase-checks.yml")["jobs"]
        path = "integrations/agent-turn/skills/devcontainer-setup/assets/Dockerfile"
        self.assertEqual(select([path]), {"rust": "", "release": "true", "plugin": "true"})
        recipe = WORKFLOWS.parents[1] / path
        images = {arch: image for image, arch in re.findall(
            r"^FROM (\S+) AS ci-(arm64|amd64)$", recipe.read_text(), re.MULTILINE)}
        self.assertEqual(set(images), {"arm64", "amd64"})
        for row in jobs["quality"]["strategy"]["matrix"]["include"]:
            if row["labels"] == BEL:
                self.assertEqual(images["amd64"], row["image"], row["suite"])
            else:
                self.assertEqual(row["labels"], LINUX_ANY, row["suite"])
                self.assertEqual(MULTI_IMAGE, row["image"], row["suite"])
        self.assertEqual(jobs["smoke"]["container"]["image"], MULTI_IMAGE)
        self.assertEqual(workflow("release-checks.yml")["jobs"]["install"]["container"]["image"], MULTI_IMAGE)
        self.assertEqual(workflow("workflow-handoffs.yml")["jobs"]["handoffs"]["container"]["image"], MULTI_IMAGE)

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
        self.assertEqual(sum(row["labels"] == LINUX_ANY for row in rows), 7)
        for row in rows:
            if row["suite"] in ("lean", "profile"):
                self.assertEqual(row["labels"], BEL)
            else:
                self.assertEqual(row["labels"], LINUX_ANY)
            self.assertIn(row["labels"], [BEL, LINUX_ANY])
            self.assertRegex(row["image"], r"^ghcr.io/epiphytic/tixology-ci@sha256:[0-9a-f]{64}$")
        self.assertEqual(job["container"]["image"], "${{ matrix.image }}")
        steps = job["steps"]
        checkout = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
        self.assertEqual(checkout["with"]["persist-credentials"], "false")
        self.assertEqual(checkout["with"].get("fetch-depth"),
                         "${{ matrix.suite == 'unit-tests' && '0' || '1' }}")
        run = next(step for step in steps if step.get("id") == "suite")
        self.assertIn('make "$SUITE"', run["run"])
        self.assertIn("cargo test --locked --manifest-path crates/workflow-lean/Cargo.toml", run["run"])
        self.assertIn("pipefail", run["run"])
        self.assertIn("HEAD^{tree}", run["run"])
        self.assertIn("matrix.image", job["env"]["IMAGE"])
        self.assertIn("packages", workflow("release.yml")["jobs"]["checks"]["permissions"])
        smoke = workflow("phase-checks.yml")["jobs"]["smoke"]
        self.assertIn("github.event_name == 'pull_request'", smoke["if"])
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

    def test_only_unit_tests_mount_tmpfs_for_unlinked_file_checks(self):
        job = workflow("phase-checks.yml")["jobs"]["quality"]
        self.assertEqual(job["container"].get("options"), "${{ matrix.options }}")
        for row in job["strategy"]["matrix"]["include"]:
            expected = "--tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777" if row["suite"] == "unit-tests" else None
            self.assertEqual(row.get("options"), expected, row["suite"])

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
            template = "/root/tix-unit.XXXXXXXX"
            self.assertEqual(command.count(template), 1)
            command = command.replace(template, str(root / "tix-unit.XXXXXXXX"))
            for tool in ("git", "cargo", "make", "sccache"):
                path = root / tool
                path.write_text("""#!/bin/bash
echo "${0##*/} ${1:-}" >> "$RUNNER_TEMP/calls"
test -d "$HOME" || exit 88
echo "$HOME" >> "$RUNNER_TEMP/homes"
case "${0##*/}" in
  git) echo "$REVISION";;
  make) if [[ "$1" == profile ]]; then echo "native signed read n=100 p95=2 ms"; fi;;
esac
if [[ "${0##*/} $1" == "$FAIL" ]]; then echo 'fixture failed'; exit 17; fi
""")
                path.chmod(0o700)
            for suite, failure, blocked in [
                ("unit-tests", "make unit-tests", "make profile"),
                ("unit-tests", "", ""),
                ("profile", "make profile", ""),
                ("lean", "cargo clippy", "cargo test"),
                ("lean", "cargo test", ""),
                ("profile", "", ""),
            ]:
                with self.subTest(failure=failure):
                    (root / "calls").write_text("")
                    (root / "homes").write_text("")
                    results = root / "phase-results"
                    for file in results.glob("*"):
                        file.unlink()
                    outcome = "failure" if failure else "success"
                    env = dict(PATH=f"{tmp}:/usr/bin:/bin", GITHUB_WORKSPACE=tmp, RUNNER_TEMP=tmp, HOME=tmp,
                               SUITE=suite, FAIL=failure, REVISION="abc", OUTCOME=outcome, IMAGE="test@sha256:digest",
                               GITHUB_STEP_SUMMARY=str(root / "summary"))

                    def run(script):
                        return subprocess.run(["bash", "-eo", "pipefail", "-c", script],
                                              cwd=tmp, env=env, capture_output=True, text=True)

                    result = run(command)
                    self.assertEqual(result.returncode, 17 if failure else 0, result)
                    homes = set((root / "homes").read_text().splitlines())
                    if suite == "unit-tests":
                        self.assertEqual(len(homes), 1)
                        directory = Path(homes.pop())
                        self.assertEqual(directory.parent, root)
                        self.assertTrue(directory.name.startswith("tix-unit."))
                        self.assertFalse(directory.exists())
                    else:
                        self.assertEqual(homes, {tmp})
                    self.assertFalse(list(root.glob("rust.*")))
                    if blocked:
                        self.assertNotIn(blocked, (root / "calls").read_text())
                    self.assertEqual(run(steps[-2]["run"]).returncode, 0)
                    self.assertEqual({file.name for file in results.iterdir()}, {"suite.log", "result.md"})
                    report = (results / "result.md").read_text()
                    self.assertIn(outcome, report)
                    if failure:
                        self.assertIn("fixture failed", (results / "suite.log").read_text())
                    elif suite == "profile":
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


    def test_release_handoffs_keep_separate_concurrency_and_run_all_checks(self):
        handoffs = workflow("workflow-handoffs.yml")
        self.assertEqual(handoffs["concurrency"], {
            "group": "workflow-handoffs-rerun-${{ github.run_id }}",
            "cancel-in-progress": "false",
        })
        self.assertEqual(handoffs["permissions"], {"contents": "read", "packages": "read"})
        job = handoffs["jobs"]["handoffs"]
        self.assertEqual(job["if"], MAIN_PUSH)
        self.assertEqual(job["runs-on"], {"group": "epiphytic-ci", "labels": LINUX_ANY})
        commands = job["steps"][-1]["run"]
        self.assertIn("worker-build --release --locked", commands)
        self.assertIn("qa/ordinary-handoff.sh", commands)
        self.assertNotIn("if", job["steps"][-1])


class ReleaseWorkflows(unittest.TestCase):
    def test_release_checks_isolate_reruns_at_the_exact_main_commit(self):
        checks = workflow("release-checks.yml")
        self.assertEqual(checks["concurrency"], {
            "group": "release-checks-rerun-${{ github.run_id }}-${{ github.run_attempt }}",
            "cancel-in-progress": "false",
        })
        self.assertEqual(checks["permissions"], {"contents": "read", "packages": "read"})
        job = checks["jobs"]["install"]
        self.assertEqual(job["runs-on"], {"group": "epiphytic-ci", "labels": LINUX_ANY})
        self.assertEqual(job["if"], MAIN_PUSH)
        checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], MAIN_SHA)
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

    def test_mutable_graph_capacity_runs_before_merge(self):
        self.assertTrue(triggers_pr("docs/ontology/specification/tasks-queue.ttl"))
        self.assertTrue(triggers_pr("docs/ontology/vocabulary.ttl"))
        self.assertTrue(triggers_pr("deploy/cloudflare/repository_ontology_transport.py"))
        smoke = workflow("phase-checks.yml")["jobs"]["smoke"]
        self.assertTrue(any(
            "test_mutable_repository_graphs_fit_single_stage_statement_limit" in step.get("run", "")
            and "if" not in step for step in smoke["steps"]
        ))

    def test_compiled_inputs_trigger_pr_smoke(self):
        for source in RELEASE_INPUTS:
            if source.startswith(":(exclude)"):
                continue
            candidate = (
                source + "/new_module.rs"
                if source.endswith(("/src", "/packages")) or source == "src"
                else source + "/schema.json"
                if source == "schemas"
                else source
            )
            with self.subTest(path=candidate):
                self.assertTrue(triggers_pr(candidate))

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
        self.assertEqual(build["runs-on"]["group"], "epiphytic-ci")
        self.assertEqual(build["runs-on"]["labels"], "${{ matrix.labels }}")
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

    def test_release_checks_run_local_codex_upgrade_fixtures(self):
        jobs = workflow("release-checks.yml")["jobs"]
        native = jobs["codex-native"]
        self.assertEqual(native.get("if"), MAIN_PUSH)
        self.assertEqual(native.get("timeout-minutes"), "18")
        self.assertEqual(native["runs-on"], {"group": "epiphytic-ci", "labels": MAC})
        checkout = native["steps"][0]
        self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
        self.assertEqual(checkout["with"], {
            "ref": MAIN_SHA, "fetch-depth": "0", "persist-credentials": "false",
        })
        commands = "\n".join(step.get("run", "") for step in native["steps"])
        self.assertNotIn("actions/setup-python@", str(native))
        self.assertIn("@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin", commands)
        self.assertNotIn("node_modules/.bin", commands)
        self.assertRegex(commands, r"cpython-3\.12\.\d+%2B\d+-aarch64-apple-darwin-install_only_stripped.tar.gz")
        self.assertRegex(commands, r"[0-9a-f]{64}  python.tar.gz")
        self.assertLess(commands.index("shasum -a 256 -c -"), commands.index("tar -xzf"))
        self.assertLess(commands.index('export PATH="$scratch/python/bin:$PATH"'),
                        commands.index("qa/test_assignment_upgrade.py"))
        self.assert_native_assignment_invocation(commands)
        self.assertEqual(native["strategy"]["matrix"]["codex"], ["0.177.4", "0.178.0", "0.179.0"])
        self.assertIn('@openai/codex@${{ matrix.codex }}', commands)
        self.assertIn("'codex-cli ${{ matrix.codex }}'", commands)
        self.assertIn("qa/codex_release_launch_native.py", commands)
        self.assertIn("qa/codex_release_registry_native.py", commands)
        self.assertIn("qa/codex_hook_marketplace_native.py", commands)
        self.assertIn("--require-hashes", commands)

        root = WORKFLOWS.parents[1]
        bundle_src = (root / "crates/ci-ops/src/release_bundle.rs").read_text(encoding="utf-8")
        match = re.search(r'pub const CODEX_VERSIONS: \[&str; \d+\] = (\[[^\]]+\]);', bundle_src)
        self.assertIsNotNone(match, "CODEX_VERSIONS constant missing from release_bundle.rs")
        versions = json.loads(match.group(1))
        self.assertEqual(versions, ["0.177.1", *native["strategy"]["matrix"]["codex"]])
        self.assertNotIn("CODEX_API_KEY", commands)

    def assert_native_assignment_invocation(self, commands):
        logical_lines = commands.replace("\\" + "\n", "").splitlines()
        assignment_commands = [
            shlex.split(line) for line in logical_lines
            if re.match(r"^\s*env\s+-i\s", line) and "qa/test_assignment_upgrade.py" in line
        ]
        self.assertEqual(len(assignment_commands), 1)
        [invocation] = assignment_commands
        python = invocation.index("python3")
        env = invocation[2:python]
        self.assertTrue(all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", entry) for entry in env))
        self.assertEqual([entry for entry in env if entry.startswith("TIX_QA_NATIVE_ASSIGNMENT_UPGRADE=")],
                         ["TIX_QA_NATIVE_ASSIGNMENT_UPGRADE=1"])
        self.assertEqual(invocation[python:], [
            "python3", "-B", "qa/test_assignment_upgrade.py", "--require-no-skips",
            "NativeAssignmentUpgrade.test_clean_current_native_install",
            "NativeAssignmentUpgrade.test_install_during_live_assignment_on_0_15",
            "NativeAssignmentUpgrade.test_install_during_live_assignment_on_v1_38",
        ])

    def test_native_assignment_opt_in_must_reach_the_executable(self):
        steps = workflow("release-checks.yml")["jobs"]["codex-native"]["steps"]
        commands = "\n".join(step.get("run", "") for step in steps)
        flag = "TIX_QA_NATIVE_ASSIGNMENT_UPGRADE=1"
        for misplaced in ("", flag.replace("=1", "=0"), "-- " + flag):
            with self.subTest(misplaced=misplaced):
                mutant = commands.replace(flag, misplaced) + "\necho " + flag
                with self.assertRaises(AssertionError):
                    self.assert_native_assignment_invocation(mutant)

    def test_release_publishes_the_cli_without_a_cloud_deployment(self):
        release = workflow("release.yml")
        self.assertEqual(set(release["jobs"]), {"select", "checks", "build", "publish"})
        for file in WORKFLOWS.glob("*.yml"):
            for name, job in workflow(file.name)["jobs"].items():
                with self.subTest(workflow=file.name, job=name):
                    self.assertNotIn(job.get("environment"), ("dev", "prod"))
                    self.assertNotIn("secrets.CLOUDFLARE", str(job))


class HistoricalReleaseCheckout(unittest.TestCase):
    def test_plain_ubuntu_jobs_install_make_before_testing_release_scripts(self):
        for file in WORKFLOWS.glob("*.yml"):
            for name, job in workflow(file.name)["jobs"].items():
                image = job.get("container", "")
                if isinstance(image, dict):
                    image = image["image"]
                if not image.startswith("ubuntu:"):
                    continue
                commands = [step.get("run", "") for step in job["steps"]]
                for index, command in enumerate(commands):
                    if not any(invocation in command for invocation in (
                        "unittest discover -s .github/scripts", "unittest test_workflows",
                    )):
                        continue
                    with self.subTest(workflow=file.name, job=name):
                        packages = re.findall(r"\bapt-get install ([^\n&;]+)", "\n".join(commands[:index]))
                        self.assertTrue({"make", "build-essential"}.intersection(" ".join(packages).split()),
                                        "release script tests require make before the suite starts")

    def test_release_script_suites_fetch_history_and_trust_the_checked_out_workspace(self):
        for filename, job, invocation in (
            ("release-checks.yml", "install", "unittest discover -s .github/scripts"),
            ("release.yml", "select", "unittest discover -s .github/scripts"),
            ("phase-checks.yml", "smoke", "unittest test_workflows test_phase"),
        ):
            with self.subTest(workflow=filename, job=job):
                steps = workflow(filename)["jobs"][job]["steps"]
                suite = next(step for step in steps if invocation in step.get("run", ""))
                preceding = steps[:steps.index(suite)]
                checkout = next(step for step in preceding if step.get("uses", "").startswith("actions/checkout@"))
                self.assertEqual(checkout["with"].get("fetch-depth"), "0")
                self.assertEqual(checkout["with"]["persist-credentials"], "false")
                env = suite.get("env", {})
                trusted = (env.get("GIT_CONFIG_COUNT") == "1"
                           and env.get("GIT_CONFIG_KEY_0") == "safe.directory"
                           and env.get("GIT_CONFIG_VALUE_0") == "${{ github.workspace }}")
                trusted = trusted or any(
                    'git config --global --add safe.directory "$GITHUB_WORKSPACE"' in step.get("run", "")
                    for step in preceding
                )
                self.assertTrue(trusted, "the release suite needs the exact workspace as a Git safe directory")


class MacOSFileEventsWorkflow(unittest.TestCase):
    def test_manual_qualification_uses_the_trusted_mac_runner(self):
        probe = workflow("macos-file-events.yml")
        self.assertEqual(probe["on"], {"workflow_dispatch": ""})
        self.assertEqual(probe["permissions"], {"contents": "read"})
        self.assertEqual(set(probe["jobs"]), {"qualify"})
        job = probe["jobs"]["qualify"]
        self.assertEqual(job["if"], "github.ref == 'refs/heads/main'")
        self.assertEqual(job["runs-on"], {"group": "epiphytic-ci", "labels": MAC})
        self.assertLessEqual(int(job["timeout-minutes"]), 20)
        checkout, run = job["steps"]
        self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertEqual(checkout["with"], {"ref": MAIN_SHA, "persist-credentials": "false"})
        self.assertIn("source .github/scripts/runner-rust.sh", run["run"])
        self.assertIn("python3 -B qa/macos_file_events.py", run["run"])


class DeveloperID(unittest.TestCase):
    def test_build_cannot_select_a_signer(self):
        spec = workflow("release.yml")
        for marker in ("TIX_MACOS_DEVELOPER_ID_SHA1", "sign-macos.sh", "tix-developer-id", "developer_id"):
            self.assertNotIn(marker, str(spec))
        steps = spec["jobs"]["build"]["steps"]
        compile_step = next(s for s in steps if s.get("id") == "compile")
        self.assertIn("lipo -verify_arch", compile_step["run"])
        self.assertIn("actions/attest@", steps[steps.index(compile_step)+1]["uses"])
