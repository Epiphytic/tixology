"""Check that the independent phase jobs retain the local test contract."""
from contextlib import nullcontext, redirect_stderr
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import ANY, patch

import deployment
import run

ROOT = Path(__file__).resolve().parents[1]


def commands(*targets):
    # Ignore the parent make's flags and job server when checking the plan.
    env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
    return subprocess.check_output(["make", "-n", *targets], cwd=ROOT, env=env, text=True)


class SplitQA(unittest.TestCase):
    def test_agent_knowledge_contract_and_handoffs(self):
        self.assertEqual(commands("unit-tests").count("qa/test_execution_brief.py"), 1)
        self.assertEqual(commands("unit-tests").count("qa/test_agent_knowledge_trials.py"), 1)
        self.assertEqual(commands("unit-tests").count("qa/test_agent_knowledge_path_hook.py"), 1)
        for target, host in (("native", "native"), ("worker", "workerd")):
            plan = commands("conformance-" + target)
            self.assertEqual(plan.count("qa/agent_knowledge_handoff.py"), 1)
            self.assertIn("qa/agent_knowledge_handoff.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_memory.py"), 1)
            self.assertIn("qa/agent_knowledge_memory.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_brief.py"), 1)
            self.assertIn("qa/agent_knowledge_brief.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_memory_lifecycle.py"), 1)
            self.assertIn("qa/agent_knowledge_memory_lifecycle.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_search.py"), 1)
            self.assertIn("qa/agent_knowledge_search.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_managed_brief.py"), 1)
            self.assertIn("qa/agent_knowledge_managed_brief.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_claim_refusal.py"), 1)
            self.assertIn("qa/agent_knowledge_claim_refusal.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_invariants.py"), 1)
            self.assertIn("qa/agent_knowledge_invariants.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_previous_work.py"), 1)
            self.assertIn("qa/agent_knowledge_previous_work.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_path_policy.py"), 1)
            self.assertIn("qa/agent_knowledge_path_policy.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_cli.py"), 1)
            self.assertIn("qa/agent_knowledge_cli.py --host " + host, plan)
            self.assertEqual(plan.count("qa/agent_knowledge_guidance.py"), 1)
            self.assertIn("qa/agent_knowledge_guidance.py --host " + host, plan)


    def test_provider_matrix_links_each_provider_to_current_evidence(self):
        import re

        matrix = ROOT / "docs/managed-services/provider-conformance.md"
        links = dict(re.findall(r"^\| \[([^]]+)\]\(([^)]+)\)", matrix.read_text(), re.M))
        self.assertEqual(set(links), {"Static", "Cloud", "Compute Engine", "Kubernetes", "Local VM", "Terraform"})
        expected = {
            "Static": "static_idle_first_reuse_does_not_permit_create_or_destroy",
            "Cloud": "cloud_timeout_reopen_reconciles_create_and_delete_without_second_dispatch",
            "Compute Engine": "lost_insert_response_reconciles_with_matching_operation_and_instance",
            "Kubernetes": "replacement_needs_fresh_enrollment_and_teardown_leaves_no_workloads_or_grants",
            "Local VM": "reboot_finds_orphan_and_proves_only_scoped_guest_and_overlay_disposed",
            "Terraform": "signed_ledger_reopens_after_interruption_and_applies_only_separately_reviewed_destroy",
        }
        for name, link in links.items():
            evidence = (matrix.parent / link).resolve(strict=True)
            self.assertIn(ROOT / "crates", evidence.parents, name)
            self.assertIn(f"fn {expected[name]}(", evidence.read_text(), name)
        for link in re.findall(r"\]\(([^)]+)\)", matrix.read_text()):
            self.assertTrue((matrix.parent / link).is_file(), link)

    def test_ordinary_targets_cover_all_independent_checks_once(self):
        self.assertEqual(commands("unit"), commands("unit-tests") + commands("lint"))
        self.assertEqual(commands("unit-tests").count("qa/test_scheduler_guard.py"), 1)
        self.assertIn("python3 qa/agent_turn.py", commands("unit-tests"))
        self.assertIn("python3 -B qa/plugin_discovery.py FindingGuidance", commands("unit-tests"))
        self.assertIn("python3 -m unittest discover -s qa -p test_split_qa.py", commands("unit-tests"))
        self.assertIn("cargo test --locked", commands("unit-tests"))
        combined = (
            "cargo test --locked --manifest-path crates/workflow/Cargo.toml --features "
            "workflow-role-preview,governance-signatures,managed-events,managed-authority,"
            "managed-workflows,managed-templates"
        )
        self.assertEqual(commands("unit-tests").splitlines().count(combined), 1)
        for crate in ("agent-journal", "agent-services", "agent-host", "agent-upgrade", "agent-router", "agent-router-cli", "agent-command-cli", "agent-status-cli", "agent-exec", "agent-terminal", "agent-adapters", "agent-transport", "agent-session", "agent-capture", "agent-screen-cli", "agent-rollout", "agent-pool", "agent-provider", "agent-cloud", "agent-kubernetes", "agent-localvm", "agent-terraform", "agent-supervisor", "agent-supervisor-broker", "agentd"):
            manifest = f"--manifest-path crates/{crate}/Cargo.toml"
            self.assertIn(f"cargo test --locked {manifest}", commands("unit-tests"))
            self.assertIn(f"cargo fmt {manifest} -- --check", commands("lint"))
            self.assertIn(f"cargo clippy --locked {manifest} --all-targets -- -D warnings", commands("lint"))
        self.assertIn("TIX_MS06_PYTHON_GUARD=", commands("unit-tests"))
        matrix = "--manifest-path qa/provider-conformance/Cargo.toml"
        for flags in ("--no-default-features --test static", "--all-features"):
            self.assertEqual(commands("unit-tests").splitlines().count(
                f"cargo test --locked {matrix} {flags}"), 1)
        self.assertIn(f"cargo fmt {matrix} -- --check", commands("lint"))
        for flags in ("--no-default-features", "--all-features"):
            self.assertIn(f"cargo clippy --locked {matrix} --all-targets {flags} -- -D warnings",
                          commands("lint"))
        proof = "--manifest-path qa/managed-supervision/Cargo.toml"
        self.assertEqual(commands("unit-tests").splitlines().count(f"cargo test --locked {proof}"), 1)
        self.assertIn(f"cargo fmt {proof} -- --check", commands("lint"))
        self.assertIn(f"cargo clippy --locked {proof} --all-targets -- -D warnings", commands("lint"))
        self.assertIn("--test managed_resources", commands("unit-tests"))
        self.assertNotIn("cargo test", commands("lint"))
        self.assertIn("cargo fmt --manifest-path qa/managed-workflows/Cargo.toml -- --check", commands("lint"))
        self.assertIn("cargo clippy --locked --manifest-path qa/managed-workflows/Cargo.toml --all-targets -- -D warnings", commands("lint"))
        self.assertIn("--target wasm32-unknown-unknown", commands("lint"))
        self.assertEqual(commands("check"), commands("unit") + commands("runtime"))
        self.assertEqual(commands("runtime"), commands("conformance-native") + commands("conformance-worker"))
        for host in ("native", "worker"):
            ordinary = commands("conformance-" + host)
            engine = "sqlite" if host == "native" else "workerd"
            self.assertEqual(ordinary.count("qa/managed_stream.py " + engine), 1)
            self.assertEqual(ordinary.count("qa/managed_commands.py " + engine), 1)
            self.assertEqual(ordinary.count("qa/managed_supervisor.py " + engine), 1)
            self.assertEqual(ordinary.count("qa/managed_control.py " + engine), 1)
            self.assertEqual(ordinary.count("qa/managed_status.py " + engine), 1)
            self.assertEqual(ordinary.count("qa/turn_history_tail.py --host " + engine), 1)
            self.assertEqual(ordinary.count("qa/managed_resilience.py " + engine), 1)
            self.assertEqual(ordinary.count("qa/run.py --host " + host), 1)
            self.assertEqual(ordinary.count("qa/deployment.py " + host), 1)
            self.assertEqual(ordinary.count("qa/iam_requests.py --host " + engine), 1)
            self.assertEqual(ordinary.count("qa/iam_devices.py --host " + engine), 1)
            for fixture in ("fixture_overlap.py", "local.py"):
                self.assertEqual(ordinary.count("crates/worker/tests/" + fixture), int(host == "worker"))
            self.assertEqual(commands("preview-" + host).strip().splitlines(), [
                f"python3 qa/run.py --host {host} --workflow-role-preview",
                f"PYTHONPATH=crates/native/scripts python3 -B qa/workflow_budget.py {host}",
            ])
        self.assertEqual(commands("parity").strip().splitlines(), [
            "python3 qa/run.py --suggestion-pool-parity",
            "python3 -B qa/managed-workflows/replay.py",
        ])
        self.assertEqual(commands("profile").strip(), "python3 qa/profile.py")

    def test_semantic_checks_use_only_requested_hosts(self):
        with patch("rdf_semantic_revisions.build_signer"), patch("rdf_semantic_revisions.exercise") as exercise:
            for flags, expected in [([], ["native", "workerd"]), (["--host", "native"], ["native"]),
                                    (["--host", "worker"], ["workerd"])]:
                exercise.reset_mock()
                run.main(["--rdf-semantic-only", *flags])
                self.assertEqual([call.args[0] for call in exercise.call_args_list], expected)

    def test_parity_never_runs_with_only_one_host(self):
        matched_hosts = []

        def read_host(label, host, state, signer, cli):
            with host(state) as origin:
                matched_hosts.append((label, origin))

        with patch.dict(os.environ), \
                patch.object(run, "native", return_value=nullcontext("sqlite")) as native, \
                patch.object(run, "worker", return_value=nullcontext("workerd")) as worker, \
                patch("rdf_semantic_revisions.build_signer") as signer, \
                patch("workflow_role_matching.profile", side_effect=read_host) as profile, \
                patch("worker_selection.exercise_dispatch") as worker_dispatch, \
                patch.object(subprocess, "run") as execute:
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                run.main(["--host", "native", "--suggestion-pool-parity"])
            self.assertEqual(error.exception.code, 2)
            execute.assert_not_called()
            profile.assert_not_called()
            worker_dispatch.assert_not_called()
            run.main(["--suggestion-pool-parity"])
            parity, cli_build = execute.call_args_list
            self.assertIn("suggestion_pool_signed_replay_matches_both_hosts", parity.args[0])
            self.assertIn("build", cli_build.args[0])
            env = parity.kwargs["env"]
            self.assertEqual((env["TIXOLOGY_TEST_URL"], env["TIXOLOGY_TEST_WORKER_URL"]), ("sqlite", "workerd"))
            self.assertEqual(matched_hosts, [("sqlite", "sqlite"), ("workerd", "workerd")])
            self.assertEqual([call.args[0] for call in worker_dispatch.call_args_list],
                             ["sqlite", "workerd"])
            signer.assert_called_once_with()
            for host in (native, worker):
                self.assertEqual(host.call_count, 2)
                self.assertTrue(all(call.kwargs["workflow_role_preview"] for call in host.call_args_list))

    def test_cold_worker_compilation_precedes_startup_deadline(self):
        for preview in (False, True):
            with self.subTest(preview=preview), patch.object(subprocess, "run") as command, \
                    patch.object(subprocess, "Popen") as start, patch.object(sys, "path", list(sys.path)):
                start.side_effect = RuntimeError("reached listener")
                with self.assertRaisesRegex(RuntimeError, "reached listener"):
                    with run.worker("state", workflow_role_preview=preview):
                        self.fail("unexpected listener")
                commands = [call.args[0] for call in command.call_args_list]
                build = next(cmd for cmd in commands if cmd[0] == "worker-build")
                self.assertIn("--locked", build)
                self.assertEqual("workflow-role-preview" in build, preview)
                self.assertTrue(any(cmd[0] == "npx" and "--version" in cmd for cmd in commands))

    def test_restart_reuses_only_a_successful_build_for_the_same_suite_and_variant(self):
        builds = []

        def compile_once(command, **kwargs):
            if command[0] == "worker-build":
                builds.append("workflow-role-preview" in command)
                if len(builds) == 1:
                    raise subprocess.CalledProcessError(1, command)

        def launch(host, preview=False):
            with self.assertRaisesRegex(RuntimeError, "listener"):
                with host("state", workflow_role_preview=preview):
                    self.fail("unexpected listener")

        with patch.object(sys, "path", list(sys.path)), patch.object(subprocess, "run", side_effect=compile_once), \
                patch.object(subprocess, "Popen", side_effect=RuntimeError("listener")):
            host = run.suite_worker()
            with self.assertRaises(subprocess.CalledProcessError):
                with host("state"):
                    self.fail("failed compilation reached listener")
            launch(host)
            launch(host)
            self.assertEqual(builds, [False, False])
            launch(host, True)
            launch(host, True)
            self.assertEqual(builds, [False, False, True])
            launch(run.suite_worker(), True)
            launch(run.worker, True)
            launch(run.worker, True)
            self.assertEqual(builds, [False, False, True, True, True, True])

    def test_deployment_uses_the_selected_build_directory(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, CARGO_TARGET_DIR=temp), \
                patch.object(subprocess, "check_output", return_value="key") as key, \
                patch("provider_supervision.exercise") as provider, \
                patch.object(subprocess, "run") as command:
            deployment.exercise(lambda *a, **kw: nullcontext("host"), profile=False)
            self.assertEqual(key.call_args.args[0][0], Path(temp).resolve() / "debug/tixology-sign")
            target = Path(temp).resolve() / "debug"
            provider.assert_called_once_with(
                "host", target / "tixology-sign", target / "tixology", ANY, deployment_root=True
            )
            self.assertEqual(command.call_count, 6)
            self.assertEqual(command.call_args.kwargs["env"]["TIXOLOGY_TEST_CLI"], str(Path(temp).resolve() / "debug/tixology"))
