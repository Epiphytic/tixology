import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]


class DeployTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        workspace = Path(self.temp.name).resolve()
        self.root = workspace / "first-checkout"
        self.state = workspace / "stable-state"
        self.script = self.root / "deploy/cloudflare/deploy.sh"
        self.script.parent.mkdir(parents=True)
        shutil.copytree(ROOT / "deploy/cloudflare", self.script.parent, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".terraform", "state"))
        (self.root / "crates/worker").mkdir(parents=True)
        web = self.root / "qa/dashboard-web"
        web.mkdir(parents=True)
        (web / "build.sh").write_text("""
set -eu
test "$TIX_DASHBOARD_SYNTHETIC_VECTOR" = 0
test -z "${AWS_SECRET_ACCESS_KEY:-}${CLOUDFLARE_API_TOKEN:-}"
touch "$1"/{index.html,dashboard.css,dashboard.mjs,client-worker.mjs,explorer.mjs,platform.mjs,session.mjs,selection.mjs,status.mjs,auth.js,graph.js,platform.js,status.js,auth_bg.wasm,graph_bg.wasm,platform_bg.wasm,status_bg.wasm}
""")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls"
        self.operator = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        self.env_file = self.root / ".env"
        self.env_file.write_text(
            "CLOUDFLARE_API_TOKEN=fake-token\n"
            "R2_STATE_BUCKET=state-bucket\nR2_ACCESS_KEY_ID=r2-id\nR2_SECRET_ACCESS_KEY=r2-secret\n"
            f"STATE_DIR='{self.state}'\n"
            f"CLOUDFLARE_ACCOUNT_ID={'a' * 32}\n"
            f"DEV_ZONE_ID={'b' * 32}\n"
            f"PROD_ZONE_ID={'c' * 32}\n"
            "DEV_HOSTNAME=dev.example.com\n"
            "PROD_HOSTNAME=prod.example.net\n"
            "DEV_WORKER_NAME=tixology-dev\n"
            "PROD_WORKER_NAME=tixology-prod\n"
            f"DEV_COLD_ROOT={self.operator}\n"
            f"PROD_COLD_ROOT={self.operator}\n"
        )
        recorder = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
if Path(sys.argv[0]).name == "aws":
    remote = Path(os.environ["MOCK_STATE"])
    if "put-object" in sys.argv:
        assert sys.argv[sys.argv.index("--if-none-match") + 1] == "*"
        if remote.exists():
            print("PreconditionFailed", file=sys.stderr)
            sys.exit(1)
        remote.write_bytes(Path(sys.argv[sys.argv.index("--body") + 1]).read_bytes())
    elif "get-object" in sys.argv:
        Path(sys.argv[-1]).write_bytes(remote.read_bytes())
    else:
        sys.exit(1)
    sys.exit(0)
if sys.argv[1:3] == ["state", "pull"]:
    remote = Path(os.environ["MOCK_STATE"])
    if remote.exists():
        print(remote.read_text())
    sys.exit(0)
with open(os.environ["CALL_LOG"], "a") as log:
    json.dump({
        "command": Path(sys.argv[0]).name,
        "args": sys.argv[1:],
        "cwd": os.getcwd(),
        "site": {k: v for k, v in os.environ.items() if k.startswith("TF_VAR_")},
        "data_dir": os.environ.get("TF_DATA_DIR"),
        "has_r2": os.environ.get("AWS_SECRET_ACCESS_KEY") == "r2-secret",
    }, log)
    log.write("\\n")
"""
        for name in ("terraform", "worker-build", "aws"):
            command = self.bin / name
            command.write_text(recorder)
            command.chmod(0o755)

        for name in ("wasm-bindgen", "wasm-opt", "brotli"):
            tool = self.bin / name
            tool.write_text("#!/bin/sh\necho wasm-bindgen 0.2.130\n")
            tool.chmod(0o755)

    def test_wrong_browser_tool_version_stops_before_build(self):
        (self.bin / "wasm-bindgen").write_text("#!/bin/sh\necho wasm-bindgen 0.2.125\n")
        result = self.run_deploy("dev", "plan")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("wasm-bindgen-cli 0.2.130", result.stderr)
        self.assertFalse(self.log.exists())

    def run_deploy(self, *args, script=None, input=None):
        script = self.script if script is None else script
        self.assertTrue(script.exists(), "Cloudflare deploy entry point is missing")
        env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "CALL_LOG": str(self.log),
            "MOCK_STATE": str(self.root / "remote-state"),
        }
        return subprocess.run(["bash", str(script), *args], env=env, text=True, capture_output=True, input=input)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_selects_site_inputs_and_uses_independent_state(self):
        for env, host, zone in (
            ("dev", "dev.example.com", "b"),
            ("prod", "prod.example.net", "c"),
        ):
            result = self.run_deploy(env, "plan")
            self.assertEqual(result.returncode, 0, result.stderr)
            build, init, plan = self.calls()[-3:]
            self.assertFalse(build["has_r2"])
            self.assertEqual(build["command"], "worker-build")
            self.assertEqual(build["args"][:2], ["--release", "--out-dir"])
            self.assertEqual(build["args"][3:], ["--locked"])
            artifact = self.root / "crates/worker" / build["args"][2]
            self.assertEqual(artifact.parent, self.root / "crates/worker/build")
            self.assertFalse(artifact.exists(), "temporary upload bundle should be cleaned up")
            self.assertEqual(build["cwd"], str(self.root / "crates/worker"))
            self.assertEqual(init["args"][0], "init")
            self.assertIn(
                f"-backend-config=key=tixology/{env}/terraform.tfstate",
                init["args"],
            )
            self.assertIn("-backend-config=bucket=state-bucket", init["args"])
            self.assertTrue(init["has_r2"])
            self.assertEqual(init["data_dir"], str(self.state / env / "r2-data"))
            self.assertEqual(plan["args"][0], "plan")
            self.assertEqual(
                plan["site"],
                {
                    "TF_VAR_account_id": "a" * 32,
                    "TF_VAR_zone_id": zone * 32,
                    "TF_VAR_hostname": host,
                    "TF_VAR_worker_name": f"tixology-{env}",
                    "TF_VAR_cold_root": self.operator,
                    "TF_VAR_jwt_config": "",
                    "TF_VAR_federated_auth_config": "",
                    "TF_VAR_bundle_directory": str(artifact),
                },
            )

    def test_reuses_private_state_across_checkouts(self):
        other_checkout = self.root.with_name("second-checkout")
        other_script = other_checkout / self.script.relative_to(self.root)
        other_script.parent.mkdir(parents=True)
        (other_checkout / "crates/worker").mkdir(parents=True)
        shutil.copytree(self.script.parent, other_script.parent, dirs_exist_ok=True)
        shutil.copytree(self.root / "qa", other_checkout / "qa")
        shutil.copy2(self.env_file, other_checkout / ".env")

        for script in (self.script, other_script):
            result = self.run_deploy("dev", "plan", script=script)
            self.assertEqual(result.returncode, 0, result.stderr)
            init, plan = self.calls()[-2:]
            self.assertIn("-backend-config=key=tixology/dev/terraform.tfstate", init["args"])
            self.assertIn("-backend-config=bucket=state-bucket", init["args"])
            self.assertTrue(init["has_r2"])
            self.assertEqual(init["data_dir"], str(self.state / "dev" / "r2-data"))
            self.assertEqual(plan["args"], ["plan", "-lock-timeout=30s"])

        self.assertEqual((self.state / "dev").stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.state / "dev" / "r2-data").stat().st_mode & 0o777, 0o700)

    def test_rejects_missing_relative_and_checkout_state(self):
        contents = self.env_file.read_text()
        state_setting = f"STATE_DIR='{self.state}'\n"
        for value in ("", "STATE_DIR=state\n", f"STATE_DIR='{self.root / 'local-state'}'\n"):
            with self.subTest(value=value):
                self.env_file.write_text(contents.replace(state_setting, value))
                result = self.run_deploy("dev", "plan")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("STATE_DIR", result.stderr)
                self.assertFalse(self.log.exists())

    def test_unconfigured_other_site_does_not_prevent_plan(self):
        self.env_file.write_text(
            self.env_file.read_text().replace("PROD_ZONE_ID=" + "c" * 32, "PROD_ZONE_ID=")
        )
        result = self.run_deploy("dev", "plan")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_uses_jwt_configuration_only_from_selected_site(self):
        with self.env_file.open("a") as file:
            for name in ("DEV", "PROD"):
                config = {"deployment": name.lower()}
                file.write(f"{name}_JWT_CONFIG='{json.dumps(config)}'\n")
        result = self.run_deploy("prod", "plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.calls()[-1]["site"]["TF_VAR_jwt_config"]), {"deployment": "prod"})

    def test_uses_federated_configuration_only_from_selected_site(self):
        with self.env_file.open("a") as file:
            for name in ("DEV", "PROD"):
                config = {"deployment": name.lower()}
                file.write(f"{name}_FEDERATED_AUTH_CONFIG='{json.dumps(config)}'\n")
        result = self.run_deploy("prod", "plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.calls()[-1]["site"]["TF_VAR_federated_auth_config"]), {"deployment": "prod"})

    def test_rejects_shared_worker_name_before_running_tools(self):
        self.env_file.write_text(
            self.env_file.read_text().replace("PROD_WORKER_NAME=tixology-prod", "PROD_WORKER_NAME=tixology-dev")
        )
        result = self.run_deploy("prod", "apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("distinct Worker names", result.stderr)
        self.assertFalse(self.log.exists())

    def test_rejects_shared_hostname_before_running_tools(self):
        self.env_file.write_text(
            self.env_file.read_text().replace("PROD_HOSTNAME=prod.example.net", "PROD_HOSTNAME=dev.example.com")
        )
        result = self.run_deploy("dev", "plan")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("distinct hostnames", result.stderr)
        self.assertFalse(self.log.exists())

    def test_invalid_selector_and_missing_input_fail_before_running_tools(self):
        result = self.run_deploy("unknown", "plan")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("UNKNOWN_HOSTNAME", result.stderr)
        self.env_file.write_text(self.env_file.read_text().replace("DEV_HOSTNAME=dev.example.com\n", ""))
        result = self.run_deploy("dev", "apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DEV_HOSTNAME", result.stderr)
        self.assertFalse(self.log.exists())

    def test_custom_site_and_other_assignments_are_literal(self):
        marker = self.root / "shell-executed"
        with self.env_file.open("a") as file:
            file.write(
                "STAGING_ZONE_ID=" + "d" * 32 + "\n"
                "STAGING_HOSTNAME=staging.example.com\n"
                "STAGING_WORKER_NAME=tixology-staging\n"
                f"STAGING_COLD_ROOT={self.operator}\n"
                f"UNRELATED='$(touch {marker})'\n"
            )
        result = self.run_deploy("staging", "plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[-1]["site"]["TF_VAR_cold_root"], self.operator)
        self.assertEqual(self.calls()[-1]["data_dir"], str(self.state / "staging" / "r2-data"))
        self.assertFalse(marker.exists())

    def test_malformed_executable_dotenv_lines_never_run(self):
        marker = self.root / "shell-executed"
        with self.env_file.open("a") as file:
            file.write(f"touch '{marker}'\n")
        result = self.run_deploy("dev", "plan")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(marker.exists())
        self.assertFalse(self.log.exists())

    def test_deploy_applies_the_reviewed_plan_after_confirmation(self):
        result = self.run_deploy("dev", "deploy", input="yes\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        _, _, plan, apply = self.calls()
        saved_plan = next(arg.removeprefix("-out=") for arg in plan["args"] if arg.startswith("-out="))
        self.assertEqual(apply["args"], ["apply", "-lock-timeout=30s", saved_plan])
        self.assertFalse(Path(saved_plan).exists())

    def test_declining_plan_skips_apply(self):
        result = self.run_deploy("dev", "deploy", input="no\n")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual([call["args"][0] for call in self.calls()[-2:]], ["init", "plan"])

    def test_setup_preserves_existing_terraform_cold_root(self):
        state = self.root / "remote-state"
        state.write_text(json.dumps({"outputs": {"cold_root": {"value": "previous-root"}}}))
        result = self.run_deploy("dev", "setup")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("existing Terraform cold root", result.stderr)
        self.assertNotIn("plan", [c["args"][0] for c in self.calls()])
        state.write_text(json.dumps({"outputs": {"cold_root": {"value": self.operator}}}))
        result = self.run_deploy("dev", "setup", input="yes\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_setup_requires_review_when_resources_exist_without_root(self):
        (self.root / "remote-state").write_text('{"outputs":{}, "resources":[{}]}')
        result = self.run_deploy("dev", "setup")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("could not verify the cold root", result.stderr)

    def test_empty_root_in_existing_remote_state_is_rejected(self):
        (self.root / "remote-state").write_text('{"outputs":{"cold_root":{"value":""}}, "resources":[{}]}')
        result = self.run_deploy("dev", "setup", input="yes\n")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_legacy_state_stops_even_plan(self):
        state = self.state / "dev" / "terraform.tfstate"
        state.parent.mkdir(parents=True)
        state.write_text('{"resources":[]}')
        result = self.run_deploy("dev", "plan")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("migrate-state", result.stderr)
        self.assertFalse(self.log.exists())

    def test_migration_only_archives_verified_identical_state(self):
        state = self.state / "dev" / "terraform.tfstate"
        state.parent.mkdir(parents=True)
        local = '{"version":4,"serial":4,"lineage":"old","resources":[],"outputs":{}}'
        state.write_text(local)
        remote = self.root / "remote-state"
        remote.write_text(local.replace("old", "other"))
        result = self.run_deploy("dev", "migrate-state")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(state.exists())
        self.assertIn("other", remote.read_text())
        remote.unlink()
        result = self.run_deploy("dev", "migrate-state")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("migrated to R2", state.read_text())
        self.assertEqual(self.run_deploy("dev", "plan").returncode, 0)
        self.assertEqual(remote.read_text(), local)
        self.assertEqual((state.parent / "terraform.tfstate.pre-r2").read_text(), local)

    def test_existing_unrelated_backup_blocks_upload(self):
        state = self.state / "dev" / "terraform.tfstate"
        state.parent.mkdir(parents=True)
        state.write_text('{"version":4,"lineage":"original","resources":[]}')
        state.with_suffix(".tfstate.pre-r2").mkdir()
        result = self.run_deploy("dev", "migrate-state")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "remote-state").exists())

    def test_resumes_identical_migration(self):
        state = self.state / "dev" / "terraform.tfstate"
        state.parent.mkdir(parents=True)
        local = '{"version":4,"lineage":"original","resources":[]}'
        state.write_text(local)
        (self.root / "remote-state").write_text(local)
        result = self.run_deploy("dev", "migrate-state")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_migration_of_unrelated_resources(self):
        state = self.state / "dev" / "terraform.tfstate"
        state.parent.mkdir(parents=True)
        resource = {"type": "cloudflare_worker", "name": "site",
                    "instances": [{"attributes": {"name": "different", "account_id": "a" * 32}}]}
        for resources in ([resource], [{"type": "unrelated", "name": "site"}]):
            state.write_text(json.dumps({"version": 4, "lineage": "original", "resources": resources}))
            result = self.run_deploy("dev", "migrate-state")
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((self.root / "remote-state").exists())

    def test_uses_private_locked_s3_backend(self):
        hcl = (self.script.parent / "main.tf").read_text()
        self.assertIn('backend "s3"', hcl)
        self.assertRegex(hcl, r"use_lockfile\s*= true")
        result = self.run_deploy("dev", "plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        init = self.calls()[-2]
        self.assertNotIn("-reconfigure", init["args"])
        self.assertNotIn("r2-secret", str(init["args"]))
        self.assertIn("a" * 32 + ".r2.cloudflarestorage.com", str(init["args"]))

    def test_apply_keeps_terraform_confirmation(self):
        result = self.run_deploy("prod", "apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[-1]["args"], ["apply", "-lock-timeout=30s"])


if __name__ == "__main__":
    unittest.main()
