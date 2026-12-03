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
        self.root = Path(self.temp.name).resolve()
        self.script = self.root / "deploy/cloudflare/deploy.sh"
        self.script.parent.mkdir(parents=True)
        if (source := ROOT / "deploy/cloudflare/deploy.sh").exists():
            shutil.copy2(source, self.script)
        (self.root / "crates/worker").mkdir(parents=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls"
        self.operator = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        self.env_file = self.root / ".env"
        self.env_file.write_text(
            "CLOUDFLARE_API_TOKEN=fake-token\n"
            f"CLOUDFLARE_ACCOUNT_ID={'a' * 32}\n"
            f"DEV_ZONE_ID={'b' * 32}\n"
            f"PROD_ZONE_ID={'c' * 32}\n"
            "DEV_HOSTNAME=dev.example.com\n"
            "PROD_HOSTNAME=prod.example.net\n"
            "DEV_WORKER_NAME=tixology-dev\n"
            "PROD_WORKER_NAME=tixology-prod\n"
            f"DEV_OPERATOR_PUBLIC_KEY={self.operator}\n"
            f"PROD_OPERATOR_PUBLIC_KEY={self.operator}\n"
        )
        recorder = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
with open(os.environ["CALL_LOG"], "a") as log:
    json.dump({
        "command": Path(sys.argv[0]).name,
        "args": sys.argv[1:],
        "cwd": os.getcwd(),
        "site": {k: v for k, v in os.environ.items() if k.startswith("TF_VAR_")},
        "data_dir": os.environ.get("TF_DATA_DIR"),
    }, log)
    log.write("\\n")
"""
        for name in ("terraform", "worker-build"):
            command = self.bin / name
            command.write_text(recorder)
            command.chmod(0o755)

    def run_deploy(self, *args):
        self.assertTrue(self.script.exists(), "Cloudflare deploy entry point is missing")
        env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "CALL_LOG": str(self.log),
        }
        return subprocess.run(["bash", str(self.script), *args], env=env, text=True, capture_output=True)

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
            self.assertEqual(build["command"], "worker-build")
            self.assertEqual(build["args"][:2], ["--release", "--out-dir"])
            self.assertEqual(build["args"][3:], ["--locked"])
            artifact = self.root / "crates/worker" / build["args"][2]
            self.assertEqual(artifact.parent, self.root / "crates/worker/build")
            self.assertFalse(artifact.exists(), "temporary upload bundle should be cleaned up")
            self.assertEqual(build["cwd"], str(self.root / "crates/worker"))
            self.assertEqual(init["args"][0], "init")
            self.assertIn(
                f"-backend-config=path={self.script.parent / 'state' / env / 'terraform.tfstate'}",
                init["args"],
            )
            self.assertEqual(init["data_dir"], str(self.script.parent / "state" / env / "data"))
            self.assertEqual(plan["args"][0], "plan")
            self.assertEqual(
                plan["site"],
                {
                    "TF_VAR_account_id": "a" * 32,
                    "TF_VAR_zone_id": zone * 32,
                    "TF_VAR_hostname": host,
                    "TF_VAR_worker_name": f"tixology-{env}",
                    "TF_VAR_operator_public_key": self.operator,
                    "TF_VAR_jwt_config": "",
                    "TF_VAR_bundle_directory": str(artifact),

                },
            )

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
        self.assertIn("dev|prod", result.stderr)
        self.env_file.write_text(self.env_file.read_text().replace("DEV_HOSTNAME=dev.example.com\n", ""))
        result = self.run_deploy("dev", "apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DEV_HOSTNAME", result.stderr)
        self.assertFalse(self.log.exists())

    def test_apply_keeps_terraform_confirmation(self):
        result = self.run_deploy("prod", "apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[-1]["args"], ["apply"])


if __name__ == "__main__":
    unittest.main()
