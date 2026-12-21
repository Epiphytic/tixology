"""Run the isolated external-condition fixture against SQLite and local workerd."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from run import ROOT, native, suite_worker


def invoke(environment, source, destination, recovery, test):
    subprocess.run([
        "cargo", "test", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml",
        "--test", "human_gates", "--", test, "--exact", "--nocapture",
    ], env={**environment, "TIXOLOGY_TEST_URL": destination,
            "TIXOLOGY_TEST_SECOND_URL": source or "", "TIXOLOGY_GATE_RECOVERY": str(recovery)}, check=True)


def main():
    environment = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
    with TemporaryDirectory(prefix="human-gates-") as temporary:
        root = Path(temporary)
        environment.update(
            XDG_CONFIG_HOME=temporary, XDG_STATE_HOME=temporary,
            CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
            WRANGLER_LOG_PATH=str(root / "wrangler.log"),
            npm_config_offline="true",
        )
        with patch.dict(os.environ, environment, clear=True):
            for label, host in (("SQLite", native), ("workerd", suite_worker())):
                with TemporaryDirectory(dir=root) as source_state, TemporaryDirectory(dir=root) as destination_state:
                    recovery = root / f"{label}-recovery.json"
                    with host(source_state) as source, host(destination_state) as destination:
                        invoke(environment, source, destination, recovery,
                               "disconnected_human_gate_releases_once_and_retains_withdrawal_and_audit")
                    with host(destination_state) as destination:
                        invoke(environment, None, destination, recovery,
                               "recovers_historical_receipt_after_destination_restart")
                        print(f"{label}: isolated human condition checks passed", flush=True)


if __name__ == "__main__":
    main()
