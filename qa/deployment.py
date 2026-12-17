"""Exercise the deployment authority against fresh and restarted native/workerd hosts."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import run


def public_key(scalar):
    signer = run.cargo_target(run.ROOT / "crates/identity/Cargo.toml") / "debug/tixology-sign"
    return subprocess.check_output(
        [signer, "pubkey"], text=True,
        env={**os.environ, "TIXOLOGY_SECRET_KEY": f"{scalar:064x}"},
    ).strip()


def exercise(host, profile):
    cli = run.cargo_target(run.ROOT / "crates/cli/Cargo.toml") / "debug/tixology"
    with tempfile.TemporaryDirectory(prefix="tixology-deployment-") as state:
        phases = [(11, "profile_deployment_grants")] if profile else [
            (11, "delegate_and_revoke"), (11, "deployment_secret_checkout_reaches_two_projects"),
            (11, "deployment_grandparent_revises_claim_across_projected_grants"), (11, "persistent_and_cold_revocation"),
            (12, "configuration_recovery"), (13, "replace_live_root"),
        ]
        for scalar, test in phases:
            with host(state, cold_root=public_key(scalar)) as origin:
                subprocess.run(
                    ["cargo", "test", "--locked", "--manifest-path", run.ROOT / "qa/Cargo.toml",
                     "--test", "deployment", "--", "--ignored", "--exact", test, "--nocapture"],
                    env={**os.environ, "TIXOLOGY_TEST_URL": origin,
                         "TIXOLOGY_TEST_CLI": str(cli)}, check=True,
                )
    if not profile:
        from provider_supervision import exercise as exercise_provider_supervision

        signer = run.cargo_target(run.ROOT / "crates/identity/Cargo.toml") / "debug/tixology-sign"
        with tempfile.TemporaryDirectory(prefix="tixology-deployment-provider-") as state:
            directory = Path(state)
            with host(directory / "host", cold_root=public_key(11)) as origin:
                exercise_provider_supervision(origin, signer, cli, directory, deployment_root=True)


if __name__ == "__main__":
    for crate in ("identity", "cli"):
        subprocess.run(["cargo", "build", "--locked", "--manifest-path",
                        run.ROOT / f"crates/{crate}/Cargo.toml"], check=True)
    hosts = {"native": run.native, "worker": run.suite_worker()}
    profile = "--profile" in sys.argv[1:]
    for name in [arg for arg in sys.argv[1:] if arg != "--profile"] or hosts:
        print(f"Checking deployment authority on {name}", flush=True)
        exercise(hosts[name], profile)
