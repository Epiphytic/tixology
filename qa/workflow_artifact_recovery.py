"""Exercise signed artifact and review handoffs across killed local host processes."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from run import ROOT, native, worker


def exercise(host, size, native_binary=None):
    with tempfile.TemporaryDirectory(prefix="tixology-artifact-recovery-") as directory:
        storage = Path(directory) / "storage"
        storage.mkdir()
        options = {"executable": native_binary} if host is native else {}
        for phase in ("enroll", "submit", "retrieve", "ontology", "technical", "review-replay"):
            with host(storage, crash_on_exit=phase != "review-replay", workflow_role_preview=True, **options) as origin:
                print(f"{host.__name__} {phase}", flush=True)
                subprocess.run(
                    [
                        "cargo", "test", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml",
                        "--features", "workflow-role-preview", "--test", "workflow_runtime",
                        "builder_artifact_recovers_across_host_restart",
                        "--", "--ignored", "--exact", "--nocapture",
                    ],
                    env={
                        **os.environ,
                        "TIXOLOGY_TEST_URL": origin,
                        "TIXOLOGY_RECOVERY_PHASE": phase,
                        "TIXOLOGY_RECOVERY_SIZE": str(size),
                        "TIXOLOGY_RECOVERY_PROJECT": "artifact-recovery",
                        "TIXOLOGY_RECOVERY_STATE": directory,
                    },
                    check=True,
                )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="both", choices=("native", "worker", "both"))
    parser.add_argument("--native-binary", type=Path, help="prebuilt preview native executable")
    parser.add_argument("--patch-bytes", type=int)
    args = parser.parse_args()
    minimum = (ROOT / "qa/fixtures/workflow-builder.patch").stat().st_size
    size = args.patch_bytes if args.patch_bytes is not None else minimum
    if not minimum <= size <= 32 * 1024:
        parser.error(f"--patch-bytes must be between {minimum} and 32768")
    for host in (native, worker):
        if args.host in (host.__name__, "both"):
            exercise(host, size, args.native_binary)
