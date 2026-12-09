"""Verify the listener patch on a private copy of the reviewed baseline."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
PATCH = REPO / "deploy/native-pool/review-artifact.patch"
HELPER = REPO / "integrations/native-pool/review_artifact.py"
BASELINE = {
    "implementation.py": "b3c0bb2f7fcad446ca8cb45b4dc4ca6b0d9e18c160e308727910e116820863a9",
    "native_claim_review.py": "3d47164382032f895fd5b1aca4ed4de5e214511c575c33688e4d257d75bc791b",
    "phased_evidence.py": "f1876da3210d1a60b9da27d9917f433eb89391ecf66d2f7e3111e0759623b08c",
    "project_routing.py": "5b31ecfaf56af26215b269a84c22e970ad21e407fed07d705d42f80afa67e0a9",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="directory of the baseline Python sources")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="native-pool-review-preflight-") as tmp:
        stage = Path(tmp)
        original = stage / "original"
        original.mkdir()
        for name, expected in BASELINE.items():
            source = (options.baseline / name).read_bytes()
            if sha256(source).hexdigest() != expected:
                parser.exit(1, f"Baseline digest differs for {name}\n")
            (stage / name).write_bytes(source)
            (original / name).write_bytes(source)
        shutil.copyfile(HELPER, stage / HELPER.name)
        subprocess.run(["git", "apply", "--check", str(PATCH)], cwd=stage, check=True)
        subprocess.run(["git", "apply", str(PATCH)], cwd=stage, check=True)
        listener = stage / "implementation.py"
        for source in stage.glob("*.py"):
            compile(source.read_bytes(), str(source), "exec")
        env = {
            **os.environ,
            "NATIVE_POOL_IMPLEMENTATION": str(listener),
            "NATIVE_POOL_ORIGINAL_IMPLEMENTATION": str(original / listener.name),
        }
        subprocess.run([sys.executable, str(REPO / "qa/test_native_pool_review_artifact.py"), "-v"],
                       cwd=stage, env=env, check=True)
        for source in (listener, stage / HELPER.name):
            print(sha256(source.read_bytes()).hexdigest(), source.name)


if __name__ == "__main__":
    main()
