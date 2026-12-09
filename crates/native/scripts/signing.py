"""Use the disposable fixture key to sign local test requests."""

import os
from pathlib import Path
import subprocess

SECRET = f"{1:064x}"
OPERATOR = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
IDENTITY = Path(__file__).resolve().parents[2] / "identity"


def build_signer():
    subprocess.run(
        ["cargo", "build", "--locked", "--release", "--bin", "tixology-sign"],
        cwd=IDENTITY,
        check=True,
    )
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    return IDENTITY / target / "release" / "tixology-sign"


def authorize(signer, origin, method, target, body, secret=SECRET):
    return subprocess.check_output(
        [signer, "sign", method, origin + target],
        input=body or b"",
        env={**os.environ, "TIXOLOGY_SECRET_KEY": secret},
    ).decode().strip()
