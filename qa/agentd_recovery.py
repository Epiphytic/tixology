# /// script
# requires-python = ">=3.11"
# dependencies = ["psutil==7.1.3"]
# ///
"""Exercise recovery without hooks, a server, or a system service manager."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from agentd_profile import config, invoke, service


def exercise(directory, replacement):
    with TemporaryDirectory(prefix="agent-bin-", dir=Path.home()) as private, \
            TemporaryDirectory(prefix="agent-root-", dir="/tmp") as temp:
        root = Path(temp).resolve()
        binary = Path(private) / "tix-agentd"
        recovery = Path(private) / "tix-agent-recover"
        for executable in (binary, recovery):
            shutil.copyfile(directory / executable.name, executable)
            executable.chmod(0o700)
        command = [binary, "--root", root]
        config(root, ["builder"])
        original = binary.read_bytes()
        assert invoke([binary], "--recovery-format").strip() == b"2"

        def recover(*args, reject=False):
            result = subprocess.run(
                [recovery, "--root", root, *args], capture_output=True, timeout=12,
                env={"HOME": private, "PATH": "/usr/bin:/bin",
                     "TIXOLOGY_ORIGIN": "http://127.0.0.1:1", "CODEX_HOME": str(root / "absent")},
            )
            if reject:
                assert result.returncode > 0, args
            elif result.returncode:
                raise AssertionError((args, result.stderr))
            return result.stdout

        recover("doctor")
        with service(command, ["builder"], root):
            invoke(command, "notify", "builder")
            recover("pause")
            assert json.loads(invoke(command, "status"))["paused"]
            invoke(command, "notify", "builder", reject=True)
            desired = (root / "desired.json").read_bytes()
            recover("inspect")
            recover("reconcile", reject=True)
        recover("reconcile")
        recover("doctor")
        recover("resume")
        with service(command, ["builder"], root):
            invoke(command, "notify", "builder")
            recover("pause")
        candidate = Path(private) / "candidate"
        candidate.write_bytes(replacement.read_bytes())
        candidate.chmod(0o700)
        digest = sha256(candidate.read_bytes()).hexdigest()
        assert digest != sha256(original).hexdigest()
        recover("upgrade", "--candidate", candidate, "--sha256", "0" * 64, reject=True)
        assert binary.read_bytes() == original
        recover("upgrade", "--candidate", candidate, "--sha256", digest)
        assert sha256(binary.read_bytes()).hexdigest() == digest
        recover("inspect")
        recover("rollback")
        assert binary.read_bytes() == original
        assert (root / "desired.json").read_bytes() == desired
        print("Offline pause, restart, digest refusal, rollback and state preservation passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("replacement", type=Path)
    args = parser.parse_args()
    exercise(args.directory.resolve(strict=True), args.replacement.resolve(strict=True))
