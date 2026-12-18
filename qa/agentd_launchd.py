"""Run the rendered LaunchAgent under a unique, temporary GUI job label."""

import argparse
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import uuid


def launchctl(*args, check=True):
    return subprocess.run(["/bin/launchctl", *args], capture_output=True,
                          check=check, timeout=20)


def exercise(directory, daemon, fixture):
    root = directory / "state"
    root.mkdir(mode=0o700)
    binary = directory / "tix-agentd"
    shutil.copyfile(daemon, binary)
    binary.chmod(0o700)
    command = [binary, "--root", root]
    (root / "config.json").write_text('{"agents":[{"id":"builder"}]}')
    (root / "lifecycle-policy.json").write_bytes(subprocess.check_output([fixture, "policy"]))
    for path in root.iterdir():
        path.chmod(0o600)

    def invoke(*args, payload=None):
        return json.loads(subprocess.check_output([*command, *args], input=payload,
                                                  stderr=subprocess.PIPE, timeout=5))

    def ready(previous=None):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                row = invoke("status")
                if row["pid"] != previous:
                    return row
            except subprocess.CalledProcessError:
                pass
            time.sleep(.05)
        raise AssertionError("temporary LaunchAgent did not become ready")

    invoke("lifecycle-init")
    job = plistlib.loads(subprocess.check_output([*command, "render", "--manager", "launchd"]))
    assert job["ProgramArguments"] == [*map(str, command), "run", "--managed-launchd"]
    label = "org.epiphytic.tix-agentd.qa." + uuid.uuid4().hex
    job["Label"] = label
    definition = directory / (label + ".plist")
    definition.write_bytes(plistlib.dumps(job))
    definition.chmod(0o600)
    domain = f"gui/{os.getuid()}"
    target = f"{domain}/{label}"
    launchctl("print", domain)
    assert launchctl("print", target, check=False).returncode != 0
    try:
        launchctl("bootstrap", domain, definition)
        initial = ready()
        epoch = invoke("lifecycle-status", "builder")["epoch"]
        for seq, action in enumerate([{"register": {"desired_revision": 1, "assignment": None}},
                                      "drain"], 1):
            now = time.time_ns() // 1000000
            record = dict(project="project", host="host", agent="builder", generation=1,
                          epoch=epoch, sequence=seq, issued_at=now, expires_at=now + 5000, action=action)
            body = subprocess.check_output([fixture, "control"], input=json.dumps(record).encode())
            invoke("lifecycle-control", payload=body)
        start = time.monotonic()
        launchctl("kill", "SIGKILL", target)
        restored = ready(initial["pid"])
        elapsed = time.monotonic() - start
        current = invoke("lifecycle-status", "builder")
        assert current["epoch"] == epoch + 1 and current["control_sequence"] == 2
        assert current["agent"]["desired"] == "draining" and current["agent"]["generation"] == 1
        assert restored["agents"] == initial["agents"]
        print(json.dumps(dict(previous=initial["pid"], restored=restored["pid"],
                              reconnect_seconds=elapsed, epoch=current["epoch"])))
    finally:
        if launchctl("print", target, check=False).returncode == 0:
            launchctl("bootout", target)
        assert launchctl("print", target, check=False).returncode != 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires a macOS GUI login")
    with TemporaryDirectory(dir=Path.home(), prefix="tix-launch-") as tmp:
        exercise(Path(tmp).resolve(), args.daemon.resolve(strict=True), args.fixture.resolve(strict=True))
