# /// script
# requires-python = ">=3.11"
# dependencies = ["psutil==7.1.3"]
# ///
"""Exercise a private listener service after its original shell exits."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

import psutil


def config(root, agents):
    pending = root / "pending"
    with pending.open("x") as file:
        os.fchmod(file.fileno(), 0o600)
        json.dump({"agents": [{"id": name} for name in agents]}, file)
    pending.replace(root / "config.json")


def invoke(command, *args, reject=False):
    result = subprocess.run([*command, *args], capture_output=True, timeout=10)
    if reject:
        if result.returncode <= 0:
            raise AssertionError("expected a controlled refusal")
    else:
        result.check_returncode()
    return result.stdout


def status(command, agents, pid):
    data = json.loads(invoke(command, "status"))
    assert data["pid"] == pid
    rows = data["agents"]
    assert len(rows) == len(agents) and {a["id"] for a in rows} == set(agents)
    return {row["id"]: row["events"] for row in rows}


def running(proc):
    return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE


@contextmanager
def service(command, agents, root):
    start = time.monotonic()
    # Background job has its own terminal session. The shell exits before
    # any status or notification request is issued.
    with (root / "service.log").open("ab") as log:
        output = subprocess.check_output(
            ["/bin/sh", "-c", '"$@" run </dev/null >&2 & echo "$!"', "shell", *command],
            cwd=root, start_new_session=True, timeout=10, stderr=log,
            env={"HOME": str(root), "PATH": "/usr/bin:/bin"},
        )
    proc = psutil.Process(int(output))
    try:
        while time.monotonic() - start < 10:
            if not running(proc):
                raise AssertionError("daemon did not survive the launching shell")
            try:
                restored = status(command, agents, proc.pid)
            except subprocess.CalledProcessError:
                time.sleep(.02)
                continue
            assert Path(proc.exe()).samefile(command[0])
            assert not proc.children()
            yield proc, restored, (time.monotonic() - start) * 1000
            return
        raise AssertionError("no daemon ready after 10 seconds")
    finally:
        if running(proc):
            proc.kill()
            proc.wait(timeout=10)


def profile(binary, count, idle_seconds):
    agents = [f"a{i}" for i in range(count)]
    with tempfile.TemporaryDirectory(prefix="agentd-", dir="/tmp") as directory:
        root = Path(directory).resolve()
        config(root, agents)
        command = [str(binary), "--root", str(root)]
        with service(command, agents, root) as (proc, initial, startup):
            assert not any(initial.values())
            before = sum(proc.cpu_times()[:2])
            end = time.monotonic() + idle_seconds
            while time.monotonic() < end:
                assert not proc.children()
                time.sleep(min(.25, max(0, end - time.monotonic())))
            cpu_ms = (sum(proc.cpu_times()[:2]) - before) * 1000
            memory = proc.memory_info().rss
            descriptors = proc.num_fds()
            invoke(command, "notify", agents[-1])
            events = status(command, agents, proc.pid)
            assert events[agents[-1]] == 1 and sum(events.values()) == 1
            config(root, [agents[0], agents[0]])
            invoke(command, "reload", reject=True)
            assert status(command, agents, proc.pid) == events
            agents[0] = "replacement"
            config(root, agents)
            start = time.monotonic()
            invoke(command, "reload")
            status(command, agents, proc.pid)
            reload_ms = (time.monotonic() - start) * 1000
            assert not proc.children()
            config(root, [agents[0], agents[0]])
            invoke(command, "reload", reject=True)
            # The context exits with SIGKILL. Restart with the same state.
        with service(command, agents, root) as (proc, _, restore):
            invoke(command, "stop")
            proc.wait(timeout=10)
        print(json.dumps(dict(listeners=count, idle_seconds=idle_seconds, idle_cpu_ms=cpu_ms,
                              rss_bytes=memory, descriptors=descriptors, startup_ms=startup,
                              reload_ms=reload_ms, restore_ms=restore)), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 600:
        parser.error("idle measurement requires 1 to 600 seconds")
    for count in (1, 100, 500):
        profile(args.binary.resolve(strict=True), count, args.seconds)
