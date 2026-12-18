# /// script
# requires-python = ">=3.11"
# dependencies = ["psutil==7.1.3"]
# ///
"""Verify signed lifecycle reports and measure a private daemon with disposable keys."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from agentd_profile import config, service


def call(command, *args, payload=None, reject=False):
    result = subprocess.run([*command, *args], input=payload, capture_output=True, timeout=10)
    if reject:
        assert result.returncode > 0, result.stdout
        return
    if result.returncode:
        raise AssertionError((args, result.stderr))
    return json.loads(result.stdout)


def profile(binary, fixture, count):
    agents = [f"a{i}" for i in range(count)]
    with tempfile.TemporaryDirectory(prefix="life-", dir="/tmp") as directory:
        root = Path(directory).resolve()
        config(root, agents)
        command = [binary, "--root", root]
        policy = call([fixture], "policy")
        with (root / "lifecycle-policy.json").open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(policy, stream)
        call(command, "lifecycle-init")
        with service(command, agents, root) as (proc, _, startup):
            status = call(command, "lifecycle-status", agents[0])
            assert status["agent"] is None

            epoch = status["epoch"]

            def signed(kind, agent, sequence, **values):
                now = time.time_ns() // 1_000_000
                data = dict(project="project", host="host", agent=agent, epoch=epoch,
                            generation=1, sequence=sequence, issued_at=now,
                            expires_at=now + policy["ttl_ms"], **values)
                return json.dumps(call([fixture], kind, payload=json.dumps(data).encode())).encode()

            lease = dict(id="lease-a", generation=42, expires_at=int(time.time() * 1000) + 300000)
            assignment = dict(task="task-a", runtime="sol", lease=lease)
            for i, name in enumerate(agents, 1):
                action = {"register": dict(desired_revision=1, assignment=assignment if i == 1 else None)}
                call(command, "lifecycle-control", payload=signed("control", name, i, action=action))
            ledger = root / "lifecycle-ledger.json"
            snapshot = ledger.read_bytes(), ledger.stat().st_mtime_ns
            before = sum(proc.cpu_times()[:2])
            start = time.monotonic()
            for name in reversed(agents):
                payload = signed("report", name, 1, progress=7, state="working" if name == agents[0]
                                 else "waiting", runtime_versions={"sol": "1.2.3"}, acked_revision=1)
                current = call(command, "lifecycle-report", payload=payload)
                assert current["agent"]["liveness"] == "fresh"
            elapsed = time.monotonic() - start
            cpu_ms = (sum(proc.cpu_times()[:2]) - before) * 1000
            call(command, "lifecycle-report", payload=payload, reject=True)
            idle_start = sum(proc.cpu_times()[:2])
            time.sleep(policy["ttl_ms"] / 1000 + .1)
            idle_cpu = (sum(proc.cpu_times()[:2]) - idle_start) * 1000
            agent = call(command, "lifecycle-status", agents[0])["agent"]
            assert agent["liveness"] == "uncertain" and agent["lease_live"]
            assert agent["assignment"] == assignment and agent["generation"] == 1
            assert snapshot == (ledger.read_bytes(), ledger.stat().st_mtime_ns)
            assert not proc.children()
            rss = proc.memory_info().rss
        with service(command, agents, root) as (_, _, restart):
            restored = call(command, "lifecycle-status", agents[0])
            assert restored["epoch"] > epoch
            assert restored["agent"]["assignment"] == assignment
            assert restored["agent"]["observed"] is None
            stale = signed("report", agents[0], 2, progress=8, state="working",
                           runtime_versions={"sol": "1.2.3"}, acked_revision=1)
            call(command, "lifecycle-report", payload=stale, reject=True)
        print(json.dumps(dict(agents=count, startup_ms=startup, restart_ms=restart,
                              report_seconds=elapsed, report_cpu_ms=cpu_ms,
                              idle_cpu_ms=idle_cpu, rss_bytes=rss)), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    for count in (1, 100, 500):
        profile(args.binary.resolve(strict=True), args.fixture.resolve(strict=True), count)
