"""Run two signed supervisor streams against one disposable Tix host."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic, sleep, time
from urllib.parse import urlsplit

from managed_commands import build_binary, build_signer, native, signed, suite_worker
from managed_stream import OPERATOR
from workflow_rework_profile import PHASE_REVIEWER, BUILDER, ONTOLOGY, TECHNICAL


def cpu_ms(value):
    days, _, clock = value.rpartition("-")
    seconds = int(days or 0) * 86400
    clock_seconds = 0
    for number in clock.split(":"):
        clock_seconds = clock_seconds * 60 + float(number)
    return round((seconds + clock_seconds) * 1000)


def sample(pid):
    if sys.platform == "linux":
        proc = Path("/proc") / str(pid)
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        ticks = int(fields[11]) + int(fields[12])
        return int(fields[21]) * os.sysconf("SC_PAGE_SIZE"), ticks * 1000 / os.sysconf("SC_CLK_TCK")
    rss, elapsed = subprocess.check_output(
        ["ps", "-p", str(pid), "-o", "rss=,time="], text=True, timeout=5).split()
    return int(rss) * 1024, cpu_ms(elapsed)


def verify(samples, limit):
    assert samples and all(0 <= value <= limit for value in samples), (samples, limit)
    return {"samples": len(samples), "median_ms": round(median(samples), 3),
            "max_ms": round(max(samples), 3), "limit_ms": limit}


@dataclass
class Usage:
    provider_usage: list = field(default_factory=list)

    @property
    def calls(self):
        return len(self.provider_usage)

    completed: list = field(default_factory=list)

    def dispatch(self, action, body):
        if action != "build":
            self.provider_usage.append((0, 0))  # blocked before contacting any provider
            raise PermissionError("no provider access in deterministic fixture")
        if body == b"offline":
            raise ConnectionError("simulated dependency unavailable")
        receipt = sha256(body).hexdigest()
        self.completed.append(receipt)
        return receipt

    def verify(self, count):
        assert count and self.calls == 0 and len(set(self.completed)) == len(self.completed) == count
        tokens = sum(prompt + output for prompt, output in self.provider_usage)
        return {"verified_tasks": count, "model_calls": self.calls, "tokens_per_verified_task": tokens / count}


def idle(root, daemon):
    data = root / "listeners"
    data.mkdir(mode=0o700)
    with (data / "config.json").open("x") as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump({"agents": [{"id": f"agent-{i}"} for i in range(100)]}, out)
    args = [daemon, "--root", data]
    env = {"HOME": str(root), "PATH": "/usr/bin:/bin"}
    startup = []
    readings = []
    for _ in range(2):
        start = monotonic()
        with subprocess.Popen([*args, "run"], cwd=root, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL) as proc:
            try:
                while proc.poll() is None and monotonic() - start < 10:
                    result = subprocess.run([*args, "status"], capture_output=True,
                                            cwd=root, env=env, timeout=3)
                    if result.returncode == 0:
                        state = json.loads(result.stdout)
                        if state["pid"] == proc.pid and len(state["agents"]) == 100:
                            break
                    sleep(.05)
                else:
                    raise AssertionError("daemon unavailable after start")
                startup.append(1000 * (monotonic() - start))
                _, before = sample(proc.pid)
                sleep(2)
                rss, after = sample(proc.pid)
                assert 0 < rss <= 256 * 1024**2 and 0 <= after-before <= 1000
                readings.append({"rss_bytes": rss, "cpu_ms": after-before})
            finally:
                proc.kill()
                proc.wait(timeout=5)
    return {"listeners": 100, "idle_seconds_each": 2, "idle": readings,
            "startup_ms": startup[0], "restart_ms": startup[1], "ready": verify(startup, 10000)}


class Scope:
    def __init__(self, origin, signer, name, issuer, worker):
        self.api = partial(signed, origin, signer)
        self.actor, public = issuer
        self.worker, target = worker
        project = f"/projects/site-{name}"
        task = f"build-{name}"
        self.api("POST", project + "/bootstrap", {"recipient": OPERATOR}, expect=201)
        self.api("POST", project + "/nodes",
                 dict(id=task, path=f"/task/{task}/", title=task), expect=201)
        for role, key, actions in (("issuer", public, ["read"]), ("worker", target, ["read", "claim"])):
            self.api("POST", project + "/grants", dict(
                id=role, parent_id="root-task", branch=f"/task/{task}/", recipient=key,
                actions=actions, delegable=False), expect=201)
        base = f"{project}/tasks/{task}"
        lease = self.api("POST", base + "/claim", {"lease_seconds": 600}, actor=self.worker)
        self.path = base + "/managed-commands"
        self.pin = dict(grant="build", generation=lease["generation"], audience=f"host-{name}",
                        command="build", issuer=public, target=target)
        self.deadline = int(time()*1000)+180000
        self.api("POST", self.path + "/grants", dict(self.pin, expires_at=self.deadline+60000), expect=201)
        self.api("POST", base + "/managed-events", {"record": {}}, actor=1,
                 expect=(400, 422))
        self.usage = Usage()
        self.latencies = []

    def submit(self, gate):
        gate.wait(timeout=10)
        for index in range(9):
            body = "offline" if index == 8 else f"{self.pin['audience']}-{index}"
            command = dict(self.pin, operation=f"job-{index}", expires_at=self.deadline,
                           payload=body, digest=sha256(body.encode()).hexdigest())
            if index == 0:
                # With a fresh ID, vary only the deadline. The same grant,
                # lease, payload and ID must then work with a valid deadline.
                refused = self.api("POST", self.path, dict(command, expires_at=1),
                                   actor=self.actor, expect=409)
                assert "expiry" in refused["error"]
            start = monotonic()
            self.api("POST", self.path, command, actor=self.actor, expect=201)
            self.latencies.append((monotonic() - start)*1000)
            if index == 0:
                self.api("POST", self.path, command, actor=self.actor, expect=409)

    def resume(self, origin, signer, other):
        api = partial(signed, origin, signer)
        start = monotonic()
        pending = api("GET", self.path, actor=self.worker)["items"]
        reconnect = (monotonic()-start)*1000
        assert {r["operation"] for r in pending} == {f"job-{i}" for i in range(9)}
        assert len(pending) == 9
        for row in pending:
            assert all(row[key] == value for key, value in self.pin.items())
            path = self.path + "/" + row["operation"]
            proof = dict(grant=row["grant"], generation=row["generation"], digest=row["digest"])
            api("POST", path + "/accept", dict(proof, version=1), actor=other.worker, expect=(403, 404))
            for version, action in enumerate(("accept", "run"), 1):
                receipt = api("POST", path + "/" + action, dict(proof, version=version), actor=self.worker)
                assert receipt["version"] == version+1
            try:
                result = self.usage.dispatch(row["command"], row["payload"].encode())
                assert result == row["digest"]
                succeeded = True
            except ConnectionError:
                result, succeeded = "provider-unavailable", False
            terminal = api("POST", path + "/finish", dict(proof, version=3, success=succeeded,
                                                              result=result), actor=self.worker)
            assert terminal["version"] == 4 and terminal["state"] == ("succeeded" if succeeded else "failed")
            assert terminal["result"] == result
            assert terminal == api("GET", path, actor=self.actor)
            api("GET", path, actor=other.actor, expect=(403, 404))
        assert not api("GET", self.path, actor=self.worker)["items"]
        return {"submission": verify(self.latencies, 10000), "reconnect": verify([reconnect], 10000),
                **self.usage.verify(8)}


def exercise(engine, root, host, signer, daemon):
    report = dict(engine=engine, daemon=idle(root, daemon))
    with host(root/"server", crash_on_exit=True) as origin:
        assert urlsplit(origin).hostname in ("localhost", "127.0.0.1", "::1")
        a = Scope(origin, signer, "a", (2, PHASE_REVIEWER), (4, ONTOLOGY))
        b = Scope(origin, signer, "b", (3, BUILDER), (5, TECHNICAL))
        gate = Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            for job in [pool.submit(scope.submit, gate) for scope in (a, b)]:
                job.result(timeout=120)
    started = monotonic()
    with host(root/"server") as origin:
        assert urlsplit(origin).hostname in ("localhost", "127.0.0.1", "::1")
        report["server_restart"] = verify([(monotonic()-started)*1000], 60000)
        report["scopes"] = [a.resume(origin, signer, b), b.resume(origin, signer, a)]
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=("sqlite", "workerd"))
    args = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled")
    for key in list(os.environ):
        if key.startswith(("TIXOLOGY_", "OPENAI_", "ANTHROPIC_", "CODEX_", "GEMINI_",
                           "AZURE_OPENAI_", "AWS_", "CLOUDFLARE_API_")):
            del os.environ[key]
    daemon = build_binary("agentd", "tix-agentd")
    signer = build_signer()
    host = native if args.engine == "sqlite" else suite_worker()
    with TemporaryDirectory(prefix="ms6-", dir="/tmp") as folder:
        root = Path(folder).resolve()
        os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(root / "registry")
        exercise(args.engine, root, host, signer, daemon)
