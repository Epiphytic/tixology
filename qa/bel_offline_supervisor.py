"""Run the upstream supervisor with local registration and runner transport fixtures."""

import argparse
import json
import os
import platform
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from unittest.mock import patch

ROOT = Path("/var/lib/tix-bel-offline")
STATE = ROOT / "state"
RUNTIME = ROOT / "runtime"
WORK = ROOT / "workload"
UNIT = "bel-ci-supervisor.service"
DROP_IN = Path("/etc/systemd/system") / f"{UNIT}.d/10-offline-fixture.conf"
SCOPE = {"name": "BelOffline", "kind": "organization", "installation_id": 1}


def read(path):
    return json.loads(path.read_text()) if path.exists() else {}


class OfflineRegistration:
    effective_poll_seconds = 0
    next_allowed_request = 0

    def __init__(self, gates=WORK):
        self.gates = gates

    def scopes(self, accounts):
        return [SCOPE.copy()] if (self.gates / "offer").exists() else []

    def registration_token(self, scope):
        if scope != SCOPE:
            raise ValueError("Unexpected fixture scope")
        return "offline-registration"

    def list_runners(self, scope):
        if scope != SCOPE:
            raise ValueError("Unexpected fixture scope")
        return [
            {"id": 1, "name": row["worker"], "status": "online", "busy": not (gate / "cleanup.complete").exists()}
            for gate in sorted(self.gates.iterdir())
            if gate.is_dir() and (row := read(gate / "registration.json"))
        ]

    def delete_owned(self, scope, runner_id, name, ledger, idle_only=False):
        expected = {"name": name, "scope": scope, "installation": "bel-ci"}
        if runner_id != 1 or ledger["runners"].get("1") != expected:
            return False
        for gate in self.gates.iterdir():
            if not gate.is_dir() or read(gate / "registration.json").get("worker") != name:
                continue
            if idle_only and not (gate / "cleanup.complete").exists():
                return False
            (gate / "registration.json").unlink()
            return True
        return False


def process_birth(pid):
    if platform.system() != "Linux":
        return None
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    except FileNotFoundError:
        return None
    return fields[19] if fields[0] != "Z" else None


class LocalTransport:
    def __init__(self, config, broker):
        self.broker = broker
        self.runtime = config["runtime_dir"]
        self.path = Path(config["state_dir"]) / "offline-transport.json"
        self.workers = read(self.path)
        self.processes = {}

    def _save(self):
        from admission import atomic_json
        atomic_json(self.path, self.workers)

    def start(self, scope, bootstrap):
        from admission import atomic_json

        offer = WORK / "offer"
        gate_name = offer.read_text().strip()
        if not gate_name.isascii() or not gate_name.isalnum():
            raise ValueError("Use an alphanumeric workload name")
        gate = WORK / gate_name
        gate.mkdir(mode=0o700)
        offer.unlink()
        name = bootstrap["worker"]
        atomic_json(gate / "registration.json", {"worker": name})
        process = subprocess.Popen(
            [sys.executable, __file__, "workload", str(gate), "--runtime", self.runtime],
            stdin=subprocess.PIPE,
            start_new_session=True,
        )
        self.workers[name] = {
            "pid": process.pid,
            "birth": process_birth(process.pid),
            "gate": str(gate),
            "cleaned": False,
        }
        self._save()
        self.processes[name] = process
        process.stdin.write(json.dumps(bootstrap).encode())
        process.stdin.close()
        return name

    def status(self, name):
        record = self.workers[name]
        process = self.processes.get(name)
        if process is None:
            alive = bool(record["birth"] and process_birth(record["pid"]) == record["birth"])
        else:
            alive = process.poll() is None
        return {"alive": alive, "cleaned": record["cleaned"]}

    def update_exit_confirmed(self, name):
        return not self.status(name)["alive"]

    def terminate(self, name):
        record = self.workers[name]
        if self.status(name)["alive"]:
            process = self.processes.get(name)
            if process is None:
                raise ValueError("Fixture will not stop a process from another invocation")
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
        gate = Path(record["gate"])
        if not (gate / "cleanup.complete").exists():
            (gate / "interrupted").touch()
            registration = gate / "registration.json"
            registration.unlink(missing_ok=True)
        record["cleaned"] = True
        self._save()
        self.broker.worker_gone(name, True)

    def forget(self, name):
        if not self.workers[name]["cleaned"]:
            return False
        self.workers.pop(name)
        self.processes.pop(name, None)
        self._save()
        return True


class OfflineRemote:
    def __init__(self, config, broker):
        self.transport = LocalTransport(config, broker)

    def tick(self):
        pass

    def close(self):
        pass


def hold(gate, phase, bootstrap):
    from worker import request

    (gate / f"{phase}.entered").touch(exist_ok=False)
    deadline = time.monotonic() + 300
    while not (gate / f"{phase}.release").exists():
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{phase} gate timed out")
        request(bootstrap, "heartbeat")
        time.sleep(0.2)
    (gate / f"{phase}.complete").touch(exist_ok=False)


def workload(gate, bootstrap, runtime):
    from worker import request

    pid = os.getpid()
    birth = process_birth(pid) or "local-test-process"
    request(bootstrap, "agent", {"agent": {"pid": pid, "birth": birth}})
    request(bootstrap, "bootstrap")
    request(bootstrap, "heartbeat", {"ready": True})
    result = subprocess.run(
        [sys.executable, __file__, "runner", str(gate), "--runtime", str(runtime)],
        input=json.dumps(bootstrap), text=True, check=False,
    )
    (gate / "runner.exit").write_text(f"{result.returncode}\n")
    proof = {"cleanup_complete": True}
    if result.returncode == 0:
        proof["runner_exited"] = True
    request(bootstrap, "heartbeat", proof)
    (gate / "cleanup.complete").touch(exist_ok=False)


def runner(gate, bootstrap):
    from worker import request

    result = request(bootstrap, "start", {"job": gate.name})
    if not result["acquired"]:
        raise ValueError("Fixture job did not acquire admission")
    hold(gate, "active", bootstrap)
    request(bootstrap, "completed")
    hold(gate, "post", bootstrap)


def offline_config(enable_restart):
    identity = ROOT / "offline-key"
    return {
        "mode": "standalone",
        "architecture": "x64",
        "installation": "bel-ci",
        "worker_user": "beloffline",
        "worker_home": str(ROOT / "unused-home"),
        "state_dir": str(STATE),
        "runtime_dir": str(RUNTIME),
        "app_id": 1,
        "app_key_file": str(identity),
        "accounts": [{"login": "BelOffline", "kind": "organization"}],
        "poll_seconds": 1,
        "discovery_seconds": 1,
        "max_ready_listeners": 1,
        "remote_worker": {
            "name": "offline",
            "platform": "linux",
            "ssh_host": "127.0.0.1",
            "ssh_user": "beloffline",
            "ssh_identity_file": str(identity),
            "known_hosts_file": str(identity),
            "ssh_host_key_alias": "unused-offline-endpoint",
            "python": "/usr/bin/python3",
            "guest_worker_config": str(ROOT / "unused.json"),
        },
        **({"package_update_restart": True} if enable_restart else {}),
    }


def install_offline(upstream, enable_restart):
    from bel_package_restart import run, verify_fixture_unit, verify_guest

    verify_guest()
    status = run("systemctl", "show", "-p", "LoadState", "--value", UNIT).strip()
    if status != "not-found":
        verify_fixture_unit()
    sys.path.insert(0, str(upstream.resolve() / "scripts/runners"))
    import github_api
    import install

    ROOT.mkdir(mode=0o700, exist_ok=True)
    WORK.mkdir(mode=0o700, exist_ok=True)
    identity = ROOT / "offline-key"
    if not identity.exists():
        with os.fdopen(os.open(identity, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as output:
            output.write("Offline placeholder. This is not a key.\n")
    target = ROOT / Path(__file__).name
    if Path(__file__).resolve() != target:
        shutil.copyfile(__file__, target)
    normal_run = install._run

    def run_with_fixture(argv, *args, **kwargs):
        if argv == ["systemctl", "enable", "--now", UNIT]:
            DROP_IN.parent.mkdir(exist_ok=True)
            DROP_IN.write_text(
                "[Service]\nExecStart=\n"
                f"ExecStart=/usr/bin/python3 {target} serve\n"
            )
            normal_run(["systemctl", "daemon-reload"])
        return normal_run(argv, *args, **kwargs)

    with (
        patch.object(github_api, "preflight", return_value=[]),
        patch.object(github_api, "GitHubClient", side_effect=lambda *args, **kwargs: OfflineRegistration()),
        patch.object(install, "_run", side_effect=run_with_fixture),
    ):
        install.setup_remote_linux(offline_config(enable_restart), dry_run=False)


def serve(config, gates=WORK):
    import supervisor

    with patch.object(supervisor, "RemoteWorker", OfflineRemote):
        return supervisor.serve(config, client=OfflineRegistration(gates))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    installer = commands.add_parser("install")
    installer.add_argument("--disposable-guest", action="store_true", required=True)
    installer.add_argument("--upstream", required=True, type=Path)
    installer.add_argument("--enable-restart", action="store_true")
    commands.add_parser("serve")
    for name in ("workload", "runner"):
        command = commands.add_parser(name)
        command.add_argument("gate", type=Path)
        command.add_argument("--runtime", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "install":
        install_offline(args.upstream, args.enable_restart)
        return 0

    if args.action in ("workload", "runner"):
        sys.path.insert(0, str(args.runtime))
        bootstrap = json.load(sys.stdin)
        if args.action == "workload":
            workload(args.gate, bootstrap, args.runtime)
        else:
            runner(args.gate, bootstrap)
        return 0
    sys.path.insert(0, str(RUNTIME))
    return serve(read(STATE / "supervisor.json"))


if __name__ == "__main__":
    raise SystemExit(main())
