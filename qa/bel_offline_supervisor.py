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
REPOSITORIES = {
    name: {"name": f"BelOffline/{name}", "kind": "repository", "installation_id": 1}
    for name in ("rotation", "competing")
}


def read(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


class OfflineRegistration:
    effective_poll_seconds = 0
    next_allowed_request = 0

    def __init__(self, gates=WORK):
        self.gates = gates

    def scopes(self, accounts):
        if (self.gates / "rotation-mode").exists():
            return [scope.copy() for scope in REPOSITORIES.values()]
        return [SCOPE.copy()] if (self.gates / "offer").exists() else []

    def queued_platforms(self, repositories, supported):
        demand = self.gates / "demand"
        try:
            scope = REPOSITORIES.get(demand.read_text().strip())
        except FileNotFoundError:
            return set()
        return set(supported) if scope and repositories[0]["full_name"] == scope["name"] else set()

    def registration_token(self, scope):
        if scope != SCOPE and scope not in REPOSITORIES.values():
            raise ValueError("Unexpected fixture scope")
        return "offline-registration"

    def list_runners(self, scope):
        if scope != SCOPE and scope not in REPOSITORIES.values():
            raise ValueError("Unexpected fixture scope")
        registrations = []
        for gate in sorted(self.gates.iterdir()):
            if (not gate.is_dir() or read(gate / "scope.json") != scope
                    or not (row := read(gate / "registration.json"))):
                continue
            cleaned = (gate / "cleanup.complete").exists()
            idle = (gate / "listener.json").exists() and not (gate / "assign").exists()
            registrations.append({
                "id": 1, "name": row["worker"], "status": "offline" if cleaned else "online",
                "busy": not (cleaned or idle),
            })
            if (gate / "ambiguous-owner").exists():
                registrations.append(dict(registrations[-1], id=2))
        return registrations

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
    if platform.system() == "Darwin":
        import ctypes
        import struct

        # proc_pidinfo(PROC_PIDTBSDINFO) returns the 64-bit proc_bsdinfo
        # structure. The last fields are the process birth time.
        info = ctypes.create_string_buffer(136)
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
        if libproc.proc_pidinfo(pid, 3, ctypes.c_uint64(0), info, len(info)) != len(info):
            return None
        status = struct.unpack_from("=I", info, 4)[0]
        if status == 5:  # SZOMB
            return None
        seconds, microseconds = struct.unpack_from("=QQ", info, 120)
        return f"{seconds}.{microseconds:06d}"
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
        self.vm = config.get("remote_worker")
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
        atomic_json(gate / "scope.json", scope)
        offer.unlink()
        name = bootstrap["worker"]
        if not (WORK / "idle-mode").exists():
            atomic_json(gate / "registration.json", {"worker": name})
        unit = f"runner-{name}.service"
        guest_service = WORK == ROOT / "workload" and (WORK / "idle-mode").exists()
        command = [sys.executable, __file__, "workload", str(gate), "--runtime", self.runtime]
        if guest_service:
            # A new session alone does not leave the supervisor's cgroup.
            # Run the guest listener in a separate transient service.
            command = [
                "/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                f"--unit={unit}", "--property=KillMode=control-group", *command,
            ]
        process = subprocess.Popen(command, stdin=subprocess.PIPE, start_new_session=True)
        self.workers[name] = {
            "unit": unit,
            "attempt": bootstrap["attempt"],
            "pid": process.pid,
            "birth": process_birth(process.pid),
            "gate": str(gate),
            "guest_service": guest_service,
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
            identity = read(Path(record["gate"]) / "agent.json") if record.get("guest_service") else record
            alive = bool(identity.get("birth") and process_birth(identity["pid"]) == identity["birth"])
        else:
            alive = process.poll() is None
        return {"alive": alive, "cleaned": record["cleaned"]}

    def update_exit_confirmed(self, name):
        return not self.status(name)["alive"]

    def terminate(self, name):
        record = self.workers[name]
        if (hasattr(self, "_finish_guest_drain")
                and self.broker.workers[name].get("drain_committed")):
            if self.broker.workers[name]["phase"] != "gone":
                self._finish_guest_drain(name)
            return
        if self.status(name)["alive"]:
            process = self.processes.get(name)
            if process is None:
                raise ValueError("Fixture will not stop a process from another invocation")
            if record.get("guest_service"):
                subprocess.run(
                    ["/usr/bin/systemctl", "stop", "--", record["unit"]], check=True, timeout=10,
                )
            else:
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

    def _systemctl(self, *args):
        return ["/usr/bin/systemctl", *args]

    def _guest_unit_exited(self, unit):
        name = unit.removeprefix("runner-").removesuffix(".service")
        record = self.workers.get(name, {})
        if record.get("unit") != unit:
            return False
        if record["guest_service"]:
            return super()._guest_unit_exited(unit)
        gate = Path(record["gate"])
        identities = [read(gate / filename) for filename in ("agent.json", "listener.json")]
        if identities[0] != {"pid": record["pid"], "birth": record["birth"]}:
            return False
        exited = all(identity.get("birth")
                     and process_birth(identity["pid"]) != identity["birth"]
                     for identity in identities)
        if not exited and (gate / "hold-drain-exit").exists():
            (gate / "drain-exit-pending").touch()
        return exited

    def _cleanup(self, name, item, record):
        # This fixture owns no guest workspace. Its child must exit naturally,
        # and its agent must submit cleanup proof before the guest unit exits.
        gate = Path(item["gate"])
        if (item["attempt"] == record["attempt"]
                and read(gate / "agent.json") == record.get("agent")
                and (gate / "cleanup.complete").is_file()
                and (gate / "runner.exit").read_text() == "0\n"):
            item["cleaned"] = True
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
        from transport import WorkerTransport

        class FixtureWorkerTransport(LocalTransport, WorkerTransport):
            pass

        self.transport = FixtureWorkerTransport(config, broker)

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
    idle = (gate.parent / "idle-mode").exists()
    if idle:
        from admission import atomic_json
        atomic_json(gate / "agent.json", {"pid": pid, "birth": birth})
    request(bootstrap, "agent", {"agent": {"pid": pid, "birth": birth}})
    request(bootstrap, "bootstrap")
    if idle:
        atomic_json(gate / "registration.json", {"worker": bootstrap["worker"]})
    else:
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


def listener(gate, bootstrap):
    import urllib.error

    from admission import atomic_json
    from worker import request
    import worker

    pid = os.getpid()
    atomic_json(gate / "listener.json", {"pid": pid, "birth": process_birth(pid)})
    result = request(bootstrap, "heartbeat", {"ready": True, "reconnect_capable": True})
    ack, grace = None, 15
    while not (gate / "assign").exists():
        if result.get("drain_requested"):
            if request(bootstrap, "drain_commit")["stop_listener"]:
                request(bootstrap, "listener_stopped")
                (gate / "rotation.complete").touch(exist_ok=False)
                deadline = time.monotonic() + 12
                while (gate / "hold-drain-exit").exists():
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Listener exit gate timed out")
                    time.sleep(0.03)
                return False
        if hasattr(worker, "reconnect_window"):
            ack, grace = worker.reconnect_window(result)
            result = worker.heartbeat(bootstrap, time.monotonic() + grace, ack)
        else:
            result = request(bootstrap, "heartbeat")
        pause = gate / "pause-after-ack"
        if ack and result.get("reconnect", {}).get("nonce") == ack and pause.exists():
            # Let the broker close after the echo response, without another
            # heartbeat racing the close. The test releases this gate.
            (gate / "ack.paused").touch()
            deadline = time.monotonic() + grace
            while pause.exists():
                if time.monotonic() >= deadline:
                    raise TimeoutError("Handoff acknowledgement gate timed out")
                time.sleep(0.03)
        time.sleep(0.15)

    payload = {"job": gate.name}
    try:
        return request(bootstrap, "start", payload)["acquired"]
    except urllib.error.HTTPError:
        raise
    except (ConnectionError, TimeoutError, urllib.error.URLError):
        (gate / "start.disconnected").touch(exist_ok=False)
        return worker._retry_broker(bootstrap, "start", time.monotonic() + grace, payload)["acquired"]


def runner(gate, bootstrap):
    from worker import request

    if (gate.parent / "idle-mode").exists():
        acquired = listener(gate, bootstrap)
        if (gate / "rotation.complete").exists():
            return
    else:
        acquired = request(bootstrap, "start", {"job": gate.name})["acquired"]
    if not acquired:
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
