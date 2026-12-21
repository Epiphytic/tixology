"""Qualify the managed preflight against Codex CLI on macOS.

Run python3 qa/codex_preflight_contract.py on macOS with Codex on PATH.
The probe uses a disposable Unix socket without credentials or a model session.
"""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

from agent_turn import HOOK

sys.path.insert(0, str(HOOK.parent))
from codex_preflight import SigningPreflightBlocked, exchange, probe_command, signing_preflight


def verify_limits(host, env):
    with subprocess.Popen(
        probe_command(host), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, encoding="utf-8",
    ) as process:
        timer = threading.Timer(15, process.kill)
        timer.start()
        try:
            exchange(process, "initialize", {
                "clientInfo": {"name": "tixology-preflight-contract", "version": "1"},
            }, 0)
            exchange(process, "initialized")
            result = exchange(process, "command/exec", {
                "command": ["/usr/bin/yes"],
                "timeoutMs": 100,
                "outputBytesCap": 12,
            }, 1)
            assert result["exitCode"] == 124, result
            assert result["stdout"] == "y\n" * 6, result
        finally:
            timer.cancel()
            process.kill()
            timer.join()


def verify_inventory_lock(root, host, binary, base_env, workspace):
    state = root / "state space"
    credentials = state / "tixology" / "credentials"
    credentials.mkdir(parents=True, mode=0o700)
    namespace = "a" * 64
    lock = credentials / f"{namespace}.lock"
    inventory = lock.with_suffix(".json")
    other_lock = credentials / f"{'b' * 64}.lock"
    stage = lock.with_suffix(".staging")
    for path in (lock, inventory, other_lock):
        path.touch(mode=0o600)
    env = {
        **base_env, "XDG_STATE_HOME": str(state), "TIXOLOGY_SESSION_INVENTORY": namespace,
        "TIXOLOGY_SESSION_CAPABILITY": "mock", "TIXOLOGY_SESSION_SOCKET": str(binary.parent / "broker.sock"),
    }
    code = f"""
import errno, fcntl, os, socket, sys
try:
    fd = os.open({str(lock)!r}, os.O_RDWR | os.O_CREAT, 0o600)
except PermissionError as error:
    assert sys.argv[1:] == ["session", "check"]
    assert error.errno == errno.EPERM, error
    print("fixture lock open returned EPERM", file=sys.stderr)
    sys.exit(77)
with os.fdopen(fd, "r+b") as stream:
    fcntl.flock(stream, fcntl.LOCK_EX)
    with socket.socket(socket.AF_UNIX) as client:
        client.connect({env["TIXOLOGY_SESSION_SOCKET"]!r})
    if sys.argv[1:] == ["pubkey"]:
        print("fixture-signer")
    if sys.argv[1:] == ["ready"]:
        open({str(Path("workspace-write"))!r}, "x").close()
        for path in ({str(inventory)!r}, {str(other_lock)!r}, {str(stage)!r}):
            try:
                os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
            except PermissionError:
                continue
            raise AssertionError(f"Unexpected write access: {{path}}")
"""
    binary.write_text(f"#!{sys.executable}\n{code}")
    binary.chmod(0o700)
    profile = [
        *host, "--enable", "network_proxy", "-c", 'default_permissions="builder"',
        "-c", 'permissions.builder.network.enabled=true',
        "-c", 'permissions.builder.network.mode="full"',
        "-c", 'permissions.builder.network.dangerously_allow_all_unix_sockets=false',
        "-c", f'permissions.builder.network.unix_sockets={{ {json.dumps(env["TIXOLOGY_SESSION_SOCKET"])} = "allow" }}',
    ]
    with socket.socket(socket.AF_UNIX) as broker:
        broker.bind(env["TIXOLOGY_SESSION_SOCKET"])
        broker.listen()
        broker.settimeout(2)
        readonly = 'permissions.builder.extends=":workspace"'
        with subprocess.Popen(
            probe_command([*profile, "-c", readonly, "fixture"]), env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8",
        ) as process:
            try:
                exchange(process, "initialize", {"clientInfo": {"name": "fixture", "version": "1"}}, 0)
                exchange(process, "initialized")
                result = exchange(process, "command/exec", {
                    "command": [str(binary), "session", "check"], "timeoutMs": 5000,
                }, 1)
                assert result["exitCode"] == 77 and "EPERM" in result["stderr"], result
                print("Reproduced EPERM opening the fixture inventory lock for writing")
            finally:
                process.kill()
        # signing_preflight uses the current environment for an unbound worker.
        original = os.environ.copy()
        os.environ.update(env)
        try:
            try:
                signing_preflight(str(binary), [*profile, "-c", readonly, "fixture"])
            except SigningPreflightBlocked as error:
                assert "inventory lock is not writable in Codex" in str(error), error
            else:
                raise AssertionError("Signer check unexpectedly succeeded without the lock grant")
            helper = HOOK.with_name("codex_inventory_lock.py")
            grant = subprocess.check_output([sys.executable, "-B", helper], text=True).strip()
            assert grant == json.dumps(str(lock))
            writable = f'permissions.builder.filesystem={{ {grant} = "write" }}'
            signing_preflight(str(binary), [*profile, "-c", readonly, "-c", writable, "fixture"],
                              expected_signer="fixture-signer")
            for _ in range(3):
                client, _ = broker.accept()
                client.close()
            assert (workspace / "workspace-write").exists()
            assert lock.read_bytes() == inventory.read_bytes() == other_lock.read_bytes() == b""
            assert not stage.exists()
            print("Exact lock grant passed the session check, signer match and mock signed read")
        finally:
            os.environ.clear()
            os.environ.update(original)


def main():
    if sys.platform != "darwin" or not (codex := shutil.which("codex")):
        raise SystemExit("Run the contract on macOS with Codex CLI installed.")
    version = subprocess.check_output([codex, "--version"], text=True, timeout=5).strip()
    with tempfile.TemporaryDirectory(prefix="tix-contract-", dir="/tmp") as tmp:
        root = Path(tmp).resolve()
        binary = root / "tix"
        path = root / "signer.sock"
        other_path = root / "unrelated.sock"
        home = root / "codex-home"
        home.mkdir()
        os.environ["CODEX_HOME"] = str(home)
        def connect_to(destination):
            binary.write_text(
                f"#!{sys.executable}\n"
                "import socket\n"
                "with socket.socket(socket.AF_UNIX) as client:\n"
                f"    client.connect({str(destination)!r})\n"
            )
            binary.chmod(0o700)

        host = [codex, "exec", "--strict-config", "--enable", "shell_snapshot", "--disable", "apps"]
        denied = [*host, "--sandbox", "workspace-write", "-c",
                  "sandbox_workspace_write.network_access=false", "Unused fixture prompt"]
        allowed = [
            *host, "--enable", "network_proxy", "-c", 'default_permissions="tix-contract"',
            "-c", 'permissions.tix-contract.extends=":workspace"',
            "-c", "permissions.tix-contract.network.enabled=true",
            "-c", 'permissions.tix-contract.network.mode="full"',
            "-c", "permissions.tix-contract.network.enable_socks5=false",
            "-c", "permissions.tix-contract.network.dangerously_allow_all_unix_sockets=false",
            "-c", f'permissions.tix-contract.network.unix_sockets={{ {json.dumps(str(path))} = "allow" }}',
            "Unused fixture prompt",
        ]
        with (socket.socket(socket.AF_UNIX) as signer,
              socket.socket(socket.AF_UNIX) as unrelated):
            signer.bind(str(path))
            signer.listen()
            signer.settimeout(2)
            unrelated.bind(str(other_path))
            unrelated.listen()
            for denied_host, destination, error_message in (
                (denied, path, "The workspace-write sandbox reached the signer socket."),
                (allowed, other_path, "The scoped profile reached an unrelated Unix socket."),
            ):
                connect_to(destination)
                try:
                    signing_preflight(str(binary), denied_host)
                except SigningPreflightBlocked as error:
                    assert "scoped signer unavailable in Codex" in str(error), error
                else:
                    raise AssertionError(error_message)
            connect_to(path)
            signing_preflight(str(binary), allowed)
            for _ in range(2):
                client, _ = signer.accept()
                client.close()
        workspace = root / "work"
        workspace.mkdir()
        previous = Path.cwd()
        # Keep lock fixtures outside the workspace and sandbox-writable temporary directories.
        with tempfile.TemporaryDirectory(prefix=".tix-test-", dir=Path.home()) as private:
            try:
                os.chdir(workspace)
                verify_inventory_lock(Path(private).resolve(), host, binary, os.environ, workspace)
            finally:
                os.chdir(previous)
        verify_limits(denied, os.environ)
        print(f"{version}: denied sandbox and decoy, allowed signer socket, timeout and output cap verified")


if __name__ == "__main__":
    main()
