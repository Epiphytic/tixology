"""Qualify the managed preflight against Codex CLI 0.172.0 on macOS.

Run python3 qa/codex_preflight_contract.py on macOS with that version on PATH.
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


def main():
    if sys.platform != "darwin" or not (codex := shutil.which("codex")):
        raise SystemExit("Run the contract on macOS with Codex CLI 0.172.0 installed.")
    version = subprocess.check_output([codex, "--version"], text=True, timeout=5).strip()
    if version != "codex-cli 0.172.0":
        raise SystemExit(f"Expected Codex CLI 0.172.0. Found {version}.")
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
        verify_limits(denied, os.environ)
        print(f"{version}: denied sandbox and decoy, allowed signer socket, timeout and output cap verified")


if __name__ == "__main__":
    main()
