"""Bound a private recipient's lifetime to an authorized worker launch."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import subprocess
import sys
import tempfile
import time

from execution_brief import unique_object
from tix_command import workspace_directory

PROTOCOL = "managed-secret-recipient-v1"
SOCKET = "TIXOLOGY_SECRET_SESSION"
CAPABILITY = "TIXOLOGY_SECRET_CAPABILITY"
START_TIMEOUT = 15
MAX_RECEIPT = 1024
UNAVAILABLE = "required secrets unavailable; verify the supervised provider, recipient and consumer policy"


def configuration(policy, controller_fd):
    if policy is None and controller_fd is None:
        return None
    if policy is None or not policy.is_absolute() or controller_fd is None or controller_fd <= 2:
        raise ValueError("provide an absolute secret consumer policy and a private controller descriptor")
    os.set_inheritable(controller_fd, False)
    return (policy, controller_fd)


def _readiness(process):
    fd = process.stdout.fileno()
    until = time.monotonic() + START_TIMEOUT
    data = bytearray()
    while len(data) < MAX_RECEIPT and b"\n" not in data:
        remaining = until - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise ValueError(f"{UNAVAILABLE} (recipient readiness timed out)")
        block = os.read(fd, MAX_RECEIPT - len(data))
        if not block:
            raise ValueError(f"{UNAVAILABLE} (recipient exited before readiness)")
        data.extend(block)
    if data.count(b"\n") != 1 or not data.endswith(b"\n"):
        raise ValueError("invalid private secret recipient readiness")
    try:
        message = json.loads(data, object_pairs_hook=unique_object)
        if message == {"status": "not_required"}:
            return None
        if not isinstance(message, dict) or set(message) != {"status", "socket", "capability"}:
            raise ValueError
        path = Path(message["socket"])
        metadata = path.lstat()
        directory = path.parent.lstat()
        if (message["status"] != "ready" or not path.is_absolute() or path.name != "sock"
                or not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
                or directory.st_mode & 0o077 or process.poll() is not None
                or not isinstance(message["capability"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", message["capability"])):
            raise ValueError
        return {"path": str(path.resolve()), "capability": message["capability"]}
    except (ValueError, TypeError, UnicodeError, OSError):
        raise ValueError("invalid private secret recipient readiness") from None


def require_no_secrets(binary, env, binding, snapshot):
    task = snapshot.get("task", {})
    if not isinstance(task, dict):
        raise ValueError("invalid task in managed secret intake")
    # Ordinary nodes can have no document. Still verify the signed claim below.
    document = task.get("document", task)
    if document is None:
        document = {}
    if not isinstance(document, dict):
        raise ValueError("invalid task document in managed secret intake")
    references = document.get("secret_references", {})
    if not isinstance(references, dict) or not isinstance(references.get("effective", []), list):
        raise ValueError("invalid secret references in managed secret intake")
    effective = references.get("effective", [])
    revision = snapshot.get("revision")
    generation = binding.get("generation")
    message = "required secrets need a CLI with managed recipient support"
    if effective:
        raise ValueError(message)
    if generation is None:
        return
    # A legacy execution brief can omit the task document. Check the exact
    # signed catalog before letting an older CLI launch that worker.
    command = [binary, "secrets", "claim-readiness", binding["ticket"],
               "--generation", generation, "--revision", str(revision)]
    try:
        result = subprocess.run(command, env=env, cwd=workspace_directory(env), text=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=5, check=True)
        if json.loads(result.stdout, object_pairs_hook=unique_object) == {"status": "not_required"}:
            return
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    raise ValueError(message)


@contextmanager
def start(binary, env, binding, revision, config):
    generation = binding.get("generation")
    if (type(revision) is not int or revision < 1 or not isinstance(generation, str)
            or not re.fullmatch(r"[0-9a-f]{64}", generation)):
        raise ValueError("managed secret intake requires a verified claim generation and revision")
    command = [binary, "secrets", "session", binding["ticket"], generation,
               "--managed", "--revision", str(revision)]
    descriptors = ()
    if config is not None:
        policy, fd = config
        command.extend(("--consumer-policy", str(policy), "--controller-fd", str(fd)))
        descriptors = (fd,)
    child_env = {key: value for key, value in env.items() if key not in {SOCKET, CAPABILITY}}
    # The parent's stdin writer is never inherited by Codex or its tools.
    with subprocess.Popen(command, env=child_env, cwd=workspace_directory(env), pass_fds=descriptors,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            yield Session(process, _readiness(process), config[0] if config else None)
        finally:
            process.stdin.close()
            process.stdout.close()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)


class Session:
    def __init__(self, process, receipt, policy):
        self.process = process
        self.receipt = receipt
        self.policy = policy

    def ensure_ready(self):
        if self.receipt is not None and self.process.poll() is not None:
            raise ValueError(f"{UNAVAILABLE} (recipient session ended)")

    def configure(self, command, env, binary, verify):
        def unavailable():
            return ValueError(f"{UNAVAILABLE} (requires exact Unix socket permissions in a supported Codex sandbox)")

        # Linux Codex currently cannot narrow AF_UNIX access to two socket paths.
        if sys.platform != "darwin" or Path(command[0]).name != "codex":
            raise unavailable()
        if self.receipt is None or self.policy is None:
            raise unavailable()
        policy = self.policy.resolve(strict=True)
        directory = policy.parent.stat()
        if directory.st_uid not in (0, os.geteuid()) or directory.st_mode & 0o077:
            raise unavailable()
        signer = env.get("TIXOLOGY_SESSION_SOCKET")
        if not signer or not Path(signer).is_absolute():
            raise unavailable()
        self.ensure_ready()
        scoped, profile, protected_options = sandbox_command(command)
        path = self.receipt["path"]
        if path == str(Path(signer).resolve()):
            raise unavailable()
        paths = ", ".join(f"{json.dumps(item)} = \"allow\""
                          for item in sorted({signer, str(Path(signer).resolve()), path}))
        network = f"permissions.{profile}.network"
        settings = [
            "--enable", "network_proxy",
            "-c", f"default_permissions={json.dumps(profile)}",
            "-c", f"{network}.enabled=true",
            "-c", f'{network}.mode="full"',
            "-c", f"{network}.enable_socks5=false",
            "-c", f"{network}.dangerously_allow_all_unix_sockets=false",
            "-c", f"{network}.unix_sockets={{ {paths} }}",
        ]
        if profile in {"tix-managed-recipient", "tix-managed-recipient-read"}:
            base = ":workspace" if profile == "tix-managed-recipient" else ":read-only"
            settings.extend(("-c", f"permissions.{profile}.extends={json.dumps(base)}",
                             "-c", f'permissions.{profile}.filesystem={{ {json.dumps(str(policy.parent))} = "deny" }}'))
        scoped[protected_options:protected_options] = ["-c", 'approval_policy="never"', *settings]
        child_env = {**env, SOCKET: path, CAPABILITY: self.receipt["capability"]}
        with tempfile.TemporaryDirectory(prefix="tix-secret-probe-", dir="/tmp") as directory:
            decoy = str(Path(directory).resolve() / "sock")
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(decoy)
                listener.listen()
                verify(binary, scoped, child_env, recipient_decoy=decoy, private_policy=str(policy))
        self.ensure_ready()
        return scoped, child_env


def sandbox_command(command):
    """Preserve the original profile or translate an explicit bounded sandbox."""
    from codex_preflight import invocation

    _, prompt = invocation(command)
    if prompt is None:
        raise ValueError("scoped secret delivery requires a verified Codex exec launch")
    args = iter(command[1:])
    scoped = command[:1]
    profile = None
    sandbox = None
    protected_options = len(scoped)
    while (arg := next(args, None)) is not None:
        if arg == "--" or (arg == prompt and not arg.startswith("-")):
            protected_options = len(scoped)
            scoped.extend((arg, *args))
            break
        option, equals, value = arg.partition("=")
        if option in ("-s", "--sandbox", "-c", "--config", "--enable", "--disable",
                      "-m", "--model", "-a", "--ask-for-approval", "--color"):
            value = value if equals else next(args)
            if option in ("-s", "--sandbox"):
                sandbox = value
                continue
            if option in ("-a", "--ask-for-approval"):
                continue
            if option in ("-c", "--config"):
                key, separator, item = value.partition("=")
                if separator and key.strip() in {"default_permissions", "sandbox_mode"}:
                    try:
                        setting = json.loads(item)
                    except ValueError:
                        raise ValueError("scoped secret delivery requires an explicit bounded Codex permission profile") from None
                    if key.strip() == "sandbox_mode":
                        sandbox = setting
                    else:
                        profile = setting
                    continue
            scoped.extend((option, value))
        else:
            scoped.append(arg)
    if profile is not None:
        if sandbox is not None or not isinstance(profile, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", profile):
            raise ValueError("scoped secret delivery requires one bounded Codex permission profile")
    elif sandbox == "workspace-write":
        profile = "tix-managed-recipient"
    elif sandbox in (None, "read-only"):
        profile = "tix-managed-recipient-read"
    else:
        raise ValueError("scoped secret delivery requires a bounded Codex sandbox")
    return scoped, profile, protected_options
