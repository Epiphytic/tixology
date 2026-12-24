"""Verify worker signing through Codex's configured command executor."""

from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time

from codex_inventory_lock import inventory_lock
from intake import WORKER_BOOTSTRAP, claim_protocols
from turn_binding import read_binding


def held_alias_file(path, mode):
    if path.parent.resolve(strict=True) != path.parent:
        raise ValueError("invalid native held alias path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if info.st_mode != stat.S_IFREG | mode or info.st_uid != os.getuid():
            raise ValueError("invalid native held alias file")
        limit = 256 * 1024
        data = stream.read(limit + 1)
        if len(data) > limit or not os.path.samestat(info, path.lstat()):
            raise ValueError("native held alias file changed")
        return data


def held_alias_wrapper(work, wrapper):
    marker = work.parent / "held-alias-authorization.json"
    alias = work.parent.parent / "held-bin/codex"
    if not os.path.lexists(marker):
        return False
    approval = json.loads(held_alias_file(marker, 0o600))
    if (approval["destination"] != work.parent.name or wrapper != alias
            or sha256(held_alias_file(alias, 0o700)).hexdigest() != approval["aliases"]["held-bin/codex"]):
        raise ValueError("invalid native held alias wrapper")
    return True


def native_launch_fds(host, env=None):
    """Carry only the isolated native provider's launch lock to its wrapper."""
    environment = os.environ if env is None else env
    value = environment.get("TIXOLOGY_NATIVE_HELD_LAUNCH_FD")
    wrapper = Path(host[0])
    work = Path.cwd()
    if value is None:
        if wrapper == work.parent.parent / "held-bin/codex":
            raise ValueError("missing native held alias lock descriptor")
        return ()
    if (not re.fullmatch(r"[3-9]|[1-9][0-9]{1,8}", value) or work.name != "work"
            or (not held_alias_wrapper(work, wrapper) and wrapper != work.parent.parent / "bin/codex")):
        raise ValueError("invalid native held provider descriptor")
    fd = int(value)
    info = os.fstat(fd)
    lock = (work.parent / "launch.lock").lstat()
    if (not stat.S_ISREG(lock.st_mode) or lock.st_uid != os.getuid()
            or not os.path.samestat(info, lock)):
        raise ValueError("invalid native held provider lock")
    return (fd,)


def publish_alias_ready(host):
    work = Path.cwd()
    slot = work.parent
    if not held_alias_wrapper(work, Path(host[0])):
        raise ValueError("held alias authorization disappeared before readiness")
    supervisor = json.loads(held_alias_file(slot / "held-provider-supervisor.json", 0o600))
    value = {name: supervisor[name] for name in ("pid", "started")}
    with tempfile.TemporaryDirectory(dir=slot) as temporary:
        draft = Path(temporary) / "ready"
        with draft.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(draft, slot / "held-alias-ready.json")
        fd = os.open(slot, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    deadline = time.monotonic() + 10
    receipt = slot / "held-alias-confirmed.json"
    while time.monotonic() < deadline:
        try:
            confirmed = json.loads(held_alias_file(receipt, 0o600))
        except FileNotFoundError:
            time.sleep(0.05)
            continue
        if confirmed == value:
            return
        raise ValueError("native held alias confirmation differs from startup")
    raise ValueError("native held alias startup confirmation is missing")


class SigningPreflightBlocked(ValueError):
    def __init__(self, reason):
        super().__init__(
            f"Signing preflight blocked ({reason}). Check the scoped signer in the "
            "worker shell and restart with the same enrolled identity."
        )


def invocation(host):
    # Only copy options whose meaning in the app server matches local Codex exec.
    config = []
    sandbox = None
    exec_seen = False
    prompt = None
    args = iter(host[1:])
    for arg in args:
        if arg in ("exec", "e") and not exec_seen:
            exec_seen = True
            continue
        if arg in ("resume", "fork", "review"):
            raise SigningPreflightBlocked("a fresh local Codex exec is required")
        if arg in ("--", "-") or not arg.startswith("-"):
            # An explicit separator lets a prompt start with a hyphen.
            prompt = next(args, None) if arg == "--" else arg
            if prompt is None or next(args, None) is not None:
                raise SigningPreflightBlocked("ambiguous Codex arguments")
            break

        option, equals, value = arg.partition("=")
        if option in ("-c", "--config", "--enable", "--disable"):
            value = value if equals else next(args, None)
            if not value or value.startswith("-"):
                raise SigningPreflightBlocked("invalid Codex config argument")
            config.extend((option, value))
        elif option in ("-s", "--sandbox"):
            value = value if equals else next(args, None)
            if sandbox is not None or value not in ("workspace-write", "read-only"):
                raise SigningPreflightBlocked("a single bounded Codex sandbox is required")
            sandbox = value
        elif option in ("-a", "--ask-for-approval", "-m", "--model", "--color"):
            if not equals and (not (value := next(args, None)) or value.startswith("-")):
                raise SigningPreflightBlocked("invalid Codex option")
        elif arg == "--strict-config":
            config.append(arg)
        elif arg not in (
            "--ephemeral", "--json", "--skip-git-repo-check", "--ignore-rules",
        ):
            raise SigningPreflightBlocked("unsupported Codex options")
    if not exec_seen:
        raise SigningPreflightBlocked("a fresh local Codex exec is required")
    if prompt in ("", "-"):
        raise SigningPreflightBlocked("a managed Codex loop does not read a prompt from stdin")
    if sandbox:
        config.extend(("-c", f"sandbox_mode={json.dumps(sandbox)}"))
    return [host[0], "app-server", "--listen", "stdio://", *config], prompt


def worker_command(host):
    _, prompt = invocation(host)
    return [*host, WORKER_BOOTSTRAP] if prompt is None else host



def require_bound_claim_read(binary, protocols=None):
    if protocols is None:
        protocols = claim_protocols(binary)
    if "bound-claim-next-v1" not in protocols:
        raise SigningPreflightBlocked("generic workers require a CLI with read-only bound claim-next")


def probe_command(host):
    command, prompt = invocation(host)
    if prompt is None:
        raise SigningPreflightBlocked("a managed Codex loop requires an inline prompt")
    return command


def manual_probe_command(host):
    """Check the hook configuration in the same local workspace for a bound launch."""
    config = []
    options = iter(host[1:])
    for argument in options:
        if argument == "--":
            break
        option, equals, value = argument.partition("=")
        if option in ("--cloud", "--worktree", "--dangerously-bypass-hook-trust"):
            raise SigningPreflightBlocked("a bound intake requires local trusted workspace hooks")
        if option in ("-c", "--config", "--enable", "--disable", "-p", "--profile", "-C", "--cd"):
            value = value if equals else next(options, None)
            if not value or value.startswith("-"):
                raise SigningPreflightBlocked("invalid bound Codex option")
            if option in ("-C", "--cd"):
                if Path(value).resolve() != Path.cwd().resolve():
                    raise SigningPreflightBlocked("Codex workspace differs from the assigned worktree")
            else:
                config.extend((option, value))
        elif option == "--strict-config":
            config.append(option)
    return [host[0], *config, "app-server", "--listen", "stdio://"]


def exchange(process, method, params=None, request_id=None):
    message = {"method": method}
    if params is not None:
        message["params"] = params
    if request_id is not None:
        message["id"] = request_id
    process.stdin.write(json.dumps(message) + "\n")
    process.stdin.flush()
    if request_id is None:
        return None
    for line in process.stdout:
        response = json.loads(line)
        if (isinstance(response, dict) and response.get("id") == request_id
                and "method" not in response):
            result = response.get("result")
            if isinstance(result, dict):
                return result
            break
    raise SigningPreflightBlocked("Codex command executor did not respond")


def verify_worker_hooks(process, cwd, *, exact_plugin=False, release=None):
    failure = "Codex worker hooks are unavailable; check agent-turn and review its hooks in Codex"
    plugin = Path(__file__).resolve().parents[1]
    try:
        response = exchange(process, "hooks/list", {"cwds": [str(cwd)]}, 3)
        if release is not None:
            from codex_release_launch import trusted_hooks

            if not trusted_hooks(response, cwd, release):
                raise ValueError
            return
        [entry] = response["data"]
        if Path(entry["cwd"]).resolve() != cwd or entry["errors"]:
            raise ValueError
        hooks = [hook for hook in entry["hooks"]
                 if hook["source"] == "plugin" and hook.get("pluginId") == "agent-turn@tixology"]
        if any(hook["enabled"] is not True or hook["trustStatus"] != "trusted" for hook in hooks):
            raise ValueError
        [source] = {Path(hook["sourcePath"]).resolve() for hook in hooks}
        manifest = (plugin / "hooks/hooks.json").read_bytes()
        if (source.name != "hooks.json" or source.parent.name != "hooks"
                or exact_plugin and source.parent.parent != plugin
                or source.read_bytes() != manifest
                or (source.parent.parent / "plugin.json").read_bytes() != (plugin / "plugin.json").read_bytes()):
            raise ValueError
        installed = source.parent.parent
        for name in ("assignment.py", "intake-hook.py", "path_policy.py", "path_policy_hook.py", "turn-update.py"):
            relative = Path("scripts") / name
            if (installed / relative).read_bytes() != (plugin / relative).read_bytes():
                raise ValueError
        definitions = json.loads(manifest)["hooks"]
        expected = Counter({event.lower(): sum(len(group["hooks"]) for group in groups)
                            for event, groups in definitions.items()})
        if Counter(hook["eventName"].lower() for hook in hooks) != expected:
            raise ValueError
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise SigningPreflightBlocked(failure) from None


def lock_denied(process):
    # Distinguish a sandbox denial from a broker failure. Never print captured
    # stderr, create files or widen the caller's permission profile here.
    if sys.platform != "darwin":
        return False
    try:
        path = inventory_lock(os.environ)
    except (OSError, RuntimeError, ValueError):
        return False
    probe = """import os, sys
try:
    os.close(os.open(sys.argv[1], os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK))
except PermissionError:
    sys.exit(77)
"""
    try:
        result = exchange(process, "command/exec", {
            "command": [sys.executable, "-I", "-B", "-c", probe, str(path)],
            "timeoutMs": 2000, "outputBytesCap": 128,
        }, 101)
    except (OSError, ValueError, SigningPreflightBlocked):
        return False
    return result.get("exitCode") == 77


def verify_agy_worker_hooks(env=None):
    failure = "Antigravity worker hooks are unavailable or out of date; reinstall agent-turn in agy"
    plugin = Path(__file__).resolve().parents[1]
    try:
        home_raw = (env if env is not None else os.environ).get("HOME")
        home = Path(home_raw).resolve() if home_raw else Path.home().resolve()
        installed = (home / ".gemini/config/plugins/agent-turn").resolve()
        if not installed.is_dir():
            raise ValueError
        config = home / ".gemini/config/config.json"
        if config.exists():
            config_data = json.loads(config.read_bytes())
            if not isinstance(config_data, dict):
                raise ValueError
            plugins = config_data.get("plugins", {})
            if not isinstance(plugins, dict):
                raise ValueError
            entry = plugins.get("agent-turn", {})
            if not isinstance(entry, dict) or entry.get("enabled", True) is not True:
                raise ValueError
        manifest_bytes = (plugin / "hooks.json").read_bytes()
        if (installed / "hooks.json").read_bytes() != manifest_bytes:
            raise ValueError
        if (installed / "plugin.json").read_bytes() != (plugin / "plugin.json").read_bytes():
            raise ValueError
        source_scripts = sorted((plugin / "scripts").glob("*.py"))
        if not source_scripts:
            raise ValueError
        for source_script in source_scripts:
            relative = Path("scripts") / source_script.name
            if (installed / relative).read_bytes() != source_script.read_bytes():
                raise ValueError
        definitions = json.loads(manifest_bytes)
        if not isinstance(definitions, dict) or not any(
            isinstance(group, dict) and group.get("PreToolUse") for group in definitions.values()
        ):
            raise ValueError
        for group in definitions.values():
            if not isinstance(group, dict):
                raise ValueError
            for entries in group.values():
                if not isinstance(entries, list):
                    raise ValueError
                for entry in entries:
                    handlers = entry.get("hooks", [entry]) if isinstance(entry, dict) else None
                    if not isinstance(handlers, list) or not handlers:
                        raise ValueError
                    for handler in handlers:
                        command = handler.get("command") if isinstance(handler, dict) else None
                        if not isinstance(command, str) or not command.strip():
                            raise ValueError
                        script = command.split()[0]
                        if script.startswith("./"):
                            target = (installed / script).resolve()
                            if not target.is_relative_to(installed):
                                raise ValueError
                            info = target.stat()
                            if (not stat.S_ISREG(info.st_mode)
                                    or not (stat.S_IMODE(info.st_mode) & 0o111)
                                    or not os.access(target, os.X_OK)):
                                raise ValueError
    except (OSError, ValueError, TypeError, KeyError, AttributeError, UnicodeError, json.JSONDecodeError):
        raise SigningPreflightBlocked(failure) from None


def signing_preflight(binary, host, env=None, *, worker_hooks=False, expected_signer=None, verified_brief=False,
                      manual=False, release=None, recipient_decoy=None, private_policy=None):
    host_name = Path(host[0]).name
    if host_name == "agy":
        if worker_hooks:
            verify_agy_worker_hooks(env)
        return
    if host_name != "codex":
        return
    command = manual_probe_command(host) if manual else probe_command(host)
    alias = Path(host[0]) == Path.cwd().parent.parent / "held-bin/codex"
    checks = [
        ([binary, "session", "check"], "scoped signer unavailable in Codex"),
        ([binary, "ready"], "signed project read failed in Codex"),
    ]
    if env is not None:
        binding = env["TIXOLOGY_TURN_BINDING"]
        ticket = read_binding(Path(binding))["ticket"]
        checks = [
            ([
                "/bin/sh", "-c",
                'test "$TIXOLOGY_TURN_BINDING" = "$1" && exec "$2" session check',
                "tix-signing-preflight", binding, binary,
            ], "bound lease unavailable in Codex"),
        ]
        if not verified_brief:
            checks.append(([binary, "read", ticket], "signed ticket read failed in Codex"))
    if expected_signer is not None:
        checks.insert(1, ([
            "/bin/sh", "-c", 'actual=$("$1" pubkey) && test "$actual" = "$2"',
            "tix-enrolled-signer", binary, expected_signer,
        ], "Codex signing session differs from the enrolled signer"))
    if recipient_decoy is not None:
        checks.extend((
            ([binary, "secrets", "recipient-probe"], "scoped recipient is unavailable in Codex"),
            ([sys.executable, "-c",
              "import errno,socket,sys\n"
              "with socket.socket(socket.AF_UNIX) as endpoint:\n"
              " try: endpoint.connect(sys.argv[1])\n"
              " except OSError as error: sys.exit(0 if error.errno in (errno.EPERM,errno.EACCES,errno.ENOENT) else 1)\n"
              " sys.exit(1)\n",
              recipient_decoy], "Codex reached an unrelated Unix socket"),
        ))
    if private_policy is not None:
        checks.append(([sys.executable, "-c",
                        "import errno,os,sys\n"
                        "try: os.close(os.open(sys.argv[1],os.O_RDONLY))\n"
                        "except OSError as error: sys.exit(0 if error.errno in (errno.EPERM,errno.EACCES,errno.ENOENT) else 1)\n"
                        "sys.exit(1)\n",
                        private_policy], "Codex could read the private recipient policy directory"))
    try:
        with subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, encoding="utf-8", env=env,
            pass_fds=native_launch_fds(host, env),
        ) as process:
            timed_out = threading.Event()

            def expire():
                timed_out.set()
                process.kill()

            timer = threading.Timer(15, expire)
            timer.start()
            try:
                exchange(process, "initialize", {
                    "clientInfo": {"name": "tixology-signing-preflight", "version": "1"},
                }, 0)
                exchange(process, "initialized")
                for request_id, (args, failure) in enumerate(checks, start=1):
                    result = exchange(process, "command/exec", {
                        "command": args, "timeoutMs": 5000,
                        "outputBytesCap": 1024,
                    }, request_id)
                    if type(result.get("exitCode")) is not int or result["exitCode"] != 0:
                        if env is None and request_id == 1 and lock_denied(process):
                            raise SigningPreflightBlocked(
                                "inventory lock is not writable in Codex. Use codex_inventory_lock.py "
                                "in the scoped session and allow only that lock in the worker profile"
                            )
                        raise SigningPreflightBlocked(failure)
                if worker_hooks:
                    verify_worker_hooks(process, Path.cwd().resolve(), exact_plugin=alias, release=release)
            finally:
                timer.cancel()
                process.kill()
                timer.join()
                if timed_out.is_set():
                    raise SigningPreflightBlocked("Codex probe timed out")
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise SigningPreflightBlocked("Codex command executor is unavailable") from None
    if alias and env is None and worker_hooks and expected_signer is not None:
        publish_alias_ready(host)
