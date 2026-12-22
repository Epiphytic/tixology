"""Select an attested Codex release without changing native trust or user settings."""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time
from urllib.parse import urlsplit

HOST_VERSION = "TIXOLOGY_CODEX_HOST_VERSION"
PREVIOUS = "TIXOLOGY_CODEX_PREVIOUS_REFERENCE"
REFERENCE = "TIXOLOGY_CODEX_RELEASE_REFERENCE"
HOOK_SOURCE = "TIXOLOGY_CODEX_RELEASE_HOOK_SOURCE"
WORKSPACE = "TIXOLOGY_CODEX_RELEASE_WORKSPACE"
SESSION = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
SIGNER = re.compile(r"[a-f0-9]{64}")
VERSION = re.compile(r"codex-cli ([0-9]+\.[0-9]+\.[0-9]+)")
VALUE_OPTIONS = {"-m", "--model", "-s", "--sandbox", "-a", "--ask-for-approval", "--color"}
SWITCHES = {"--json", "--strict-config", "--skip-git-repo-check", "--no-daemon"}
MAX_PROBE_BYTES = 2 * 1024 * 1024


@dataclass
class Launch:
    command: list
    env: dict
    home: Path | None
    selection: object = None
    flags: tuple = ()


class PendingHookReview(ValueError):
    """Native Codex reports unreviewed hooks for the verified staged alias."""


def codex_home(env):
    return Path(env.get("CODEX_HOME") or Path(env.get("HOME", str(Path.home()))) / ".codex").resolve()


BUILDER_KEYS = {
    "default_permissions", "permissions.builder.extends", "permissions.builder.filesystem",
    "permissions.builder.network.enabled", "permissions.builder.network.mode",
    "permissions.builder.network.enable_socks5", "permissions.builder.network.unix_sockets",
    "permissions.builder.network.dangerously_allow_all_unix_sockets",
    "permissions.builder.network.domains", "shell_environment_policy.inherit",
    "shell_environment_policy.include_only",
}


def mode(args, *, managed_worker=False):
    """Only accept fresh local UI/exec and explicit local resume forms."""
    frontend = None
    interactive = True
    exact = None
    index = 0
    while index < len(args):
        argument = args[index]
        option, sep, value = argument.partition("=")
        index += 1
        if argument == "--":
            return True, exact, interactive
        if managed_worker and frontend == "exec" and option in ("-c", "--config", "--enable"):
            # The documented pool profile configures the sandbox, never the marketplace.
            if not sep:
                if index == len(args):
                    return False, None, False
                value = args[index]
                index += 1
            if option == "--enable":
                if value != "network_proxy":
                    return False, None, False
            elif "=" not in value or value.partition("=")[0] not in BUILDER_KEYS:
                return False, None, False
        elif option in VALUE_OPTIONS:
            if not sep:
                if index == len(args) or args[index].startswith("-"):
                    return False, exact, interactive
                index += 1
        elif argument in SWITCHES:
            continue
        elif argument in ("exec", "e") and frontend is None:
            frontend = "exec"
            interactive = False
        elif argument == "resume" and frontend in (None, "exec"):
            if index == len(args) or not SESSION.fullmatch(args[index]):
                raise ValueError("use an exact Codex session ID to resume an enrolled home")
            exact = args[index].lower()
            frontend = "resume"
            index += 1
        elif argument.startswith("-") or argument in {
                "fork", "review", "app", "app-server", "remote-control", "login", "logout",
                "plugin", "features", "mcp", "cloud", "agents", "queue", "sandbox",
                "debug", "completion", "apply", "doctor", "update"}:
            # If an override precedes an exact resume, do not lose its identity.
            if exact is None and "resume" in args[index:]:
                resume = args.index("resume", index) + 1
                if resume >= len(args) or not SESSION.fullmatch(args[resume]):
                    raise ValueError("use an exact Codex session ID to resume an enrolled home")
                exact = args[resume].lower()
            return False, exact, interactive
        else:
            return True, exact, interactive
    return True, exact, interactive


def release_registry():
    import codex_release_registry

    return codex_release_registry


def running_version(command, env):
    result = subprocess.run([command[0], "--version"], env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                            timeout=5, check=True)
    match = VERSION.fullmatch(result.stdout.strip())
    if match is None:
        raise ValueError("unsupported Codex version")
    return match[1]


def public_scope(binary, env, expected=None):
    if not env.get("TIXOLOGY_SESSION_SOCKET") or not env.get("TIXOLOGY_SESSION_CAPABILITY"):
        raise ValueError("no verified scoped signing session")
    signer = subprocess.run([binary, "pubkey"], env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=5, check=True).stdout.strip()
    if not SIGNER.fullmatch(signer) or (expected is not None and signer != expected):
        raise ValueError("the scoped signer differs from its enrollment")
    origin, project = (env.get(key) for key in ("TIXOLOGY_ORIGIN", "TIXOLOGY_PROJECT"))
    if not origin or not project:
        raise ValueError("the scoped session target is unavailable")
    url = urlsplit(origin)
    if url.path == "/":
        origin = url._replace(path="").geturl()
    return {"origin": origin, "project": project, "signer": signer, "workspace": str(Path.cwd().resolve())}


def trusted_hooks(result, cwd, selection, *, pending_review=False):
    [entry] = result["data"]
    if Path(entry["cwd"]).resolve() != cwd or entry["errors"]:
        return False
    canonical = "agent-turn@tixology"
    if any(hook.get("pluginId") == canonical and hook["enabled"] for hook in entry["hooks"]):
        return False
    hooks = [hook for hook in entry["hooks"] if hook.get("pluginId") == selection.plugin_id]
    expected_path = selection.hook_path.resolve(strict=True)
    manifest = json.loads(expected_path.read_bytes())["hooks"]
    expected = Counter({event.lower(): sum(len(group["hooks"]) for group in groups)
                        for event, groups in manifest.items()})
    if (not hooks or Counter(hook["eventName"].lower() for hook in hooks) != expected
            or any(hook["source"] != "plugin" or hook["enabled"] is not True
                   or Path(hook["sourcePath"]).resolve(strict=True) != expected_path for hook in hooks)):
        return False
    statuses = {hook["trustStatus"] for hook in hooks}
    if pending_review and "untrusted" in statuses and statuses <= {"trusted", "untrusted"}:
        raise PendingHookReview(f"{selection.plugin_id} is pending native hook review")
    return statuses == {"trusted"}


def review_native(command, env, scope, selection, *, hold_options=(), pending_review=False):
    """Read native hook trust before startup. Never initialize a thread or write config."""
    cwd = Path(scope["workspace"])
    args = [command[0], *hold_options, *selection.options, "app-server", "--listen", "stdio://"]
    with native_rpc(args, env, cwd) as exchange:
        return trusted_hooks(exchange("hooks/list", {"cwds": [str(cwd)]}, 2), cwd, selection,
                             pending_review=pending_review)


@contextmanager
def native_rpc(args, env, cwd):
    deadline = time.monotonic() + 12
    with subprocess.Popen(args, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process, selectors.DefaultSelector() as reader:
        reader.register(process.stdout, selectors.EVENT_READ)
        pending = b""
        received = 0

        def exchange(method, params=None, identifier=None):
            nonlocal pending, received
            message = {"method": method}
            if params is not None:
                message["params"] = params
            if identifier is not None:
                message["id"] = identifier
            process.stdin.write(json.dumps(message).encode() + b"\n")
            process.stdin.flush()
            if identifier is None:
                return None
            while time.monotonic() < deadline and received <= MAX_PROBE_BYTES:
                if b"\n" not in pending:
                    if not reader.select(max(0, deadline - time.monotonic())):
                        break
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    pending += chunk
                    received += len(chunk)
                    continue
                line, pending = pending.split(b"\n", 1)
                response = json.loads(line)
                if response.get("id") == identifier and "method" not in response:
                    return response["result"]
            raise ValueError("native Codex hook review did not respond")

        try:
            exchange("initialize", {"clientInfo": {"name": "tixology-release-review", "version": "1"}}, 1)
            exchange("initialized")
            yield exchange
        finally:
            process.kill()



def marketplace_guard(home):
    """Shield the installed canonical checkout from native Git auto-upgrade."""
    path = home / "config.toml"
    if not path.exists():
        return (), False
    try:
        import tomllib
    except ImportError:
        raise ValueError("Python 3.11+ is required to verify Codex marketplace settings") from None
    config = tomllib.loads(path.read_text(encoding="utf-8"))
    source = config.get("marketplaces", {}).get("tixology", {})
    plugin = config.get("plugins", {}).get("agent-turn@tixology", {})
    if source.get("source_type") == "local":
        return (), plugin.get("enabled") is not True or not release_registry().hook_marketplace(home, source)
    pinned = bool(plugin.get("enabled") is False or source.get("ref")
                  or source.get("source") not in (None, "https://github.com/Epiphytic/tixology.git",
                                                  "https://github.com/Epiphytic/tixology"))
    if source.get("source_type") != "git":
        return (), pinned
    checkout = home / ".tmp/marketplaces/tixology"
    manifest = checkout / ".agents/plugins/marketplace.json"
    if (manifest.resolve(strict=True) != manifest
            or json.loads(manifest.read_bytes()).get("name") != "tixology"):
        raise ValueError("cannot verify the existing Codex marketplace checkout")
    # Native Codex only schedules a Git refresh for Git marketplace sources.
    # Use the current checkout for this process. Leave the saved source alone.
    return ("-c", 'marketplaces.tixology.source_type="local"',
            "-c", "marketplaces.tixology.source=" + json.dumps(str(checkout))), pinned


def select_launch(command, env, scope, *, registry=None, version=running_version,
                  review=review_native, allow_fresh=True, managed_worker=False, pool_admission=False):
    child_env = {key: value for key, value in env.items() if key not in (REFERENCE, HOOK_SOURCE, WORKSPACE, PREVIOUS)}
    pin = child_env.pop("TIXOLOGY_CODEX_RELEASE_PIN", None)
    if Path(command[0]).name != "codex":
        if pin is not None:
            raise ValueError("release pin requires the native Codex executable")
        return Launch(command, child_env, None)
    home = codex_home(env)
    original = Launch(command, child_env, home)
    if pin is not None:
        eligible, exact, _ = mode(command[1:], managed_worker=managed_worker)
        if (not eligible or exact or not allow_fresh or env.get(REFERENCE)
                or env.get("TIXOLOGY_NATIVE_HELD_LAUNCH_FD")
                or not (home / "tixology-releases").is_dir()):
            raise ValueError("release pin requires a fresh managed Codex launch")
    if env.get("TIXOLOGY_NATIVE_HELD_LAUNCH_FD"):
        return original
    staged = (home / "tixology-releases").is_dir()
    if not staged and not (home / "plugins/cache/tixology/agent-turn").is_dir():
        return original
    eligible, exact, interactive = mode(command[1:], managed_worker=managed_worker)
    if not exact and (not eligible or env.get(REFERENCE)):
        return original
    registry = (registry or release_registry()) if staged else None
    receipt = registry.session_receipt(home, exact) if registry and exact else None
    if receipt and not eligible:
        raise ValueError("use the recorded Codex release without configuration overrides for exact resume")
    if not eligible:
        return original
    try:
        hold_options, pinned = marketplace_guard(home)
    except (OSError, ValueError, TypeError, AttributeError) as error:
        raise ValueError(f"hold Codex startup: {error}") from None
    if pinned and pin is not None:
        raise ValueError("release pin conflicts with the configured marketplace")
    if pinned and not receipt:
        if staged and not exact and allow_fresh:
            print("tix: Hold staged Codex release: operator marketplace pin, customized source, or disabled plugin.",
                  file=sys.stderr)
        return original
    local = ("--no-daemon",) if interactive and "--no-daemon" not in command else ()
    fallback = (*hold_options, *local) if hold_options else ()
    result = Launch([command[0], *fallback, *command[1:]], child_env, home, flags=fallback)
    if not registry or (exact and not receipt) or not (exact or allow_fresh):
        return result
    follow = bool(receipt and not pinned and env.get("TIXOLOGY_CODEX_PIN") != "1" and allow_fresh)
    while True:
        selection = None
        try:
            scope = scope() if callable(scope) else scope
            host_version = version(command, env)
            selection = registry.reserve(home, scope=scope, codex_version=host_version,
                                         resume=receipt, follow=follow, **({"pin": pin} if pin is not None else {}))
            if not selection:
                if pin is not None:
                    raise ValueError("requested release pin is unavailable")
                if receipt:
                    raise ValueError("the recorded Codex release is unavailable")
                return result
            flags = (*hold_options, *selection.options, *local)
            reviewed = Launch([command[0], *flags, *command[1:]],
                              {**child_env, HOST_VERSION: host_version, "PYTHONDONTWRITEBYTECODE": "1"},
                              home, selection, flags)
            probe_options = {"hold_options": hold_options}
            if pool_admission and not exact and selection.pending:
                probe_options["pending_review"] = True
            if not review(command, reviewed.env, scope, selection, **probe_options):
                raise ValueError(f"{selection.plugin_id} hooks are not trusted for this workspace")
            break
        except (OSError, ValueError, KeyError, AttributeError, TypeError, subprocess.SubprocessError) as error:
            if selection is not None:
                registry.cancel(home, selection.reference)
            if pool_admission:
                raise
            if pin is not None:
                raise ValueError(f"hold pinned Codex launch: {error}") from None
            if follow:
                print(f"tix: Cannot resume on latest release: {error}. Checking recorded release.", file=sys.stderr)
                follow = False
                continue
            if receipt:
                raise ValueError(f"hold exact Codex resume: {error}") from None
            print(f"tix: Hold staged Codex release: {error}. Continuing with the existing selection.",
                  file=sys.stderr)
            return result
    try:
        unchanged = marketplace_guard(home) == (hold_options, pinned)
    except (OSError, ValueError, TypeError, AttributeError):
        unchanged = False
    if not unchanged:
        registry.cancel(home, selection.reference)
        raise ValueError("hold Codex launch: marketplace configuration changed during native review")
    if follow:
        reviewed.env[PREVIOUS] = receipt["reference"]
    elif receipt or pin is not None:
        reviewed.env["TIXOLOGY_CODEX_PIN"] = "1"
    reviewed.env[REFERENCE] = selection.reference
    reviewed.env[HOOK_SOURCE] = str(selection.hook_path.resolve())
    reviewed.env[WORKSPACE] = scope["workspace"]
    return reviewed


def apply_worker_selection(env, pending):
    """Transfer the reviewed release without replacing the new ticket's binding."""
    env.pop("TIXOLOGY_CODEX_RELEASE_PIN", None)
    for key in (REFERENCE, HOOK_SOURCE, WORKSPACE, HOST_VERSION, "PYTHONDONTWRITEBYTECODE"):
        env[key] = pending.env[key]
    if pending.env.get("TIXOLOGY_CODEX_PIN") == "1":
        env["TIXOLOGY_CODEX_PIN"] = "1"


def note_startup(event, env, *, registry=None, source=None):
    reference = env.get(REFERENCE)
    if not reference or event.get("hook_event_name") != "SessionStart":
        return
    if event.get("source") not in ("startup", "resume"):
        return
    source = source or Path(__file__).resolve().parents[1] / "hooks/hooks.json"
    if str(source.resolve()) != env.get(HOOK_SOURCE):
        raise ValueError("Codex startup receipt came from a different plugin release")
    cwd = event.get("cwd")
    if not isinstance(cwd, str) or str(Path(cwd).resolve()) != env.get(WORKSPACE):
        raise ValueError("Codex startup workspace differs from the verified launch")
    session = event.get("session_id")
    if not isinstance(session, str) or not SESSION.fullmatch(session):
        raise ValueError("selected Codex release has no exact native session ID")
    registry = registry or release_registry()
    home = codex_home(env)
    previous = env.get(PREVIOUS) if event["source"] == "resume" else None
    registry.remember_session(home, reference, session.lower(),
                              **({"previous": previous} if previous else {}))
    if event["source"] == "startup":
        try:
            registry.mark_good(home, reference)
        except ValueError as error:
            print(f"tix: Kept the exact Codex session release. Activation remains on hold: {error}.",
                  file=sys.stderr)


def main():
    expected, *command = sys.argv[1:]
    env = os.environ.copy()
    binary = env.get("TIXOLOGY_TURN_BINARY", "tix")
    selection = select_launch(command, env, lambda: public_scope(binary, env, expected),
                              allow_fresh=not env.get("TIXOLOGY_TURN_BINDING"))
    if selection.selection is not None:
        release_registry().bind(selection.home, selection.selection.reference, os.getpid())
    os.execvpe(selection.command[0], selection.command, selection.env)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"tix: {error}", file=sys.stderr)
        raise SystemExit(1)
