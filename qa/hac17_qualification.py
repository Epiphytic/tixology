"""Run the local HAC-17 qualification fixtures with mandatory scenario evidence."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
from time import monotonic, sleep

from host_resources import snapshot

ROOT = Path(__file__).resolve().parents[1]
TEMP_BASE = "/tmp"
CONVERSATIONS = {
    "TIX_CONVERSATIONS": "1",
    "TIX_CONVERSATION_ATTACHMENTS": "1",
    "TIX_ATTACHMENT_DELEGATIONS": "1",
    "TIX_ATTACHMENT_TIMERS": "1",
}
EVIDENCE = {"TIX_CI_BUILD_EVIDENCE": "1", "TIX_CI_SOURCE_HOLDS": "1"}


def executable(value):
    path = Path(value).resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise argparse.ArgumentTypeError(f"expected an executable at {path}")
    return str(path)


def fixture_environment(directory):
    inherited = ("PATH", "RUSTUP_HOME", "npm_config_cache")
    env = {key: os.environ[key] for key in inherited if key in os.environ}
    env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    cargo = directory / "cargo"
    cargo.mkdir()
    for component in ("registry", "git"):
        source = cache / component
        if source.is_dir():
            (cargo / component).symlink_to(source.resolve(), target_is_directory=True)
    env["CARGO_HOME"] = str(cargo)
    env["CARGO_TARGET_DIR"] = str(ROOT / "target/hac17")
    env.setdefault("npm_config_cache", str(Path.home() / ".npm"))
    env.update(HOME=str(directory), TMPDIR=str(directory), CARGO_NET_OFFLINE="true",
               npm_config_offline="true", npm_config_userconfig=str(directory / "npm-user.conf"),
               npm_config_globalconfig=str(directory / "npm-global.conf"),
               CARGO_BUILD_JOBS="2", PYTHONUNBUFFERED="1",
               PYTHONPATH=str(ROOT / "crates/native/scripts"))
    for key in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"):
        env[key] = str(directory / key.lower())
    if sys.platform == "darwin":
        worker_cache = Path.home() / "Library/Caches/worker-build"
        fixture_cache = directory / "Library/Caches/worker-build"
    else:
        worker_cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "worker-build"
        fixture_cache = Path(env["XDG_CACHE_HOME"]) / "worker-build"
    if worker_cache.is_dir():
        fixture_cache.parent.mkdir(parents=True)
        fixture_cache.symlink_to(worker_cache.resolve(), target_is_directory=True)
    return env


def bounded(command, env, directory, timeout, *, cwd=ROOT):
    seen = {}
    peak_rss = peak_storage = 0
    started = monotonic()
    marker = str(directory).removeprefix("/private")
    with tempfile.TemporaryFile(dir=directory) as log:
        child = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        def sample():
            nonlocal peak_rss
            table = snapshot()
            live = {pid for pid, birth in seen.items() if pid in table and table[pid].birth == birth}
            if child.poll() is None and child.pid in table:
                pid = child.pid
                seen.setdefault(pid, table[pid].birth)
                live.add(pid)
            candidates = subprocess.check_output(
                ["ps", "-axww", "-o", "pid=,pgid=,args="],
                text=True, errors="replace", timeout=5,
            )
            for line in candidates.splitlines():
                parts = line.split(None, 2)
                if len(parts) == 3:
                    pid, group = map(int, parts[:2])
                    if pid in table and (group == child.pid or marker + "/" in parts[2]):
                        live.add(pid)
            while True:
                descendants = {pid for pid, row in table.items() if row.parent in live}
                if descendants <= live:
                    break
                live |= descendants
            for pid in live:
                seen[pid] = table[pid].birth
            peak_rss = max(peak_rss, sum(table[pid].rss for pid in live))
            return live

        interrupted = False
        try:
            limit = started + timeout
            next_storage = started
            while child.poll() is None:
                sample()
                now = monotonic()
                if now >= limit:
                    raise TimeoutError(f"fixture exceeded {timeout} seconds")
                if now >= next_storage:
                    size = 0
                    try:
                        for path in directory.rglob("*"):
                            try:
                                if not path.is_symlink() and path.is_file():
                                    size += path.stat().st_size
                            except OSError:
                                pass
                    except OSError:
                        pass
                    peak_storage = max(peak_storage, size)
                    next_storage = now + 1
                sleep(.05)
        except BaseException:
            interrupted = True
            raise
        finally:
            found = sample()
            leaked = bool(found) and not interrupted and child.returncode == 0
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
                if not found:
                    break
                for pid in found:
                    try:
                        os.kill(pid, sig)
                    except ProcessLookupError:
                        pass
                deadline = monotonic() + (5 if sig == signal.SIGINT else 2)
                while found and monotonic() < deadline:
                    sleep(.05)
                    found = sample()
            if found:
                raise RuntimeError("fixture processes remain after cleanup")
            child.wait(timeout=2)
            if interrupted or child.returncode or leaked:
                log.seek(max(0, log.seek(0, os.SEEK_END) - 8192))
                tail = log.read().decode(errors="replace")
                tail = re.sub(r"(?i)\b(?:nsec1[0-9a-z]+|[0-9a-f]{64}|nostr [a-z0-9+/=]+)\b",
                              "[redacted]", tail)
                sys.stderr.write(tail)
            if leaked:
                raise RuntimeError("fixture exited successfully with live descendant processes")
            if not interrupted and child.returncode:
                raise RuntimeError(f"fixture exited with status {child.returncode}")
        log.seek(0)
        return log.read().decode(errors="replace"), {
            "seconds": round(monotonic() - started, 3),
            "peak_process_rss_kib": peak_rss,
            "peak_fixture_bytes_sampled": peak_storage,
        }


def require_markers(output, markers):
    evidence = []
    for marker in markers:
        found = re.search(marker, output, re.MULTILINE)
        if not found:
            raise RuntimeError(f"fixture omitted required positive marker {marker!r}")
        evidence.append(output[found.start():].splitlines()[0])
    return evidence


def fixtures(host, args):
    common = ["--host", host, "--native", args.native]
    config = ["--worker-config", args.worker_config] if host == "workerd" else []
    cli = ["--cli", args.cli]
    broker = ["--broker", args.broker]
    yield "iam_chat_browser", common + config + cli + ["--qualification","--profile"], {}, [
        r"^HAC17: paired chat$", r"^personal:", r"^one:", r"^all:",
        r"^simulated-cold:", r"^simulated-warm:", r"^HAC17: denied before worker spawn$",
        r"^HAC17: concurrent humans and signer wire isolation$",
    ]
    yield "iam_chat_attachments", common + config + cli + broker + ["--qualification","--profile"], {}, [
        r"^HAC17: broker chat exchange$", r"^HAC17: paired recording$", r"^chat exchange: \d+ bytes",
    ]
    yield "iam_artifact_exchange", common + config + cli + broker, {}, [
        rf"^{host}: \d+ bytes, broker upload",
    ]
    yield "iam_agent_sessions", common + config + ["--conversation-cli", args.conversation_cli, "--profile"], CONVERSATIONS, [
        rf"^{host}: signed worker session lifecycle passed$", r"^signed simulated coding turn cold",
        r"^HAC17: interrupted conversation restart and rollback$",
        r"^HAC17: conversation attachment timer$", r"^HAC17: signed conversation attachment delegation$",
    ]
    yield "iam_browser_recording", common + config, {}, [r"^audio: \d+ bytes", r"^video\+audio: \d+ bytes"]
    yield "ticket_ci_receipts", ["--sqlite", "--native", args.native] if host == "sqlite" else [], EVIDENCE, [
        r"^Evidence: retained across deadline and restart", r"^HAC17: evidence source holds$",
        *([r"^HAC17: storage-probe Worker variant$"] if host == "workerd" else []),
    ]


def build_inputs(args, stack):
    directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="h17-b-", dir=TEMP_BASE)))
    env = fixture_environment(directory)

    def compile_command(*command):
        output, profile = bounded(command, env, directory, max(args.timeout, 600))
        print(json.dumps({"build": command[0], **profile}), flush=True)
        return output

    for crate in ("native", "cli"):
        compile_command("cargo", "build", "--locked", "--manifest-path", f"crates/{crate}/Cargo.toml",
                        "--bin", "tixology-native" if crate == "native" else "tix")
    output = compile_command("cargo", "test", "--locked", "--manifest-path", "crates/cli/Cargo.toml",
                             "--bin", "tix", "--no-run", "--message-format=json")
    harnesses = []
    for line in output.splitlines():
        if line.startswith("{"):
            artifact = json.loads(line)
            if artifact.get("executable") and artifact.get("profile", {}).get("test"):
                harnesses.append(artifact["executable"])
    if len(harnesses) != 1:
        raise RuntimeError("expected exactly one compiled CLI broker test harness")
    target = Path(env["CARGO_TARGET_DIR"]) / "debug"
    args.native = executable(target / "tixology-native")
    args.cli = args.conversation_cli = executable(target / "tix")
    args.broker = executable(harnesses[0])

    worker = ROOT / "crates/worker"
    # Build from the Worker manifest directory, while retaining the same
    # isolated HOME and offline package cache as the other build steps.
    bounded(["worker-build", "--release", "--locked"], env, directory,
            max(args.timeout, 600), cwd=worker)
    config = stack.enter_context(tempfile.NamedTemporaryFile(mode="w", suffix=".toml", dir=worker))
    source = (worker / "wrangler.toml").read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', "",
    )
    source += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "hac17-fixture"\n'
    source += '\n[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
    source += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
    source += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
    config.write(source)
    config.flush()
    args.worker_config = config.name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("native", "cli", "broker", "conversation-cli"):
        parser.add_argument("--" + option, type=executable)
    parser.add_argument("--worker-config", type=lambda path: str(Path(path).resolve(strict=True)))
    parser.add_argument("--timeout", type=int, default=300, help="Maximum seconds per fixture")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    existing = (args.native, args.cli, args.broker, args.conversation_cli, args.worker_config)
    if any(existing) and not all(existing):
        parser.error("supply --native, --cli, --broker, --conversation-cli, and --worker-config together")
    with ExitStack() as stack:
        if not any(existing):
            build_inputs(args, stack)
        for host in ("sqlite", "workerd"):
            for script, flags, toggles, markers in fixtures(host, args):
                with tempfile.TemporaryDirectory(prefix="h17-", dir=TEMP_BASE) as path:
                    directory = Path(path)
                    env = fixture_environment(directory)
                    env.update(toggles)
                    output, profile = bounded([sys.executable, "-B", str(ROOT / "qa" / (script + ".py")), *flags],
                                              env, directory, args.timeout)
                    evidence = require_markers(output, markers)
                    print(json.dumps({"host": host, "fixture": script, **profile, "evidence": evidence}), flush=True)
    print("HAC17 qualification infrastructure passed; collector qualification pending.", flush=True)


if __name__ == "__main__":
    main()
