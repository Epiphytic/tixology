"""Observe same-home native Codex plugin discovery with two vetted cache versions."""

import argparse
import errno
import fcntl
from contextlib import contextmanager
import json
import os
import pty
import select
import shlex
import struct
import subprocess
import termios
import tomllib
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from codex_hook_upgrade import (
    GitMarketplace, NEXT, ROOT, client, loopback_model, native_host, require_turn, stop_process,
)


def isolated_homes(root, env):
    root = root.resolve(strict=True)
    expected = {
        "HOME": root / "home", "CODEX_HOME": root / "codex",
        "XDG_CONFIG_HOME": root / "home/config", "XDG_DATA_HOME": root / "home/data",
        "XDG_CACHE_HOME": root / "home/cache", "XDG_STATE_HOME": root / "home/state",
    }
    if any(env.get(name) != str(path) or path.resolve() != path for name, path in expected.items()):
        raise ValueError("Codex fixture home and XDG settings must remain in the disposable root")


class SyntheticMarketplace(GitMarketplace):
    def command(self, args, check=True):
        for field, suffix in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"),
                              ("XDG_CACHE_HOME", "cache"), ("XDG_STATE_HOME", "state")):
            self.env.setdefault(field, str(self.root / "home" / suffix))
        self.env.setdefault("ALL_PROXY", "http://127.0.0.1:1")
        isolated_homes(self.root, self.env)
        config = self.home / "config.toml"
        if not config.exists():
            config.write_text('cli_auth_credentials_store = "file"\n')
        return super().command(args, check=check)

    def review(self, manifest, expected_status):
        """Use the fixture's own inspected native hashes in its disposable home."""
        isolated_homes(self.root, self.env)
        with client(self, "http://127.0.0.1:1/v1") as (send, _):
            hooks = inventory(send, self)
        assert {hook["sourcePath"] for hook in hooks} == {str(manifest)}
        assert all(hook["trustStatus"] == expected_status for hook in hooks)
        with (self.home / "config.toml").open("a") as config:
            for hook in hooks:
                assert hook["pluginId"] == "agent-turn@tixology"
                config.write(f'\n[hooks.state.{json.dumps(hook["key"])}]\n'
                             f'trusted_hash={json.dumps(hook["currentHash"].split("/")[0])}\n')


def inventory(send, fixture, plugin_id="agent-turn@tixology"):
    [entry] = send("hooks/list", {"cwds": [str(fixture.workspace)]}, 90)["data"]
    assert not entry["errors"] and entry["cwd"] == str(fixture.workspace)
    enabled = [hook for hook in entry["hooks"]
               if hook["enabled"] and (hook.get("pluginId") or "").startswith("agent-turn@")]
    assert enabled and all(hook["pluginId"] == plugin_id for hook in enabled)
    return enabled


@contextmanager
def cutover_module():
    original = list(sys.path)
    try:
        sys.path.insert(0, str(ROOT / "integrations/native-pool"))
        import plugin_cutover

        yield plugin_cutover
    finally:
        sys.path[:] = original


def process_trust(hooks, name="tixology"):
    with cutover_module() as module:
        values = {hook["key"].replace(f"agent-turn@{name}:", "agent-turn@tixology:", 1):
                  hook["currentHash"].split("/")[0] for hook in hooks}
        return ["-c", module.trusted_hooks(values, name)]


def host_command(frontend, url, options):
    common = [
        *options,
        "-c", 'model_provider="fixture"',
        "-c", 'model_providers.fixture.name="fixture"',
        "-c", f'model_providers.fixture.base_url="{url}"',
        "-c", "model_providers.fixture.request_max_retries=0",
        "-c", "model_providers.fixture.stream_max_retries=0",
        "-c", "analytics.enabled=false", "-c", "check_for_update_on_startup=false",
        "-c", 'web_search="disabled"', "-c", 'approval_policy="never"',
        "--sandbox", "read-only",
    ]
    if frontend == "exec":
        prefix = ["codex", "exec", "--ephemeral", "--skip-git-repo-check", "--json"]
    else:
        prefix = ["codex", "--no-daemon"]
    return [*prefix, *common, "Run pwd"]


def watched_python(fixture, manifest):
    directory = fixture.root / "witness-bin"
    directory.mkdir(exist_ok=True)
    log = directory / "calls"
    script = directory / "python3"
    target = manifest.parent.parent / "scripts/turn-update.py"
    script.write_text(
        "#!/bin/sh\n"
        f'if [ "$1" = {shlex.quote(str(target))} ]; then\n'
        f'  {shlex.quote(sys.executable)} "$@"\n'
        '  code=$?\n'
        f'  printf "%s %s\\n" "$2" "$code" >> {shlex.quote(str(log))}\n'
        '  exit "$code"\n'
        "fi\n"
        f'exec {shlex.quote(sys.executable)} "$@"\n'
    )
    script.chmod(0o700)
    return {**fixture.env, "PATH": f"{directory}:{fixture.env['PATH']}"}, log


def shell_hooks(log):
    return sorted(log.read_text().splitlines()) if log.exists() else []


def required_shell_hooks(log):
    return shell_hooks(log) == ["comments 0", "stop 0"]


def qualified_exec(fixture, options, env, log):
    log.unlink(missing_ok=True)
    with loopback_model() as (server, url):
        server.proceed.set()
        isolated_homes(fixture.root, env)
        try:
            result = subprocess.run(host_command("exec", url, options), cwd=fixture.workspace, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Codex exec timed out, model contact={server.requested.is_set()}") from None
        if result.returncode or not server.requested.is_set():
            raise RuntimeError(f"Codex exec exited {result.returncode}, model contact={server.requested.is_set()}, "
                               f"stdout bytes={len(result.stdout)}, stderr bytes={len(result.stderr)}")
    try:
        events = [json.loads(line) for line in result.stdout.splitlines()]
    except (ValueError, UnicodeError):
        raise RuntimeError("Codex exec did not return valid fixture events") from None
    assert any(event["type"] == "turn.completed" for event in events)
    assert required_shell_hooks(log), shell_hooks(log)
    return {"provider_request": True, "hooks": shell_hooks(log)}


def qualified_tui(fixture, options, env, log):
    isolated_homes(fixture.root, env)
    log.unlink(missing_ok=True)
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 48, 140, 0, 0))
    try:
        with loopback_model() as (server, url):
            server.proceed.set()
            with subprocess.Popen(host_command("interactive", url, options), cwd=fixture.workspace,
                                  env={**env, "TERM": "xterm-256color"}, stdin=slave, stdout=slave, stderr=slave
                                  ) as process:
                try:
                    deadline = perf_counter() + 24
                    while perf_counter() < deadline and process.poll() is None:
                        if select.select([master], [], [], 0.15)[0]:
                            try:
                                buffer = os.read(master, 65536)
                            except OSError as error:
                                if error.errno != errno.EIO:
                                    raise
                                break
                            if not buffer:
                                break
                            if b"\x1b[6n" in buffer:
                                os.write(master, b"\x1b[1;1R")
                        if required_shell_hooks(log):
                            break
                    if not server.requested.is_set() or not required_shell_hooks(log):
                        status = process.poll()
                        reason = "exited" if status is not None else "did not reach expected hooks"
                        raise RuntimeError(f"Codex TUI {reason}, status={status}, "
                                           f"model contact={server.requested.is_set()}, "
                                           f"hook calls={len(shell_hooks(log))}")
                finally:
                    if process.poll() is None:
                        stop_process(process, 5)
    finally:
        os.close(master)
        os.close(slave)
    return {"provider_request": True, "hooks": shell_hooks(log)}


def managed_preflight_discovery(fixture, plugin_id, options):
    isolated_homes(fixture.root, fixture.env)
    original = list(sys.path)
    try:
        sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
        from codex_preflight import probe_command

        command = probe_command(host_command("exec", "http://127.0.0.1:1/v1", options))
    finally:
        sys.path[:] = original
    with client(fixture, "http://127.0.0.1:1/v1", command=command) as (send, _):
        return selection(inventory(send, fixture, plugin_id))


def alias_probe(fixture, version, files, *, frontends):
    isolated_homes(fixture.root, fixture.env)
    with cutover_module() as module:
        name = module.alias(NEXT)
        release = fixture.root / "staged-release"
        archive = release / "cache/agent-turn" / version
        archive.parent.mkdir(parents=True)
        shutil.copytree(fixture.market / "integrations/agent-turn", archive)
        market = release / ".agents/plugins/marketplace.json"
        market.parent.mkdir(parents=True)
        market.write_bytes(module.marketplace_bytes(name, version))
    link = fixture.old.parents[4] / name
    link.symlink_to(release / "cache", target_is_directory=True)
    flags = [item for setting in (
        "plugins.agent-turn@tixology.enabled=false",
        f"plugins.agent-turn@{name}.enabled=true",
        f'marketplaces.{name}.source={json.dumps(str(release))}',
        f'marketplaces.{name}.source_type="local"',
    ) for item in ("-c", setting)]
    with client(fixture, "http://127.0.0.1:1/v1", overrides=flags) as (send, _):
        hooks = inventory(send, fixture, f"agent-turn@{name}")
    waiting = selection(hooks)
    [manifest] = {Path(hook["sourcePath"]) for hook in hooks}
    assert manifest.resolve() == archive / "hooks/hooks.json"
    fixture.check_cache(manifest, files)
    options = flags + process_trust(hooks, name)
    with client(fixture, "http://127.0.0.1:1/v1", overrides=options) as (send, _):
        reviewed = selection(inventory(send, fixture, f"agent-turn@{name}"))
    before = perf_counter()
    with native_host(fixture, overrides=options) as fresh:
        receipts = fresh()
    require_turn(receipts, manifest)
    report = {"waiting_for_review": waiting, "discovery": reviewed, "receipts": turn_receipts(receipts),
              "turn_ms": round((perf_counter() - before) * 1000, 2)}
    if frontends:
        env, log = watched_python(fixture, manifest)
        report["exec"] = qualified_exec(fixture, options, env, log)
        report["interactive"] = qualified_tui(fixture, options, env, log)
        report["managed_preflight"] = managed_preflight_discovery(fixture, f"agent-turn@{name}", options)
    fixture.check_cache(manifest, files)
    return report

def turn_receipts(receipts):
    return sorted(
        (hook["eventName"], Path(hook["sourcePath"]).parents[1].name, hook["status"])
        for hook in receipts if hook["eventName"] in {"postToolUse", "stop"}
    )


def selection(hooks):
    [manifest] = {Path(hook["sourcePath"]) for hook in hooks}
    version = json.loads((manifest.parent.parent / "plugin.json").read_text())["version"]
    assert manifest.parent.parent.name == version
    expected_hooks = json.loads(manifest.read_text())["hooks"]
    assert len(hooks) == sum(len(group["hooks"]) for groups in expected_hooks.values() for group in groups)
    return {"version": version, "source": manifest.relative_to(manifest.parents[5]).as_posix(),
            "trust": sorted({hook["trustStatus"] for hook in hooks}), "hooks": len(hooks)}


def staged_discovery(directory, *, frontends=False):
    fixture = SyntheticMarketplace(directory / "local-market", pinned=True)
    isolated_homes(fixture.root, fixture.env)
    observed = {"original_version": fixture.old.parent.parent.name,
                "codex_version": fixture.command(["codex", "--version"]).stdout.strip()}
    config_path = fixture.home / "config.toml"
    original_config = tomllib.loads(config_path.read_text())
    recorded = []
    with native_host(fixture, persistent=True, observe_thread=recorded.append) as original:
        require_turn(original(), fixture.old)
        current, files = fixture.publish(NEXT)
        observed["alias_fresh"] = alias_probe(fixture, current.parent.parent.name, files, frontends=frontends)
        require_turn(original(), fixture.old)
    after_alias = tomllib.loads(config_path.read_text())
    protected = ("hooks", "plugins", "marketplaces", "cli_auth_credentials_store")
    assert all(after_alias.get(key) == original_config.get(key) for key in protected)
    observed["other_config_changes"] = sorted(
        key for key in original_config.keys() | after_alias.keys() if original_config.get(key) != after_alias.get(key)
    )
    assert not current.exists(), "the staged alias changed the canonical cache"
    resumed_old = []
    with native_host(fixture, resume=recorded[0], observe_thread=resumed_old.append) as original:
        resumed_receipts = original()
        require_turn(resumed_receipts, fixture.old)
        observed["retained_resume_receipts"] = turn_receipts(resumed_receipts)

        def stage():
            shutil.copytree(fixture.market / "integrations/agent-turn", current.parent.parent)
            fixture.check_cache(current, files)
            before = perf_counter()
            with client(fixture, "http://127.0.0.1:1/v1") as (send, _):
                hooks = inventory(send, fixture)
            observed["fresh_app_server"] = selection(hooks)
            observed["discovery_ms"] = round((perf_counter() - before) * 1000, 2)
            observed["staged_version"] = current.parent.parent.name
            assert {hook["sourcePath"] for hook in hooks} == {str(current)}
            config = (fixture.home / "config.toml").read_bytes()
            old_inode = fixture.old.parent.parent.stat().st_ino
            staged_inode = current.parent.parent.stat().st_ino
            flags = process_trust(hooks)
            with client(fixture, "http://127.0.0.1:1/v1", overrides=flags) as (send, _):
                observed["reviewed_app_server"] = selection(inventory(send, fixture))
            before = perf_counter()
            with native_host(fixture, overrides=flags) as fresh:
                receipts = fresh()
            observed["fresh_receipts"] = turn_receipts(receipts)
            errors = [entry["text"] for hook in receipts for entry in hook.get("entries", [])
                      if entry.get("kind") == "error" and hook["eventName"] in {"postToolUse", "stop"}]
            observed["fresh_approval_failures"] = errors.count("plugin contents changed; hook approval required")
            observed["fresh_turn_ms"] = round((perf_counter() - before) * 1000, 2)
            assert config == (fixture.home / "config.toml").read_bytes()
            assert old_inode == fixture.old.parent.parent.stat().st_ino
            assert staged_inode == current.parent.parent.stat().st_ino
            fixture.check_cache(fixture.old, fixture.old_files)
            fixture.check_cache(current, files)

        receipts = original(stage)
        require_turn(receipts, fixture.old)
        observed["original_receipts"] = turn_receipts(receipts)
    assert recorded == resumed_old
    resumed = []
    with native_host(fixture, resume=recorded[0], observe_thread=resumed.append) as ordinary_resume:
        observed["ordinary_resume_receipts"] = turn_receipts(ordinary_resume())
    assert recorded == resumed
    assert not (fixture.home / "auth.json").exists()
    return observed


def qualified(report, *, frontends=False):
    old = report["original_version"]
    new = report["staged_version"]
    if old == new:
        return False

    def expected(version, status):
        return [("postToolUse", version, status), ("stop", version, status)]

    alias = report["alias_fresh"]
    if frontends or any(name in alias for name in ("exec", "interactive", "managed_preflight")):
        managed = alias.get("managed_preflight")
        discovery = alias["discovery"]
        source = discovery.get("source")
        if (
            not isinstance(managed, dict)
            or not source
            or discovery.get("version") != new
            or managed.get("source") != source
            or managed.get("version") != new
            or managed.get("trust") != ["trusted"]
        ):
            return False
    return (
        alias["receipts"] == expected(new, "completed")
        and alias["waiting_for_review"]["trust"] == ["untrusted"]
        and alias["discovery"]["trust"] == ["trusted"]
        and report["retained_resume_receipts"] == expected(old, "completed")
        and report["original_receipts"] == expected(old, "completed")
        and report["fresh_app_server"]["version"] == new
        and report["fresh_app_server"]["trust"] == ["modified"]
        and report["fresh_receipts"] == expected(new, "failed")
        and report["fresh_approval_failures"] == 2
        and report["ordinary_resume_receipts"] == expected(new, "failed")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frontends", action="store_true", help="Exercise real local exec and interactive TUI launches.")
    parser.add_argument("--require-canonical-adoption", action="store_true",
                        help="Require the canonical staged package to run in a fresh session as a negative control.")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="tix-codex-discovery-", dir="/tmp") as temporary:
        report = staged_discovery(Path(temporary), frontends=args.frontends)
    result = qualified(report, frontends=args.frontends)
    print(json.dumps({**report, "qualified": result}, sort_keys=True))
    if args.require_canonical_adoption:
        expected = [(event, report["staged_version"], "completed") for event in ("postToolUse", "stop")]
        return int(report["fresh_receipts"] != expected)
    return int(not result)


if __name__ == "__main__":
    raise SystemExit(main())
