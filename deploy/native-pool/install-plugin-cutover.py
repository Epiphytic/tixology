#!/usr/bin/env python3
"""Install native pool operator code and switch one stopped worker at a time."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading

DEPLOY = Path(__file__).resolve().parent
REPO = DEPLOY.parents[1]
SOURCE = REPO / "integrations/native-pool/plugin_cutover.py"
sys.path.insert(0, str(SOURCE.parent))
from plugin_cutover import (
    MARKER, PACKAGE, REVISION, VERSION, alias, enrolled_key, marketplace_bytes,
    package_files, read, release_paths, reviewed_hooks, selection, trusted_hooks,
    verify_release,
)

PATCH = DEPLOY / "plugin-cutover.patch"
HOOK_ALIAS_PATCH = DEPLOY / "plugin-hook-alias.patch"
SCRIPTS = ("plugin_runtime.py", "launch.py", "recover-slot.py", "bin/codex", "guardian.py")
TRACKED_PLUGIN = "integrations/agent-turn"
STATE = "plugin-cutover-operator"


@contextmanager
def operator_lock(pool):
    # The guardian uses this lock while it can create a launch or a recovery.
    with (pool / "guardian.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def publish(path, content, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as scratch:
        temporary = Path(scratch.name)
        try:
            scratch.write(content)
            scratch.flush()
            os.fsync(scratch.fileno())
            os.fchmod(scratch.fileno(), mode)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def verify_provider_handoffs(pool):
    for filename in ("provider-capacity-launch.json", "provider-capacity.json"):
        for record in sorted(pool.glob("slot-*/" + filename)):
            if record.resolve() != record:
                raise ValueError("unexpected provider record path")
            slot = record.parent
            evidence = read(record)
            guardian, _ = load_operator(pool)
            identity = guardian.selected(slot, int(slot.name.removeprefix("slot-")))
            status = guardian.signed_status(identity, evidence["ticket"])
            if status["id"] != evidence["ticket"]:
                raise ValueError("signed status differs from the captured ticket")
            if status["status"] == "claimed" and status["generation"] == evidence["generation"]:
                raise ValueError(f"provider recovery still needs original operator sources for {slot.name}")


def source_image(path):
    if path.resolve() != path:
        raise ValueError(f"unexpected operator source path: {path.name}")
    if not path.exists():
        return None
    return path.read_bytes(), path.stat().st_mode & 0o777


def patch_recovery(path):
    """Port the signer fence across the supported native recovery source variants."""
    original = path.read_bytes()
    imported = b"from detached_release import armed, signed_release\n"
    old_check = b"assert subprocess.check_output([tix,'pubkey'],text=True,stdin=subprocess.DEVNULL,timeout=6).strip()==exact['owner']\n"
    new_check = (
        b"expected=verify_broker(slot,tix)\n"
        b"if expected is None:\n"
        b"    expected=subprocess.check_output([tix,'pubkey'],text=True,stdin=subprocess.DEVNULL,timeout=6).strip()\n"
        b"if expected!=exact['owner'] or original.get('signer',expected)!=expected:\n"
        b"    raise SystemExit('recovery signer differs from the retained lease')\n"
    )
    if (original.count(imported) != 1 or original.count(old_check) != 1
            or b"from plugin_cutover import verify_broker" in original):
        raise ValueError("unsupported native recovery source for the cutover signer fence")
    path.write_bytes(original.replace(imported, imported + b"from plugin_cutover import verify_broker\n")
                     .replace(old_check, new_check))


def install_operator(pool, restore=False):
    state = pool / STATE
    digest = hashlib.sha256(PATCH.read_bytes()).hexdigest()
    if state.resolve() != state:
        raise ValueError("unexpected operator snapshot path")
    if restore and any(pool.glob("slot-*/" + MARKER)):
        raise ValueError("restore each selected slot before restoring the operator")
    if not state.exists():
        if restore:
            raise ValueError("original operator snapshot is missing")
        if os.path.lexists(pool / SOURCE.name):
            raise ValueError("unexpected existing cutover module")
        verify_provider_handoffs(pool)
        with tempfile.TemporaryDirectory(dir=pool, prefix=".cutover-operator-") as directory:
            stage = Path(directory) / STATE
            before, after = stage / "before", stage / "after"
            stage.mkdir(mode=0o700)
            for name in (".", "bin"):
                (before / name).mkdir(mode=0o700, exist_ok=True)
                (after / name).mkdir(mode=0o700, exist_ok=True)
            for name in SCRIPTS:
                source = pool / name
                if source.resolve() != source or not source.is_file():
                    raise ValueError("unexpected installed operator source")
                shutil.copy2(source, before / name)
                shutil.copy2(source, after / name)
            # Apply this fence by exact anchors because newer recovery sources
            # pin the status call's environment and import provider extensions.
            subprocess.run(["git", "apply", "--exclude=recover-slot.py", str(PATCH)], cwd=after, check=True)
            patch_recovery(after / "recover-slot.py")
            for name in SCRIPTS:
                shutil.copymode(before / name, after / name)
            shutil.copy2(SOURCE, after / SOURCE.name)
            (after / SOURCE.name).chmod(0o600)
            publish(stage / "patch.sha256", digest.encode())
            stage.replace(state)
    # The snapshot is the recovery record even if publication stopped midway.
    if ((state / "after" / SOURCE.name).read_bytes() != SOURCE.read_bytes()
            or (state / "patch.sha256").read_text() != digest):
        raise ValueError("operator recovery snapshot belongs to another installer")
    names = (SOURCE.name, *SCRIPTS)
    changes = []
    for name in reversed(names) if restore else names:
        path = pool / name
        previous = source_image(state / "before" / name)
        patched = source_image(state / "after" / name)
        installed = source_image(path)
        target = previous if restore else patched
        if installed != target:
            if installed not in (previous, patched):
                raise ValueError(f"installed operator source changed: {name}")
            changes.append((path, target))
    if changes:
        verify_provider_handoffs(pool)
    for path, target in changes:
        if target is None:
            path.unlink()
        else:
            publish(path, *target)


@contextmanager
def stopped(slot):
    if os.path.lexists(slot / "coordinator-reservation.json"):
        raise ValueError("the coordinator retains custody of this slot")
    pid_file = slot / "supervisor.pid"
    if pid_file.exists():
        pid = int(pid_file.read_text())
        if pid <= 1:
            raise ValueError("invalid supervisor process group")
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise ValueError("stop the worker at a verified clean handoff first")
    # New roster launchers also take a per-slot lock before opening a claim wait.
    with (slot / "launch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def archive_plugin(revision, destination):
    if not REVISION.fullmatch(revision):
        raise ValueError("supply the full reviewed Git commit")
    archive = subprocess.check_output(["git", "archive", revision, TRACKED_PLUGIN], cwd=REPO, timeout=20)
    with tempfile.TemporaryFile() as source:
        source.write(archive)
        source.seek(0)
        with tarfile.open(fileobj=source) as tar:
            for member in tar:
                relative = Path(member.name)
                if relative.parts[:2] != tuple(Path(TRACKED_PLUGIN).parts):
                    if member.isdir() and member.name.rstrip("/") == "integrations":
                        continue
                    raise ValueError("path outside the reviewed plugin")
                if ".." in relative.parts or not (member.isfile() or member.isdir()):
                    raise ValueError("invalid file in reviewed plugin")
                if member.isfile():
                    path = destination.joinpath(*relative.parts[2:])
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(tar.extractfile(member).read())
                    path.chmod(member.mode & 0o755)


def hook_listing(codex, home, overrides=()):
    env = {"HOME": str(home), "CODEX_HOME": str(home), "PATH": os.defpath}
    with subprocess.Popen([codex, "app-server", *overrides], cwd=home, env=env, text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as host:
        timer = threading.Timer(10, host.kill)
        timer.start()
        try:
            requests = [
                dict(id=1, method="initialize", params=dict(clientInfo=dict(name="plugin-cutover", version="1"))),
                dict(method="initialized"),
                dict(id=2, method="hooks/list", params=dict(cwds=[str(home)])),
            ]
            host.stdin.write("".join(json.dumps(item) + "\n" for item in requests))
            host.stdin.flush()
            for line in host.stdout:
                response = json.loads(line)
                if response.get("id") != 2:
                    continue
                [result] = response["result"]["data"]
                hooks = result["hooks"]
                if not hooks or result["errors"]:
                    break
                return hooks
            raise ValueError("Codex did not list the reviewed plugin hooks")
        finally:
            timer.cancel()
            host.kill()


def inspect_hooks(revision, codex):
    """Read hook hashes in a temporary cache with no worker configuration."""
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory).resolve()
        package = home / "package"
        archive_plugin(revision, package)
        version = read(package / "plugin.json")["version"]
        if not VERSION.fullmatch(version):
            raise ValueError("invalid reviewed plugin version")
        installed = home / PACKAGE / version
        installed.parent.mkdir(parents=True)
        package.replace(installed)
        (home / "config.toml").write_text(
            'cli_auth_credentials_store = "file"\n[plugins."agent-turn@tixology"]\nenabled = true\n'
        )
        hooks = hook_listing(codex, home)
        if any(hook["pluginId"] != "agent-turn@tixology"
               or Path(hook["sourcePath"]).resolve() != installed / "hooks/hooks.json"
               for hook in hooks):
            raise ValueError("Codex selected hooks outside the reviewed plugin")
        values = {hook["key"]: hook["currentHash"].split("/")[0] for hook in hooks}
        if len(values) != len(hooks):
            raise ValueError("Codex listed duplicate reviewed hook keys")
        reviewed_hooks(values, read(installed / "hooks/hooks.json"))
        flags = ["-c", trusted_hooks(values)]
        verified = hook_listing(codex, home, flags)
        if ({hook["key"] for hook in verified} != values.keys()
                or any(not hook["enabled"] or hook["trustStatus"] != "trusted" for hook in verified)):
            raise ValueError("Codex could not use the reviewed hook trust hashes")
        return values


def load_operator(pool):
    sys.path.insert(0, str(pool))
    # Use the installed helper after verifying both planned and published sources.
    return importlib.import_module("guardian"), importlib.import_module("plugin_runtime")


def verify_clean_handoff(slot, guardian, identity):
    bindings = []
    for path in sorted(slot.glob("loop/*/binding.json")):
        if path.resolve() != path or guardian.common.unsettled(guardian.common.inspect_outbox(path)):
            raise ValueError("settle the worker's retained binding before changing the plugin")
        binding = guardian.common.binding_snapshot(path)
        handoff = guardian.armed(path, binding)
        if handoff:
            binding.update(operation_id=handoff["operation_id"], revision=handoff["revision"])
        bindings.append(binding)
    active = slot / "active.json"
    if active.exists():
        previous = read(active)
        fields = ("ticket", "claim", "generation", "signer")
        if not any(all(binding.get(key) == previous.get(key) for key in fields) for binding in bindings):
            bindings.append(previous)
    for binding in bindings:
        if not guardian.idle_predecessor_settled(slot, identity, binding):
            raise ValueError("verify a signed clean handoff before changing the plugin")


def stage_release(slot, original, revision, trust_values):
    """Publish only an immutable package alias. Leave launch selection untouched."""
    name = alias(revision)
    with tempfile.TemporaryDirectory(dir=slot.parent, prefix=".stage-plugin-") as directory:
        stage = Path(directory) / name
        package = stage / "cache/agent-turn/package"
        archive_plugin(revision, package)
        version = read(package / "plugin.json")["version"]
        if not VERSION.fullmatch(version) or b'"--expected-signer"' not in (package / "scripts/agent-launch.py").read_bytes():
            raise ValueError("reviewed plugin does not implement the enrolled signer gate")
        reviewed_hooks(trust_values, read(package / "hooks/hooks.json"))
        subprocess.run(["git", "apply", str(HOOK_ALIAS_PATCH)], cwd=package, check=True)
        metadata = {
            key.replace("agent-turn@tixology:", f"agent-turn@{name}:", 1): value
            for key, value in trust_values.items()
        }
        publish(package / "native-pool-hook-trust.json", json.dumps(metadata, sort_keys=True).encode())
        files = package_files(package)
        release, link, destination = release_paths(slot, original, revision, version)
        if release.resolve() != release or link.parent.resolve() != link.parent:
            raise ValueError("unexpected symbolic link in the plugin cache path")
        manifest = stage / ".agents/plugins/marketplace.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_bytes(marketplace_bytes(name, version))
        package.rename(package.with_name(version))
        if release.exists():
            verify_release(release, destination, version, files)
        else:
            release.parent.mkdir(exist_ok=True)
            stage.replace(release)
        link.parent.mkdir(parents=True, exist_ok=True)
        if not os.path.lexists(link):
            link.symlink_to(release / "cache", target_is_directory=True)
        if not link.is_symlink() or link.resolve() != release / "cache":
            raise ValueError("plugin alias is already in use")
    return version, files


def activate(pool, slot, runtime, owner, revision, receipt, trust):
    if (slot / "pending-plugin-runtime.json").exists():
        raise ValueError("settle the existing pending plugin selection first")
    original, _, _ = runtime.original_runtime(pool, slot)
    trust_values = reviewed_hooks(read(trust))
    current = selection(slot)
    launch = dict(revision=revision, owner=owner, receipt=receipt,
                  original_home=str(original), hook_trust=trust_values)
    if current is not None and any(current.get(key) != value for key, value in launch.items()):
        raise ValueError("restore the previous selection before changing the cutover")
    version, files = stage_release(slot, original, revision, trust_values)
    launch.update(version=version, files=files)
    if current is None:
        publish(slot / MARKER, (json.dumps(launch, sort_keys=True) + "\n").encode())
    elif current != launch:
        raise ValueError("restore the previous selection before changing the cutover")


def admitted(pool, guardian, number):
    slot = pool / f"slot-{number}"
    if (number not in guardian.builder_numbers(pool) or slot.resolve() != slot
            or not (slot / "work").is_dir() or (slot / "work").resolve() != slot / "work"):
        raise ValueError("invalid enrolled slot worktree")
    return slot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("install-operator")
    commands.add_parser("restore-operator")
    hooks = commands.add_parser("inspect-hooks")
    hooks.add_argument("reviewed_revision")
    hooks.add_argument("--codex", default=shutil.which("codex"))

    stage = commands.add_parser("stage", help="stage a reviewed package without changing the worker launch selection")
    stage.add_argument("slot", type=int)
    stage.add_argument("reviewed_revision")
    stage.add_argument("reviewed_hook_trust", type=Path)

    upgrade = commands.add_parser("activate")
    upgrade.add_argument("slot", type=int)
    upgrade.add_argument("reviewed_revision")
    upgrade.add_argument("original_receipt")
    upgrade.add_argument("reviewed_hook_trust", type=Path)
    rollback = commands.add_parser("restore")
    rollback.add_argument("slot", type=int)
    args = parser.parse_args()
    if args.action == "inspect-hooks":
        if not args.codex:
            parser.error("provide the Codex executable with --codex")
        print(json.dumps(inspect_hooks(args.reviewed_revision, str(Path(args.codex).resolve())), sort_keys=True))
        return
    pool = args.pool.resolve(strict=True)
    with operator_lock(pool):
        if args.action in ("install-operator", "restore-operator"):
            install_operator(pool, restore=args.action == "restore-operator")
        else:
            guardian, runtime = load_operator(pool)
            slot = admitted(pool, guardian, args.slot)
            if args.action == "stage":
                original_runtime = getattr(runtime, "original_runtime", None)
                if not callable(original_runtime):
                    raise ValueError("Install the native pool cutover operator before staging a release")
                home, _, _ = original_runtime(pool, slot)
                trust = reviewed_hooks(read(args.reviewed_hook_trust))
                stage_release(slot, home, args.reviewed_revision, trust)
                return
            with stopped(slot):
                marker = slot / MARKER
                current = selection(slot)
                if args.action == "restore" and current is None:
                    return
                receipt = args.original_receipt if args.action == "activate" else current["receipt"]
                owner = enrolled_key(slot, receipt)
                identity = guardian.selected(slot, args.slot, verify_plugin=False)
                if identity["public_key"] != owner or guardian.signed_command(identity, "pubkey") != owner:
                    raise ValueError("the selected worker broker differs from the enrollment receipt")
                verify_clean_handoff(slot, guardian, identity)
                if args.action == "activate":
                    activate(pool, slot, runtime, owner, args.reviewed_revision,
                             receipt, args.reviewed_hook_trust)
                else:
                    marker.unlink()


if __name__ == "__main__":
    main()
