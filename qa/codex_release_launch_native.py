#!/usr/bin/env python3
"""Exercise the installed release selector on real Codex with disposable state."""

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, perf_counter
import tomllib
from unittest.mock import patch
from zipfile import ZipFile

import codex_hook_upgrade as native_fixture
from codex_hook_upgrade import loopback_model, next_message
from codex_staged_discovery import (
    ROOT, SyntheticMarketplace, client, inventory, native_host, qualified_tui, watched_python,
)
from test_codex_release_installer import FAKE_GH

sys.path.insert(0, str(ROOT / ".github/scripts"))
sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
import codex_release_launch as launcher
import codex_release_registry as registry
import post_release_codex_adoption as adoption

PRIOR = "d6df6ccfab6d86b03b2185119c850b777fd16ae0"


class HostedFixture(SyntheticMarketplace):
    # The fixture's Git configuration rewrites this source to its local repo.
    url = "https://github.com/Epiphytic/tixology.git"


def install_bundle(fixture, tag, commit):
    bundle = fixture.root / f"{tag}.zip"
    files = {}
    for entry in subprocess.check_output(["git", "ls-tree", "-rz", commit, "--", "integrations/agent-turn/"], cwd=ROOT).split(b"\0"):
        if not entry:
            continue
        meta, src = entry.decode().split("\t", 1)
        mode, kind, blob = meta.split()
        files[src.removeprefix("integrations/agent-turn/")] = (
            subprocess.check_output(["git", "cat-file", "blob", blob], cwd=ROOT),
            int(mode[3:], 8),
        )
    plugin = json.loads(files["plugin.json"][0])
    manifest = {
        "format": 1, "tag": tag, "commit": commit, "plugin_version": plugin["version"],
        "codex_versions": ["0.177.1", "0.177.4", "0.178.0", "0.179.0"],
        "files": {k: {"sha256": hashlib.sha256(v).hexdigest(), "mode": m} for k, (v, m) in files.items()},
    }
    with ZipFile(bundle, "x") as archive:
        archive.writestr("manifest.json", (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode())
        archive.writestr("stage.py", subprocess.check_output(["git", "show", f"{commit}:.github/scripts/stage_codex_release.py"], cwd=ROOT))
        for k, (v, _) in sorted(files.items()):
            archive.writestr("plugin/" + k, v)
    tools = fixture.root / "fixture-release-tools"
    tools.mkdir(exist_ok=True)
    github = tools / "gh"
    github.write_text(FAKE_GH)
    github.chmod(0o700)
    installed = fixture.root / "fixture-cli"
    env = {
        **fixture.env, "PATH": str(tools) + os.pathsep + fixture.env["PATH"],
        "BUNDLE": str(bundle), "TIX_INSTALL_DIR": str(installed), "CALLS": str(tools / "calls"),
        "FIXTURE_RELEASE_TAG": tag, "FIXTURE_RELEASE_COMMIT": commit, "RELEASE_CASE": "",
    }
    result = subprocess.run(["bash", ROOT / "setup.sh"], env=env, cwd=fixture.workspace,
                            capture_output=True, text=True, timeout=35)
    assert result.returncode == 0 and "Pending review" in result.stdout, result.stdout + result.stderr
    actual = subprocess.check_output([installed / "tix", "--version"], env=env, text=True).strip()
    assert actual == "tix " + tag[1:]
    return bundle


def advance_fixture_pending(fixture, host_version):
    # The successor writes a witness only if the existing host executes its code.
    new = fixture.root / "v1.2.4.zip"
    successor = "e" * 40
    with ZipFile(fixture.root / "v1.2.3.zip") as before, ZipFile(new, "x") as after:
        script = "scripts/turn-update.py"
        witness = fixture.root / "successor-hooks"
        probe = f"import sys\nwith open({str(witness)!r}, 'a') as log: print(sys.argv[1], file=log)\n"
        updated = probe.encode() + before.read("plugin/" + script)
        for entry in before.namelist():
            data = before.read(entry)
            if entry == "manifest.json":
                manifest = json.loads(data)
                manifest["files"][script]["sha256"] = hashlib.sha256(updated).hexdigest()
                data = json.dumps({**manifest, "tag": "v1.2.4", "commit": successor}).encode()
            elif entry == "plugin/" + script:
                data = updated
            after.writestr(entry, data)
    subprocess.run([sys.executable, "-B", ROOT / ".github/scripts/stage_codex_release.py",
                    fixture.home / "tixology-releases", new, "v1.2.4", successor, host_version],
                   check=True, stdout=subprocess.DEVNULL)
    return successor



def require_turn(hooks, manifest):
    assert hooks
    definitions = json.loads(manifest.read_bytes())["hooks"]
    events = [event for event in ("preToolUse", "postToolUse", "stop") if event[0].upper() + event[1:] in definitions]
    relevant = [hook for hook in hooks if hook["eventName"] in events]
    expected = Counter({event: sum(len(group["hooks"]) for group in definitions[event[0].upper() + event[1:]])
                        for event in events})
    assert Counter(hook["eventName"] for hook in relevant) == expected
    assert all(hook["status"] == "completed"
               and Path(hook["sourcePath"]).resolve() == manifest for hook in relevant)


class CompactionResponses(native_fixture.Responses):
    def do_POST(self):
        if self.path not in ("/v1/responses", "/v1/responses/compact") or self.headers.get("Authorization"):
            self.send_error(403)
            return
        json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.compacted = True
        if self.path.endswith("/compact"):
            data = json.dumps({
                "id": "fixture-compact", "object": "response.compaction", "created_at": 1,
                "output": [{"type": "compaction", "id": "fixture-summary", "encrypted_content": "opaque-fixture"}],
                "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)
            return
        item = {"id": "fixture-summary", "type": "message", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": "Fixture compact summary.", "annotations": []}]}
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for event, payload in [
            ("response.created", {"response": {"id": "fixture-compact"}}),
            ("response.output_item.done", {"item": item}),
            ("response.completed", {"response": {"id": "fixture-compact", "status": "completed", "output": []}}),
        ]:
            data = json.dumps({"type": event, **payload})
            self.wfile.write(f"event: {event}\ndata: {data}\n\n".encode())


def compact(fixture, session, args):
    with patch.object(native_fixture, "Responses", CompactionResponses), loopback_model() as (server, url):
        server.compacted = False
        with client(fixture, url, overrides=args) as (send, messages):
            thread = send("thread/resume", {"threadId": session, "cwd": str(fixture.workspace)}, 2)
            assert thread["thread"]["id"] == session
            send("thread/compact/start", {"threadId": session}, 3)
            deadline = monotonic() + 20
            while (message := next_message(messages, deadline)) is not None:
                if message.get("method") == "turn/completed":
                    assert message["params"]["turn"]["status"] == "completed"
                    assert server.compacted
                    return
    raise AssertionError("Codex did not acknowledge fixture compaction")


def release_bytes(state):
    return sum(path.stat().st_size for path in state.rglob("*")
               if path.is_file() and not path.is_symlink())


def exercise(root):
    # The synthetic home and its initial marketplace cache are owner-controlled.
    previous = os.umask(0o022)
    try:
        with patch.object(native_fixture, "PREVIOUS", PRIOR):
            fixture = HostedFixture(root / "fixture", pinned=False)
    finally:
        os.umask(previous)
    canonical = fixture.home / "config.toml"
    original = canonical.read_bytes()
    old_cache = fixture.inventory(fixture.old.parent.parent)
    scope = {"origin": "https://fixture.invalid", "project": "fixture", "signer": "1" * 64,
             "workspace": str(fixture.workspace)}
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    command = ["codex", "exec", "--json", "Run pwd"]
    host_version = launcher.running_version(command, fixture.env)
    with native_host(fixture) as canonical_turn:
        require_turn(canonical_turn(), fixture.old)

        def inspect_and_launch():
            current, files = fixture.publish(revision)
            assert not current.exists()
            readiness = fixture.command(["bash", ROOT / "setup.sh", "--check-codex-hooks"], check=False)
            assert readiness.returncode == 0, readiness.stderr
            guarded = launcher.select_launch(command, fixture.env, scope)
            assert guarded.selection is None and guarded.flags
            with native_host(fixture, overrides=guarded.flags) as second:
                require_turn(second(), fixture.old)
            fixture.check_cache(fixture.old, fixture.old_files)
            assert not current.exists()
            replacement.extend((current, files))

        replacement = []
        require_turn(canonical_turn(inspect_and_launch), fixture.old)
    current, files = replacement
    install_bundle(fixture, "v1.2.3", revision)
    before = perf_counter()
    hold = launcher.select_launch(command, fixture.env, scope)
    wait_ms = (perf_counter() - before) * 1000
    assert hold.selection is None
    assert canonical.read_bytes() == original
    assert fixture.inventory(fixture.old.parent.parent) == old_cache
    candidate = registry.reserve(fixture.home, scope=scope, codex_version=host_version)
    # Populate only this test home's native trust entries from native inventory.
    with client(fixture, "http://127.0.0.1:1/v1", overrides=[*hold.flags, *candidate.options]) as (send, _):
        hooks = inventory(send, fixture, candidate.plugin_id)
        assert all(item["trustStatus"] == "untrusted" for item in hooks)
        [catalog] = send("skills/list", {"cwds": [str(fixture.workspace)], "forceReload": True}, 91)["data"]
        package = candidate.hook_path.parents[1]
        skills = {entry["name"] for entry in catalog["skills"]
                  if Path(entry["path"]).resolve().is_relative_to(package) and entry["enabled"]}
        expected_skills = {"agent-turn:dashboard-invite", "agent-turn:phase-dependency-review",
                           "agent-turn:tix-knowledge"}
        assert expected_skills <= skills, skills
    with canonical.open("a") as config:
        for item in hooks:
            config.write(f'\n[hooks.state.{json.dumps(item["key"])}]\n'
                         f'trusted_hash={json.dumps(item["currentHash"].split("/")[0])}\n')
    registry.cancel(fixture.home, candidate.reference)
    trusted_config = canonical.read_bytes()

    with loopback_model() as (server, url):
        adoption_start = perf_counter()
        server.proceed.set()
        local_provider = (
            'model_provider = "adoption_fixture"\n'
            '[model_providers.adoption_fixture]\n'
            'name = "adoption fixture"\n'
            f'base_url = "{url}"\n'
        )
        canonical.write_bytes(local_provider.encode() + trusted_config)
        try:
            version = json.loads((candidate.hook_path.parents[1] / "plugin.json").read_bytes())["version"]
            evidence = adoption.fresh_session(fixture.home, fixture.workspace, fixture.env, scope,
                                              revision, version)
            assert server.requested.is_set()
            assert evidence["tool"] == "commandExecution"
            assert "agent-turn:record-findings" in evidence["skills"]
            assert {"sessionStart", "postToolUse", "stop"} <= set(evidence["hooks"])
            assert registry.session_receipt(fixture.home, evidence["session"]) is None
            assert evidence["manifest_sha256"] == registry.anchor(
                fixture.home / "tixology-releases", revision)["manifest_sha256"]
            assert fixture.inventory(fixture.old.parent.parent) == old_cache
        finally:
            canonical.write_bytes(trusted_config)
    print(f"Fresh release adoption probe with loopback provider: {(perf_counter() - adoption_start) * 1000:.2f} ms")

    before = perf_counter()
    selected = launcher.select_launch(command, fixture.env, scope)
    trusted_ms = (perf_counter() - before) * 1000
    assert selected.selection is not None
    recorded = []
    # A real native thread sends the event which records the exact session ID.
    with patch.dict(fixture.env, selected.env, clear=True):
        with native_host(fixture, overrides=selected.flags, persistent=True, observe_thread=recorded.append) as turn:
            require_turn(turn(), selected.selection.hook_path)
            successor = advance_fixture_pending(fixture, host_version)
            start = perf_counter()
            require_turn(turn(), selected.selection.hook_path)
            witness = fixture.root / "successor-hooks"
            assert witness.read_text().splitlines() == ["comments", "stop"]
            print(f"Live successor turn in same thread: {(perf_counter() - start) * 1000:.2f} ms")
    [session] = recorded
    saved = registry.session_receipt(fixture.home, session)
    assert saved == selected.selection.receipt
    assert json.loads((fixture.home / "tixology-releases/pending.json").read_bytes())["commit"] == successor
    pin = revision + ":" + saved["manifest_sha256"]
    fixed = launcher.select_launch(command, {**fixture.env, "TIXOLOGY_CODEX_RELEASE_PIN": pin}, scope)
    assert fixed.selection.receipt["commit"] == revision
    assert fixed.env["TIXOLOGY_CODEX_PIN"] == "1"
    assert fixed.selection.hook_path == selected.selection.hook_path
    assert registry.cancel(fixture.home, fixed.selection.reference)
    resumed = launcher.select_launch(["codex", "resume", session],
                                     {**fixture.env, "TIXOLOGY_CODEX_PIN": "1"}, scope)
    assert "--no-daemon" in resumed.flags
    assert resumed.selection.receipt["commit"] == revision
    assert resumed.selection.hook_path == selected.selection.hook_path
    with patch.dict(fixture.env, resumed.env, clear=True):
        app_server_flags = tuple(flag for flag in resumed.flags if flag != "--no-daemon")
        compact(fixture, session, app_server_flags)
        assert registry.session_receipt(fixture.home, session)["commit"] == revision
        with native_host(fixture, overrides=app_server_flags, resume=session) as turn:
            require_turn(turn(), resumed.selection.hook_path)
    assert registry.session_receipt(fixture.home, session)["commit"] == revision
    assert witness.read_text().splitlines() == ["comments", "stop"]
    assert trusted_config == canonical.read_bytes()
    assert fixture.inventory(fixture.old.parent.parent) == old_cache
    failed = registry.reserve(fixture.home, scope=scope, codex_version=host_version)
    assert failed.receipt["commit"] == successor
    holds, _ = launcher.marketplace_guard(fixture.home)
    assert not launcher.review_native(command, fixture.env, scope, failed, hold_options=holds)
    registry.reject(fixture.home, failed.reference)
    assert registry.cancel(fixture.home, failed.reference)

    retained = fixture.home / "tixology-releases"
    before_cleanup = release_bytes(retained)
    retired = registry.collect(fixture.home)
    assert f"release-{successor}" in retired["removed"], retired
    assert f"release-{revision}" in retired["retained"], retired
    after_cleanup = release_bytes(retained)
    assert after_cleanup < before_cleanup
    rolled_back = launcher.select_launch(command, fixture.env, scope)
    assert rolled_back.selection.receipt["commit"] == revision

    [native_source] = {Path(hook["sourcePath"]) for hook in hooks}
    assert native_source.resolve() == selected.selection.hook_path
    alias_env, hook_log = watched_python(fixture, native_source)
    # An ordinary, unbound terminal must not use a Tix CLI or produce
    # assigned-session activity even though the reviewed hooks execute.
    mock_bin = fixture.root / "ordinary-no-tix"
    mock_bin.mkdir(mode=0o700)
    attempted = mock_bin / "invoked"
    fake_tix = mock_bin / "tix"
    fake_tix.write_text('#!/bin/sh\ntouch "$FIXTURE_FORBIDDEN_TIX_CALL"\nexit 99\n')
    fake_tix.chmod(0o700)
    alias_env.update(PATH=str(mock_bin) + os.pathsep + alias_env["PATH"], FIXTURE_FORBIDDEN_TIX_CALL=str(attempted))
    assert trusted_config == canonical.read_bytes()
    qualified_tui(fixture, rolled_back.flags, alias_env, hook_log)
    assert not attempted.exists()
    assert not (Path(alias_env["XDG_STATE_HOME"]) / "tixology/action-outbox").exists()
    before_tui = tomllib.loads(trusted_config.decode())
    after_tui = tomllib.loads(canonical.read_text())
    fields = ("hooks", "plugins", "marketplaces", "cli_auth_credentials_store")
    assert all(before_tui.get(key) == after_tui.get(key) for key in fields)
    assert not list(selected.selection.hook_path.parents[1].rglob("__pycache__"))
    alias_files = fixture.inventory(rolled_back.selection.hook_path.parents[1])
    with patch.dict(fixture.env, rolled_back.env, clear=True):
        with native_host(fixture, overrides=rolled_back.flags) as active_alias:
            require_turn(active_alias(fixture.explicit_upgrade), rolled_back.selection.hook_path)
        fixture.check_cache(rolled_back.selection.hook_path, alias_files)
    assert not fixture.old.exists()
    fixture.check_cache(current, files)
    print("Verified agent-turn 0.29.0 hooks during setup and guarded startup, "
          "and alias hooks during native marketplace upgrade.")
    print(f"Retained release state: {before_cleanup} bytes before collection, {after_cleanup} bytes after")
    print(f"Codex {host_version} native holds/review {wait_ms:.2f} ms / {trusted_ms:.2f} ms; "
          "fresh and exact resumed hooks completed; canonical Git source and cache preserved")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="codex-installed-release-") as temp:
        exercise(Path(temp))
