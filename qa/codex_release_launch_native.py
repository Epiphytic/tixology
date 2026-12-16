#!/usr/bin/env python3
"""Exercise the installed release selector on real Codex with disposable state."""

from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch
from zipfile import ZipFile

from codex_staged_discovery import NEXT, ROOT, SyntheticMarketplace, client, inventory, native_host

sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
import codex_release_launch as launcher
import codex_release_registry as registry


class HostedFixture(SyntheticMarketplace):
    # The fixture's Git configuration rewrites this source to its local repo.
    url = "https://github.com/Epiphytic/tixology.git"


def publish(fixture, tag, commit):
    bundle = fixture.root / f"{tag}.zip"
    subprocess.run([sys.executable, "-B", ROOT / ".github/scripts/bundle_codex_release.py",
                    tag, commit, bundle], cwd=ROOT, check=True)
    subprocess.run([sys.executable, "-B", ROOT / ".github/scripts/stage_codex_release.py",
                    fixture.home / "tixology-releases", bundle, tag, commit, "0.177.4"], check=True)



def advance_fixture_pending(fixture):
    # Reuse the fixture package bytes under a second simulated stable identity.
    new = fixture.root / "v1.2.4.zip"
    successor = "e" * 40
    with ZipFile(fixture.root / "v1.2.3.zip") as before, ZipFile(new, "x") as after:
        for entry in before.namelist():
            data = before.read(entry)
            if entry == "manifest.json":
                data = json.dumps({**json.loads(data), "tag": "v1.2.4", "commit": successor}).encode()
            after.writestr(entry, data)
    subprocess.run([sys.executable, "-B", ROOT / ".github/scripts/stage_codex_release.py",
                    fixture.home / "tixology-releases", new, "v1.2.4", successor, "0.177.4"],
                   check=True, stdout=subprocess.DEVNULL)
    return successor



def require_turn(hooks, manifest):
    events = ("postToolUse", "stop")
    relevant = [hook for hook in hooks if hook["eventName"] in events]
    definitions = json.loads(manifest.read_bytes())["hooks"]
    expected = Counter({event: sum(len(group["hooks"]) for group in definitions[event[0].upper() + event[1:]])
                        for event in events})
    assert Counter(hook["eventName"] for hook in relevant) == expected
    assert all(hook["status"] == "completed"
               and Path(hook["sourcePath"]).resolve() == manifest for hook in relevant)


def exercise(root):
    fixture = HostedFixture(root / "fixture", pinned=False)
    canonical = fixture.home / "config.toml"
    original = canonical.read_bytes()
    old_cache = fixture.inventory(fixture.old.parent.parent)
    scope = {"origin": "https://fixture.invalid", "project": "fixture", "signer": "1" * 64,
             "workspace": str(fixture.workspace)}
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    publish(fixture, "v1.2.3", revision)
    fixture.publish(NEXT)

    command = ["codex", "exec", "--json", "Run pwd"]
    before = perf_counter()
    hold = launcher.select_launch(command, fixture.env, scope)
    wait_ms = (perf_counter() - before) * 1000
    assert hold.selection is None
    assert canonical.read_bytes() == original
    assert fixture.inventory(fixture.old.parent.parent) == old_cache
    candidate = registry.reserve(fixture.home, scope=scope, codex_version="0.177.4")
    # Populate only this test home's native trust entries from native inventory.
    with client(fixture, "http://127.0.0.1:1/v1", overrides=[*hold.flags, *candidate.options]) as (send, _):
        hooks = inventory(send, fixture, candidate.plugin_id)
        assert all(item["trustStatus"] == "untrusted" for item in hooks)
    with canonical.open("a") as config:
        for item in hooks:
            config.write(f'\n[hooks.state.{json.dumps(item["key"])}]\n'
                         f'trusted_hash={json.dumps(item["currentHash"].split("/")[0])}\n')
    registry.cancel(fixture.home, candidate.reference)
    trusted_config = canonical.read_bytes()

    before = perf_counter()
    selected = launcher.select_launch(command, fixture.env, scope)
    trusted_ms = (perf_counter() - before) * 1000
    assert selected.selection is not None
    recorded = []
    # A real native thread sends the event which records the exact session ID.
    with patch.dict(fixture.env, selected.env, clear=True):
        with native_host(fixture, overrides=selected.flags, persistent=True, observe_thread=recorded.append) as turn:
            require_turn(turn(), selected.selection.hook_path)
    [session] = recorded
    saved = registry.session_receipt(fixture.home, session)
    assert saved == selected.selection.receipt
    successor = advance_fixture_pending(fixture)
    assert json.loads((fixture.home / "tixology-releases/pending.json").read_bytes())["commit"] == successor
    resumed = launcher.select_launch(["codex", "resume", session], fixture.env, scope)
    assert "--no-daemon" in resumed.flags
    assert resumed.selection.receipt["commit"] == revision
    assert resumed.selection.hook_path == selected.selection.hook_path
    with patch.dict(fixture.env, resumed.env, clear=True):
        app_server_flags = tuple(flag for flag in resumed.flags if flag != "--no-daemon")
        with native_host(fixture, overrides=app_server_flags, resume=session) as turn:
            require_turn(turn(), resumed.selection.hook_path)
    assert registry.session_receipt(fixture.home, session)["commit"] == revision
    assert trusted_config == canonical.read_bytes()
    assert fixture.inventory(fixture.old.parent.parent) == old_cache
    assert not list(selected.selection.hook_path.parents[1].rglob("__pycache__"))
    print(f"Codex 0.177.4 native holds/review {wait_ms:.2f} ms / {trusted_ms:.2f} ms; "
          "fresh and exact resumed hooks completed; canonical Git source and cache preserved")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="codex-installed-release-") as temp:
        exercise(Path(temp))
