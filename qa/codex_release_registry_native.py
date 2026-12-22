"""Exercise managed release references during native Codex marketplace refresh."""

import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from zipfile import ZipFile

from codex_hook_upgrade import NEXT, PREVIOUS
from codex_staged_discovery import SyntheticMarketplace, client
from test_codex_release_registry import SESSION, collect, finish, mark_good, remember_session, reserve, session_receipt
from test_codex_release_stage import stage

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
from codex_release_launch import PendingHookReview, marketplace_guard, review_native, running_version


class UnreviewedMarketplace(SyntheticMarketplace):
    def review(self, manifest, expected_status):
        # This test observes discovery and never writes native trust.
        assert expected_status == "untrusted"


def publish(fixture, tag, commit, files, host_version):
    path = fixture.root / "bundle.zip"
    path.unlink(missing_ok=True)
    version = json.loads(files[Path("plugin.json")][0])["version"]
    manifest = {"format": 1, "tag": tag, "commit": commit, "plugin_version": version,
                "codex_versions": [host_version], "files": {}}
    with ZipFile(path, "x") as archive:
        for name, (data, executable) in files.items():
            manifest["files"][name.as_posix()] = {"sha256": stage.digest(data),
                                                "mode": 0o755 if executable else 0o644}
            archive.writestr("plugin/" + name.as_posix(), data)
        archive.writestr("manifest.json", stage.encoded(manifest))
        archive.writestr("stage.py", "Called only through the local staging API")
    return stage.stage(fixture.home / "tixology-releases", path, tag, commit, host_version)


def observed(send, fixture, selection):
    [entry] = send("hooks/list", {"cwds": [str(fixture.workspace)]}, 90)["data"]
    assert not entry["errors"], entry
    hooks = [hook for hook in entry["hooks"] if hook["enabled"]]
    assert hooks and all(hook["pluginId"] == selection.plugin_id for hook in hooks), entry
    assert {Path(hook["sourcePath"]).resolve(strict=True) for hook in hooks} == {selection.hook_path}, hooks
    assert {hook["trustStatus"] for hook in hooks} == {"untrusted"}
    return len(hooks)


def exercise(directory):
    fixture = UnreviewedMarketplace(directory / "fixture", pinned=False)
    host_version = running_version(["codex"], fixture.env)
    config = fixture.home / "config.toml"
    original_config = config.read_bytes()
    scope = {"origin": "https://fixture.invalid", "project": "fixture",
             "signer": "1" * 64, "workspace": str(fixture.workspace)}

    def launch(resume=None):
        return reserve(fixture.home, scope=scope, codex_version=host_version, resume=resume)

    publish(fixture, "v1.2.3", PREVIOUS, fixture.old_files, host_version)
    # Only the ordinary startup below should refresh the Git marketplace.
    # Use the launcher's local checkout override for the live alias client.
    guard, _ = marketplace_guard(fixture.home)
    assert guard
    start = perf_counter()
    first = launch()
    elapsed = (perf_counter() - start) * 1000
    with client(fixture, "http://127.0.0.1:1/v1", overrides=guard + first.options) as (send, _):
        old_hooks = observed(send, fixture, first)
        # Native trust is deliberately untouched. These calls model a confirmed
        # launcher verdict and session pin after the inventory check.
        mark_good(fixture.home, first.reference)
        remember_session(fixture.home, first.reference, SESSION)
        refreshed, files = fixture.publish(NEXT)
        publish(fixture, "v1.3.0", NEXT, files, host_version)
        fixture.startup(refreshed)
        assert not fixture.old.exists() and refreshed.is_file()
        assert observed(send, fixture, first) == old_hooks

    newest = launch()
    with client(fixture, "http://127.0.0.1:1/v1", overrides=newest.options) as (send, _):
        new_hooks = observed(send, fixture, newest)
    assert newest.pending
    try:
        review_native(["codex"], fixture.env, scope, newest, hold_options=guard, pending_review=True)
    except PendingHookReview:
        pass
    else:
        raise AssertionError("native hook probe did not identify the staged alias awaiting review")
    resumed = launch(session_receipt(fixture.home, SESSION))
    assert resumed.hook_path == first.hook_path
    with client(fixture, "http://127.0.0.1:1/v1", overrides=resumed.options) as (send, _):
        assert observed(send, fixture, resumed) == old_hooks
    assert config.read_bytes() == original_config
    assert collect(fixture.home)["removed"] == []
    for selection in (newest, resumed, first):
        finish(fixture.home, selection.reference, retained=False)
    print(f"Codex {host_version} registry: old_hooks={old_hooks} new_hooks={new_hooks} reserve_ms={elapsed:.2f}")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="tix-codex-release-native-") as name:
        exercise(Path(name).resolve())
