"""Run the native marketplace migration in a disposable home only."""
from pathlib import Path
import tempfile
import tomllib
from unittest.mock import patch

from codex_hook_upgrade import GitMarketplace, PREVIOUS, NEXT, native_host, require_turn
from codex_release_registry_native import publish, running_version
import codex_hook_marketplace as tool


class Marketplace(GitMarketplace):
    def extract(self, revision):
        package = super().extract(revision)
        if revision == PREVIOUS:
            # Keep the small, known two-hook native receipt fixture. Include
            # the enrollment tool in the synthetic attested package.
            source = Path(tool.__file__)
            (package / "scripts" / source.name).write_bytes(source.read_bytes())
        return package


def exercise(root):
    fixture = Marketplace(root / "fixture")
    env = fixture.env
    version = running_version(["codex"], env)
    publish(fixture, "v1.2.3", PREVIOUS, fixture.old_files, version)
    path = fixture.home / "config.toml"

    def config():
        return tomllib.loads(path.read_text())

    before = config()
    with patch.object(tool, "UPSTREAM", fixture.url):
        tool.configure(fixture.home, env, enable=True)
        assert config()["marketplaces"]["tixology"]["source_type"] == "local"
        assert config()["hooks"] == before["hooks"]

        def upgrade():
            current, files = fixture.publish(NEXT)
            refreshed.append(current)
            publish(fixture, "v1.3.0", NEXT, files, version)
            with native_host(fixture) as second:
                require_turn(second(), fixture.old)
            attempt = fixture.command(["codex", "plugin", "marketplace", "upgrade", "tixology", "--json"],
                                      check=False)
            assert attempt.returncode != 0 and "not configured as a Git marketplace" in attempt.stderr
            fixture.check_cache(fixture.old, fixture.old_files)
            assert not current.exists()

        threads = []
        refreshed = []
        with native_host(fixture, persistent=True, observe_thread=threads.append) as turn:
            require_turn(turn(), fixture.old)
            require_turn(turn(upgrade), fixture.old)
        with native_host(fixture, resume=threads[0]) as turn:
            require_turn(turn(), fixture.old)
        assert config()["hooks"] == before["hooks"]
        tool.configure(fixture.home, env, enable=False)
        assert config()["marketplaces"] == before["marketplaces"]
        fixture.startup(refreshed=refreshed[0])
        assert not fixture.old.exists() and refreshed[0].is_file()
        assert config()["hooks"] == before["hooks"]
        # A fresh session must also work after a deliberate replacement.
        # Review only in this disposable home after the original host exits.
        fixture.review(refreshed[0], "modified")
        with native_host(fixture) as fresh:
            require_turn(fresh(), refreshed[0])
        assert not fixture.old.exists()
    print(f"Codex {version} preserved both native hook paths during concurrent refresh and exact resume")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
