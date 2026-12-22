"""Qualify the archive projection on the local Durable Object schema."""
import argparse
from pathlib import Path
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory

from run import ROOT, worker
from signing import OPERATOR, build_signer
from workflow_rework_profile import signed


def exercise(signer):
    directory = ROOT / "crates/worker"
    subprocess.run(
        ["worker-build", "--release", "--locked", "--out-dir", "build/archive-projection",
         "--features", "storage-probe"],
        cwd=directory, check=True,
    )
    config = (directory / "wrangler.toml").read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', "",
    ).replace('main = "build/worker/shim.mjs"', 'main = "build/archive-projection/worker/shim.mjs"')
    config += '\n[[r2_buckets]]\nbinding = "ARCHIVE_PROJECTION_FIXTURE"\nbucket_name = "archive-projection-fixture"\n'
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings:
        settings.write(config)
        settings.flush()
        with TemporaryDirectory(prefix="tix-archive-projection-") as state, worker(
                state, config=Path(settings.name)) as origin:
            project = "/projects/archive-projection"
            signed(origin, signer, "POST", project + "/bootstrap", {"recipient": OPERATOR}, expect=201)
            result = signed(origin, signer, "POST", project + "/_archive-projection-probe", {})
            assert result["original_bytes"] > 6000, result
            assert 0 < result["hot_bytes"] < result["original_bytes"] // 4, result
            print(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signer", type=Path)
    exercise(parser.parse_args().signer or build_signer())
