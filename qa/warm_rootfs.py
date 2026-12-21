"""Build a disposable ARM64 fixture archive. Supply a private scratch directory."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

BASE = "index.docker.io/library/python@sha256:251373b7c475f5f42f495b820558fab766b6fda7965d759d25db2f27ebbcc617"
CLIENTS = [
    ("opencode", "opencode",
     "https://github.com/anomalyco/opencode/releases/download/v2.4.6/opencode-linux-arm64.tar.gz",
     "80cc40d5e38bdd55b70582cb640b94a2f66d336868d3683d1265304119df65b1"),
    ("codex", "codex-aarch64-unknown-linux-musl",
     "https://github.com/openai/codex/releases/download/rust-v0.178.0/codex-aarch64-unknown-linux-musl.tar.gz",
     "bb12c2b70cfbdddf9a3026799980a02657e91bf295a94a1490b54f760b869dea"),
]


def add(archive, path, source, size):
    info = tarfile.TarInfo(path)
    info.mode = 0o755
    info.size = size
    archive.addfile(info, source)


def build(directory, probe):
    output = directory / "fixture.tar"
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        root = Path(temp)
        base = root / "base.tar"
        subprocess.run(["crane", "export", "--platform", "linux/arm64", BASE, str(base)],
                       env={"PATH": os.environ["PATH"], "HOME": temp, "DOCKER_CONFIG": temp},
                       check=True)
        with tarfile.open(base, "a") as archive:
            for name, member, url, digest in CLIENTS:
                local = directory / (name + ".tar.gz")
                if not local.exists():
                    local = root / local.name
                    urllib.request.urlretrieve(url, local)
                with local.open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                        raise ValueError(f"wrong {name} archive")
                    stream.seek(0)
                    with tarfile.open(fileobj=stream, mode="r:gz") as bundle:
                        entry = bundle.getmember(member)
                        if not entry.isfile():
                            raise ValueError(name)
                        add(archive, "usr/local/bin/" + name, bundle.extractfile(entry), entry.size)
            for dest, source in [("bin/warm_probe", probe),
                                 ("libexec/tix-fixture-init", Path(__file__).with_name("warm_init.py")),
                                 ("libexec/tix-assignment", Path(__file__).with_name("warm_fixture.py"))]:
                with source.open("rb") as stream:
                    add(archive, "usr/local/" + dest, stream, source.stat().st_size)
        os.link(base, output)
    return output


if __name__ == "__main__":
    print(build(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2])))
