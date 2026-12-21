"""Package an isolated ARM64 simulator image from approved public inputs."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile

import warm_rootfs

TIX = "tix-aarch64-unknown-linux-gnu"
VERSION = "v1.45.0"
REVISION = "7dc4499730c5031331e68bc21787f805f77dbfad"
DIGEST = "691346f0967d397f9d245c3ba3b6492caf9ff7a5725838d0d80134e821aea67d"
REPO = "Epiphytic/tixology"
GUEST = "/usr/local/bin/tix-agent-bootstrap"
RUNTIME = ("/usr/local/bin/codex", "/usr/local/bin/opencode", "/usr/local/bin/warm_probe",
           "/usr/local/libexec/tix-fixture-init", "/usr/local/libexec/tix-assignment")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked(path, digest):
    if path.is_symlink() or not path.is_file() or sha(path) != digest:
        raise ValueError(f"wrong digest or path for {path.name}")


def release_binary(directory):
    path = directory / TIX
    if not path.exists():
        subprocess.run(["gh", "release", "download", VERSION, "--repo", REPO, "--dir", directory,
                        "--pattern", TIX], check=True)
    checked(path, DIGEST)
    result = subprocess.check_output([
        "gh", "attestation", "verify", path, "--repo", REPO,
        "--cert-identity", f"https://github.com/{REPO}/.github/workflows/release.yml@refs/heads/main",
        "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
        "--source-ref", "refs/heads/main", "--source-digest", REVISION,
        "--format", "json", "--jq",
        'any(.[]; .verificationResult.signature.certificate.runnerEnvironment == "self-hosted")',
    ], text=True)
    if result.strip() != "true":
        raise ValueError("missing release attestation")
    return path


def inspect_archive(path, expected):
    seen = set()
    found = {}
    parents = {str(parent) for path in (*expected, *RUNTIME)
               for parent in PurePosixPath(path).parents}
    with tarfile.open(path, "r:") as archive:
        for item in archive:
            parts = PurePosixPath(item.name).parts
            if item.name == "." and item.isdir():
                continue
            if not parts or parts[0] == "/" or ".." in parts or parts in seen:
                raise ValueError("duplicate or unsafe image path")
            seen.add(parts)
            name = "/" + "/".join(parts)
            if name in parents and not item.isdir():
                raise ValueError("component parent must be a directory")
            if name in ("/etc/machine-id", "/var/lib/dbus/machine-id") and item.size:
                raise ValueError("copied machine identity")
            if (name.startswith(("/home/", "/workspace/", "/tmp/", "/var/tmp/", "/var/lib/cloud/",
                                 "/etc/ssh/ssh_host_", "/run/secrets/"))
                    or (name.startswith("/root/") and name not in
                        {"/root/.python_history", "/root/.wget-hsts", "/root/.bashrc", "/root/.profile"})
                    or any(p in {".aws", ".ssh", ".codex", ".env", ".git", ".tixology"} for p in parts)):
                raise ValueError(f"unexpected state in image at {name}")
            if name in expected or name in RUNTIME:
                if not item.isfile() or not item.mode & 0o111:
                    raise ValueError("invalid executable in worker image")
                with archive.extractfile(item) as stream:
                    found[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if any(found.get(key) != value for key, value in expected.items()):
        raise ValueError("component mismatch")
    return found


def build(directory, probe, bootstrap, controller):
    if directory.stat().st_mode & 0o077 or directory.is_symlink():
        raise ValueError("use a private output directory")
    if (directory / "manifest.json").exists() or (directory / "worker.tar").exists():
        raise FileExistsError("refusing to replace existing build")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    binary = release_binary(directory)
    expected = {"/usr/local/bin/tix": DIGEST, GUEST: sha(bootstrap)}
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        root = Path(temp)
        archive = warm_rootfs.build(root, probe)
        with tarfile.open(archive, "a") as bundle:
            for name, source in [("/usr/local/bin/tix", binary), (GUEST, bootstrap)]:
                with source.open("rb") as stream:
                    warm_rootfs.add(bundle, name[1:], stream, source.stat().st_size)
        hashes = inspect_archive(archive, expected)
        if set(hashes) != set(expected).union(RUNTIME):
            raise ValueError("incomplete warm runtime")
        if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != revision:
            raise ValueError("checkout changed while packaging")
        compiler = subprocess.check_output(["rustc", "--version"], text=True).strip()
        manifest = {"schema": 1, "local_revision": revision, "rustc": compiler,
                    "controller_sha256": sha(controller),
                    "clients": {name: digest for name, _, _, digest in warm_rootfs.CLIENTS}, "platform": "linux/arm64", "base": warm_rootfs.BASE,
                    "tix": VERSION, "source": REVISION, "components": hashes,
                    "image_sha256": sha(archive)}
        out = directory / "worker.tar"
        meta = root / "manifest.json"
        meta.write_text(json.dumps(manifest, sort_keys=True))
        os.link(archive, out)
        try:
            os.link(meta, directory / "manifest.json")
        except BaseException:
            out.unlink()
            raise
    return out


if __name__ == "__main__":
    print(build(*map(Path, sys.argv[1:])))
