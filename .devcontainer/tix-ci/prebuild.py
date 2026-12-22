"""Local Podman qualification of an immutable Tix CLI build environment."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERSION = "1.0.0"
PINS = {
    "arm64": ("aarch64", "ec565ecbb26759b2265a4b33ed5d94bd8424e478721cd05704344acc9d20b26a",
              "3d64d37498fc748543dd17ef3ab0c60dd0510c0c65b0fb3f11b149a1475190f9"),
    "amd64": ("x86_64", "a7467472fbc4fb7be24f8e81117e8bce9aafc26ab5a70b815de857544680d35d",
              "a006b4d1edd3900770ec274be02e8825f8aa82cf7d7e4a5fdbbd768c5c001984"),
}


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def identity(image, digest, arch):
    if (image["Digest"] != digest or not re.fullmatch("sha256:[a-f0-9]{64}", digest)
            or image["Architecture"] != arch or image["Os"] != "linux"
            or not re.fullmatch("[a-f0-9]{64}", image["Id"])):
        raise ValueError("image identity mismatch")
    return image["Id"]


def inspect(name):
    return json.loads(output("podman", "image", "inspect", name))[0]


def tree(folder):
    h = sha256()
    for p in sorted(folder.rglob("*")):
        if p.is_symlink():
            raise ValueError("unexpected link")
        if p.is_file():
            h.update(str(p.relative_to(folder)).encode()+b"\0")
            h.update(bytes([bool(p.stat().st_mode & 0o111)]))
            h.update(sha256(p.read_bytes()).digest())
    return h.hexdigest()


def profile(image_id, arch):
    if not re.fullmatch("[a-f0-9]{64}", image_id) or arch not in PINS:
        raise ValueError("invalid local profile")
    return dict(name="Tix CI", image="sha256:"+image_id, remoteUser="ci", containerUser="ci",
                workspaceMount="type=volume,target=/workspace", workspaceFolder="/workspace", updateRemoteUserUID=False,
                runArgs=["--platform=linux/"+arch, "--pull=never", "--network=none", "--read-only",
                         "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256",
                         "--timeout=1800", "--memory=1600m", "--cpus=2"])


def command(image_id):
    return ["podman", "run", "--rm", "-i", "--pull=never", "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=1001:1001",
            "--volume=/workspace", "--pids-limit=256", "--timeout=1800", "--memory=1600m", "--cpus=2", image_id,
            "sh", "-ec", "tar -xf - && CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo build --frozen -j1 --profile dev --manifest-path crates/cli/Cargo.toml --bin tix"]


def build(arch, commit):
    target, digest, binary = PINS[arch]
    base = "ghcr.io/epiphytic/tixology-ci@sha256:" + digest
    subprocess.run(["podman", "pull", "--policy=missing", base], check=True)
    identity(inspect(base), "sha256:"+digest, arch)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        tool = stage/"tix"
        subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                        "https://github.com/Epiphytic/tixology/releases/download/v1.49.2/tix-"
                        +target+"-unknown-linux-gnu", "-o", tool], check=True)
        if sha256(tool.read_bytes()).hexdigest() != binary:
            raise ValueError("unverified Tix binary")
        recipe = (HERE/"Containerfile").read_bytes()
        (stage/"Containerfile").write_bytes(recipe)
        output("cargo", "vendor", "--locked", "--versioned-dirs", "--manifest-path",
               "crates/cli/Cargo.toml", stage/"vendor", "--quiet")
        (stage/"config.toml").write_text('[source.crates-io]\nreplace-with="vendored"\n'
                                         '[source.vendored]\ndirectory="/opt/vendor"\n')
        inputs = tree(stage)
        for path in stage.rglob("*"):
            path.chmod(0o755 if path.is_dir() or path.stat().st_mode & 0o111 else 0o644)
        image_id = output("podman", "build", "-q", "--no-cache", "--network=none", "--pull=never",
                          "--timestamp=0", "--build-arg", "BASE="+base, stage).splitlines()[-1]
        image = inspect(image_id)
        identity(image, image["Digest"], arch)
        return dict(cargo=output("cargo", "--version"), podman=output("podman", "--version"), version=VERSION, commit=commit, base=base, platform=arch, inputs=inputs,
                    recipe=sha256(recipe).hexdigest(), binary=binary, image=image["Digest"],
                    image_id=image["Id"], lock=sha256((ROOT/"crates/cli/Cargo.lock").read_bytes()).hexdigest())


def prepare(receipt, arch, commit):
    if receipt.exists() or receipt.is_symlink():
        raise FileExistsError(receipt)
    info = build(arch, commit)
    with receipt.open("x") as stream:
        json.dump(info, stream, sort_keys=True)


def approved(receipt, expected, arch, commit):
    raw = receipt.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError("receipt mismatch")
    info = json.loads(raw)
    if (info["commit"], info["platform"], info["version"]) != (commit, arch, VERSION):
        raise ValueError("wrong checkout, platform or version")
    return identity(inspect(info["image_id"]), info["image"], arch)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=PINS)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--profile", type=Path, help="write an approved local Dev Container profile instead of running")
    parser.add_argument("--approved", help="independently approved SHA-256 of exact local receipt")
    args = parser.parse_args()
    commit = output("git", "rev-parse", "HEAD")
    if output("git", "status", "--porcelain", "--untracked-files=normal"):
        parser.error("use a clean checkout")
    if args.approved is None:
        if args.profile:
            parser.error("profile export requires approval")
        prepare(args.receipt, args.arch, commit)
    else:
        image_id = approved(args.receipt, args.approved, args.arch, commit)
        if args.profile:
            with args.profile.open("x") as stream:
                json.dump(profile(image_id, args.arch), stream, sort_keys=True)
            raise SystemExit(0)
        with tempfile.TemporaryFile() as source:
            subprocess.run(["git", "archive", commit], cwd=ROOT, stdout=source, check=True)
            source.seek(0)
            subprocess.run(command(image_id), stdin=source, check=True, timeout=1830)
