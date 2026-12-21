"""Run the ARM64 worker image in a private Lima namespace. No cloud credentials."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

from elastic_image import checked, GUEST, inspect_archive, sha, DIGEST, VERSION

BOOT = "178e4a70e7a35e1dc7f3b5c319fb30dea8878a948d0ae7447756597871f12b7c"


def guest_config(image):
    return dict(vmType="vz", arch="aarch64", cpus=2, memory="3GiB", disk="10GiB",
                images=[dict(location=image.as_uri(), digest="sha256:" + BOOT)],
                mounts=[], ssh=dict(forwardAgent=False), propagateProxyEnv=False,
                networkOpts=dict(hostLoopback=False), containerd=dict(system=False, user=False),
                portForwards=[dict(guestIP="0.0.0.0", guestPortRange=[1, 65535], ignore=True)])


def private(path, data):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
    return path


def call(*args, data=None, stream=None, env=None, denied=False):
    result = subprocess.run(args, input=data, stdin=stream, stdout=subprocess.PIPE,
                            env=env, timeout=300)
    if denied:
        if result.returncode != 1 or result.stdout:
            raise ValueError("expected refusal")
    else:
        result.check_returncode()
    return result.stdout


def exercise(shell, controller, manifest, manifest_file, archive, root):
    shell("sh", "-ec", "sudo apt-get -qq update && sudo apt-get -qq -y --no-install-recommends "
          "install podman dbus-user-session uidmap fuse-overlayfs", data=b"")
    with archive.open("rb") as source:
        image = shell("podman", "import", "-", stream=source).decode().strip()
    instance = shell("podman", "run", "-d", "--network=none", "--read-only",
                     "--read-only-tmpfs=false", "--no-hosts", "--http-proxy=false",
                     "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128",
                     "--tmpfs=/state:rw,noexec,nosuid,nodev,mode=0700,size=4m",
                     image, "/usr/local/libexec/tix-fixture-init").decode().strip()

    def inside(*args, **kwargs):
        return shell("podman", "exec", "-i", instance, *args, **kwargs)

    state = "/state"
    control = root / "controller"
    control.mkdir(mode=0o700)
    controller_key = json.loads(call(controller, "keygen", "--state", control))["public_key"]
    guest_key = json.loads(inside(GUEST, "keygen", "--state", state))["public_key"]
    if guest_key == controller_key:
        raise ValueError("identity reuse")
    if VERSION[1:] not in inside("/usr/local/bin/tix", "--version").decode().split():
        raise ValueError("release version mismatch")
    inside("sh", "-ec", 'test "$(ls /sys/class/net)" = lo && test ! -e /root/.codex')
    pins = dict(controller=controller_key, resource_id=instance,
                fence=dict(project="tixology", provider="simulator", generation=1,
                           shortage="fixture", host_key=guest_key,
                           token=list(secrets.token_bytes(32)), definition=list(bytes.fromhex(sha(manifest_file)))),
                image_sha256=list(bytes.fromhex(manifest["image_sha256"])),
                runtime_sha256=list(bytes.fromhex(sha(manifest_file))),
                components={k: list(bytes.fromhex(v)) for k, v in manifest["components"].items()},
                capabilities=["linux", "arm64"])
    encoded = json.dumps(pins).encode()
    path = private(root / "pins.json", encoded)
    inside("sh", "-ec", "umask 077; cat >/state/pins.json", data=encoded)
    challenge = call(controller, "issue", "--state", control, "--pins", path)
    issued = private(root / "challenge.json", challenge)
    command = [GUEST, "answer", "--state", state, "--pins", "/state/pins.json"]
    proof = inside(*command, data=challenge)
    accepted = json.loads(call(controller, "verify", "--pins", path, "--challenge", issued, data=proof))
    if (accepted.get("verified") is not True or accepted["instance"] != instance
            or accepted["guest_public_key"] != guest_key):
        raise ValueError("proof mismatch")
    inside("sh", "-ec", "test -s /state/used")
    inside(*command, data=challenge, denied=True)
    # Successful reverification rules out expiry as the reason for refusal.
    call(controller, "verify", "--pins", path, "--challenge", issued, data=proof)
    shell("podman", "rm", "-f", instance)
    if shell("podman", "ps", "-aq").strip():
        raise ValueError("container remains")
    print("Verified release, network isolation, signed readiness, replay refusal and removal.")


def run(boot, directory, controller, manifest_digest):
    checked(boot, BOOT)
    manifest_file = directory / "manifest.json"
    checked(manifest_file, manifest_digest)
    manifest = json.loads(manifest_file.read_bytes())
    checked(controller, manifest["controller_sha256"])
    archive = directory / "worker.tar"
    checked(archive, manifest["image_sha256"])
    if (manifest["components"]["/usr/local/bin/tix"] != DIGEST
            or inspect_archive(archive, manifest["components"]) != manifest["components"]):
        raise ValueError("worker image drift")
    root = Path(tempfile.mkdtemp(prefix="te", dir="/private/tmp"))
    print(f"Private disposable Lima namespace {root}", flush=True)
    env = dict(PATH=os.environ["PATH"], LIMA_HOME=str(root / "vm"), HOME=str(root),
               USER=os.environ["USER"], TMPDIR=str(root))
    name = "tix-image"
    config = private(root / "guest.yaml", json.dumps(guest_config(boot)).encode())

    def lima(*args, **kwargs):
        return call("limactl", *args, env=env, **kwargs)

    def shell(*args, **kwargs):
        return lima("shell", "--workdir", "/tmp", name, "--", *args, **kwargs)

    try:
        lima("start", "--tty=false", "--name=" + name, config)
        exercise(shell, controller, manifest, manifest_file, archive, root)
    finally:
        # Remove signer material even when a guest has to be reconciled manually.
        for file in ("controller/key", "pins.json", "challenge.json"):
            (root / file).unlink(missing_ok=True)
        if (root / "vm" / name).exists():
            lima("delete", "--force", name)
        if (root / "vm" / name).exists() or lima("list", "--quiet").strip():
            raise ValueError("guest remains")
        shutil.rmtree(root)


if __name__ == "__main__":
    run(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:4]), sys.argv[4])
