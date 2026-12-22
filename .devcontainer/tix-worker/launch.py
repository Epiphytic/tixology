"""Run one Tix claim in an approved Podman image, outside the source checkout."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys


def run(*args, timeout=60, **kwargs):
    return subprocess.run(args, check=True, timeout=timeout,
                          stdout=subprocess.PIPE, **kwargs).stdout.decode().strip()


def agents(selection):
    supported = ["codex", "claude", "opencode", "agy", "gemini"]
    chosen = selection.split(",") if selection else [a for a in supported if shutil.which(a)]
    if any(a not in supported for a in chosen):
        raise ValueError("unknown agent")
    return chosen


def delivery(references, status, mode="build"):
    if mode in ("codex", "canary"):
        if references == ["codex-api"] and status == "ready":
            return "codex-api"
        raise ValueError("Codex requires the codex-api reference")
    if references == [] and status == "not_required":
        return False
    if references == ["worker-build-canary"] and status == "ready":
        return "worker-build-canary"
    raise ValueError("unready claim or unsupported consumer policy")


def engine_env():
    return {key: os.environ[key] for key in (
        "HOME", "PATH", "CONTAINER_CONNECTION", "XDG_RUNTIME_DIR", "TMPDIR"
    ) if key in os.environ}


def podman(*args, **kwargs):
    return run("podman", *args, env=engine_env(), **kwargs)


@contextmanager
def container(image, offline=False):
    if not re.fullmatch("[a-f0-9]{64}", image):
        raise ValueError("expected the approved local image ID")
    cid = podman("run", *(["--network=none"] if offline else []), "--detach", "--pull=never", "--cap-drop=all",
                 "--security-opt=no-new-privileges", "--user=ubuntu",
                 "--pids-limit=512", "--memory=4g", "--cpus=3",
                 "--entrypoint=/bin/sleep", image, "1800")
    if not re.fullmatch("[a-f0-9]{64}", cid):
        raise ValueError("invalid container receipt")
    try:
        yield cid
    finally:
        podman("rm", "--force", cid)


# The native connector clears the consumer environment and writes only to stdin.
# Restrict this probe to the synthetic 32-byte hex credential.
CONSUME = """
import json, subprocess, sys
command = (['--env', 'CODEX_HOME=/dev/shm/tix-codex', sys.argv[2], 'codex', 'login', '--with-api-key']
           if sys.argv[4] == 'codex-api' else [sys.argv[2], 'python3', '-I', '-c',
           'import re,sys;sys.exit(0 if re.fullmatch(b"[0-9a-f]{64}",sys.stdin.buffer.read(66).strip()) else 1)'])
subprocess.run([sys.argv[1], 'exec', '-i', *command],
               env=json.loads(sys.argv[3]), check=True, timeout=15)
"""


def reviewed(commit):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("expected a full commit SHA")
    if run("git", "remote", "get-url", "origin") not in {
        "https://github.com/Epiphytic/tixology.git", "git@github.com:Epiphytic/tixology.git"
    }:
        raise ValueError("use the official Tixology checkout")
    if run("git", "--no-replace-objects", "merge-base", commit, "refs/remotes/origin/main") != commit:
        raise ValueError("select a reviewed commit reachable from origin/main")


def verify_remote(host, image, cloud):
    if (cloud != "gcp" or not re.fullmatch(r"tix-[a-z0-9-]{1,58}[a-z0-9]", host or "")
            or not re.fullmatch("[0-9a-f]{64}", image or "")):
        raise ValueError("specify the GCP instance connection and full approved image ID")
    connections = json.loads(podman("system", "connection", "list", "--format=json"))
    matches = [c for c in connections if c["Name"] == host]
    if len(matches) != 1 or not matches[0]["URI"].startswith("ssh://"):
        raise ValueError("expected a named SSH Podman connection")
    if podman("info", "--format", "{{.Host.Hostname}}").split(".")[0] != host:
        raise ValueError("unexpected worker hostname")
    if podman("image", "inspect", "--format", "{{.Id}}", image).removeprefix("sha256:") != image:
        raise ValueError("unexpected worker image")


def solution(value):
    if len(value) > 32 or not re.fullmatch(r"(a *[+] *b|b *[+] *a)", value):
        raise ValueError("invalid synthetic patch")
    return value


def test_solution(image, expression):
    source = f"""def add(a, b):
    return {solution(expression)}
"""
    with container(image, offline=True) as cid:
        podman("exec", "-i", cid, "sh", "-ec",
               "mkdir /tmp/checkout && cd /tmp/checkout && cat > addition.py && "
               """python3 -c 'from addition import add; assert add(3,4)==7 and add(-5,2)==-3'""",
               input=source.encode())


def generate_solution(cid):
    podman("exec", "--env", "CODEX_HOME=/dev/shm/tix-codex", cid,
           "codex", "exec", "--ignore-user-config", "--ephemeral", "--skip-git-repo-check",
           "--sandbox", "read-only", "--output-last-message", "/dev/shm/answer",
           "Complete def add(a,b) for two integers. Return only the Python expression "
           "using the variables and one arithmetic operator. No tools or Markdown.",
           stderr=subprocess.DEVNULL, timeout=180)
    encoded = podman("exec", cid, "python3", "-I", "-c",
                     "print(open('/dev/shm/answer','rb').read(34).hex())")
    return solution(bytes.fromhex(encoded).decode("ascii").removesuffix("\n"))


def build(args):
    def readiness():
        receipt = json.loads(run("tix", "secrets", "claim-readiness", args.ticket,
                                 "--generation", args.generation, "--revision", args.revision))
        return delivery(refs, receipt["status"], args.mode)

    ticket = json.loads(run("tix", "read", args.ticket))
    refs = [item["reference"] for item in
            ticket["document"].get("secret_references", {}).get("effective", [])]
    required = readiness()
    reviewed(args.commit)
    source = subprocess.run(["git", "--no-replace-objects", "archive", "--format=tar", args.commit],
                            stdout=subprocess.PIPE, check=True, timeout=60).stdout
    def unpack(cid):
        podman("exec", "-i", cid, "sh", "-ec",
               "mkdir /home/ubuntu/source && tar -xf - -C /home/ubuntu/source",
               input=source)

    # Never execute repository build scripts in a container that received model credentials.
    if required:
        with container(args.image, offline=args.mode == "build") as cid:
            if args.mode in ("codex", "canary"):
                podman("exec", cid, "mkdir", "-m700", "/dev/shm/tix-codex")
            run("tix", "secrets", "fetch", required)
            try:
                run("tix", "secrets", "exec", required, "--",
                    sys.executable, "-I", "-c", CONSUME, shutil.which("podman"),
                    cid, json.dumps(engine_env()), required)
            finally:
                run("tix", "secrets", "evict")
            print("Credential delivered", flush=True)
            readiness()
            if args.mode in ("codex", "canary"):
                if args.mode == "canary":
                    expression = generate_solution(cid)
                else:
                    unpack(cid)
                    review_source(cid)
    if args.mode == "canary":
        readiness()
        test_solution(args.image, expression)
        readiness()
        print("Synthetic addition tests passed")
        return
    with container(args.image) as cid:
        readiness()
        unpack(cid)
        print(podman("exec", "-w", "/home/ubuntu/source", cid, "sh", "-ec",
                     "test $(id -u) -ne 0 && rustup --version && tix --version && "
                     "CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --bin tix -j 2 --manifest-path crates/cli/Cargo.toml && "
                     "crates/cli/target/debug/tix --version", timeout=1500))
        readiness()


def review_source(cid):
    try:
        print(podman("exec", "-w", "/home/ubuntu/source", "--env",
                     "CODEX_HOME=/dev/shm/tix-codex", cid, "codex", "exec",
                     "--ignore-user-config", "--ephemeral", "--skip-git-repo-check",
                     "--sandbox", "read-only",
                     "Review the Tix CLI build inputs and report likely build failures.",
                     timeout=180))
    finally:
        podman("exec", cid, "rm", "-rf", "/dev/shm/tix-codex")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ticket", required=True)
    parser.add_argument("--mode", choices=["build", "codex", "canary"], default="build")
    parser.add_argument("--cloud", choices=["local", "gcp"], default="local")
    parser.add_argument("--agents", help="Comma-separated CLIs. Defaults to supported CLIs on PATH.")
    parser.add_argument("--commit", default=run("git", "rev-parse", "HEAD"))
    parser.add_argument("--image", help="Approved local image ID. Otherwise build the reviewed profile.")
    parser.add_argument("--revision")
    parser.add_argument("--generation")
    parser.add_argument("--connection", help="Trusted SSH Podman connection named for the GCE instance")
    args = parser.parse_args()
    if args.mode == "canary":
        if not args.connection:
            parser.error("canary requires --connection")
        os.environ["CONTAINER_CONNECTION"] = args.connection
        verify_remote(args.connection, args.image, args.cloud)
    elif args.connection:
        parser.error("--connection requires canary mode")
    if args.generation:
        if not args.image or not args.revision:
            parser.error("inner worker requires image and work revision")
        build(args)
        return

    def signed(*command):
        return json.loads(run("tix", "session", "run", "--no-prompt", "--", "tix", *command))

    reviewed(args.commit)
    claim = signed("status", args.ticket)
    if claim["status"] != "claimed":
        parser.error("start from a claimed Tix task")
    generation = claim["generation"]
    revision = str(signed("why", args.ticket, "--worker-capabilities", "{}")["work_revision"])
    if args.revision and args.revision != revision:
        parser.error("work revision changed")
    signed("secrets", "claim-readiness", args.ticket, "--generation", generation,
           "--revision", revision)
    if not args.image:
        chosen = agents(args.agents)
        if args.mode == "codex" and "codex" not in chosen:
            parser.error("select the Codex CLI for the Codex worker")
        arch = podman("info", "--format", "{{.Host.Arch}}")
        arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(arch, arch)
        if arch not in ("arm64", "amd64"):
            parser.error("unsupported worker architecture")
        args.image = podman("build", "--quiet", "--layers", "--build-arg",
                            "TARGETARCH=" + arch, "--build-arg", "CLOUD=" + args.cloud,
                            "--build-arg", "AGENTS=" + " ".join(chosen),
                            str(Path(__file__).resolve().parents[2] / "integrations/agent-turn/skills/devcontainer-setup/assets"), timeout=1800).splitlines()[-1]
    os.execvp("tix", ["tix", "secrets", "session", args.ticket, generation, "--",
                      sys.executable, "-I", "-u", str(Path(__file__).resolve()),
                      "--ticket", args.ticket, "--generation", generation,
                      "--revision", revision, "--image", args.image, "--commit", args.commit,
                      "--mode", args.mode, "--cloud", args.cloud,
                      *(["--connection", args.connection] if args.connection else [])])


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
