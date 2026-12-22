"""Host execution after signed reservation and independent image qualification."""
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import selectors
import uuid
import subprocess
import tarfile
import tempfile
import time
from hashlib import sha256

import prebuild

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "ci_lock", HERE.parents[1]/"integrations/agent-turn/skills/ci-setup/ci_lock.py")
lock = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lock)
require = lock.require


def prepare(root, bundle, binding):
    """Recompute approvals and snapshot only the files declared by the approved tree."""
    source = bundle/"source.json"
    require(not source.is_symlink() and source.is_file() and not bundle.is_symlink())
    files, digest = lock.render(root, lock.parse(source.read_text(encoding="utf8")))
    lock.verify(bundle, files, digest, binding["approval"])
    doc = json.loads(files["ci.lock.json"])
    plan = doc["plan"]
    require(doc["plan_sha256"] == binding["execution_sha256"]
            and doc["policy_sha256"] == binding["policy_sha256"]
            and plan["platform"] == binding["platform"]
            and plan["tools"] == binding["tools"]
            and plan["image"].split("@")[1] == binding["image"]
            and lock.matches(r"[A-Za-z0-9._-]{1,128}", binding["run"]))
    selected = [c for c in plan["checks"] if c["check_id"] == binding["check"]]
    require(len(selected) == 1)
    check = selected[0]
    require(binding["request_check"] == dict(kind="command", check_id=check["check_id"],
                                             version=check["version"], argv=check["argv"]))
    require(type(binding["remaining"]) is int and check["timeout"] + 10 <= binding["remaining"])
    require(check["cwd"] == "." or any(name.startswith(check["cwd"]+"/")
                                      for name in plan["inputs"] | plan["fixtures"]))
    snapshot = io.BytesIO()
    with tarfile.open(fileobj=snapshot, mode="w") as tar:
        for name, meta in sorted((plan["inputs"] | plan["fixtures"]).items()):
            path = lock.relative(root, name)
            require(path.is_file() and path.stat().st_size + snapshot.tell() <= 64*1024*1024)
            data = path.read_bytes()
            require(lock.digest(data) == meta["sha256"])
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o755 if meta["executable"] else 0o644
            tar.addfile(entry, io.BytesIO(data))
    return dict(check, policy=doc["policy"], platform=plan["platform"], image=binding["image"],
                execution=doc["plan_sha256"], policy_sha256=doc["policy_sha256"], run=binding["run"]), snapshot.getvalue()


def create_args(plan, image_id):
    policy = plan["policy"]
    require(re.fullmatch("[0-9a-f]{64}", image_id) and policy["network"] == "none"
            and policy["clock"] == "source-date-epoch" and policy["seed"] == 0
            and not policy["test_refs"])
    # Only the constant bootstrap is shell code. No template or eval of plan fields.
    # The wrapper reports only genuine negative wait statuses. A marker
    # cannot turn any nonzero exit into a pass.
    wrapper = """import os, subprocess, sys
code = subprocess.call(sys.argv[1:], stdin=subprocess.DEVNULL)
if code != 0:
    os.write(2, b'\\x00TIXSIG' + bytes([max(0, -code)]))
if code < 0:
    code = 128 - code
sys.exit(code)
"""
    bootstrap = 'umask 022; tar -xf -; cd -- "$1"; shift; exec /usr/bin/env -i "$@"'
    env = dict(policy["env"], PATH="/opt/cargo/bin:/usr/local/bin:/usr/bin:/bin",
               HOME="/home/ci", CARGO_HOME="/opt/ci-cargo", RUSTUP_HOME="/opt/rustup",
               CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0")
    return ["create", "-i", "--init", "--http-proxy=false", "--network=none", "--read-only", "--pull=never",
            "--log-driver=none", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user=1001:1001", "--workdir=/workspace", "--tmpfs=/workspace:rw,exec,nosuid,nodev,size=2048m,mode=1777",
            "--hostname=tix-ci", "--platform="+plan["platform"], "--entrypoint=/bin/sh",
            "--label=tix.ci.run="+plan["run"], "--timeout="+str(plan["timeout"]),
            "--cpus="+str(policy["cpus"]), "--memory="+str(policy["memory_mib"])+"m",
            "--pids-limit="+str(policy["pids"]), image_id, "-ec", bootstrap, "ci",
            "/workspace/"+plan["cwd"], *[f"{k}={v}" for k, v in sorted(env.items())], "/usr/bin/python3", "-I", "-c", wrapper, *plan["argv"]]


def control(*args):
    return subprocess.check_output(["podman", *args], text=True, timeout=30,
                                   stderr=subprocess.DEVNULL).strip()


def stream(cid, data, timeout, emit, cancelled):
    deadline = time.monotonic() + timeout
    trailer = b""
    hashes = {name: sha256() for name in ("stdout", "stderr")}
    with tempfile.TemporaryFile() as source, selectors.DefaultSelector() as sel:
        source.write(data)
        source.seek(0)
        proc = subprocess.Popen(["podman", "start", "--attach", "--interactive", cid],
                                stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
            sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while sel.get_map() or proc.poll() is None:
                stopped = cancelled()
                if stopped or time.monotonic() >= deadline:
                    if trailer:
                        emit("stderr", trailer)
                    return ("cancelled" if stopped else "timeout"), {}
                for key, _ in sel.select(0.1):
                    chunk = os.read(key.fd, 65536)
                    if chunk:
                        if key.data == "stderr":
                            chunk, trailer = (trailer + chunk)[:-8], (trailer + chunk)[-8:]
                            if not chunk:
                                continue
                        emit(key.data, chunk)
                        hashes[key.data].update(chunk)
                    else:
                        sel.unregister(key.fileobj)
            marker = trailer.startswith(b"\x00TIXSIG") and len(trailer) == 8 and proc.returncode != 0
            if trailer and not marker:
                emit("stderr", trailer)
                hashes["stderr"].update(trailer)
            state = json.loads(control("inspect", "--format", "{{json .State}}", cid))
            if state["Running"] or state.get("OOMKilled") or state.get("Error"):
                return "infrastructure_error", {}
            code = state["ExitCode"]
            if code != proc.returncode or (code != 0 and not marker):
                return "infrastructure_error", {}
            if marker and code == 128 + trailer[-1]:
                code = -trailer[-1] if trailer[-1] else code
            return code, {key: h.hexdigest() for key,h in hashes.items()}
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()
            proc.stderr.close()


def recover(run_id, image_id, cid):
    """Resolve a pre-journaled nonce or ID, always remove by exact ID."""
    named = re.fullmatch("tix-ci-[0-9a-f]{32}", cid)
    require((named or re.fullmatch("[0-9a-f]{64}", cid)) and re.fullmatch("[0-9a-f]{64}", image_id))
    try:
        rows = json.loads(control("container", "inspect", cid))
    except subprocess.CalledProcessError:
        # A successful inventory distinguishes absence from a runtime outage.
        inventory = control("ps", "-a", "--no-trunc", "--format", "{{.ID}} {{.Names}}")
        if cid in inventory.split():
            raise
        return
    if named:
        require(len(rows) == 1 and rows[0]["Name"].lstrip("/") == cid)
        cid = rows[0]["Id"]
        require(re.fullmatch("[0-9a-f]{64}", cid))
    require(len(rows) == 1 and rows[0]["Id"] == cid and rows[0]["Image"] == image_id
            and rows[0]["Config"]["Labels"]["tix.ci.run"] == run_id)
    control("rm", "--force", "--time=0", "--volumes", cid)


def execute(plan, data, image_id, emit, cancelled, record=None, deadline=None):
    if cancelled():
        return dict(container="unstarted", exit_code=None, result="cancelled", outputs={})
    args = create_args(plan, image_id)
    name = "tix-ci-" + uuid.uuid4().hex
    if record is not None:
        record(plan["run"], image_id, name)
    try:
        cid = control("create", "--name="+name, *args[1:])
        require(re.fullmatch("[0-9a-f]{64}", cid))
    except Exception:
        recover(plan["run"], image_id, name)
        raise
    try:
        if record is not None:
            record(plan["run"], image_id, cid)
        if cancelled():
            return dict(container=cid, exit_code=None, result="cancelled", outputs={})
        require(deadline is None or time.monotonic()+plan["timeout"] < deadline)
        status, outputs = stream(cid, data, plan["timeout"], emit, cancelled)
        signal = -status if type(status) is int and status < 0 else None
        code = status if type(status) is int and status >= 0 else None
        result = status if code is None else ("passed" if code == 0 else "failed")
        if signal:
            result = "failed"
        identity = {key: plan[key] for key in ("execution", "policy_sha256", "check_id", "platform", "image")}
        return dict(container=cid, signal=signal, exit_code=code, result=result, outputs=outputs, identity=identity)
    finally:
        control("rm", "--force", "--time=0", "--volumes", cid)


def run(root, bundle, binding, image_id, emit, cancelled, record):
    """Inputs come from the trusted host, never from a ticket or the guest."""
    deadline = time.monotonic() + binding["remaining"]
    plan, data = prepare(root, bundle, binding)
    platform = plan["platform"].split("/")[1]
    require(prebuild.identity(prebuild.inspect(image_id), plan["image"], platform) == image_id)
    require(callable(record) and time.monotonic()+plan["timeout"] < deadline)
    return execute(plan, data, image_id, emit, cancelled, record, deadline)


def agree(left, right):
    for run in (left, right):
        if not isinstance(run, dict):
            return False
        identity = run.get("identity")
        outputs = run.get("outputs")
        if not (run.get("result") == "passed" and run.get("signal") is None
                and type(run.get("exit_code")) is int and run["exit_code"] == 0
                and isinstance(identity, dict) and isinstance(outputs, dict)
                and identity.get("platform") in ("linux/arm64", "linux/amd64")
                and lock.matches(r"[A-Za-z0-9._/-]{1,128}", identity.get("check_id"))
                and lock.matches(r"sha256:[0-9a-f]{64}", identity.get("image"))
                and set(outputs) == {"stdout", "stderr"}
                and all(lock.matches(r"[0-9a-f]{64}", value) for value in (
                    run.get("container"), identity.get("execution"),
                    identity.get("policy_sha256"), *outputs.values()))):
            return False
    return (left["container"] != right["container"] and left["identity"] == right["identity"]
            and left["outputs"] == right["outputs"])
