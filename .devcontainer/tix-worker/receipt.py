"""SSH worker receipts for a reviewed, pinned subscription pilot."""
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import selectors
import shlex
import stat
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import subscription

NAMESPACE = "tix-subscription-container-v1"
MAX_INPUT = 2 * 1024 * 1024
MAX_RESPONSE = 1024


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate(pin):
    if (not isinstance(pin, str) or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", pin)
            or not base64.b64decode(pin.split()[1]).startswith(b"\0\0\0\x0bssh-ed25519\0\0\0 ")):
        raise ValueError("receipt_invalid")


def statement(args, data):
    mode, image, context, nonce = args
    if (mode not in ("python", "rust") or not 0 < len(data) <= MAX_INPUT
            or not all(re.fullmatch("[a-f0-9]{64}", v) for v in args[1:])):
        raise ValueError("invalid worker input")
    command = subscription.runner(image, mode == "rust")
    return dict(version=1, mode=mode, image=image, nonce=nonce, context_sha256=context,
                archive_sha256=digest(data), argv_sha256=digest(canonical(command)),
                outcome="container_exit_0")


def execute(root, args, data):
    body = statement(args, data)
    key = root/"result"
    info = key.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
            or (root/"image").read_text().strip() != body["image"]):
        raise ValueError("worker configuration mismatch")
    subprocess.run(subscription.runner(body["image"], body["mode"] == "rust"), input=data,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=130)
    return subprocess.check_output(["ssh-keygen", "-Y", "sign", "-f", key, "-n", NAMESPACE],
                                   input=canonical(body), stderr=subprocess.DEVNULL, timeout=5)


def verify(pin, body, signature):
    validate(pin)
    # ssh-keygen accepts trailing data. Return only the fixed Ed25519 SSHSIG armor.
    if not re.fullmatch(rb"-----BEGIN SSH SIGNATURE-----\n(?:[A-Za-z0-9+/]{70}\n){3}"
                        rb"[A-Za-z0-9+/=]{58}\n-----END SSH SIGNATURE-----\n", signature):
        raise ValueError("invalid worker receipt framing")
    with tempfile.TemporaryDirectory() as tmp:
        allowed, sig = Path(tmp)/"allowed", Path(tmp)/"signature"
        allowed.write_text("worker "+pin+"\n")
        sig.write_bytes(signature)
        result = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "worker",
                                 "-n", NAMESPACE, "-s", sig], input=canonical(body),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        if result.returncode:
            raise ValueError("worker receipt verification failed")


def exchange(command, data, timeout=150):
    with tempfile.TemporaryFile() as source, selectors.DefaultSelector() as poll:
        source.write(data)
        source.seek(0)
        with subprocess.Popen(command, stdin=source, stdout=subprocess.PIPE, bufsize=0,
                              stderr=subprocess.DEVNULL, env=subscription.model_env()) as child:
            try:
                deadline = time.monotonic()+timeout
                poll.register(child.stdout, selectors.EVENT_READ)
                reply = bytearray()
                while poll.select(max(0, deadline-time.monotonic())):
                    part = child.stdout.read(MAX_RESPONSE+1)
                    if not part:
                        status = child.wait(timeout=max(0, deadline-time.monotonic()))
                        if status:
                            raise ValueError("ssh_unavailable" if status == 255 else "worker_failed")
                        return bytes(reply)
                    reply.extend(part)
                    if len(reply) > MAX_RESPONSE:
                        raise ValueError("receipt_invalid")
                raise subprocess.TimeoutExpired(command, timeout)
            finally:
                if child.poll() is None:
                    child.kill()


def request(ssh, data, image, rust, policy):
    pin = policy["receipt_key"]
    validate(pin)
    context = {k:policy[k] for k in ("tenant","user","task","generation","revision","expires","provider","model")}
    args = ["rust" if rust else "python", image, digest(canonical(context)), secrets.token_hex(32)]
    body = statement(args, data)
    remote = ["python3", "-IB", ".local/lib/tix-worker/receipt.py", *args]
    signature = exchange([*ssh, shlex.join(remote)], data)
    try:
        verify(pin, body, signature)
    except ValueError:
        raise ValueError("receipt_invalid") from None
    return canonical(dict(statement=body, signature=signature.decode("ascii"))).decode()


if __name__ == "__main__":
    sys.stdout.buffer.write(execute(Path.home()/".config/tix-worker", sys.argv[1:],
                                    sys.stdin.buffer.read(MAX_INPUT+1)))
