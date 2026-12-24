"""Run a native subscription turn locally and selected Python or Rust tests on a trusted SSH host."""

import argparse
import fcntl
import hashlib
import io
import json
import os
import pwd
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
LIMIT = 64 * 1024


def model_env():
    return dict(PATH=os.environ["PATH"], HOME=os.environ["HOME"], USER=pwd.getpwuid(os.getuid()).pw_name)


def local(*args, **kwargs):
    errors = subprocess.STDOUT if args[1:] == ("login", "status") else subprocess.DEVNULL
    if args[:2] == ("codex", "exec"):
        errors = subprocess.PIPE
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=errors,
                          timeout=180, **kwargs).stdout.strip()


def infer(model, prompt, *, capture=False):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}", model):
        raise ValueError("invalid model")
    with tempfile.TemporaryDirectory() as cwd:
        options = dict(cwd=cwd, env=model_env())
        # The native CLI can write login status on stderr.
        try:
            result = local("codex", "login", "status", **options)
        except subprocess.CalledProcessError:
            raise ValueError("login_required") from None
        if result != b"Logged in using ChatGPT":
            raise ValueError("login_required")
        command = ("codex", "exec", "--ephemeral", "--ignore-user-config", "--no-subagents",
                     "--disable", "shell_tool", "--disable", "unified_exec",
                     "--disable", "hooks", "--disable", "plugins",
                     "--skip-git-repo-check", "--sandbox", "read-only", "--model", model,
                     "-c", 'forced_login_method="chatgpt"', "-")
        if capture:
            result = subprocess.run(command, input=prompt, capture_output=True, timeout=60,
                                    check=True, **options)
            return result.stdout.strip(), result.stderr
        try:
            return local(*command, input=prompt, **options)
        except subprocess.CalledProcessError as error:
            raise ValueError(category(error)) from None


def source(root, name):
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*[.]py", name):
        raise ValueError("invalid module")
    return bounded_file(root / name)


def rust_source(root, name):
    if not re.fullmatch(r"crates/(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_-]+[.]rs", name):
        raise ValueError("select a Rust module under crates")
    # Keep each parent pinned during traversal, even if the worktree changes.
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        *parents, leaf = name.split("/")
        for part in parents:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        return bounded_file(leaf, directory)
    except OSError as error:
        raise ValueError("cannot open Rust module") from error
    finally:
        os.close(directory)


def bounded_file(path, directory=None):
    if not stat.S_ISREG(os.stat(path, dir_fd=directory, follow_symlinks=False).st_mode):
        raise ValueError("regular file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("regular file required")
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("module too large")
    return data


def runner(image, rust=False):
    if not re.fullmatch("[a-f0-9]{64}", image):
        raise ValueError("expected full image ID")
    flags = ["podman", "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--user=ubuntu", "--cap-drop=all", "--security-opt=no-new-privileges",
            "--memory=2g", "--cpus=2", "--pids-limit=128", "--timeout=120",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=256m", "--workdir=/tmp"]
    if rust:
        return flags + [
            "--tmpfs=/work:rw,nosuid,nodev,exec,size=128m,mode=1777",
            "-i", "--entrypoint=/bin/sh", image, "-ec",
            "tar -xf - && rustc --test --edition=2024 module.rs -o /work/tests && "
            "/work/tests --color never > results && "
            "grep -Eq '^test result: ok[.] [1-9][0-9]* passed; 0 failed;' results"]
    return flags + [
            "-i", "--entrypoint=/bin/sh", image, "-ec",
            "mkdir suite && cd suite && tar -xf - && python3 -B -c 'import unittest as u; "
            'suite=u.defaultTestLoader.discover("."); '
            "raise SystemExit(0 if suite.countTestCases() and "
            "u.TextTestRunner().run(suite).wasSuccessful() else 1)'"]


def claim(ticket):
    def signed(*args):
        return json.loads(local("tix", "session", "run", "--no-prompt", "--", "tix", *args))

    workspace = json.loads(local("tix", "credentials", "workspace"))
    status = signed("status", ticket)
    if status["status"] != "claimed" or status["claimant"] != workspace["public_key"]:
        raise ValueError("claim required")
    revision = signed("why", ticket)["work_revision"]
    ready = signed("secrets", "claim-readiness", ticket, "--generation", status["generation"],
                   "--revision", str(revision))
    if ready["status"] != "not_required":
        raise ValueError("pilot accepts only tasks without secret references")
    return {"user": workspace["public_key"], "tenant": workspace["project"], "task": status["id"],
            "generation": status["generation"], "expires": status["expires_at"], "revision": revision}


def dispatch(host, image, files, ssh_config, rust_test=None, *, policy=None):
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]{0,62}", host):
        raise ValueError("expected trusted SSH alias")
    if rust_test is not None:
        if files:
            raise ValueError("select only one Rust module")
        entries = {"module.rs": rust_source(HERE.parents[1], rust_test)}
    elif not 1 <= len(files) <= 20 or not any(f.startswith("test_") for f in files):
        raise ValueError("select a bounded suite with tests")
    else:
        entries = {name: source(HERE, name) for name in sorted(set(files))}
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        for name, data in entries.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    ssh = ["ssh", "-F", ssh_config, "-a", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
           "-oClearAllForwardings=yes", host]
    if policy is not None and "receipt_key" in policy:
        import receipt
        return receipt.request(ssh, payload.getvalue(), image, rust_test is not None, policy)
    result = subprocess.run([*ssh, shlex.join(runner(image, rust=rust_test is not None))],
                            timeout=150, env=model_env(), input=payload.getvalue(), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    if result.returncode:
        raise ValueError("ssh_unavailable" if result.returncode == 255 else "worker_failed")
    return hashlib.sha256(payload.getvalue()).hexdigest()


def check(ticket, model, policy):
    from placement import admit
    current = claim(ticket)
    if policy.get("revision") != current["revision"] or policy.get("capacity") != 1:
        raise ValueError("expected one slot and the approved revision")
    # The CLI holds both policy and local task locks across all calls.
    admit(policy, dict(current, provider=policy.get("provider"), model=model, host="local"),
          now=int(time.time()), active=0)


def native_policy(policy):
    if (policy.get("mode", "native") != "native" or "dangerously_skip_permissions" in policy
            or ("permissions" in policy and (policy.get("provider") != "antigravity"
                                             or policy["permissions"] != "auto"))):
        raise ValueError("unsupported_mode")


def turn(model, prompt, policy):
    native_policy(policy)
    if policy.get("provider") == "antigravity":
        from harness import orchestrator_turn
        return orchestrator_turn(model, prompt)
    if policy.get("provider") == "claude":
        from harness import claude_turn
        return claude_turn(model, prompt)
    if policy.get("provider", "codex") != "codex":
        raise ValueError("unsupported_provider")
    return infer(model, prompt)


def propose(ticket, model, files, instruction, policy):
    native_policy(policy)
    check(ticket, model, policy)
    if not 1 <= len(files) <= 8 or not instruction.strip():
        raise ValueError("select one to eight reviewed modules and a development instruction")
    parts = [b"Return proposed Python source only. No tools or Markdown.", instruction.encode()]
    for name in files:
        parts.extend([name.encode(), source(HERE, name)])
    answer = turn(model, b"\n".join(parts), policy)
    check(ticket, model, policy)
    if not answer or len(answer) > LIMIT:
        raise ValueError("unusable proposal or changed claim")
    return answer


def probe(model):
    return infer(model, b"Reply exactly READY. No tools.", capture=True)


def category(error):
    diagnostic = (error.stderr or b"").lower()
    for reason, markers in (
        ("invalid_key", (b"invalid_api_key",)),
        ("billing", (b"codex_byok_restricted_by_api_credit_promo", b"insufficient_quota")),
        ("missing_model", (b"model_not_found", b"model is not supported")),
        ("login_required", (b"token_expired", b"not logged in", b"refresh_token_expired")),
        ("rate_limit", (b"rate_limit_exceeded", b"rate limit", b"usage_limit_reached",
                        b"hit your usage limit")),
    ):
        if any(marker in diagnostic for marker in markers):
            return reason
    return "unclassified"


def public_reason(error):
    if isinstance(error, subprocess.TimeoutExpired):
        return "timeout"
    allowed = {"claim_recheck_failed", "turn_failed", "native_probe_failed", "unexpected_model", "unsupported_provider",
               "ssh_unavailable", "worker_failed", "receipt_invalid", "task is in use",
               "login_required", "timeout", "invalid_key", "billing", "missing_model",
               "rate_limit", "unclassified", "unexpected_response", "invalid_helper",
               "unsupported_mode", "stale", "helper_timeout", "helper_failed", "helper_interrupted"}
    return str(error) if type(error) is ValueError and str(error) in allowed else "admission_failed"


def allocate(ticket, model, policy):
    """Consume a fresh subscription check once, under the CLI's operator policy lock."""
    native_policy(policy)
    check(ticket, model, policy)
    if policy.get("provider", "codex") != "codex":
        raise ValueError("unsupported_mode")
    try:
        reply, diagnostic = probe(model)
    except subprocess.CalledProcessError as error:
        raise ValueError(category(error)) from None
    except subprocess.TimeoutExpired:
        raise ValueError("timeout") from None
    finished = time.monotonic()
    models = re.findall(rb"(?m)^model: ([^\r\n]+)", diagnostic)
    if reply != b"READY" or models != [model.encode()]:
        raise ValueError("unexpected_response")
    path = Path(policy.get("provisioner", ""))
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("invalid_helper")
    for item in (path.parent, path):
        info = item.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("invalid_helper")
    program = bounded_file(path)
    if not program.startswith(b"#!/bin/sh\n") or hashlib.sha256(program).hexdigest() != policy.get("sha256"):
        raise ValueError("invalid_helper")
    check(ticket, model, policy)
    if time.monotonic() - finished >= 15:
        raise ValueError("stale")
    # Use the verified bytes. A replacement at the original path must not run.
    with tempfile.TemporaryFile() as script:
        script.write(program)
        script.seek(0)
        interrupted = False

        def stop(*_):
            nonlocal interrupted
            interrupted = True

        previous = {}
        try:
            for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                previous[sig] = signal.signal(sig, stop)
            if interrupted:
                raise ValueError("helper_interrupted")
            with subprocess.Popen(["/bin/sh", f"/dev/fd/{script.fileno()}"], cwd=path.parent,
                                  env=model_env(), pass_fds=(script.fileno(),),
                                  start_new_session=True, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
                try:
                    deadline = time.monotonic() + 180
                    while not interrupted:
                        try:
                            status = child.wait(timeout=0.2)
                            break
                        except subprocess.TimeoutExpired:
                            if time.monotonic() >= deadline:
                                raise ValueError("helper_timeout") from None
                finally:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        # macOS may deny signals to a group of exiting processes.
                        if child.poll() is None:
                            child.kill()
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        if interrupted:
            raise ValueError("helper_interrupted")
    if status:
        raise ValueError("helper_failed")


def preflight(ticket, model, policy):
    native_policy(policy)
    check(ticket, model, policy)
    if policy.get("provider") == "antigravity":
        from harness import neon_ready
        neon_ready(model)
    elif turn(model, b"Reply exactly READY. No tools.", policy) != b"READY":
        raise ValueError("unexpected_response")
    check(ticket, model, policy)


def pilot(ticket, model, host, image, files, policy, ssh_config="/dev/null", rust_test=None):
    native_policy(policy)
    if policy.get("provider") == "antigravity":
        from harness import ORCHESTRATOR
        if model != ORCHESTRATOR:
            raise ValueError("unsupported_mode")
    if "receipt_key" in policy:
        import receipt
        receipt.validate(policy["receipt_key"])
    preflight(ticket, model, policy)
    result = dispatch(host, image, files, ssh_config, rust_test, policy=policy)
    try:
        check(ticket, model, policy)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, RecursionError):
        raise ValueError("claim_recheck_failed") from None
    return result


def task_slot(policy):
    # One byte range per tenant/task across all policies of this local account.
    scope = json.dumps([policy["tenant"], policy["task"]]).encode()
    offset = int.from_bytes(hashlib.sha256(scope).digest()[:7], "big")
    root = Path(pwd.getpwuid(os.getuid()).pw_dir)/".local/state/tixology"
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(root/"subscription.slots", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("invalid slot file")
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, offset)
        except (BlockingIOError, PermissionError):
            raise ValueError("task is in use") from None
        return os.fdopen(fd, "r+b")
    except BaseException:
        os.close(fd)
        raise


def run_cli(args, parser):
    with os.fdopen(os.open(args.policy, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as lock:
        info = os.fstat(lock.fileno())
        if info.st_uid != os.getuid() or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
            parser.error("expected a private operator policy")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("this policy is in use")
        policy = json.load(lock)
        if not isinstance(policy, dict):
            parser.error("expected a policy object")
        if args.require_receipt:
            if args.allocate or args.preflight or args.propose is not None:
                parser.error("--require-receipt applies only to remote tests")
            if "receipt_key" not in policy:
                parser.error("--require-receipt requires receipt_key in the operator policy")
        native_policy(policy)
        with task_slot(policy):
            if args.allocate:
                allocate(args.ticket, args.model, policy)
                print("provisioner_completed")
            elif args.preflight:
                preflight(args.ticket, args.model, policy)
                print("ready")
            elif args.propose:
                print(propose(args.ticket, args.model, args.files, args.propose, policy).decode())
            elif args.host and args.image and args.ssh_config:
                print(pilot(args.ticket, args.model, args.host, args.image, args.files, policy, args.ssh_config, args.rust_test))
            else:
                parser.error("give --propose or --host, --image and --ssh-config")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--propose", metavar="INSTRUCTION")
    mode.add_argument("--allocate", action="store_true")
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--rust-test", metavar="MODULE")
    parser.add_argument("--require-receipt", action="store_true",
                        help="Refuse unsigned dispatch if the policy omits receipt_key")
    parser.add_argument("--policy", required=True)
    parser.add_argument("--host")
    parser.add_argument("--image")
    parser.add_argument("--ssh-config")
    for key in ("ticket", "model"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("files", nargs="*")
    args = parser.parse_args()
    try:
        if not args.allocate:
            for sig in (signal.SIGHUP, signal.SIGTERM):
                signal.signal(sig, signal.default_int_handler)
        run_cli(args, parser)
    except KeyboardInterrupt:
        parser.error("interrupted. Outcome unknown. Inspect worker and provider inventory before retrying.")
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError, RecursionError) as error:
        reason = public_reason(error)
        guidance = {
            "claim_recheck_failed": "Outcome unknown. Discard the result and check the live claim.",
            "ssh_unavailable": "Check SSH connectivity and worker cleanup before retrying. Outcome unknown.",
            "timeout": "Check worker and provider inventory before retrying. Outcome unknown.",
            "worker_failed": "Inspect the worker and reproduce the tests locally before retrying.",
            "receipt_invalid": "Check the result pin, helper version and image. Keep verification enabled.",
        }
        if reason in ("helper_failed", "helper_timeout", "helper_interrupted"):
            parser.error(reason+" Outcome unknown. Check provider inventory before retrying.")
        parser.error((reason+" "+guidance.get(reason, "")).strip())
