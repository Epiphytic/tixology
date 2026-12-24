"""Exercise the operator CLI with local stand-ins and real OpenSSH signatures."""
import fcntl
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
import unittest

import receipt
import subscription


MODELS = {"codex":"example", "claude":"opus", "antigravity":"gemini-pro-orchestrator-neon"}


class Dispatch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.trace = self.root/"calls"
        self.policy = self.root/"private-policy"
        self.image = "a"*64
        self.expires = int(time.time()) + 900
        self.install("tix", """
case "$*" in
    credentials*) echo '{"public_key":"u","project":"dev"}' ;;
    *' status '*) echo '{"status":"claimed","claimant":"u","generation":"g","id":"t","expires_at":%d}' ;;
    *' why '*) echo '{"work_revision":1}' ;;
    *' claim-readiness '*) echo '{"status":"not_required"}' ;;
    *) exit 1 ;;
esac""" % self.expires)
        self.install("codex", """
case "$1" in
    login) echo 'Logged in using ChatGPT' ;;
    exec) echo READY ;;
esac""")
        self.install("agy", """echo '{"status":"SUCCESS","num_turns":1,"response":"READY"}'""")
        self.install("claude", """
case "$1" in
    auth) echo '{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty"}' ;;
    *) echo '{"is_error":false,"result":"READY","modelUsage":{"claude-opus-5":{}}}' ;;
esac""")
        self.install("podman", "cat >/dev/null")
        key = self.root/"result"
        subprocess.run(["ssh-keygen","-qt","ed25519","-N","","-f",key], check=True)
        self.pin = " ".join(key.with_suffix(".pub").read_text().split()[:2])
        (self.root/"image").write_text(self.image)

    def install(self, name, body):
        script = self.root/name
        script.write_text(f"#!/bin/sh\necho {name} >> {shlex.quote(str(self.trace))}\n"+body+"\n")
        script.chmod(0o700)

    def invoke(self, provider, *, background=False, **changes):
        self.trace.write_text("")
        policy = dict(user="u", tenant="dev", generation="g", task="t", revision=1,
                      expires=self.expires, capacity=1, host="local", provider=provider,
                      model=MODELS[provider], receipt_key=self.pin)
        policy.update(changes)
        self.policy.write_text(json.dumps(policy))
        self.policy.chmod(0o600)
        # Use an isolated account home for the slot file and native home checks.
        entry = """
import os, pwd, runpy, signal, sys
signal.signal(signal.SIGINT, signal.default_int_handler)
from pathlib import Path
from types import SimpleNamespace
pwd.getpwuid = lambda uid: SimpleNamespace(pw_dir=os.environ["HOME"], pw_name="fixture")
sys.argv.pop(0)
sys.path.insert(0, str(Path(sys.argv[0]).parent))
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        command = [sys.executable,"-B","-c",entry,subscription.__file__,"--ticket","t","--model",MODELS[provider],
                   "--require-receipt","--policy",self.policy,"--host","worker","--image",self.image,
                   "--ssh-config","private-config","test_subscription.py"]
        env = dict(PATH=str(self.root)+os.pathsep+os.environ["PATH"],
                   HOME=str(self.root))
        if background:
            return subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        return subprocess.run(command, capture_output=True, timeout=15, env=env)

    def denied(self, run, reason):
        self.assertEqual(run.returncode, 2, run.stderr[-200:])
        self.assertFalse(run.stdout)
        self.assertIn(reason, run.stderr)
        self.assertNotIn(b"private-", run.stderr)
        self.assertNotIn(b"Traceback", run.stderr)

    def test_denial_before_provider(self):
        self.install("ssh", "exit 1")
        for provider in MODELS:
            for change in (dict(mode="cloud"), dict(mode="api"), dict(permissions=["shell"]),
                           dict(dangerously_skip_permissions=True)):
                with self.subTest(provider=provider, change=change):
                    self.denied(self.invoke(provider, **change), b"unsupported_mode")
                    self.assertFalse(self.trace.read_text())

    def test_distinct_policies_same_task(self):
        self.install("ssh", "exit 255")
        marker = self.root/"started"
        self.install("codex", f"""
if [ "$1" = login ]; then echo 'Logged in using ChatGPT'; exit; fi
touch {shlex.quote(str(marker))}
n=0
while test -f {shlex.quote(str(marker))} && test "$n" -lt 100; do
    sleep 0.05
    n=$((n+1))
done
echo READY""")
        with self.invoke("codex", background=True) as owner:
            for _ in range(100):
                if marker.exists() or owner.poll() is not None:
                    break
                time.sleep(0.01)
            self.assertTrue(marker.exists())
            self.policy = self.root/"alternate"
            self.denied(self.invoke("claude"), b"task is in use")
            self.assertFalse(self.trace.read_text())
            tix = self.root/"tix"
            original = tix.read_text()
            tix.write_text(original.replace('"project":"dev"', '"project":"other"'))
            self.denied(self.invoke("claude", tenant="other"), b"ssh_unavailable")
            tix.write_text(original)
            marker.unlink()
            owner.communicate(timeout=6)
        self.denied(self.invoke("claude"), b"ssh_unavailable")

    def test_serial_recovery_and_signed_evidence(self):
        contexts = set()
        for provider in MODELS:
            with self.subTest(provider=provider):
                with self.policy.open("a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    self.denied(self.invoke(provider), b"policy is in use")
                    self.assertFalse(self.trace.read_text())
                self.install("ssh", "echo private-error >&2; exit 255")
                self.denied(self.invoke(provider), b"ssh_unavailable")
                self.install("ssh", "echo private-invalid-receipt")
                self.denied(self.invoke(provider), b"receipt_invalid")
                worker = f"""
import sys, shlex
from pathlib import Path
sys.path.insert(0, {str(subscription.HERE)!r})
import receipt
args = shlex.split(sys.argv[-1])[-4:]
sys.stdout.buffer.write(receipt.execute(Path({str(self.root)!r}), args, sys.stdin.buffer.read()))
"""
                self.install("ssh", shlex.join([sys.executable, "-B", "-c", worker])+' "$@"')
                run = self.invoke(provider)
                self.assertEqual(run.returncode, 0, run.stderr[-200:])
                result = json.loads(run.stdout)
                receipt.verify(self.pin, result["statement"], result["signature"].encode())
                context = json.loads(self.policy.read_text())
                for field in ("capacity", "host", "receipt_key"):
                    del context[field]
                digest = receipt.digest(receipt.canonical(context))
                self.assertEqual(result["statement"]["context_sha256"], digest)
                contexts.add(digest)
                used = set(self.trace.read_text().split())
                self.assertEqual(used, {"tix","ssh","podman", "agy" if provider=="antigravity" else provider})
        self.assertEqual(len(contexts), len(MODELS))
        self.install("podman", f"cat >/dev/null; chmod -x {shlex.quote(str(self.root/'tix'))}")
        self.denied(self.invoke("claude"), b"claim_recheck_failed")


    def test_malformed_pin_denied_before_preflight(self):
        self.denied(self.invoke("codex", receipt_key="bad"), b"receipt_invalid")
        self.assertFalse(self.trace.read_text())

    def test_provider_and_transport_errors(self):
        for body, reason in (("exit 2", b"worker_failed"),
                             ("kill -HUP $PPID; sleep 0.2", b"Outcome unknown"),
                             ("kill -TERM $PPID; sleep 0.2", b"Outcome unknown"),
                             ("kill -INT $PPID; sleep 0.2", b"Outcome unknown"),
                             ("printf %2000s x", b"receipt_invalid")):
            with self.subTest(reason=reason):
                self.install("ssh", body)
                self.denied(self.invoke("codex"), reason)
        for body, reason in (("echo not-ready", b"unexpected_response"),
                             ("echo private-rate-limit rate limit >&2; exit 1", b"rate_limit")):
            with self.subTest(reason=reason):
                self.install("codex", 'if [ "$1" = login ]; then echo "Logged in using ChatGPT"; exit; fi\n'+body)
                self.denied(self.invoke("codex"), reason)
