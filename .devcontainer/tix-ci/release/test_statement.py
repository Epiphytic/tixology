import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TOOL = Path(__file__).with_name("statement.py").resolve()
TAG = "v12.3.4"
HEAD = "f" * 40
PRIVATE = b'{"person":"CANARY@example.org","machine":"10.1.2.3","records":["/home/CANARY"]}'
NAMES = ["tix-agent-turn.zip"] + [
    f"tix-{arch}-{os_name}" for arch in ("aarch64", "x86_64")
    for os_name in ("apple-darwin", "unknown-linux-gnu")]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def put(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


class Statement(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.assets = self.root / "assets"
        self.archive = self.root / "archive"
        self.out = self.root / "out"
        self.public = self.out / "statement.json"
        self.assets.mkdir()
        self.archive.mkdir(mode=0o700)
        for name in NAMES:
            put(self.assets / name, name.encode())
        self.issuer, self.release = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.pin = self.release.public_key().public_bytes_raw()
        put(self.root / "key", self.release.private_bytes_raw())
        put(self.root / "issuer", self.issuer.public_key().public_bytes_raw())
        put(self.root / "pin", self.pin)
        put(self.archive / "original", PRIVATE)
        self.statement = dict(type="tix-release-approval-v1", repository="Epiphytic/tixology",
                              tag=TAG, commit=HEAD, sha256={n: sha(n.encode()) for n in NAMES})
        self.approve()

    def approve(self, **changes):
        receipt = dict(type="tix-private-export-v1", statement=self.statement,
                       original_sha256=sha(PRIVATE), role="organization-release",
                       release_key_sha256=sha(self.pin))
        receipt.update(changes)
        put(self.archive / "approval.sig", self.issuer.sign(encode(receipt)))

    def invoke(self, mode="export", ok=True, tag=TAG, repository=None):
        args = [sys.executable, "-I", "-B", TOOL, mode, tag, HEAD, "assets", "pin", "out"]
        if repository is not None:
            args += ["--repository", repository]
        if mode == "export":
            args += ["--archive", "archive", "--issuer", "issuer", "--key", "key"]
        result = subprocess.run(args, cwd=self.root, capture_output=True)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"" if ok else b"Release statement withheld.\n")

    def test_disposable_repository_isolation(self):
        disposable = "disposable-org/tixology-rehearsal"
        self.statement["repository"] = disposable
        self.approve()
        self.invoke(repository=disposable)
        envelope = json.loads(self.public.read_bytes())
        self.assertEqual(envelope["statement"]["repository"], disposable)
        self.invoke("verify", repository=disposable)
        self.invoke("verify", ok=False)
        self.invoke("verify", ok=False, repository="other-org/tixology-rehearsal")

    def test_independent_verification_and_retry(self):
        self.invoke()
        data = self.public.read_bytes()
        envelope = json.loads(data)
        self.assertEqual(set(envelope), {"statement", "signature"})
        self.assertEqual(envelope["statement"], self.statement)
        self.release.public_key().verify(bytes.fromhex(envelope["signature"]), encode(self.statement))
        self.assertEqual(data, encode(envelope))
        for leak in (b"CANARY", b"10.1.2.3", sha(PRIVATE).encode(), self.pin.hex().encode()):
            self.assertNotIn(leak, data)
        self.assertEqual(list(self.out.iterdir()), [self.public])
        audit = self.archive / (TAG + ".audit")
        self.assertEqual(audit.stat().st_mode & 0o777, 0o600)
        self.assertIn(sha(data).encode(), audit.read_bytes())
        self.public.unlink()
        self.invoke()
        self.invoke()
        self.assertEqual(data, self.public.read_bytes())
        self.archive.rename(self.root / "offline")
        (self.root / "key").unlink()
        self.invoke("verify")

    def test_private_rejections(self):
        for bad in (dict(role="CANARY"), dict(metadata={"cert": "CANARY"}),
                    dict(original_sha256="a"*64), dict(release_key_sha256="0"*64)):
            self.approve(**bad)
            self.invoke(ok=False)
        self.approve()
        put(self.root / "key", self.issuer.private_bytes_raw())
        self.invoke(ok=False)
        put(self.root / "key", self.release.private_bytes_raw())
        self.archive.chmod(0o755)
        self.invoke(ok=False)
        self.assertFalse(self.out.exists())
        self.assertEqual((self.archive / "original").read_bytes(), PRIVATE)

    def test_signed_leaks_and_sidecars(self):
        self.invoke()
        original = self.public.read_bytes()
        for field in ("certificate", "metadata", "links", "transparency", "claims"):
            signed = dict(self.statement, **{field: [{"data": base64.b64encode(PRIVATE).decode()}]})
            put(self.public, encode(dict(statement=signed, signature=self.release.sign(encode(signed)).hex())))
            self.invoke("verify", False)
            self.invoke(ok=False)
        put(self.public, original.replace(b'{', b'{"signature":"CANARY",', 1))
        self.invoke("verify", False)
        put(self.public, original)
        put(self.out / "extra", PRIVATE)
        self.invoke("verify", False)
        self.invoke(ok=False)
        self.assertEqual((self.archive / "original").read_bytes(), PRIVATE)

    def test_artifacts_and_rebinding(self):
        self.invoke()
        previous = self.public.read_bytes()
        self.invoke("verify", False, "v12.3.5")
        put(self.assets / "extra", PRIVATE)
        self.invoke(ok=False)
        (self.assets / "extra").unlink()
        name = NAMES[0]
        put(self.assets / name, b"changed")
        self.invoke("verify", False)
        self.statement["sha256"][name] = sha(b"changed")
        self.approve()
        self.out.rename(self.root / "prior")
        self.invoke(ok=False)
        self.assertEqual((self.root / "prior/statement.json").read_bytes(), previous)
        self.assertFalse(self.out.exists())

    def test_private_file_substitution(self):
        original = self.archive / "original"
        original.rename(self.root / "copy")
        original.symlink_to(self.root / "copy")
        self.invoke(ok=False)
        original.unlink()
        os.link(self.root / "copy", original)
        self.invoke(ok=False)
        self.assertFalse(self.out.exists())

    def test_private_cli_values_do_not_reach_logs(self):
        result = subprocess.run([sys.executable, "-I", "-B", TOOL, "CANARY@example.org"],
                                cwd=self.root, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"CANARY", result.stdout + result.stderr)

    def test_consumer_rejects_substituted_pin_and_signature(self):
        self.invoke()
        put(self.root / "pin", self.issuer.public_key().public_bytes_raw())
        self.invoke("verify", False)
        put(self.root / "pin", self.pin)
        envelope = json.loads(self.public.read_bytes())
        envelope["signature"] = self.issuer.sign(encode(self.statement)).hex()
        put(self.public, encode(envelope))
        self.invoke("verify", False)

    def test_unsafe_key_and_archive(self):
        (self.root / "key").chmod(0o644)
        self.invoke(ok=False)
        (self.root / "key").chmod(0o600)
        put(self.root / "pin", self.pin + PRIVATE)
        self.invoke(ok=False)
        put(self.root / "pin", self.pin)
        put(self.archive / "original", PRIVATE + b"changed")
        self.invoke(ok=False)
        self.assertFalse(self.out.exists())

    def test_openssl_consumer(self):
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.invoke()
        envelope = json.loads(self.public.read_bytes())
        put(self.root / "pub.pem", self.release.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        put(self.root / "message", encode(envelope["statement"]))
        put(self.root / "signature", bytes.fromhex(envelope["signature"]))
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem",
                        "-rawin", "-in", "message", "-sigfile", "signature"],
                       cwd=self.root, capture_output=True, check=True)

    def test_untrusted_policy_files(self):
        for name in ("issuer", "pin"):
            path = self.root / name
            path.chmod(0o666)
            self.invoke(ok=False)
            path.chmod(0o600)
        self.root.chmod(0o777)
        try:
            self.invoke(ok=False)
        finally:
            self.root.chmod(0o700)
        self.assertFalse(self.out.exists())

    def test_interrupted_audit_retry(self):
        # Simulate death immediately after the filesystem commit,
        # before Python can remove temporary files.
        program = """
import os, runpy, sys
def interrupt(event, args):
    if event in ('os.link', 'os.rename') and str(args[1]).endswith('.audit'):
        sys.addaudithook(after)
def after(event, args):
    if event in ('shutil.rmtree', 'open'):
        os._exit(77)
sys.addaudithook(interrupt)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
"""
        result = subprocess.run([sys.executable, "-I", "-B", "-c", program, TOOL, "export",
                                 TAG, HEAD, "assets", "pin", "out", "--archive", "archive",
                                 "--issuer", "issuer", "--key", "key"], cwd=self.root,
                                capture_output=True)
        self.assertEqual(result.returncode, 77)
        self.assertTrue((self.archive / (TAG + ".audit")).is_file())
        self.assertFalse(self.out.exists())
        self.invoke()
        self.invoke("verify")

    def test_offline_export(self):
        for path in self.assets.iterdir():
            put(path, bytes(4 * 1024 * 1024))
            self.statement["sha256"][path.name] = sha(path.read_bytes())
        self.approve()
        program = """
import os, sys, runpy
def guard(event, args):
    if event.startswith(('socket.', 'subprocess.', 'os.system', 'os.exec', 'os.spawn')):
        os._exit(78)
sys.addaudithook(guard)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
"""
        for _ in range(3):
            result = subprocess.run([sys.executable, "-I", "-B", "-c", program, TOOL, "export",
                                     TAG, HEAD, "assets", "pin", "out", "--archive", "archive",
                                     "--issuer", "issuer", "--key", "key"], cwd=self.root,
                                    capture_output=True)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
        self.assertEqual(list(self.out.iterdir()), [self.public])
        self.assertEqual(len(self.public.read_bytes()), 776)
