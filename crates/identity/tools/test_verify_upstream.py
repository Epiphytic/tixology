"""Exercise the local GitHub CLI adapter without credentials or network."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).with_name("verify_upstream.py")
DENY_STDIN = subprocess.DEVNULL


class UpstreamAdapter(unittest.TestCase):
    def test_exact_original_inputs_and_maintained_verifier_constraints(self):
        with TemporaryDirectory(prefix="tix-upstream-test-") as directory:
            path = Path(directory)
            artifact = b"test artifact\n"
            original = b"{\"mock\": \"exact original bundle bytes\"}\n\n"
            root = b"test trusted root\n"
            digest = sha256(artifact).hexdigest()
            pins = {
                "repo": "org/project",
                "cert-identity": "https://github.com/org/project/.github/workflows/build.yml@refs/heads/main",
                "cert-oidc-issuer": "https://token.actions.githubusercontent.com",
                "predicate-type": "https://slsa.dev/provenance/v1",
                "source-ref": "refs/heads/main",
                "source-digest": "a" * 40,
                "digest-alg": "sha256",
                "format": "json",
            }
            tool = path / "gh"
            tool.write_text(f'''#!{sys.executable}
import json, os, pathlib, sys
assert 'GH_TOKEN' not in os.environ and 'GITHUB_TOKEN' not in os.environ
assert sys.argv[1:3] == ['attestation', 'verify']
assert pathlib.Path(sys.argv[3]).read_bytes() == {artifact!r}
args = dict(zip(sys.argv[4::2], sys.argv[5::2]))
for name, value in {pins!r}.items():
    assert args['--' + name] == value
assert pathlib.Path(args['--custom-trusted-root']).read_bytes() == {root!r}
bundle = pathlib.Path(args['--bundle']).read_bytes()
if b'bad signature' in bundle:
    sys.exit(1)
assert bundle in ({original!r}, b'wrong subject')
name = 'artifact.bin' if bundle == {original!r} else 'other.bin'
subject = dict(name=name, digest=dict(sha256={digest!r}))
statement = dict(_type="https://in-toto.io/Statement/v1", predicateType={pins['predicate-type']!r}, subject=[subject])
print(json.dumps([dict(verificationResult=dict(statement=statement))]))
''')
            tool.chmod(0o700)
            for name, value in [("artifact", artifact), ("bundle", original), ("root", root)]:
                (path / name).write_bytes(value)
            command = [
                sys.executable, "-B", str(SCRIPT), "--artifact", str(path / "artifact"),
                "--bundle", str(path / "bundle"), "--trusted-root", str(path / "root"),
                "--sha256", digest, "--trusted-root-sha256", sha256(root).hexdigest(),
                "--subject-name", "artifact.bin", "--issuer", pins["cert-oidc-issuer"],
            ]
            for name in ("repo", "cert-identity", "predicate-type", "source-ref", "source-digest"):
                command.extend(("--" + name, pins[name]))

            def verify(args=command):
                return subprocess.run(args, env={"PATH": str(path), "GH_TOKEN": "test-only"},
                                      stdin=DENY_STDIN, capture_output=True, timeout=10)

            positive = verify()
            self.assertEqual(positive.returncode, 0, positive.stderr.decode())
            report = json.loads(positive.stdout)
            self.assertEqual(report["bundle_sha256"], sha256(original).hexdigest())
            self.assertEqual((path / "bundle").read_bytes(), original)
            bad_root = command.copy()
            bad_root[bad_root.index("--trusted-root-sha256") + 1] = "0" * 64
            for args, bundle, expected in ((command, b"bad signature", b"upstream verification failed"),
                                           (command, b"wrong subject", b"exact subject"),
                                           (bad_root, original, b"trusted root SHA-256")):
                (path / "bundle").write_bytes(bundle)
                invalid = verify(args)
                self.assertNotEqual(invalid.returncode, 0)
                self.assertFalse(invalid.stdout)
                self.assertIn(expected, invalid.stderr)
                self.assertEqual((path / "bundle").read_bytes(), bundle)


if __name__ == "__main__":
    unittest.main()
