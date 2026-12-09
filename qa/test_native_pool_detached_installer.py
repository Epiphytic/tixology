"""Check the ordinary installer with source-only operator copies."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

INSTALLER = Path(__file__).resolve().parents[1] / "deploy/native-pool/install-detached-reviewer.py"
FILES = ("implementation.py", "project-routing-listener.py",
         "detached_reviewer.py", "detached-review-archive.json")
BASELINES = {
    "LEGACY": (
        "8d73e3a93fb19473650b6e0cfd0cf4a097ba38d03277dbe9712e0f75b3bcc060",
        "1b1157cad194cfe76b102affdf5b77ae5cfdd22a4c6ac115546f4a377862b0e7",
    ),
    "FIVE_SLOT": (
        "18c24b4b03a5e20f2cb2c5cf74f6b75bff0058039745e910e65a698bd6ba2abc",
        "22d5d147135e8b85eb955eb9f9618b50ec98cab0b54e61365969bf0a7dba46fc",
    ),
}


def snapshot(pool):
    return {name: (pool / "review" / name).read_bytes() for name in FILES
            if (pool / "review" / name).exists()}


class DetachedInstallerTest(unittest.TestCase):
    def test_operator_source_upgrade_repeat_rollback_and_failure(self):
        if not any(os.environ.get(f"NATIVE_POOL_REVIEW_{key}_SOURCES") for key in BASELINES):
            self.skipTest("requires legacy and five-slot operator source copies")
        for key, digests in BASELINES.items():
            with self.subTest(baseline=key), TemporaryDirectory() as temporary:
                source = Path(os.environ[f"NATIVE_POOL_REVIEW_{key}_SOURCES"])
                root = Path(temporary)
                checkout = root / "checkout"
                subprocess.run(["git", "init", "-q", str(checkout)], check=True)
                pool = checkout / "nested/pool"
                for name in ("implementation", "project-routing"):
                    (pool / "review" / name).mkdir(parents=True)
                for name, digest in zip(FILES, digests):
                    self.assertEqual(sha256((source / name).read_bytes()).hexdigest(), digest)
                    shutil.copy2(source / name, pool / "review" / name)
                baseline = snapshot(pool)
                workspace = root / "workspace"
                workspace.mkdir(mode=0o700)
                archive = root / "archive"
                archive.mkdir()
                options = ["--checkpoint-parent", str(archive), "--sandbox-workspace", str(workspace),
                           "--verification-image", "localhost/fixture@sha256:" + "0" * 64]

                def install(backup, args, success=True):
                    result = subprocess.run([sys.executable, str(INSTALLER), str(pool),
                                             str(root / backup), *args], cwd=checkout,
                                            capture_output=True, text=True,
                                            env={**os.environ, "GIT_DIR": str(checkout / ".git")})
                    self.assertEqual(result.returncode == 0, success, result.stderr)

                install("original", options)
                current = snapshot(pool)
                self.assertIn(b"detached_reviewer.ontology_test", current["implementation.py"])
                self.assertIn(b'detached-submission.json', current["project-routing-listener.py"])
                if key == "LEGACY":
                    self.assertNotIn(b"from builder_roster import", current["project-routing-listener.py"])
                if key == "FIVE_SLOT":
                    for marker in (b"builder_numbers", b"identity-five.json", b"routing_identity"):
                        self.assertIn(marker, current["project-routing-listener.py"])
                    self.assertIn(b"builder_slots", current["implementation.py"])
                install("repeat", options)
                self.assertEqual(snapshot(pool), current)
                self.assertEqual(snapshot(root / "repeat"), current)

                install("rollback", ["--restore", str(root / "original")])
                self.assertEqual(snapshot(pool), baseline)
                self.assertEqual(snapshot(root / "rollback"), current)

                router = pool / "review" / "project-routing-listener.py"
                router.write_bytes(router.read_bytes() + b"\n# unknown local edit\n")
                unexpected = snapshot(pool)
                install("failed", options, success=False)
                self.assertEqual(snapshot(pool), unexpected)
                self.assertFalse((root / "failed").exists())
