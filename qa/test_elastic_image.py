"""Exercise simulator image admission without network or key material."""
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from elastic_image import inspect_archive, sha, checked, TIX
from elastic_guest import guest_config


class ImageTests(unittest.TestCase):
    def test_guest_does_not_mount_home_or_forward_credentials(self):
        config = guest_config(Path("/private/fixture.img"))
        self.assertEqual(config["mounts"], [])
        self.assertFalse(config["ssh"]["forwardAgent"])
        self.assertFalse(config["propagateProxyEnv"])
        self.assertFalse(config["networkOpts"]["hostLoopback"])

    def test_missing_digest_or_extra_state_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asset = root / TIX
            asset.write_bytes(b"fake")
            asset.chmod(0o755)
            with self.assertRaises(ValueError):
                checked(asset, "f" * 64)
            for extra in ("root/.aws/credentials", "etc/ssh/ssh_host_ed25519_key",
                          "workspace/stale", "home/task/.env", "var/lib/cloud/instance/user-data",
                          "usr/local/bin/tix", "../escape", "var/tmp/token"):
                bundle = root / "test.tar"
                with tarfile.open(bundle, "w") as archive:
                    archive.add(asset, "usr/local/bin/tix", recursive=False)
                    archive.add(asset, extra, recursive=False)
                with self.assertRaises(ValueError, msg=extra):
                    inspect_archive(bundle, {"/usr/local/bin/tix": sha(asset)})

    def test_executable_parent_may_not_redirect(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "redirect.tar"
            import hashlib
            with tarfile.open(bundle, "w") as archive:
                parent = tarfile.TarInfo("usr/local/bin")
                parent.type = tarfile.SYMTYPE
                parent.linkname = "/tmp"
                archive.addfile(parent)
                entry = tarfile.TarInfo("usr/local/bin/tix")
                entry.mode = 0o755
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                inspect_archive(bundle, {"/usr/local/bin/tix": hashlib.sha256(b"x").hexdigest()})

    def test_component_must_be_a_regular_file_with_the_right_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "test.tar"
            with tarfile.open(bundle, "w") as archive:
                entry = tarfile.TarInfo("usr/local/bin/tix")
                entry.mode = 0o755
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                inspect_archive(bundle, {"/usr/local/bin/tix": "0" * 64})
            with self.assertRaises(ValueError):
                inspect_archive(bundle, {"/usr/local/bin/missing": "0" * 64})


if __name__ == "__main__":
    unittest.main()
