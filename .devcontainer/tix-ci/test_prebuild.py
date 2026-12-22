import tempfile
from pathlib import Path
import unittest
import prebuild as ci


class Image(unittest.TestCase):
    def test_verify(self):
        image = dict(Digest="sha256:"+"1"*64, Architecture="arm64", Os="linux", Id="a"*64)
        self.assertEqual(ci.identity(image, image["Digest"], "arm64"), image["Id"])
        for field, value in [("Digest","latest"),("Digest","sha256:"+"2"*64),
                             ("Architecture","amd64"),("Os","windows"),("Id","bad")]:
            with self.assertRaises(ValueError):
                ci.identity(dict(image, **{field:value}), image["Digest"], "arm64")

    def test_staging(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            file = path/"input"
            file.write_text("source")
            first = ci.tree(path)
            self.assertEqual(first, ci.tree(path))
            file.write_text("tampered")
            self.assertNotEqual(first, ci.tree(path))
            (path/"link").symlink_to(file)
            with self.assertRaises(ValueError):
                ci.tree(path)

    def test_offline_run(self):
        args = ci.command("a"*64)
        for flag in ("--timeout=1800","--memory=1600m","--pull=never","--network=none","--read-only","--cap-drop=ALL",
                     "--user=1001:1001","--security-opt=no-new-privileges"):
            self.assertIn(flag, args)
        self.assertFalse(any(arg.startswith(("--mount","--volume=/host","--env-file")) for arg in args))
        self.assertIn("--frozen", args[-1])

    def test_failed_build_does_not_block_retry(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            receipt = Path(folder)/"receipt"
            with patch.object(ci, "build", side_effect=RuntimeError), self.assertRaises(RuntimeError):
                ci.prepare(receipt, "arm64", "a"*40)
            self.assertFalse(receipt.exists())
            with patch.object(ci, "build", return_value={"commit":"a"*40, "platform":"arm64",
                    "version":ci.VERSION, "image_id":"a"*64, "image":"sha256:"+"1"*64}):
                ci.prepare(receipt, "arm64", "a"*40)
            with self.assertRaises(ValueError):
                ci.approved(receipt, "0"*64, "arm64", "a"*40)
            with self.assertRaises(ValueError):
                ci.approved(receipt, ci.sha256(receipt.read_bytes()).hexdigest(), "arm64", "b"*40)

    def test_local_profile_is_pinned(self):
        profile = ci.profile("b"*64, "arm64")
        self.assertEqual(profile["image"], "sha256:"+"b"*64)
        self.assertEqual(profile["remoteUser"], "ci")
        self.assertIs(profile["updateRemoteUserUID"], False)
        self.assertEqual(profile["workspaceMount"], "type=volume,target=/workspace")
        self.assertIn("--network=none", profile["runArgs"])
        self.assertIn("--pull=never", profile["runArgs"])
        self.assertNotIn("mounts", profile)
        with self.assertRaises(ValueError):
            ci.profile("latest", "arm64")
