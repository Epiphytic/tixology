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
        for flag in ("--pull=never","--network=none","--read-only","--cap-drop=ALL",
                     "--user=1001:1001","--security-opt=no-new-privileges"):
            self.assertIn(flag, args)
        self.assertFalse(any(arg.startswith(("--mount","--volume=/host","--env-file")) for arg in args))
        self.assertIn("--frozen", args[-1])
