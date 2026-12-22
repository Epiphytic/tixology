import json
from pathlib import Path
import tempfile
import unittest

import ci_lock as ci


class Lock(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "requirements.txt").write_text("fixture")
        self.spec = dict(version=1, image="registry.example/test@sha256:" + "a"*64,
                         platform="linux/amd64", tools={"python": "3.12.1"},
                         inputs=["requirements.txt"], fixtures=[], fetch_refs=["registry-read"],
                         checks=[dict(check_id="test", version="1", argv=["python", "-m", "unittest"],
                                      cwd=".", timeout=90)])

    def test_stable_and_approved(self):
        files, digest = ci.render(self.root, self.spec)
        self.assertEqual((files, digest), ci.render(self.root, self.spec))
        out = self.root / "out"
        ci.publish(out, files)
        ci.verify(out, files, digest, digest)
        with self.assertRaises(ValueError):
            ci.verify(out, files, digest, "b"*64)
        (self.root / "requirements.txt").write_text("changed")
        self.assertNotEqual(digest, ci.render(self.root, self.spec)[1])
        edited = out / "devcontainer.json"
        edited.write_text("user")
        with self.assertRaises(ValueError):
            ci.verify(out, files, digest, digest)
        with self.assertRaises(FileExistsError):
            ci.publish(out, files)
        self.assertEqual(edited.read_text(), "user")

    def test_rust_repo(self):
        root = Path(__file__).resolve().parents[4]
        self.spec.update(inputs=["Cargo.toml", "Cargo.lock"], tools={"cargo":"1.92.0"})
        self.spec["checks"][0]["argv"] = ["cargo","test","--frozen"]
        files, digest = ci.render(root, self.spec)
        plan = json.loads(files["ci.lock.json"])["plan"]
        self.assertIn("Cargo.lock", plan["inputs"])
        self.assertEqual(plan["checks"][0]["argv"][2], "--frozen")
        self.assertEqual(len(digest), 64)
        self.assertIs(json.loads(files["devcontainer.json"])["updateRemoteUserUID"], False)

    def test_bad_inputs(self):
        check = self.spec["checks"][0]
        (self.root / "alias").symlink_to("requirements.txt")
        for change in (dict(inputs=["alias"]), dict(inputs=["../outside"]), dict(image="test:latest"),
                       dict(checks=[check, check]), dict(checks=[dict(check, argv="shell")]),
                       dict(checks=[dict(check, cwd="../x")]), dict(tools={"python":"latest"}),
                       dict(env={"TOKEN":"secret"}), dict(fetch_refs=["x=value"]), dict(version=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.render(self.root, dict(self.spec, **change))
        with self.assertRaises(ValueError):
            ci.parse('{"version":1,"version":1}')

    def test_permissions_and_registry(self):
        before = ci.render(self.root, self.spec)[1]
        (self.root / "requirements.txt").chmod(0o755)
        self.assertNotEqual(before, ci.render(self.root, self.spec)[1])
        ci.render(self.root, dict(self.spec, image=self.spec["image"].replace("registry.example","localhost:5000")))

    def test_reject_credential_files_and_unsafe_argv(self):
        (self.root / ".env").write_text("secret")
        with self.assertRaises(ValueError):
            ci.render(self.root, dict(self.spec, inputs=[".env"]))
        for args in (["bash", "-c", "exit"], ["env", "TOKEN=x"], ["python", "a\u202e"],
                     ["python", "x\x7f"], ["python", "ghp_" + "x"*36], ["python", "--token=x"], ["python", "--accessToken=x"], ["python", "https://user:pass@host/x"]):
            with self.subTest(args=args), self.assertRaises(ValueError):
                ci.render(self.root, dict(self.spec, tools={args[0]:"1.2"},
                          checks=[dict(self.spec["checks"][0], argv=args)]))

    def test_test_names_do_not_look_like_credentials(self):
        for name in ("secrets", "secrets_cli", "tokenizer", "task-queue", "test_token", "tests.test_password", "refresh_token", "token", "tests.test_highs_and_lows_are_reported", "test_weighs_packages_correctly", "InvalidToken", "tests.TestRefreshToken", "tests.TestOAuthToken"):
            self.spec["checks"][0]["argv"] = ["python", "-m", "unittest", name]
            ci.render(self.root, self.spec)
