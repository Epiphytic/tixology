import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("publish.sh").resolve()
SHA = "1234567890abcdef1234567890abcdef12345678"
TARGETS = (
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-gnu",
)
FAKE_GH = '''#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
state = Path("state.json")
release = json.loads(state.read_text()) if state.exists() else {}
if args[:2] == ["api", "--paginate"]:
    print(json.dumps([[release] if release else []]))
elif args[:2] == ["release", "upload"]:
    release["assets"] = [
        {
            "name": Path(path).name,
            "state": "uploaded",
            "digest": "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest(),
        } for path in args[3:7]
    ]
    state.write_text(json.dumps(release))
elif "/git/matching-refs/" in args[1]:
    print(json.dumps([{
        "ref": "refs/tags/v0.2.0",
        "object": {"sha": os.environ["GITHUB_SHA"], "type": "commit"},
    }]))
elif args[1].endswith("/releases"):
    assert any(a.startswith("body=# Notes\\n") and "actions/runs/123" in a for a in args)
    release = {"id": 1, "tag_name": "v0.2.0", "draft": True, "assets": []}
    state.write_text(json.dumps(release))
    print(json.dumps(release))
elif args[1].endswith("/assets"):
    if os.environ.get("INVALID_DIGEST"):
        release["assets"][0]["digest"] = "sha256:invalid"
    print(json.dumps(release["assets"]))
elif args[1].endswith("/releases/1"):
    assert "draft=false" in args
    release["draft"] = False
    state.write_text(json.dumps(release))
    print("published")
else:
    raise AssertionError(args)
'''


class PublishTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name)
        (self.path / "dist").mkdir()
        for target in TARGETS:
            (self.path / "dist" / f"tix-{target}").write_text(target)
        gh = self.path / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)
        (self.path / "releases").mkdir()
        (self.path / "releases/v0.2.0.md").write_text("# Notes\n")
        self.env = {
            **os.environ,
            "GITHUB_RUN_ID": "123",
            "PATH": os.pathsep.join([work.name, os.environ["PATH"]]),
            "TAG": "v0.2.0",
            "PULL": "19",
            "GITHUB_REPOSITORY": "test/repository",
            "GITHUB_SHA": SHA,
        }

    def publish(self):
        return subprocess.run(
            ["bash", SCRIPT], cwd=self.path, env=self.env, capture_output=True, text=True
        )

    def release(self):
        return json.loads((self.path / "state.json").read_text())

    def test_rerun_preserves_published_asset_bytes(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        release = self.release()
        self.assertFalse(release["draft"])
        self.assertEqual(
            release["assets"][0]["digest"],
            "sha256:" + hashlib.sha256(TARGETS[0].encode()).hexdigest(),
        )

        (self.path / "dist" / f"tix-{TARGETS[0]}").write_text("new build bytes")
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already published", result.stdout)
        self.assertEqual(self.release(), release)

    def test_wrong_asset_digest_keeps_release_draft(self):
        self.env["INVALID_DIGEST"] = "1"
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Uploaded digest differs", result.stdout)
        self.assertTrue(self.release()["draft"])
        del self.env["INVALID_DIGEST"]
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.release()["draft"])
