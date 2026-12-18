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
FAKE_GH = r'''#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
state = Path("state.json")
release = json.loads(state.read_text()) if state.exists() else {}
tag_path = Path("tag.json")
calls = Path("calls")
mode = os.environ.get("INTERRUPT")

def effect(name):
    with calls.open("a") as out:
        print(name, file=out)
    if mode == name.split()[-1] or (mode == "upload" and name.startswith("upload ")):
        sys.exit(75)

def save():
    state.write_text(json.dumps(release))

def fields():
    return dict(item.split("=", 1) for item in args if "=" in item)

root = "repos/test/repository"
if args[-1] == root + "/releases/1/assets":
    assets = release["assets"]
    if mode == "digest" and assets:
        assets[0]["digest"] = "sha256:invalid"
    print(json.dumps([assets]))
elif args == ["api", "--paginate", "--slurp", root + "/releases"]:
    if mode == "duplicate":
        print(json.dumps([[release], [{**release, "id": 2}]]))
    else:
        print(json.dumps([[release] if release else []]))
elif args == ["api", root + "/git/matching-refs/tags/v0.2.0"]:
    visible = tag_path.exists() and mode != "invisible tag"
    print(json.dumps([json.loads(tag_path.read_text())] if visible else []))
elif args[:2] == ["api", root + "/git/refs"]:
    data = fields()
    assert not tag_path.exists()
    tag_path.write_text(json.dumps({"ref": data["ref"], "object": {"sha": data["sha"], "type": "commit"}}))
    effect("create tag")
elif args[:2] == ["api", root + "/releases"]:
    data = fields()
    assert not release and data["tag_name"] == "v0.2.0" and data["draft"] == "true"
    assert data["body"].startswith("# Notes\n") and "actions/runs/123" in data["body"]
    release = {"id": 1, "name": "v0.2.0", "tag_name": "v0.2.0", "draft": True, "assets": [],
               "target_commitish": data["target_commitish"], "body": data["body"],
               "prerelease": False, "html_url": "https://example.invalid/v0.2.0",
               "author": {"login": "github-actions[bot]", "id": 41898282}}
    save()
    effect("create draft")
    print(json.dumps(release))
elif args[:2] == ["api", "https://uploads.github.com/" + root + "/releases/1/assets"]:
    asset = Path(args[args.index("--input") + 1])
    assert args[2:] == ["--method", "POST", "-H", "Content-Type: application/octet-stream",
                        "--input", str(asset), "-f", f"name={asset.name}"]
    assert release["draft"] and all(row["name"] != asset.name for row in release["assets"])
    data = asset.read_bytes()
    release["assets"].append({"name": asset.name, "id": 100 + len(release["assets"]),
                              "state": "uploaded", "size": len(data),
                              "digest": "sha256:" + hashlib.sha256(data).hexdigest()})
    save()
    effect("upload " + asset.name)
elif args[:2] == ["api", root + "/releases/1"]:
    if "-X" in args:
        assert release["draft"] and "draft=false" in args and "make_latest=legacy" in args
        if mode != "no publication":
            release["draft"] = False
            save()
            effect("publish")
    print(json.dumps(release))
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
        (self.path / "dist/tix-agent-turn.zip").write_bytes(b"bundled plugin")
        gh = self.path / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)
        (self.path / "releases").mkdir()
        (self.path / "releases/v0.2.0.md").write_text("# Notes\n")
        self.env = {
            "HOME": str(self.path),
            "GITHUB_RUN_ID": "123",
            "PATH": os.pathsep.join([work.name, os.environ["PATH"]]),
            "TAG": "v0.2.0",
            "PULL": "19",
            "GITHUB_REPOSITORY": "test/repository",
            "GITHUB_SHA": SHA,
        }

    def publish(self):
        return subprocess.run(
            ["bash", SCRIPT], cwd=self.path, env=self.env, capture_output=True, text=True, timeout=15
        )

    def release(self):
        return json.loads((self.path / "state.json").read_text())

    def test_apple_attachment(self):
        self.assertEqual(self.publish().returncode, 0)
        release = self.release()
        attachment = {"name": "tix-macos-developer-id.zip", "state": "uploaded",
                      "digest": "sha256:" + "a" * 64, "size": 123, "uploader": {"id": 62965078}}
        for changes, accepted in [({}, True), ({"name": "extra"}, False),
                                  ({"uploader": {"id": 1}}, False), ({"state": "new"}, False)]:
            release["assets"] = release["assets"][:5] + [dict(attachment, **changes)]
            (self.path / "state.json").write_text(json.dumps(release))
            self.assertEqual(self.publish().returncode == 0, accepted)
        release["assets"] = release["assets"][1:]
        (self.path / "state.json").write_text(json.dumps(release))
        self.assertNotEqual(self.publish().returncode, 0)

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
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("publication intent differs", result.stderr)
        self.assertEqual(self.release(), release)

    def test_wrong_asset_digest_keeps_release_draft(self):
        self.env["INTERRUPT"] = "digest"
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Uploaded digest differs", result.stderr)
        self.assertTrue(self.release()["draft"])
        del self.env["INTERRUPT"]
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.release()["draft"])

    def test_partial_retry_reuses_received_assets(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        release = self.release()
        release["draft"] = True
        release["assets"] = release["assets"][:1]
        release["assets"][0]["id"] = 301
        (self.path / "state.json").write_text(json.dumps(release))
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.release()["assets"][0]["id"], 301)

    def test_published_digest_conflict_is_visible(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        release = self.release()
        release["assets"][0]["digest"] = "sha256:" + "a" * 64
        (self.path / "state.json").write_text(json.dumps(release))
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Uploaded digest differs", result.stderr)
        self.assertEqual(self.release(), release)


    def calls(self):
        return (self.path / "calls").read_text().splitlines()

    def interrupt(self, mode):
        self.env["INTERRUPT"] = mode
        result = self.publish()
        del self.env["INTERRUPT"]
        self.assertEqual(result.returncode, 75, result.stdout + result.stderr)

    def assert_hold(self, message):
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)

    def test_one_publisher_and_no_replacement_after_lost_replies(self):
        for interruption in ("tag", "draft", "upload", "publish"):
            self.interrupt(interruption)
        self.env["GITHUB_RUN_ATTEMPT"] = "5"
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["create tag", "create draft",
                         *(f"upload tix-{target}" for target in TARGETS), "upload tix-agent-turn.zip", "publish"])
        self.assertFalse(self.release()["draft"])
        self.assertEqual([asset["digest"] for asset in self.release()["assets"]],
                         ["sha256:" + hashlib.sha256(target.encode()).hexdigest() for target in TARGETS]
                         + ["sha256:" + hashlib.sha256(b"bundled plugin").hexdigest()])

    def test_changed_missing_asset_is_held_against_prior_intent(self):
        self.interrupt("upload")
        calls = self.calls()
        (self.path / "dist" / f"tix-{TARGETS[-1]}").write_bytes(b"changed")
        self.assert_hold("publication intent differs")
        self.assertEqual(self.calls(), calls)

    def test_starter_or_conflicting_asset_keeps_draft_unchanged(self):
        self.interrupt("upload")
        calls = self.calls()
        state = self.path / "state.json"
        for mutation in ({"digest": None}, {"state": "starter", "size": 0}):
            with self.subTest(mutation=mutation):
                release = self.release()
                release["assets"][0].update(mutation)
                state.write_text(json.dumps(release))
                self.assert_hold("Uploaded digest differs")
                self.assertEqual(self.release(), release)
                self.assertEqual(self.calls(), calls)

    def test_duplicate_draft_wrong_writer_and_edited_notes_hold(self):
        self.interrupt("draft")
        calls = self.calls()
        self.env["INTERRUPT"] = "duplicate"
        self.assert_hold("Ambiguous release")
        del self.env["INTERRUPT"]
        state = self.path / "state.json"
        release = self.release()
        for changes, reason in (({"author": {"login": "github-actions[bot]", "id": 7}}, "publisher differs"),
                                ({"body": "edited notes"}, "publication intent differs"),
                                ({"target_commitish": "2" * 40}, "Release identity")):
            with self.subTest(changes=changes):
                state.write_text(json.dumps({**release, **changes}))
                self.assert_hold(reason)
                self.assertEqual(self.calls(), calls)

    def test_legacy_published_release_requires_exact_digests(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        release = self.release()
        release["body"] = release["body"].split("\n\n<!-- tixology-release-intent-v1", 1)[0]
        (self.path / "state.json").write_text(json.dumps(release))
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already published", result.stdout)
        self.assertEqual(self.release(), release)
        (self.path / "dist" / f"tix-{TARGETS[0]}").write_bytes(b"changed")
        self.assert_hold("Uploaded digest differs")

    def test_tag_conflict_and_unconfirmed_patch_do_not_report_publication(self):
        self.interrupt("tag")
        tag = self.path / "tag.json"
        original = tag.read_text()
        tag.write_text(original.replace(SHA, "3" * 40))
        self.assert_hold("Existing v0.2.0 resolves to a different commit")
        self.assertEqual(self.calls(), ["create tag"])
        self.assertFalse((self.path / "state.json").exists())
        tag.write_text(original)
        self.env["INTERRUPT"] = "no publication"
        self.assert_hold("Release identity")
        self.assertTrue(self.release()["draft"])
        self.assertNotIn("publish", self.calls())
        del self.env["INTERRUPT"]
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls().count("publish"), 1)


    def test_unreadable_created_tag_stops_before_draft(self):
        self.env["INTERRUPT"] = "invisible tag"
        self.assert_hold("Tag v0.2.0 is not visible")
        self.assertEqual(self.calls(), ["create tag"])
        self.assertFalse((self.path / "state.json").exists())
