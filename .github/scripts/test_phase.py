import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_release_inputs as fixtures
from test_workflows import workflow


class Phase(unittest.TestCase):
    setUp = fixtures.ReleaseInputs.setUp
    git = fixtures.ReleaseInputs.git
    commit = fixtures.ReleaseInputs.commit

    def test_one_increment_and_reviewed_range(self):
        import phase
        with patch("phase.published_tags", return_value={self.base: "v1.2.3"}):
            with self.assertRaises(ValueError):
                phase.notes("x/y", self.base)
            a = self.commit("feat: feature (#1)", {})
            b = self.commit("fix: patch (#2)", {})
            tag, body = phase.notes("x/y", b)
            self.assertEqual(tag, "v1.3.0")
            for item in ("v1.2.3", a, b, "feature (#1)", "patch (#2)"):
                self.assertIn(item, body)
            path = "releases/v1.3.0.md"
            tip = self.commit("release", {path: body, "docs/ontology/history.ttl": "log"})
            pull = dict(number=3, merge_commit_sha=tip, labels=[dict(name="phase-release")],
                        head=dict(ref="release/v1.3.0", repo=dict(full_name="x/y")))
            with patch("phase.merged_pulls", return_value=[pull]):
                self.assertEqual(phase.select("x/y", b, tip), (tag, 3))
                for key, value in (("labels", []), ("merge_commit_sha", b), ("head", dict(
                        ref="release/v1.3.0", repo=dict(full_name="fork/y")))):
                    with patch("phase.merged_pulls", return_value=[{**pull, key: value}]):
                        with self.assertRaises(ValueError):
                            phase.select("x/y", b, tip)
                for changes in ({path:"edited"}, {"build.rs":"code"}):
                    extra = self.commit("change", changes)
                    pull["merge_commit_sha"] = extra
                    with self.assertRaises(ValueError):
                        phase.select("x/y", b, extra)
                    self.git("reset", "--hard", tip)

    def test_preview(self):
        event = workflow("release-preview.yml")["on"]["pull_request"]
        self.assertIn("labeled", event["types"])
        self.assertIn("unlabeled", event["types"])
        self.assertIn("releases/v*.md", event["paths"])

    def test_regenerates_notes_for_the_same_unpublished_version(self):
        import phase

        self.git("update-ref", "refs/tags/v1.2.3", self.base)
        work = self.commit("feat: phase work (#1)", {})
        releases = [[{"tag_name": "v1.2.3", "draft": False, "prerelease": False}]]
        with patch("release.github_pages", return_value=releases):
            tag, original = phase.notes("x/y", work)
            path = f"releases/{tag}.md"
            failed = self.commit("chore(release): complete phase (#2)", {path: original})
            fixed = self.commit("fix(ci): provision make for release selection (#3)", {})
            retry_tag, refreshed = phase.notes("x/y", fixed)
            self.assertEqual(retry_tag, tag)
            self.assertIn(f"v1.2.3...{fixed}", refreshed)
            self.assertIn(failed, refreshed)
            self.assertIn(fixed, refreshed)

            tip = self.commit("release retry", {path: refreshed})
            pull = dict(number=4, merge_commit_sha=tip, labels=[dict(name="phase-release")],
                        head=dict(ref=f"release/{tag}", repo=dict(full_name="x/y")))
            with patch("phase.merged_pulls", return_value=[pull]):
                self.assertEqual(phase.select("x/y", fixed, tip), (tag, 4))

    def test_gates(self):
        self.assertEqual(set(workflow("prepare-release.yml")["on"]), {"workflow_dispatch"})
        jobs = workflow("release.yml")["jobs"]
        self.assertEqual(jobs["checks"]["uses"], "./.github/workflows/phase-checks.yml")
        self.assertEqual(jobs["checks"]["needs"], "select")
        self.assertEqual(jobs["build"]["needs"], ["select", "checks"])


REPOSITORY = Path(__file__).resolve().parents[2]
HISTORICAL = Path(__file__).with_name("fixtures") / "phase-v1.36.0.json"
PHASE_SCRIPT = Path(__file__).with_name("phase.py").resolve()


class HistoricalPhase(unittest.TestCase):
    def setUp(self):
        self.evidence = json.loads(HISTORICAL.read_text())

    @staticmethod
    def git(*args):
        return subprocess.check_output(["git", "-C", REPOSITORY, *args]).strip().decode()

    def test_offline_prepare_review_and_merge_against_v136(self):
        evidence = self.evidence
        pull = evidence["pull"]
        repo = evidence["repository"]
        base = pull["base"]["sha"]
        merge = pull["merge_commit_sha"]
        tag = evidence["release"]["tag_name"]
        previous = evidence["previous"]
        self.assertEqual(self.git("rev-parse", f"refs/tags/{previous['tag']}^{{commit}}"), previous["commit"])
        self.assertEqual(self.git("rev-parse", f"{merge}^1"), base)
        self.assertEqual(self.git("rev-parse", f"{merge}^{{tree}}"), pull["head"]["tree"])

        with tempfile.TemporaryDirectory(prefix="phase-release-rehearsal-") as scratch:
            root = Path(scratch)
            objects = root / "objects"
            objects.mkdir()
            fake = root / "gh"
            fake.write_text(f"""#!{sys.executable}
import json
from pathlib import Path
import sys
evidence = json.loads(Path("evidence.json").read_text())
repo = evidence["repository"]
pull = evidence["pull"]
args = sys.argv[1:]
assert args[:3] == ["api", "--paginate", "--slurp"]
if args[3:] == [f"repos/{{repo}}/releases?per_page=100"]:
    print(json.dumps([[{{"tag_name": evidence["previous"]["tag"], "draft": False, "prerelease": False}}]]))
elif args[3:] == [f"repos/{{repo}}/commits/{{pull['merge_commit_sha']}}/pulls"]:
    print(json.dumps([[pull]]))
else:
    raise AssertionError(args)
""")
            fake.chmod(0o700)
            (root / "evidence.json").write_text(json.dumps(evidence))
            env = {
                "HOME": scratch, "PATH": os.pathsep.join([scratch, os.environ["PATH"]]),
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_COUNT": "2",
                "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": str(REPOSITORY),
                "GIT_CONFIG_KEY_1": "safe.directory", "GIT_CONFIG_VALUE_1": scratch,
                "GIT_DIR": self.git("rev-parse", "--absolute-git-dir"), "GIT_WORK_TREE": scratch,
                "GIT_OBJECT_DIRECTORY": str(objects),
                "GIT_ALTERNATE_OBJECT_DIRECTORIES": self.git("rev-parse", "--path-format=absolute", "--git-path", "objects"),
                "GITHUB_REPOSITORY": repo, "GITHUB_EVENT_PATH": str(root / "event"),
                "GITHUB_OUTPUT": str(root / "output"),
            }
            # The PR branch may be gone. Recreate only its exact commit object
            # in the disposable object directory.
            archived_head = HISTORICAL.with_name("phase-v1.36.0-head.txt").read_bytes()
            head = subprocess.check_output(
                ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
                input=archived_head, cwd=root, env=env,
            ).strip().decode()
            self.assertEqual(head, pull["head"]["sha"])

            def phase(event, sha, payload):
                (root / "event").write_text(json.dumps(payload))
                return subprocess.run(
                    [sys.executable, "-B", PHASE_SCRIPT], check=False, cwd=root, text=True,
                    capture_output=True, timeout=10,
                    env={**env, "GITHUB_EVENT_NAME": event, "GITHUB_SHA": sha},
                )

            prepared = phase("workflow_dispatch", base, {})
            self.assertEqual(prepared.returncode, 0, prepared.stderr)
            notes = (root / "releases" / f"{tag}.md").read_bytes()
            self.assertEqual(hashlib.sha256(notes).hexdigest(), evidence["notes_sha256"])
            self.assertEqual((root / "output").read_text(), f"tag={tag}\n")
            rejected = phase("pull_request", head, {"pull_request": {**pull, "labels": []}})
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("phase-release label", rejected.stderr)
            reviewed = phase("pull_request", head, {"pull_request": pull})
            self.assertEqual(reviewed.returncode, 0, reviewed.stderr)
            selected = phase("push", merge, {"before": base})
            self.assertEqual(selected.returncode, 0, selected.stderr)
            self.assertEqual((root / "output").read_text(), f"tag={tag}\ntag={tag}\npull={pull['number']}\n")

    def test_recorded_qualification_and_attestations_bind_exact_merge(self):
        evidence = self.evidence
        sha = evidence["pull"]["merge_commit_sha"]
        repo = evidence["repository"]
        release = evidence["release"]
        run = evidence["run"]
        self.assertEqual((run["id"], run["run_attempt"]), (49183392091, 1))
        self.assertEqual((run["head_sha"], run["event"], run["path"], run["status"], run["conclusion"]),
                         (sha, "push", ".github/workflows/release.yml", "completed", "success"))
        self.assertEqual((release["target_commitish"], release["tag"], release["draft"], release["prerelease"]),
                         (sha, {"sha": sha, "type": "commit"}, False, False))

        jobs = evidence["jobs"]
        names = {job["name"].split(" (", 1)[0] for job in jobs if job["conclusion"] == "success"}
        self.assertEqual(names, {"select", "checks / quality", "checks / release-checks / install",
                                 "checks / release-checks / rdf-preflight",
                                 "checks / workflow-handoffs / handoffs", "build", "publish"})
        self.assertEqual(len(jobs), len({job["id"] for job in jobs}))
        self.assertTrue(all(job["head_sha"] == sha and job["status"] == "completed" for job in jobs))
        self.assertEqual([job["name"] for job in jobs if job["conclusion"] != "success"], ["checks / smoke"])
        checks = {re.match(r"checks / quality \(([^,]+)", job["name"])[1] for job in jobs
                  if job["name"].startswith("checks / quality (")}
        self.assertEqual(checks, {"unit-tests", "lint", "conformance-native", "conformance-worker",
                                  "preview-native", "preview-worker", "parity", "lean", "profile"})
        for prefix in ("build", "checks / release-checks / rdf-preflight"):
            targets = {job["name"].split(" (", 1)[1].split(",", 1)[0] for job in jobs
                       if job["name"].startswith(prefix + " (")}
            self.assertEqual(targets, {"aarch64-apple-darwin", "aarch64-unknown-linux-gnu",
                                       "x86_64-apple-darwin", "x86_64-unknown-linux-gnu"})

        assets = release["assets"]
        self.assertEqual(len(assets), 4)
        self.assertEqual(len({asset["id"] for asset in assets}), 4)
        self.assertEqual({asset["name"] for asset in assets}, {f"tix-{target}" for target in targets})
        for asset in assets:
            self.assertRegex(asset["digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertGreater(asset["size"], 0)
            attestation = asset["attestation"]
            self.assertEqual(attestation["repository_id"], 1481722192)
            self.assertEqual(attestation["subject"], [
                {"name": asset["name"], "digest": {"sha256": asset["digest"].split(":")[1]}}
            ])
            self.assertEqual(attestation["invocation"],
                             f"https://github.com/{repo}/actions/runs/{run['id']}/attempts/{run['run_attempt']}")
            self.assertEqual(attestation["workflow"], {"ref": "refs/heads/main",
                             "repository": f"https://github.com/{repo}", "path": run["path"]})
            self.assertEqual(attestation["inputs"], [{"uri": f"git+https://github.com/{repo}@refs/heads/main",
                                                      "digest": {"gitCommit": sha}}])
