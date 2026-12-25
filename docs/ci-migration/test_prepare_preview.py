"""Tests for MCI-08 phase release preparation and preview conversion."""
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import phase  # noqa: E402
import release  # noqa: E402
import test_release_inputs as fixtures  # noqa: E402

HISTORICAL = ROOT / ".github/scripts/fixtures/phase-v1.36.0.json"
HISTORICAL_HEAD = ROOT / ".github/scripts/fixtures/phase-v1.36.0-head.txt"
PREPARE_SCHEMA = ROOT / "schemas/ci-migration/v1/prepare-profile.json"
CI_IMAGE = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8"

V151_TAG = "v1.51.0"
V151_MERGE = "9364ce76bb4c81d827d8e2d71e71e262a5422dd4"
V150_TAG = "v1.50.0"
V150_COMMIT = "6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a"


def canonical_digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return sha256(data.encode()).hexdigest()


def git_repo(repo_dir, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo_dir), *args], text=True
    ).rstrip("\n")


def git_repo_bytes(repo_dir, *args):
    return subprocess.check_output(["git", "-C", str(repo_dir), *args])


def make_disposable_object_env(repo_dir, objects_dir):
    return {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_DIR": git_repo(repo_dir, "rev-parse", "--absolute-git-dir"),
        "GIT_OBJECT_DIRECTORY": str(objects_dir),
        "GIT_ALTERNATE_OBJECT_DIRECTORIES": git_repo(
            repo_dir, "rev-parse", "--path-format=absolute", "--git-path", "objects"
        ),
    }


def load_module():
    import tix_release_prepare as mod
    return mod


def _resolve_tix_bin():
    candidates = []
    if os.environ.get("TIXOLOGY_TEST_TIX_BIN"):
        candidates.append(Path(os.environ["TIXOLOGY_TEST_TIX_BIN"]))
    if os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(os.environ["CARGO_TARGET_DIR"]) / "debug" / "tix")
    candidates.append(ROOT / "crates" / "cli" / "target" / "debug" / "tix")
    for cand in candidates:
        resolved = cand.resolve()
        if resolved.is_file() and os.access(resolved, os.X_OK):
            return resolved
    raise RuntimeError(f"Could not find executable tix binary in: {[str(c) for c in candidates]}")


class HistoricalFixtureParity(unittest.TestCase):
    def setUp(self):
        self.evidence = json.loads(HISTORICAL.read_text())

    def test_v136_notes_and_preview_parity(self):
        mod = load_module()
        evidence = self.evidence
        pull = evidence["pull"]
        repo = evidence["repository"]
        base = pull["base"]["sha"]
        previous = evidence["previous"]
        releases = [{"tag_name": previous["tag"], "draft": False, "prerelease": False}]

        result = mod.compute_notes(repo, base, releases, repo_dir=ROOT, reject_existing_tag=False)
        self.assertEqual(result["tag"], evidence["release"]["tag_name"])
        self.assertEqual(result["previous"], previous["tag"])
        self.assertEqual(result["prior"], previous["commit"])
        self.assertEqual(result["notes_path"], f"releases/{evidence['release']['tag_name']}.md")
        self.assertEqual(result["notes_sha256"], evidence["notes_sha256"])
        self.assertEqual(result["branch"], f"release/{result['tag']}")
        self.assertEqual(
            result["pr_metadata"],
            {
                "base": "main",
                "head": f"release/{result['tag']}",
                "label": "phase-release",
                "title": f"chore(release): complete phase {result['tag']}",
                "fill": True,
                "command": (
                    f"gh pr create --base main --head release/{result['tag']} "
                    "--label phase-release --fill"
                ),
            },
        )

        # Reconstruct exact archived PR head commit in a disposable object dir.
        with tempfile.TemporaryDirectory(prefix="mci08-v136-") as scratch:
            objects = Path(scratch) / "objects"
            objects.mkdir()
            env = make_disposable_object_env(ROOT, objects)
            head = subprocess.check_output(
                ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
                input=HISTORICAL_HEAD.read_bytes(),
                env=env,
            ).strip().decode()
            self.assertEqual(head, pull["head"]["sha"])

            open_pull = {
                **pull,
                "state": "open",
                "head": {
                    **pull["head"],
                    "repo": {"id": 1481722192, "full_name": repo},
                },
                "base": {
                    **pull["base"],
                    "repo": {"id": 1481722192, "full_name": repo},
                },
            }

            with patch.dict(os.environ, env):
                validated = mod.validate_preview_offline(
                    repo,
                    base,
                    head,
                    open_pull,
                    releases,
                    repo_dir=ROOT,
                    live_main=base,
                )
                self.assertEqual(validated["tag"], "v1.36.0")
                self.assertEqual(validated["number"], pull["number"])

                # Missing phase-release label.
                with self.assertRaisesRegex(mod.Refused, "label"):
                    mod.validate_preview_offline(
                        repo,
                        base,
                        head,
                        {**open_pull, "labels": []},
                        releases,
                        repo_dir=ROOT,
                        live_main=base,
                    )

                # Stale base (live main moved).
                with self.assertRaisesRegex(mod.Refused, "stale|main|base"):
                    mod.validate_preview_offline(
                        repo,
                        base,
                        head,
                        open_pull,
                        releases,
                        repo_dir=ROOT,
                        live_main=evidence["pull"]["merge_commit_sha"],
                    )

                # Fork PR.
                fork_pull = {
                    **open_pull,
                    "head": {
                        **open_pull["head"],
                        "repo": {"id": 999999, "full_name": "fork/tixology"},
                    },
                }
                with self.assertRaises(mod.Refused):
                    mod.validate_preview_offline(
                        repo,
                        base,
                        head,
                        fork_pull,
                        releases,
                        repo_dir=ROOT,
                        live_main=base,
                    )

    def test_v151_notes_and_ontology_preview_parity(self):
        mod = load_module()
        repo = "Epiphytic/tixology"
        base = git_repo(ROOT, "rev-parse", f"{V151_MERGE}^1")
        expected_notes = git_repo_bytes(ROOT, "cat-file", "blob", f"{V151_MERGE}:releases/{V151_TAG}.md")
        releases = [
            {"tag_name": V150_TAG, "draft": False, "prerelease": False},
            # Draft/prerelease entries must be ignored.
            {"tag_name": "v1.51.0-rc.1", "draft": False, "prerelease": True},
        ]

        result = mod.compute_notes(repo, base, releases, repo_dir=ROOT, reject_existing_tag=False)
        self.assertEqual(result["tag"], V151_TAG)
        self.assertEqual(result["previous"], V150_TAG)
        self.assertEqual(result["prior"], V150_COMMIT)
        self.assertEqual(result["notes"].encode("utf-8"), expected_notes)
        # Ensure prior unpublished failed attempts are included in the notes.
        for failed_prefix in ("3ba4f156", "f7e1a2d8"):
            self.assertIn(failed_prefix, result["notes"])

        pull = {
            "number": 774,
            "state": "open",
            "labels": [{"name": "phase-release"}],
            "base": {"sha": base, "ref": "main", "repo": {"id": 1481722192, "full_name": repo}},
            "head": {"sha": V151_MERGE, "ref": f"release/{V151_TAG}", "repo": {"id": 1481722192, "full_name": repo}},
        }
        validated = mod.validate_preview_offline(
            repo,
            base,
            V151_MERGE,
            pull,
            releases,
            repo_dir=ROOT,
            live_main=base,
        )
        self.assertEqual(validated["tag"], V151_TAG)
        self.assertEqual(validated["number"], 774)

        # Confirm the ontology files were part of the accepted diff.
        diff_files = git_repo(ROOT, "diff", "--no-renames", "--name-only", base, V151_MERGE).splitlines()
        self.assertIn("docs/ontology/history/delivery-operations.ttl", diff_files)
        self.assertIn("docs/ontology/specification/delivery-operations.ttl", diff_files)

        # Reject when live main has moved past base.
        with self.assertRaises(mod.Refused):
            mod.validate_preview_offline(
                repo,
                base,
                V151_MERGE,
                pull,
                releases,
                repo_dir=ROOT,
                live_main=V151_MERGE,
            )


class VersionAndPriorTagParity(unittest.TestCase):
    def setUp(self):
        fixtures.ReleaseInputs.setUp(self)
        self.repo = Path.cwd()
    git = fixtures.ReleaseInputs.git
    commit = fixtures.ReleaseInputs.commit

    def _run_phase_notes(self, repo, base, tagged):
        with patch("phase.published_tags", return_value=tagged):
            return phase.notes(repo, base)

    def test_bump_rules_match_phase_py(self):
        mod = load_module()
        self.git("update-ref", "refs/tags/v1.2.3", self.base)
        releases = [{"tag_name": "v1.2.3", "draft": False, "prerelease": False}]

        cases = [
            (["fix(cli): patch bug"], "v1.2.4"),
            (["docs: clarify readme"], "v1.2.4"),
            (["Non-angular commit title"], "v1.2.4"),
            (["feat(cli): add flag"], "v1.3.0"),
            (["feat(cli)!: break flag"], "v2.0.0"),
            (["refactor: drop flag\n\nBREAKING CHANGE: flag removed"], "v2.0.0"),
            (["chore: drop flag\n\nBREAKING-CHANGE: flag removed"], "v2.0.0"),
            (["feat: minor", "fix!: major", "docs: patch"], "v2.0.0"),
            (["fix: patch", "feat: minor", "docs: patch"], "v1.3.0"),
        ]
        prev = self.base
        for index, (messages, expected_tag) in enumerate(cases):
            branch = f"case-{index}"
            self.git("checkout", "-B", branch, self.base)
            tip = self.base
            for msg in messages:
                tip = self.commit(msg, {f"f-{index}-{len(msg)}.txt": msg})
            expected_t, expected_body = self._run_phase_notes("x/y", tip, {self.base: "v1.2.3"})
            actual = mod.compute_notes("x/y", tip, releases, repo_dir=Path.cwd())
            self.assertEqual(expected_t, expected_tag)
            self.assertEqual(actual["tag"], expected_t)
            self.assertEqual(actual["notes"], expected_body)
            self.assertEqual(actual["notes_sha256"], sha256(expected_body.encode()).hexdigest())
            prev = tip
        self.assertNotEqual(prev, self.base)

    def test_prior_tag_filtering_and_conflicts(self):
        mod = load_module()
        # Non-semver, draft, prerelease, and side-branch tags must be ignored.
        self.git("update-ref", "refs/tags/v1.0.0", self.base)
        self.git("update-ref", "refs/tags/v9.9.9", self.base)  # draft
        self.git("update-ref", "refs/tags/v8.8.8", self.base)  # prerelease
        self.git("update-ref", "refs/tags/not-semver", self.base)
        side = self.commit("feat: side work", {"side.txt": "x"})
        self.git("update-ref", "refs/tags/v7.0.0", side)
        self.git("reset", "--hard", self.base)

        # No work after prior tag.
        releases = [
            {"tag_name": "v1.0.0", "draft": False, "prerelease": False},
            {"tag_name": "v9.9.9", "draft": True, "prerelease": False},
            {"tag_name": "v8.8.8", "draft": False, "prerelease": True},
            {"tag_name": "not-semver", "draft": False, "prerelease": False},
            {"tag_name": "v7.0.0", "draft": False, "prerelease": False},
        ]
        with self.assertRaises(mod.Refused):
            mod.compute_notes("x/y", self.base, releases, repo_dir=Path.cwd())

        # No prior stable release at all.
        work = self.commit("feat: work", {"w.txt": "1"})
        with self.assertRaises(mod.Refused):
            mod.compute_notes("x/y", work, [], repo_dir=Path.cwd())

        # Multiple stable releases tagging same commit.
        self.git("update-ref", "refs/tags/v1.0.1", self.base)
        with self.assertRaises(mod.Refused):
            mod.compute_notes(
                "x/y",
                work,
                [
                    {"tag_name": "v1.0.0", "draft": False, "prerelease": False},
                    {"tag_name": "v1.0.1", "draft": False, "prerelease": False},
                ],
                repo_dir=Path.cwd(),
            )
        self.git("update-ref", "-d", "refs/tags/v1.0.1")

        # Duplicate stable release entries with same tag_name.
        with self.assertRaises(mod.Refused):
            mod.compute_notes(
                "x/y",
                work,
                [
                    {"tag_name": "v1.0.0", "draft": False, "prerelease": False},
                    {"tag_name": "v1.0.0", "draft": False, "prerelease": False},
                ],
                repo_dir=Path.cwd(),
            )

        # Ignores draft/prerelease/non-semver/side-branch tags cleanly.
        res = mod.compute_notes("x/y", work, releases, repo_dir=Path.cwd())
        self.assertEqual(res["previous"], "v1.0.0")
        self.assertEqual(res["tag"], "v1.1.0")

        # Computed tag already exists as a draft release -> refuse.
        with self.assertRaises(mod.Refused):
            mod.compute_notes(
                "x/y",
                work,
                [*releases, {"tag_name": "v1.1.0", "draft": True, "prerelease": False}],
                repo_dir=Path.cwd(),
            )

        # Computed tag already exists as a local tag ref -> refuse.
        self.git("update-ref", "refs/tags/v1.1.0", work)
        with self.assertRaises(mod.Refused):
            mod.compute_notes("x/y", work, releases, repo_dir=Path.cwd())
        self.git("update-ref", "-d", "refs/tags/v1.1.0")

        # Regenerating notes for same unpublished version after failed attempt succeeds.
        failed = self.commit("chore(release): complete phase v1.1.0", {"releases/v1.1.0.md": res["notes"]})
        fixed = self.commit("fix(ci): repair build", {"ci.txt": "ok"})
        retry = mod.compute_notes("x/y", fixed, releases, repo_dir=Path.cwd())
        self.assertEqual(retry["tag"], "v1.1.0")
        self.assertIn(failed, retry["notes"])
        self.assertIn(fixed, retry["notes"])

    def test_compute_tree_sha_does_not_mutate_repo(self):
        mod = load_module()
        self.git("update-ref", "refs/tags/v1.2.3", self.base)
        work = self.commit("feat: item", {"a.txt": "1"})
        releases = [{"tag_name": "v1.2.3", "draft": False, "prerelease": False}]
        notes_info = mod.compute_notes("x/y", work, releases, repo_dir=Path.cwd())
        notes_bytes = notes_info["notes"].encode("utf-8")
        objects_root = Path.cwd() / ".git/objects"
        before_objects = sorted(p.relative_to(objects_root) for p in objects_root.rglob("*") if p.is_file())
        blob_sha, tree_sha = mod.compute_tree_sha(Path.cwd(), work, notes_info["notes_path"], notes_bytes)
        after_objects = sorted(p.relative_to(objects_root) for p in objects_root.rglob("*") if p.is_file())
        self.assertEqual(before_objects, after_objects)
        self.assertRegex(blob_sha, r"^[0-9a-f]{40}$")
        self.assertRegex(tree_sha, r"^[0-9a-f]{40}$")

        # Compare against a real commit containing the exact notes file.
        tip = self.commit("chore(release): complete phase v1.3.0", {notes_info["notes_path"]: notes_info["notes"]})
        self.assertEqual(tree_sha, self.git("rev-parse", f"{tip}^{{tree}}"))
        self.assertEqual(blob_sha, self.git("rev-parse", f"{tip}:{notes_info['notes_path']}"))


class PreviewValidationTests(unittest.TestCase):
    def setUp(self):
        fixtures.ReleaseInputs.setUp(self)
        self.repo = Path.cwd()
    git = fixtures.ReleaseInputs.git
    commit = fixtures.ReleaseInputs.commit

    def _setup_valid(self):
        self.git("update-ref", "refs/tags/v1.0.0", self.base)
        self.work = self.commit("feat: add feature", {"src.txt": "hello"})
        self.releases = [{"tag_name": "v1.0.0", "draft": False, "prerelease": False}]
        self.info = load_module().compute_notes("x/y", self.work, self.releases, repo_dir=Path.cwd())
        self.path = self.info["notes_path"]
        self.tip = self.commit(
            "chore(release): complete phase v1.1.0",
            {self.path: self.info["notes"], "docs/ontology/history.ttl": "@prefix tx: <urn:x:> .\n"},
        )
        self.pull = {
            "number": 12,
            "state": "open",
            "labels": [{"name": "phase-release"}],
            "base": {"sha": self.work, "ref": "main", "repo": {"id": 10, "full_name": "x/y"}},
            "head": {"sha": self.tip, "ref": "release/v1.1.0", "repo": {"id": 10, "full_name": "x/y"}},
        }

    def test_path_filter(self):
        mod = load_module()
        self.assertTrue(mod.matches_release_notes_path("releases/v1.36.0.md"))
        self.assertTrue(mod.matches_release_notes_path("releases/v0.1.0.md"))
        for bad in (
            "releases/sub/v1.36.0.md",
            "releases/README.md",
            "docs/releases/v1.36.0.md",
            "releases/v1.36.0.txt",
            "releases/1.36.0.md",
        ):
            self.assertFalse(mod.matches_release_notes_path(bad), bad)

    def test_valid_and_all_rejection_cases(self):
        mod = load_module()
        self._setup_valid()

        # Happy path (with optional working_tree bytes check).
        wt = Path.cwd()
        res = mod.validate_preview_offline(
            "x/y", self.work, self.tip, self.pull, self.releases,
            repo_dir=Path.cwd(), live_main=self.work, working_tree=wt,
        )
        self.assertEqual(res, {"tag": "v1.1.0", "number": 12, "notes_path": self.path, "notes_sha256": self.info["notes_sha256"]})

        # Reject missing label, wrong ref, non-main base, closed PR, fork repo, stale live_main.
        bad_pulls = [
            {**self.pull, "labels": []},
            {**self.pull, "head": {**self.pull["head"], "ref": "feature/v1.1.0"}},
            {**self.pull, "base": {**self.pull["base"], "ref": "develop"}},
            {**self.pull, "state": "closed"},
            {**self.pull, "head": {**self.pull["head"], "repo": {"id": 99, "full_name": "fork/y"}}},
            {**self.pull, "base": {**self.pull["base"], "repo": {"id": 99, "full_name": "x/y"}}},
        ]
        for bad in bad_pulls:
            with self.assertRaises(mod.Refused):
                mod.validate_preview_offline(
                    "x/y", self.work, self.tip, bad, self.releases,
                    repo_dir=Path.cwd(), live_main=self.work,
                )

        # Stale live_main.
        with self.assertRaises(mod.Refused):
            mod.validate_preview_offline(
                "x/y", self.work, self.tip, self.pull, self.releases,
                repo_dir=Path.cwd(), live_main=self.base,
            )

        # Working tree mismatch.
        (wt / self.path).write_text(self.info["notes"] + "\n")
        with self.assertRaises(mod.Refused):
            mod.validate_preview_offline(
                "x/y", self.work, self.tip, self.pull, self.releases,
                repo_dir=Path.cwd(), live_main=self.work, working_tree=wt,
            )

        # Edited notes (missing trailing newline and extra newline).
        for edited in (self.info["notes"].rstrip("\n"), self.info["notes"] + "\n", "edited\n"):
            self.git("reset", "--hard", self.work)
            bad_tip = self.commit("bad notes", {self.path: edited})
            with self.assertRaises(mod.Refused):
                mod.validate_preview_offline(
                    "x/y", self.work, bad_tip,
                    {**self.pull, "head": {**self.pull["head"], "sha": bad_tip}},
                    self.releases, repo_dir=Path.cwd(), live_main=self.work,
                )

        # Non-ontology extra file (build.rs and docs/ontology/README.md).
        for extra_path in ("build.rs", "docs/ontology/README.md"):
            self.git("reset", "--hard", self.work)
            bad_tip = self.commit("extra file", {self.path: self.info["notes"], extra_path: "x"})
            with self.assertRaises(mod.Refused):
                mod.validate_preview_offline(
                    "x/y", self.work, bad_tip,
                    {**self.pull, "head": {**self.pull["head"], "sha": bad_tip}},
                    self.releases, repo_dir=Path.cwd(), live_main=self.work,
                )

        # Stale notes computed from an earlier base.
        self.git("reset", "--hard", self.work)
        newer_base = self.commit("feat: newer commit", {"newer.txt": "2"})
        stale_tip = self.commit("stale notes", {self.path: self.info["notes"]})
        with self.assertRaises(mod.Refused):
            mod.validate_preview_offline(
                "x/y", newer_base, stale_tip,
                {**self.pull, "base": {**self.pull["base"], "sha": newer_base},
                 "head": {**self.pull["head"], "sha": stale_tip}},
                self.releases, repo_dir=Path.cwd(), live_main=newer_base,
            )

        # Commit not descended from base (diverged).
        self.git("reset", "--hard", self.base)
        diverged = self.commit("diverged", {self.path: self.info["notes"]})
        with self.assertRaises(mod.Refused):
            mod.validate_preview_offline(
                "x/y", self.work, diverged,
                {**self.pull, "head": {**self.pull["head"], "sha": diverged}},
                self.releases, repo_dir=Path.cwd(), live_main=self.work,
            )

        # Renamed non-ontology file (rename src.txt -> releases/v1.1.0.md) must fail.
        self.git("reset", "--hard", self.work)
        (wt / self.path).parent.mkdir(parents=True, exist_ok=True)
        self.git("mv", "src.txt", self.path)
        (wt / self.path).write_text(self.info["notes"])
        self.git("add", self.path)
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", "rename into notes")
        ren_tip = self.git("rev-parse", "HEAD")
        with self.assertRaises(mod.Refused):
            mod.validate_preview_offline(
                "x/y", self.work, ren_tip,
                {**self.pull, "head": {**self.pull["head"], "sha": ren_tip}},
                self.releases, repo_dir=Path.cwd(), live_main=self.work,
            )

        # Renamed ontology file (docs/ontology/a.ttl -> docs/ontology/b.ttl) matches phase.py (--no-renames).
        self.git("reset", "--hard", self.work)
        ont_base = self.commit("add ontology", {"docs/ontology/a.ttl": "@prefix tx: <urn:x:> .\n"})
        self.git("update-ref", "refs/tags/v1.0.1", ont_base)
        ont_releases = [{"tag_name": "v1.0.1", "draft": False, "prerelease": False}]
        ont_work = self.commit("feat: ontology work", {"o.txt": "1"})
        ont_info = mod.compute_notes("x/y", ont_work, ont_releases, repo_dir=Path.cwd())
        self.git("mv", "docs/ontology/a.ttl", "docs/ontology/b.ttl")
        (wt / ont_info["notes_path"]).parent.mkdir(parents=True, exist_ok=True)
        (wt / ont_info["notes_path"]).write_text(ont_info["notes"])
        self.git("add", ont_info["notes_path"])
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", "rename ontology")
        ont_ren_tip = self.git("rev-parse", "HEAD")
        ont_pull = {
            **self.pull,
            "base": {**self.pull["base"], "sha": ont_work},
            "head": {**self.pull["head"], "sha": ont_ren_tip, "ref": f"release/{ont_info['tag']}"},
        }
        res_ren = mod.validate_preview_offline(
            "x/y", ont_work, ont_ren_tip, ont_pull, ont_releases,
            repo_dir=Path.cwd(), live_main=ont_work,
        )
        self.assertEqual(res_ren["tag"], ont_info["tag"])

        # Symlinked notes file (mode 120000) must be rejected even if target bytes match.
        self.git("reset", "--hard", self.work)
        (wt / "notes-target.md").write_text(self.info["notes"])
        (wt / self.path).parent.mkdir(parents=True, exist_ok=True)
        os.symlink("../notes-target.md", wt / self.path)
        self.git("add", "notes-target.md", self.path)
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", "symlink notes")
        sym_tip = self.git("rev-parse", "HEAD")
        # Also test symlink pointing to an existing tracked file without adding a second changed file.
        self.git("reset", "--hard", self.work)
        target_bytes = self.info["notes"]
        sym_base = self.commit("add target", {"src.txt": target_bytes})
        self.git("update-ref", "refs/tags/v1.0.2", sym_base)
        sym_releases = [{"tag_name": "v1.0.2", "draft": False, "prerelease": False}]
        sym_work = self.commit("feat: sym work", {"s.txt": "1"})
        sym_info = mod.compute_notes("x/y", sym_work, sym_releases, repo_dir=Path.cwd())
        sym_blob = self.git("hash-object", "-w", "--stdin") if False else subprocess.check_output(
            ["git", "-C", str(Path.cwd()), "hash-object", "-w", "--stdin"],
            input=sym_info["notes"].encode("utf-8"),
            text=False,
        ).decode("ascii").strip()
        (wt / sym_info["notes_path"]).parent.mkdir(parents=True, exist_ok=True)
        self.git("update-index", "--add", "--cacheinfo", f"120000,{sym_blob},{sym_info['notes_path']}")
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", "symlink mode notes")
        sym_only_tip = self.git("rev-parse", "HEAD")
        with self.assertRaisesRegex(mod.Refused, "100644"):
            mod.validate_preview_offline(
                "x/y", sym_work, sym_only_tip,
                {
                    **self.pull,
                    "base": {**self.pull["base"], "sha": sym_work},
                    "head": {**self.pull["head"], "sha": sym_only_tip, "ref": f"release/{sym_info['tag']}"},
                },
                sym_releases, repo_dir=Path.cwd(), live_main=sym_work,
            )
        self.assertNotEqual(sym_tip, sym_only_tip)


class FakePrepareGitHub:
    """In-memory GitHub REST API simulator for prepare_release."""

    def __init__(self, repo, base, releases=None):
        self.repo = repo
        self.main_sha = base
        self.releases = list(releases or [])
        self.tags = {}
        self.branches = {}
        self.blobs = {}
        self.trees = {}
        self.commits = {}
        self.pulls = []
        self.calls = []
        self.lose_ref_reply = False
        self.lose_pr_reply = False
        self.race_422_branch = None
        self.on_before_create_ref = None
        self.on_before_create_pr = None

    def _next_sha(self, label):
        return sha256(label.encode()).hexdigest()[:40]

    def __call__(self, path, body=None, *, method="GET", allow_404=False, allow_422=False):
        self.calls.append((method, path, body))
        if method == "POST" and path.startswith("releases"):
            raise AssertionError("prepare_release must never create releases")
        if method == "POST" and path == "git/refs" and body["ref"].startswith("refs/tags/"):
            raise AssertionError("prepare_release must never create tags")

        if method == "GET":
            if path == "":
                return {"id": 10, "full_name": self.repo}
            if path == "git/ref/heads/main":
                return {"object": {"type": "commit", "sha": self.main_sha}}
            if path.startswith("releases?"):
                return self.releases
            if path.startswith("git/ref/tags/"):
                tag = path.removeprefix("git/ref/tags/")
                if tag in self.tags:
                    return {"ref": f"refs/tags/{tag}", "object": {"type": "commit", "sha": self.tags[tag]}}
                if allow_404:
                    return None
                raise AssertionError(f"404 {path}")
            if path.startswith("git/ref/heads/"):
                branch = path.removeprefix("git/ref/heads/")
                if branch in self.branches:
                    return {"ref": f"refs/heads/{branch}", "object": {"type": "commit", "sha": self.branches[branch]}}
                if allow_404:
                    return None
                raise AssertionError(f"404 {path}")
            if path.startswith("git/commits/"):
                sha = path.removeprefix("git/commits/")
                if sha in self.commits:
                    return self.commits[sha]
                if allow_404:
                    return None
                raise AssertionError(f"404 {path}")
            if path.startswith("pulls?"):
                return [p for p in self.pulls if p["state"] == "open"]
            raise AssertionError(f"unexpected GET {path}")

        if method == "POST":
            if path == "git/blobs":
                sha = self._next_sha("blob:" + body["content"])
                self.blobs[sha] = body
                return {"sha": sha}
            if path == "git/trees":
                sha = self._next_sha(json.dumps(body, sort_keys=True))
                self.trees[sha] = body
                return {"sha": sha}
            if path == "git/commits":
                sha = self._next_sha(json.dumps(body, sort_keys=True))
                self.commits[sha] = {
                    "sha": sha,
                    "tree": {"sha": body["tree"]},
                    "parents": [{"sha": p} for p in body["parents"]],
                    "message": body["message"],
                }
                if self.on_before_create_ref:
                    cb, self.on_before_create_ref = self.on_before_create_ref, None
                    cb()
                return {"sha": sha}
            if path == "git/refs":
                branch = body["ref"].removeprefix("refs/heads/")
                if self.race_422_branch is not None:
                    self.branches[branch] = self.race_422_branch
                    self.race_422_branch = None
                    if allow_422:
                        return None
                if branch in self.branches:
                    if allow_422:
                        return None
                    raise AssertionError("branch already exists")
                self.branches[branch] = body["sha"]
                if self.lose_ref_reply:
                    self.lose_ref_reply = False
                    raise TimeoutError("lost reply after creating ref")
                return {"ref": body["ref"], "object": {"type": "commit", "sha": body["sha"]}}
            if path == "pulls":
                if self.on_before_create_pr:
                    cb, self.on_before_create_pr = self.on_before_create_pr, None
                    cb()
                number = len(self.pulls) + 1
                pr = {
                    "number": number,
                    "state": "open",
                    "title": body["title"],
                    "body": body["body"],
                    "head": {"ref": body["head"], "sha": self.branches[body["head"]], "repo": {"id": 10, "full_name": self.repo}},
                    "base": {"ref": body["base"], "sha": self.main_sha, "repo": {"id": 10, "full_name": self.repo}},
                    "labels": [],
                    "html_url": f"https://github.com/{self.repo}/pull/{number}",
                }
                self.pulls.append(pr)
                if self.lose_pr_reply:
                    self.lose_pr_reply = False
                    raise TimeoutError("lost reply after creating PR")
                return pr
            if path.startswith("issues/") and path.endswith("/labels"):
                num = int(path.split("/")[1])
                pr = next(p for p in self.pulls if p["number"] == num)
                existing = {lbl["name"] for lbl in pr["labels"]}
                for name in body["labels"]:
                    if name not in existing:
                        pr["labels"].append({"name": name})
                return pr["labels"]
            raise AssertionError(f"unexpected POST {path}")
        raise AssertionError(f"unexpected {method} {path}")


class PrepareReleaseAdapterTests(unittest.TestCase):
    def setUp(self):
        fixtures.ReleaseInputs.setUp(self)
        self.repo = Path.cwd()
    git = fixtures.ReleaseInputs.git
    commit = fixtures.ReleaseInputs.commit

    def _setup(self, *, create_pr=False):
        self.git("update-ref", "refs/tags/v1.0.0", self.base)
        self.work = self.commit("feat: new feature", {"f.txt": "1"})
        self.releases = [{"tag_name": "v1.0.0", "draft": False, "prerelease": False}]
        self.gh = FakePrepareGitHub("x/y", self.work, self.releases)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.state.chmod(0o700)
        self.pin = {
            "repository": "x/y",
            "repository_id": 10,
            "base": self.work,
            "ref": "refs/heads/main",
            "expires_at": 200,
            "create_pr": create_pr,
        }

    def test_happy_path_no_pr_and_duplicate_delivery(self):
        mod = load_module()
        self._setup(create_pr=False)
        notes = mod.compute_notes("x/y", self.work, self.releases, repo_dir=self.repo)
        _, expected_tree = mod.compute_tree_sha(self.repo, self.work, notes["notes_path"], notes["notes"].encode())

        # Override fake tree SHA so we assert exact offline verification parity.
        orig = self.gh.__call__

        def gh_exact(path, body=None, **kw):
            if kw.get("method") == "POST" and path == "git/trees":
                self.gh.trees[expected_tree] = body
                return {"sha": expected_tree}
            return orig(path, body, **kw)

        res1 = mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.assertEqual(res1["tag"], "v1.1.0")
        self.assertEqual(res1["branch"], "release/v1.1.0")
        self.assertIsNone(res1["pull_number"])
        self.assertEqual(
            res1["pr_metadata"]["command"],
            "gh pr create --base main --head release/v1.1.0 --label phase-release --fill",
        )
        self.assertEqual(self.gh.pulls, [])
        self.assertEqual(self.gh.tags, {})
        ref_posts = [c for c in self.gh.calls if c[0] == "POST" and c[1] == "git/refs"]
        self.assertEqual(len(ref_posts), 1)

        # Duplicate retry returns exact same commit SHA without creating a second branch/commit.
        res2 = mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.assertEqual(res2["commit"], res1["commit"])
        self.assertEqual(res2["tree"], expected_tree)
        ref_posts = [c for c in self.gh.calls if c[0] == "POST" and c[1] == "git/refs"]
        self.assertEqual(len(ref_posts), 1)

    def test_lost_ref_reply_reconciles_and_marker_blocks_blind_retry(self):
        mod = load_module()
        self._setup(create_pr=False)
        notes = mod.compute_notes("x/y", self.work, self.releases, repo_dir=self.repo)
        _, expected_tree = mod.compute_tree_sha(self.repo, self.work, notes["notes_path"], notes["notes"].encode())

        orig = self.gh.__call__

        def gh_exact(path, body=None, **kw):
            if kw.get("method") == "POST" and path == "git/trees":
                self.gh.trees[expected_tree] = body
                return {"sha": expected_tree}
            return orig(path, body, **kw)

        self.gh.lose_ref_reply = True
        with self.assertRaises(TimeoutError):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        # Retry reconciles existing matching branch.
        res = mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.assertEqual(res["commit"], self.gh.branches["release/v1.1.0"])
        self.assertEqual(len([c for c in self.gh.calls if c[0] == "POST" and c[1] == "git/refs"]), 1)

        # If remote branch disappears while reservation marker exists, fail closed.
        self.gh.branches.clear()
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.assertEqual(len([c for c in self.gh.calls if c[0] == "POST" and c[1] == "git/refs"]), 1)

    def test_concurrent_422_reconciles_match_and_rejects_conflict(self):
        mod = load_module()
        self._setup(create_pr=False)
        notes = mod.compute_notes("x/y", self.work, self.releases, repo_dir=self.repo)
        _, expected_tree = mod.compute_tree_sha(self.repo, self.work, notes["notes_path"], notes["notes"].encode())

        race_commit = "c" * 40
        self.gh.commits[race_commit] = {
            "sha": race_commit,
            "tree": {"sha": expected_tree},
            "parents": [{"sha": self.work}],
            "message": notes["commit_message"],
        }
        self.gh.race_422_branch = race_commit
        orig = self.gh.__call__

        def gh_exact(path, body=None, **kw):
            if kw.get("method") == "POST" and path == "git/trees":
                self.gh.trees[expected_tree] = body
                return {"sha": expected_tree}
            return orig(path, body, **kw)

        res = mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.assertEqual(res["commit"], race_commit)

        # Conflicting existing branch with wrong parent must fail closed.
        self.gh.commits[race_commit]["parents"] = [{"sha": self.base}]
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)

    def test_create_pr_idempotent_across_lost_reply_and_duplicates(self):
        mod = load_module()
        self._setup(create_pr=True)
        notes = mod.compute_notes("x/y", self.work, self.releases, repo_dir=self.repo)
        _, expected_tree = mod.compute_tree_sha(self.repo, self.work, notes["notes_path"], notes["notes"].encode())

        orig = self.gh.__call__

        def gh_exact(path, body=None, **kw):
            if kw.get("method") == "POST" and path == "git/trees":
                self.gh.trees[expected_tree] = body
                return {"sha": expected_tree}
            return orig(path, body, **kw)

        self.gh.lose_pr_reply = True
        with self.assertRaises(TimeoutError):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.assertEqual(len(self.gh.pulls), 1)

        res = mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.assertEqual(res["pull_number"], 1)
        self.assertEqual(len(self.gh.pulls), 1)
        self.assertEqual(self.gh.pulls[0]["body"], "")
        self.assertEqual([lbl["name"] for lbl in self.gh.pulls[0]["labels"]], ["phase-release"])
        self.assertEqual(len([c for c in self.gh.calls if c[0] == "POST" and c[1] == "pulls"]), 1)

        # Duplicate open PRs must refuse.
        self.gh.pulls.append({**self.gh.pulls[0], "number": 2})
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)

        # Stale base on existing open PR must refuse.
        self.gh.pulls.pop()
        self.gh.pulls[0]["base"]["sha"] = self.base
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)

    def test_stale_main_toctou_existing_tag_and_security(self):
        mod = load_module()
        self._setup(create_pr=False)
        notes = mod.compute_notes("x/y", self.work, self.releases, repo_dir=self.repo)
        _, expected_tree = mod.compute_tree_sha(self.repo, self.work, notes["notes_path"], notes["notes"].encode())

        orig = self.gh.__call__

        def gh_exact(path, body=None, **kw):
            if kw.get("method") == "POST" and path == "git/trees":
                self.gh.trees[expected_tree] = body
                return {"sha": expected_tree}
            return orig(path, body, **kw)

        # Wrong ref / expired pin.
        with self.assertRaises(mod.Refused):
            mod.prepare_release({**self.pin, "ref": "refs/heads/dev"}, self.repo, gh_exact, self.state, now=lambda: 100)
        with self.assertRaises(mod.Refused):
            mod.prepare_release({**self.pin, "expires_at": 100}, self.repo, gh_exact, self.state, now=lambda: 100)

        # Live main != base.
        self.gh.main_sha = self.base
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.gh.main_sha = self.work

        # Existing tag on GitHub.
        self.gh.tags["v1.1.0"] = self.work
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.gh.tags.clear()

        # Existing draft release on GitHub.
        self.gh.releases.append({"tag_name": "v1.1.0", "draft": True, "prerelease": False})
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.gh.releases.pop()

        # TOCTOU: main advances right before POST git/refs.
        def move_main():
            self.gh.main_sha = self.base

        self.gh.on_before_create_ref = move_main
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.assertEqual(self.gh.branches, {})

        # Non-private state directory rejected.
        self.state.chmod(0o755)
        with self.assertRaises(mod.Refused):
            mod.prepare_release(self.pin, self.repo, gh_exact, self.state, now=lambda: 100)
        self.state.chmod(0o700)

        # Mismatched repository_id rejected before any write.
        with self.assertRaises(mod.Refused):
            mod.prepare_release({**self.pin, "repository_id": 999}, self.repo, gh_exact, self.state, now=lambda: 100)

        # Explicit POST allowlist blocks tags, releases, and unknown endpoints.
        client = mod.github_api("x/y", "ghs_test_token")
        for bad_path, bad_body in (
            ("git/tags", {"tag": "v1.1.0"}),
            ("git/refs/tags/v1.1.0", {"sha": self.work}),
            ("git/refs", {"ref": "refs/tags/v1.1.0", "sha": self.work}),
            ("git/refs", {"ref": "refs/heads/main", "sha": self.work}),
            ("releases", {"tag_name": "v1.1.0"}),
            ("releases/123/assets", {}),
            ("merges", {"base": "main", "head": "release/v1.1.0"}),
            ("issues/0/labels", {"labels": ["phase-release"]}),
        ):
            with self.assertRaises(mod.Refused, msg=f"POST {bad_path} should be refused"):
                client(bad_path, bad_body, method="POST")

        # Duplicate JSON keys rejected by unique object_pairs_hook.
        with self.assertRaises(mod.Refused):
            json.loads('{"a": 1, "a": 2}', object_pairs_hook=mod.unique)


class PreviewWebhookAndReportTests(unittest.TestCase):
    def setUp(self):
        self.repo = {"id": 20, "full_name": "example/code"}
        self.pull = {
            "number": 7,
            "state": "open",
            "labels": [{"name": "phase-release"}],
            "base": {"sha": "b" * 40, "ref": "main", "repo": self.repo},
            "head": {"sha": "a" * 40, "ref": "release/v1.2.0", "repo": self.repo},
        }
        self.event = {
            "action": "opened",
            "number": 7,
            "repository": self.repo,
            "pull_request": self.pull,
        }
        self.plan = self._make_plan(True)
        self.pin = self._make_pin(True, self.plan)
        self.secret = b"s" * 32
        self.files = [{"filename": "releases/v1.2.0.md"}]
        self.tip = "b" * 40
        self.live = self.pull
        self.state = "waiting_for_listener"
        self.calls = []
        self.superseded_at = None

    def _make_plan(self, has_label):
        return {
            "repository": "example/code",
            "head": "a" * 40,
            "tree": "c" * 40,
            "policy_sha256": "d" * 64,
            "execution_sha256": "e" * 64,
            "execution": {"approval": "f" * 64, "image": "sha256:" + "a" * 64},
            "checks": [
                {
                    "check_id": "preview",
                    "kind": "command",
                    "argv": ["fixture", "--phase-release-label", "true" if has_label else "false"],
                    "version": "1",
                }
            ],
        }

    def _make_pin(self, has_label, plan):
        return {
            "repository_id": 20,
            "pr": 7,
            "base": "b" * 40,
            "ticket": "preview-7",
            "project": "example",
            "revision": 1,
            "has_phase_release_label": has_label,
            "plan_sha256": canonical_digest(plan),
            "expires_at": 200,
        }

    def github(self, path, body=None, **kw):
        if path == "git/ref/heads/main":
            return {"object": {"type": "commit", "sha": self.tip}}
        if path == "pulls/7":
            return self.live
        if path.startswith("pulls/7/files"):
            return self.files
        if path == "git/commits/" + "a" * 40:
            return {"sha": "a" * 40, "tree": {"sha": "c" * 40}}
        raise AssertionError(path)

    def _snapshot(self, pin=None, plan=None):
        pin = self.pin if pin is None else pin
        plan = self.plan if plan is None else plan
        req = {k: plan[k] for k in ("repository", "head", "tree", "policy_sha256", "checks")}
        req.update({k: pin[k] for k in ("project", "ticket", "revision", "plan_sha256")})
        req.update(state="ready_for_ci", version=1)
        req["request_id"] = canonical_digest(req)
        return req

    def tix(self, *args, pin=None, plan=None):
        self.calls.append(args)
        req = self._snapshot(pin, plan)
        if args[0] == "request":
            return req
        if args[0] == "supersede":
            self.state = "superseded"
            self.superseded_at = 123
            return {"request_id": req["request_id"], "superseded_at": 123}
        op = req["request_id"] + ".0"
        run_id = sha256(f'ci-run:"{op}":1'.encode()).hexdigest()
        dispatch = {
            "state": self.state,
            "checks": [
                {
                    "check_id": "preview",
                    "operation_id": op,
                    "run_id": run_id,
                    "attempt": 1,
                    "state": "cancelled" if self.state == "superseded" else "running",
                    "required": 1,
                    "retry_authorized": 0,
                }
            ],
        }
        if self.superseded_at is not None:
            dispatch["superseded_at"] = self.superseded_at
        return {"request": req, "dispatch": dispatch}

    def _sign_event(self, event=None, corrupt=False):
        raw = json.dumps(event or self.event).encode()
        sig = "sha256=" + hmac.digest(self.secret, raw, "sha256").hex()
        return sig, raw + (b" " if corrupt else b"")

    def test_admit_preview_refuses_fork_pr_without_tix_submission(self):
        mod = load_module()
        fork_repo = {**self.repo, "id": self.repo["id"] + 999, "full_name": "attacker/code"}
        self.event["pull_request"] = {
            **self.pull,
            "head": {**self.pull["head"], "repo": fork_repo},
        }
        self.event["action"] = "opened"
        sig, raw = self._sign_event()
        tix_calls = []
        with self.assertRaises(mod.Refused):
            mod.admit_preview(
                self.pin,
                self.plan,
                self.secret,
                sig,
                raw,
                self.github,
                lambda *a: tix_calls.append(a),
                now=lambda: 100,
            )
        self.assertEqual(tix_calls, [])

    def test_admit_preview_actions_skip_dedup_and_label_change(self):
        mod = load_module()
        keys = set()
        for action in ("opened", "reopened", "synchronize", "labeled", "unlabeled", "ready_for_review"):
            self.event["action"] = action
            sig, raw = self._sign_event()
            keys.add(
                mod.admit_preview(self.pin, self.plan, self.secret, sig, raw, self.github, self.tix, now=lambda: 100)
            )
        self.assertEqual(len(keys), 1)
        req_calls = [c for c in self.calls if c[0] == "request"]
        self.assertEqual(len({tuple(c) for c in req_calls}), 1)
        first_op = req_calls[0][req_calls[0].index("--operation-key") + 1]
        self.assertTrue(first_op.startswith("preview-v1-"))

        # Label change requires a distinct label-bound plan and produces a distinct request_id.
        unlabeled_pull = {**self.pull, "labels": []}
        self.live = unlabeled_pull
        self.event["pull_request"] = unlabeled_pull
        sig, raw = self._sign_event()
        unlabeled_plan = self._make_plan(False)
        unlabeled_pin = self._make_pin(False, unlabeled_plan)

        # Reusing the old label's plan for the new label state must refuse.
        with self.assertRaises(mod.Refused):
            mod.admit_preview(unlabeled_pin, self.plan, self.secret, sig, raw, self.github, self.tix, now=lambda: 100)

        unlabeled_tix = lambda *args: self.tix(*args, pin=unlabeled_pin, plan=unlabeled_plan)
        labeled_req_id = next(iter(keys))
        unlabeled_req_id = mod.admit_preview(
            unlabeled_pin, unlabeled_plan, self.secret, sig, raw, self.github, unlabeled_tix, now=lambda: 100
        )
        self.assertNotEqual(labeled_req_id, unlabeled_req_id)
        new_op = [c for c in self.calls if c[0] == "request"][-1]
        second_op = new_op[new_op.index("--operation-key") + 1]
        self.assertNotEqual(first_op, second_op)

        # superseding with the old label pin cannot cancel the new label's request.
        sup_before = len([c for c in self.calls if c[0] == "supersede"])
        with self.assertRaises(mod.Refused):
            mod.supersede_preview(self.pin, self.plan, unlabeled_req_id, self.github, self.tix, now=lambda: 100)
        self.assertEqual(len([c for c in self.calls if c[0] == "supersede"]), sup_before)

        # Non-release-notes PR files skip with zero Tix calls.
        self.calls.clear()
        self.files = [{"filename": "README.md"}]
        res = mod.admit_preview(unlabeled_pin, unlabeled_plan, self.secret, sig, raw, self.github, unlabeled_tix, now=lambda: 100)
        self.assertEqual(res, {"status": "skipped", "reason": "no_release_notes_path"})
        self.assertEqual(self.calls, [])

        # Bad signature, unsupported action, stale main, superseded reply.
        self.files = [{"filename": "releases/v1.2.0.md"}]
        sig_bad, raw_bad = self._sign_event(corrupt=True)
        with self.assertRaises(mod.Refused):
            mod.admit_preview(unlabeled_pin, unlabeled_plan, self.secret, sig_bad, raw_bad, self.github, unlabeled_tix, now=lambda: 100)
        for bad_action in ("closed", "edited"):
            sig_a, raw_a = self._sign_event({**self.event, "action": bad_action})
            with self.assertRaises(mod.Refused):
                mod.admit_preview(unlabeled_pin, unlabeled_plan, self.secret, sig_a, raw_a, self.github, unlabeled_tix, now=lambda: 100)
        self.tip = "f" * 40
        with self.assertRaises(mod.Refused):
            mod.admit_preview(unlabeled_pin, unlabeled_plan, self.secret, sig, raw, self.github, unlabeled_tix, now=lambda: 100)
        self.tip = "b" * 40
        self.state = "superseded"
        self.superseded_at = 123
        with self.assertRaises(mod.Superseded):
            mod.admit_preview(unlabeled_pin, unlabeled_plan, self.secret, sig, raw, self.github, unlabeled_tix, now=lambda: 100)

        # Post-submit PR/main drift raises Unconfirmed.
        self.state = "waiting_for_listener"
        self.superseded_at = None

        def drift_on_submit(*args):
            res = unlabeled_tix(*args)
            if args[0] == "request":
                self.tip = "e" * 40
            return res

        with self.assertRaisesRegex(mod.Unconfirmed, "Inspect preview request"):
            mod.admit_preview(unlabeled_pin, unlabeled_plan, self.secret, sig, raw, self.github, drift_on_submit, now=lambda: 100)

    def test_supersede_preview_on_label_change_and_lost_reply(self):
        mod = load_module()
        key = self._snapshot()["request_id"]
        op = key + ".0"
        run_id = sha256(f'ci-run:"{op}":1'.encode()).hexdigest()

        # Current matching PR refuses supersession.
        with self.assertRaises(mod.Refused):
            mod.supersede_preview(self.pin, self.plan, key, self.github, self.tix, now=lambda: 100)

        # Label change triggers supersession.
        self.live = {**self.pull, "labels": []}
        orig_tix = self.tix

        def lost_once(*args):
            res = orig_tix(*args)
            if args[0] == "supersede":
                raise TimeoutError("lost reply")
            return res

        cancelled = mod.supersede_preview(self.pin, self.plan, key, self.github, lost_once, now=lambda: 100)
        self.assertEqual(cancelled, [run_id])
        # Replay returns identical cancelled run IDs without issuing another supersede write.
        sup_calls = len([c for c in self.calls if c[0] == "supersede"])
        self.assertEqual(
            mod.supersede_preview(self.pin, self.plan, key, self.github, orig_tix, now=lambda: 100),
            [run_id],
        )
        self.assertEqual(len([c for c in self.calls if c[0] == "supersede"]), sup_calls)

    def _make_preview_repo(self):
        mod = load_module()
        tmp = tempfile.TemporaryDirectory(prefix="mci08-rep-")
        self.addCleanup(tmp.cleanup)
        repo_dir = Path(tmp.name) / "repo"
        repo_dir.mkdir()
        env = {
            "PATH": os.environ["PATH"],
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.com",
        }

        def g(*args):
            return subprocess.check_output(["git", "-C", str(repo_dir), *args], env=env, text=True).strip()

        g("init", "-q", "-b", "main")
        (repo_dir / "f.txt").write_text("base\n")
        g("add", "f.txt")
        g("-c", "commit.gpgsign=false", "commit", "-qm", "chore: initial")
        base_tag = g("rev-parse", "HEAD")
        g("update-ref", "refs/tags/v1.0.0", base_tag)
        (repo_dir / "f.txt").write_text("feat\n")
        g("add", "f.txt")
        g("-c", "commit.gpgsign=false", "commit", "-qm", "feat: add item")
        work = g("rev-parse", "HEAD")
        releases = [{"tag_name": "v1.0.0", "draft": False, "prerelease": False}]
        info = mod.compute_notes("example/code", work, releases, repo_dir=repo_dir)
        notes_path = repo_dir / info["notes_path"]
        notes_path.parent.mkdir(parents=True, exist_ok=True)
        notes_path.write_text(info["notes"])
        g("add", info["notes_path"])
        g("-c", "commit.gpgsign=false", "commit", "-qm", info["commit_message"])
        valid_tip = g("rev-parse", "HEAD")
        valid_tree = g("rev-parse", f"{valid_tip}^{{tree}}")

        # Tampered notes commit.
        g("checkout", "-q", "--detach", work)
        notes_path.parent.mkdir(parents=True, exist_ok=True)
        notes_path.write_text(info["notes"] + "tampered\n")
        g("add", info["notes_path"])
        g("-c", "commit.gpgsign=false", "commit", "-qm", "tampered")
        tampered_tip = g("rev-parse", "HEAD")
        tampered_tree = g("rev-parse", f"{tampered_tip}^{{tree}}")

        # Extra non-ontology file commit.
        g("checkout", "-q", "--detach", work)
        notes_path.parent.mkdir(parents=True, exist_ok=True)
        notes_path.write_text(info["notes"])
        (repo_dir / "extra.txt").write_text("unexpected\n")
        g("add", info["notes_path"], "extra.txt")
        g("-c", "commit.gpgsign=false", "commit", "-qm", "extra")
        extra_tip = g("rev-parse", "HEAD")
        extra_tree = g("rev-parse", f"{extra_tip}^{{tree}}")

        return {
            "repo_dir": repo_dir,
            "work": work,
            "releases": releases,
            "info": info,
            "valid": (valid_tip, valid_tree),
            "tampered": (tampered_tip, tampered_tree),
            "extra": (extra_tip, extra_tree),
        }

    def test_report_preview_neutral_check_idempotent(self):
        mod = load_module()
        fixture = self._make_preview_repo()
        tip, tree = fixture["valid"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)
        state.chmod(0o700)
        pin = {
            "repository": "example/code",
            "repository_id": 20,
            "app": 18,
            "pr": 7,
            "base": fixture["work"],
            "head": tip,
            "tree": tree,
            "project": "example",
            "ticket": "preview-7",
            "revision": 1,
            "request_id": "e" * 64,
            "run_id": "d" * 64,
            "check_id": "preview",
        }
        pr = {
            "number": 7,
            "state": "open",
            "labels": [{"name": "phase-release"}],
            "base": {"sha": fixture["work"], "ref": "main", "repo": self.repo},
            "head": {"sha": tip, "ref": fixture["info"]["branch"], "repo": self.repo},
        }
        main_sha = fixture["work"]
        rows = []
        writes = 0
        lose = True

        def gh(path, body=None, **kw):
            nonlocal writes, lose
            if path == "pulls/7":
                return pr
            if path == "git/ref/heads/main":
                return {"object": {"type": "commit", "sha": main_sha}}
            if path == f"git/commits/{tip}":
                return {"sha": tip, "tree": {"sha": tree}}
            if path.startswith("releases?"):
                return fixture["releases"]
            if path.startswith(f"commits/{tip}/check-runs?"):
                return {"total_count": len(rows), "check_runs": rows}
            self.assertEqual(path, "check-runs")
            writes += 1
            rows.append({**body, "app": {"id": 18}, "id": 42})
            if lose:
                lose = False
                raise TimeoutError("lost check reply")
            return rows[-1]

        with self.assertRaises(TimeoutError):
            mod.report_preview(pin, lambda: "passed", gh, state, repo_dir=fixture["repo_dir"])
        check_id = mod.report_preview(pin, lambda: "passed", gh, state, repo_dir=fixture["repo_dir"])
        self.assertEqual(check_id, 42)
        self.assertEqual(writes, 1)
        self.assertTrue(rows[0]["name"].startswith("Tix shadow preview "))
        self.assertEqual(rows[0]["conclusion"], "neutral")
        self.assertEqual(rows[0]["output"]["title"], "Shadow preview passed")

        # Stale main rejects before creating a check.
        main_sha = "f" * 40
        with self.assertRaises(mod.Refused):
            mod.report_preview({**pin, "request_id": "f" * 64}, lambda: "passed", gh, state, repo_dir=fixture["repo_dir"])
        self.assertEqual(writes, 1)

    def test_report_preview_live_pr_validation_failures(self):
        mod = load_module()
        fixture = self._make_preview_repo()
        valid_tip, valid_tree = fixture["valid"]
        tampered_tip, tampered_tree = fixture["tampered"]
        extra_tip, extra_tree = fixture["extra"]
        cases = [
            ("tampered_notes", tampered_tip, tampered_tree, fixture["info"]["branch"], [{"name": "phase-release"}]),
            ("extra_file", extra_tip, extra_tree, fixture["info"]["branch"], [{"name": "phase-release"}]),
            ("wrong_head_ref", valid_tip, valid_tree, "feature/wrong", [{"name": "phase-release"}]),
            ("missing_label", valid_tip, valid_tree, fixture["info"]["branch"], []),
        ]
        for label, tip, tree, head_ref, labels in cases:
            with self.subTest(case=label):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                state = Path(tmp.name)
                state.chmod(0o700)
                pin = {
                    "repository": "example/code",
                    "repository_id": 20,
                    "app": 18,
                    "pr": 7,
                    "base": fixture["work"],
                    "head": tip,
                    "tree": tree,
                    "project": "example",
                    "ticket": "preview-7",
                    "revision": 1,
                    "request_id": "e" * 64,
                    "run_id": "d" * 64,
                    "check_id": "preview",
                }
                pr = {
                    "number": 7,
                    "state": "open",
                    "labels": labels,
                    "base": {"sha": fixture["work"], "ref": "main", "repo": self.repo},
                    "head": {"sha": tip, "ref": head_ref, "repo": self.repo},
                }
                rows = []

                def gh(path, body=None, **kw):
                    if path == "pulls/7":
                        return pr
                    if path == "git/ref/heads/main":
                        return {"object": {"type": "commit", "sha": fixture["work"]}}
                    if path == f"git/commits/{tip}":
                        return {"sha": tip, "tree": {"sha": tree}}
                    if path.startswith("releases?"):
                        return fixture["releases"]
                    if path.startswith(f"commits/{tip}/check-runs?"):
                        return {"total_count": len(rows), "check_runs": rows}
                    self.assertEqual(path, "check-runs")
                    rows.append({**body, "app": {"id": 18}, "id": 99})
                    return rows[-1]

                # Even when verify() reports "passed", live PR validation failure yields "Shadow preview failed".
                check_id = mod.report_preview(pin, lambda: "passed", gh, state, repo_dir=fixture["repo_dir"])
                self.assertEqual(check_id, 99)
                self.assertEqual(rows[0]["conclusion"], "neutral")
                self.assertEqual(rows[0]["output"]["title"], "Shadow preview failed")
                self.assertIn("live PR validation failed", rows[0]["output"]["summary"])

    def test_report_preview_aborts_without_posting_when_local_repo_incomplete(self):
        mod = load_module()
        fixture = self._make_preview_repo()
        valid_tip, valid_tree = fixture["valid"]

        def make_state():
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            state = Path(tmp.name)
            state.chmod(0o700)
            return state

        def make_case_inputs(tip, tree):
            pin = {
                "repository": "example/code",
                "repository_id": 20,
                "app": 18,
                "pr": 7,
                "base": fixture["work"],
                "head": tip,
                "tree": tree,
                "project": "example",
                "ticket": "preview-7",
                "revision": 1,
                "request_id": "e" * 64,
                "run_id": "d" * 64,
                "check_id": "preview",
            }
            pr = {
                "number": 7,
                "state": "open",
                "labels": [{"name": "phase-release"}],
                "base": {"sha": fixture["work"], "ref": "main", "repo": self.repo},
                "head": {"sha": tip, "ref": fixture["info"]["branch"], "repo": self.repo},
            }
            return pin, pr

        def make_gh(pr, tip, tree, releases):
            writes = []
            rows = []

            def gh(path, body=None, **kw):
                if path == "pulls/7":
                    return pr
                if path == "git/ref/heads/main":
                    return {"object": {"type": "commit", "sha": fixture["work"]}}
                if path == f"git/commits/{tip}":
                    return {"sha": tip, "tree": {"sha": tree}}
                if path.startswith("releases?"):
                    return releases
                if path.startswith(f"commits/{tip}/check-runs?"):
                    return {"total_count": len(rows), "check_runs": rows}
                writes.append((path, body))
                rows.append({**body, "app": {"id": 18}, "id": 101})
                return rows[-1]

            return gh, writes, rows

        def clone_bare_fixture(dest):
            subprocess.check_call(
                ["git", "clone", "--quiet", "--no-hardlinks", str(fixture["repo_dir"]), str(dest)]
            )

        # 1. Missing PR head commit in --repo-dir.
        missing_head_dir = Path(tempfile.mkdtemp(prefix="mci08-no-head-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(missing_head_dir)], check=False))
        clone_bare_fixture(missing_head_dir)
        subprocess.check_call(["git", "-C", str(missing_head_dir), "checkout", "-q", "--detach", fixture["work"]])
        unknown_head = "1" * 40
        state1 = make_state()
        pin1, pr1 = make_case_inputs(unknown_head, valid_tree)
        gh1, writes1, _ = make_gh(pr1, unknown_head, valid_tree, fixture["releases"])
        with self.assertRaises(mod.LocalRepoIncomplete):
            mod.report_preview(pin1, lambda: "passed", gh1, state1, repo_dir=missing_head_dir)
        self.assertEqual(writes1, [])
        self.assertEqual(list(state1.iterdir()), [])

        # 2. Missing base commit in --repo-dir.
        empty_repo = Path(tempfile.mkdtemp(prefix="mci08-no-base-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(empty_repo)], check=False))
        subprocess.check_call(["git", "init", "-q", str(empty_repo)])
        state2 = make_state()
        pin2, pr2 = make_case_inputs(valid_tip, valid_tree)
        gh2, writes2, _ = make_gh(pr2, valid_tip, valid_tree, fixture["releases"])
        with self.assertRaises(mod.LocalRepoIncomplete):
            mod.report_preview(pin2, lambda: "passed", gh2, state2, repo_dir=empty_repo)
        self.assertEqual(writes2, [])
        self.assertEqual(list(state2.iterdir()), [])

        # 3. Missing published stable release tag refs/tags/v1.0.0 in --repo-dir.
        no_tag_dir = Path(tempfile.mkdtemp(prefix="mci08-no-tag-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(no_tag_dir)], check=False))
        clone_bare_fixture(no_tag_dir)
        subprocess.check_call(["git", "-C", str(no_tag_dir), "update-ref", "-d", "refs/tags/v1.0.0"])
        state3 = make_state()
        pin3, pr3 = make_case_inputs(valid_tip, valid_tree)
        gh3, writes3, _ = make_gh(pr3, valid_tip, valid_tree, fixture["releases"])
        with self.assertRaises(mod.LocalRepoIncomplete):
            mod.report_preview(pin3, lambda: "passed", gh3, state3, repo_dir=no_tag_dir)
        self.assertEqual(writes3, [])
        self.assertEqual(list(state3.iterdir()), [])

        # 4. Shallow clone --repo-dir.
        subprocess.check_call(
            ["git", "-C", str(fixture["repo_dir"]), "branch", "-f", "main", valid_tip]
        )
        shallow_dir = Path(tempfile.mkdtemp(prefix="mci08-shallow-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(shallow_dir)], check=False))
        subprocess.check_call(
            ["git", "clone", "--quiet", "--depth", "1", f"file://{fixture['repo_dir']}", str(shallow_dir)]
        )
        state4 = make_state()
        pin4, pr4 = make_case_inputs(valid_tip, valid_tree)
        gh4, writes4, _ = make_gh(pr4, valid_tip, valid_tree, fixture["releases"])
        with self.assertRaises(mod.LocalRepoIncomplete):
            mod.report_preview(pin4, lambda: "passed", gh4, state4, repo_dir=shallow_dir)
        self.assertEqual(writes4, [])
        self.assertEqual(list(state4.iterdir()), [])

        # 5. Genuine non-ancestor PR head that DOES exist locally still reports "Shadow preview failed".
        env_git = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        subprocess.check_call(
            ["git", "-C", str(fixture["repo_dir"]), "checkout", "-q", "--orphan", "unrelated"],
            env=env_git,
        )
        (fixture["repo_dir"] / "orphan.txt").write_text("unrelated\n")
        subprocess.check_call(["git", "-C", str(fixture["repo_dir"]), "add", "orphan.txt"], env=env_git)
        subprocess.check_call(
            ["git", "-C", str(fixture["repo_dir"]), "-c", "commit.gpgsign=false", "commit", "-qm", "orphan"],
            env=env_git,
        )
        orphan_tip = git_repo(fixture["repo_dir"], "rev-parse", "HEAD")
        orphan_tree = git_repo(fixture["repo_dir"], "rev-parse", f"{orphan_tip}^{{tree}}")
        state5 = make_state()
        pin5, pr5 = make_case_inputs(orphan_tip, orphan_tree)
        gh5, writes5, rows5 = make_gh(pr5, orphan_tip, orphan_tree, fixture["releases"])
        check_id = mod.report_preview(pin5, lambda: "passed", gh5, state5, repo_dir=fixture["repo_dir"])
        self.assertEqual(check_id, 101)
        self.assertEqual(len(writes5), 1)
        self.assertEqual(rows5[0]["output"]["title"], "Shadow preview failed")
        self.assertIn("live PR validation failed", rows5[0]["output"]["summary"])

    def test_report_preview_refuses_partial_clone_and_missing_object_errors(self):
        mod = load_module()
        fixture = self._make_preview_repo()
        valid_tip, valid_tree = fixture["valid"]

        def make_state():
            tmp = tempfile.TemporaryDirectory(prefix="mci08-partial-state-")
            self.addCleanup(tmp.cleanup)
            state = Path(tmp.name)
            state.chmod(0o700)
            return state

        # Build a bare origin repo that allows partial-clone filtering, clone with --filter=blob:none, then remove origin.
        bare_origin = Path(tempfile.mkdtemp(prefix="mci08-origin-bare-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(bare_origin)], check=False))
        subprocess.check_call(["git", "clone", "--quiet", "--bare", str(fixture["repo_dir"]), str(bare_origin)])
        subprocess.check_call(["git", "-C", str(bare_origin), "config", "uploadpack.allowfilter", "true"])
        subprocess.check_call(["git", "-C", str(bare_origin), "config", "uploadpack.allowanysha1inwant", "true"])
        subprocess.check_call(["git", "-C", str(bare_origin), "branch", "-f", "main", valid_tip])

        partial_dir = Path(tempfile.mkdtemp(prefix="mci08-partial-clone-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(partial_dir)], check=False))
        subprocess.check_call(
            ["git", "clone", "--quiet", "--filter=blob:none", f"file://{bare_origin}", str(partial_dir)]
        )
        subprocess.check_call(["rm", "-rf", str(bare_origin)])

        state_partial = make_state()
        pin = {
            "repository": "example/code",
            "repository_id": 20,
            "app": 18,
            "pr": 7,
            "base": fixture["work"],
            "head": valid_tip,
            "tree": valid_tree,
            "project": "example",
            "ticket": "preview-7",
            "revision": 1,
            "request_id": "e" * 64,
            "run_id": "d" * 64,
            "check_id": "preview",
        }
        pr = {
            "number": 7,
            "state": "open",
            "labels": [{"name": "phase-release"}],
            "base": {"sha": fixture["work"], "ref": "main", "repo": self.repo},
            "head": {"sha": valid_tip, "ref": fixture["info"]["branch"], "repo": self.repo},
        }
        writes = []

        def gh(path, body=None, **kw):
            if path == "pulls/7":
                return pr
            if path == "git/ref/heads/main":
                return {"object": {"type": "commit", "sha": fixture["work"]}}
            if path == f"git/commits/{valid_tip}":
                return {"sha": valid_tip, "tree": {"sha": valid_tree}}
            if path.startswith("releases?"):
                return fixture["releases"]
            if path.startswith(f"commits/{valid_tip}/check-runs?"):
                return {"total_count": 0, "check_runs": []}
            writes.append((path, body))
            return {**body, "app": {"id": 18}, "id": 101}

        with self.assertRaises(mod.LocalRepoIncomplete):
            mod.report_preview(pin, lambda: "passed", gh, state_partial, repo_dir=partial_dir)
        self.assertEqual(writes, [])
        self.assertEqual(list(state_partial.iterdir()), [])

        # Missing object / promisor stderr errors in git_output and git_bytes must raise LocalRepoIncomplete.
        for msg in (
            b"fatal: could not fetch promisor object",
            b"fatal: unable to read tree abc",
            b"error: could not read abc",
            b"fatal: missing object abc",
            b"fatal: bad object abc",
        ):
            fake_err = subprocess.CalledProcessError(128, ["git"], stderr=msg)
            with patch.object(mod.subprocess, "run", side_effect=fake_err):
                with self.assertRaises(mod.LocalRepoIncomplete):
                    mod.git_output(fixture["repo_dir"], "cat-file", "-p", valid_tip)
                with self.assertRaises(mod.LocalRepoIncomplete):
                    mod.git_bytes(fixture["repo_dir"], "cat-file", "blob", f"{valid_tip}:README.md")


class ConversionProfileTests(unittest.TestCase):
    def test_actions_to_tix_conversion_and_offline_argv(self):
        tix = _resolve_tix_bin()
        schema = json.loads(PREPARE_SCHEMA.read_text())
        obligations = schema["obligations"]
        workflow_paths = schema["workflow_paths"]
        preview = json.loads(
            subprocess.check_output(
                [str(tix), "ci", "convert", str(ROOT)],
                text=True,
            )
        )
        policy = json.loads(
            subprocess.check_output(
                [str(tix), "ci", "migration", "prepare-profile", "--repo-root", str(ROOT)],
                text=True,
            )
        )
        files = {ord_id: entry["sha256"] for ord_id, entry in enumerate(preview["files"])}
        row_ids = {}
        jobs_by_name = {}
        for workflow_name, rel_path in workflow_paths.items():
            digest = sha256((ROOT / rel_path).read_bytes()).hexdigest()
            file_ord = next(ord_id for ord_id, file_sha in files.items() if file_sha == digest)
            matched = [job for job in preview["jobs"] if job["file"] == file_ord]
            self.assertEqual(len(matched), 1, workflow_name)
            job = matched[0]
            self.assertEqual(len(job["rows"]), 1, workflow_name)
            row_ids[workflow_name] = job["rows"][0]
            jobs_by_name[workflow_name] = job

        self.assertEqual(policy["source"], preview["source"])
        self.assertEqual(set(policy["profiles"]), set(row_ids.values()))

        # Ensure every review obligation emitted by tix ci convert is explicitly mapped.
        for workflow_name, job in jobs_by_name.items():
            missing = set(job["review"]) - set(obligations[workflow_name])
            self.assertEqual(missing, set(), f"unmapped obligations for {workflow_name}: {missing}")

        with tempfile.TemporaryDirectory(prefix="mci08-convert-") as tmp:
            policy_path = Path(tmp) / "policy.json"
            policy_path.write_text(json.dumps(policy, sort_keys=True))
            out_dir = Path(tmp) / "candidate"

            def run_convert(*extra):
                res = subprocess.run(
                    [str(tix), "ci", "convert", str(ROOT), *extra],
                    text=True,
                    capture_output=True,
                    check=True,
                )
                return json.loads(res.stdout)

            plan1 = run_convert("--policy", str(policy_path), "--out", str(out_dir))
            plan2 = run_convert("--policy", str(policy_path), "--out", str(out_dir))
            self.assertEqual(plan1, plan2)
            self.assertFalse(plan1["active"])
            run_convert("--policy", str(policy_path), "--out", str(out_dir), "--verify", plan1["digest"])

            import importlib.util
            import io
            import tarfile

            runner_dir = ROOT / ".devcontainer/tix-ci"
            sys.path.insert(0, str(runner_dir))
            try:
                spec = importlib.util.spec_from_file_location("tix_ci_runner", runner_dir / "runner.py")
                runner = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(runner)
            finally:
                if sys.path and sys.path[0] == str(runner_dir):
                    sys.path.pop(0)

            for row_id in row_ids.values():
                bundle_dir = out_dir / row_id
                lock = json.loads((bundle_dir / "ci.lock.json").read_text())
                source_doc = json.loads((bundle_dir / "source.json").read_text())
                self.assertEqual(lock["policy"]["network"], "none")
                self.assertEqual(lock["plan"]["image"], CI_IMAGE)
                self.assertIn("git", lock["plan"]["tools"])
                self.assertIn(".github/scripts/fixtures/phase-v1.36.0.bundle", lock["plan"]["fixtures"])
                _files, row_digest = runner.lock.render(ROOT, source_doc)
                for check in lock["plan"]["checks"]:
                    self.assertLessEqual(check["timeout"], 900)
                    binding = {
                        "approval": row_digest,
                        "execution_sha256": lock["plan_sha256"],
                        "policy_sha256": lock["policy_sha256"],
                        "platform": lock["plan"]["platform"],
                        "tools": lock["plan"]["tools"],
                        "image": lock["plan"]["image"].split("@")[1],
                        "run": f"mci08-test-{check['check_id']}",
                        "check": check["check_id"],
                        "request_check": {
                            "kind": "command",
                            "check_id": check["check_id"],
                            "version": check["version"],
                            "argv": check["argv"],
                        },
                        "remaining": check["timeout"] + 30,
                    }
                    _plan, tar_bytes = runner.prepare(ROOT, bundle_dir, binding)
                    with tempfile.TemporaryDirectory(prefix="mci08-guest-") as guest_tmp:
                        guest_dir = Path(guest_tmp)
                        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
                            tar.extractall(guest_dir, filter="data")
                        self.assertFalse((guest_dir / ".git").exists())
                        # Execute the locked offline command inside the tar-staged workspace without .git or credentials.
                        proc = subprocess.run(
                            check["argv"],
                            cwd=guest_dir,
                            env={
                                "PATH": os.environ["PATH"],
                                "PYTHONDONTWRITEBYTECODE": "1",
                                "LANG": "C",
                                "LC_ALL": "C",
                                "TZ": "UTC",
                            },
                            text=True,
                            capture_output=True,
                            timeout=60,
                        )
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        payload = json.loads(proc.stdout)
                        self.assertEqual(payload["tag"], "v1.36.0")


if __name__ == "__main__":
    unittest.main()
