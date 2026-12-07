import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import release


class ReleaseInputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Tester")
        self.git("config", "user.email", "ci@example.org")
        self.base = self.commit("initial", {})

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True).strip()

    def commit(self, message, files):
        for name, content in files.items():
            path = Path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                path.unlink()
            else:
                path.write_text(content)
        self.git("add", "-A")
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", message, "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def version(self, prs, pushed=1):
        responses = [[{"merge_commit_sha":tip, "number":number}] for _, tip, number in prs]
        with patch("release.merged_pulls", side_effect=responses):
            commits = list(release.commits_for("example/repo", [sha for sha, _, _ in prs]))
        return release.plan_release(commits, pushed, (0, 14, 1))

    def test_docs_and_unshipped_packages_skip_without_consuming_version(self):
        docs = self.commit("feat!: change policy", {p: "text" for p in (
            "docs/ontology/history.ttl", "README.md", "crates/worker/src/lib.rs",
            "qa/tests/imports.rs", "crates/cli/README.md", "crates/cli/tests/cli.rs",
            "Cargo.lock", "crates/identity/src/main.rs", "crates/cli/src/retry/scenarios.rs",
            ".github/scripts/publish.sh", "setup.sh", "integrations/plugin.json",
            "crates/workflow/Cargo.lock", "crates/workflow/README.md",
            "crates/workflow/tests/workflow_package.rs",
        )})
        prs = [(docs, docs, 1)]
        self.assertIsNone(self.version(prs))
        tip = self.commit("fix: handle retry", {"crates/cli/src/main.rs": "code"})
        self.assertEqual(self.version(prs + [(tip, tip, 2)]), "v0.14.2")

    def test_dep_info_detects_an_unlisted_embedded_input(self):
        self.commit("add inputs", {"src/lib.rs": "", "data/new fixture.sql": ""})
        dep = Path("tix.d")
        dep.write_text(f"bin/tix: {Path.cwd()}/src/lib.rs\n")
        release.verify_dep_info(dep)
        dep.write_text(f"bin/tix: {Path.cwd()}/data/new\\ fixture.sql\n")
        with self.assertRaisesRegex(ValueError, "data/new fixture.sql"):
            release.verify_dep_info(dep)

    def test_recipe_changes_and_publication_only_edits(self):
        workflow = Path(release.__file__).resolve().parents[1] / "workflows/release.yml"
        original = workflow.read_text()
        path = ".github/workflows/release.yml"
        self.commit("init recipe", {path: original})
        publish = self.commit("fix: publish", {path: original.replace("bash .github/scripts/publish.sh", "echo publish")})
        self.assertIsNone(self.version([(publish, publish, 1)]))
        build = self.commit("fix: compiler", {path: original.replace("cargo build --locked", "cargo build --offline --locked")})
        self.assertEqual(self.version([(build, build, 2)]), "v0.14.2")
        setup = self.commit("fix: toolchain", {".github/scripts/runner-rust.sh": "new compiler"})
        self.assertEqual(self.version([(setup, setup, 3)]), "v0.14.2")

    def test_build_inputs_trigger_individually_including_deletion(self):
        for name in ("crates/cli/src/tix.rs", "crates/cli/Cargo.lock", "Cargo.toml",
                     "src/lib.rs", "crates/identity/src/jwt.rs", "crates/identity/Cargo.toml",
                     "crates/cli/Cargo.toml", "crates/cli/build.rs", ".cargo/config.toml",
                     "crates/workflow/Cargo.toml", "crates/workflow/src/lib.rs",
                     "crates/workflow/packages/predetermined-tree.ttl",
                     "crates/workflow/packages/suggestion-pool.ttl",
                     "rust-toolchain.toml", "migrations/0001_initial.sql"):
            for content in ("code", None):
                with self.subTest(path=name, content=content):
                    sha = self.commit("fix: input", {name:content})
                    self.assertEqual(self.version([(sha, sha, 1)]), "v0.14.2")

    def test_rebased_pr_uses_net_changes_across_all_commits(self):
        first = self.commit("feat: parser", {"crates/cli/src/main.rs": "code"})
        docs = self.commit("docs: describe parser", {"README.md":"info"})
        self.assertEqual(self.version([(first, docs, 1), (docs, docs, 1)], 2), "v0.15.0")
        revert = self.commit("fix: drop parser", {"crates/cli/src/main.rs":None})
        self.assertIsNone(self.version([(sha, revert, 2) for sha in (first, docs, revert)], 3))
