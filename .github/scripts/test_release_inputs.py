import os
from pathlib import Path
import subprocess
import tempfile
import unittest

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

    def test_dep_info_detects_an_unlisted_embedded_input(self):
        self.commit("add inputs", {"src/lib.rs": "", "data/new fixture.sql": ""})
        dep = Path("tix.d")
        dep.write_text(f"bin/tix: {Path.cwd()}/src/lib.rs\n")
        release.verify_dep_info(dep)
        dep.write_text(f"bin/tix: {Path.cwd()}/data/new\\ fixture.sql\n")
        with self.assertRaisesRegex(ValueError, "data/new fixture.sql"):
            release.verify_dep_info(dep)

    def test_build_inputs_are_in_dependency_check(self):
        for name in ("crates/cli/src/tix.rs", "crates/cli/Cargo.lock", "Cargo.toml",
                     "src/lib.rs", "crates/identity/src/jwt.rs", "crates/identity/Cargo.toml",
                     "crates/cli/Cargo.toml", "crates/cli/build.rs", ".cargo/config.toml",
                     "crates/ontology/Cargo.toml", "crates/ontology/src/lib.rs",
                     "crates/ontology/src/navigation.rs",
                     "crates/code-search/Cargo.toml", "crates/code-search/src/lib.rs", "crates/config-core/Cargo.toml", "crates/config-core/src/lib.rs", "crates/plugin-sdk/Cargo.toml", "crates/plugin-sdk/src/lib.rs", "crates/plugin-harness/Cargo.toml", "crates/plugin-harness/src/lib.rs", "crates/plugin-cloud-gcp/Cargo.toml", "crates/plugin-cloud-gcp/src/lib.rs", "crates/plugin-cloud-cloudflare/Cargo.toml", "crates/plugin-cloud-cloudflare/src/lib.rs", "crates/plugin-sandbox-devcontainer/Cargo.toml", "crates/plugin-sandbox-devcontainer/src/lib.rs", "crates/plugin-sandbox-localvm/Cargo.toml", "crates/plugin-sandbox-localvm/src/lib.rs", "crates/plugin-sandbox-kubernetes/Cargo.toml", "crates/plugin-sandbox-kubernetes/src/lib.rs", "crates/turn-policy/Cargo.toml", "crates/turn-policy/src/lib.rs", "crates/turn-runtime/Cargo.toml", "crates/turn-runtime/src/lib.rs", "crates/ci-ops/Cargo.toml", "crates/ci-ops/src/lib.rs", "crates/ontology-ops/Cargo.toml", "crates/ontology-ops/src/lib.rs", "crates/pool-ops/Cargo.toml", "crates/pool-ops/src/lib.rs", "deploy/native-pool/reviewer-intake.patch", "integrations/native-pool/scheduler_guard.py", "schemas/central-config/v1/schema.json", "schemas/plugin-manifest/v1/schema.json", "schemas/plugins/codex-releases.v1.json", "schemas/ci-migration/v1/source-contract.json", "plugins/harness/agy/plugin.toml", "plugins/harness/agy/schema.json", "plugins/harness/claude/plugin.toml", "plugins/harness/claude/schema.json", "plugins/harness/codex/plugin.toml", "plugins/harness/codex/schema.json", "plugins/harness/opencode/plugin.toml", "plugins/harness/opencode/schema.json", "plugins/cloud/gcp/plugin.toml", "plugins/sandbox/devcontainer/plugin.toml", "plugins/bridge/github-events/plugin.toml", "plugins/bridge/beads-sync/plugin.toml", "plugins/bridge/queue-watcher/plugin.toml",
                     "crates/agent-transport/Cargo.toml", "crates/agent-transport/src/lib.rs",
                     "integrations/agent-turn/plugin.json", "integrations/agent-turn/hooks/hooks.json",
                     "integrations/agent-turn/scripts/codex_release_launch.py",
                     "integrations/agent-turn/scripts/codex_release_registry.py",
                     "crates/agentd/Cargo.toml", "crates/agentd/src/lib.rs",
                     "crates/agent-host/Cargo.toml", "crates/agent-host/src/lib.rs",
                     "crates/agent-journal/Cargo.toml", "crates/agent-journal/src/lib.rs",
                     "crates/agent-cloud/Cargo.toml", "crates/agent-cloud/src/lib.rs", "crates/agent-localvm/Cargo.toml", "crates/agent-localvm/src/lib.rs", "crates/agent-kubernetes/Cargo.toml", "crates/agent-kubernetes/src/lib.rs",
                     "crates/agent-provider/Cargo.toml", "crates/agent-provider/src/lib.rs",
                     "crates/agent-upgrade/Cargo.toml", "crates/agent-upgrade/src/lib.rs",
                     "crates/workflow/Cargo.toml", "crates/workflow/src/lib.rs",
                     "crates/workflow/packages/predetermined-tree.ttl",
                     "crates/workflow/packages/suggestion-pool.ttl",
                     "rust-toolchain.toml", "migrations/0001_initial.sql"):
            with self.subTest(path=name):
                self.commit("fix: input", {name:"code"})
                dep = Path("tix.d")
                dep.write_text(f"bin/tix: {Path.cwd()}/{name}\n")
                release.verify_dep_info(dep)
