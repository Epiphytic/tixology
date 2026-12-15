"""Check fail-closed fixture boundaries for staged Codex discovery."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from codex_staged_discovery import isolated_homes, qualified


class StagedDiscovery(unittest.TestCase):
    def test_home_guard_rejects_each_external_path_and_alias(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            env = {
                "HOME": str(root / "home"), "CODEX_HOME": str(root / "codex"),
                "XDG_CONFIG_HOME": str(root / "home/config"), "XDG_DATA_HOME": str(root / "home/data"),
                "XDG_CACHE_HOME": str(root / "home/cache"), "XDG_STATE_HOME": str(root / "home/state"),
            }
            isolated_homes(root, env)
            for name in env:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    isolated_homes(root, {**env, name: str(root.parent)})
            (root / "codex").symlink_to(root.parent, target_is_directory=True)
            with self.assertRaises(ValueError):
                isolated_homes(root, env)

    def test_qualification_requires_both_real_hook_receipts_and_exact_resume(self):
        old = [("postToolUse", "old", "completed"), ("stop", "old", "completed")]
        new = [("postToolUse", "new", "completed"), ("stop", "new", "completed")]
        failed = [("postToolUse", "new", "failed"), ("stop", "new", "failed")]
        alias = {"receipts": new, "waiting_for_review": {"trust": ["untrusted"]},
                 "discovery": {"trust": ["trusted"]}}
        report = {"original_version": "old", "staged_version": "new", "alias_fresh": alias,
                  "retained_resume_receipts": old, "original_receipts": old,
                  "fresh_app_server": {"version": "new", "trust": ["modified"]},
                  "fresh_receipts": failed, "fresh_approval_failures": 2,
                  "ordinary_resume_receipts": failed}
        self.assertTrue(qualified(report))
        self.assertFalse(qualified({**report, "alias_fresh": {**alias, "receipts": []}}))
        self.assertFalse(qualified({**report, "retained_resume_receipts": new}))
        self.assertFalse(qualified({**report, "ordinary_resume_receipts": failed[:1]}))

    def test_frontend_qualification_requires_exact_trusted_managed_discovery(self):
        old = [("postToolUse", "old", "completed"), ("stop", "old", "completed")]
        new = [("postToolUse", "new", "completed"), ("stop", "new", "completed")]
        failed = [("postToolUse", "new", "failed"), ("stop", "new", "failed")]
        discovery = {"version": "new", "source": "plugins/cache/tixology-release/agent-turn/new/hooks/hooks.json",
                     "trust": ["trusted"]}
        alias = {"receipts": new, "waiting_for_review": {"trust": ["untrusted"]}, "discovery": discovery}
        report = {"original_version": "old", "staged_version": "new", "alias_fresh": alias,
                  "retained_resume_receipts": old, "original_receipts": old,
                  "fresh_app_server": {"version": "new", "trust": ["modified"]},
                  "fresh_receipts": failed, "fresh_approval_failures": 2, "ordinary_resume_receipts": failed}
        self.assertFalse(qualified(report, frontends=True))
        observed = {"provider_request": True, "hooks": ["comments 0", "stop 0"]}
        alias.update(exec=observed, interactive=observed)
        self.assertFalse(qualified(report))
        alias["managed_preflight"] = discovery.copy()
        self.assertTrue(qualified(report))
        for field, wrong in (("trust", ["untrusted"]), ("version", "old"), ("source", "canonical/hooks.json")):
            with self.subTest(field=field):
                alias["managed_preflight"] = {**discovery, field: wrong}
                self.assertFalse(qualified(report))
                del alias["managed_preflight"][field]
                self.assertFalse(qualified(report))
