"""Check AK07 delivery and guards with synthetic host events."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import shlex
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch

from agent_knowledge_invariants import vectors
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
from path_policy import Ledger, ToolAccess, acknowledge, check_tool, footprint, restore, seed, unseen, verify_handoff


RULE = {"id": "restriction", "revision": 1, "requirements": [{"kind": "test", "effect": "require",
                                                            "test": "check-output"}]}
DENY = {"kind": "permission", "effect": "forbid", "action": "read", "path": "/task/example/"}
SESSION = "f21af5df-2222-4444-aaaa-202020202020"


def decision(rules=(), *, ready=True, unresolved=False):
    return {"rules": list(rules), "ready": ready, "unresolved_paths": unresolved,
            "requirements": [req for rule in rules for req in rule["requirements"]]}


class PathPolicyTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "source").mkdir()
        (self.root / "source/output.txt").touch()
        self.policy = decision()
        self.requests = []
        self.ledger = self.root / "delivery.json"

    def resolve(self, access, paths, unknown):
        self.requests.append((access, paths, unknown))
        return self.policy

    def check(self, access=ToolAccess("edit", frozenset({"source/output.txt"})), event="edit"):
        with Ledger(self.ledger, SESSION) as ledger:
            return check_tool(ledger, access, event, self.resolve)

    def shell(self, command):
        return footprint({"tool_name": "Bash", "tool_input": {"command": command}}, self.root)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True).strip()

    def init_repository(self):
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@invalid")
        (self.root / ".git/info/exclude").write_text("/delivery.lock\n/delivery.json\n")
        self.git("add", "source/output.txt")
        self.git("commit", "--no-gpg-sign", "-qm", "fixture")

    def test_ordinary_activity_is_silent_and_never_queries_memory(self):
        self.assertEqual(self.check(ToolAccess("read", frozenset({"source/output.txt"}))), {})
        self.assertEqual(self.check(), {})
        self.assertEqual(self.check(ToolAccess("edit", frozenset(), True), event="test"), {})
        self.assertEqual([request[0] for request in self.requests], ["read", "edit", "edit"])

    def test_unexpected_edit_is_deferred_once_and_rule_revision_rechecked(self):
        self.policy = decision([RULE])
        first = self.check()
        self.assertIn("check-output", str(first))
        self.assertEqual(first["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertNotIn("check-output", str(self.check()))
        self.assertIn("deny", str(self.check(event="before-ack")))
        command = first["hookSpecificOutput"]["permissionDecisionReason"].splitlines()[-1]
        with Ledger(self.ledger, SESSION) as ledger:
            self.assertEqual(acknowledge(ledger, command), {})
        self.assertEqual(self.check(event="retry"), {})
        self.policy = decision([RULE | {"revision": 2}])
        self.assertIn("check-output", str(self.check(event="changed")))
        self.policy = decision()
        self.assertEqual(self.check(event="revoked"), {})

    def test_inaccessible_or_unknown_footprint_blocks_before_use(self):
        self.policy = decision([RULE | {"requirements": [DENY]}])
        self.assertIn("deny", str(self.check(ToolAccess("read", frozenset({"source/output.txt"})))))
        self.policy = decision(unresolved=True)
        self.assertIn("deny", str(self.check(ToolAccess("edit", frozenset(), True), event="unknown")))
        self.policy = decision(ready=False)
        self.assertIn("deny", str(self.check(event="not-ready")))

    def test_exact_edit_and_rename_footprint(self):
        event = {"tool_name": "apply_patch", "tool_input": {"command":
            "*** Begin Patch\n*** Update File: source/output.txt\n*** Move to: source/renamed.txt\n@@\n-a\n+b\n"
            "*** Add File: source/new.txt\n+new\n*** End Patch\n"}}
        self.assertEqual(footprint(event, self.root),
                         ToolAccess("edit", frozenset({"source/output.txt", "source/renamed.txt", "source/new.txt"})))
        event["tool_input"] = event["tool_input"]["command"]
        self.assertEqual(footprint(event, self.root),
                         ToolAccess("edit", frozenset({"source/output.txt", "source/renamed.txt", "source/new.txt"})))
        event = {"tool_name": "Bash", "tool_input": {"command": "cat source/output.txt > source/new.txt"}}
        self.assertTrue(footprint(event, self.root).unknown)
        event = {"tool_name": "Bash", "tool_input": {"command": "cat source/output.txt"}}
        self.assertEqual(footprint(event, self.root), ToolAccess("read", frozenset({"source/output.txt"})))
        event = {"tool_name": "Bash", "tool_input": {"command": "mv -- source/output.txt source/renamed.txt"}}
        self.assertEqual(footprint(event, self.root),
                         ToolAccess("edit", frozenset({"source/output.txt", "source/renamed.txt"})))

    def test_read_checks_symlink_target_and_path_escape(self):
        (self.root / "alias").symlink_to("source")
        event = {"tool_name": "Read", "tool_input": {"file_path": "alias/output.txt"}}
        self.assertEqual(footprint(event, self.root),
                         ToolAccess("read", frozenset({"alias/output.txt", "source/output.txt"})))
        event["tool_input"]["file_path"] = "../outside"
        self.assertTrue(footprint(event, self.root).unknown)

    def test_cargo_test_ignores_unrelated_obligations_and_preserves_access_fence(self):
        event = {"tool_name": "Bash", "tool_input": {"cmd": "cargo test --locked --test checks"}}
        self.assertEqual(footprint(event, self.root), ToolAccess("test", frozenset(), True))
        self.assertEqual(self.check(footprint(event, self.root)), {})
        self.policy = decision(unresolved=True)
        self.assertIn("deny", str(self.check(footprint(event, self.root))))

    def test_shell_inspection_and_builds_use_hard_permission_checks(self):
        for command, expected in (
            ("git status --short", ToolAccess("read", frozenset(), True)),
            ("git diff --cached --stat", ToolAccess("read", frozenset(), True)),
            ("git log -5 --oneline", ToolAccess("read", frozenset(), True)),
            ("git diff -- source/output.txt", ToolAccess("read", frozenset({"source/output.txt"}))),
            ("ls -la", ToolAccess("read", frozenset(), True)),
            ("rg -n fixture source", ToolAccess("read", frozenset({"source"}), True)),
            ("rg -n 'fixture|output' -- source/output.txt", ToolAccess("read", frozenset({"source/output.txt"}))),
            ("cargo build --locked", ToolAccess("test", frozenset(), True)),
        ):
            with self.subTest(command=command):
                self.assertEqual(self.shell(command), expected)
                self.policy = decision(unresolved=False)
                self.assertEqual(self.check(self.shell(command)), {})
                self.policy = decision(unresolved=True)
                self.assertIn("deny", str(self.check(self.shell(command))))

    def test_unknown_shell_options_cannot_act_as_known_paths(self):
        for command in (
            "git add -A", "git add -- :/source/output.txt", "git commit -am one",
            "git commit -m one -- source/output.txt", "git diff --output=source/output.txt",
            "git add -- 'source/*.txt'", "git commit -m \"$MESSAGE\"",
            "rg --pre=helper pattern source/output.txt", "git status | tee source/output.txt",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.shell(command), ToolAccess("edit", frozenset(), True))

    def test_git_stages_and_commits_with_unrelated_or_acknowledged_obligations(self):
        self.init_repository()
        protected_path = "source/output.txt"
        ordinary_path = "source/ordinary.txt"
        (self.root / ordinary_path).write_text("ordinary")
        (self.root / protected_path).write_text("obligation")

        def resolve(access, paths, unknown):
            if access != "edit":
                return decision()
            if unknown:
                return decision(unresolved=True)
            return decision([RULE] if protected_path in paths else [])

        def call(ledger, command):
            access = self.shell(command)
            self.assertEqual(check_tool(ledger, access, command, resolve), {})
            self.git(*shlex.split(command)[1:])
            return access

        with Ledger(self.ledger, SESSION) as ledger:
            for command in ("git status --short", "git diff --stat", "git log -1 --oneline"):
                call(ledger, command)
            call(ledger, f"git add -- {ordinary_path}")
            self.assertEqual(call(ledger, "git commit --no-gpg-sign -qm ordinary").paths, {ordinary_path})
            forbidden = check_tool(ledger, self.shell(f"git add -- {protected_path}"), "first-stage", resolve)
            reason = forbidden["hookSpecificOutput"]["permissionDecisionReason"]
            self.assertIn("check-output", reason)
            self.assertEqual(acknowledge(ledger, reason.splitlines()[-1]), {})
            call(ledger, f"git add -- {protected_path}")
            commit = "git commit --no-gpg-sign -qm 'test(cli): acknowledge staging'"
            self.assertEqual(call(ledger, commit).paths, {protected_path})
        self.assertEqual(self.git("log", "-3", "--format=%s").splitlines(),
                         ["test(cli): acknowledge staging", "ordinary", "fixture"])

    def test_commit_checks_both_names_for_a_staged_rename(self):
        self.init_repository()
        source, destination = "source/output.txt", "renamed.txt"
        self.git("mv", "--", source, destination)
        (self.root / "source").rmdir()
        access = self.shell("git commit --no-gpg-sign -m rename")
        self.assertEqual(access, ToolAccess("edit", frozenset({source, destination})))
        self.policy = decision([RULE | {"requirements": [DENY]}])
        self.assertEqual(self.check(access)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(self.git("log", "-1", "--format=%s"), "fixture")

    def test_concurrent_distinct_calls_cannot_pass_pending_delivery(self):
        self.policy = decision([RULE])
        with ThreadPoolExecutor(max_workers=8) as workers:
            results = list(workers.map(lambda index: self.check(event=f"attempt-{index}"), range(8)))
        self.assertEqual(sum("check-output" in str(result) for result in results), 1)
        self.assertTrue(all("deny" in str(result) for result in results))

    def test_overlapping_check_that_does_not_finish_blocks_within_budget(self):
        with Ledger(self.ledger, SESSION), patch("path_policy.LOCK_SECONDS", 0.025):
            with self.assertRaisesRegex(ValueError, "overlapped an unfinished tool check"):
                self.check()

    def test_reset_rechecks_policy_before_restoring(self):
        self.policy = decision([RULE])
        self.assertIn("check-output", str(self.check()))
        with Ledger(self.ledger, SESSION) as ledger:
            result = restore(ledger, "reset-1", self.resolve, expected_paths=())
            self.assertIn("check-output", str(result))
        self.policy = decision()
        with Ledger(self.ledger, SESSION) as ledger:
            self.assertEqual(restore(ledger, "reset-2", self.resolve, expected_paths=()), {})
        self.assertNotIn("memory", str(self.requests))

    def test_handoff_uses_actual_changed_paths_and_requires_paired_file(self):
        self.init_repository()
        (self.root / "source/output.txt").write_text("changed")
        requirement = {"kind": "paired_file_edit", "effect": "require", "file": "source/paired.txt"}
        self.policy = decision([RULE | {"requirements": [requirement]}])
        with Ledger(self.ledger, SESSION) as ledger:
            ledger.data["base"] = self.git("rev-parse", "HEAD")
            with self.assertRaisesRegex(ValueError, "review the current path obligations"):
                verify_handoff(ledger, self.root, self.resolve)
            seed(ledger, self.policy)
            with self.assertRaisesRegex(ValueError, "different handoff"):
                verify_handoff(ledger, self.root, self.resolve)
            (self.root / "source/paired.txt").write_text("paired change")
            verify_handoff(ledger, self.root, self.resolve)
        self.assertEqual(self.requests[-1][1], frozenset({"source/output.txt", "source/paired.txt"}))

    def test_ak14_delivery_vectors(self):
        for name, row in vectors()["delivery"].items():
            mode, authorized, required, session, id_, revision, request_session, new_id, new_rev, expected = row
            if mode == "explicit":
                continue  # Explicit reads use the signed server route.
            with self.subTest(name=name):
                records = [{"id": new_id, "revision": int(new_rev), "requirements": RULE["requirements"]}]
                delivered = {(session, id_, int(revision))}
                actual = unseen(records if authorized == required == "1" else [], delivered,
                                request_session, reset=mode == "reset")
                self.assertEqual(bool(actual), expected == "1")


if __name__ == "__main__":
    main()
