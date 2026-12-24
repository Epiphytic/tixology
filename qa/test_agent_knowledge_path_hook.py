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

    def test_agy_tool_call_footprints(self):
        (self.root / "alias").symlink_to("source")
        for tool, args, expected in (
            ("read_file", {"Path": "alias/output.txt"}, ToolAccess("read", frozenset({"alias/output.txt", "source/output.txt"}))),
            ("view_file", {"AbsolutePath": str(self.root / "source/output.txt")}, ToolAccess("read", frozenset({"source/output.txt"}))),
            ("edit_file", {"Path": "source/output.txt"}, ToolAccess("edit", frozenset({"source/output.txt"}))),
            ("write_file", {"Path": "source/new.txt"}, ToolAccess("edit", frozenset({"source/new.txt"}))),
            ("write_to_file", {"TargetFile": "source/new.txt"}, ToolAccess("edit", frozenset({"source/new.txt"}))),
            ("replace_file_content", {"TargetFile": "source/output.txt"}, ToolAccess("edit", frozenset({"source/output.txt"}))),
            ("multi_replace_file_content", {"TargetFile": "source/output.txt"}, ToolAccess("edit", frozenset({"source/output.txt"}))),
            ("run_command", {"CommandLine": "cat output.txt", "Cwd": "source"}, ToolAccess("read", frozenset({"source/output.txt"}))),
            ("run_command", {"CommandLine": "mv -- source/output.txt source/renamed.txt"}, ToolAccess("edit", frozenset({"source/output.txt", "source/renamed.txt"}))),
            ("grep_search", {"SearchPath": "source"}, ToolAccess("read", frozenset({"source"}), True)),
            ("find_by_name", {"SearchDirectory": "source"}, ToolAccess("read", frozenset({"source"}), True)),
            ("list_dir", {"DirectoryPath": "source"}, ToolAccess("read", frozenset({"source"}), True)),
            ("unknown_agy_tool", {"Path": "source/output.txt"}, ToolAccess("edit", frozenset(), True)),
        ):
            with self.subTest(tool=tool, args=args):
                event = {"hookEventName": "PreToolUse", "toolCall": {"id": "tc-1", "name": tool, "args": args}}
                self.assertEqual(footprint(event, self.root), expected)
        escape = {"hookEventName": "PreToolUse", "toolCall": {"id": "tc-2", "name": "read_file", "args": {"Path": "../outside"}}}
        self.assertTrue(footprint(escape, self.root).unknown)
        for tool in ("update_steps", "ask_question", "enter_plan_mode", "exit_plan_mode",
                     "send_message"):
            with self.subTest(no_repo_tool=tool):
                event = {"hookEventName": "PreToolUse", "toolCall": {"id": "tc-3", "name": tool, "args": {}}}
                self.assertIsNone(footprint(event, self.root))

    def test_agy_output_format_and_ack(self):
        self.policy = decision([RULE])
        with Ledger(self.ledger, SESSION) as ledger:
            denied = check_tool(ledger, ToolAccess("edit", frozenset({"source/output.txt"})), "tc-1", self.resolve, host="agy")
        self.assertEqual(denied["decision"], "deny")
        self.assertNotIn("hookSpecificOutput", denied)
        self.assertIn("check-output", denied["reason"])
        command = denied["reason"].splitlines()[-1]
        with Ledger(self.ledger, SESSION) as ledger:
            self.assertEqual(acknowledge(ledger, command, host="agy"), {})
        with Ledger(self.ledger, SESSION) as ledger:
            self.assertEqual(check_tool(ledger, ToolAccess("edit", frozenset({"source/output.txt"})), "tc-2", self.resolve, host="agy"), {})

    def test_agy_end_to_end_plugin_cwd_and_fail_closed(self):
        import hashlib
        import json
        import os
        import assignment
        from process_identity import process_start

        scripts = ROOT / "integrations/agent-turn/scripts"
        plugin_root = self.root / "plugin"
        plugin_root.mkdir()
        ws = self.root / "ws"
        ws.mkdir()
        (ws / "source").mkdir()
        (ws / "source/output.txt").write_text("hi\n")
        subprocess.run(["git", "-C", str(ws), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(ws), "config", "user.name", "Fixture"], check=True)
        subprocess.run(["git", "-C", str(ws), "config", "user.email", "fixture@invalid"], check=True)
        subprocess.run(["git", "-C", str(ws), "add", "source/output.txt"], check=True)
        subprocess.run(["git", "-C", str(ws), "commit", "--no-gpg-sign", "-qm", "init"], check=True)
        head = subprocess.check_output(["git", "-C", str(ws), "rev-parse", "HEAD"], text=True).strip()

        state = self.root / "state"
        state.mkdir(mode=0o700)
        binding_path = state / "binding.json"
        gen = "a" * 64
        claim = "b" * 64
        signer = "c" * 64
        binding = {"ticket": "agy-task", "project": "proj", "claim": claim,
                   "generation": gen, "signer": signer, "origin": "https://fixture.invalid"}
        binding_path.write_text(json.dumps(binding))
        binding_path.chmod(0o600)

        fake_tix = state / "tix"
        fake_tix.write_text(f"""#!{sys.executable}
import json, sys
args = sys.argv[1:]
while args and args[0] in ('--origin', '--project'):
    args = args[2:]
if args == ['status', 'agy-task']:
    print(json.dumps({{'id': 'agy-task', 'status': 'claimed', 'claimant': {signer!r}, 'generation': {gen!r}}}))
elif args[:3] == ['request', 'POST', '/tasks/agy-task/policy/check']:
    body = json.load(sys.stdin)
    rules = [{json.dumps(RULE)}] if 'source/output.txt' in body['paths'] and body['access'] == 'edit' else []
    print(json.dumps({{'format': 'path-policy-v1', 'project': 'proj', 'ticket': 'agy-task',
                       'revision': 1, 'ready': True, 'unresolved_paths': False,
                       'paths': body['paths'], 'rules': rules,
                       'requirements': [r for rule in rules for r in rule['requirements']]}}))
elif args[:3] == ['request', 'GET', '/tasks/agy-task/context/linked']:
    print(json.dumps({{'project': 'proj', 'revision': 1, 'pending_revision': None}}))
elif args == ['turn-update', '--stdin']:
    req = json.load(sys.stdin)
    print(json.dumps({{'accepted': True, 'ticket': req['ticket']}}))
else:
    raise SystemExit(f'unexpected tix args: {{args}}')
""")
        fake_tix.chmod(0o700)

        context_path = state / "context.json"
        brief = {
            "format": "execution-brief-v1",
            "project": "proj",
            "task": {"id": "agy-task", "path": "/task/agy-task/", "title": "AGY task",
                     "version": 1, "document": {}},
            "revision": 1,
            "generation": gen,
            "rules": [],
            "dependencies": [],
            "pending_changes": [],
            "policy": {"path_check": "path-policy-v1", "ready": True, "conflicts": [],
                       "missing_permissions": [], "requirements": []},
            "input_revisions": {"live": 1, "pinned": 1, "pending": None, "policy": []},
            "references": [],
            "requirements": {"format": "assignment-requirements-v1", "criteria": [],
                             "external_references": [], "fields": {}, "files": [],
                             "file_policy": "/policy/requirements", "references": [],
                             "skills": [], "source": {"revision": 1, "schema": "v1", "ticket": "agy-task"}},
            "workflow": {"authority": "legacy-claim", "role": "builder", "steps": []},
            "progress": {"confidence": "reported", "conflicts": [], "history_truncated": False,
                         "next_action": "check", "next_action_source": "ticket",
                         "suggested_next_actions": [], "unknowns": [], "work_reports": []},
            "state": None, "review": None, "blockers": [], "verification": [],
        }
        snapshot = {"revision": 1, "task": {"id": "agy-task"},
                    "execution_brief": {"payload": brief, "sha256": hashlib.sha256(
                        json.dumps(brief, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}}
        context_path.write_text(json.dumps(snapshot))
        context_path.chmod(0o600)

        env = {
            "PATH": os.environ["PATH"], "HOME": str(self.root),
            "TIXOLOGY_PROFILE": "fixture", "TIXOLOGY_TURN_BINARY": str(fake_tix),
            "TIXOLOGY_TURN_BINDING": str(binding_path), "TIXOLOGY_CLAIM_CONTEXT": str(context_path),
            "TIXOLOGY_INTAKE_HOST": "agy", "TIXOLOGY_INTAKE_SNAPSHOT": "d" * 64,
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        old_cwd = os.getcwd()
        try:
            os.chdir(ws)
            act_path, act_receipt = assignment.prepare(env, binding)
        finally:
            os.chdir(old_cwd)
        self.assertTrue(act_receipt["path_policy"])
        assignment.publish(act_path, act_receipt, os.getpid(), process_start(os.getpid()))
        env["TIXOLOGY_HOOK_ACTIVATION"] = str(act_path)

        # Simulate Antigravity running hooks with cwd=plugin_root while event.cwd=ws.
        session_event = {"hookEventName": "SessionStart", "conversationId": SESSION, "cwd": str(ws)}
        init = subprocess.run([sys.executable, "-B", str(scripts / "intake-hook.py"), "--assigned-hook"],
                              cwd=plugin_root, env=env, input=json.dumps(session_event),
                              capture_output=True, text=True)
        self.assertEqual(init.returncode, 0, init.stderr)
        self.assertTrue(binding_path.with_suffix(".path-policy.json").is_file())

        def pre(tool, args, id_="tc-1"):
            ev = {"hookEventName": "PreToolUse", "conversationId": SESSION, "cwd": str(ws),
                  "toolCall": {"id": id_, "name": tool, "args": args}}
            return subprocess.run([sys.executable, "-B", str(scripts / "path_policy_hook.py")],
                                  cwd=plugin_root, env=env, input=json.dumps(ev),
                                  capture_output=True, text=True)

        denied = pre("edit_file", {"Path": "source/output.txt"})
        self.assertEqual(denied.returncode, 0, denied.stderr)
        body = json.loads(denied.stdout)
        self.assertEqual(body["decision"], "deny")
        ack_cmd = body["reason"].splitlines()[-1]

        ack = pre("run_command", {"CommandLine": ack_cmd}, id_="tc-2")
        self.assertEqual(ack.returncode, 0, ack.stderr)
        self.assertEqual(json.loads(ack.stdout), {})

        allowed = pre("edit_file", {"Path": "source/output.txt"}, id_="tc-3")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertEqual(json.loads(allowed.stdout), {})

        # Relative JSON path in signed_tool must resolve against workspace, not plugin_root.
        handoff_json = ws / "handoff.json"
        handoff_json.write_text(json.dumps({"artifact_head": head}))
        signed = pre("run_command", {"CommandLine": "tix request POST /tasks/agy-task/detached-review/submit --json handoff.json"}, id_="tc-4")
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertEqual(json.loads(signed.stdout), {})

        # Subsequent acknowledged edit succeeds cleanly.
        allowed_again = pre("edit_file", {"Path": "source/output.txt"}, id_="tc-5")
        self.assertEqual(allowed_again.returncode, 0, allowed_again.stderr)
        self.assertEqual(json.loads(allowed_again.stdout), {})
        # Error path in agy MUST exit 0 with {"decision": "deny"} so Antigravity fails closed.
        broken_env = {**env, "TIXOLOGY_INTAKE_SNAPSHOT": "f" * 64}
        bad = subprocess.run([sys.executable, "-B", str(scripts / "path_policy_hook.py")],
                             cwd=plugin_root, env=broken_env,
                             input=json.dumps({"hookEventName": "PreToolUse", "conversationId": SESSION,
                                               "cwd": str(ws), "toolCall": {"id": "tc-6", "name": "edit_file", "args": {"Path": "source/output.txt"}}}),
                             capture_output=True, text=True)
        self.assertEqual(bad.returncode, 0, bad.stderr)
        self.assertEqual(json.loads(bad.stdout)["decision"], "deny")

        # Unexpected RecursionError / RuntimeError must fail closed via except Exception.
        hook_path = str(scripts / "path_policy_hook.py")
        nested_json = '{"hookEventName":"PreToolUse","conversationId":"' + SESSION + '","cwd":' + json.dumps(str(ws)) + ',"toolCall":{"id":"tc-nest","name":"write_to_file","args":{"TargetFile":"source/output.txt","extra":' + ('[' * 120) + '0' + (']' * 120) + '}}}'
        # Verify real __main__ catch-all handles RecursionError cleanly without relying on C json depth.
        rec_code = (
            "import json, os, sys\n"
            f"sys.path.insert(0, {str(scripts)!r})\n"
            f"source = open({hook_path!r}).read()\n"
            "import path_policy_hook as mod\n"
            "def boom(*_a, **_kw): raise RecursionError('forced')\n"
            "ns = dict(mod.__dict__)\n"
            "ns['__name__'] = '__main__'\n"
            "ns['handle'] = boom\n"
            "exec(compile('if True:\\n' + source.rsplit('if __name__ == \"__main__\":\\n', 1)[1], 'path_policy_hook.py', 'exec'), ns)\n"
        )
        nested = subprocess.run([sys.executable, "-B", "-c", rec_code],
                                cwd=plugin_root, env=env, input=nested_json,
                                capture_output=True, text=True)
        self.assertEqual(nested.returncode, 0, nested.stderr)
        self.assertEqual(json.loads(nested.stdout)["decision"], "deny")

        codex_env = {**env, "TIXOLOGY_INTAKE_HOST": "codex"}
        nested_codex = subprocess.run([sys.executable, "-B", "-c", rec_code],
                                      cwd=ws, env=codex_env, input=nested_json,
                                      capture_output=True, text=True)
        self.assertEqual(nested_codex.returncode, 2, nested_codex.stderr)
        self.assertTrue(nested_codex.stderr.strip())

        # Symlink loop in Cwd (RuntimeError on Python 3.9, non-raising inside ws on 3.15) must never fail open with non-zero exit.
        sym_loop = ws / "loop"
        sym_loop.symlink_to(sym_loop)
        looped = pre("run_command", {"CommandLine": "ls", "Cwd": "loop"}, id_="tc-loop")
        self.assertEqual(looped.returncode, 0, looped.stderr)
        looped_body = json.loads(looped.stdout)
        self.assertIn(looped_body.get("decision"), (None, "deny"))
        if looped_body:
            self.assertEqual(looped_body["decision"], "deny")

        # turn-update.py stop --assigned-hook must accept cwd=plugin_root with event.cwd=ws.
        stop_ev = {"hookEventName": "Stop", "conversationId": SESSION, "cwd": str(ws),
                   "executionNum": 0, "continuationActive": False, "terminationReason": "NO_TOOL_CALL"}
        stop = subprocess.run([sys.executable, "-B", str(scripts / "turn-update.py"), "stop", "--assigned-hook"],
                              cwd=plugin_root, env=env, input=json.dumps(stop_ev),
                              capture_output=True, text=True)
        self.assertEqual(stop.returncode, 0, stop.stderr)

    def test_agy_path_key_confusion_and_action_gating(self):
        root = self.root.resolve()
        # Multiple path keys must be treated as unknown rather than checking only Path.
        write_confused = footprint(
            {"toolCall": {"name": "write_to_file", "args": {"Path": "allowed.txt", "TargetFile": "protected.txt"}}},
            root,
        )
        self.assertIsNotNone(write_confused)
        self.assertEqual(write_confused.kind, "edit")
        self.assertTrue(write_confused.unknown)

        view_confused = footprint(
            {"toolCall": {"name": "view_file", "args": {"Path": "allowed.txt", "AbsolutePath": "protected.txt"}}},
            root,
        )
        self.assertIsNotNone(view_confused)
        self.assertEqual(view_confused.kind, "read")
        self.assertTrue(view_confused.unknown)

        # manage_task list/status/kill are safe; send_input and schedule are unknown edits.
        self.assertIsNone(footprint({"toolCall": {"name": "manage_task", "args": {"Action": "list"}}}, root))
        self.assertIsNone(footprint({"toolCall": {"name": "manage_task", "args": {"Action": "status", "TaskId": "t1"}}}, root))
        self.assertIsNone(footprint({"toolCall": {"name": "manage_task", "args": {"Action": "kill", "TaskId": "t1"}}}, root))
        send_input = footprint(
            {"toolCall": {"name": "manage_task", "args": {"Action": "send_input", "TaskId": "t1", "Input": "rm -rf ."}}},
            root,
        )
        self.assertIsNotNone(send_input)
        self.assertEqual(send_input.kind, "edit")
        self.assertTrue(send_input.unknown)

        sched = footprint(
            {"toolCall": {"name": "schedule", "args": {"DurationSeconds": 10, "Prompt": "check"}}},
            root,
        )
        self.assertIsNotNone(sched)
        self.assertEqual(sched.kind, "edit")
        self.assertTrue(sched.unknown)

        self.assertIsNone(footprint({"toolCall": {"name": "manage_subagents", "args": {"Action": "list"}}}, root))
        sub_unknown = footprint({"toolCall": {"name": "manage_subagents", "args": {"Action": "unknown"}}}, root)
        self.assertIsNotNone(sub_unknown)
        self.assertEqual(sub_unknown.kind, "edit")
        self.assertTrue(sub_unknown.unknown)

    def test_agy_signing_preflight_verifies_installed_plugin(self):
        import json
        import shutil
        import codex_preflight

        plugin = ROOT / "integrations/agent-turn"
        fake_home = self.root / "agy-home"
        installed = fake_home / ".gemini/config/plugins/agent-turn"
        env = {"HOME": str(fake_home)}

        # Missing installed plugin must fail closed.
        with self.assertRaises(codex_preflight.SigningPreflightBlocked):
            codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)

        # Matching installed plugin with executable hook scripts must pass.
        shutil.copytree(plugin, installed)
        codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)

        # Drifted hooks.json must fail closed.
        (installed / "hooks.json").write_text("{}")
        with self.assertRaises(codex_preflight.SigningPreflightBlocked):
            codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)
        shutil.copy2(plugin / "hooks.json", installed / "hooks.json")

        # Drifted script must fail closed.
        (installed / "scripts/assignment.py").write_text("# drifted\n")
        with self.assertRaises(codex_preflight.SigningPreflightBlocked):
            codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)
        shutil.copy2(plugin / "scripts/assignment.py", installed / "scripts/assignment.py")

        # Non-executable hook script must fail closed.
        hook_script = installed / "scripts/path_policy_hook.py"
        hook_script.chmod(0o644)
        with self.assertRaises(codex_preflight.SigningPreflightBlocked):
            codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)
        hook_script.chmod(0o755)
        codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)

        # Missing helper script (e.g. imported module) must fail closed.
        helper = installed / "scripts/execution_brief.py"
        helper_bytes = helper.read_bytes()
        helper.unlink()
        with self.assertRaises(codex_preflight.SigningPreflightBlocked):
            codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)
        helper.write_bytes(helper_bytes)
        codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)

        # Disabled or malformed plugin config.json must fail closed; enabled must pass.
        config_path = fake_home / ".gemini/config/config.json"
        config_path.write_text(json.dumps({"plugins": {"agent-turn": {"enabled": False}}}))
        with self.assertRaises(codex_preflight.SigningPreflightBlocked):
            codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)
        config_path.write_text("{not-json")
        with self.assertRaises(codex_preflight.SigningPreflightBlocked):
            codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)
        config_path.write_text("[]")
        with self.assertRaises(codex_preflight.SigningPreflightBlocked):
            codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)
        config_path.write_text(json.dumps({"plugins": {"agent-turn": {"enabled": True}}}))
        codex_preflight.signing_preflight("tix", ["agy"], env, worker_hooks=True)

    def test_agy_manifest_hook_scripts_are_executable(self):
        import json
        import os
        plugin = ROOT / "integrations/agent-turn"
        manifest = json.loads((plugin / "hooks.json").read_text())
        for group in manifest.values():
            for entries in group.values():
                for entry in entries:
                    handlers = entry.get("hooks", [entry])
                    for handler in handlers:
                        script = handler["command"].split()[0]
                        path = (plugin / script).resolve()
                        self.assertTrue(os.access(path, os.X_OK), f"hook script not executable: {path}")

    def test_agy_subagent_pre_tool_use_uses_root_conversation_and_fails_closed(self):
        import hashlib
        import json
        import os
        import assignment
        from process_identity import process_start

        CHILD_SESSION = "a1111111-2222-4444-aaaa-303030303030"
        GRANDCHILD_SESSION = "b2222222-2222-4444-aaaa-404040404040"
        OTHER_ROOT = "c3333333-2222-4444-aaaa-505050505050"

        scripts = ROOT / "integrations/agent-turn/scripts"
        plugin_root = self.root / "plugin"
        plugin_root.mkdir()
        ws = self.root / "ws"
        ws.mkdir()
        (ws / "source").mkdir()
        (ws / "source/output.txt").write_text("hi\n")
        (ws / "source/secret.txt").write_text("top-secret\n")
        other_ws = self.root / "other-ws"
        other_ws.mkdir()
        subprocess.run(["git", "-C", str(ws), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(ws), "config", "user.name", "Fixture"], check=True)
        subprocess.run(["git", "-C", str(ws), "config", "user.email", "fixture@invalid"], check=True)
        subprocess.run(["git", "-C", str(ws), "add", "source/output.txt", "source/secret.txt"], check=True)
        subprocess.run(["git", "-C", str(ws), "commit", "--no-gpg-sign", "-qm", "init"], check=True)

        state = self.root / "state"
        state.mkdir(mode=0o700)
        binding_path = state / "binding.json"
        gen = "a" * 64
        claim = "b" * 64
        signer = "c" * 64
        binding = {"ticket": "agy-sub-task", "project": "proj", "claim": claim,
                   "generation": gen, "signer": signer, "origin": "https://fixture.invalid"}
        binding_path.write_text(json.dumps(binding))
        binding_path.chmod(0o600)

        deny_secret_rule = {
            "id": "secret-fence",
            "revision": 1,
            "requirements": [{"kind": "permission", "effect": "forbid", "action": "read", "path": "/task/example/"}],
        }
        fake_tix = state / "tix"
        fake_tix.write_text(f"""#!{sys.executable}
import json, sys
args = sys.argv[1:]
while args and args[0] in ('--origin', '--project'):
    args = args[2:]
if args == ['status', 'agy-sub-task']:
    print(json.dumps({{'id': 'agy-sub-task', 'status': 'claimed', 'claimant': {signer!r}, 'generation': {gen!r}}}))
elif args[:3] == ['request', 'POST', '/tasks/agy-sub-task/policy/check']:
    body = json.load(sys.stdin)
    rules = []
    if 'source/secret.txt' in body['paths']:
        rules.append({json.dumps(deny_secret_rule)})
    if 'source/output.txt' in body['paths'] and body['access'] == 'edit':
        rules.append({json.dumps(RULE)})
    print(json.dumps({{'format': 'path-policy-v1', 'project': 'proj', 'ticket': 'agy-sub-task',
                       'revision': 1, 'ready': True, 'unresolved_paths': False,
                       'paths': body['paths'], 'rules': rules,
                       'requirements': [r for rule in rules for r in rule['requirements']]}}))
elif args[:3] == ['request', 'GET', '/tasks/agy-sub-task/context/linked']:
    print(json.dumps({{'project': 'proj', 'revision': 1, 'pending_revision': None}}))
elif args == ['turn-update', '--stdin']:
    req = json.load(sys.stdin)
    print(json.dumps({{'accepted': True, 'ticket': req['ticket']}}))
else:
    raise SystemExit(f'unexpected tix args: {{args}}')
""")
        fake_tix.chmod(0o700)

        context_path = state / "context.json"
        brief = {
            "format": "execution-brief-v1",
            "project": "proj",
            "task": {"id": "agy-sub-task", "path": "/task/agy-sub-task/", "title": "AGY subagent task",
                     "version": 1, "document": {}},
            "revision": 1,
            "generation": gen,
            "rules": [],
            "dependencies": [],
            "pending_changes": [],
            "policy": {"path_check": "path-policy-v1", "ready": True, "conflicts": [],
                       "missing_permissions": [], "requirements": []},
            "input_revisions": {"live": 1, "pinned": 1, "pending": None, "policy": []},
            "references": [],
            "requirements": {"format": "assignment-requirements-v1", "criteria": [],
                             "external_references": [], "fields": {}, "files": [],
                             "file_policy": "/policy/requirements", "references": [],
                             "skills": [], "source": {"revision": 1, "schema": "v1", "ticket": "agy-sub-task"}},
            "workflow": {"authority": "legacy-claim", "role": "builder", "steps": []},
            "progress": {"confidence": "reported", "conflicts": [], "history_truncated": False,
                         "next_action": "check", "next_action_source": "ticket",
                         "suggested_next_actions": [], "unknowns": [], "work_reports": []},
            "state": None, "review": None, "blockers": [], "verification": [],
        }
        snapshot = {"revision": 1, "task": {"id": "agy-sub-task"},
                    "execution_brief": {"payload": brief, "sha256": hashlib.sha256(
                        json.dumps(brief, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}}
        context_path.write_text(json.dumps(snapshot))
        context_path.chmod(0o600)

        env = {
            "PATH": os.environ["PATH"], "HOME": str(self.root),
            "TIXOLOGY_PROFILE": "fixture", "TIXOLOGY_TURN_BINARY": str(fake_tix),
            "TIXOLOGY_TURN_BINDING": str(binding_path), "TIXOLOGY_CLAIM_CONTEXT": str(context_path),
            "TIXOLOGY_INTAKE_HOST": "agy", "TIXOLOGY_INTAKE_SNAPSHOT": "d" * 64,
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        old_cwd = os.getcwd()
        try:
            os.chdir(ws)
            act_path, act_receipt = assignment.prepare(env, binding)
        finally:
            os.chdir(old_cwd)
        assignment.publish(act_path, act_receipt, os.getpid(), process_start(os.getpid()))
        env["TIXOLOGY_HOOK_ACTIVATION"] = str(act_path)

        # Before any parent SessionStart, subagent SessionStart and PreToolUse must fail closed.
        child_start_ev = {"hookEventName": "SessionStart", "conversationId": CHILD_SESSION,
                          "rootConversationId": SESSION, "cwd": str(ws)}
        pre_pin_start = subprocess.run([sys.executable, "-B", str(scripts / "intake-hook.py"), "--assigned-hook"],
                                       cwd=plugin_root, env=env, input=json.dumps(child_start_ev),
                                       capture_output=True, text=True)
        self.assertEqual(pre_pin_start.returncode, 1, pre_pin_start.stdout)
        self.assertFalse(assignment.session_pin(act_path).exists())
        ledger_path = binding_path.with_suffix(".path-policy.json")
        self.assertFalse(ledger_path.exists())

        pre_pin_tool_ev = {"hookEventName": "PreToolUse", "conversationId": CHILD_SESSION,
                           "rootConversationId": SESSION, "cwd": str(ws),
                           "toolCall": {"id": "tc-prepin", "name": "read_file", "args": {"Path": "source/output.txt"}}}
        pre_pin_tool = subprocess.run([sys.executable, "-B", str(scripts / "path_policy_hook.py")],
                                      cwd=plugin_root, env=env, input=json.dumps(pre_pin_tool_ev),
                                      capture_output=True, text=True)
        self.assertEqual(pre_pin_tool.returncode, 0, pre_pin_tool.stderr)
        self.assertEqual(json.loads(pre_pin_tool.stdout)["decision"], "deny")

        # Parent SessionStart establishes the pin and ledger.
        parent_start_ev = {"hookEventName": "SessionStart", "conversationId": SESSION,
                           "rootConversationId": SESSION, "cwd": str(ws)}
        init = subprocess.run([sys.executable, "-B", str(scripts / "intake-hook.py"), "--assigned-hook"],
                              cwd=plugin_root, env=env, input=json.dumps(parent_start_ev),
                              capture_output=True, text=True)
        self.assertEqual(init.returncode, 0, init.stderr)
        self.assertTrue(ledger_path.is_file())

        def pre(tool, args, *, conv=CHILD_SESSION, root_conv=SESSION, include_root=True, cwd=ws, id_="tc-1", run_env=env, host_agy=True):
            if host_agy:
                ev = {"hookEventName": "PreToolUse", "conversationId": conv, "cwd": str(cwd),
                      "toolCall": {"id": id_, "name": tool, "args": args}}
            else:
                ev = {"hook_event_name": "PreToolUse", "session_id": conv, "cwd": str(cwd),
                      "tool_use_id": id_, "tool_name": tool, "tool_input": args}
            if include_root:
                ev["rootConversationId"] = root_conv
            return subprocess.run([sys.executable, "-B", str(scripts / "path_policy_hook.py")],
                                  cwd=plugin_root if host_agy else ws, env=run_env, input=json.dumps(ev),
                                  capture_output=True, text=True)

        # Child read of permitted file succeeds.
        res_read = pre("read_file", {"Path": "source/output.txt"}, id_="tc-read")
        self.assertEqual(res_read.returncode, 0, res_read.stderr)
        self.assertEqual(json.loads(res_read.stdout), {})

        # Child read of forbidden file is denied by signed policy.
        res_secret = pre("read_file", {"Path": "source/secret.txt"}, id_="tc-secret")
        self.assertEqual(res_secret.returncode, 0, res_secret.stderr)
        self.assertEqual(json.loads(res_secret.stdout)["decision"], "deny")

        # Child edit of obligated file is denied once with ack command.
        res_edit_denied = pre("edit_file", {"Path": "source/output.txt"}, id_="tc-edit-1")
        self.assertEqual(res_edit_denied.returncode, 0, res_edit_denied.stderr)
        denied_body = json.loads(res_edit_denied.stdout)
        self.assertEqual(denied_body["decision"], "deny")
        self.assertIn("check-output", denied_body["reason"])
        ack_cmd = denied_body["reason"].splitlines()[-1]
        self.assertIn("tix-policy-ack:", ack_cmd)

        # Unacknowledged retry from parent is also denied (shared ledger pending state).
        res_parent_retry = pre("edit_file", {"Path": "source/output.txt"}, conv=SESSION, root_conv=SESSION, id_="tc-parent-retry")
        self.assertEqual(res_parent_retry.returncode, 0, res_parent_retry.stderr)
        self.assertEqual(json.loads(res_parent_retry.stdout)["decision"], "deny")

        # Child acknowledges obligation, then retries edit successfully.
        res_ack = pre("run_command", {"CommandLine": ack_cmd}, id_="tc-ack")
        self.assertEqual(res_ack.returncode, 0, res_ack.stderr)
        self.assertEqual(json.loads(res_ack.stdout), {})

        res_edit_ok = pre("edit_file", {"Path": "source/output.txt"}, id_="tc-edit-2")
        self.assertEqual(res_edit_ok.returncode, 0, res_edit_ok.stderr)
        self.assertEqual(json.loads(res_edit_ok.stdout), {})

        # Grandchild subagent with same rootConversationId succeeds on read and edit.
        res_gc_read = pre("read_file", {"Path": "source/output.txt"}, conv=GRANDCHILD_SESSION, id_="tc-gc-read")
        self.assertEqual(res_gc_read.returncode, 0, res_gc_read.stderr)
        self.assertEqual(json.loads(res_gc_read.stdout), {})
        res_gc_edit = pre("edit_file", {"Path": "source/output.txt"}, conv=GRANDCHILD_SESSION, id_="tc-gc-edit")
        self.assertEqual(res_gc_edit.returncode, 0, res_gc_edit.stderr)
        self.assertEqual(json.loads(res_gc_edit.stdout), {})

        ledger_data = json.loads(ledger_path.read_text())
        self.assertEqual(ledger_data["session"], SESSION)
        self.assertIn("source/output.txt", ledger_data["tracked"])
        announced_before = ledger_data["announced"]

        # Fail-closed negative cases for subagent PreToolUse.
        for label, kwargs in (
            ("wrong root", {"root_conv": OTHER_ROOT}),
            ("missing root", {"include_root": False}),
            ("empty root", {"root_conv": ""}),
            ("none root", {"root_conv": None}),
            ("malformed root", {"root_conv": "not-a-uuid"}),
            ("malformed conv", {"conv": "not-a-uuid", "root_conv": SESSION}),
            ("different cwd", {"cwd": other_ws}),
        ):
            with self.subTest(case=label):
                neg = pre("read_file", {"Path": "source/output.txt"}, id_=f"tc-neg-{label}", **kwargs)
                self.assertEqual(neg.returncode, 0, neg.stderr)
                self.assertEqual(json.loads(neg.stdout)["decision"], "deny")

        # Subagent SessionStart after parent startup must fail and leave pin, session receipt and ledger intact.
        post_pin_start = subprocess.run([sys.executable, "-B", str(scripts / "intake-hook.py"), "--assigned-hook"],
                                        cwd=plugin_root, env=env, input=json.dumps(child_start_ev),
                                        capture_output=True, text=True)
        self.assertEqual(post_pin_start.returncode, 1, post_pin_start.stdout)
        self.assertEqual(json.loads(assignment.session_pin(act_path).read_text())["session"], SESSION)
        session_receipt_path = binding_path.with_suffix(".json.session.json")
        self.assertEqual(json.loads(session_receipt_path.read_text())["session"], SESSION)
        ledger_after = json.loads(ledger_path.read_text())
        self.assertEqual(ledger_after["tracked"], ["source/output.txt"])
        self.assertEqual(ledger_after["announced"], announced_before)

        # Subagent Stop must fail closed without recording an update or touching agy_stop_gate.
        stop_ev = {"hookEventName": "Stop", "conversationId": CHILD_SESSION, "rootConversationId": SESSION,
                   "cwd": str(ws), "executionNum": 0, "continuationActive": False, "terminationReason": "NO_TOOL_CALL"}
        child_stop = subprocess.run([sys.executable, "-B", str(scripts / "turn-update.py"), "stop", "--assigned-hook"],
                                    cwd=plugin_root, env=env, input=json.dumps(stop_ev),
                                    capture_output=True, text=True)
        self.assertEqual(child_stop.returncode, 1, child_stop.stdout)
        self.assertFalse(binding_path.with_suffix(".json.sqlite3").exists())

        # Non-agy host (codex) must ignore rootConversationId and fail closed (exit 2).
        codex_env = {**env, "TIXOLOGY_INTAKE_HOST": "codex"}
        old_cwd = os.getcwd()
        try:
            os.chdir(ws)
            codex_act_path, codex_act_receipt = assignment.prepare(codex_env, binding)
        finally:
            os.chdir(old_cwd)
        assignment.publish(codex_act_path, codex_act_receipt, os.getpid(), process_start(os.getpid()))
        assignment.pin_session(assignment.session_pin(codex_act_path), SESSION)
        codex_env["TIXOLOGY_HOOK_ACTIVATION"] = str(codex_act_path)
        codex_spoof = pre("Read", {"file_path": "source/output.txt"}, conv=CHILD_SESSION, root_conv=SESSION,
                          include_root=True, id_="tc-codex", run_env=codex_env, host_agy=False)
        self.assertEqual(codex_spoof.returncode, 2, codex_spoof.stderr)
        self.assertEqual(codex_spoof.stdout, "")


if __name__ == "__main__":
    main()
