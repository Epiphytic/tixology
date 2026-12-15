"""Synthetic commit producer and delivery tests using an isolated plugin installation."""

import fcntl
import hashlib
import json
import shlex
import shutil
import os
from pathlib import Path
import subprocess
from time import perf_counter
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

PROFILE = "--profile" in sys.argv
if PROFILE:
    sys.argv.remove("--profile")

sys.path.insert(0, str(Path(os.environ["TIX_NOTIFICATION_TEST_PLUGIN"]) / "scripts"))

from commit_notifications import MAX_EVENTS, CommitFeed, capture_commits, commit_projection, deliver, material_rebase_commits, rebase_state
from notification_delivery import Audience, DeliveryLedger, LedgerCapacityError
from path_policy import Ledger, shell_access
from process_identity import process_start


class CommitNotifications(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="tix-commit-notice-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.env = dict(PATH=os.defpath, HOME=temp.name, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-b", "main", "-q")
        self.git("config", "user.name", "Fixture Author")
        self.git("config", "user.email", "author@fixture.invalid")
        for path in ("old", "removed", "edit"):
            (self.root / path).write_text(path + "\n")
        self.git("add", ".")
        self.git("commit", "-qm", "baseline")

    def git(self, *args, marker=None):
        env = dict(self.env, GIT_REFLOG_ACTION=marker) if marker else self.env
        return subprocess.check_output(["git", "-C", self.root, *args], env=env).decode().strip()

    def test_exact_commit_and_paths(self):
        marker = "tix-commit-fixture"
        self.git("mv", "old", "new")
        self.git("rm", "removed")
        (self.root / "edit").write_text("working tree only\n")
        self.git("commit", "-qm", "rename and delete", marker=marker)
        oid = self.git("rev-parse", "HEAD")
        self.git("commit", "--allow-empty", "-qm", "concurrent unrelated")
        result = capture_commits(self.root, self.env, "commit", marker)
        self.assertEqual(result, [oid])
        paths, subject, author = commit_projection(self.root, self.env, oid)
        self.assertEqual(paths, {"old", "new", "removed"})
        self.assertEqual(subject, "rename and delete")
        self.assertEqual(author, "Fixture Author")


    def test_cross_worktree_late_overlap_replay_and_visibility(self):
        origin, peer, other = "a" * 64, "b" * 64, "c" * 64
        scope = "https://fixture.invalid/projects/test"
        destination = self.root / "receiver"
        self.git("worktree", "add", "-qb", "peer", str(destination))
        ledger = DeliveryLedger(self.root.parent / (self.root.name + "-state"), workspace=self.root)
        self.addCleanup(shutil.rmtree, ledger.path.parent)
        feed = CommitFeed(ledger, "d" * 64)
        floor = feed.position()
        self.git("mv", "old", "new")
        self.git("rm", "removed")
        self.git("commit", "-qm", "rename and delete")
        oid = self.git("rev-parse", "HEAD")
        paths, _, _ = commit_projection(self.root, self.env, oid)
        feed.add(origin, [(oid, origin, paths)])
        feed.add(origin, [(oid, origin, paths)])

        def verified(_env, mode, _scope, items, _deadline):
            self.assertEqual(mode, "verify")
            return [item["proof"] for item in items]

        def read_allowed(paths, _deadline):
            return not paths & {"removed"}

        def poll(session, *active):
            return deliver(ledger, feed, Audience(scope, session), floor, set(active),
                           destination, self.env, read_allowed)

        with patch("commit_notifications.authorization", side_effect=verified):
            self.assertEqual(poll(peer, "edit"), [])
            self.assertEqual(poll(origin, "old"), [])
            self.assertEqual(poll(origin, "old"), [])  # resumed origin
            old = destination / "old"
            old.unlink()
            old.symlink_to(self.root / "edit")
            self.assertEqual(poll(peer, "old"), [])
            old.unlink()
            old.write_text("old\n")
            self.assertEqual(poll("d" * 64, "removed"), [])
            notice, = poll(other, "old", "removed")
            self.assertEqual(notice["oid"], oid)
            self.assertEqual(notice["author"], "Fixture Author")
            self.assertEqual(notice["paths"], ["old"])
            self.assertEqual(shell_access(shlex.join(notice["diff"])), ("read", ["old"], False))
            diff = self.git(*notice["diff"][1:])
            self.assertIn("a/old", diff)
            self.assertNotIn("removed", diff)
            self.assertEqual(poll(other, "old"), [])
            notice, = poll(peer, "old")
            self.assertEqual(notice["paths"], ["old"])
            self.assertEqual(poll(peer, "old"), [])


    def test_rebase_reports_new_objects_only(self):
        self.git("switch", "-qc", "topic")
        for file in ("one", "two"):
            (self.root / file).write_text(file)
            self.git("add", file)
            self.git("commit", "-qm", file)
        original = self.git("rev-list", "main..HEAD").splitlines()
        self.git("switch", "-q", "main")
        self.git("commit", "--allow-empty", "-qm", "upstream")
        upstream = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "topic")
        marker = "tix-commit-rebase-fixture"
        self.git("rebase", "-q", "main", marker=marker)
        replayed = self.git("rev-list", "--reverse", "main..HEAD").splitlines()
        self.assertEqual(capture_commits(self.root, self.env, "rebase", marker), replayed)
        self.assertFalse(set(replayed) & (set(original) | {upstream}))
        self.assertEqual(material_rebase_commits(self.root, self.env, original[0], upstream, replayed), [])
        self.git("commit", "--amend", "-qm", "a meaningful subject change")
        changed = self.git("rev-parse", "HEAD")
        self.assertEqual(material_rebase_commits(self.root, self.env, original[0], upstream,
                                                 [replayed[0], changed]), [changed])
        self.git("rebase", "-q", "main", marker="tix-commit-noop")
        self.assertEqual(capture_commits(self.root, self.env, "rebase", "tix-commit-noop"), [])

    def test_rebase_with_explicit_branch_uses_that_original_tip(self):
        self.git("switch", "-qc", "topic")
        (self.root / "topic").write_text("work from another session\n")
        self.git("add", "topic")
        self.git("commit", "-qm", "topic")
        topic = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "main")
        self.git("commit", "--allow-empty", "-qm", "upstream")
        base = self.git("rev-parse", "HEAD")
        self.git("switch", "-qc", "other")
        self.git("commit", "--allow-empty", "-qm", "other")
        marker = "tix-commit-explicit-branch"
        self.git("rebase", "-q", "main", "topic", marker=marker)
        context = []
        rewritten = capture_commits(self.root, self.env, "rebase", marker, rebase_context=context)
        self.assertEqual(context, [topic, base])
        self.assertEqual(material_rebase_commits(self.root, self.env, *context, rewritten), [])

    def test_conflict_resolution_keeps_the_material_rewrite(self):
        self.git("switch", "-qc", "topic")
        path = self.root / "edit"
        path.write_text("topic\n")
        self.git("add", "edit")
        self.git("commit", "-qm", "topic")
        topic = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "main")
        path.write_text("upstream\n")
        self.git("add", "edit")
        self.git("commit", "-qm", "upstream")
        base = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "topic")
        started = subprocess.run(["git", "-C", self.root, "rebase", "main"],
                                 env=self.env, capture_output=True)
        self.assertEqual(started.returncode, 1)
        context = rebase_state(self.root, self.env, shutil.which("git", path=os.defpath))
        self.assertEqual(context, [topic, base])
        path.write_text("upstream and topic\n")
        self.git("add", "edit")
        self.env["GIT_EDITOR"] = "true"
        marker = "tix-commit-resolved-conflict"
        self.git("rebase", "--continue", marker=marker)
        rewritten = capture_commits(self.root, self.env, "rebase", marker, rebase_context=context)
        expected = self.git("rev-parse", "HEAD")
        self.assertEqual(rewritten, [expected])
        self.assertEqual(material_rebase_commits(self.root, self.env, *context, rewritten), [expected])

    def test_amend_and_merge_reflog_markers(self):
        self.git("switch", "-qc", "topic")
        (self.root / "edit").write_text("topic content\n")
        self.git("add", "edit")
        self.git("commit", "-qm", "topic")
        amend = "tix-commit-amend"
        self.git("commit", "--amend", "-qm", "amended", marker=amend)
        self.assertEqual(capture_commits(self.root, self.env, "commit", amend),
                         [self.git("rev-parse", "HEAD")])
        self.git("switch", "-q", "main")
        self.git("commit", "--allow-empty", "-qm", "main")
        self.git("branch", "behind")
        merge = "tix-commit-merge"
        self.git("merge", "-q", "--no-edit", "topic", marker=merge)
        merged = self.git("rev-parse", "HEAD")
        self.assertEqual(capture_commits(self.root, self.env, "merge", merge), [merged])
        self.assertEqual(commit_projection(self.root, self.env, merged)[0], {"edit"})
        self.git("switch", "-q", "behind")
        self.git("merge", "-q", "--ff-only", "main", marker="tix-commit-ff")
        self.assertEqual(capture_commits(self.root, self.env, "merge", "tix-commit-ff"), [])

    def test_installed_hooks_and_git_shim_in_two_signer_configurations(self):
        fixture_home = TemporaryDirectory(prefix="tix-commit-host-")
        self.addCleanup(fixture_home.cleanup)
        home = Path(fixture_home.name).resolve()
        plugin = Path(os.environ["TIX_NOTIFICATION_TEST_PLUGIN"])
        manifest = json.loads((plugin / "hooks/hooks.json").read_text())["hooks"]
        stub = home / "tix"
        fixture = Path(__file__).resolve().parent / "fixtures" / "commit_notice_tix.py"
        stub.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, "-B", str(fixture)]) + ' "$@"\n')
        stub.chmod(0o700)
        shim = home / "shim"
        shim.mkdir(mode=0o700)
        env = {**self.env, "HOME": str(home), "XDG_STATE_HOME": str(home / "state"),
               "PATH": str(Path(sys.executable).parent) + os.pathsep + os.defpath,
               "TIXOLOGY_TURN_BINARY": str(stub), "TIXOLOGY_ACTIVITY_GIT_SHIM": str(shim),
               "CLAUDE_PLUGIN_ROOT": str(plugin), "PYTHONDONTWRITEBYTECODE": "1"}
        # The fixture process stays alive as the assigned host for every hook.
        # Each logical session has an independent activation and possession capability.
        def activate(root, host_session, handle, signer, source="", host="codex"):
            private = home / host_session
            private.mkdir(mode=0o700, exist_ok=True)
            binding = dict(origin="https://fixture.invalid", project="fixture", ticket="task",
                           claim="1" * 64, generation="2" * 64, signer=signer)
            bind = private / "binding.json"
            context = private / "context.json"
            activation = private / "activation.json"
            bind.write_text(json.dumps(binding))
            context.write_text(json.dumps({"revision": 1}))
            receipt = dict(binding=binding, binding_path=str(bind), context=str(context),
                           context_sha256=hashlib.sha256(context.read_bytes()).hexdigest(),
                           revision=1, workflow=None, host=host, intake_snapshot="fixture-digest",
                           notification_selector=hashlib.sha256(bytes.fromhex(handle)).hexdigest(),
                           resume=source, workspace=str(root), binary=str(stub), path_policy=True,
                           signer_selectors=dict.fromkeys(("TIXOLOGY_PROFILE", "TIXOLOGY_IDENTITY_FILE",
                                                           "TIXOLOGY_TURN_WORKSPACE", "TIXOLOGY_TURN_WORKSPACE_PIN")),
                           pid=os.getpid(), process_start=process_start(os.getpid()))
            activation.write_text(json.dumps(receipt))
            activation.chmod(0o600)
            pin = private / "activation.session.json"
            pin.write_text(json.dumps({"session": host_session}))
            pin.chmod(0o600)
            from intake import session_receipt
            previous = session_receipt(bind)
            previous.write_text(json.dumps({"session": host_session, "host": host, "digest": "fixture-digest",
                                            "binding": {k: binding[k] for k in ("project", "ticket", "claim")}}))
            previous.chmod(0o600)
            with Ledger(private / "binding.path-policy.json", host_session, open_session=True):
                pass
            return {**env, "TIXOLOGY_TURN_BINDING": str(bind), "TIXOLOGY_CLAIM_CONTEXT": str(context),
                    "TIXOLOGY_INTAKE_SNAPSHOT": "fixture-digest", "TIXOLOGY_INTAKE_HOST": host,
                    "TIXOLOGY_INTAKE_RESUME": source, "TIXOLOGY_HOOK_ACTIVATION": str(activation),
                    "TIXOLOGY_MEMORY_SESSION": handle}

        def hook(root, options, host_session, name, **fields):
            command, = (hook["command"] for entry in manifest[name] for hook in entry["hooks"]
                        if "/commit-notification-hook.py" in hook["command"])
            payload = dict(cwd=str(root), session_id=host_session, hook_event_name=name, **fields)
            run = subprocess.run(command, shell=True, env=options, cwd=root, input=json.dumps(payload),
                                 text=True, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stderr, "")
            return json.loads(run.stdout)

        def read(root, options, host_session, path):
            return hook(root, options, host_session, "PostToolUse", tool_name="Read",
                        tool_input={"file_path": path})

        destination = self.root / "receiver"
        self.git("worktree", "add", "-qb", "peer", str(destination))
        first, peer, other = (f"{digit}" * 8 + "-0000-0000-0000-000000000000" for digit in "abc")
        same_signer, different_signer = "e" * 64, "f" * 64
        origin_options = activate(self.root, first, "a" * 64, same_signer)
        peer_options = activate(destination, peer, "b" * 64, same_signer)
        other_options = activate(destination, other, "c" * 64, different_signer, host="claude")
        for root, options, session in ((self.root, origin_options, first),
                                       (destination, peer_options, peer), (destination, other_options, other)):
            self.assertEqual(hook(root, options, session, "SessionStart", source="startup"), {})
        self.assertEqual(read(destination, peer_options, peer, "edit"), {})
        (self.root / "old").write_text("changed during live sessions\n")
        self.git("add", "old")
        workdir = self.root / "subdir"
        workdir.mkdir()
        def shim_git(cwd, options, *command):
            with (shim / "git-running.lock").open("w") as live:
                fcntl.flock(live, fcntl.LOCK_EX)
                result = subprocess.run([sys.executable, "-B", str(plugin / "scripts/git_activity_capture.py"),
                                         shutil.which("git", path=os.defpath), *command],
                                        cwd=cwd, env=options, check=True, capture_output=True, text=True)
                self.assertEqual(result.stderr, "")

        shim_git(workdir, origin_options, "commit", "-qm", "commit from shim")
        expected = self.git("rev-parse", "HEAD")
        self.git("-C", str(destination), "reset", "--hard", expected)
        self.git("-C", str(destination), "switch", "-qc", "parked", "HEAD^")
        self.git("switch", "-qc", "new-base", "HEAD^")
        self.git("commit", "--allow-empty", "-qm", "new base")
        shim_git(destination, peer_options, "rebase", "-q", "new-base", "peer")
        self.assertNotEqual(expected, self.git("-C", str(destination), "rev-parse", "HEAD"))
        substituted = {**origin_options, "TIXOLOGY_MEMORY_SESSION": "b" * 64}
        self.assertEqual(read(self.root, substituted, first, "old"), {})
        rotated = activate(self.root, first, "c" * 64, same_signer, source=first)
        self.assertEqual(hook(self.root, rotated, first, "SessionStart", source="resume"), {})
        self.assertEqual(read(self.root, rotated, first, "old"), {})
        for options, session in ((peer_options, peer), (other_options, other)):
            notice = read(destination, options, session, "old")
            detail = notice["hookSpecificOutput"]["additionalContext"]
            event, = json.loads(detail.split("\n", 1)[1])
            self.assertEqual(event["oid"], expected)
            self.assertEqual(read(destination, options, session, "old"), {})
        self.assertEqual(read(self.root, origin_options, first, "old"), {})
        resumed = activate(self.root, first, "a" * 64, same_signer, source=first)
        self.assertEqual(hook(self.root, resumed, first, "SessionStart", source="resume"), {})
        self.assertEqual(read(self.root, resumed, first, "old"), {})


    def test_source_capacity_retains_prior_events(self):
        with TemporaryDirectory(prefix="tix-commit-capacity-") as directory:
            ledger = DeliveryLedger(Path(directory).resolve() / "state", workspace=self.root)
            feed = CommitFeed(ledger, "d" * 64)
            origin = "a" * 64
            start = feed.position()
            st = perf_counter()
            for offset in range(0, MAX_EVENTS, 64):
                feed.add(origin, [(f"{index:040x}", "fixture-proof", {"one", "two", "three", "four"})
                                  for index in range(offset, min(offset + 64, MAX_EVENTS))])
            inserted = perf_counter() - st
            st = perf_counter()
            events = feed.candidates(start, {"one"})
            lookup = perf_counter() - st
            self.assertEqual(len(events), MAX_EVENTS)
            with self.assertRaises(LedgerCapacityError):
                feed.add(origin, [("e" * 40, "extra", {"one"})])
            self.assertEqual(feed.candidates(start, {"one"}), events)
            if PROFILE:
                print(f"{MAX_EVENTS} indexed events, four paths each: "
                      f"insert {inserted * 1000:.2f} ms, overlap query {lookup * 1000:.2f} ms, "
                      f"database {feed.path.stat().st_size} bytes.")


if __name__ == "__main__":
    unittest.main()
