"""Exercise released work with no local claim binding."""
import ast
from contextlib import nullcontext
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool"))
import detached_reviewer as reviewer


class DetachedListenerTest(unittest.TestCase):
    def test_history_paths_match_repository_module_names(self):
        for path in ("docs/ontology/history.ttl", "docs/ontology/history/CI_v2.0.ttl"):
            self.assertTrue(reviewer.history_changed([path]), path)
        for path in ("docs/ontology/specification/ci.ttl", "docs/ontology/history/README.md",
                     "docs/ontology/history/../unrelated.ttl", "docs/ontology/history/nested/ci.ttl"):
            self.assertFalse(reviewer.history_changed([path]), path)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.ticket = "submitted"
        self.path = "/task/project/submitted/"
        self.generation = "a" * 64
        self.operation = "b" * 64
        self.owner = "c" * 64
        self.claim = "d" * 64
        self.head = "1" * 40
        self.signer = "e" * 64
        self.scope = dict(project="tixology", mode="structured", protocol="detached-review-v1",
                          source="reviewed", ticket=self.ticket, path=self.path,
                          generation=self.generation, claim=self.claim)
        self.receipt = dict(task_id=self.ticket, generation=self.generation, owner=self.owner,
                            claim_id=self.claim, revision=1, artifact_head=self.head, next_owner=None,
                            state="awaiting_review", operation_id=self.operation,
                            handoff_operation_id=self.operation, evidence="tested", released=True)
        self.current = dict(self.receipt, protocol="detached-review-v1", supported=True)
        self.route = dict(ticket=self.ticket, path=self.path, dynamic=True, generation=self.generation,
                          owner=self.owner, claim=self.claim)
        self.active = self.root / "project-routing/active" / (self.ticket + ".json")
        self.directory = self.root / "project-routing/generations" / self.generation
        self.record = self.directory / "detached-submission.json"
        self.write(self.active, self.route)
        self.write(self.directory / "route.json", self.route)
        self.write(self.directory / "reviewer/identity.json", {"public_key": self.signer})
        self.write(self.directory / "reviewer/grant.json",
                   dict(id=f"pool-reviewer-{self.generation}", recipient=self.signer,
                        branch=self.path, actions=["read", "approve"], delegable=False))
        self.write(self.record, dict(scope=self.scope, receipt=self.receipt, slot="slot-1"))
        self.project = SimpleNamespace(ROOT=self.root, task=lambda _: self.route,
                                       plugin_sources=lambda: {"reviewed"})

    def write(self, path, obj):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj))

    def test_discovery_does_not_require_local_binding(self):
        self.assertEqual(list(reviewer.tickets(self.project)), [self.ticket])
        candidate = reviewer.registered(self.project, self.ticket)
        self.assertIsNotNone(candidate)
        self.assertTrue(reviewer.matches(candidate, self.current))

    def test_route_receipt_and_current_drift_are_rejected(self):
        candidate = reviewer.registered(self.project, self.ticket)
        for field, value in (("owner", "f"*64), ("generation", "f"*64),
                             ("artifact_head", "2"*40), ("state", "accepted"),
                             ("protocol", "legacy"), ("revision", 2)):
            with self.subTest(field=field):
                self.assertFalse(reviewer.matches(candidate, dict(self.current, **{field: value})))
        self.write(self.record, dict(scope=self.scope, slot="slot-1",
                                    receipt=dict(self.receipt, owner="f"*64)))
        self.assertIsNone(reviewer.registered(self.project, self.ticket))
        self.write(self.record, dict(scope=self.scope, receipt=self.receipt, slot="slot-1"))
        self.write(self.directory / "route.json", dict(self.route, claim="0"*64))
        self.assertIsNone(reviewer.registered(self.project, self.ticket))
        self.write(self.directory / "route.json", self.route)
        (self.directory / "retired").touch()
        self.assertIsNone(reviewer.registered(self.project, self.ticket))

    def build_checkpoint(self, *, isolation=False):
        self.repo = self.root / "repository"
        self.repo.mkdir()

        def run(args, cwd, timeout=30, env=None):
            env = env or {key: val for key, val in os.environ.items() if not key.startswith("GIT_")}
            env["GIT_CONFIG_NOSYSTEM"] = "1"
            env["GIT_CONFIG_GLOBAL"] = os.devnull
            return subprocess.check_output(args, cwd=cwd, env=env, timeout=timeout, text=True)

        self.run_command = run

        def git(*args):
            return run(["git", *args], cwd=self.repo).strip()

        git("init", "--quiet")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Fixture")
        if isolation:
            history = self.repo / "docs/ontology/history"
            history.mkdir(parents=True)
            (history.parent / "history.ttl").write_text(
                "<urn:fixture:history> <http://www.w3.org/2002/07/owl#imports> "
                "<https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/fixture.ttl> .\n")
            (history / "fixture.ttl").write_text("# initial module\n")
            git("add", "docs/ontology")
        git("commit", "--quiet", "--allow-empty", "-m", "base")
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        (self.repo / "change").write_text("artifact")
        if isolation:
            (history / "fixture.ttl").write_text("<urn:fixture:change> <urn:fixture:affects> <urn:fixture:capability> .\n")
            (self.repo / "qa/tests").mkdir(parents=True)
            (self.repo / "qa/Cargo.toml").write_text(
                '[package]\nname = "isolation-fixture"\nversion = "0.1.0"\nedition = "2021"\n')
            (self.repo / "qa/Cargo.lock").write_text(
                'version = 4\n\n[[package]]\nname = "isolation-fixture"\nversion = "0.1.0"\n')
            (self.repo / "qa/tests/repository_ontology.rs").write_text(
                '#[test] fn no_host_credentials() {\n'
                '  assert!(std::env::var_os("REVIEWER_SENTINEL").is_none());\n'
                '  assert!(std::env::var_os("SSH_AUTH_SOCK").is_none());\n'
                '  assert_eq!(std::env::var("HOME").unwrap(), "/scratch");\n'
                '}\n')
        git("add", ".")
        git("commit", "--quiet", "-m", "fixture")
        self.head = git("rev-parse", "HEAD")
        self.archives = self.root / "archive"
        folder = self.archives
        for segment in ("slot-1", self.ticket, self.generation):
            folder /= segment
            folder.mkdir(mode=0o700, parents=True)
        self.bundle = folder / f"{self.head}.bundle"
        git("bundle", "create", str(self.bundle), "HEAD")
        self.bundle.chmod(0o600)
        digest = sha256(self.bundle.read_bytes()).hexdigest()
        evidence = f"Verified shared Git checkpoint: {self.bundle} (head {self.head}, SHA-256 {digest})."
        self.receipt.update(artifact_head=self.head, evidence=evidence)
        self.current.update(artifact_head=self.head, evidence=evidence)
        self.write(self.record, dict(scope=self.scope, receipt=self.receipt, slot="slot-1"))

    def test_restore_exact_bundle_and_reject_mutation(self):
        self.build_checkpoint()
        candidate = reviewer.registered(self.project, self.ticket)
        with reviewer.checkout(candidate, self.archives, self.repo, self.run_command) as tree:
            self.assertEqual((tree / "change").read_text(), "artifact")
            self.assertEqual(self.run_command(["git", "rev-parse", "HEAD"], cwd=tree).strip(), self.head)
        with self.bundle.open("ab") as file:
            file.write(b"changed")
        with self.assertRaisesRegex(ValueError, "digest differs"):
            with reviewer.checkout(candidate, self.archives, self.repo, self.run_command):
                self.fail("tampered checkpoint must not reach review")

    def test_dispatch_and_reconcile_lost_signed_write_replies(self):
        self.build_checkpoint()
        requests = []
        receipts = {}
        dispatched = []
        home = self.root / "listener"
        home.mkdir()
        lease = "2" * 64

        def signed(_, candidate, args, payload=None):
            self.assertEqual(candidate["signer"], self.signer)
            if args[0] == "read":
                return dict(id=self.ticket, path=self.path, tree="task")
            action = args[2].split("/")[-1]
            if args[1] == "GET":
                return dict(self.current) if action == "detached-review" else dict(receipts[action])
            requests.append(action)
            self.assertEqual(payload["handoff_operation_id"], self.operation)
            if action == "acquire":
                self.current.update(state="reviewing", reviewer=self.signer, review_generation=lease)
            else:
                self.assertEqual(action, "decision")
                self.assertEqual(payload["review_generation"], lease)
                self.assertIn(self.head, payload["evidence"])
                self.current.update(state="accepted", decision=payload["decision"])
            receipts[payload["operation_id"]] = dict(self.current)
            raise RuntimeError("response lost after commit")

        def dispatch(slot, ticket, owner, generation, head, branch, marker,
                     readiness, result, git, *, hosted_tree, detached_operation):
            self.assertEqual((slot, ticket, owner, generation, head, detached_operation),
                             ("slot-1", self.ticket, self.owner, self.generation, self.head, self.operation))
            self.assertEqual(git(["git", "rev-parse", "HEAD"]).strip(), self.head)
            self.assertEqual((hosted_tree / "change").read_text(), "artifact")
            dispatched.append(head)
            reviewer.save_result(result, dict(detached_operation=self.operation, ticket=ticket,
                                 claimant=owner, generation=generation, head=head, ontology_test_exit=0,
                                 ontology_pending=False, verdict={"decision": "approve", "reason": "verified"}))

        impl = SimpleNamespace(HOME=home, REPO=self.repo, run=self.run_command,
                               review_local_candidate=dispatch, event=lambda *args, **kwargs: None)
        with patch.object(reviewer, "signed", signed):
            reviewer.review(impl, self.project, self.ticket, self.archives)
            reviewer.review(impl, self.project, self.ticket, self.archives)
        self.assertEqual(dispatched, [self.head])
        self.assertEqual(requests, ["acquire", "decision"])
        self.assertEqual(self.current["state"], "accepted")

    def render_feedback_decision(self, *, supported, verdict, decisions, ontology_pending=False,
                                 cache=None, lose_response=False, receipt_fields=None,
                                 capability_change=False, trace=None):
        self.build_checkpoint()
        if supported:
            self.current["builder_feedback_supported"] = True
        home = self.root / "listener"
        home.mkdir()
        lease = "2" * 64
        trace = trace if trace is not None else []
        receipts = {}

        def signed(_, candidate, args, payload=None):
            self.assertEqual(candidate["signer"], self.signer)
            if args[0] == "read":
                return dict(id=self.ticket, path=self.path, tree="task")
            action = args[2].split("/")[-1]
            if args[1] == "GET":
                if action != "detached-review":
                    trace.append("read receipt")
                    return dict(receipts[action])
                return dict(self.current)
            trace.append(action)
            self.assertEqual(payload["handoff_operation_id"], self.operation)
            if action == "acquire":
                self.current.update(state="reviewing", reviewer=self.signer, review_generation=lease)
                if capability_change:
                    self.current.pop("builder_feedback_supported", None)
            else:
                self.assertEqual(action, "decision")
                self.assertEqual(payload["review_generation"], lease)
                decisions.append(payload)
                self.current.update(state="requeued" if payload["decision"] == "changes_requested"
                                    else "accepted", decision=payload["decision"])
                if "builder_feedback" in payload:
                    self.current["builder_feedback"] = payload["builder_feedback"]
                    self.current["decision_evidence"] = payload["evidence"]
                receipt = dict(self.current)
                if receipt_fields is not None:
                    receipt_fields(receipt)
                receipts[payload["operation_id"]] = receipt
                if lose_response:
                    raise RuntimeError("response lost after commit")
                return receipt
            return dict(self.current)

        def result_for(verdict):
            return dict(detached_operation=self.operation, ticket=self.ticket, claimant=self.owner,
                        generation=self.generation, head=self.head, ontology_test_exit=0,
                        ontology_pending=ontology_pending, verdict=verdict)

        if cache:
            variant, cached = cache
            self.write(home / f"detached-isolated{variant}-{self.ticket}-{self.operation}.json", result_for(cached))

        def dispatch(slot, ticket, owner, generation, head, branch, marker,
                     readiness, result, git, *, hosted_tree, detached_operation):
            variant = "-feedback-v1" if supported else ""
            self.assertEqual(result.name, f"detached-isolated{variant}-{self.ticket}-{self.operation}.json")
            trace.append("review")
            reviewer.save_result(result, result_for(verdict))

        impl = SimpleNamespace(HOME=home, REPO=self.repo, run=self.run_command,
                               review_local_candidate=dispatch, event=lambda name, **_: trace.append(name))
        with patch.object(reviewer, "signed", signed):
            reviewer.review(impl, self.project, self.ticket, self.archives)

    def test_supported_rejection_sends_explicit_builder_feedback(self):
        decisions = []
        public = "Withdraw the stale citation when the original source becomes unreadable."
        private = "Private internal review deliberation."
        self.render_feedback_decision(supported=True, verdict={"decision": "changes", "reason": private,
                                      "builder_feedback": public}, decisions=decisions)
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0]["decision"], "changes_requested")
        self.assertEqual(decisions[0]["builder_feedback"], public)
        self.assertIn(private, decisions[0]["evidence"])
        self.assertNotIn(private, decisions[0]["builder_feedback"])

    def test_legacy_rejection_does_not_send_new_field(self):
        decisions = []
        self.render_feedback_decision(supported=False,
                                      verdict={"decision": "changes", "reason": "Private evidence",
                                               "builder_feedback": "Update the documented example."},
                                      decisions=decisions)
        self.assertEqual(len(decisions), 1)
        self.assertNotIn("builder_feedback", decisions[0])

    def test_supported_rejection_with_only_private_reason_does_not_requeue(self):
        decisions = []
        with self.assertRaisesRegex(ValueError, "builder feedback"):
            self.render_feedback_decision(supported=True,
                                          verdict={"decision": "changes", "reason": "Private evidence"},
                                          decisions=decisions)
        self.assertEqual(decisions, [])

    def test_supported_provisional_ontology_review_sends_public_instructions(self):
        decisions = []
        self.render_feedback_decision(supported=True, ontology_pending=True,
                                      verdict={"decision": "approve", "reason": "Private evidence"},
                                      decisions=decisions)
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0]["decision"], "changes_requested")
        self.assertIn("ontology", decisions[0]["builder_feedback"].lower())
        self.assertNotIn("Private evidence", decisions[0]["builder_feedback"])

    def test_invalid_feedback_cache_defers_before_acquiring(self):
        invalid = {"decision": "changes", "reason": "private", "builder_feedback": " \t"}
        requests, decisions = [], []
        self.render_feedback_decision(supported=True, verdict=invalid, cache=("-feedback-v1", invalid),
                                      decisions=decisions, trace=requests)
        self.assertEqual(requests, ["detached_review_feedback_invalid"])
        self.assertEqual(decisions, [])

    def test_old_cache_is_refreshed_on_feedback_capable_host(self):
        old = {"decision": "changes", "reason": "private"}
        fresh = {**old, "builder_feedback": "Add the retry regression."}
        requests, decisions = [], []
        self.render_feedback_decision(supported=True, verdict=fresh, cache=("", old),
                                      decisions=decisions, trace=requests)
        self.assertEqual(requests.count("review"), 1)
        self.assertEqual(decisions[0]["builder_feedback"], fresh["builder_feedback"])

    def test_feedback_capable_host_reuses_its_valid_review(self):
        verdict = {"decision": "changes", "reason": "private", "builder_feedback": "Add the retry regression."}
        requests, decisions = [], []
        self.render_feedback_decision(supported=True, verdict=verdict, cache=("-feedback-v1", verdict),
                                      decisions=decisions, trace=requests)
        self.assertNotIn("review", requests)
        self.assertEqual(decisions[0]["builder_feedback"], verdict["builder_feedback"])

    def test_accepted_decision_omits_extraneous_feedback(self):
        decisions = []
        self.render_feedback_decision(supported=True, decisions=decisions,
                                      verdict={"decision": "approve", "reason": "correct",
                                               "builder_feedback": "do not forward"})
        self.assertEqual(decisions[0]["decision"], "accepted")
        self.assertNotIn("builder_feedback", decisions[0])

    def test_lost_decision_response_verifies_exact_builder_feedback(self):
        verdict = {"decision": "changes", "reason": "private", "builder_feedback": "Add the retry regression."}
        requests, decisions = [], []
        self.render_feedback_decision(supported=True, verdict=verdict, decisions=decisions,
                                      lose_response=True, trace=requests)
        self.assertIn("read receipt", requests)
        self.assertIn("detached_review_finished", requests)

    def test_lost_decision_response_refuses_missing_feedback(self):
        verdict = {"decision": "changes", "reason": "private", "builder_feedback": "Add the retry regression."}
        with self.assertRaisesRegex(RuntimeError, "receipt differs from.*builder feedback"):
            self.render_feedback_decision(supported=True, verdict=verdict, decisions=[], lose_response=True,
                                          receipt_fields=lambda receipt: receipt.pop("builder_feedback", None))

    def test_capability_change_defers_the_decision(self):
        verdict = {"decision": "changes", "reason": "private", "builder_feedback": "Add the retry regression."}
        requests, decisions = [], []
        self.render_feedback_decision(supported=True, verdict=verdict, decisions=decisions,
                                      capability_change=True, trace=requests)
        self.assertIn("acquire", requests)
        self.assertNotIn("decision", requests)
        self.assertEqual(decisions, [])

    def test_feedback_uses_utf8_byte_limit_and_requires_text(self):
        at_limit = "é" * 8192
        verdict = {"decision": "changes", "reason": "private", "builder_feedback": at_limit}
        self.assertEqual(reviewer.public_builder_feedback({"verdict": verdict}), at_limit)
        for invalid in (None, 42, " \n", at_limit + "a"):
            with self.subTest(value_type=type(invalid).__name__), self.assertRaisesRegex(ValueError, "builder feedback"):
                reviewer.public_builder_feedback({"verdict": {**verdict, "builder_feedback": invalid}})

    @unittest.skipUnless(os.environ.get("NATIVE_POOL_DETACHED_TEST_URL")
                         or os.environ.get("NATIVE_POOL_REVIEW_QUALIFICATION"),
                         "requires a disposable signed host")
    def test_signed_release_to_review_with_no_binding(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from command_history_upgrade import OPERATOR, send
        from urllib.parse import urlsplit

        origin = os.environ["NATIVE_POOL_DETACHED_TEST_URL"]
        if urlsplit(origin).hostname != "127.0.0.1":
            self.fail("signed fixture requires a loopback origin")
        mode = os.environ.get("NATIVE_POOL_REVIEW_QUALIFICATION", "routing")
        self.assertIn(mode, ("routing", "installed-fixture", "oci"))
        source = os.environ.get("NATIVE_POOL_REVIEW_IMPLEMENTATION")
        image = os.environ.get("NATIVE_POOL_REVIEW_VERIFY_IMAGE")
        workspace = os.environ.get("NATIVE_POOL_REVIEW_VERIFY_WORKSPACE")
        self.assertEqual(bool(source), mode != "routing",
                         "select installed-fixture or oci explicitly for the installed implementation")
        if mode == "oci":
            self.assertRegex(image or "", r"@sha256:[a-f0-9]{64}$")
            self.assertTrue(workspace, "OCI qualification requires the shared workspace")
        else:
            self.assertFalse(image, "select oci when supplying the verification image")
        print(f"Detached signed qualification mode: {mode}", flush=True)
        signer = os.environ["NATIVE_POOL_DETACHED_TEST_SIGNER"]
        changes = os.environ.get("NATIVE_POOL_DETACHED_TEST_REWORK") == "1"
        private_reason = "Private reviewer-only qualification result"
        public_feedback = "Withdraw the stale assertion and run the scoped visibility regression."
        review_verdict = {"decision": "changes" if changes else "approve", "reason": private_reason}
        if changes:
            review_verdict["builder_feedback"] = public_feedback
        self.owner = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        self.signer = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
        self.path = f"/task/{self.ticket}/"
        route = f"/tasks/{self.ticket}/detached-review"

        def request(path, payload=None, **kwargs):
            return send(origin, signer, path, payload, **kwargs)

        request("/bootstrap", {"recipient": OPERATOR}, status=201)
        request("/nodes", {"id": self.ticket, "path": self.path, "title": self.ticket}, status=201)
        request("/grants", dict(id="worker", parent_id="root-task", recipient=self.owner,
                               branch=self.path, actions=["read", "claim"]), status=201)
        lease = request(f"/tasks/{self.ticket}/claim", {"lease_seconds": 900}, key=2)
        self.generation = lease["generation"]
        self.claim = lease["claim_id"]
        self.directory = self.root / "project-routing/generations" / self.generation
        self.record = self.directory / "detached-submission.json"
        self.scope.update(path=self.path, generation=self.generation, claim=self.claim)
        self.receipt.update(generation=self.generation, claim_id=self.claim, owner=self.owner)
        self.build_checkpoint(isolation=bool(source))
        self.receipt = request(route + "/submit", dict(
            token=lease["token"], claim_id=self.claim, generation=self.generation,
            revision=lease["revision"], operation_id=self.operation, artifact_head=self.head,
            evidence=self.receipt["evidence"]), key=2)
        self.assertEqual(request(route + "/receipts/" + self.operation, key=2), self.receipt)
        grant = request("/grants", dict(id=f"pool-reviewer-{self.generation}", parent_id="root-task",
                        recipient=self.signer, branch=self.path, actions=["read", "approve"],
                        delegable=False), status=201)
        self.route.update(path=self.path, generation=self.generation, owner=self.owner, claim=self.claim)
        self.write(self.active, self.route)
        self.write(self.directory / "route.json", self.route)
        self.write(self.directory / "reviewer/identity.json", {"public_key": self.signer})
        self.write(self.directory / "reviewer/grant.json", grant)
        self.write(self.record, dict(scope=self.scope, receipt=self.receipt, slot="slot-1"))
        home = self.root / "listener"
        home.mkdir()
        dispatches = []

        def signed(_, candidate, args, payload=None):
            self.assertEqual(candidate["signer"], self.signer)
            path = f"/nodes/{args[1]}" if args[0] == "read" else args[2]
            return request(path, payload, key=3)

        def dispatch(slot, ticket, owner, generation, head, branch, marker, readiness,
                     result, git, *, hosted_tree, detached_operation):
            self.assertEqual(git(["git", "rev-parse", "HEAD"]).strip(), self.head)
            dispatches.append(head)
            reviewer.save_result(result, dict(detached_operation=detached_operation, ticket=ticket,
                                 claimant=owner, generation=generation, head=head, ontology_test_exit=0,
                                 ontology_pending=False, verdict=review_verdict))

        impl = SimpleNamespace(HOME=home, REPO=self.repo, run=self.run_command,
                               review_local_candidate=dispatch, event=lambda *args, **kwargs: None)
        if source:
            # Execute the installed listener function with only its outer service
            # dependencies replaced. The exact checkpoint and signed API are real.
            parsed = ast.parse(Path(source).read_text())
            function = next(node for node in parsed.body if isinstance(node, ast.FunctionDef)
                            and node.name == "review_local_candidate")
            self.write(self.root / "detached-review-archive.json", {"verification_image": image})
            host_probe = self.root / "cargo"
            probe_output = self.root / "host-environment-probe"
            host_probe.write_text(f'#!/bin/sh\nprintf "%s" "$REVIEWER_SENTINEL" > "{probe_output}"\n')
            host_probe.chmod(0o700)

            def inspect(args, cwd, **kwargs):
                if args[0] == "/fixture/claude":
                    self.assertEqual(args[args.index("--tools") + 1], "")
                    self.assertIn("no_host_credentials", kwargs["input"])
                    dispatches.append(self.head)
                    if changes:
                        self.assertIn("builder_feedback", kwargs["input"])
                    return json.dumps(review_verdict)
                return self.run_command(args, cwd, **kwargs)

            namespace = dict(HOME=home, ENV={**os.environ, "REVIEWER_SENTINEL": "fixture",
                                              "PATH": f"{self.root}:{os.environ['PATH']}"},
                             CLAUDE="/fixture/claude", json=json, subprocess=subprocess,
                             detached_reviewer=reviewer, nullcontext=nullcontext, run=inspect,
                             check_current_readiness=lambda *_: None, event=impl.event,
                             review_findings=lambda _: [])
            exec(compile(ast.Module(body=[function], type_ignores=[]), source, "exec"), namespace)
            impl.review_local_candidate = namespace["review_local_candidate"]

            def fixture_test(tree, configured_image):
                self.assertTrue((tree / "qa/tests/repository_ontology.rs").is_file())
                return subprocess.CompletedProcess([], 0, stdout="", stderr="")

            try:
                with (nullcontext() if mode == "oci" else patch.object(reviewer, "ontology_test", fixture_test)):
                    with patch.object(reviewer, "signed", signed), patch.dict(os.environ, {
                        "REVIEWER_SENTINEL": "fixture", "SSH_AUTH_SOCK": str(self.root / "signer.sock"),
                    }):
                        reviewer.review(impl, self.project, self.ticket, self.archives, workspace)
                        reviewer.review(impl, self.project, self.ticket, self.archives, workspace)
                if mode == "oci":
                    log = (home / f"local-{self.ticket}-{self.head}.ontology.log").read_text()
                    self.assertIn("test no_host_credentials ... ok", log)
            finally:
                self.assertFalse(probe_output.exists(), "artifact tests ran with the listener environment")
        else:
            with patch.object(reviewer, "signed", signed):
                reviewer.review(impl, self.project, self.ticket, self.archives)
                reviewer.review(impl, self.project, self.ticket, self.archives)
        self.assertEqual(dispatches, [self.head])
        final = request(route, key=3)
        self.assertEqual((final["state"], final["reviewer"], final["artifact_head"]),
                         ("requeued" if changes else "accepted", self.signer, self.head))
        decision = sha256(f"{self.operation}:{final['review_generation']}:decision".encode()).hexdigest()
        receipt = request(route + "/receipts/" + decision, key=3)
        self.assertEqual(receipt["decision"], "changes_requested" if changes else "accepted")
        if changes:
            self.assertEqual(receipt["builder_feedback"], public_feedback)
            self.assertIn(private_reason, receipt["decision_evidence"])
            successor = "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
            request("/grants", dict(id="new-worker", parent_id="root-task", recipient=successor,
                                   branch=self.path, actions=["read", "claim"], delegable=False), status=201)
            next_claim = request(f"/tasks/{self.ticket}/claim", {"lease_seconds": 900}, key=4)
            self.assertNotEqual(next_claim["generation"], self.generation)
            feedback = request(f"/tasks/{self.ticket}/intake", key=4)["detached_review_feedback"]
            self.assertEqual(feedback["status"], "recorded")
            self.assertEqual(feedback["artifact_head"], self.head)
            self.assertEqual(feedback["builder_feedback"], public_feedback)
            self.assertEqual(feedback["submission_evidence"], self.receipt["evidence"])
            self.assertNotIn(private_reason, json.dumps(feedback))


if __name__ == "__main__":
    unittest.main()
