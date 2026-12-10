"""Check the hourly queue reader, completion gate and installation upgrade."""

from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from hourly_build_supervision import NOW, OWNER, complete_queue, current, deployment, hourly, native, snapshot


SCOPE = dict(zip(("origin", "project"), native.DEV))
READER = dict(**SCOPE, profile="project-reader", public_key=OWNER)
ROUTE = "/tasks/queue-summary"
EMPTY = dict(scope="/task/", total=0, completed=0, remaining=0)


class InvocationTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.state = Path(fixture.name)
        self.cli = self.state / "tix"
        self.cli.write_text(f"#!{sys.executable}\n" + """
import json, os, sys, time
from pathlib import Path

mode = json.loads(Path("reply.json").read_text())
args = sys.argv[1:]
if args[-1] == "pubkey":
    assert args == ["--origin", mode["origin"], "--project", mode["project"], "pubkey"]
    print(mode.get("signer", mode["public_key"]))
elif args[-1] == "/tasks/queue-summary":
    assert args == ["--origin", mode["origin"], "--project", mode["project"],
                    "--debug", "request", "GET", "/tasks/queue-summary"]
    Path("calls").open("a").write("GET /tasks/queue-summary\\n")
    print(mode["body"])
    invocation = {"command": ["request"], "invocation_id": "fixture"}
    for kind, extra in [("invocation_start", {}), ("request", {"request_method": "GET",
                         "http_status": mode["status"]}), ("invocation", {})]:
        print(json.dumps(dict(invocation, kind=kind, **extra)), file=sys.stderr)
    sys.exit(mode["status"] >= 400)
else:
    assert args[:10] == ["--origin", mode["origin"], "--project", mode["project"],
                         "--profile", mode["profile"], "session", "run", "--no-prompt", "--"]
    assert not any(k.startswith(("TIXOLOGY_", "GIT_")) for k in os.environ)
    assert sys.stdin.read() == ""
    if mode.get("delay"):
        time.sleep(mode["delay"])
    os.execv(args[10], args[10:])
""")
        self.cli.chmod(0o700)

    def read(self, body, status=200, reader=READER, **extra):
        (self.state / "reply.json").write_text(json.dumps(dict(READER, body=body, status=status, **extra)))
        return native.queue_readback(self.state, reader, binary=self.cli)

    def test_success_partial_authority_and_old_service_use_the_same_signed_get(self):
        for status, body, state, reason in (
            (200, EMPTY, "complete", None),
            (200, dict(EMPTY, total=513, completed=512, remaining=1), "incomplete", None),
            (403, EMPTY, "unknown", "permission_denied"),
            (401, EMPTY, "unknown", "permission_denied"),
            (404, EMPTY, "unknown", "endpoint_unavailable"),
            (201, EMPTY, "unknown", "request_failed"),
            (200.0, EMPTY, "unknown", "request_failed"),
            (502, EMPTY, "unknown", "request_failed"),
        ):
            with self.subTest(status=status, body=body):
                with patch.dict(os.environ, {"TIXOLOGY_PROFILE": "wrong", "TIXOLOGY_TURN_BINDING": "worker",
                                             "GIT_DIR": "wrong"}):
                    result = self.read(json.dumps(body), status)
                self.assertEqual((result["state"], result.get("reason")), (state, reason))
                if state != "unknown":
                    self.assertEqual({key: result[key] for key in body}, body)
                else:
                    self.assertNotIn("total", result)
        self.assertEqual((self.state / "calls").read_text().splitlines(), [f"GET {ROUTE}"] * 8)

    def test_rejects_wrong_target_signer_malformed_response_and_timeout(self):
        for changes in ({"origin": "https://example.invalid"}, {"project": "other"}, {"profile": "-option"}):
            with self.subTest(changes=changes):
                self.assertEqual(self.read("{}", reader=READER | changes)["reason"], "reader_configuration")
        self.assertEqual(self.read("{}", signer="d" * 64)["reason"], "signer_unverified")
        self.assertFalse((self.state / "calls").exists())

        for body in ("null", "[0,0,0]", "malformed", '{"scope":"/task/","scope":"/task/","total":0,'
                     '"completed":0,"remaining":0}', json.dumps(dict(EMPTY, unexpected=True)),
                     *(json.dumps(EMPTY | changes) for changes in (
                         {"scope": "/task/partial/"}, {"total": True}, {"total": 0.0}, {"total": "0"},
                         {"total": -1}, {"total": 2**64}, {"completed": -1},
                         {"remaining": 1}, {"completed": 1}, {"remaining": False},
                     ))):
            with self.subTest(body=body):
                self.assertEqual(self.read(body)["reason"], "invalid_summary")
        with patch.object(native, "QUEUE_TIMEOUT", 0.1):
            self.assertEqual(self.read("{}", delay=10)["reason"], "timeout")


@unittest.skipUnless(all(name in os.environ for name in ("QUEUE_TEST_CLI", "QUEUE_TEST_OLD", "QUEUE_TEST_CURRENT")),
                     "set QUEUE_TEST_CLI, QUEUE_TEST_OLD and QUEUE_TEST_CURRENT for signed SQLite checks")
class SignedServiceTests(unittest.TestCase):
    def test_signed_cli_read_checks_full_scope_against_old_and_current_services(self):
        from run import native as sqlite_host

        cli = Path(os.environ["QUEUE_TEST_CLI"]).resolve()
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            env = {k: v for k, v in os.environ.items() if not k.startswith(("TIXOLOGY_", "GIT_"))}
            env["XDG_STATE_HOME"] = str(state / "cli-state")

            def fixture_cli(actor, *args, body=None):
                completed = subprocess.run(
                    [cli, *args], cwd=state, env=dict(env, TIXOLOGY_SECRET_KEY=f"{actor:064x}"),
                    input=json.dumps(body) if body is not None else "", capture_output=True, text=True, timeout=8,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                return completed.stdout.strip()

            issuer = fixture_cli(1, "pubkey")
            reader = fixture_cli(2, "pubkey")
            shim = state / "tix"
            shim.write_text(f"#!{sys.executable}\n" + f"""
import os, sys
os.environ["XDG_STATE_HOME"] = {env["XDG_STATE_HOME"]!r}
args = sys.argv[1:]
if args[4:10] == ["--profile", "project-reader", "session", "run", "--no-prompt", "--"]:
    os.execv(args[10], args[10:])
assert args[-1] == "pubkey" or args[-4:] == ["--debug", "request", "GET", "/tasks/queue-summary"]
os.environ["TIXOLOGY_SECRET_KEY"] = {f"{2:064x}"!r}
os.execv({str(cli)!r}, [{str(cli)!r}, *args])
""")
            shim.chmod(0o700)
            for version in ("OLD", "CURRENT"):
                with self.subTest(version=version), tempfile.TemporaryDirectory(dir=state) as db, \
                        sqlite_host(db, executable=Path(os.environ["QUEUE_TEST_" + version]).resolve(),
                                    environment=env) as origin:
                    project = "queue-fixture"
                    target = (origin, project)
                    selection = ("--origin", origin, "--project", project)
                    configuration = dict(origin=origin, project=project, profile="project-reader", public_key=reader)

                    def post(route, body):
                        fixture_cli(1, *selection, "request", "POST", route, "--json", "-", body=body)

                    def grant(name, branch):
                        post("/grants", dict(id=name, parent_id="root-task", recipient=reader, branch=branch,
                                             actions=["read"], delegable=False))

                    def read():
                        return native.queue_readback(state, configuration, binary=shim, expected_target=target)

                    post("/bootstrap", {"recipient": issuer})
                    if version == "OLD":
                        grant("reader", "/task/")
                        self.assertEqual(read()["reason"], "endpoint_unavailable")
                        continue

                    for task in ("first", "second"):
                        path = f"/task/{task}/"
                        post("/nodes", dict(id=task, path=path, title=task))
                        grant(task + "-read", path)
                        self.assertEqual(json.loads(fixture_cli(2, *selection, "status", task))["id"], task)
                    self.assertEqual(read()["reason"], "permission_denied")
                    grant("reader", "/task/")
                    evidence = read()
                    self.assertEqual((evidence["state"], evidence["total"], evidence["completed"],
                                      evidence["remaining"]), ("incomplete", 2, 0, 2))

                    project = "queue-empty-fixture"
                    target = (origin, project)
                    selection = ("--origin", origin, "--project", project)
                    configuration["project"] = project
                    post("/bootstrap", {"recipient": issuer})
                    grant("reader", "/task/")
                    evidence = read()
                    self.assertEqual((evidence["state"], evidence["total"], evidence["completed"],
                                      evidence["remaining"]), ("complete", 0, 0, 0))


class CompletionTests(unittest.TestCase):
    def setUp(self):
        self.idle = current(binding=None, host=None, host_state="idle", command_at=None)
        self.queue = complete_queue(NOW, 0)

    def test_full_completion_requires_fresh_consistent_queue_and_idle_assignments(self):
        self.assertEqual(hourly.assess(snapshot(self.idle, queue=self.queue))["state"], "queue_complete")
        for queue in (
            {"state": "complete", "source": "signed_task_root", "task_count": 0},
            dict(self.queue, observed_at=NOW - 60), dict(self.queue, observed_at=NOW + 1),
            dict(self.queue, origin="https://example.invalid"), dict(self.queue, project="other"),
            dict(self.queue, scope="/task/partial/"), dict(self.queue, total=False),
            dict(self.queue, total=1), dict(self.queue, remaining=1),
        ):
            with self.subTest(queue=queue):
                self.assertEqual(hourly.assess(snapshot(self.idle, queue=queue))["state"], "unresolved")
        for row in (current(), dict(self.idle, host_state="unbound"), dict(self.idle, ready=["next"]),
                    dict(self.idle, scope_verified=False), dict(self.idle, outstanding_roles=[current()["binding"]])):
            with self.subTest(row=row):
                self.assertEqual(hourly.assess(snapshot(row, queue=self.queue))["state"], "unresolved")
        self.assertEqual(hourly.assess(snapshot(self.idle, queue=self.queue,
                                                role_issues=["review"]))["state"], "unresolved")

    def test_early_completion_skips_operator_and_publication_but_preserves_receipt_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            view = snapshot(self.idle, queue=self.queue)
            def forbidden(*_):
                self.fail("early completion started the operator or publisher")
            result = hourly.cycle(state, lambda: view, forbidden, lambda: NOW, publisher=forbidden)
            self.assertEqual(result["state"], "queue_complete")
            self.assertEqual(hourly.read_json(state / "latest-check.json")["queue"], self.queue)

            def operator(result):
                self.assertFalse(result["dispatch_allowed"])
                return 0
            old = current()["binding"]
            hourly.write_json(state / "latest-check.json", {
                "issues": [dict(slot="slot-1", binding=old, reason="claim_unverified", since=NOW - 3600)],
            })
            views = iter([view, dict(view, settled=[{**old, "kind": "completed"}])])
            self.assertEqual(hourly.cycle(state, lambda: next(views), operator, lambda: NOW)["state"],
                             "queue_complete")

    def test_receipt_only_operator_does_not_receive_dispatch_instructions(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "instructions.txt").write_text("dispatch a new ticket now")
            coordinator = deployment.Coordinator(state, None)
            with patch.object(deployment.subprocess, "Popen") as popen:
                child = popen.return_value.__enter__.return_value
                child.returncode = 0
                result = {"attempt": 1, "recovery_run_id": "fixture", "lock_fd": 8,
                          "dispatch_allowed": False}
                self.assertEqual(coordinator(result), 0)
                prompt = child.communicate.call_args.args[0]
                self.assertIn("Reconcile existing claims", prompt)
                self.assertIn(str(state.resolve() / "observed.json"), prompt)
                self.assertIn(str(state.resolve() / "latest-check.json"), prompt)
                self.assertNotIn("dispatch a new ticket now", prompt)

    def test_invalid_durable_completion_does_not_defer_cron(self):
        result = dict(state="queue_complete", sampled_at=NOW,
                      verification_version=hourly.VERIFICATION_VERSION)
        self.assertTrue(hourly.kick_due(dict(result, queue=dict(self.queue, remaining=1)), NOW))
        self.assertTrue(hourly.kick_due(dict(result, queue=dict(self.queue, observed_at=NOW - 60)), NOW))
        self.assertFalse(hourly.kick_due(dict(result, queue=self.queue), NOW))

    def test_stale_or_future_snapshot_cannot_skip_dispatch_checks(self):
        for sampled_at in (NOW - 60, NOW + 60):
            with self.subTest(sampled_at=sampled_at), tempfile.TemporaryDirectory() as directory:
                view = snapshot(self.idle, now=sampled_at, queue=complete_queue(sampled_at, 0))

                def operator(result):
                    self.assertTrue(result["dispatch_allowed"])
                    return 0

                result = hourly.cycle(Path(directory), lambda: view, operator, lambda: NOW)
                self.assertEqual(result["state"], "unresolved")

    def test_pool_uses_dedicated_reader_without_worker_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = object.__new__(native.Pool)
            pool.state = pool.root = Path(directory)
            pool.config = {"builder_capacity": 1, "queue_root": "legacy", "queue_reader": READER}
            pool.hosts = lambda: {}
            pool.config["approval_roles"] = []
            pool.observe_slot = lambda *_: (self.idle, [])
            with patch.object(native, "queue_readback", return_value=self.queue) as read:
                self.assertEqual(pool.observe()["queue"], self.queue)
            read.assert_called_once_with(pool.state, READER)

    def test_verified_role_pages_replace_the_old_failure_and_keep_builder_shortfall(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = object.__new__(native.Pool)
            pool.state = pool.root = Path(directory)
            pages = {"implementation": (0, False, 0), "operations": (20, True, 7),
                     "ontology": (0, False, 0), "tix": (20, True, 1)}
            pool.config = {"builder_capacity": 5, "approval_roles": list(pages)}
            pool.hosts = lambda: {}
            pool.observe_slot = lambda number, *_: (dict(self.idle, slot=f"slot-{number}"), [])
            pool.observe_held_alias = lambda row, *_: row
            role_key = "e" * 64
            for role in pages:
                path = pool.root / "review" / role
                path.mkdir(parents=True)
                hourly.write_json(path / "identity.json", dict(profile=role, public_key=role_key))

            def read(identity, *args):
                approvals, more, detached = pages[identity["profile"]]
                if args == ("approvals", "list"):
                    return dict(proposals=[{"id": "private-row"}] * approvals,
                                next="private-cursor" if more else None)
                self.assertEqual(args, ("request", "GET", "/tasks/detached-review/queue"))
                return dict(reviews=[{"task_id": "private-row"}] * detached, next=None)

            old = {"slot": "operations", "reason": "role_unverified", "since": NOW - 3600}
            durable = pool.state / "latest-check.json"
            hourly.write_json(durable, {"state": "unresolved", "issues": [old], "sampled_at": NOW - 5,
                                        "verification_version": hourly.VERIFICATION_VERSION,
                                        "attempt": 3, "retry_after": NOW + 60})
            pool.guardian = type("Guardian", (), {"signed_command": staticmethod(read)})()
            with patch.object(pool, "check_signer"), patch.object(native.time, "time", return_value=NOW), \
                    patch.object(native, "queue_readback", return_value={"state": "incomplete"}):
                def forbidden(*_):
                    self.fail("the role classification reset the existing retry deadline")

                result = hourly.cycle(pool.state, pool.observe, forbidden, lambda: NOW)

            self.assertEqual(
                [issue for issue in result["issues"] if issue["slot"] in pages],
                [dict(slot="operations", reason="role_queue_pending", since=NOW),
                 dict(slot="tix", reason="role_queue_pending", since=NOW)],
            )
            self.assertEqual((result["state"], result["productivity"], result["shortfall"],
                              result["eligible_count"], result["attempt"], result["retry_after"]),
                             ("unresolved", 0, 5, 0, 3, NOW + 60))
            expected = [
                dict(role=role, queue=queue, visible_count=count, has_more=more)
                for role, approvals, next_approvals, reviews in (
                    ("implementation", 0, False, 0), ("operations", 20, True, 7),
                    ("ontology", 0, False, 0), ("tix", 20, True, 1),
                )
                for queue, count, more in (("approvals", approvals, next_approvals),
                                           ("detached_review", reviews, False))
            ]
            observation = hourly.read_json(pool.state / "observed.json")
            self.assertEqual(observation["role_issues"], [])
            self.assertEqual(observation["role_queues"], expected)
            self.assertEqual(hourly.read_json(durable)["role_queues"], expected)
            for path in (durable, pool.state / "observed.json"):
                for private in ("private-row", "private-cursor", role_key):
                    self.assertNotIn(private, path.read_text())

    def test_failed_role_read_discards_partial_and_prior_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = object.__new__(native.Pool)
            pool.state = pool.root = Path(directory)
            pool.config = {"builder_capacity": 1, "approval_roles": ["operations"]}
            pool.hosts = lambda: {}
            pool.observe_slot = lambda *_: (self.idle, [])
            identity_path = pool.root / "review" / "operations" / "identity.json"
            identity_path.parent.mkdir(parents=True)
            hourly.write_json(identity_path, dict(profile="operations", public_key=OWNER))
            proof = [dict(role="operations", queue="approvals", visible_count=1, has_more=False),
                     dict(role="operations", queue="detached_review", visible_count=0, has_more=False)]
            prior = snapshot(self.idle, queue=self.queue, role_queues=proof)
            pool.guardian = type("Guardian", (), {})()
            for failure, signer_error, bad_reply in (
                ("signer", ValueError("private signer"), None),
                ("detached read", None, OSError("private failure")),
                ("malformed cursor", None, {"reviews": [], "next": []}),
                ("oversized page", None, {"reviews": [{}] * 51, "next": None}),
                ("missing cursor", None, {"reviews": []}),
            ):
                with self.subTest(failure=failure), patch.object(pool, "check_signer", side_effect=signer_error), \
                        patch.object(native.time, "time", return_value=NOW), \
                        patch.object(native, "queue_readback", return_value=self.queue), \
                        patch.object(pool.guardian, "signed_command", create=True, side_effect=[
                            {"proposals": [{"id": "private-row"}], "next": None}, bad_reply,
                        ]):
                    first = hourly.reconcile([], prior, hourly.assess(prior))
                    view = pool.observe()
                    result = hourly.reconcile(first["issues"], view, hourly.assess(view))
                    self.assertEqual(result["issues"],
                                     [dict(slot="operations", reason="role_unverified", since=NOW)])
                    self.assertEqual(result.get("role_queues"), [])
                    self.assertEqual(result["state"], "unresolved")

    def test_pending_roles_block_completion_until_a_fresh_empty_read(self):
        queue = dict(role="operations", queue="approvals", visible_count=0, has_more=True)
        detached = dict(role="operations", queue="detached_review", visible_count=0, has_more=False)
        view = snapshot(self.idle, queue=self.queue, role_queues=[queue, detached])
        pending = hourly.reconcile([], view, hourly.assess(view))
        self.assertEqual(pending["issues"], [dict(slot="operations", reason="role_queue_pending", since=NOW)])
        self.assertEqual(pending["state"], "unresolved")
        legacy = snapshot(self.idle, queue=self.queue)
        self.assertEqual(hourly.reconcile(pending["issues"], legacy, hourly.assess(legacy))["state"],
                         "unresolved")
        empty = dict(view, role_queues=[dict(queue, has_more=False), detached])
        final = hourly.reconcile(pending["issues"], empty, hourly.assess(empty))
        self.assertEqual((final["issues"], final["state"]), ([], "queue_complete"))

    def test_report_renders_current_role_counts_and_drops_them_on_post_observation_failure(self):
        queues = [dict(role="tix", queue="approvals", visible_count=20, has_more=True),
                  dict(role="tix", queue="detached_review", visible_count=1, has_more=False)]
        view = snapshot(self.idle, queue=self.queue, role_queues=queues)
        for post_failed in (False, True):
            with self.subTest(post_failed=post_failed), tempfile.TemporaryDirectory() as directory:
                state = Path(directory)
                views = iter([view, OSError("private failure") if post_failed else view])
                coordinator = deployment.Coordinator(state, None)

                def observe():
                    sample = next(views)
                    if isinstance(sample, OSError):
                        raise sample
                    return sample

                def operator(result):
                    self.assertFalse(result["dispatch_allowed"])
                    return 0

                with patch.object(deployment, "trace_summary"):
                    result = hourly.cycle(state, observe, operator, lambda: NOW, finish=coordinator.finish)
                self.assertEqual(result["state"], "unresolved")
                report = (state / "latest.md").read_text()
                if post_failed:
                    self.assertEqual(result.get("role_queues"), [])
                    self.assertNotIn("Role queue evidence", report)
                    self.assertNotIn("private failure", report)
                else:
                    self.assertEqual(result.get("role_queues"), queues)
                    self.assertIn("tix approvals: 20 visible, continuation available.", report)
                    self.assertIn("tix detached_review: 1 visible, no continuation.", report)

    def test_process_scan_failure_preserves_queue_evidence_for_reconciliation(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = object.__new__(native.Pool)
            pool.state = pool.root = Path(directory)
            pool.config = {"builder_capacity": 1, "queue_reader": READER}
            with patch.object(pool, "hosts", side_effect=OSError("process scan failed")), \
                    patch.object(native.time, "time", return_value=NOW), \
                    patch.object(native, "queue_readback", return_value=self.queue) as read:
                view = pool.observe()
            read.assert_called_once_with(pool.state, READER)
            self.assertEqual(view["queue"], self.queue)
            self.assertEqual(view["role_issues"], ["pool_process_scan"])

            def operator(result):
                self.assertFalse(result["dispatch_allowed"])
                return 0

            self.assertEqual(hourly.cycle(pool.state, lambda: view, operator, lambda: NOW)["state"],
                             "unresolved")

    def test_upgrade_preserves_config_and_invalidates_legacy_completion(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            config = target / "supervision-config.json"
            config.write_text('{"queue_root":"retired","builder_capacity":3}\n')
            scheduler = target / "launchd-job.plist"
            scheduler.write_text("fixture scheduler\n")
            old_result = dict(state="queue_complete", sampled_at=NOW, verification_version=2,
                              queue={"state": "complete", "source": "signed_task_root", "task_count": 5})
            hourly.write_json(target / "latest-check.json", old_result)
            installer = Path(native.__file__).with_name("install.py")
            installed = subprocess.run([sys.executable, "-B", installer, target], check=True,
                                       capture_output=True, text=True)
            backup = Path(installed.stdout.strip())
            self.assertEqual(hourly.read_json(backup / "latest-check.json"), old_result)
            self.assertEqual(hourly.read_json(target / "latest-check.json"), old_result)
            self.assertEqual(hourly.read_json(config), {"queue_root": "retired", "builder_capacity": 3})
            self.assertEqual(scheduler.read_text(), "fixture scheduler\n")
            command = "import supervision,sys; assert supervision.kick_due(supervision.read_json(" \
                      "__import__('pathlib').Path('latest-check.json')), int(sys.argv[1]))"
            subprocess.run([sys.executable, "-B", "-c", command, str(NOW)], cwd=target, check=True)


class InstallerTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.config = self.state / "supervision-config.json"
        self.legacy = (b'{ "queue_root":"/task/old/", "builder_capacity":7,\n'
                       b'  "approval_roles":["operations"], "other":{"enabled":true} }\n\n')
        self.installer = Path(native.__file__).with_name("install.py")
        self.reader_args = self.options()

    def options(self, **changes):
        reader = READER | changes
        return ["--queue-reader", *(reader[name] for name in
                                    ("origin", "project", "profile", "public_key"))]

    def run_installer(self, *args, prefix=(), target=None):
        return subprocess.run([sys.executable, "-B", *prefix, self.installer, target or self.state, *args],
                              capture_output=True, text=True, timeout=10)

    def install(self, *args):
        result = self.run_installer(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return Path(result.stdout.strip())

    def test_fresh_opt_in_configures_reader_and_restore_removes_new_config(self):
        self.install()
        self.assertFalse(self.config.exists())
        backup = self.install(*self.reader_args)
        self.assertEqual(json.loads(self.config.read_bytes()), {"queue_reader": READER})
        self.install("--restore", backup)
        self.assertFalse(self.config.exists())

    def test_upgrade_preserves_other_settings_and_restore_recovers_exact_bytes(self):
        self.config.write_bytes(self.legacy)
        backup = self.install(*self.reader_args)
        self.assertEqual(json.loads(self.config.read_bytes()), json.loads(self.legacy) | {"queue_reader": READER})
        self.install("--restore", backup)
        self.assertEqual(self.config.read_bytes(), self.legacy)

    def test_opt_in_replaces_only_the_previous_reader(self):
        original = json.loads(self.legacy) | {"queue_reader": READER | {"profile": "old-reader"}}
        self.config.write_text(json.dumps(original))
        self.install(*self.reader_args)
        self.assertEqual(json.loads(self.config.read_bytes()), original | {"queue_reader": READER})

    def test_routine_install_and_restore_preserve_config_bytes(self):
        prior = self.legacy
        self.config.write_bytes(prior)
        backup = self.install()
        self.assertEqual(self.config.read_bytes(), prior)
        self.config.write_bytes(prior + b"\n")
        self.install("--restore", backup)
        self.assertEqual(self.config.read_bytes(), prior + b"\n")

    def test_repeat_opt_in_preserves_config_bytes_and_inode(self):
        self.install(*self.reader_args)
        prior = self.config.read_bytes()
        inode = self.config.stat().st_ino
        self.install(*self.reader_args)
        self.assertEqual(self.config.read_bytes(), prior)
        self.assertEqual(self.config.stat().st_ino, inode)

    def test_invalid_reader_leaves_config_intact(self):
        self.config.write_bytes(self.legacy)
        for changes, error in (
            ({"origin": READER["origin"] + "/"}, "origin"),
            ({"origin": "https://tix.epiphytic.org"}, "origin"),
            ({"project": "Tixology"}, "project"),
            ({"profile": ""}, "profile"),
            ({"profile": "reader/other"}, "profile"),
            ({"profile": "x" * 129}, "profile"),
            ({"public_key": "b" * 63}, "public key"),
            ({"public_key": "B" * 64}, "public key"),
            ({"public_key": "g" * 64}, "public key"),
        ):
            with self.subTest(changes=changes):
                result = self.run_installer(*self.options(**changes))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"queue reader {error}", result.stderr)
                self.assertEqual(self.config.read_bytes(), self.legacy)
                self.assertFalse((self.state / "check.sh").exists())
        misplaced_option = self.run_installer(*self.options(profile="-option"))
        self.assertNotEqual(misplaced_option.returncode, 0)
        self.assertRegex(misplaced_option.stderr, r"error: (argument --queue-reader|queue reader profile)")
        self.assertEqual(self.config.read_bytes(), self.legacy)

    def test_invalid_existing_config_leaves_bytes_intact(self):
        for prior in (b"{", b"null", b"[]", b'{"builder_capacity":3,"builder_capacity":7}'):
            with self.subTest(prior=prior):
                self.config.write_bytes(prior)
                result = self.run_installer(*self.reader_args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid supervision configuration", result.stderr)
                self.assertEqual(self.config.read_bytes(), prior)
                self.assertFalse((self.state / "check.sh").exists())

    def test_config_commit_failure_keeps_previous_config_and_managed_files(self):
        self.config.write_bytes(self.legacy)
        check = self.state / "check.sh"
        check.write_bytes(b"previous check\n")
        # Run the real entry point and inject an error at the final filesystem operation.
        run_with_failed_replace = """
import os, runpy, sys
from pathlib import Path
sys.argv.pop(0)
installer = sys.argv[0]
sys.path.insert(0, str(Path(installer).parent))
replace = os.replace
config = Path(sys.argv[1]).resolve() / "supervision-config.json"
def fail_config_replace(source, target, *args, **kwargs):
    if Path(target) == config:
        raise OSError("fixture failed config commit")
    return replace(source, target, *args, **kwargs)
os.replace = fail_config_replace
runpy.run_path(installer, run_name="__main__")
"""
        result = self.run_installer(*self.reader_args, prefix=("-c", run_with_failed_replace))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("fixture failed config commit", result.stderr)
        self.assertEqual(self.config.read_bytes(), self.legacy)
        self.assertEqual(check.read_bytes(), b"previous check\n")
        self.assertFalse((self.state / "native_pool.py").exists())

    def test_opt_in_rejects_config_and_state_directory_symlinks(self):
        destination = self.root / "external-config.json"
        for dangling in (False, True):
            with self.subTest(dangling=dangling):
                if not dangling:
                    destination.write_bytes(self.legacy)
                self.config.symlink_to(destination)
                try:
                    result = self.run_installer(*self.reader_args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("symbolic link", result.stderr)
                    self.assertTrue(self.config.is_symlink())
                    if dangling:
                        self.assertFalse(destination.exists())
                    else:
                        self.assertEqual(destination.read_bytes(), self.legacy)
                finally:
                    if not dangling:
                        destination.unlink()
                    self.config.unlink()
        alias = self.root / "alias"
        alias.symlink_to(self.state)
        result = self.run_installer(*self.reader_args, target=alias)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symbolic link", result.stderr)
        self.assertFalse(self.config.exists())

    def test_restore_rejects_symlink_at_config_destination(self):
        backup = self.install(*self.reader_args)
        destination = self.root / "external-config.json"
        destination.write_bytes(self.legacy)
        self.config.unlink()
        self.config.symlink_to(destination)
        result = self.run_installer("--restore", backup)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symbolic link", result.stderr)
        self.assertTrue(self.config.is_symlink())
        self.assertEqual(destination.read_bytes(), self.legacy)

    def test_restore_rejects_symlink_or_modified_backup_config(self):
        self.config.write_bytes(self.legacy)
        backup = self.install(*self.reader_args)
        installed = self.config.read_bytes()
        backup_config = backup / self.config.name
        destination = self.root / "external-config.json"
        destination.write_bytes(self.legacy)
        backup_config.unlink()
        backup_config.symlink_to(destination)
        result = self.run_installer("--restore", backup)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symbolic link", result.stderr)
        self.assertEqual(self.config.read_bytes(), installed)
        backup_config.unlink()
        backup_config.write_bytes(self.legacy + b"\n")
        result = self.run_installer("--restore", backup)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("configuration hash differs", result.stderr)
        self.assertEqual(self.config.read_bytes(), installed)


if __name__ == "__main__":
    unittest.main()
