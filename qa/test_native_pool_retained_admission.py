"""Exercise exact admission and currentness before any scoped grant."""
import hashlib
import importlib.util
import json
import os
import py_compile
import runpy
import shutil
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool"))
from retained_admission import AdmissionError, active_record, load, publication, verify_signed, verify_source_grant


def isolated_git_env():
    return {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}


class AdmissionTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repository, env=isolated_git_env(), text=True,
        )

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.ticket = "retained-display"
        self.path = "/task/dashboard/display/"
        self.review = self.root / "review"
        self.review.mkdir()
        self.package = self.root / "plugin-1/codex-home/plugins/cache/tixology/agent-turn/0.11.0"
        self.package.mkdir(parents=True)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        self.git("init", "--quiet")
        self.ready = dict(task_id=self.ticket, owner="a" * 64, claim_id="b" * 64,
                          generation="c" * 64, artifact_head="d" * 40, revision=2,
                          turn_id="review-ready:" + "e" * 64)
        self.state = dict(id=self.ticket, path=self.path, status="claimed",
                          claimant=self.ready["owner"], generation=self.ready["generation"])
        self.node = dict(id=self.ticket, path=self.path, tree="task")
        self.marker = dict(self.ready, sequence=1555, kind="turn_update", state="in_progress",
                           review_ready={key: self.ready[key] for key in ("artifact_head", "generation")})
        self.proof = dict(runtime_source="f" * 40, readiness=self.ready, session="00000000-0000-0000-0000-000000000000",
                          trusted_hooks=6, resumed=True, version="0.11.0")
        self.record = dict(ready=self.ready, path=self.path, sequence=1555, pr=146,
                           branch="feat/display", source="f" * 40, coordinator="1" * 64, enrollment_branch=self.path)
        context = {"context": {}, "intake": {}, "resumed": True, "revision": 2,
                   "task": {"id": self.ticket, "path": self.path}}
        self.proof["context_digest"] = hashlib.sha256(json.dumps([{}, {}]).encode()).hexdigest()
        binding = dict(ticket=self.ticket, signer=self.ready["owner"], claim=self.ready["claim_id"],
                       generation=self.ready["generation"], origin="https://tix.dev.epiphytic.org",
                       project="tixology")
        session = dict(host="codex", session=self.proof["session"], digest=self.proof["context_digest"],
                       binding={key: binding[key] for key in ("ticket", "claim", "project")})
        cli = self.root / "recovery-1/tix"
        cli.parent.mkdir()
        cli.write_bytes(b"fixture CLI")
        cli.chmod(0o700)
        self.proof["files"] = {str(cli): hashlib.sha256(cli.read_bytes()).hexdigest()}
        for name, value in (("context.json", context), ("binding.json", binding),
                            ("binding.json.session.json", session), ("context.started", {}),
                            ("agent-launch.py", {}), ("worker_loop.py", {}), ("turn-update.py", {}),
                            ("intake-hook.py", {}), ("hooks.json", {}), ("plugin.json", {})):
            paths = {"agent-launch.py":"scripts/agent-launch.py","worker_loop.py":"scripts/worker_loop.py",
                     "turn-update.py":"scripts/turn-update.py","intake-hook.py":"scripts/intake-hook.py",
                     "hooks.json":"hooks/hooks.json","plugin.json":"plugin.json"}
            path = self.package / paths[name] if name in paths else self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(value))
            self.proof["files"][str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        shutil.copytree(self.package, self.repository / "integrations/agent-turn")
        self.git("add", "integrations/agent-turn")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "Runtime")
        self.record["source"] = self.proof["runtime_source"] = self.git("rev-parse", "HEAD").strip()
        receipt = self.root / "provenance.json"
        receipt.write_text(json.dumps(self.proof))
        receipt.chmod(0o600)
        self.record.update(provenance=str(receipt), provenance_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest())
        enrollment = self.root / "enrollment.json"
        enrollment.write_text(json.dumps({"receipt": dict(
            id="grant-fixture", recipient=self.ready["owner"], tree="task", actions=["read", "claim"],
            delegable=False, revoked_at=None, branch=self.path, expires_at=None, issuer=self.record["coordinator"])}))
        self.record.update(enrollment=str(enrollment),
                           enrollment_sha256=hashlib.sha256(enrollment.read_bytes()).hexdigest())
        self.file = self.root / (self.ticket + ".json")
        self.write()
        self.approvals = []
        self.approval()
        self.hosted = (146, "feat/display", True)
        self.current = dict(self.ready, current=True, disposition=None)

    def write(self):
        self.file.write_text(json.dumps(self.record))
        self.file.chmod(0o600)

    def approval(self, state="approved", owner=None):
        digest = hashlib.sha256(self.file.read_bytes()).hexdigest()
        self.approvals.append(dict(sequence=1556+len(self.approvals), kind="comment", task_id=self.ticket,
                                   owner=owner or self.record["coordinator"],
                                   comment=f"RETAINED REVIEW ADMISSION {digest} {state}"))

    def signed(self, *args):
        if args[0] == "request" and "/claim-enrollment?" in args[2]:
            grant = json.loads(Path(self.record["enrollment"]).read_text())["receipt"]
            return dict(task_id=self.ticket, generation=self.ready["generation"], claim_id=self.ready["claim_id"], grant=grant)
        return {
            "status": self.state,
            "read": self.node,
            "comments": {"updates": [self.marker,*self.approvals]},
            "request": self.current,
        }[args[0]]

    def verify(self):
        record = load(self.root, self.ticket)
        return verify_signed(record, self.signed, lambda *_: self.hosted)

    def test_ancestor_enrollment_requires_latest_bound_turn(self):
        record = load(self.root, self.ticket)
        record["source_grant"]["branch"] = "/task/dashboard/"
        digest = record["approval_sha256"]
        original = dict(kind="turn_update", state=None, task_id=self.ticket,
                        owner=self.ready["owner"], claim_id=self.ready["claim_id"])
        message = f"RETAINED REVIEW ENROLLMENT {digest} {self.ready['generation']} 1555"

        def verify():
            return verify_signed(record, self.signed, lambda *_: self.hosted)

        for changes in ({"kind": "comment"}, {"owner": self.record["coordinator"]},
                        {"claim_id": "9" * 64}, {"task_id": "other"},
                        {"state": "in_progress"}, {"review_ready": self.marker["review_ready"]},
                        {"comment": message.replace(digest, "9" * 64) + " confirmed"},
                        {"comment": message.replace(self.ready["generation"], "9" * 64) + " confirmed"},
                        {"comment": message.replace("1555", "1554") + " confirmed"}):
            with self.subTest(changes=changes):
                row = dict(original, sequence=1557, comment=message + " confirmed")
                row.update(changes)
                self.approvals.append(row)
                with self.assertRaisesRegex(AdmissionError, "original owner"):
                    verify()
                self.approvals.pop()
        confirmation = dict(original, sequence=1557, comment=message + " confirmed")
        self.approvals.append(confirmation)
        self.assertEqual(verify(), self.marker)
        self.approvals.append(dict(original, sequence=1558, comment=message + " withdrawn"))
        self.approvals.append(confirmation)
        with self.assertRaisesRegex(AdmissionError, "original owner"):
            verify()
        self.approvals.append(dict(original, sequence=1559, comment=message + " confirmed"))
        self.assertEqual(verify(), self.marker)
        self.current["current"] = False
        with self.assertRaisesRegex(AdmissionError, "no longer pending"):
            verify()
        self.current["current"] = True
        changed = message.replace(digest, "9" * 64)
        self.approvals.append(dict(original, sequence=1560, comment=changed + " confirmed"))
        with self.assertRaisesRegex(AdmissionError, "original owner"):
            verify()
        self.approvals.pop()
        self.state["generation"] = "0" * 64
        with self.assertRaisesRegex(AdmissionError, "signed claim"):
            verify()

    def test_exact_current_admission(self):
        self.assertEqual(self.verify()["sequence"], 1555)

    def test_withdrawn_signed_approval(self):
        self.approval("withdrawn")
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_approval_by_different_signer(self):
        self.approvals.clear()
        self.approval(owner="9" * 64)
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_no_exact_task_approval(self):
        self.approvals[0]["task_id"] = "other"
        with self.assertRaises(AdmissionError):
            self.verify()
        self.approvals.clear()
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_approval_does_not_follow_changed_request(self):
        self.record["pr"] = 147
        self.hosted = (147, self.record["branch"], True)
        self.write()
        with self.assertRaises(AdmissionError):
            self.verify()

    def rewrite_provenance(self):
        path = Path(self.record["provenance"])
        path.write_text(json.dumps(self.proof))
        self.record["provenance_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.write()
        self.approval()

    def test_self_recorded_hook_hash_cannot_replace_reviewed_git_bytes(self):
        changed = self.package / "scripts" / "agent-launch.py"
        changed.write_bytes(b"different program")
        self.proof["files"][str(changed)] = hashlib.sha256(changed.read_bytes()).hexdigest()
        self.rewrite_provenance()
        with self.assertRaisesRegex(AdmissionError, "reviewed source"):
            load(self.root, self.ticket, repository=self.repository, pool=self.root)

    def verify_package(self):
        return load(self.root, self.ticket, repository=self.repository, pool=self.root)

    def test_cache_must_compile_exact_reviewed_source(self):
        source = self.package / "scripts" / "worker_loop.py"
        valid = Path(py_compile.compile(str(source), doraise=True))
        self.verify_package()
        other = self.root / source.name
        other.write_text("raise RuntimeError('unexpected code')\n")
        forged = Path(py_compile.compile(str(other), dfile=str(source), doraise=True))
        valid.write_bytes(valid.read_bytes()[:16] + forged.read_bytes()[16:])
        with self.assertRaisesRegex(AdmissionError, "bytecode"):
            self.verify_package()

    def test_cache_rejects_unsupported_tag_and_optimization(self):
        source = self.package / "scripts" / "worker_loop.py"
        valid = Path(py_compile.compile(str(source), doraise=True))
        for name in ("worker_loop.cpython-999.pyc", valid.stem + ".opt-9.pyc"):
            with self.subTest(name=name):
                renamed = valid.rename(valid.with_name(name))
                try:
                    with self.assertRaisesRegex(AdmissionError, "bytecode"):
                        self.verify_package()
                finally:
                    renamed.rename(valid)

    def test_cache_verifies_invalidation_mode_and_source_filename(self):
        source = self.package / "scripts" / "worker_loop.py"
        for mode in py_compile.PycInvalidationMode:
            with self.subTest(mode=mode):
                cache = Path(py_compile.compile(str(source), doraise=True, optimize=2, invalidation_mode=mode))
                self.verify_package()
                py_compile.compile(str(source), dfile="other.py", doraise=True, optimize=2, invalidation_mode=mode)
                with self.assertRaisesRegex(AdmissionError, "bytecode"):
                    self.verify_package()
                cache.unlink()

    def test_copied_package_outside_managed_runtime_is_denied(self):
        copied = self.root / "copied-package"
        shutil.copytree(self.package, copied)
        paths = self.proof["files"]
        for name in list(paths):
            path = Path(name)
            if path.is_relative_to(self.package):
                paths[str(copied / path.relative_to(self.package))] = paths.pop(name)
        self.rewrite_provenance()
        with self.assertRaisesRegex(AdmissionError, "outside the managed installation"):
            load(self.root, self.ticket, repository=self.repository, pool=self.root)

    def test_live_grant_must_match_exact_archived_receipt(self):
        record = load(self.root, self.ticket)
        verify_source_grant(record, self.signed)
        observed = self.signed("request", "GET", "/claim-enrollment?")
        observed["grant"]["revoked_at"] = 100
        with self.assertRaises(AdmissionError):
            verify_source_grant(record, lambda *_: observed)

    def test_stale_generation(self):
        self.state["generation"] = "0" * 64
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_cross_ticket(self):
        self.marker["task_id"] = "different"
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_replaced_or_disposed_readiness(self):
        for field, value in (("current", False), ("disposition", {}), ("revision", 3)):
            with self.subTest(field=field):
                prior = self.current[field]
                self.current[field] = value
                with self.assertRaises(AdmissionError):
                    self.verify()
                self.current[field] = prior

    def test_different_pr(self):
        self.approvals = []
        self.approval()
        self.hosted = (147, "feat/display", True)
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_different_runtime_source(self):
        self.record["source"] = "1" * 40
        self.write()
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_changed_runtime_binding(self):
        (self.root / "binding.json").write_text("{}")
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_enrollment_for_a_different_task_scope(self):
        enrollment = Path(self.record["enrollment"])
        data = json.loads(enrollment.read_text())
        data["receipt"]["branch"] = "/task/different/"
        enrollment.write_text(json.dumps(data))
        self.record["enrollment_sha256"] = hashlib.sha256(enrollment.read_bytes()).hexdigest()
        self.write()
        with self.assertRaises(AdmissionError):
            self.verify()

    def test_route_replay_rejects_a_different_request(self):
        directory = self.review / "project-routing" / "retained-admissions"
        directory.mkdir(parents=True, mode=0o700)
        self.file.rename(directory / self.file.name)
        self.file = directory / self.file.name
        route = dict(ticket=self.ticket, path=self.path, owner=self.ready["owner"],
                     claim=self.ready["claim_id"], generation=self.ready["generation"],
                     admission=load(directory, self.ticket)["approval_sha256"])
        (self.review / "repository-proposer").write_text(self.record["coordinator"])
        active_record(self.review, route, repository=self.repository)
        self.record["pr"] += 1
        self.write()
        with self.assertRaises(AdmissionError):
            active_record(self.review, route, repository=self.repository)

    def test_listener_admits_exact_leaf_without_a_slot_record(self):
        listener = Path(os.environ.get("NATIVE_POOL_ROUTER",
                        Path(__file__).resolve().parents[1] / "integrations/native-pool/project-routing-listener.py"))
        spec = importlib.util.spec_from_file_location("retained_test_listener", listener)
        router = importlib.util.module_from_spec(spec)
        project = SimpleNamespace(POOL="/task/native-build-pool/", plugin_sources=lambda: {self.record["source"]},
                                  task=lambda ticket: None)
        with patch.dict(sys.modules, {"project_routing": project}):
            spec.loader.exec_module(router)
        graph = {"@graph": [{"@id": f"urn:tixology:node:tixology:{self.ticket}",
                             "urn:tixology:vocab:path": [self.path]}]}
        router.signed = lambda *args, **kw: graph if args[0] == "export" else self.signed(*args)
        router.resolve_pr = lambda *_: self.hosted
        calls = []

        def provision(binding, scope, owner, issuer, parent, *, authorized, admission):
            if authorized():
                calls.append((binding, scope, owner, issuer, parent, admission["ready"]))

        router.ROOT = self.review
        router.REPO = self.repository
        router.DATA = router.ROOT / "project-routing"
        policy = router.DATA / "retained-admissions"
        policy.mkdir(parents=True, mode=0o700)
        for name in ("active", "generations"):
            (router.DATA / name).mkdir()
        self.file.rename(policy / self.file.name)
        router.provision = provision
        router.pending_releases = lambda: ()
        router.scan(self.record["coordinator"], "parent")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], dict(ticket=self.ticket, path=self.path,
                                          claim=self.ready["claim_id"], generation=self.ready["generation"]))
        self.assertEqual(calls[0][2:], (self.ready["owner"], self.record["coordinator"], "parent", self.ready))
        graph["@graph"].append({"@id": "urn:tixology:node:tixology:child",
                                "urn:tixology:vocab:path": [self.path + "child/"]})
        router.scan(self.record["coordinator"], "parent")
        self.assertEqual(len(calls), 1)
        project.plugin_sources = lambda: set()
        router.scan(self.record["coordinator"], "parent")
        self.assertEqual(len(calls), 1)

    def test_writable_approval(self):
        self.file.chmod(0o666)
        with self.assertRaises(AdmissionError):
            self.verify()


class FixtureIsolationTests(unittest.TestCase):
    def test_admission_fixture_preserves_caller_git_state(self):
        with tempfile.TemporaryDirectory() as directory:
            caller = Path(directory).resolve()
            git_dir = caller / ".git"
            env = isolated_git_env()

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=caller, env=env)

            git("init", "--quiet")
            git("config", "user.name", "Caller")
            git("config", "user.email", "caller@example.invalid")
            git("config", "commit.gpgsign", "false")
            git("config", "core.hooksPath", "/dev/null")
            edited = caller / "edited"
            edited.write_text("Committed\n")
            git("add", "edited")
            git("commit", "--quiet", "-m", "Caller")
            edited.write_text("Staged\n")
            git("add", "edited")
            edited.write_text("Unstaged\n")

            def snapshot():
                return (
                    git("rev-parse", "HEAD"),
                    (git_dir / "HEAD").read_bytes(),
                    (git_dir / "index").read_bytes(),
                    (git_dir / "config").read_bytes(),
                    {path.relative_to(caller): path.read_bytes() for path in caller.iterdir()
                     if path.is_file()},
                )

            before = snapshot()
            fixture = AdmissionTests("test_exact_current_admission")
            self.addCleanup(fixture.doCleanups)
            try:
                with patch.dict(os.environ, env | {
                    "GIT_DIR": str(git_dir),
                    "GIT_WORK_TREE": str(caller),
                    "GIT_INDEX_FILE": str(git_dir / "index"),
                    "GIT_COMMON_DIR": str(git_dir),
                    "GIT_OBJECT_DIRECTORY": str(git_dir / "objects"),
                    "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": "fixture.caller",
                    "GIT_CONFIG_VALUE_0": "inherited",
                }, clear=True):
                    fixture.setUp()
                    self.assertEqual(fixture.git("rev-parse", "--show-toplevel").strip(),
                                     str(fixture.repository))
                    self.assertEqual(fixture.git("log", "-1", "--format=%s").strip(), "Runtime")
                    self.assertTrue(fixture.verify_package())
            finally:
                self.assertEqual(snapshot(), before)


class InstallationTests(unittest.TestCase):
    def register_roles(self, deploy, pool, backup, restore=None):
        # The fixture has no running observer. Test the source transaction
        # with the same update function the installer calls after its preflight.
        update = runpy.run_path(str(deploy / "install-reviewer-registration.py"))["update"]
        update(pool, backup, restore, preflight=lambda: None, pause=lambda: None)

    @unittest.skipUnless(os.environ.get("NATIVE_POOL_ADMISSION_POOL"), "requires the reviewed operator source baseline")
    def test_registration_upgrade_admission_rollback_and_reinstall(self):
        repository = Path(__file__).resolve().parents[1]
        deploy = repository / "deploy/native-pool"
        source = Path(os.environ["NATIVE_POOL_ADMISSION_POOL"]).resolve()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pool = root / "pool"
            files = ("review/implementation.py", "review/operations.py", "review/project-routing-listener.py",
                     "review/restart-role.py", "review/review_artifact.py", "monitor/observe.py")
            for name in files:
                target = pool / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source / name, target)

            def install(name, backup, *args):
                subprocess.run([sys.executable, str(deploy / f"install-{name}.py"), str(pool),
                                str(root / backup), *args], check=True)

            def snapshot():
                return {p.relative_to(pool): p.read_bytes() for p in pool.rglob("*.py")}

            baseline = snapshot()
            self.register_roles(deploy, pool, root / "before-registration")
            registered = snapshot()
            install("retained-admission", "before-admission")
            admitted = snapshot()
            self.assertEqual(admitted[Path("monitor/observe.py")], registered[Path("monitor/observe.py")])
            install("retained-admission", "before-rollback", "--restore", str(root / "before-admission"))
            self.assertEqual(snapshot(), registered)
            install("retained-admission", "before-reinstall")
            self.assertEqual(snapshot(), admitted)
            self.qualify_roles(pool)
            install("retained-admission", "before-final-rollback", "--restore", str(root / "before-admission"))
            self.register_roles(deploy, pool, root / "before-registration-rollback",
                                root / "before-registration")
            self.assertEqual(snapshot(), baseline)


    @unittest.skipUnless(os.environ.get("NATIVE_POOL_ADMISSION_POOL"), "requires the reviewed operator source baseline")
    def test_roster_and_detached_listener_upgrade_and_restore(self):
        repository = Path(__file__).resolve().parents[1]
        deploy = repository / "deploy/native-pool"
        source = Path(os.environ["NATIVE_POOL_ADMISSION_POOL"]).resolve()
        router_source = "integrations/native-pool/project-routing-listener.py"
        for roster, detached in ((True, False), (False, True), (True, True)):
            with self.subTest(roster=roster, detached=detached), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                pool = root / "pool"
                review = pool / "review"
                for name in ("review/implementation", "review/project-routing", "monitor"):
                    (pool / name).mkdir(parents=True)
                for name in ("implementation.py", "operations.py", "project-routing-listener.py",
                             "restart-role.py", "review_artifact.py"):
                    shutil.copy2(source / "review" / name, review / name)
                shutil.copy2(source / "monitor/observe.py", pool / "monitor/observe.py")
                self.register_roles(deploy, pool, root / "before-registration")
                if roster:
                    env = {**isolated_git_env(), "GIT_CEILING_DIRECTORIES": str(root)}
                    subprocess.run(["git", "apply", "--include=review/implementation.py",
                                    "--include=review/project-routing-listener.py",
                                    str(deploy / "builder-roster.patch")], cwd=pool, env=env, check=True)
                if detached:
                    archive, workspace = root / "archive", root / "workspace"
                    archive.mkdir(mode=0o700)
                    workspace.mkdir(mode=0o700)
                    subprocess.run([sys.executable, str(deploy / "install-detached-reviewer.py"), str(pool),
                                    str(root / "before-detached"), "--checkpoint-parent", str(archive),
                                    "--sandbox-workspace", str(workspace), "--verification-image",
                                    "localhost/fixture@sha256:" + "0" * 64], check=True)
                names = ("project-routing-listener.py", "implementation.py")
                before = {name: (review / name).read_bytes() for name in names}
                install = [sys.executable, str(deploy / "install-retained-admission.py"), str(pool)]
                subprocess.run([*install, str(root / "before-admission")], check=True)
                self.assertEqual((review / names[0]).read_bytes(), (repository / router_source).read_bytes())
                implementation = (review / names[1]).read_bytes()
                self.assertIn(b"import retained_admission", implementation)
                if detached:
                    self.assertIn(b"detached_reviewer.ontology_test", implementation)
                if roster:
                    self.assertIn(b"builder_slots", implementation)
                subprocess.run([*install, str(root / "before-restore"), "--restore",
                                str(root / "before-admission")], check=True)
                self.assertEqual({name: (review / name).read_bytes() for name in names}, before)
                self.assertFalse((review / "retained_admission.py").exists())

    def qualify_roles(self, pool):
        review = pool / "review"
        for name in ("implementation", "operations"):
            (review / name).mkdir()
        (review / "operations/identity.json").write_text('{"public_key":"operations"}')
        ready = dict(task_id="task", claim_id="a" * 64, owner="b" * 64, generation="c" * 64,
                     revision=1, artifact_head="d" * 40, turn_id="review-ready:" + "f" * 64)
        record = dict(ready=ready, branch="feat/task", pr=146, sequence=70, approval_sha256="b" * 64)
        enrollment = publication(record)
        head = ready["artifact_head"]
        base = "a" * 40
        tree = "b" * 40
        result = "c" * 40
        pr = dict(number=146, headRefOid=head, baseRefOid=base, headRefName=record["branch"],
                  baseRefName="main", isCrossRepository=False, isDraft=False, state="OPEN")
        live = dict(stale=False, change_on_review=False, wrong_head=False)
        calls = []

        def check(root, project, role, row, resolve_pr, **options):
            self.assertEqual(row["admission"], enrollment["admission"])
            if live["stale"]:
                raise AdmissionError("generation changed")
            calls.append(role)

        def command(args, *other, **options):
            if args[0] == implementation.CLAUDE:
                calls.append("claude")
                live["stale"] = live["change_on_review"]
                return '{"decision":"approve","reason":"fixture exact head"}'
            if args[:2] == ["gh", "pr"]:
                return json.dumps(dict(pr, mergeStateStatus="CLEAN", reviewDecision="",
                                       statusCheckRollup=[{"conclusion": "SUCCESS"}]))
            if args[1] == "rev-parse":
                return "0" * 40 if live["wrong_head"] else head
            if args[1] == "ls-remote":
                return f"{base} refs/heads/main"
            if args[1] == "merge-base":
                return base
            if args[1] == "show" and args[-1].endswith(":docs/ontology/history.ttl"):
                return "<https://github.com/Epiphytic/tixology/pull/146>"
            if args[1:4] == ["show", "-s", "--format=%P"]:
                return f"{base} {head}"
            if args[1:4] == ["show", "-s", "--format=%T"]:
                return tree
            return ""

        disposition = {}
        def dispose(ticket, readiness, decision, evidence, *, merge):
            self.assertEqual((ticket, readiness, decision, merge),
                             ("task", enrollment["native_review"], "accepted", result))
            disposition.update(decision=decision, reviewer="review-fixture", merge_commit=merge)
            calls.append("dispose")
            return disposition

        native = SimpleNamespace(acquire=lambda *_: calls.append("acquire"), required=lambda *_: True,
                                 receipt_suffix=lambda _: "-native", dispose=dispose,
                                 current=lambda *_: {"current": True, "disposition": disposition or None})
        substitutes = {"native_claim_review": native, "project_routing": SimpleNamespace(task=lambda _: {"admission": enrollment["admission"]}),
                       "phased_evidence": SimpleNamespace(), "reviewer_registration": SimpleNamespace()}

        def load_role(name):
            spec = importlib.util.spec_from_file_location(name, review / f"{name}.py")
            role = importlib.util.module_from_spec(spec)
            with patch.dict(sys.modules, substitutes):
                spec.loader.exec_module(role)
            role.event = lambda *args, **fields: None
            role.run = command
            return role

        implementation = load_role("implementation")
        operations = load_role("operations")
        operations.healthy_claim = lambda *_: not live["stale"]
        operations.unresolved_changes = lambda *args, **kwargs: False
        operations.ci_policy = lambda *_: "reported_checks_green"
        operations.handoff = lambda row, *_: row.update(handoff="fixture")

        with (patch.object(implementation.retained_admission, "check_publication", side_effect=check),
              patch.object(implementation.retained_admission, "route_tickets", return_value=["task"]),
              patch.object(implementation.retained_admission, "verify_role", return_value=record),
              patch.object(implementation.subprocess, "run",
                           return_value=SimpleNamespace(returncode=0, stdout="", stderr=""))):
            live["wrong_head"] = True
            implementation.review(pr, None, enrollment)
            self.assertNotIn("acquire", calls)
            live["wrong_head"] = False
            live["change_on_review"] = True
            with self.assertRaisesRegex(AdmissionError, "generation changed"):
                implementation.review(pr, None, enrollment)
            self.assertEqual(list(implementation.HOME.glob("pr-*.json")), [])
            live.update(stale=False, change_on_review=False)
            implementation.review(pr, None, enrollment)
            implementation.review(pr, None, enrollment)
            self.assertEqual(calls.count("claude"), 2)
            self.assertEqual(len(list(implementation.HOME.glob("pr-*.json"))), 1)
            operations.register_retained_publications()
            operations.register_retained_publications()
            receipt, = operations.STATE.glob("pr-*.json")
            merged = dict(pr, state="MERGED", url="https://github.com/Epiphytic/tixology/pull/146",
                          mergeCommit={"oid": result}, statusCheckRollup=[], reviewDecision="")
            live["stale"] = True
            with self.assertRaisesRegex(AdmissionError, "generation changed"):
                operations.reconcile(receipt, merged)
            self.assertNotIn("dispose", calls)
            live["stale"] = False
            operations.reconcile(receipt, merged)
            operations.reconcile(receipt, merged)
            self.assertEqual(calls.count("dispose"), 1)
            self.assertEqual(json.loads(receipt.read_text())["merge_sha"], result)

    @unittest.skipUnless(os.environ.get("NATIVE_POOL_ADMISSION_POOL") and os.environ.get("NATIVE_POOL_OBSERVER_REV"),
                         "requires the operator source baseline and reviewed observer revision")
    def test_both_observer_install_orders_and_reverse_rollback(self):
        repository = Path(__file__).resolve().parents[1]
        deploy = repository / "deploy/native-pool"
        operator = Path(os.environ["NATIVE_POOL_ADMISSION_POOL"]).resolve()
        revision = os.environ["NATIVE_POOL_OBSERVER_REV"]
        observer_files = ("install_observer_sweep.py", "observer-sweep.patch", "observer_sweep.py")
        baseline = ("review/implementation.py", "review/operations.py", "review/project-routing-listener.py",
                    "review/restart-role.py", "review/review_artifact.py", "monitor/observe.py",
                    "monitor/sentry.py", "monitor/health_signals.py", "monitor/slot_capacity.py")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observer = root / "observer"
            observer.mkdir()
            for name in observer_files:
                (observer / name).write_bytes(subprocess.check_output(
                    ["git", "show", f"{revision}:integrations/native-pool/{name}"], cwd=repository,
                    env=isolated_git_env()))
            finals = []
            for observer_first in (True, False):
                with self.subTest(observer_first=observer_first):
                    fixture = root / str(observer_first)
                    pool = fixture / "pool"
                    for name in baseline:
                        target = pool / name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(operator / name, target)

                    def snapshot():
                        return {p.relative_to(pool): (p.stat().st_mode & 0o777, p.read_bytes())
                                for group in ("review", "monitor") for p in (pool / group).glob("*.py")}

                    def install(name, backup, restore=None):
                        args = ["--restore", str(fixture / restore)] if restore else []
                        subprocess.run([sys.executable, str(deploy / f"install-{name}.py"), str(pool),
                                        str(fixture / backup), *args], check=True, capture_output=True)

                    def sweep(operation, *args):
                        result = subprocess.check_output(
                            [sys.executable, str(observer / observer_files[0]), operation,
                             *args, str(pool / "monitor")], text=True)
                        return result.splitlines()[-1]

                    original = snapshot()
                    if observer_first:
                        observer_backup = sweep("install")
                        first = snapshot()
                        self.register_roles(deploy, pool, fixture / "registration")
                    else:
                        self.register_roles(deploy, pool, fixture / "registration")
                        first = snapshot()
                        observer_backup = sweep("install")
                    both = snapshot()
                    install("retained-admission", "admission")
                    finals.append(snapshot())
                    install("retained-admission", "admitted", "admission")
                    self.assertEqual(snapshot(), both)
                    if observer_first:
                        self.register_roles(deploy, pool, fixture / "registered", fixture / "registration")
                        self.assertEqual(snapshot(), first)
                        sweep("rollback", "--backup", observer_backup)
                    else:
                        sweep("rollback", "--backup", observer_backup)
                        self.assertEqual(snapshot(), first)
                        self.register_roles(deploy, pool, fixture / "registered", fixture / "registration")
                    self.assertEqual(snapshot(), original)
            self.assertEqual(finals[0], finals[1])


if __name__ == "__main__":
    unittest.main()
