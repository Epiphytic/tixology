"""Disposable signed evidence for the read-only Slot 2 qualification operator."""

from hashlib import sha256
import json
from pathlib import Path
from secrets import token_hex
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
OPERATOR = ROOT / "integrations/native-pool/slot2_qualification.py"
SSH = "/usr/bin/ssh-keygen"
NS = "tixology-slot2-dry-v1"
SIGNER = "a" * 64
TICKET = {"id": "fixture-custody", "path": "/task/fixture/custody/", "status": "ready"}
SCOPE = {"origin": "https://tix.dev.epiphytic.org", "project": "tixology", "signer": SIGNER}


class Slot2Qualification(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT))).resolve()
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.trust = self.root / "allowed_signers"
        for role in ("operations", "coordinator", "scope-reader"):
            subprocess.run([SSH, "-q", "-t", "ed25519", "-N", "", "-f", str(self.root / role)],
                           env={}, check=True, capture_output=True)
        self.trust.write_text("".join(
            f"{role} {(self.root / (role + '.pub')).read_text()}"
            for role in ("operations", "coordinator", "scope-reader")
        ))
        self.now = int(time.time())
        self.sample = token_hex(16)
        self.marker = dict(slot="slot-2", signer=SIGNER,
                           work=str(self.root / "historical/work"),
                           loop=str(self.root / "historical/loop"))
        self.marker_bytes = json.dumps(self.marker).encode()
        (self.bundle / "coordinator-reservation.json").write_bytes(self.marker_bytes)
        self.destination = self.root / "isolated"
        self.destination.mkdir()
        for name in ("work", "xdg"):
            (self.destination / name).mkdir()
        self.retained = self.root / "historical"
        self.retained.mkdir()
        (self.retained / "started.lock").touch()
        (self.retained / "outbox").write_bytes(b"undelivered fixture row")
        self.ops = dict(
            reservation_sha256=sha256(self.marker_bytes).hexdigest(),
            guardian_revision="b" * 64,
            canonical_work=str(self.root / "slot-2/work"),
            retained_xdg=str(self.retained / "xdg"),
            dashboard_generation="69109bc0" + "c" * 56,
            active_generation="21c98edc" + "d" * 56,
            historical_start_consumed=True,
            historical_tree_quiesced=True,
            historical_processes=[dict(pid=65870, birth="old-process", state="stopped")],
            idle_checkpoint=dict(settled_wait=True, sha256="e" * 64),
            destination=dict(work=str(self.destination / "work"), xdg=str(self.destination / "xdg"),
                             signer=SIGNER, outside_dispatch=True, loop_empty=True,
                             activity_empty=True),
        )
        self.ready = dict(scope=SCOPE, destination=self.ops["destination"], scope_verified=True,
                          ready=[TICKET])

    def write(self, name, role, body, *, issued=None, sample=None):
        path = self.bundle / (name + ".json")
        signature = path.with_suffix(".json.sig")
        if signature.exists():
            signature.unlink()
        issued = self.now if issued is None else issued
        envelope = dict(kind=name, sample=sample or self.sample, issued_at=issued,
                        expires_at=issued + 60, body=body)
        data = json.dumps(envelope).encode()
        path.write_bytes(data)
        subprocess.run([SSH, "-Y", "sign", "-n", NS, "-f", str(self.root / role), str(path)],
                       env={}, check=True, capture_output=True)
        return sha256(data).hexdigest()

    def evidence(self, *, authorize=True, auth_role="coordinator", auth_offset=0, **overrides):
        operations = self.write("operations", "operations", self.ops)
        ready = self.write("ready", "scope-reader", self.ready)
        self.binding = dict(scope=SCOPE, ticket=TICKET, operations_sha256=operations,
                            ready_sha256=ready)
        if authorize:
            self.authorization = self.write("authorization", auth_role,
                                            {**self.binding, **overrides},
                                            issued=self.now + auth_offset)

    def run_dry(self, *args, status):
        result = subprocess.run(
            [sys.executable, "-B", str(OPERATOR), str(self.bundle), str(self.trust),
             self.sample, TICKET["id"], *args],
            cwd=ROOT, env={}, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"mode": "dry", "status": status})

    def test_existing_fence_and_empty_exact_scope_leave_slot_fenced(self):
        self.ready.update(ready=[], scope_verified=False)
        self.evidence(authorize=False)
        self.run_dry(status="no_eligible_ticket")
        self.assertEqual((self.bundle / "coordinator-reservation.json").read_bytes(), self.marker_bytes)
        self.assertEqual(sorted(p.name for p in self.destination.iterdir()), ["work", "xdg"])

    def test_historical_generations_are_independent(self):
        self.evidence()
        self.run_dry(status="fixture_qualified")

    def test_operations_must_attest_quiescence_checkpoint_and_fresh_destination(self):
        changes = (
            ("historical_tree_quiesced", False),
            ("historical_processes", [dict(pid=65870, birth="old-process", state="unknown")]),
            ("idle_checkpoint", dict(settled_wait=False, sha256="e" * 64)),
            ("destination", {**self.ops["destination"], "xdg": self.ops["retained_xdg"]}),
            ("destination", {**self.ops["destination"], "work": self.ops["canonical_work"]}),
            ("destination", {**self.ops["destination"], "signer": "f" * 64}),
            ("destination", {**self.ops["destination"], "loop_empty": False}),
            ("destination", {**self.ops["destination"], "activity_empty": False}),
            ("destination", {**self.ops["destination"], "outside_dispatch": False}),
        )
        for key, value in changes:
            with self.subTest(key=key, value=value):
                original = self.ops[key]
                self.ops[key] = value
                self.evidence()
                self.run_dry(status="custody_unverified")
                self.ops[key] = original

    def test_ready_must_match_exact_ticket_scope_and_destination(self):
        for changes in (
            {"ready": [{**TICKET, "id": "unrelated-fixture"}]},
            {"ready": [{**TICKET, "status": "open"}]},
            {"ready": [TICKET, TICKET]},
            {"scope_verified": False},
            {"scope": {**SCOPE, "signer": "f" * 64}},
            {"destination": {**self.ops["destination"], "xdg": str(self.root / "extra")}},
        ):
            with self.subTest(changes=changes):
                original = self.ready.copy()
                self.ready.update(changes)
                self.evidence()
                self.run_dry(status="scope_unverified")
                self.ready = original

    def test_authorization_must_be_current_signed_and_bound_to_both_samples(self):
        self.evidence(authorize=False)
        self.run_dry(status="authorization_unverified")
        self.evidence(auth_role="operations")
        self.run_dry(status="authorization_unverified")
        self.evidence(auth_offset=-120)
        self.run_dry(status="authorization_unverified")
        self.evidence(ticket={**TICKET, "path": "/task/fixture/other/"})
        self.run_dry(status="authorization_unverified")
        self.evidence(operations_sha256="0" * 64)
        self.run_dry(status="authorization_unverified")
        self.evidence(ready_sha256="0" * 64)
        self.run_dry(status="authorization_unverified")

    def test_local_marker_or_unsigned_evidence_cannot_qualify(self):
        self.evidence()
        marker = self.bundle / "coordinator-reservation.json"
        marker.write_bytes(self.marker_bytes + b" ")
        self.run_dry(status="custody_unverified")
        marker.write_bytes(self.marker_bytes)
        (self.bundle / "ready.json.sig").unlink()
        self.run_dry(status="scope_unverified")

    def test_lost_response_and_duplicate_in_disposable_one_use_fixture(self):
        def git(cwd, *args):
            return subprocess.run(
                ["/usr/bin/git", *args], cwd=cwd,
                env={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                     "HOME": str(self.root)},
                check=True, capture_output=True, text=True,
            ).stdout.strip()

        git(self.retained, "init", "-q", "work")
        old_work = self.retained / "work"
        git(old_work, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "Fixture")
        fresh_work = self.destination / "work"
        git(old_work, "worktree", "add", "-q", "--detach", str(fresh_work), "HEAD")
        self.assertNotEqual(git(old_work, "rev-parse", "--absolute-git-dir"),
                            git(fresh_work, "rev-parse", "--absolute-git-dir"))
        self.evidence()
        self.run_dry(status="fixture_qualified")
        started = self.destination / "started.lock"

        def fixture_start(*, lose_response):
            # The disposable launcher owns the one-use barrier and signed readback.
            started.mkdir()
            result = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-c",
                 "from pathlib import Path\nfrom os import environ\n"
                 "Path(environ['XDG_STATE_HOME'], 'fixture-worktree').write_text(str(Path.cwd()))"],
                cwd=fresh_work, env={"XDG_STATE_HOME": str(self.destination / "xdg")},
                check=True, capture_output=True, timeout=5,
            )
            self.assertEqual(result.stdout, b"")
            self.write("receipt", "scope-reader", dict(
                authorization_sha256=self.authorization, state="fixture_started",
                scope=SCOPE, ticket=TICKET, destination=self.ops["destination"],
            ))
            if lose_response:
                raise TimeoutError("fixture response lost after receipt")

        with self.assertRaises(TimeoutError):
            fixture_start(lose_response=True)
        self.run_dry("--reconcile", status="fixture_start_reconciled")
        self.run_dry(status="duplicate_refused")
        with self.assertRaises(FileExistsError):
            fixture_start(lose_response=False)
        self.assertEqual((self.retained / "outbox").read_bytes(), b"undelivered fixture row")
        self.assertTrue((self.retained / "started.lock").is_file())
        self.assertEqual((self.bundle / "coordinator-reservation.json").read_bytes(), self.marker_bytes)
        self.assertEqual((self.destination / "xdg/fixture-worktree").read_text(), str(fresh_work))

    def test_missing_or_mismatched_receipt_is_uncertain(self):
        self.evidence()
        self.run_dry("--reconcile", status="response_unknown")
        self.write("receipt", "scope-reader", dict(
            authorization_sha256="0" * 64, state="fixture_started", scope=SCOPE,
            ticket=TICKET, destination=self.ops["destination"],
        ))
        self.run_dry("--reconcile", status="response_unknown")
        self.run_dry(status="response_unknown")
        self.write("receipt", "scope-reader", dict(
            authorization_sha256=self.authorization, state="fixture_started", scope=SCOPE,
            ticket=TICKET, destination=self.ops["destination"],
        ), sample=token_hex(16))
        self.run_dry("--reconcile", status="response_unknown")

    def test_reconcile_stays_uncertain_when_attempt_evidence_is_stale(self):
        self.evidence(auth_offset=-120)
        self.run_dry("--reconcile", status="response_unknown")


if __name__ == "__main__":
    unittest.main()
