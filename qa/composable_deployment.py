"""Rehearse exact deployment consent on a disposable, loopback-only target."""

from base64 import b64decode, b64encode
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import socket
import sqlite3
from threading import Thread
from urllib.parse import urlsplit

from composable_approval import (
    ClosedWindow, DecisionJournal, HeldConflict, InvalidDecision, MAX_ENVELOPE, REVIEWER,
    canonical, digest, require_loopback, verified_vote,
)

PUBLISHER = "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
ARTIFACT_LIMIT = 4096
REQUEST_LIMIT = 32 * 1024
ENVIRONMENT = "qa-deployment-loopback"
EXECUTOR = "loopback-sqlite"
CHECKS = ("active-bytes", "active-health")
OPERATIONS = "/operations/"


@dataclass(frozen=True)
class Plan:
    operation: str
    kind: str
    target: str
    artifact_name: str
    artifact_sha256: str
    previous_sha256: str
    previous_generation: int
    rollback_sha256: str
    rollback_for: str | None
    environment: str = ENVIRONMENT
    executor: str = EXECUTOR
    checks: tuple = CHECKS

    def fingerprint(self):
        return digest(canonical({"schema": "fixture-deployment-plan-v1", **asdict(self)}))

    def authority(self):
        return {
            "subject": {"name": self.artifact_name, "digest": {"sha256": self.artifact_sha256}},
            "scope": {
                "context": {
                    "project": "composable-deployment-trial",
                    "workflow_digest": digest(b"disposable deployment workflow"),
                    "policy_digest": digest(b"disposable approved deployment and rollback policy"),
                    "ticket": "disposable-deployment",
                    "revision": self.previous_generation + 1,
                    "artifact_event": digest(canonical([self.artifact_name, self.artifact_sha256])),
                    "repository": "fixture/deployment-trial",
                    "base": digest(b"fixture release base")[:40],
                    "head": digest(b"fixture release head")[:40],
                    "action": f"rehearse-{self.kind}",
                    "operation_id": self.operation,
                    "environment": self.environment,
                },
                "grant": "release-human-fixture" if self.kind == "release" else "deployment-human-fixture",
                "upstream_receipt_digest": self.fingerprint(),
            },
            "signer": PUBLISHER if self.kind == "release" else REVIEWER,
            "provider_version": "qa-deployment-v1", "valid_from": 100,
            "valid_until": 190 if self.kind == "rollback" else 140,
        }

    def assert_executable_scope(self):
        operation_path(self.operation)
        if (self.kind not in ("deploy", "rollback") or self.environment != ENVIRONMENT
            or self.executor != EXECUTOR or self.checks != CHECKS):
            raise InvalidDecision("the fixture executor or health checks differ from the plan")

    def assert_artifact(self, artifact):
        if not 0 < len(artifact) <= ARTIFACT_LIMIT or self.artifact_sha256 != digest(artifact):
            raise InvalidDecision("the exact fixture artifact is required")

    def receipt(self, envelope):
        return {"operation": self.operation, "target": self.target, "action": self.kind,
                "generation": self.previous_generation + 1, "artifact_sha256": self.artifact_sha256,
                "plan_sha256": self.fingerprint(), "decision_sha256": digest(envelope)}


def require_approval(signer, plan, artifact, envelope, now):
    plan.assert_artifact(artifact)
    if not envelope or verified_vote(signer, plan.authority(), envelope, now)["decision"] != "approve":
        raise InvalidDecision("an explicit deployment approval is required")


def operation_path(operation):
    if re.fullmatch(r"[a-z][a-z0-9-]{0,63}", operation) is None:
        raise ValueError("invalid fixture operation")
    return OPERATIONS + operation


class DeploymentTrial:
    def __init__(self, origin, signer, journal):
        self.origin = require_loopback(origin)
        self.signer = signer
        self.journal = journal

    def call(self, method, path, data=None):
        with closing(http.client.HTTPConnection("127.0.0.1", urlsplit(self.origin).port, timeout=5)) as conn:
            conn.request(method, path, body=None if data is None else canonical(data),
                         headers={"Content-Type": "application/json"})
            reply = conn.getresponse()
            status, body = reply.status, reply.read(REQUEST_LIMIT + 1)
        if status == 409:
            raise HeldConflict("disposable target state conflicts with the intent")
        if status == 403:
            raise InvalidDecision("the disposable target refused current deployment authority")
        if status != 200 and (status, path) != (503, "/health"):
            raise HeldConflict("the disposable target could not confirm the operation")
        if len(body) > REQUEST_LIMIT:
            raise HeldConflict("the disposable target response exceeds its limit")
        try:
            return status, json.loads(body)
        except ValueError as error:
            raise HeldConflict("the disposable target returned an unreadable observation") from error

    def health(self):
        status, health = self.call("GET", "/health")
        if not (isinstance(health, dict) and set(health) == {"generation", "artifact_sha256", "healthy"}
                and type(health["generation"]) is int and health["generation"] >= 0
                and isinstance(health["artifact_sha256"], str)
                and re.fullmatch(r"[0-9a-f]{64}", health["artifact_sha256"])
                and health["healthy"] is (status == 200)):
            raise HeldConflict("the disposable target returned an invalid health observation")
        return health

    def observe(self, operation):
        return self.call("GET", operation_path(operation))[1]

    def submit(self, plan, artifact, envelope):
        return self.call("POST", operation_path(plan.operation), {
            "artifact": b64encode(artifact).decode(), "decision": b64encode(envelope).decode(),
        })[1]

    def apply(self, plan, artifact, envelope, now):
        plan.assert_executable_scope()

        def exact(receipt):
            if receipt != plan.receipt(envelope):
                raise HeldConflict("observed deployment receipt differs from the exact intent")
            return canonical(receipt)

        def observe():
            receipt = self.observe(plan.operation)
            return None if receipt is None else exact(receipt)

        try:
            require_approval(self.signer, plan, artifact, envelope, now)
        except ClosedWindow:
            with DecisionJournal(self.journal) as journal:
                raw = journal.recover(plan.operation, envelope, now, lambda _: observe())
        else:
            with DecisionJournal(self.journal) as journal:
                raw = journal.apply(plan.operation, envelope, observe,
                                    lambda: exact(self.submit(plan, artifact, envelope)),
                                    choice="approve", verified_at=now)
        if observe() != raw:
            raise HeldConflict("the recorded result has no exact current target receipt")
        receipt = json.loads(raw)
        observed = self.health()
        if (observed["generation"], observed["artifact_sha256"]) != (
                receipt["generation"], receipt["artifact_sha256"]):
            raise HeldConflict("current deployment differs from the operation receipt")
        if not observed["healthy"]:
            outcome = "operator_hold"
        else:
            outcome = "rolled_back" if plan.kind == "rollback" else "healthy"
        return receipt, {**observed, "outcome": outcome}


def healthy(artifact):
    return artifact.startswith(b"healthy:")


class Target:
    def __init__(self, path, signer, initial, plans, now, revoked):
        self.path = path
        self.signer = signer
        self.now = now
        self.revoked = frozenset(revoked)
        self.plans = {entry.operation: entry for entry in plans}
        if len(self.plans) != len(plans) or len({entry.target for entry in plans}) != 1:
            raise ValueError("expected unique operations for one disposable target")
        for entry in plans:
            entry.assert_executable_scope()
        fingerprint = digest(canonical({
            "initial": digest(initial),
            "plans": {entry.operation: entry.fingerprint() for entry in plans},
        }))
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS fixture (
                    id INTEGER PRIMARY KEY CHECK (id = 1), fingerprint TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS active (
                    id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL, artifact BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS operations (
                    operation TEXT PRIMARY KEY, receipt BLOB NOT NULL
                );
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO fixture VALUES (1,?)", (fingerprint,))
            saved, = db.execute("SELECT fingerprint FROM fixture").fetchone()
            if saved != fingerprint:
                raise HeldConflict("fixture target or plan changed after restart")
            db.execute("INSERT OR IGNORE INTO active VALUES (1,0,?)", (initial,))
            db.execute("COMMIT")

    def connect(self):
        return closing(sqlite3.connect(self.path, isolation_level=None))

    def plan(self, operation):
        if operation in self.revoked or operation not in self.plans:
            raise InvalidDecision("no current disposable deployment authority")
        return self.plans[operation]

    @staticmethod
    def prior(db, operation):
        saved = db.execute("SELECT receipt FROM operations WHERE operation=?", (operation,)).fetchone()
        return None if saved is None else json.loads(saved[0])

    def observe(self, operation):
        self.plan(operation)
        with self.connect() as db:
            return self.prior(db, operation)

    def health(self):
        with self.connect() as db:
            generation, artifact = db.execute("SELECT generation, artifact FROM active").fetchone()
        return {"generation": generation, "artifact_sha256": digest(artifact), "healthy": healthy(artifact)}

    def apply(self, operation, artifact, envelope, before_effect):
        plan = self.plan(operation)
        require_approval(self.signer, plan, artifact, envelope, self.now)
        receipt = plan.receipt(envelope)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = self.prior(db, operation)
            if prior is not None:
                if prior != receipt:
                    raise HeldConflict("the target already recorded a different intent")
                return prior, False
            generation, active = db.execute("SELECT generation, artifact FROM active").fetchone()
            if (generation, digest(active)) != (plan.previous_generation, plan.previous_sha256):
                raise HeldConflict("the target changed before the operation")
            if plan.kind == "rollback":
                failed = self.plans.get(plan.rollback_for)
                failed_receipt = self.prior(db, plan.rollback_for)
                if (healthy(active) or failed is None or failed.kind != "deploy"
                    or failed_receipt is None or failed_receipt["generation"] != generation
                    or failed.rollback_sha256 != plan.artifact_sha256
                    or plan.rollback_sha256 != plan.artifact_sha256):
                    raise HeldConflict("rollback must restore the failed deployment's exact prior artifact")
            elif plan.rollback_for is not None or plan.rollback_sha256 != plan.previous_sha256:
                raise HeldConflict("deploy must pin its exact prior artifact for rollback")
            if before_effect is not None:
                before_effect(operation)
            db.execute("UPDATE active SET generation=?, artifact=? WHERE id=1", (generation + 1, artifact))
            db.execute("INSERT INTO operations VALUES (?,?)", (operation, canonical(receipt)))
            db.execute("COMMIT")
        return receipt, True


@contextmanager
def disposable_target(path, signer, initial, plans, *, now, lose_reply=(), before_effect=None,
                      revoked=(), unobservable=()):
    target = Target(path, signer, initial, plans, now, revoked)
    lost = frozenset(lose_reply)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send_json(self, status, value):
            body = canonical(value)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def operation(self):
            if not self.path.startswith(OPERATIONS):
                raise ValueError("unknown fixture route")
            operation = self.path.removeprefix(OPERATIONS)
            operation_path(operation)
            return operation

        def do_GET(self):
            if self.path == "/health":
                state = target.health()
                self.send_json(200 if state["healthy"] else 503, state)
                return
            try:
                operation = self.operation()
                if operation in unobservable:
                    self.send_json(503, {"error": "operation observation unavailable"})
                else:
                    self.send_json(200, target.observe(operation))
            except InvalidDecision as error:
                self.send_json(403, {"error": str(error)})
            except ValueError as error:
                self.send_json(400, {"error": str(error)})

        def do_POST(self):
            try:
                operation = self.operation()
                size = int(self.headers["Content-Length"])
                if not 0 < size <= REQUEST_LIMIT:
                    raise ValueError("invalid fixture request size")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict) or set(body) != {"artifact", "decision"}:
                    raise ValueError("invalid fixture request")
                artifact = b64decode(body["artifact"], validate=True)
                decision = b64decode(body["decision"], validate=True)
                if len(artifact) > ARTIFACT_LIMIT or len(decision) > MAX_ENVELOPE:
                    raise ValueError("fixture request exceeds decoded limits")
                receipt, applied = target.apply(operation, artifact, decision, before_effect)
            except InvalidDecision as error:
                self.send_json(403, {"error": str(error)})
                return
            except HeldConflict as error:
                self.send_json(409, {"error": str(error)})
                return
            except (TypeError, ValueError) as error:
                self.send_json(400, {"error": str(error)})
                return
            if applied and operation in lost:
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
            else:
                self.send_json(200, receipt)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()
