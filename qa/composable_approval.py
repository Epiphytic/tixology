"""Test-only exact-artifact consent for the disposable composable trial."""

from contextlib import closing
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

PROJECT = "/projects/composable-trial"
REPOSITORY = "fixture/approval-trial"
ENVIRONMENT = "qa-loopback"
TARGET = "refs/heads/simulation"
ACTION = f"rehearse-integrate {TARGET}"
REVIEWER = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
MAX_ENVELOPE = 16 * 1024


class HeldConflict(ValueError):
    """A different exact decision for an existing operation needs reconciliation."""


class InvalidDecision(ValueError):
    """The trial has no current consent for this exact action."""


class ClosedWindow(InvalidDecision):
    """The decision is unavailable for initial execution."""


def require_loopback(origin):
    if not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", origin) or urlsplit(origin).port > 65535:
        raise ValueError("approval rehearsal requires a literal loopback HTTP origin")
    return origin


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return sha256(value).hexdigest()


class DecisionJournal:
    """Durable local intent and exact receipt storage for the simulation only."""

    def __init__(self, path):
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS decisions (
                operation TEXT PRIMARY KEY, envelope BLOB NOT NULL, choice TEXT, verified_at INTEGER, receipt BLOB
            );
            CREATE TABLE IF NOT EXISTS conflicts (
                operation TEXT NOT NULL, envelope BLOB NOT NULL, PRIMARY KEY(operation, envelope)
            );
        """)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def counts(self):
        decisions, = self.db.execute("SELECT COUNT(*) FROM decisions WHERE receipt IS NOT NULL").fetchone()
        conflicts, = self.db.execute("SELECT COUNT(*) FROM conflicts").fetchone()
        return decisions, conflicts

    def apply(self, operation, envelope, reconcile, submit, *, choice=None, verified_at=None):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute("SELECT envelope FROM decisions WHERE operation=?", (operation,)).fetchone()
            conflict = row is not None and row[0] != envelope
            if conflict:
                self.db.execute("INSERT OR IGNORE INTO conflicts VALUES (?,?)", (operation, envelope))
            elif row is None:
                self.db.execute("INSERT INTO decisions VALUES (?,?,?,?,NULL)",
                                (operation, envelope, choice, verified_at))
        if conflict:
            raise HeldConflict("the operation already has a different signed decision")
        return self._resolve(operation, reconcile, submit)

    def recover(self, operation, envelope, now, reconcile):
        prior = self.db.execute("SELECT choice, verified_at FROM decisions WHERE operation=? AND envelope=?",
                                (operation, envelope)).fetchone()
        if prior is None or prior[0] not in ("approve", "reject") or prior[1] is None or now < prior[1]:
            raise ClosedWindow("no exact prior authenticated decision to reconcile")
        return self._resolve(operation, lambda: reconcile(prior[0]), None)

    def _resolve(self, operation, reconcile, submit):
        # Intent commits first. A lost reply rolls back only the local receipt
        # transaction and the next client reads the authoritative host outcome.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            receipt, = self.db.execute("SELECT receipt FROM decisions WHERE operation=?", (operation,)).fetchone()
            if receipt is None:
                receipt = reconcile()
                if receipt is None:
                    if submit is None:
                        raise ClosedWindow("expired decision has no committed host receipt")
                    held = self.db.execute("SELECT 1 FROM conflicts WHERE operation=? LIMIT 1", (operation,)).fetchone()
                    if held:
                        raise HeldConflict("pending operation is held for reconciliation")
                    receipt = submit()
                self.db.execute("UPDATE decisions SET receipt=? WHERE operation=?", (receipt, operation))
            return receipt


def request(origin, signer, method, route, data=None, *, actor=1):
    require_loopback(origin)
    if not route.startswith(PROJECT + "/") or ".." in route:
        raise ValueError("approval rehearsal requires its disposable project route")
    body = None if data is None else canonical(data)
    credentials = subprocess.check_output(
        [signer, "sign", method, origin + route], input=body or b"", timeout=10,
        env={"TIXOLOGY_SECRET_KEY": f"{actor:064x}"},
    ).decode().strip()
    with closing(http.client.HTTPConnection("127.0.0.1", urlsplit(origin).port, timeout=10)) as conn:
        conn.request(method, route, body, {"Authorization": credentials, "Content-Type": "application/json"})
        response = conn.getresponse()
        return response.status, response.read()


def verified_vote(signer, authority, envelope, now):
    if len(envelope) > MAX_ENVELOPE:
        raise InvalidDecision("decision envelope exceeds its limit")
    with TemporaryDirectory(prefix="tix-trial-decision-") as directory:
        root = Path(directory)
        policy = root / "authority.json"
        decision = root / "decision.json"
        policy.write_bytes(canonical(authority))
        decision.write_bytes(envelope)
        result = subprocess.run([signer, "verify-decision", policy, decision, str(now)],
                                env={}, capture_output=True, check=False, timeout=10)
    if result.returncode == 2:
        raise ClosedWindow("decision is outside its current window")
    if result.returncode != 0:
        raise InvalidDecision("decision signature or artifact scope does not match")
    return json.loads(result.stdout)


def approval_authority(proposal, target, grant):
    context = {name: target[name] for name in ("workflow_digest", "policy_digest", "artifact_event", "base", "head")}
    context.update(project=PROJECT.removeprefix("/projects/"), ticket=proposal["change"]["parent_id"],
                   revision=proposal["change"]["expected_version"], repository=REPOSITORY, action=ACTION,
                   operation_id=proposal["id"], environment=ENVIRONMENT)
    return {
        "subject": {"name": target["artifact_name"], "digest": {"sha256": target["artifact_sha256"]}},
        "scope": {"context": context, "grant": grant["id"], "upstream_receipt_digest": digest(canonical(proposal["change"]))},
        "signer": REVIEWER, "provider_version": "qa-human-v1", "valid_from": target["valid_from"],
        "valid_until": target["expires_at"],
    }


class ApprovalTrial:
    def __init__(self, origin, signer, proposal, target, grant, artifact, journal):
        self.origin = require_loopback(origin)
        self.signer = signer
        self.proposal = proposal
        self.target = target
        self.grant = grant
        self.artifact = artifact
        self.journal = journal
        self.route = f"{PROJECT}/proposals/{proposal['id']}"
        self.node = proposal["change"]["parent_id"]
        self.authority = approval_authority(proposal, target, grant)

    def call(self, method, path, data=None, *, actor=2):
        return request(self.origin, self.signer, method, path, data, actor=actor)

    def current(self):
        # For a non-proposer the host's proposal read requires current read
        # and review authority. The fixture issues the reviewer one grant on
        # this branch. The host independently checks it again on the write.
        status, receipt = self.call("GET", self.route)
        if status != 200:
            raise InvalidDecision("reviewer is no longer authorized")
        original = json.loads(receipt)
        if (original["change"] != self.proposal["change"] or original["proposer"] != self.proposal["proposer"]
            or original["proposer"] == REVIEWER or json.loads(original["change"]["description"]) != self.target
            or self.target["target"] != TARGET or self.target["action"] != ACTION):
            raise InvalidDecision("review scope or proposer independence changed")
        status, data = self.call("GET", f"{PROJECT}/nodes/{self.node}")
        if status != 200:
            raise InvalidDecision("artifact is no longer readable")
        node = json.loads(data)
        if (self.grant["recipient"] != REVIEWER or self.grant["branch"] != node["path"]
            or set(self.grant["actions"]) != {"read", "approve"} or self.grant["delegable"]):
            raise InvalidDecision("reviewer grant does not match the fixture authority")
        if (node["version"] != self.authority["scope"]["context"]["revision"]
            or node["document"].get("artifact_approval") != self.target
            or digest(self.artifact.read_bytes()) != self.target["artifact_sha256"]):
            raise InvalidDecision("current artifact, head or revision differs from the proposal")
        return original, receipt

    def apply(self, envelope, now, *, before_post=lambda: None, after_post=lambda: None):
        self.current()
        def verify_reply(receipt, choice):
            desired = {"approve": "approved", "reject": "rejected"}[choice]
            reply = json.loads(receipt)
            if reply["outcome"] != desired or reply["reviewer"] != REVIEWER or reply["id"] != self.proposal["id"]:
                raise HeldConflict("host outcome conflicts with simulated decision")
            return receipt

        def reconcile(choice):
            current, receipt = self.current()
            return None if current["outcome"] == "pending" else verify_reply(receipt, choice)

        def submit(choice):
            before_post()
            status, receipt = self.call("POST", f"{self.route}/{choice}")
            if status != 200:
                raise InvalidDecision(f"host refused the simulated decision ({status})")
            receipt = verify_reply(receipt, choice)
            after_post()
            return receipt

        with DecisionJournal(self.journal) as ledger:
            try:
                vote = verified_vote(self.signer, self.authority, envelope, now)
            except ClosedWindow:
                return ledger.recover(self.proposal["id"], envelope, now, reconcile)
            choice = vote["decision"]
            return ledger.apply(self.proposal["id"], envelope, lambda: reconcile(choice),
                                lambda: submit(choice), choice=choice, verified_at=now)


def prompt(origin, helper, authority, output, now):
    require_loopback(origin)
    policy = json.loads(Path(authority).read_bytes())
    context = policy["scope"]["context"]
    print(f"Simulated decision for {context['operation_id']}")
    print(f"Action {context['action']}")
    print(f"Repository {context['repository']}")
    print(f"Tix {context['ticket']} revision {context['revision']}")
    print(f"Base {context['base']}")
    print(f"Head {context['head']}")
    print(f"Artifact SHA-256 {policy['subject']['digest']['sha256']}")
    print(f"Policy digest {context['policy_digest']}")
    print(f"Workflow digest {context['workflow_digest']}")
    print(f"Environment {context['environment']}")
    print(f"Grant {policy['scope']['grant']}")
    print(f"Expires {policy['valid_until']}")
    choice = input("[a]pprove [r]eject [q]uit: ").strip()
    if choice not in ("a", "r"):
        return
    signed = subprocess.check_output([helper, origin, authority, {"a": "approve", "r": "reject"}[choice],
                                      str(now), "reviewer"], env={}, timeout=10)
    Path(output).write_bytes(signed)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin")
    parser.add_argument("helper")
    parser.add_argument("authority")
    parser.add_argument("output")
    parser.add_argument("now", type=int)
    prompt(**vars(parser.parse_args()))
