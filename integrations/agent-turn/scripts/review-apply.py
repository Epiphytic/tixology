"""Apply an explicitly reviewed ticket edit and recover a retained-work conflict."""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from role_guidance import next_information
from tix_command import RECOVERY_BUDGET, probe_options, tix_binary

DIGEST = re.compile(r"[0-9a-f]{64}")
TICKET = re.compile(r"[A-Za-z0-9_-]{1,128}")
HTTP_FAILURE = re.compile(r"^tix(?:ology)?: HTTP ([0-9]{3}) [^\n]+\n([^\n]+)\s*\Z", re.MULTILINE)
RETAINED_WORK = "task has retained work; use an explicit ticket revision"
OUTCOMES = {"pending", "approved", "rejected", "stale", "ineligible"}
MAX_WAIT_SECONDS = 30
MAX_ATTEMPTS = 2


class RecoveryError(Exception):
    """A diagnostic that is safe to include in a reviewer receipt."""


class CommandError(Exception):
    def __init__(self, http_status=None, body=None):
        self.http_status = http_status
        self.body = body if isinstance(body, dict) else {}


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def identifier(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise RecoveryError("invalid_identifier")
    return value


def command(*args):
    # The supervisor owns the approval decision and retry budget.
    env = {**os.environ, RECOVERY_BUDGET: "0"} if args[:1] == ("approve",) else None
    try:
        result = subprocess.run(
            [tix_binary(), *args], stdin=subprocess.DEVNULL, capture_output=True,
            text=True, **probe_options(env=env),
        )
        if result.returncode:
            failure = HTTP_FAILURE.search(result.stderr)
            if failure:
                raise CommandError(int(failure[1]), json.loads(failure[2]))
            raise CommandError()
        if args == ("pubkey",):
            return result.stdout.strip()
        response = json.loads(result.stdout)
        if not isinstance(response, dict):
            raise CommandError()
        return response
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise CommandError() from None


def target_identity():
    origin = os.environ.get("TIXOLOGY_ORIGIN", "")
    project = identifier(os.environ.get("TIXOLOGY_PROJECT"), TICKET)
    try:
        parsed = urlsplit(origin)
        parsed.port  # Validate an explicit port.
    except ValueError:
        raise RecoveryError("explicit_review_session_required") from None
    if (
        not os.environ.get("TIXOLOGY_SESSION_SOCKET")
        or not os.environ.get("TIXOLOGY_SESSION_CAPABILITY")
        or not parsed.hostname
        or parsed.scheme not in {"http", "https"}
        or parsed.username is not None
        or parsed.path or parsed.query or parsed.fragment
        or parsed.netloc.endswith(":")
    ):
        raise RecoveryError("explicit_review_session_required")
    return origin, project


class Recovery:
    def __init__(self, call, directory, origin, project, *, monotonic=time.monotonic, sleep=time.sleep):
        self.call = call
        self.directory = directory
        self.origin = origin
        self.project = project
        self.monotonic = monotonic
        self.sleep = sleep

    def _binding(self):
        return {
            "origin": self.origin,
            "project": self.project,
            "reviewer": identifier(self.call("pubkey"), DIGEST),
        }

    def _proposal(self, proposal_id):
        identifier(proposal_id, DIGEST)
        value = self.call("approvals", "show", proposal_id)
        if value.get("id") != proposal_id or value.get("outcome") not in OUTCOMES:
            raise RecoveryError("invalid_proposal_receipt")
        change = value.get("change")
        if not isinstance(change, dict) or change.get("kind") != "ticket_edit":
            raise RecoveryError("only_ticket_edits_are_supported")
        identifier(change.get("target_id"), TICKET)
        identifier(value.get("proposer"), DIGEST)
        version = change.get("expected_version")
        if type(version) is not int or not 1 <= version < 9_007_199_254_740_991:
            raise RecoveryError("invalid_reviewed_version")
        return value

    @staticmethod
    def _digest(value):
        fields = ("id", "proposer", "proposed_at", "change", "before")
        return hashlib.sha256(canonical({key: value.get(key) for key in fields}).encode()).hexdigest()

    def inspect(self, proposal_id):
        proposal = self._proposal(proposal_id)
        change = proposal["change"]
        return {
            "id": proposal_id,
            "digest": self._digest(proposal),
            "target": change["target_id"],
            "base_version": change["expected_version"],
            "outcome": proposal["outcome"],
            "next_information": next_information(
                "approver", task=change["target_id"], proposal=proposal_id,
            ),
        }

    @contextmanager
    def _lock(self, proposal_id):
        identifier(proposal_id, DIGEST)
        if not self.directory.is_absolute():
            raise RecoveryError("private_receipt_directory_required")
        self.directory.mkdir(mode=0o700, exist_ok=True)
        metadata = self.directory.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise RecoveryError("private_receipt_directory_required")
        fd = os.open(self.directory / (proposal_id + ".lock"), os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        with os.fdopen(fd, "rb") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RecoveryError("recovery_already_running") from None
            yield self.directory / (proposal_id + ".json")

    def _save(self, path, state):
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=self.directory, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(canonical(state) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return state

    def _target(self, state):
        target_id = state["target"]
        status = self.call("status", target_id)
        node = self.call("read", target_id)
        if (
            status.get("id") != target_id or node.get("id") != target_id
            or status.get("status") not in {"open", "claimed", "completed"}
            or type(node.get("version")) is not int
        ):
            raise RecoveryError("invalid_target_readback")
        return status["status"], node["version"]

    def _observe(self, path, state, proposal):
        if self._digest(proposal) != state["review_digest"]:
            state.update(phase="review_required", blocker="proposal_changed")
            return self._save(path, state)
        if proposal["outcome"] == "pending":
            return state

        state.update(phase="settled", outcome=proposal["outcome"], blocker=None)
        reviewed_at = proposal.get("reviewed_at")
        if type(reviewed_at) is int and reviewed_at > 0:
            state["service_reviewed_at"] = reviewed_at
        reviewer = proposal.get("reviewer")
        state["reviewer_matches"] = reviewer == state["reviewer"]
        if isinstance(reviewer, str) and DIGEST.fullmatch(reviewer):
            state["applied_by"] = reviewer
            if not state["reviewer_matches"]:
                state["blocker"] = "settled_by_other_reviewer"
        else:
            state["blocker"] = "service_reviewer_unverified"
        if proposal["outcome"] == "approved":
            revisions = proposal.get("resulting_revisions")
            expected = {"id": state["target"], "version": state["base_version"] + 1}
            state["readback_verified"] = False
            if revisions == [expected]:
                state["resulting_revision"] = expected
                self._save(path, state)
                try:
                    node = self.call("read", state["target"])
                except CommandError:
                    return state
                change = proposal["change"]
                document = node.get("document")
                state["readback_verified"] = (
                    node.get("id") == expected["id"] and node.get("version") == expected["version"]
                    and ("title" not in change or node.get("title") == change["title"])
                    and ("description" not in change or (
                        isinstance(document, dict) and document.get("description") == change["description"]
                    ))
                )
        return self._save(path, state)

    def _attempt(self, path, state):
        if type(state["attempts"]) is not int or not 0 <= state["attempts"] < MAX_ATTEMPTS:
            raise RecoveryError("approval_attempt_limit_reached")
        state.update(phase="applying", attempts=state["attempts"] + 1, blocker=None)
        self._save(path, state)
        try:
            self.call("approve", state["id"])
        except CommandError as failure:
            work_revision = failure.body.get("revision")
            retained = (
                failure.http_status == 409 and failure.body.get("error") == RETAINED_WORK
                and type(work_revision) is int and work_revision >= 1
            )
            record = {"attempt": state["attempts"], "http_status": failure.http_status, "at": int(time.time())}
            if retained:
                record["work_revision"] = work_revision
                state["apply_conflicts"].append(record)
                state["phase"] = "deferred" if state["attempts"] < MAX_ATTEMPTS else "exhausted"
            elif failure.http_status in {400, 401, 403, 404, 422}:
                state.update(phase="blocked", blocker="apply_denied")
            else:
                state["phase"] = "uncertain"
            state["last_apply"] = record
            self._save(path, state)
        else:
            state.update(phase="uncertain", last_apply={
                "attempt": state["attempts"], "http_status": 200, "at": int(time.time()),
            })
            self._save(path, state)
        return self._observe(path, state, self._proposal(state["id"]))

    def apply(self, proposal_id, digest):
        identifier(digest, DIGEST)
        with self._lock(proposal_id) as path:
            if path.exists():
                raise RecoveryError("reviewed_decision_exists_use_resume")
            proposal = self._proposal(proposal_id)
            binding = self._binding()
            if proposal["proposer"] == binding["reviewer"]:
                raise RecoveryError("independent_reviewer_required")
            if proposal["outcome"] != "pending" or digest != self._digest(proposal):
                raise RecoveryError("fresh_review_required")
            change = proposal["change"]
            state = {
                "id": proposal_id, "review_digest": digest, "decision": "approve",
                "decided_at": int(time.time()), **binding,
                "target": change["target_id"], "base_version": change["expected_version"],
                "phase": "reviewed", "outcome": "pending", "attempts": 0, "apply_conflicts": [],
            }
            status, version = self._target(state)
            state["last_target_status"] = status
            if version != state["base_version"]:
                state.update(phase="review_required", blocker="target_version_changed")
                return self._save(path, state)
            return self._attempt(path, state)

    def resume(self, proposal_id, *, wait_seconds=0):
        if not 0 <= wait_seconds <= MAX_WAIT_SECONDS:
            raise RecoveryError("wait_out_of_bounds")
        with self._lock(proposal_id) as path:
            if not path.is_file() or path.is_symlink():
                raise RecoveryError("reviewed_decision_required")
            state = json.loads(path.read_text())
            if not isinstance(state, dict):
                raise RecoveryError("invalid_review_receipt")
            if state.get("id") != proposal_id or any(state.get(key) != value for key, value in self._binding().items()):
                raise RecoveryError("reviewed_session_mismatch")
            if state["phase"] == "settled" and (
                state["outcome"] != "approved" or state.get("readback_verified") is True
            ):
                return state
            deadline = self.monotonic() + wait_seconds
            delay = 1
            while True:
                try:
                    proposal = self._proposal(proposal_id)
                except CommandError as failure:
                    if failure.http_status not in {403, 404}:
                        raise
                    state["blocker"] = "approval_authority_unconfirmed"
                    return self._save(path, state)
                self._observe(path, state, proposal)
                if state["phase"] == "applying":
                    state["phase"] = "uncertain"
                    return self._save(path, state)
                if state["phase"] != "deferred":
                    return state
                status, version = self._target(state)
                state["last_target_status"] = status
                if version != state["base_version"]:
                    state.update(phase="review_required", blocker="target_version_changed")
                    return self._save(path, state)
                if status == "completed":
                    # An exact-ID read by this non-author confirms current review scope.
                    return self._attempt(path, state)
                state["blocker"] = "retained_work"
                remaining = deadline - self.monotonic()
                if remaining <= 0:
                    return self._save(path, state)
                self.sleep(min(delay, remaining))
                delay = min(2 * delay, 8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", required=True, type=Path)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("inspect").add_argument("proposal")
    apply = actions.add_parser("apply")
    apply.add_argument("proposal")
    apply.add_argument("--reviewed-digest", required=True)
    resume = actions.add_parser("resume")
    resume.add_argument("proposal")
    resume.add_argument("--wait-seconds", default=0, type=int)
    options = parser.parse_args()
    try:
        recovery = Recovery(command, options.state_dir, *target_identity())
        if options.action == "inspect":
            result = recovery.inspect(options.proposal)
        elif options.action == "apply":
            result = recovery.apply(options.proposal, options.reviewed_digest)
        else:
            result = recovery.resume(options.proposal, wait_seconds=options.wait_seconds)
    except RecoveryError as error:
        parser.exit(2, f"review recovery: {error}\n")
    except (CommandError, OSError, ValueError, KeyError, TypeError):
        parser.exit(2, "review recovery: signed request or receipt unavailable\n")
    print(canonical(result))


if __name__ == "__main__":
    main()
