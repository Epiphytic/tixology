"""Read-only snapshots of scoped build work, proposal queues, and review handoffs."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from tix_command import probe_options, tix_binary

PROBE_TIMEOUT = 5
DEBUG_BYTES = 256 * 1024
TASK_STATES = {"open", "claimed", "completed"}
PROPOSAL_KINDS = {"ticket_edit", "follow_up", "ontology_edit"}
PROPOSAL_OUTCOMES = {"pending", "approved", "rejected", "stale", "ineligible"}
PR_STATES = {"OPEN", "CLOSED", "MERGED"}
REVIEW_STATES = {"APPROVED", "CHANGES_REQUESTED", "REVIEW_REQUIRED"}
DEBUG_COMMANDS = {
    "approvals", "claim", "claim-next", "comment", "comments", "complete", "credentials",
    "export", "handoff", "heartbeat", "import", "pubkey", "read", "ready", "request", "session",
    "status", "suggest", "turn-update", "watch",
}
PARSE_ERRORS = (
    "unexpected argument ", "unrecognized subcommand ", "invalid value ",
    "the following required arguments were not provided:",
    "a value is required for ", "the argument ",
)
SERVER_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
PR = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/([1-9][0-9]*)")
PR_QUERY = """
query($owner:String!,$repo:String!,$number:Int!) {
  repository(owner:$owner,name:$repo) {
    pullRequest(number:$number) {
      state headRefOid reviewDecision
      latestOpinionatedReviews(first:100) {
        nodes { state commit { oid } }
        pageInfo { hasNextPage }
      }
    }
  }
}
"""
HEAD = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")


class ProbeError(Exception):
    """A summary-safe failure category."""


def command(args, *, allow_missing=False, tix=False):
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
    options = probe_options(timeout=PROBE_TIMEOUT, env=env) if tix else {"timeout": PROBE_TIMEOUT, "env": env}
    try:
        result = subprocess.run(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
            stderr=subprocess.DEVNULL, **options,
        )
    except subprocess.TimeoutExpired:
        raise ProbeError("timeout") from None
    except (OSError, UnicodeError):
        raise ProbeError("unavailable") from None
    if allow_missing and result.returncode == 1 and not result.stdout:
        return None
    if result.returncode:
        raise ProbeError("nonzero_exit")
    return result.stdout.strip()


def json_command(args, *, tix=False):
    try:
        result = json.loads(command(args, tix=tix))
    except ValueError:
        raise ProbeError("invalid_response") from None
    if not isinstance(result, dict):
        raise ProbeError("invalid_response")
    return result


def process_start(pid):
    try:
        ps = "/bin/ps" if Path("/bin/ps").exists() else "/usr/bin/ps"
        result = command([ps, "-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", str(pid)],
                         allow_missing=True)
    except ProbeError:
        return None
    if not result or result.startswith("Z"):
        return ""
    return " ".join(result.split()[1:])


def worker_state(pid, expected_start):
    actual_start = process_start(pid)
    if actual_start is None:
        return "unknown"
    if not actual_start:
        return "missing"
    return "running" if actual_start == expected_start else "replaced"


def choice(value, options):
    return value if isinstance(value, str) and value in options else "unknown"


def identifier(value, pattern=ID):
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ProbeError("invalid_identifier")
    return value


def proposal_summary(proposal, now):
    if not isinstance(proposal, dict):
        raise ProbeError("invalid_response")
    change = proposal.get("change")
    proposed = proposal.get("proposed_at")
    return {
        "id": identifier(proposal.get("id")),
        "kind": choice(change.get("kind") if isinstance(change, dict) else None, PROPOSAL_KINDS),
        "outcome": choice(proposal.get("outcome"), PROPOSAL_OUTCOMES),
        "age_seconds": max(0, int(now - proposed / 1_000_000)) if type(proposed) is int else None,
    }


def approval_queue(read, now, max_pages, *, on_item=None, history=False):
    items = {}
    cursors = set()
    invalid_entries = 0

    def result(error=None):
        snapshot = {"complete": error is None and not invalid_entries,
                    "proposals": list(items.values())}
        if error is not None or invalid_entries:
            snapshot["error"] = error or "invalid_item"
        if invalid_entries:
            snapshot["invalid_entries"] = invalid_entries
        return snapshot

    history_route = "/history/proposals/outcomes"
    args = ["request", "GET", history_route] if history else ["approvals", "list"]
    for _ in range(max_pages):
        try:
            page = read(*args)
            if not isinstance(page.get("proposals"), list) or "next" not in page:
                raise ProbeError("invalid_response")
            for entry in page["proposals"]:
                try:
                    item = proposal_summary(entry, now)
                    if on_item is not None:
                        on_item(entry)
                except ProbeError:
                    invalid_entries += 1
                    continue
                items[item["id"]] = item
            if page["next"] is None:
                return result()
            cursor = identifier(page["next"])
            if cursor in cursors:
                raise ProbeError("repeated_cursor")
            cursors.add(cursor)
            args = (["request", "GET", history_route + "?after=" + cursor] if history
                    else ["approvals", "list", "--after", cursor])
        except ProbeError as error:
            return result(str(error))
    return result("page_limit")


def debug_lines(path):
    with path.open("rb") as stream:
        start = max(0, stream.seek(0, os.SEEK_END) - DEBUG_BYTES)
        stream.seek(start)
        data = stream.read(DEBUG_BYTES)
    lines = data.decode("utf-8", errors="replace").split("\n")
    return lines[bool(start):-1]


def debug_counts(path, ledger=None):
    failures = Counter()
    invalid = 0
    for line in debug_lines(path):
        if line.startswith(tuple("error: " + prefix for prefix in PARSE_ERRORS)):
            invalid += 1
            continue
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(event, dict):
            continue
        if ledger is not None:
            record_task_event(ledger, event)
        if event.get("kind") != "invocation":
            continue
        if type(event.get("exit_status")) is not int or event["exit_status"] == 0:
            continue
        argv = event.get("command")
        group = choice(argv[0] if isinstance(argv, list) and argv else None, DEBUG_COMMANDS)
        failures[group if group != "unknown" else "other"] += 1
    return {"invalid_arguments": invalid, "failed_invocations": dict(failures)}


def observe_pr(url, expected_head):
    match = PR.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        raise ProbeError("invalid_pr_url")
    if expected_head is not None and (not isinstance(expected_head, str) or not HEAD.fullmatch(expected_head)):
        raise ProbeError("invalid_expected_head")
    owner, repo, number = match.groups()
    payload = json_command(["gh", "api", "graphql", "-f", f"query={PR_QUERY}", "-f",
                            f"owner={owner}", "-f", f"repo={repo}", "-F", f"number={number}"])
    try:
        pr = payload["data"]["repository"]["pullRequest"]
        head = pr["headRefOid"]
        latest = pr["latestOpinionatedReviews"]
        complete = latest["pageInfo"]["hasNextPage"] is False
        commits = set()
        for review in latest["nodes"]:
            if review["state"] != "APPROVED":
                continue
            commit = review.get("commit")
            oid = commit.get("oid") if isinstance(commit, dict) else None
            if isinstance(oid, str) and HEAD.fullmatch(oid):
                commits.add(oid)
            else:
                complete = False
        if not isinstance(head, str) or not HEAD.fullmatch(head):
            raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ProbeError("invalid_response") from None
    decision = pr.get("reviewDecision")
    return {
        "url": url, "head": head, "state": choice(pr.get("state"), PR_STATES),
        "head_changed": head != expected_head if expected_head is not None else None,
        "review_decision": "none" if decision in (None, "") else choice(decision, REVIEW_STATES),
        "approval_heads": sorted(commits),
        "review_heads_complete": complete,
        "approval_for_current_head": True if head in commits else False if complete else None,
    }


def observe_worker(worker, read, ledger=None):
    pid = worker["pid"]
    started = worker["started"]
    if type(pid) is not int or pid <= 0 or not isinstance(started, str) or not started:
        raise ProbeError("invalid_worker")
    summary = {"worker": identifier(worker["name"]), "pid": pid,
               "process": worker_state(pid, started)}
    if "ticket" in worker:
        ticket = identifier(worker["ticket"])
        summary["ticket"] = ticket
        try:
            status = read("status", ticket)
            summary["ticket_status"] = choice(status.get("status"), TASK_STATES)
            summary["possible_stranded_claim"] = (
                summary["ticket_status"] == "claimed"
                and summary["process"] in {"missing", "replaced"}
            )
            summary["previous_claim_now_open"] = (
                summary["ticket_status"] == "open" and worker.get("had_claim") is True
            )
        except ProbeError as error:
            summary["ticket_error"] = str(error)
    if "worktree" in worker:
        try:
            head = command(["git", "-C", worker["worktree"], "rev-parse", "--verify", "HEAD"])
            if not HEAD.fullmatch(head):
                raise ProbeError("invalid_response")
            summary["head"] = head
            if "expected_head" in worker:
                expected = worker["expected_head"]
                if not isinstance(expected, str) or not HEAD.fullmatch(expected):
                    raise ProbeError("invalid_expected_head")
                summary["head_changed"] = head != expected
        except ProbeError as error:
            summary["worktree_error"] = str(error)
    if "pr" in worker:
        try:
            summary["pr"] = observe_pr(worker["pr"], worker.get("expected_head"))
        except ProbeError as error:
            summary["pr_error"] = str(error)
    if "debug" in worker:
        try:
            summary["debug"] = debug_counts(Path(worker["debug"]), ledger)
        except OSError:
            summary["debug_error"] = "unavailable"
    return summary


def new_ledger(since):
    return {"since": since, "proposals": {}, "created": [], "claims": {},
            "completions": {}, "comments": {}}


def record_created(ledger, ticket):
    if ticket not in ledger["created"]:
        ledger["created"].append(ticket)


def record_creation_receipts(ledger, receipts, now):
    if not isinstance(receipts, list):
        return ["verified_creations"]
    verified = ledger.setdefault("creation_receipts", {})
    errors = []
    for index, receipt in enumerate(receipts, 1):
        try:
            if not isinstance(receipt, dict) or type(receipt.get("recorded_at")) is not int:
                raise ProbeError("invalid_receipt")
            ticket = identifier(receipt.get("id"), SERVER_ID)
            evidence_id = identifier(receipt.get("evidence_id"))
        except ProbeError:
            errors.append(f"verified_creations[{index}]")
            continue
        recorded = receipt["recorded_at"]
        if ledger["since"] <= recorded <= now:
            verified.setdefault(ticket, {"recorded_at": recorded, "evidence_id": evidence_id})
            record_created(ledger, ticket)
    return errors


def record_proposal(ledger, raw):
    item = proposal_summary(raw, ledger["since"])
    proposed, reviewed = raw.get("proposed_at"), raw.get("reviewed_at")
    since = ledger["since"] * 1_000_000
    if type(proposed) is not int:
        raise ProbeError("invalid_response")
    if (item["outcome"] != "pending" and proposed < since
            and (type(reviewed) is not int or reviewed < since)):
        return
    old = ledger["proposals"].get(item["id"], {})
    # A page from a racing or older snapshot cannot undo a settled result.
    if old.get("outcome", "pending") not in {"pending", "unknown"}:
        return
    for party in ("proposer", "reviewer"):
        key = raw.get(party)
        item[party] = key if isinstance(key, str) and HEAD.fullmatch(key) else None
    item["proposed_at"] = proposed
    item["reviewed_at"] = reviewed if type(reviewed) is int else None
    item["pending_observed"] = old.get("pending_observed", False) or item["outcome"] == "pending"
    del item["age_seconds"]
    revisions = []
    raw_revisions = raw.get("resulting_revisions")
    if raw_revisions is not None and not isinstance(raw_revisions, list):
        raise ProbeError("invalid_revision")
    for revision in raw_revisions or []:
        if not isinstance(revision, dict) or type(revision.get("version")) is not int:
            raise ProbeError("invalid_revision")
        version = revision["version"]
        if item["kind"] == "ontology_edit":
            destination = revision.get("destination")
            if not isinstance(destination, str) or not re.fullmatch(r"/spec/(?:[A-Za-z0-9_.-]+/)+", destination):
                raise ProbeError("invalid_revision")
            revisions.append({"destination": destination, "source": identifier(revision.get("source")),
                              "version": version})
        else:
            ticket = identifier(revision.get("id"), SERVER_ID)
            revisions.append({"id": ticket, "version": version})
    if item["kind"] == "follow_up" and item["outcome"] == "approved":
        for revision in revisions:
            record_created(ledger, revision["id"])
    item["resulting_revisions"] = revisions
    ledger["proposals"][item["id"]] = item


def record_task_event(ledger, event):
    finished = event.get("finished_ms")
    ticket = event.get("ticket_id")
    if (type(finished) is not int or finished < ledger["since"] * 1000
            or not isinstance(ticket, str) or not SERVER_ID.fullmatch(ticket)
            or event.get("outcome") not in ("accepted", "acknowledged")):
        return
    kind = event.get("kind")
    generation = event.get("claim_generation")
    revision = event.get("ticket_revision")
    if kind == "handoff" and event.get("command") == ["handoff"]:
        record_created(ledger, ticket)
    if kind == "claim" and isinstance(generation, str) and HEAD.fullmatch(generation):
        ledger["claims"][generation] = ticket
    if kind == "completion" and event.get("command") in (["complete"], ["turn-update"]):
        if isinstance(generation, str) and HEAD.fullmatch(generation):
            key = f"{ticket}/claim/{generation}"
        elif (isinstance(revision, str) and revision.isascii()
              and revision.isdecimal() and len(revision) <= 16):
            key = f"{ticket}/revision/{revision}"
        else:
            return
        ledger["completions"][key] = ticket


def record_comments(ledger, ticket, read, max_pages):
    state = ledger["comments"].setdefault(ticket, {"cursor": 0, "count": 0})
    for _ in range(max_pages):
        try:
            page = read("comments", ticket, "--after", str(state["cursor"]))
            cursor = page.get("cursor")
            updates = page.get("updates")
            if (type(cursor) is not int or cursor < state["cursor"] or not isinstance(updates, list)
                    or "next_cursor" not in page):
                raise ProbeError("invalid_response")
            count = 0
            previous = state["cursor"]
            for update in updates:
                if not isinstance(update, dict):
                    raise ProbeError("invalid_response")
                sequence, recorded_at = update.get("sequence"), update.get("recorded_at")
                if type(sequence) is not int or not previous < sequence <= cursor or type(recorded_at) is not int:
                    raise ProbeError("invalid_response")
                previous = sequence
                kind = update.get("kind")
                comment = update.get("comment")
                claim = update.get("claim_id")
                owner = update.get("owner")
                claimant_progress = (
                    kind == "turn_update" and update.get("state") == "in_progress"
                    and update.get("task_id") == ticket
                    and isinstance(claim, str) and HEAD.fullmatch(claim) is not None
                    and isinstance(owner, str) and HEAD.fullmatch(owner) is not None
                    and isinstance(comment, str) and bool(comment.strip())
                )
                count += recorded_at >= ledger["since"] and (kind == "comment" or claimant_progress)
            if cursor != previous or page["next_cursor"] not in (None, cursor):
                raise ProbeError("invalid_response")
            state["count"] += count
            state["cursor"] = cursor
            if page["next_cursor"] is None:
                return "complete"
            if not updates:
                raise ProbeError("repeated_cursor")
        except ProbeError as error:
            return str(error)
    return "page_limit"


def activity_counts(ledger):
    fields = ("submitted", "pending_observed", "pending_last_seen", "approved", "rejected",
              "stale", "ineligible")
    counts = {kind: dict.fromkeys(fields, 0) for kind in sorted(PROPOSAL_KINDS | {"unknown"})}
    since = ledger["since"] * 1_000_000
    for item in ledger["proposals"].values():
        tally = counts[item["kind"]]
        tally["submitted"] += item["proposed_at"] >= since
        tally["pending_observed"] += item["pending_observed"]
        outcome = item["outcome"]
        tally["pending_last_seen"] += outcome == "pending"
        if outcome in fields and item["reviewed_at"] is not None and item["reviewed_at"] >= since:
            tally[outcome] += 1
    return {"since": ledger["since"], "proposal_counts": counts, "new_tickets": len(ledger["created"]),
            "claims": len(ledger["claims"]), "completions": len(ledger["completions"]),
            "informational_comments": sum(item["count"] for item in ledger["comments"].values())}


def roster_ids(config, key, errors):
    values = config.get(key, [])
    if not isinstance(values, list):
        errors.append(key)
        return set()
    result = set()
    for index, value in enumerate(values, 1):
        try:
            result.add(identifier(value))
        except ProbeError:
            errors.append(f"{key}[{index}]")
    return result


def observe(config, now, read, max_pages, ledger=None):
    def track(item):
        if ledger is not None:
            record_proposal(ledger, item)

    proposals = []
    roster_errors = []
    known_ids = roster_ids(config, "proposal_ids", roster_errors)
    if ledger is not None:
        known_ids.update(key for key, item in ledger["proposals"].items() if item["outcome"] == "pending")
    workers = []
    for index, worker in enumerate(config.get("workers", []), 1):
        try:
            workers.append(observe_worker(worker, read, ledger))
        except (KeyError, TypeError, ValueError, ProbeError):
            workers.append({"roster_entry": index, "error": "invalid_worker"})
    queue = approval_queue(read, now, max_pages, on_item=track)
    visible_ids = {item["id"] for item in queue["proposals"]}
    for known in sorted(known_ids - visible_ids):
        known = identifier(known)
        try:
            raw = read("approvals", "show", known)
            item = proposal_summary(raw, now)
            if item["id"] != known:
                raise ProbeError("invalid_response")
            track(raw)
            proposals.append(item)
        except ProbeError as error:
            proposals.append({"id": known, "error": str(error)})
    snapshot = {"sampled_at": int(now), "workers": workers,
                "visible_approval_queue": queue, "tracked_proposals": proposals}
    if ledger is not None:
        roster_errors.extend(record_creation_receipts(ledger, config.get("verified_creations", []), now))
        history = approval_queue(read, now, max_pages, on_item=track, history=True)
        tickets = {worker["ticket"] for worker in workers if "ticket" in worker}
        tickets.update(roster_ids(config, "comment_tickets", roster_errors))
        comments = {ticket: record_comments(ledger, ticket, read, max_pages)
                    for ticket in sorted(tickets)}
        snapshot["activity"] = activity_counts(ledger)
        snapshot["coverage"] = {
            "proposal_history": {key: value for key, value in history.items() if key != "proposals"},
            "proposal_visibility": "signer_scoped; unknown IDs and unobserved pending states can be missed",
            "ticket_events": ("accepted debug events, approved follow-ups and explicit verified creation receipts; "
                              "no global lifecycle audit"),
            "comments_by_ticket": comments,
        }
    if roster_errors:
        snapshot["roster_errors"] = roster_errors
    return snapshot


def load_ledger(path, since):
    try:
        ledger = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return new_ledger(since if since is not None else int(time.time()))
    except (OSError, ValueError, RecursionError):
        raise ProbeError("unreadable_activity_ledger") from None
    if not isinstance(ledger, dict) or any(
        type(ledger.get(field)) is not type(initial)
        for field, initial in new_ledger(0).items()
    ):
        raise ProbeError("invalid_activity_ledger")
    if "creation_receipts" in ledger and not isinstance(ledger["creation_receipts"], dict):
        raise ProbeError("invalid_activity_ledger")
    if since is not None and since != ledger["since"]:
        raise ProbeError("different_activity_ledger_start")
    return ledger


def save_ledger(path, ledger):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(ledger, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roster", nargs="?", type=Path)
    parser.add_argument("--process-start", type=int, help="print the birth identity for this PID")
    parser.add_argument("--ledger", type=Path, help="persist sanitized phase evidence to this file")
    parser.add_argument("--since", type=int, help="start of phase as Unix seconds for a new ledger")
    parser.add_argument("--interval", type=int, default=0, help="seconds between snapshots")
    parser.add_argument("--max-pages", type=int, default=5, help="limit pages per snapshot")
    args = parser.parse_args()
    if args.process_start is not None:
        if args.process_start <= 0:
            parser.error("process ID must be positive")
        started = process_start(args.process_start)
        if not started:
            return 1
        print(started)
        return 0
    if args.roster is None or args.interval < 0 or not 1 <= args.max_pages <= 20:
        parser.error("provide a roster, a nonnegative interval and a page limit from 1 to 20")
    cwd = Path.cwd()
    if os.environ.get("GIT_DIR") or any((path / ".git").exists() for path in (cwd, *cwd.parents)):
        parser.error("run from a private state directory outside Git")
    binary = tix_binary()
    ledger = None
    if args.ledger is not None:
        try:
            ledger = load_ledger(args.ledger, args.since)
        except ProbeError as error:
            parser.error(str(error).replace("_", " "))

    def read(*command_args):
        return json_command([binary, *command_args], tix=True)

    while True:
        try:
            config = json.loads(args.roster.read_text(encoding="utf-8"))
            snapshot = observe(config, time.time(), read, args.max_pages, ledger)
            try:
                signer = command([binary, "pubkey"], tix=True)
                snapshot["signer"] = signer if re.fullmatch(r"[a-f0-9]{64}", signer) else None
            except ProbeError:
                snapshot["signer"] = None
            if ledger is not None:
                save_ledger(args.ledger, ledger)
        except (OSError, ValueError, KeyError, AttributeError, TypeError, ProbeError):
            snapshot = {"sampled_at": int(time.time()), "error": "invalid_or_unreadable_roster"}
        print(json.dumps(snapshot, sort_keys=True), flush=True)
        if not args.interval:
            return int("error" in snapshot)
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
