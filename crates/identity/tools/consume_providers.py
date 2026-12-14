#!/usr/bin/env python3
"""Consume pinned provider evidence and report local gate eligibility."""

import argparse
from base64 import b64encode
from contextlib import closing
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from provider_model import (
    MAX_JSON, Observation, canonical, digest, fields, hex_id, instant, number, read_json, token,
)

MAX_REQUEST = 128 * 1024
GITHUB_API = "https://api.github.com/"

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def github_get(route):
    client = build_opener(ProxyHandler({}), NoRedirect())
    request = Request(GITHUB_API + route, headers={"Accept": "application/vnd.github+json",
                                                   "X-GitHub-Api-Version": "2022-11-28",
                                                   "User-Agent": "tixology-provider-evidence"})
    with client.open(request, timeout=10) as response:
        return response.read(MAX_JSON + 1)


def check_context(context):
    fields(context, ("project", "ticket", "revision", "repository", "base", "head", "artifact_sha256",
                     "artifact_event", "workflow_digest", "policy_digest", "configuration_sha256",
                     "inputs_sha256", "environment"))
    for name in ("project", "ticket", "environment"):
        token(context[name], name)
    repo = token(context["repository"], "repository")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*", repo):
        raise ValueError("invalid repository")
    number(context["revision"], "revision")
    for name in ("base", "head"):
        hex_id(context[name], (40, 64), name)
    for name in ("artifact_sha256", "artifact_event", "workflow_digest", "policy_digest",
                 "configuration_sha256", "inputs_sha256"):
        hex_id(context[name], (64,), name)


def check_actions(ref):
    fields(ref, ("run_id", "attempt", "workflow_id", "workflow_path", "jobs"))
    for name in ("run_id", "attempt", "workflow_id"):
        number(ref[name], name)
    if not re.fullmatch(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml", token(ref["workflow_path"], "workflow path")):
        raise ValueError("invalid workflow path")
    if not isinstance(ref["jobs"], list) or not 1 <= len(ref["jobs"]) <= 100:
        raise ValueError("jobs must name 1 to 100 exact job IDs")
    for job in ref["jobs"]:
        fields(job, ("id", "name"))
        number(job["id"], "job ID")
        token(job["name"], "job name")
    if len({job["id"] for job in ref["jobs"]}) != len(ref["jobs"]):
        raise ValueError("duplicate requested job ID")


def check_provider(binding, fallback=False):
    names = ("id", "kind", "grant", "max_age_seconds", "reference")
    fields(binding, names if fallback else (*names, "mode"), () if fallback else ("fallback",))
    token(binding["id"], "provider ID")
    token(binding["grant"], "provider grant")
    number(binding["max_age_seconds"], "maximum age")
    if binding["kind"] == "actions":
        check_actions(binding["reference"])
    else:
        from provider_reports import check_reference
        check_reference(binding["kind"], binding["reference"])
    if fallback:
        return
    mode = binding["mode"]
    if mode not in ("disabled", "advisory", "preferred", "required"):
        raise ValueError("unsupported provider mode")
    if ("fallback" in binding) != (mode == "preferred"):
        raise ValueError("an explicit fallback is required only for preferred providers")
    if mode == "preferred":
        check_provider(binding["fallback"], fallback=True)
        if binding["fallback"]["id"] == binding["id"]:
            raise ValueError("fallback must identify a separate provider binding")


def actions(context, ref, transport, originals):
    repo = context["repository"]
    route = f"repos/{repo}/actions/runs/{ref['run_id']}/attempts/{ref['attempt']}"

    def fetch(endpoint):
        data = transport(endpoint)
        originals.append((endpoint, data))
        return read_json(data)

    run = fetch(route)
    for name in ("id", "run_attempt", "workflow_id"):
        number(run[name], name)
    expected = {"id": ref["run_id"], "run_attempt": ref["attempt"], "workflow_id": ref["workflow_id"],
                "path": ref["workflow_path"], "head_sha": context["head"]}
    if any(run[name] != value for name, value in expected.items()) or run["repository"]["full_name"] != repo:
        return Observation("invalid", "Actions producer, revision or attempt does not match")
    if run["status"] != "completed":
        return Observation("missing", "Actions run attempt has not completed")
    page = fetch(route + "/jobs?per_page=100")
    if (not isinstance(page["jobs"], list) or type(page["total_count"]) is not int
        or page["total_count"] != len(page["jobs"]) or page["total_count"] > 100):
        return Observation("failed", "too many jobs or incomplete Actions job page")
    indexed = {number(job["id"], "job ID"): job for job in page["jobs"]}
    if len(indexed) != len(page["jobs"]):
        return Observation("invalid", "duplicate Actions job identity")
    job_records = []
    completed = []
    terminal = {"success", "failure", "neutral", "cancelled", "skipped", "timed_out",
                "action_required", "stale", "startup_failure"}
    for expected_job in sorted(ref["jobs"], key=lambda item: item["id"]):
        job = indexed.get(expected_job["id"])
        if job is None:
            return Observation("missing", "required Actions job is absent")
        if (job["name"], number(job["run_id"], "job run"),
            number(job["run_attempt"], "job run attempt"), job["head_sha"]) != (
            expected_job["name"], ref["run_id"], ref["attempt"], context["head"]
        ):
            return Observation("invalid", "Actions job is for a different producer, revision or attempt")
        if job["status"] != "completed" or job["conclusion"] is None:
            return Observation("missing", "required Actions job is unfinished")
        if job["conclusion"] not in terminal:
            return Observation("invalid", "unrecognized Actions job conclusion")
        completed.append(instant(job["completed_at"]))
        job_records.append({"id": job["id"], "name": job["name"], "conclusion": job["conclusion"]})
    if run["conclusion"] not in terminal:
        return Observation("invalid", "unrecognized Actions run conclusion")
    positive = run["conclusion"] == "success" and all(job["conclusion"] == "success" for job in job_records)
    return Observation("positive" if positive else "negative", "completed pinned Actions checks",
                       min(completed), summary={"kind": "source_check", "run_id": ref["run_id"],
                                                "attempt": ref["attempt"], "head": context["head"],
                                                "conclusion": run["conclusion"], "jobs": job_records})


def cache_open(path):
    path = Path(path)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise ValueError("evidence cache must be a private regular file owned by the caller")
    finally:
        os.close(fd)
    return sqlite3.connect(path, timeout=30, isolation_level=None)


def assign_review_credit(db, context, result, observation_key, operation, eligible_mode):
    if not result.review_credit or not eligible_mode:
        return replace(result, review_credit=False)
    decision_scope = {name: value for name, value in context.items()
                      if name not in ("configuration_sha256", "inputs_sha256")}
    # Earlier preview assignments could have come from an operation mismatch.
    credit_key = digest(canonical([2, decision_scope, result.summary["signer"]]))
    db.execute("INSERT OR IGNORE INTO review_assignments VALUES (?, ?, ?)",
               (credit_key, operation, observation_key))
    assignment = db.execute("SELECT operation_id, observation_key FROM review_assignments WHERE credit_key = ?",
                            (credit_key,)).fetchone()
    return replace(result, review_credit=assignment == (operation, observation_key))


def collect(db, context, binding, now, transport, verifier, operation, eligible_mode=True):
    from provider_reports import verify_report

    # Preserve existing source observations but reverify earlier unbound review entries.
    cache_version = 3 if binding["kind"] == "review" else 2
    key = digest(canonical([cache_version, context, binding]))
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute("SELECT outcome, evidence FROM evidence WHERE cache_key = ? AND observed_at <= ? AND expiry > ?",
                         (key, now, now)).fetchone()
        if row is not None:
            observation = Observation(**json.loads(row[0]))
            sources = json.loads(row[1])
            if binding["kind"] == "review" and (
                observation.summary.get("operation_id") != operation
                or observation.summary.get("action") != binding["reference"]["action"]
            ):
                return Observation("invalid", "cached review applies to a different operation or action"), sources, True
            replay = assign_review_credit(db, context, observation, key, operation, eligible_mode)
            return replay, sources, True
        originals = []
        try:
            if binding["kind"] == "actions":
                result = actions(context, binding["reference"], transport, originals)
            else:
                result = verify_report(context, binding, operation, now, verifier, originals)
        except (FileNotFoundError, HTTPError) as error:
            missing = not isinstance(error, HTTPError) or error.code == 404
            result = Observation("missing" if missing else "failed", "provider input not available")
        except (OSError, URLError):
            result = Observation("failed", "provider could not be reached")
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
            result = Observation("invalid", "provider response or its verification was invalid")
        sources = [{"reference": name, "sha256": digest(data)} for name, data in originals]
        if result.outcome in ("positive", "negative"):
            expiry = min(result.observed_at + binding["max_age_seconds"], result.expires_at or 2**63 - 1, 2**63 - 1)
            if not result.observed_at <= now < expiry:
                return Observation("stale", "provider evidence is outside its freshness window"), sources, False
            result = replace(result, expires_at=expiry)
            db.execute("DELETE FROM evidence WHERE expiry <= ?", (now,))
            db.execute("INSERT OR REPLACE INTO evidence VALUES (?, ?, ?, ?, ?, ?)",
                       (key, result.observed_at, expiry, canonical(asdict(result)), canonical(sources),
                        canonical([b64encode(data).decode() for _, data in originals])))
            result = assign_review_credit(db, context, result, key, operation, eligible_mode)
        return result, sources, False
    except BaseException:
        db.execute("ROLLBACK")
        raise
    finally:
        if db.in_transaction:
            db.execute("COMMIT")


def consume(request, cache, now, transport=github_get, verifier=None):
    fields(request, ("format_version", "operation_id", "context", "providers"), ("assignment",))
    if type(request["format_version"]) is not int or request["format_version"] != 1:
        raise ValueError("unsupported provider request format")
    operation = token(request["operation_id"], "operation ID")
    assignment = request.get("assignment")
    if "assignment" in request:
        fields(assignment, ("generation", "lock_digest"))
        for key in ("generation", "lock_digest"):
            hex_id(assignment[key], (64,), key)
    number(now, "current Unix second")
    context = request["context"]
    check_context(context)
    bindings = request["providers"]
    if not isinstance(bindings, list) or not bindings:
        raise ValueError("at least one provider binding is required")
    for binding in bindings:
        check_provider(binding)
    identities = [item["id"] for binding in bindings for item in (binding, binding.get("fallback")) if item is not None]
    if len(set(identities)) != len(identities):
        raise ValueError("duplicate provider ID")
    rows = []
    with closing(cache_open(cache)) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS evidence (
            cache_key TEXT PRIMARY KEY, observed_at INTEGER NOT NULL, expiry INTEGER NOT NULL,
            outcome TEXT NOT NULL, evidence TEXT NOT NULL, originals BLOB NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS review_assignments (
            credit_key TEXT PRIMARY KEY, operation_id TEXT NOT NULL, observation_key TEXT NOT NULL)""")
        for binding in bindings:
            mode = binding["mode"]
            result, sources, hit = (Observation("disabled", "disabled by policy"), [], False) if mode == "disabled" else collect(db, context, binding, now, transport, verifier, operation, mode != "advisory")
            row = {"id": binding["id"], "mode": mode, "grant": binding["grant"], **asdict(result),
                   "evidence": sources, "cache_hit": hit}
            if mode == "preferred" and result.outcome in ("missing", "stale", "failed"):
                fallback = binding["fallback"]
                result, sources, hit = collect(db, context, fallback, now, transport, verifier, operation)
                row["fallback"] = {"id": fallback["id"], "grant": fallback["grant"], **asdict(result),
                                   "evidence": sources, "cache_hit": hit}
            usable = result.outcome == "positive" and (
                result.summary.get("kind") != "independent_review" or result.review_credit
            )
            row["eligible"] = mode in ("disabled", "advisory") or usable
            rows.append(row)
    report = {"format_version": 1, "operation_id": operation, "context": context,
              "eligible": all(row["eligible"] for row in rows), "execution_authorized": False, "providers": rows}
    if assignment is not None:
        report["assignment"] = assignment
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("request", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--now", type=int, default=int(time.time()))
    parser.add_argument("--decision-verifier", help="path to the built tixology-sign verifier")
    args = parser.parse_args()
    try:
        with args.request.open("rb") as source:
            request = source.read(MAX_REQUEST + 1)
        if len(request) > MAX_REQUEST:
            raise ValueError("provider request exceeds size limit")
        report = consume(read_json(request), args.cache, args.now, verifier=args.decision_verifier)
        print(canonical(report).decode())
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"provider evidence: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
