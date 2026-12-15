"""Deliver current new and critical memory through the private notification ledger."""

import json
import sqlite3
import subprocess
from time import monotonic

from notification_delivery import Change, LedgerCapacityError

FORMAT = "memory-delivery-eligibility-v1"
REASONS = {"critical", "brand_new", "explicit_new", "score_threshold"}
POLICY_LIMITS = {"threshold": (1, 100), "decay_per_day": (1, 100),
                 "brand_new_seconds": (0, 86400)}
MAX_EVIDENCE = 4
MAX_EVIDENCE_BYTES = 256
IDENTITY = ("id", "meaningful_revision", "meaningful_at", "origin_session",
            "revision_session", "criticality")
PROVENANCE = ("published_at", "meaningful_at", "meaningful_revision",
              "origin_session", "revision_session")
PAGE_SIZE = 16
MAX_CONTEXT_BYTES = 24 * 1024
MIN_DELIVERY_SECONDS = 0.25
OPTIONAL_FAILURES = (OSError, ValueError, TypeError, KeyError, AttributeError,
                     sqlite3.Error, subprocess.SubprocessError, LedgerCapacityError)


def delivery_policy(raw):
    if raw is None:
        return None
    if len(raw) > 256:
        raise ValueError("invalid memory delivery policy")
    policy = json.loads(raw)
    if not isinstance(policy, dict):
        raise ValueError("invalid memory delivery policy")
    for field, value in policy.items():
        limits = POLICY_LIMITS.get(field)
        if limits is None or type(value) is not int or not limits[0] <= value <= limits[1]:
            raise ValueError("invalid memory delivery policy")
    return policy


def query_with_policy(body, policy):
    return body if policy is None else {**body, "policy": policy}


def eligibility(request, body, expected_session=None):
    result = request("learn", "eligible", "--json", "-", body=body)
    if (result.get("format") != FORMAT or not isinstance(result.get("candidates"), list)
            or len(result["candidates"]) > PAGE_SIZE
            or expected_session is not None and result["session"] != expected_session):
        raise ValueError("invalid memory eligibility response")
    return result


def same_change(first, second):
    return all(first[field] == second.get(field) for field in IDENTITY)


def authorized_record(request, audience, scope, candidate, policy):
    record = request("learn", "read", candidate["id"], "--json")
    if (record.get("format") != "memory-v1" or not same_change(candidate, record)
            or not isinstance(record.get("body"), str) or not record["body"].strip()
            or not isinstance(record.get("evidence"), list)):
        return None
    recheck = query_with_policy({"scope": scope, "ids": [candidate["id"]]}, policy)
    current = eligibility(request, recheck, audience.session)
    if len(current["candidates"]) != 1:
        return None
    selected = current["candidates"][0]
    if selected.get("reason") not in REASONS or not same_change(candidate, selected):
        return None
    notice = {field: record[field] for field in (*PROVENANCE, "id", "body", "criticality")}
    notice["evidence"] = [ref for ref in record["evidence"]
                          if isinstance(ref, str) and len(ref.encode()) <= MAX_EVIDENCE_BYTES][:MAX_EVIDENCE]
    notice["reason"] = selected["reason"]
    return notice if len(json.dumps(notice, ensure_ascii=False).encode()) <= MAX_CONTEXT_BYTES else None


def delivery_budget_available(deadline):
    return deadline - monotonic() >= MIN_DELIVERY_SECONDS


def deliver_page(ledger, audience, scope, after, request, *, deadline, page=None, policy=None):
    """Consume one page, pausing its cursor while any candidate still needs a read."""
    if page is None:
        body = {"scope": scope, "page_size": PAGE_SIZE}
        if after is not None:
            body["after"] = after
        page = eligibility(request, query_with_policy(body, policy), audience.session)
    if not delivery_budget_available(deadline):
        return [], after
    next_cursor = page["next_cursor"]
    if next_cursor is not None and (
        not isinstance(next_cursor, str) or not next_cursor or after is not None and next_cursor <= after
    ):
        raise ValueError("invalid memory eligibility cursor")
    pending = False
    for candidate in page["candidates"]:
        if candidate.get("reason") not in REASONS:
            continue
        change = Change("memory", candidate["id"], candidate["meaningful_revision"],
                        candidate.get("origin_session"), candidate.get("revision_session"))
        notice = None
        attempted = False

        def authorize(_audience, _change, _expires_at):
            nonlocal notice, attempted
            attempted = True
            try:
                notice = authorized_record(request, audience, scope, candidate, policy)
            except OPTIONAL_FAILURES:
                return False
            return notice is not None

        # The ledger uses wall time for its durable retry window. Check the
        # hook's separate monotonic deadline before reserving an attempt.
        if not delivery_budget_available(deadline):
            return [], after
        receipt = ledger.offer(audience, change, authorize)
        if receipt:
            ledger.confirm(audience, receipt)
            # Revisit this page on the next hook. Previously offered changes are
            # skipped by the shared ledger before reading any memory body.
            return [notice], after
        if attempted:
            return [], after
        pending |= ledger.retry_at(audience, change) is not None
    return [], after if pending or not delivery_budget_available(deadline) else next_cursor
