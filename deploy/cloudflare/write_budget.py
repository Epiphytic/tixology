"""Estimate account Durable Object SQL write costs from read-only Cloudflare analytics."""

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time
import urllib.request


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp(value):
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def query(d):
    start, end = iso(d["start"]), iso(d["asof"])
    scope = f",namespaceId:{json.dumps(d['namespace'])},name:{json.dumps(d['name'])}"

    def series(alias, since, dimensions, filters):
        return (
            f"{alias}:durableObjectsPeriodicGroups(limit:100,filter:"
            f'{{datetime_geq:"{since}",datetime_lt:"{end}"{filters}}})'
            f"{{dimensions{{{dimensions}}} sum{{rowsWritten}}}}"
        )

    return (
        "query($account:String!){viewer{accounts(filter:{accountTag:$account}){"
        + series("allDays", start, "date", "")
        + series("projectDays", start, "date", scope)
        + series("recent", iso(d["asof"] - 3600), "datetimeFiveMinutes", scope)
        + "}}}"
    )


def collect(d, publish_times):
    token = os.environ["CLOUDFLARE_API_TOKEN"]
    body = dict(
        query=query(d), variables=dict(account=os.environ["CLOUDFLARE_ACCOUNT_ID"])
    )
    request = urllib.request.Request(
        "https://api.cloudflare.com/client/v4/graphql",
        data=json.dumps(body).encode(),
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "User-Agent": "tixology-write-budget",
        },
    )
    before = time.monotonic()
    with urllib.request.urlopen(request, timeout=25) as response:
        payload = response.read()
    decoded = json.loads(payload)
    if decoded.get("errors") or not decoded.get("data"):
        raise ValueError(
            "analytics unavailable, check Account Analytics Read permission and query window"
        )
    (account,) = decoded["data"]["viewer"]["accounts"]

    def totals(key, dimension):
        rows = account[key]
        if len(rows) >= 100:
            raise ValueError("possible truncation")
        values = {}
        for row in rows:
            count = row["sum"]["rowsWritten"]
            when = row["dimensions"][dimension]
            if type(count) is not int or count < 0 or when in values:
                raise ValueError("invalid analytics row")
            values[when] = count
        return values

    days = totals("allDays", "date")
    project = totals("projectDays", "date")
    recent = totals("recent", "datetimeFiveMinutes")
    today = iso(d["asof"] - 1)[:10]
    return dict(
        d,
        account=sum(days.values()),
        today=days.get(today, 0),
        project=sum(project.values()),
        project_today=project.get(today, 0),
        rate=sum(recent.values()),
        last_bucket=max(recent, default=None),
        near_publication=sum(
            count
            for when, count in recent.items()
            if any(stamp(when) - 600 <= t < stamp(when) + 900 for t in publish_times)
        ),
        collection_ms=round((time.monotonic() - before) * 1000, 1),
        response_bytes=len(payload),
    )


def report(d, now, allowance, thresholds, hourly):
    if not (
        d["start"] < d["asof"] < d["end"]
        and allowance > 0
        and hourly > 0
        and thresholds
        and all(0 < t <= 100 for t in thresholds)
        and 0 <= d["project_today"] <= d["project"] <= d["account"]
        and d["project_today"] <= d["today"] <= d["account"]
        and d["rate"] >= 0
    ):
        raise ValueError("invalid billing period, usage or thresholds")
    result = dict(
        d,
        billing="unavailable (analytics only, no billing permission assumed)",
        allowance=allowance,
        estimated_overage_usd=None,
        projected_overage_usd=None,
    )
    if not 0 <= now - d["asof"] <= 1800:
        return dict(result, alerts=["stale"])
    idle = "last_bucket" in d and (
        not d["last_bucket"] or now - stamp(d["last_bucket"]) > 1800
    )

    def cost(rows):
        return (max(0, rows - allowance) + 999999) // 1000000

    used = d["account"]
    elapsed = d["asof"] - d["start"]
    projected = (used * (d["end"] - d["start"]) + elapsed - 1) // elapsed
    alerts = [
        f"threshold-{t}" for t in sorted(set(thresholds)) if used * 100 >= t * allowance
    ]
    if idle:
        alerts.append("idle-or-stale")
    if elapsed < 3600:
        projected = None
    elif projected > allowance:
        alerts.append("projected")
    if d["rate"] >= hourly:
        alerts.append(
            "rate-near-publication" if d.get("near_publication", 0) else "rate"
        )
    return dict(
        result,
        estimated_overage_usd=cost(used),
        projected_overage_usd=cost(projected) if projected is not None else None,
        projected_rows=projected,
        alerts=alerts,
    )


def select(r, previous):
    scope = [
        r[k] for k in ("start", "end", "environment", "name", "namespace", "allowance")
    ]
    if (
        not isinstance(previous, dict)
        or not isinstance(previous.get("seen"), list)
        or not all(isinstance(x, str) for x in previous["seen"])
    ):
        previous = {}
    seen = set(previous["seen"]) if previous.get("scope") == scope else set()
    current = set(r["alerts"])
    sticky = {x for x in seen if x.startswith("threshold-")}
    return sorted(current - seen), dict(scope=scope, seen=sorted(sticky | current))


def monitor(args):
    now = int(time.time())
    asof = now // 300 * 300 - 300
    start, end = stamp(args.start + "T00:00:00Z"), stamp(args.end + "T00:00:00Z")
    if not start < asof < end or end - start > 32 * 86400:
        raise ValueError("supply current UTC billing dates, end exclusive")
    if not re.fullmatch("[0-9a-f]{32}", args.namespace):
        raise ValueError("use the verified namespace ID")
    d = dict(
        start=start,
        end=end,
        asof=asof,
        environment=args.environment,
        namespace=args.namespace,
        name=args.project,
    )
    state = args.state
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (
        state.is_symlink()
        or state.stat().st_uid != os.geteuid()
        or state.stat().st_mode & 0o077
    ):
        raise ValueError("use a private local state directory")
    key = hashlib.sha256(
        json.dumps(
            [
                os.environ["CLOUDFLARE_ACCOUNT_ID"],
                args.environment,
                args.namespace,
                args.project,
            ]
        ).encode()
    ).hexdigest()
    path = state / key
    with (state / (key + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        usage = collect(d, args.publish_time)
        r = report(
            usage, now, args.allowance, args.threshold or [70, 90, 100], args.hourly
        )
        try:
            previous = json.loads(path.read_bytes()) if path.exists() else {}
        except (ValueError, UnicodeError):
            previous = {}
            r["state_warning"] = "unreadable suppression state, alerts rearmed"
        r["new_alerts"], value = select(r, previous)
        print(json.dumps(r, sort_keys=True), flush=True)
        if value != previous:
            with tempfile.NamedTemporaryFile(dir=state, delete=False) as out:
                tmp = Path(out.name)
                try:
                    out.write(json.dumps(value).encode())
                    out.flush()
                    os.fsync(out.fileno())
                    os.replace(tmp, path)
                finally:
                    tmp.unlink(missing_ok=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--environment", choices=["dev", "prod"], required=True)
    p.add_argument("--namespace", required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--start", required=True, help="UTC cycle start YYYY-MM-DD")
    p.add_argument("--end", required=True, help="UTC exclusive end YYYY-MM-DD")
    p.add_argument("--state", type=Path, required=True)
    p.add_argument("--allowance", type=int, default=50000000)
    p.add_argument("--threshold", action="append", type=int)
    p.add_argument("--hourly", type=int, default=500000)
    p.add_argument(
        "--publish-time",
        action="append",
        type=int,
        default=[],
        help="Unix publication time",
    )
    try:
        monitor(p.parse_args())
    except (KeyError, ValueError, TypeError, OSError) as exc:
        p.exit(
            2,
            "Write analytics unavailable. Check dates, state and Account Analytics Read. "
            f"Billing data unavailable. Error type {type(exc).__name__}.\n",
        )
