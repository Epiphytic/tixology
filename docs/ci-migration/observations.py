"""Reconcile unsigned listener samples for one isolated shadow trial."""
import argparse
import calendar
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import sys

MAX_BYTES = 64 * 1024 * 1024
FIELDS = ("repository", "head", "tree", "plan_sha256", "ticket", "revision", "platform", "image")
EVENTS = ("assigned", "started", "finished")
SECOND = 10**9
CONTEXT = {
    "event": {"pair", "scenario", "row", "receipt", "offset_ms", "error_ms", "pool",
              "cache", "load", "concurrency", "evidence"},
    "cost": {"rate", "currency", "rate_date", "fx_cad", "fx_source", "estimate", "uncertainty"},
}


def require(condition):
    if not condition:
        raise ValueError("invalid observation")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def parse(line):
    row = json.loads(line.decode("utf8"), object_pairs_hook=unique)
    require(type(row) is dict)
    # Reject nonfinite values and distinguish bool from number in duplicates.
    canonical = json.dumps(row, sort_keys=True, allow_nan=False)
    run, attempt, job = row["run"], row["attempt"], row["job"]
    require(type(run) is str and run and type(job) is str and job)
    require(type(attempt) is int and attempt > 0)
    return (run, attempt, job), row, canonical


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{9}Z", value))
    stamp = datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(stamp.timetuple()) * SECOND + int(value[20:-1])


def measure(pin, rows):
    times = []
    parents = []
    clock = None
    for name in EVENTS:
        if name not in rows:
            continue
        row = rows[name]
        require(name == EVENTS[len(times)] and row["parents"] == parents)
        require(row["lane"] == "shadow" and row["event_id"] == pin["job"]+":"+name)
        require(type(row["revision"]) is int and all(row[k] == pin[k] for k in FIELDS))
        allowed = ("success", "cancelled", "failure") if name == "finished" else ("pending",)
        require(row["outcome"] in allowed)
        require(isinstance(row["clock"], str) and row["clock"])
        require(clock is None or row["clock"] == clock)
        clock = row["clock"]
        wall, mono = timestamp(row["utc"]), row["monotonic_ns"]
        require(type(mono) is int and mono >= 0)
        for earlier, start in times:
            require(wall >= earlier and mono >= start)
            require(abs((wall-earlier)-(mono-start)) <= SECOND//10)
        times.append((wall, mono))
        parents = [row["event_id"]]

    quantity = None
    if "cost" in rows:
        cost = rows["cost"]
        require(cost["unit"] == "slot_second" and cost["resource"] == "listener")
        require(isinstance(cost["meter"], str) and cost["meter"])
        require(clock is None or cost["meter"] == clock)
        quantity, period = cost["quantity"], cost["period"]
        if quantity is None:
            require(period is None)
        else:
            require(type(quantity) in (float, int) and math.isfinite(quantity) and quantity >= 0)
            require(type(period) is list and len(period) == 2)
            start, stop = map(timestamp, period)
            require(stop >= start and abs(stop-start-round(quantity*SECOND)) <= SECOND//10)
            if times:
                require(start == times[0][0] and stop >= times[-1][0])
                require(round(quantity*SECOND) >= times[-1][1]-times[0][1])
    return quantity, [mono for wall, mono in times]


def reconcile(inventory, events, costs):
    pins = {}
    for line in inventory:
        key, pin, _ = parse(line)
        require(key not in pins and type(pin["revision"]) is int and pin["revision"] > 0)
        for field in FIELDS:
            if field != "revision":
                require(type(pin[field]) is str and pin[field])
        for field, pattern in (("head", "[a-f0-9]{40}"), ("tree", "[a-f0-9]{40}"),
                               ("plan_sha256", "[a-f0-9]{64}"), ("image", "sha256:[a-f0-9]{64}")):
            require(re.fullmatch(pattern, pin[field]))
        pins[key] = pin
    require(pins)
    records = {key: {} for key in pins}
    seen = {}
    invalid = set()
    malformed = unmatched = 0
    for source, lines in (("event", events), ("cost", costs)):
        for line in lines:
            try:
                key, row, canonical = parse(line)
            except (ValueError, KeyError, RecursionError):
                malformed += 1
                continue
            if key not in pins:
                unmatched += 1
                continue
            name = row.get("event") if source == "event" else "cost"
            if (row.get("system") != "tix" or type(row.get("version")) is not int
                    or not CONTEXT[source].issubset(row)
                    or not isinstance(row.get("gap"), str) or not row["gap"].strip()
                    or row["version"] != 1 or (source == "event" and name not in EVENTS)
                    or seen.setdefault((key, name), canonical) != canonical):
                invalid.add(key)
                continue
            records[key][name] = row

    outcomes = Counter()
    partial = missing = known = startup = runner = 0
    slots = []
    for key, rows in records.items():
        if key in invalid:
            continue
        if not rows:
            missing += 1
            continue
        try:
            quantity, times = measure(pins[key], rows)
        except (KeyError, ValueError, OverflowError, TypeError):
            invalid.add(key)
            continue
        if quantity is not None:
            slots.append(quantity)
            known += 1
        if len(times) == 3:
            outcomes[rows["finished"]["outcome"]] += 1
            startup += times[1]-times[0]
            runner += times[2]-times[1]
        else:
            partial += 1
    return dict(expected=len(pins), missing=missing, partial=partial, invalid=len(invalid),
                malformed=malformed, unmatched=unmatched, outcomes=dict(outcomes),
                complete_chains=sum(outcomes.values()), unknown_slots=len(pins)-known,
                known_slot_seconds=math.fsum(slots), reservation_to_runner_seconds=startup/SECOND,
                runner_seconds=runner/SECOND)


def read(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES+1)
    require(len(data) <= MAX_BYTES)
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("inventory_sha256")
    args = parser.parse_args()
    try:
        raw = read(args.inventory)
        require(sha256(raw).hexdigest() == args.inventory_sha256)
        report = reconcile(raw.splitlines(), read(args.snapshot/"shadow-events.jsonl").splitlines(),
                           read(args.snapshot/"shadow-costs.jsonl").splitlines())
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    except (OSError, ValueError, KeyError, RecursionError, OverflowError):
        sys.exit("Check the inventory, its SHA-256 and the two listener snapshot files.")
