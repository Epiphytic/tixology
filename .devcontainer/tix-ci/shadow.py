"""Private, unsigned benchmark samples from one serial listener."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import stat
import sys
import time
import uuid

MAX_BYTES = 64 * 1024 * 1024
CLOCK = uuid.uuid4().hex


def append(path, row):
    data = (json.dumps(row, sort_keys=True, allow_nan=False)+"\n").encode()
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, 0o600), "r+b", buffering=0) as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise PermissionError()
        if info.st_size and os.pread(stream.fileno(), 1, info.st_size-1) != b"\n":
            data = b"\n"+data
        if info.st_size + len(data) > MAX_BYTES or stream.write(data) != len(data):
            raise OSError()


def utc(ns):
    seconds, nanos = divmod(ns, 10**9)
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")+f".{nanos:09d}Z"


def export(root, offer, marks, result):
    req, assignment = offer["request"], offer["assignment"]
    binding = assignment["binding"]
    key = dict(system="tix", run=req["request_id"], attempt=offer["attempt"], job=assignment["run"])
    quantity = period = None
    gap = "No invoice, rate, allocation or FX data"
    if "released" in marks and "assigned" in marks:
        wall, start = marks["assigned"]
        end, stop = marks["released"]
        if stop >= start and abs((end-wall)-(stop-start)) <= 100_000_000:
            quantity = (stop-start)/1e9
            period = [utc(wall), utc(end)]
        else:
            gap += ". Clock discontinuity"
    else:
        gap += ". Incomplete reservation interval"
    try:
        append(root/"shadow-costs.jsonl", dict(**key, version=1, resource="listener",
               unit="slot_second", quantity=quantity, period=period, meter=CLOCK,
               rate=None, currency=None, rate_date=None, fx_cad=None, fx_source=None,
               estimate=True, uncertainty=None, gap=gap))
    except OSError:
        warn()
    parents = []
    for event in ("assigned", "started", "finished"):
        if event not in marks:
            break
        wall, mono = marks[event]
        event_id = key["job"]+":"+event
        outcome = "pending"
        if event == "finished":
            outcome = {"passed":"success", "cancelled":"cancelled"}.get(result, "failure")
        row = dict(**key, version=1, lane="shadow", pair=None, scenario=None,
                   row=None, receipt=None, event=event, parents=parents, outcome=outcome,
                   event_id=event_id, utc=utc(wall), monotonic_ns=mono, clock=CLOCK,
                   offset_ms=None, error_ms=None, pool=None, platform=binding["platform"],
                   image=binding["image"], cache=None, load=None, concurrency=None, evidence=None)
        for field in ("repository","head","tree","plan_sha256","ticket","revision"):
            row[field] = req.get(field)
        row["gap"] = ("Local reservation and dispatch only. No eligibility or guest start. Missing "
                      + ", ".join(k for k,v in row.items() if v is None))
        append(root/"shadow-events.jsonl", row)
        parents = [event_id]


@contextmanager
def observe(root, offer, enabled):
    marks = {}
    result = None

    def mark(event, outcome=None):
        nonlocal result
        if enabled:
            try:
                marks[event] = time.time_ns(), time.monotonic_ns()
                if event == "finished":
                    result = outcome
            except Exception:
                pass

    try:
        yield mark
    finally:
        if enabled:
            try:
                export(root, offer, marks, result)
            except Exception:
                warn()


def warn():
    try:
        print("Incomplete CI shadow telemetry. Check permissions and rotate state logs.", file=sys.stderr)
    except (ValueError, OSError):
        pass
