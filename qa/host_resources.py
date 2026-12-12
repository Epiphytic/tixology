"""Bounded, opt-in process sampling for sequential disposable QA hosts."""
from contextlib import contextmanager
import gzip
import os
from pathlib import Path
import re
import subprocess
import sys
from threading import Event, Thread
from typing import NamedTuple

INTERVAL = 0.05
RESOLUTION = 10 if sys.platform == "darwin" else 1000


class Process(NamedTuple):
    parent: int
    birth: str
    name: str
    cpu: int
    rss: int


def cpu_ms(value):
    # BSD minutes:seconds.centiseconds, procps [days-]hours:minutes:seconds.
    match = re.fullmatch(r"(?:(?:(\d+)-)?(\d+):)?(\d+):([0-5]\d)(?:\.(\d\d))?", value)
    if not match:
        raise ValueError("invalid ps CPU time")
    days, hours, minutes, seconds, hundredths = map(int, match.groups("0"))
    return (((days * 24 + hours) * 60 + minutes) * 60 + seconds) * 1000 + hundredths * 10


def parse(text):
    result = {}
    for line in text.splitlines():
        try:
            pid, parent, rss, cpu, *rest = line.split(None, 9)
            birth = " ".join(rest[:5])
            if (len(rest) != 6 or not re.fullmatch(r"\w{3} \w{3} \d{1,2} \d\d:\d\d:\d\d \d{4}", birth)
                    or int(pid) in result):
                raise ValueError
            result[int(pid)] = Process(int(parent), birth, os.path.basename(rest[5]), cpu_ms(cpu), int(rss))
        except ValueError:
            raise ValueError("malformed ps sample") from None
    if not result:
        raise ValueError("empty ps sample")
    return result


def snapshot():
    text = subprocess.check_output(["ps", "-axww", "-o", "pid=,ppid=,rss=,time=,lstart=,comm="],
                                   env={**os.environ, "LC_ALL": "C"}, text=True, errors="replace", timeout=5)
    return parse(text)


def targets(table, existing, executable):
    # Only a new direct child may anchor this sequential fixture's subtree.
    found = {}
    roots = set()
    for pid, process in table.items():
        if process.name != executable:
            continue
        chain = []
        while pid in table and pid not in existing:
            entry = table[pid]
            identity = (pid, entry.birth)
            if identity in chain:
                raise ValueError("invalid process ancestry")
            chain.append(identity)
            if entry.parent == os.getpid():
                if process.rss <= 0:
                    raise ValueError("missing host RSS")
                roots.add(pid)
                found[tuple(chain)] = process
                break
            pid = entry.parent
    if len(roots) != 1:
        raise ValueError("missing or ambiguous fixture process")
    return found


@contextmanager
def observed(fixture, label, report, phase):
    existing = set(snapshot())
    name = "workerd" if label == "workerd" else "tixology-native"
    previous = {}
    total = peak = samples = 0
    stop = Event()
    failure = None

    def sample():
        nonlocal previous, total, peak, samples
        current = targets(snapshot(), existing, name)
        if previous:
            if current.keys() != previous.keys():
                raise ValueError("fixture process changed")
            for key, process in current.items():
                delta = process.cpu - previous[key].cpu
                if delta < 0:
                    raise ValueError("fixture CPU regressed")
                total += delta
        previous = current
        peak = max(peak, sum(p.rss for p in current.values()))
        samples += 1

    def poll():
        nonlocal failure
        try:
            while not stop.wait(INTERVAL):
                sample()
        except Exception as error:
            failure = error

    with fixture as origin:
        sample()
        thread = Thread(target=poll, name="fixture-rss")
        thread.start()
        try:
            yield origin
        finally:
            stop.set()
            thread.join()
        if failure:
            raise failure
        sample()
        report[phase] = dict(observed_process_cpu_ms=total, peak_rss_kib=peak,
                             samples=samples, cpu_resolution_ms=RESOLUTION)


def worker_gzip(bundle):
    modules = ("index.js", "index_bg.wasm", "worker/shim.mjs")
    return sum(len(gzip.compress((bundle / module).read_bytes(), mtime=0)) for module in modules)


def bundle_sizes(config, baseline):
    import tomllib
    config = config or Path(__file__).resolve().parents[1] / "crates/worker/wrangler.toml"
    main = config.parent / tomllib.loads(config.read_text())["main"]
    if main.parts[-2:] != ("worker", "shim.mjs"):
        raise ValueError("expected worker-build entry point")
    current = worker_gzip(main.parent.parent)
    result = {"worker_gzip_bytes": current}
    if baseline:
        previous = worker_gzip(baseline)
        result.update(baseline_worker_gzip_bytes=previous, worker_gzip_delta_bytes=current - previous)
    return result
