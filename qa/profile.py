"""Compare signed HTTP reads and writes on fresh local native and Worker hosts."""
import argparse
import http.client
import json
import math
import os
import platform
import statistics
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from pathlib import Path

from run import ROOT, native, suite_worker

SECRET = f"{1:064x}"  # Disposable fixture operator, used only on loopback.


def profile_tasks(call, count):
    ranks = []
    for i in range(count + 1):
        node_id = f"task{i}"
        priority = i % 256
        call("POST", "/nodes", {
            "id": node_id, "path": f"/task/{i:08d}/", "title": node_id, "priority": priority,
        }, 201)
        ranks.append((-priority, i))
    ordered = [f"task{i}" for _, i in sorted(ranks)]

    _, first_page = call("GET", "/tasks/ready", None, 200)
    assert [task["id"] for task in first_page] == ordered[:100]
    if len(ordered) > 100:
        _, second_page = call("GET", "/tasks/ready?after=" + first_page[-1]["path"], None, 200)
        assert [task["id"] for task in second_page] == ordered[100:200]

    print(f"task queue workload: {len(ordered)} tasks, {min(len(ordered), 256)} priority levels", flush=True)
    measurements = {"ready page": [], "claim-next": [], "heartbeat": [], "complete": []}
    for i, expected in enumerate(ordered):
        ready_time, page = call("GET", "/tasks/ready", None, 200)
        assert [task["id"] for task in page] == ordered[i:i + 100]
        claimed, lease = call("POST", "/tasks/claim-next", {"lease_seconds": 30}, 200)
        node_id = lease["task"]["id"]
        if node_id != expected:
            raise RuntimeError(f"unexpected claim order: {node_id}")
        task = f"/tasks/{node_id}"
        renewed, _ = call("POST", task + "/heartbeat", {"lease_seconds": 30, "token": lease["token"]}, 200)
        completed, _ = call("POST", task + "/complete", {"token": lease["token"]}, 200)
        if i:
            measurements["ready page"].append(ready_time)
            measurements["claim-next"].append(claimed)
            measurements["heartbeat"].append(renewed)
            measurements["complete"].append(completed)
    return measurements


def profile_phase_acceptance(call, count):
    call("POST", "/phases", {"id": "producer", "path": "/task/producer/"}, 201)
    measurements = {"phase claim-next": [], "phase ready page": [], "phase accept (100 tasks)": []}
    queue_sizes = {
        "blocked": max(3 * count, 101),
        "released": max(count + 1, 101),
    }
    for phase, size in queue_sizes.items():
        branch = f"/task/{phase}/"
        call("POST", "/phases", {"id": phase, "path": branch}, 201)
        call("POST", f"/phases/{phase}/prerequisites", {"phase": "producer"}, 201)
        ids = []
        for i in range(size):
            task = f"{phase}-{i:08d}"
            ids.append(task)
            call("POST", "/nodes", {"id": task, "path": f"{branch}{i:08d}/", "title": task}, 201)
        call("POST", f"/phases/{phase}/accept", {"tasks": ids[:101]}, 400)
        for offset in range(0, size, 100):
            batch = ids[offset:offset + 100]
            took, response = call("POST", f"/phases/{phase}/accept", {"tasks": batch}, 200)
            assert len(response["tasks"]) == len(batch)
            if len(batch) == 100:
                measurements["phase accept (100 tasks)"].append(took)
    revision = "a" * 40
    call("POST", "/phases/producer/progress", {
        "expected_revision": None, "revision": revision,
        "stage": "review_approved", "evidence": "profile fixture",
    }, 200)
    call("POST", "/phases/released/prerequisites/producer/override", {
        "revision": revision, "reason": "profile fixture",
    }, 200)
    print(f"phase queue workload: {queue_sizes}", flush=True)
    for i in range(count + 1):
        ready_time, page = call("GET", "/tasks/ready", None, 200)
        task = f"released-{i:08d}"
        assert page[0]["id"] == task
        assert len(page) == min(100, queue_sizes["released"] - i)
        claim_time, lease = call("POST", "/tasks/claim-next", {"lease_seconds": 30}, 200)
        assert lease["task"]["id"] == task
        call("POST", f"/tasks/{task}/complete", {"token": lease["token"]}, 200)
        if i:
            measurements["phase ready page"].append(ready_time)
            measurements["phase claim-next"].append(claim_time)
    return measurements


def server_rss_kib(host):
    """Sum RSS for this harness's server descendants (workerd may use multiple processes)."""
    rows = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    processes = {}
    for row in rows.splitlines():
        pid, parent, rss, command = row.split(None, 3)
        processes[int(pid)] = (int(parent), int(rss), os.path.basename(command))
    def owned(pid):
        while pid in processes:
            if pid == os.getpid():
                return True
            pid = processes[pid][0]
        return False
    executable = "tixology-native" if host is native else "workerd"
    return sum(rss for pid, (_, rss, name) in processes.items()
               if name == executable and owned(pid))


def profile_imports(call, samples, host):
    measurements = {}
    baseline = server_rss_kib(host)
    for fmt, count in [("beads", 7), ("beads", 512), ("turtle", 100), ("turtle", 2048)]:
        if fmt == "beads":
            content = json.dumps([{"id": str(i), "title": f"Issue {i}", "status": "open"}
                                  for i in range(count)], separators=(",", ":"))
            destination = "/task/profile/"
            records = count
        else:
            content = "@prefix : <urn:bench:> .\n" + "\n".join(f":s{i} :p :o ." for i in range(count))
            destination = "/spec/profile/"
            records = 1
        for index in range(samples + 1):
            body = {"destination": destination, "format": fmt,
                    "source": f"{fmt}-{count}-{index}", "content": content}
            for operation, expected in [("create", "created"), ("replay", "skipped")]:
                elapsed, report = call("POST", "/imports", body, 200)
                if report[expected] != records:
                    raise RuntimeError(f"Unexpected import report: {report}")
                if index:
                    measurements.setdefault(f"{fmt} {operation} ({count})", []).append(elapsed)
        rss = server_rss_kib(host)
        print(f"{host.__name__} after {fmt} {count}: server RSS {rss} KiB (baseline {baseline} KiB)", flush=True)
    return measurements


def measure(host, count, task_workload, export_workload, memory_workload, watch_workload, import_workload, phase_workload):
    manifest = ROOT / "crates/identity/Cargo.toml"
    signer = manifest.parent / "target/release/tixology-sign"
    env = {**os.environ, "TIXOLOGY_SECRET_KEY": SECRET}
    pubkey = subprocess.check_output([signer, "pubkey"], env=env, text=True).strip()
    with tempfile.TemporaryDirectory(prefix="tixology-profile-") as state, (native(state, release=True) if host is native else host(state)) as origin:
        address = urlsplit(origin)
        client = http.client.HTTPConnection(address.hostname, address.port, timeout=10)

        def call(method, path, payload, expected, raw=False):
            body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else b""
            target = "/projects/profile" + path
            header = subprocess.check_output([signer, "sign", method, origin + target], input=body, env=env).decode().strip()
            start = time.perf_counter_ns()
            client.request(method, target, body, {"Authorization": header, "Content-Type": "application/json"})
            response = client.getresponse()
            data = response.read()
            elapsed = (time.perf_counter_ns() - start) / 1e6
            if response.status != expected:
                raise RuntimeError(f"{method} {path}: HTTP {response.status} {data!r}")
            return elapsed, data if raw else json.loads(data)

        try:
            call("POST", "/bootstrap", {"recipient": pubkey}, 201)
            writes, reads = [], []
            for i in range(count + 1):
                node_id = f"n{i}"
                write, _ = call("POST", "/nodes", {"id": node_id, "path": f"/spec/{node_id}/", "title": node_id}, 201)
                read, node = call("GET", f"/nodes/{node_id}", None, 200)
                if node["id"] != node_id:
                    raise RuntimeError("read returned the wrong node")
                if i:
                    writes.append(write)
                    reads.append(read)
            measurements = {"POST": writes, "GET": reads}
            if export_workload:
                for fmt in ("jsonld", "yaml", "turtle"):
                    times = []
                    for i in range(count + 1):
                        took, document = call("POST", "/exports/" + fmt, {"mode": "forest"}, 200, raw=True)
                        if b"n0" not in document:
                            raise RuntimeError(f"{fmt} response omitted fixture node")
                        if i:
                            times.append(took)
                    measurements[f"export {fmt} ({count + 1} nodes, {len(document)} bytes)"] = times
            if memory_workload:
                for i in range(count + 1):
                    call("POST", "/history", {"id": f"adr{i}", "path": f"/history/adr{i}/",
                         "kind": "adr", "title": f"Decision {i}", "commit": "a" * 40,
                         "affected": ["n0"]}, 201)
                for label, path, body in [
                    ("search", "/search", {"query": "n0", "limit": 1}),
                    ("timeline", "/history/query", {"affected": "n0", "limit": 1}),
                    ("history cap", "/exports/jsonld", {"mode": "subtree", "id": "n0", "history_limit": 1}),
                ]:
                    call("POST", path, body, 200)
                    measurements[label] = [call("POST", path, body, 200)[0] for _ in range(count)]
            if watch_workload:
                subprocess.run(
                    ["cargo", "test", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml",
                     "--test", "watch", "watch_delivery_profile", "--", "--ignored", "--nocapture"],
                    env={**os.environ, "TIXOLOGY_TEST_URL": origin}, check=True,
                )
            if import_workload:
                measurements.update(profile_imports(call, count, host))
            if phase_workload:
                measurements.update(profile_phase_acceptance(call, count))
            if task_workload:
                measurements.update(profile_tasks(call, count))
        finally:
            client.close()
    for label, values in measurements.items():
        p95 = sorted(values)[math.ceil(0.95 * len(values)) - 1]
        print(f"{host.__name__} signed {label} n={len(values)} p50={statistics.median(values):.3f} ms p95={p95:.3f} ms", flush=True)



def profile_federated(host):
    with tempfile.TemporaryDirectory(prefix="tixology-federated-profile-") as state:
        run_host = native(state, release=True) if host is native else host(state)
        with run_host as origin:
            before = server_rss_kib(host)
            print(f"{host.__name__} federated HTTP at {origin}, baseline RSS {before} KiB", flush=True)
            subprocess.run(
                ["cargo", "test", "--release", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml",
                 "--test", "jwt", "federated_http_profile", "--", "--ignored", "--nocapture"],
                env={**os.environ, "TIXOLOGY_TEST_URL": origin},
                check=True,
            )
            print(f"{host.__name__} after federated HTTP RSS {server_rss_kib(host)} KiB", flush=True)


def profile_artifact_sizes(baseline_cli, baseline_worker):
    manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(["cargo", "build", "--release", "--locked", "--manifest-path", manifest], check=True)
    cli = manifest.parent / "target/release/tixology"
    worker_bundle = ROOT / "crates/worker/build"

    from host_resources import worker_gzip

    metrics = [
        ("CLI executable", cli.stat().st_size, baseline_cli.stat().st_size if baseline_cli else None),
        ("Worker gzip module sum", worker_gzip(worker_bundle), worker_gzip(baseline_worker) if baseline_worker else None),
    ]
    for label, current, baseline in metrics:
        comparison = f" (baseline {baseline} bytes, delta {current - baseline:+} bytes)" if baseline is not None else ""
        print(f"{label}: {current} bytes{comparison}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--tasks", action="store_true", help="also measure draining a queue with claims, heartbeats and completions")
    parser.add_argument("--phase-acceptance", action="store_true", help="measure explicit batch acceptance and draining ready work past phase gates")
    parser.add_argument("--exports", action="store_true", help="measure all three encodings over the fixture forest")
    parser.add_argument("--memory", action="store_true", help="measure search, timeline and capped context")
    parser.add_argument("--watches", action="store_true", help="measure commit to delivery for 16 sockets over 100 changes")
    parser.add_argument("--imports", action="store_true", help="measure scoped import and replay up to the decoded batch limits")
    parser.add_argument("--federated", action="store_true", help="run 10,000 warm HTTP requests per enabled fixture mechanism and 100-transfer pinned rotated-key bursts")
    parser.add_argument("--federated-only", action="store_true", help="skip ordinary profiles and run only the federated HTTP workload")
    parser.add_argument("--baseline-cli", type=Path, help="optional release CLI executable from the baseline revision")
    parser.add_argument("--baseline-worker", type=Path, help="optional worker-build bundle directory from the baseline revision")
    rdf = parser.add_mutually_exclusive_group()
    rdf.add_argument("--rdf-edges", action="store_true", help="only profile RDF boundary cases")
    rdf.add_argument("--rdf-publication", action="store_true", help="only profile staged RDF publication")
    parser.add_argument("--host", choices=("native", "workerd"), help="RDF publication host (default both)")
    parser.add_argument("--native", type=lambda p: Path(p).resolve(), help="release native executable")
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve(), help="prebuilt Wrangler config")
    parser.add_argument("--sizes", type=int, nargs="+", choices=(1000, 10000, 100000))
    parser.add_argument("--host-resources", action="store_true", help="sample local RDF publication host CPU and RSS")
    args = parser.parse_args()
    if args.host_resources and not args.rdf_publication:
        parser.error("--host-resources requires --rdf-publication")
    if args.samples < 1:
        parser.error("--samples must be positive")
    if args.rdf_edges:
        if args.sizes:
            parser.error("--sizes only applies to --rdf-publication")
        from rdf_edge_profile import run
        run(args)
        raise SystemExit
    if args.rdf_publication:
        from rdf_publication_profile import run
        run(args)
        raise SystemExit
    if args.host or args.native or args.worker_config or args.sizes:
        parser.error("RDF profile options require --rdf-publication or --rdf-edges")
    print(platform.platform(), flush=True)
    hosts = (native, suite_worker())
    if not args.federated_only:
        subprocess.run(["cargo", "build", "--release", "--locked", "--manifest-path", ROOT / "crates/identity/Cargo.toml"], check=True)
        for host in hosts:
            measure(host, args.samples, args.tasks, args.exports, args.memory, args.watches, args.imports, args.phase_acceptance)
    if args.federated or args.federated_only:
        for host in hosts:
            profile_federated(host)
        profile_artifact_sizes(args.baseline_cli, args.baseline_worker)
