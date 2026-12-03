"""Measure the native release binary with an isolated database directory."""

import argparse
import http.client
import json
import math
import os
import select
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from signing import OPERATOR, authorize, build_signer


def request(signer, address, client, method, path, status, node):
    body = json.dumps(node).encode() if method == "POST" else None
    authorization = authorize(signer, f"http://{address}", method, path, body)
    start = time.perf_counter()
    client.request(method, path, body, {"Content-Type": "application/json", "Authorization": authorization})
    response = client.getresponse()
    data = response.read()
    elapsed_ms = (time.perf_counter() - start) * 1000
    if response.status != status:
        raise RuntimeError(f"{method} {path}: got {response.status} {data!r}")
    if node and "id" in node and any(json.loads(data).get(key) != value for key, value in node.items()):
        raise RuntimeError(f"{method} {path}: got {response.status} {data!r}")
    return elapsed_ms


def summarize(name, timings):
    ordered = sorted(timings)
    p95 = ordered[math.ceil(len(ordered) * 0.95) - 1]
    print(f"{name}: p50 {statistics.median(ordered):.3f} ms, p95 {p95:.3f} ms")


def measure(binary, samples, profile_output):
    signer = build_signer()
    print(f"release size: {binary.stat().st_size} bytes")
    with tempfile.TemporaryDirectory(prefix="tixology-baseline-") as directory:
        start = time.perf_counter()
        with subprocess.Popen(
            [binary, "--port", "0", "--db-dir", directory],
            stdout=subprocess.PIPE,
            env={**{key: val for key, val in os.environ.items() if key != "TIXOLOGY_ORIGIN"},
                 "TIXOLOGY_OPERATOR": OPERATOR},
            text=True,
        ) as server:
            try:
                if not select.select([server.stdout], [], [], 10)[0]:
                    raise TimeoutError("server did not report its address")
                address = server.stdout.readline().strip()
                if not address.startswith("127.0.0.1:"):
                    raise RuntimeError(f"unexpected server address: {address!r}")
                print(f"startup: {(time.perf_counter() - start) * 1000:.3f} ms")
                rss = subprocess.check_output(
                    ["ps", "-o", "rss=", "-p", str(server.pid)], text=True
                ).strip()
                print(f"idle RSS before requests: {rss} KiB")

                client = http.client.HTTPConnection(address, timeout=5)
                try:
                    path = "/projects/baseline/nodes"

                    def invoke(method, target, status, node):
                        return request(signer, address, client, method, target, status, node)

                    print(f"bootstrap including migration: {invoke('POST', '/projects/baseline/bootstrap', 201, {'recipient': OPERATOR}):.3f} ms")
                    first = {"id": "warmup", "path": "/task/warmup/", "title": "Warm up"}
                    print(f"first node POST: {invoke('POST', path, 201, first):.3f} ms")
                    invoke("GET", f"{path}/warmup", 200, first)

                    sampler = None
                    if profile_output:
                        sampler = subprocess.Popen(
                            ["sample", str(server.pid), "2", "1", "-file", str(profile_output)]
                        )
                    writes, reads = [], []
                    for index in range(samples):
                        node = {"id": f"n{index}", "path": f"/task/n{index}/", "title": "Café parser"}
                        writes.append(invoke("POST", path, 201, node))
                        reads.append(invoke("GET", f"{path}/n{index}", 200, node))
                    if sampler is not None:
                        if sampler.poll() is None:
                            sampler.wait(timeout=10)
                        if sampler.returncode or not profile_output.stat().st_size:
                            raise RuntimeError("sampling profile failed")
                    summarize(f"POST ({samples} requests)", writes)
                    summarize(f"GET ({samples} requests)", reads)
                finally:
                    client.close()
            finally:
                server.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "binary",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "target/release/tixology-native",
    )
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--profile-output", type=Path, help="write a two-second macOS sample report")
    arguments = parser.parse_args()
    if arguments.samples < 1:
        parser.error("--samples must be positive")
    measure(arguments.binary.resolve(), arguments.samples, arguments.profile_output)


if __name__ == "__main__":
    main()
