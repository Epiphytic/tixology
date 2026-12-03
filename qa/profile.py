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

from run import ROOT, native, worker

SECRET = f"{1:064x}"  # Disposable fixture operator, used only on loopback.


def measure(host, count):
    manifest = ROOT / "crates/identity/Cargo.toml"
    signer = manifest.parent / "target/release/tixology-sign"
    env = {**os.environ, "TIXOLOGY_SECRET_KEY": SECRET}
    pubkey = subprocess.check_output([signer, "pubkey"], env=env, text=True).strip()
    with tempfile.TemporaryDirectory(prefix="tixology-profile-") as state, (native(state, release=True) if host is native else worker(state)) as origin:
        address = urlsplit(origin)
        client = http.client.HTTPConnection(address.hostname, address.port, timeout=10)

        def call(method, path, payload, expected):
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
            return elapsed, json.loads(data)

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
        finally:
            client.close()
    for label, values in (("POST", writes), ("GET", reads)):
        p95 = sorted(values)[math.ceil(0.95 * len(values)) - 1]
        print(f"{host.__name__} signed {label} n={count} p50={statistics.median(values):.3f} ms p95={p95:.3f} ms", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=100)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    print(platform.platform(), flush=True)
    subprocess.run(["cargo", "build", "--release", "--locked", "--manifest-path", ROOT / "crates/identity/Cargo.toml"], check=True)
    # Native must use the release profile for a meaningful comparison.
    for host in (native, worker):
        measure(host, args.samples)
