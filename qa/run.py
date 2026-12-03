"""Run the common Rust HTTP contract on disposable local hosts."""
from contextlib import contextmanager
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def native(state):
    manifest = ROOT / "crates/native/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest], check=True)
    server = subprocess.Popen(
        [manifest.parent / "target/debug/tixology-native", "--port", "0", "--db-dir", state],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        address = server.stdout.readline().strip().split()[-1]
        yield address if address.startswith("http") else f"http://{address}"
    finally:
        server.terminate()
        server.wait(timeout=10)


@contextmanager
def worker(state):
    source = ROOT / "crates/worker/tests/local.py"
    spec = importlib.util.spec_from_file_location("local_worker", source)
    local = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(local)
    with local.running(str(source.parents[1] / "wrangler.toml"), state, enabled=True) as port:
        yield f"http://127.0.0.1:{port}"


if __name__ == "__main__":
    for host in (native, worker):
        with tempfile.TemporaryDirectory(prefix="tixology-qa-") as state, host(state) as url:
            print(f"Checking {host.__name__} at {url}", flush=True)
            subprocess.run(
                ["cargo", "test", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml"],
                env={**os.environ, "TIXOLOGY_TEST_URL": url}, check=True,
            )
