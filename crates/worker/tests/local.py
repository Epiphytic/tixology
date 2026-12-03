"""Exercise the Rust Worker through HTTP against a restarted local workerd."""

from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "native" / "scripts"))
from signing import OPERATOR, authorize, build_signer

WRANGLER = ["npx", "--yes", "wrangler@4.170.0"]
NODE = {"id": "worker-1", "path": "/spec/formats/", "title": "Café CSV"}


def request(port, method, path, node=None, signer=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        body = json.dumps(node).encode() if node is not None else None
        headers = {"Content-Type": "application/json"}
        if signer:
            headers["Authorization"] = authorize(signer, f"http://127.0.0.1:{port}", method, path, body)
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def check(port, method, path, status, node=None, response_node=None, signer=None):
    actual, body = request(port, method, path, node, signer)
    assert actual == status, f"{method} {path}: expected {status}, got {actual}: {body!r}"
    if response_node is not None:
        value = json.loads(body)
        assert all(value[key] == item for key, item in response_node.items()), f"{method} {path}: {body!r}"
    return body


@contextmanager
def running(config, state, enabled):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    with tempfile.TemporaryFile() as log:
        command = WRANGLER + [
            "dev", "--local", "--ip", "127.0.0.1", "--port", str(port),
            "--persist-to", str(state), "--show-interactive-dev-session", "false",
            "--config", config,
        ]
        if enabled:
            command += [
                "--var", "TIXOLOGY_LOCAL_SPIKE:1",
                "--var", f"TIXOLOGY_ORIGIN:http://127.0.0.1:{port}",
                "--var", f"TIXOLOGY_OPERATOR:{OPERATOR}",
            ]
        runtime = subprocess.Popen(
            command,
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env={**os.environ, "WRANGLER_SEND_METRICS": "false"},
        )
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline and runtime.poll() is None:
                try:
                    request(port, "GET", "/")
                    break
                except (OSError, http.client.HTTPException):
                    time.sleep(0.2)
            else:
                raise RuntimeError("Wrangler failed to start")
            yield port
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace"))
            raise
        finally:
            try:
                os.killpg(runtime.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            runtime.wait(timeout=15)


def main():
    signer = build_signer()
    subprocess.run(
        [
            "worker-build", "--release", "--out-dir", "build/test",
            "--locked", "--features", "storage-probe",
        ],
        cwd=ROOT,
        check=True,
    )
    # Keep Wrangler's bundling for the JS/Wasm imports and skip its usual rebuild.
    config = (
        (ROOT / "wrangler.toml").read_text()
        .replace('[build]\ncommand = "worker-build --release --locked"\n', "")
        .replace('main = "build/worker/shim.mjs"', 'main = "build/test/worker/shim.mjs"')
    )
    with (
        tempfile.NamedTemporaryFile(mode="w", suffix=".toml", dir=ROOT) as test_config,
        tempfile.TemporaryDirectory(prefix="tixology-workerd-") as state,
    ):
        test_config.write(config)
        test_config.flush()
        with running(test_config.name, state, enabled=False) as port:
            check(port, "POST", "/projects/demo/bootstrap", 401, {"recipient": OPERATOR}, signer=signer)
        with running(test_config.name, state, enabled=True) as port:
            check(port, "POST", "/projects/demo/nodes", 401, NODE)
            check(port, "POST", "/projects/demo/bootstrap", 201, {"recipient": OPERATOR}, signer=signer)
            check(port, "POST", "/projects/demo/nodes", 201, NODE, NODE, signer=signer)
            check(port, "POST", "/projects/demo/nodes", 409, NODE, signer=signer)
            check(port, "POST", "/projects/demo/nodes", 409, {**NODE, "id": "duplicate-path"}, signer=signer)
            check(port, "POST", "/projects/demo/nodes", 400, {**NODE, "path": "/invalid/"}, signer=signer)
            check(port, "GET", "/projects/unopened/nodes/worker-1", 404, signer=signer)
            check(port, "POST", "/projects/unopened/nodes", 403, NODE, signer=signer)
            check(port, "POST", "/projects/unopened/bootstrap", 400, {"recipient": "invalid"}, signer=signer)
            check(port, "GET", "/projects/unopened/_storage-probe", 404, signer=signer)
            check(port, "GET", "/projects/other/nodes/worker-1", 404, signer=signer)
            check(port, "POST", "/projects/other/bootstrap", 201, {"recipient": OPERATOR}, signer=signer)
            check(port, "POST", "/projects/other/nodes", 201, NODE, NODE, signer=signer)
            check(port, "GET", "/projects/demo/_storage-probe", 200, signer=signer)
        with running(test_config.name, state, enabled=True) as port:
            check(port, "GET", "/projects/demo/nodes/worker-1", 200, response_node=NODE, signer=signer)
            check(port, "GET", "/projects/demo/nodes/rolled-back", 404, signer=signer)
        databases = list(Path(state).rglob("*.sqlite"))
        versions = set()
        for database in databases:
            with database.open("rb") as db:
                header = db.read(100)
            if header.startswith(b"SQLite format 3\0"):
                # SQLite file header offset 96 stores SQLITE_VERSION_NUMBER
                # of the library that last wrote the database header.
                number = int.from_bytes(header[96:100], "big")
                versions.add(f"{number // 1_000_000}.{number // 1_000 % 1_000}.{number % 1_000}")
        assert len(versions) == 1 and "0.0.0" not in versions, (databases, versions)
    print(f"workerd SQLite {versions.pop()}: authenticated HTTP persistence, project isolation, "
          "rollback, foreign keys, FTS5 unicode61, STRICT, RETURNING, and JSON passed")


if __name__ == "__main__":
    main()
