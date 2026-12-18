"""Replay one JSON input corpus through SQLite and local workerd."""
from contextlib import closing, contextmanager
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import tempfile
import time

FIXTURE = Path(__file__).resolve().parent
WRANGLER = ["npx", "--yes", "wrangler@4.170.0"]


def native(binary, action, payload=None):
    result = subprocess.run(
        [binary, action], input=payload, stdout=subprocess.PIPE, check=True, timeout=30
    )
    return result.stdout.strip()


def request(port, action, payload=None):
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as connection:
        connection.request("POST", f"/{action}", body=payload)
        response = connection.getresponse()
        output = response.read()
        if response.status != 200:
            raise RuntimeError(f"{action}: HTTP {response.status}: {output!r}")
        return output


@contextmanager
def workerd(root, env):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    command = WRANGLER + [
        "dev", "--local", "--ip", "127.0.0.1", "--port", str(port),
        "--inspector-port", "0", "--show-interactive-dev-session", "false",
        "--persist-to", str(root / "state"), "--config", str(root / "wrangler.toml"),
    ]
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(
            command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    request(port, "ready")
                    break
                except (OSError, http.client.HTTPException):
                    time.sleep(0.2)
            else:
                raise RuntimeError("local workerd did not start")
            yield port
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace"))
            raise
        finally:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)


def check_reports(vectors, reports):
    expected_states = {
        "host": "completed",
        "service": "failed",
        "session": "completed",
        "deployment": "completed",
        "release": "completed",
        "infrastructure": "failed",
        "upgrade": "completed",
    }
    expected_errors = {
        "host": [(11, "evidence")],
        "service": [(20, "too_early")],
        "release": [(11, "approval")],
    }
    names = [vector["name"] for vector in vectors]
    if sorted(names) != sorted(expected_states):
        raise AssertionError(f"unexpected replay vectors: {names}")
    for name, report in zip(names, reports, strict=True):
        if report["final_state"] != expected_states[name]:
            raise AssertionError(f"{name}: unexpected final state: {report['final_state']!r}")
        definition_changed = report["instance_pin"] != report["active_definition"]
        if definition_changed != (name == "upgrade"):
            raise AssertionError(f"{name}: unexpected instance pin or active definition")
        steps = report["steps"]
        if not steps:
            raise AssertionError(f"{name}: replay has no transitions")
        errors = [(step["at"], step["error"]) for step in steps if step["error"] is not None]
        if errors != expected_errors.get(name, []):
            raise AssertionError(f"{name}: unexpected replay errors: {errors}")
        if name == "upgrade":
            transitions = [(step["at"], step["state"]) for step in steps]
            if transitions != [(10, "active"), (12, "completed")]:
                raise AssertionError(f"upgrade: unexpected pinned transitions: {transitions}")
        actions = [
            action if isinstance(action, str) else next(iter(action))
            for step in steps
            for action in step["actions"]
        ]
        if name == "service":
            if actions.count("retry") != 2 or "escalate" not in actions:
                raise AssertionError(f"service: expected two retries and escalation, got {actions}")
        if name in ("service", "infrastructure") and "compensate" not in actions:
            raise AssertionError(f"{name}: expected compensation, got {actions}")
        if name == "deployment" and not {"start_child", "finish_child"}.issubset(actions):
            raise AssertionError(f"deployment: missing child lifecycle actions, got {actions}")


def main():
    with tempfile.TemporaryDirectory(prefix="tix-managed-workflows-") as temporary:
        root = Path(temporary)
        env = {
            **os.environ,
            "CARGO_TARGET_DIR": str(root / "target"),
            "CLOUDFLARE_CF_FETCH_ENABLED": "false",
            "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
            "WRANGLER_LOG_PATH": str(root / "wrangler.log"),
            "WRANGLER_SEND_METRICS": "false",
        }
        subprocess.run(["cargo", "build", "--locked", "--release"], cwd=FIXTURE, env=env, check=True)
        binary = root / "target/release/managed-workflows-replay"
        corpus = native(binary, "vectors")
        signed_corpus = native(binary, "signed-vectors")
        vectors = json.loads(corpus)
        subprocess.run(
            ["worker-build", "--release", "--no-opt", "--out-dir", str(root / "build"), "--locked"],
            cwd=FIXTURE, env=env, check=True,
        )
        (root / "wrangler.toml").write_bytes((FIXTURE / "wrangler.toml").read_bytes())

        start = time.perf_counter()
        checkpoint = native(binary, "checkpoint", corpus)
        signed_checkpoint = native(binary, "signed-checkpoint", signed_corpus)
        database = root / "replay.sqlite"
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE replay (id INTEGER PRIMARY KEY, checkpoint BLOB NOT NULL)")
            db.executemany("INSERT INTO replay VALUES (?, ?)", [(1, checkpoint), (2, signed_checkpoint)])
        with closing(sqlite3.connect(database)) as db:
            restored, signed_restored = [
                value for value, in db.execute("SELECT checkpoint FROM replay ORDER BY id")
            ]
        sqlite = native(binary, "resume", restored)
        sqlite_signed = native(binary, "signed-resume", signed_restored)
        sqlite_ms = (time.perf_counter() - start) * 1000

        with workerd(root, env) as port:
            start = time.perf_counter()
            worker_checkpoint = request(port, "checkpoint", corpus)
            worker_signed_checkpoint = request(port, "signed-checkpoint", signed_corpus)
            workerd_ms = (time.perf_counter() - start) * 1000
        with workerd(root, env) as port:
            start = time.perf_counter()
            worker = request(port, "resume")
            worker_signed = request(port, "signed-resume")
            workerd_ms += (time.perf_counter() - start) * 1000
        if checkpoint != worker_checkpoint:
            raise AssertionError("SQLite and workerd produced different checkpoints")
        if sqlite != worker:
            raise AssertionError(f"SQLite and workerd replay differ\nSQLite: {sqlite!r}\nworkerd: {worker!r}")
        check_reports(vectors, json.loads(sqlite))
        if signed_checkpoint != worker_signed_checkpoint or sqlite_signed != worker_signed:
            raise AssertionError("SQLite and workerd signed service replays differ")
        expected = {
            "state": "retry_wait",
            "effects": [{"scheduled": {"due_at": 110}}],
            "accepted": 1,
            "duplicate": "duplicate",
            "fresh_after_revocation": "revoked",
            "rejected_before_checkpoint": ["scope", "generation", "actor", "payload", "role"],
        }
        if json.loads(sqlite_signed) != expected:
            raise AssertionError(f"Unexpected signed service report: {sqlite_signed!r}")
        print(f"Signed service report {sqlite_signed.decode()}")
        print(f"SQLite and workerd matched {len(vectors)} replay vectors")
        print(f"SQLite {sqlite_ms:.1f} ms, workerd {workerd_ms:.1f} ms (excluding build and startup)")
        print(f"Input {len(corpus)} bytes, checkpoint {len(checkpoint)} bytes, report {len(sqlite)} bytes")
        print(f"Replay report SHA-256 {sha256(sqlite).hexdigest()}")


if __name__ == "__main__":
    main()
