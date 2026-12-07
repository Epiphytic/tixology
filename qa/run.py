"""Run the common Rust HTTP contract on disposable local hosts."""
from contextlib import contextmanager
import importlib.util
import json
import os
import select
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def fixture_json(name):
    return json.dumps(json.loads((ROOT / "qa/fixtures" / name).read_text()), separators=(",", ":"))


JWT_CONFIG = fixture_json("jwt-config.json")
FEDERATED_CONFIG = fixture_json("federated-auth.json")


@contextmanager
def native(state, release=False, cold_root=None, federated_config=FEDERATED_CONFIG, *, executable=None, environment=None, crash_on_exit=False):
    manifest = ROOT / "crates/native/Cargo.toml"
    profile_args = ["--release"] if release else []
    profile_dir = "release" if release else "debug"
    if executable is None:
        subprocess.run(["cargo", "build", "--locked", *profile_args, "--manifest-path", manifest], check=True)
        executable = manifest.parent / "target" / profile_dir / "tixology-native"
    server_env = os.environ if environment is None else environment
    server = subprocess.Popen(
        [executable, "--port", "0", "--db-dir", state],
        stdout=subprocess.PIPE, text=True,
        env={
            # Port zero selects a new origin. An enclosing fixture may export its own.
            **{name: value for name, value in server_env.items() if name != "TIXOLOGY_ORIGIN"},
            **({"TIXOLOGY_COLD_ROOT": cold_root} if cold_root else {}),
            "TIXOLOGY_JWT_CONFIG": JWT_CONFIG,
            "TIXOLOGY_FEDERATED_AUTH_CONFIG": federated_config,
            "TIXOLOGY_OPERATOR": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        },
    )
    try:
        if not select.select([server.stdout], [], [], 15)[0]:
            raise TimeoutError("native server did not report its listening address")
        address = server.stdout.readline().strip()
        if not address.startswith("127.0.0.1:"):
            raise RuntimeError(f"unexpected native listening address: {address!r}")
        yield f"http://{address}"
    finally:
        if crash_on_exit:
            server.kill()
        else:
            server.terminate()
        server.wait(timeout=10)


@contextmanager
def worker(state, cold_root=None, federated_config=FEDERATED_CONFIG, *, crash_on_exit=False, config=None):
    source = ROOT / "crates/worker/tests/local.py"
    spec = importlib.util.spec_from_file_location("local_worker", source)
    local = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(local)
    with local.running(
        str(config or source.parents[1] / "wrangler.toml"), state, enabled=True, jwt_config=JWT_CONFIG,
        cold_root=cold_root, federated_config=federated_config, crash_on_exit=crash_on_exit,
    ) as port:
        yield f"http://127.0.0.1:{port}"


if __name__ == "__main__":
    from approval_tui import exercise as exercise_approval_terminal
    cli_manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", cli_manifest], check=True)
    cli = str(cli_manifest.parent / "target/debug/tixology")
    for host in (native, worker):
        with tempfile.TemporaryDirectory(prefix="tixology-qa-") as state, host(state) as url:
            print(f"Checking {host.__name__} at {url}", flush=True)
            # Tix subprocesses run inside this checkout, which may be enrolled
            # against a real service. Isolate the per-user binding registry.
            client_env = {**os.environ, "XDG_CONFIG_HOME": str(Path(state) / "client-config"),
                          "XDG_STATE_HOME": str(Path(state) / "client-state")}
            exercise_approval_terminal(cli, url, client_env)
            subprocess.run(
                ["cargo", "test", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml"],
                env={**client_env, "TIXOLOGY_TEST_URL": url, "TIXOLOGY_TEST_CLI": cli}, check=True,
            )
