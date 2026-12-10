"""Run the common Rust HTTP contract on disposable local hosts."""
import argparse
from contextlib import contextmanager, nullcontext
import importlib.util
import json
import os
import select
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def cargo_target(manifest):
    configured = os.environ.get("CARGO_TARGET_DIR")
    return Path(configured).resolve() if configured else manifest.parent / "target"


def fixture_json(name):
    return json.dumps(json.loads((ROOT / "qa/fixtures" / name).read_text()), separators=(",", ":"))


JWT_CONFIG = fixture_json("jwt-config.json")
FEDERATED_CONFIG = fixture_json("federated-auth.json")


@contextmanager
def native(state, release=False, cold_root=None, federated_config=FEDERATED_CONFIG, *, executable=None, environment=None, crash_on_exit=False, workflow_role_preview=False, advertised_origin=None):
    manifest = ROOT / "crates/native/Cargo.toml"
    profile_args = ["--release"] if release else []
    profile_dir = "release" if release else "debug"
    if executable is None:
        features = ["--features", "workflow-role-preview"] if workflow_role_preview else []
        subprocess.run(["cargo", "build", "--locked", *profile_args, *features, "--manifest-path", manifest], check=True)
        executable = cargo_target(manifest) / profile_dir / "tixology-native"
    server_env = os.environ if environment is None else environment
    server = subprocess.Popen(
        [executable, "--port", "0", "--db-dir", state],
        stdout=subprocess.PIPE, text=True,
        env={
            # Port zero selects a new origin. An enclosing fixture may export its own.
            **{name: value for name, value in server_env.items() if name != "TIXOLOGY_ORIGIN"},
            **({"TIXOLOGY_ORIGIN": advertised_origin} if advertised_origin else {}),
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
        server.stdout.close()


@contextmanager
def worker(state, cold_root=None, federated_config=FEDERATED_CONFIG, *, crash_on_exit=False,
           config=None, workflow_role_preview=False, operator=None, advertised_origin=None):
    source = ROOT / "crates/worker/tests/local.py"
    spec = importlib.util.spec_from_file_location("local_worker", source)
    local = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(local)
    default_config = source.parents[1] / "wrangler.toml"
    preview_config = (
        tempfile.NamedTemporaryFile(mode="w", suffix=".toml", dir=default_config.parent)
        if workflow_role_preview and config is None else nullcontext()
    )
    with preview_config as preview:
        if preview is not None:
            subprocess.run(
                ["worker-build", "--release", "--locked", "--out-dir", "build/workflow-preview",
                 "--features", "workflow-role-preview"],
                cwd=default_config.parent,
                check=True,
            )
            settings = (
                default_config.read_text()
                .replace('[build]\ncommand = "worker-build --release --locked"\n', "")
                .replace('main = "build/worker/shim.mjs"', 'main = "build/workflow-preview/worker/shim.mjs"')
            )
            preview.write(settings)
            preview.flush()
            config = Path(preview.name)
        with local.running(
            str(config or default_config), state, enabled=True, jwt_config=JWT_CONFIG,
            cold_root=cold_root, federated_config=federated_config, crash_on_exit=crash_on_exit,
            advertised_origin=advertised_origin,
            **({"operator": operator} if operator is not None else {}),
        ) as port:
            yield f"http://127.0.0.1:{port}"


if __name__ == "__main__":
    from approval_tui import exercise as exercise_approval_terminal
    from bound_claim_next import exercise as exercise_bound_claim_next
    from rdf_semantic_revisions import build_signer, exercise as exercise_rdf_semantics
    from rdf_stage import exercise as exercise_rdf_stage, hosted as host_rdf_stage
    from rdf_stage_lifecycle import (
        collect as collect_rdf_stages, expiry as expire_rdf_stages, ipc as stage_rdf_over_ipc,
        obsolete as reap_obsolete_rdf_stages,
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflow-role-preview", action="store_true",
                        help="build both hosts with workflow preview and run managed workflow tests")
    parser.add_argument("--rdf-semantic-only", action="store_true",
                        help="run the signed RDF semantic revision checks on both hosts")
    parser.add_argument("--suggestion-pool-parity", action="store_true",
                        help="compare signed suggestion pool replay on both local hosts")
    args = parser.parse_args()
    if args.suggestion_pool_parity:
        for key in list(os.environ):
            if key.startswith("TIXOLOGY_"):
                del os.environ[key]
        with tempfile.TemporaryDirectory(prefix="tixology-pool-") as state:
            state = Path(state)
            os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(state / "registry")
            os.environ["CLOUDFLARE_CF_FETCH_ENABLED"] = "false"
            with native(state / "native", workflow_role_preview=True) as sqlite:
                with worker(state / "worker", workflow_role_preview=True) as workerd:
                    subprocess.run(
                        ["cargo", "test", "--locked", "--features", "workflow-role-preview",
                         "--manifest-path", ROOT / "qa/Cargo.toml", "--test", "workflow_runtime",
                         "suggestion_pool_signed_replay_matches_both_hosts", "--", "--ignored", "--exact"],
                        env={**os.environ, "TIXOLOGY_TEST_URL": sqlite,
                             "TIXOLOGY_TEST_WORKER_URL": workerd},
                        check=True,
                    )
        raise SystemExit
    signer = build_signer()
    for name, host in (("native", native), ("workerd", worker)):
        exercise_rdf_semantics(
            name, lambda state: host(state, workflow_role_preview=args.workflow_role_preview), signer
        )
    if args.rdf_semantic_only:
        raise SystemExit

    features = ["--features", "workflow-role-preview"] if args.workflow_role_preview else []
    cli_manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", cli_manifest], check=True)
    cli = str(cargo_target(cli_manifest) / "debug/tixology")
    for host in (native, worker):
        with tempfile.TemporaryDirectory(prefix="tixology-qa-") as state:
            state = Path(state)
            def open_host(directory):
                return host(directory, workflow_role_preview=args.workflow_role_preview)

            for name, exercise in (("expiry", expire_rdf_stages), ("cleanup", collect_rdf_stages),
                                   ("obsolete", reap_obsolete_rdf_stages)):
                exercise(open_host, state / f"rdf-{name}", signer)
            stage_rdf_over_ipc(open_host, state / "rdf-ipc", signer)
            rdf_exports = state / "rdf-exports"
            with host_rdf_stage(host, state / "rdf-server", workflow_role_preview=args.workflow_role_preview) as (proxy, origin, restart):
                exercise_rdf_stage(cli, proxy, origin, restart, state / "rdf-client", rdf_exports)
            subprocess.run(
                ["cargo", "test", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml",
                 "--test", "imports", "staged_repository_exports_match_canonical_sources",
                 "--", "--ignored"],
                env={**os.environ, "TIXOLOGY_TEST_RDF_STAGE_EXPORTS": str(rdf_exports)}, check=True,
            )
            with host(state / "suite", workflow_role_preview=args.workflow_role_preview) as url:
                print(f"Checking {host.__name__} at {url}", flush=True)
                # Tix subprocesses run inside this checkout, which may be enrolled
                # against a real service. Isolate the per-user binding registry.
                client_env = {**os.environ, "XDG_CONFIG_HOME": str(state / "client-config"),
                              "XDG_STATE_HOME": str(state / "client-state")}
                exercise_approval_terminal(cli, url, client_env)
                # Exercise the symlinked temporary roots used by hosts such as macOS.
                bound_client = state / "bound-client"
                bound_client.mkdir()
                linked_client = state / "linked-bound-client"
                linked_client.symlink_to(bound_client, target_is_directory=True)
                exercise_bound_claim_next(url, linked_client, cli)
                subprocess.run(
                    ["cargo", "test", "--locked", *features, "--manifest-path", ROOT / "qa/Cargo.toml"],
                    env={**client_env, "TIXOLOGY_TEST_URL": url, "TIXOLOGY_TEST_CLI": cli}, check=True,
                )
