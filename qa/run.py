"""Run the common Rust HTTP contract on disposable local hosts."""
import argparse
from contextlib import contextmanager, nullcontext
from functools import lru_cache, partial, wraps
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


def build_worker(wrangler, command, directory):
    subprocess.run([*wrangler, "--version"], cwd=directory, check=True, timeout=180,
                   env={**os.environ, "WRANGLER_SEND_METRICS": "false"})
    subprocess.run(command, cwd=directory, check=True)


def suite_worker():
    """Reuse only a successful build within one suite on an immutable checkout."""
    build = lru_cache(maxsize=1)(build_worker)
    return wraps(worker)(partial(worker, _build=build))


@contextmanager
def worker(state, cold_root=None, federated_config=FEDERATED_CONFIG, *, crash_on_exit=False,
           config=None, workflow_role_preview=False, operator=None, advertised_origin=None, _build=build_worker):
    source = ROOT / "crates/worker/tests/local.py"
    spec = importlib.util.spec_from_file_location("local_worker", source)
    local = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(local)
    default_config = source.parents[1] / "wrangler.toml"
    # Keep downloads and compilation outside the fixture's 90-second listener deadline.
    temporary = (
        tempfile.NamedTemporaryFile(mode="w", suffix=".toml", dir=default_config.parent)
        if config is None else nullcontext()
    )
    with temporary as settings:
        if settings is not None:
            command = ["worker-build", "--release", "--locked"]
            source = default_config.read_text().replace('[build]\ncommand = "worker-build --release --locked"\n', "")
            if workflow_role_preview:
                command.extend(["--out-dir", "build/workflow-preview", "--features", "workflow-role-preview"])
                source = source.replace('main = "build/worker/shim.mjs"', 'main = "build/workflow-preview/worker/shim.mjs"')
            _build(tuple(local.WRANGLER), tuple(command), default_config.parent)
            settings.write(source)
            settings.flush()
            config = Path(settings.name)
        with local.running(
            str(config), state, enabled=True, jwt_config=JWT_CONFIG,
            cold_root=cold_root, federated_config=federated_config, crash_on_exit=crash_on_exit,
            advertised_origin=advertised_origin,
            **({"operator": operator} if operator is not None else {}),
        ) as port:
            yield f"http://127.0.0.1:{port}"


def main(argv=None):
    from approval_tui import exercise as exercise_approval_terminal
    from bound_claim_next import exercise as exercise_bound_claim_next
    from finding_exchange_hosts import exercise as exercise_finding_exchange
    from manifest_checkpoint import exercise as exercise_manifest_checkpoint
    from manifest_mirror import exercise as exercise_manifest_mirror
    from manifest_registry import exercise as exercise_manifest_registry
    from registry_sync import exercise as exercise_registry_sync
    from registry_rehearsal import exercise as exercise_registry_rehearsal
    from rdf_semantic_revisions import build_signer, exercise as exercise_rdf_semantics
    from rdf_stage import exercise as exercise_rdf_stage, hosted as host_rdf_stage
    from rdf_stage_lifecycle import (
        collect as collect_rdf_stages, expiry as expire_rdf_stages, ipc as stage_rdf_over_ipc,
        obsolete as reap_obsolete_rdf_stages,
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflow-role-preview", action="store_true",
                        help="build selected hosts with workflow preview and run managed workflow tests")
    parser.add_argument("--rdf-semantic-only", action="store_true",
                        help="run only the signed RDF semantic revision checks")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--host", choices=("native", "worker"), help="run only one host (default both)")
    target.add_argument("--suggestion-pool-parity", action="store_true",
                        help="compare signed suggestion pool replay on both local hosts")
    args = parser.parse_args(argv)
    if args.suggestion_pool_parity:
        from workflow_lifecycle_first_event import QUALIFICATION
        from workflow_phased_coordinator import DIGEST
        from workflow_role_matching import profile as profile_role_matching
        from worker_selection import exercise_dispatch as exercise_worker_dispatch

        for key in list(os.environ):
            if key.startswith("TIXOLOGY_"):
                del os.environ[key]
        with tempfile.TemporaryDirectory(prefix="tixology-pool-") as state:
            state = Path(state)
            os.environ.update({
                "CLOUDFLARE_DEV_REGISTRY_PATH": str(state / "registry"),
                "CLOUDFLARE_CF_FETCH_ENABLED": "false",
                "TIXOLOGY_LIFECYCLE_WORKING_ROLES": "1",
                "TIXOLOGY_LIFECYCLE_PHASED_COORDINATOR": DIGEST,
                "TIXOLOGY_LIFECYCLE_HARNESS_REVISION": QUALIFICATION["harness_revision"],
                "TIXOLOGY_LIFECYCLE_HARNESS_SHA256": QUALIFICATION["harness_sha256"],
                "TIXOLOGY_LIFECYCLE_ENGINE_REVISION": QUALIFICATION["engine_revision"],
            })
            worker_with_cached_build = suite_worker()
            signer = build_signer()
            with native(state / "native", workflow_role_preview=True) as sqlite:
                with worker_with_cached_build(state / "worker", workflow_role_preview=True) as workerd:
                    subprocess.run(
                        ["cargo", "test", "--locked", "--features", "workflow-role-preview",
                         "--manifest-path", ROOT / "qa/Cargo.toml", "--test", "workflow_runtime",
                         "suggestion_pool_signed_replay_matches_both_hosts", "--", "--ignored", "--exact"],
                        env={**os.environ, "TIXOLOGY_TEST_URL": sqlite,
                             "TIXOLOGY_TEST_WORKER_URL": workerd},
                        check=True,
                    )
                    exercise_worker_dispatch(sqlite, signer)
                    exercise_worker_dispatch(workerd, signer)
            cli_manifest = ROOT / "crates/cli/Cargo.toml"
            subprocess.run(["cargo", "build", "--locked", "--manifest-path", cli_manifest,
                            "--features", "workflow-role-preview", "--bin", "tixology"], check=True)
            cli = cargo_target(cli_manifest) / "debug/tixology"
            for label, host in (("sqlite", native), ("workerd", worker_with_cached_build)):
                profile_role_matching(label, lambda directory: host(directory, workflow_role_preview=True),
                                      state / f"role-matching-{label}", signer, cli)
        return
    signer = build_signer()
    available = {"native": native, "worker": suite_worker()}
    hosts = [available[args.host]] if args.host else list(available.values())
    for host in hosts:
        exercise_rdf_semantics(
            "native" if host is native else "workerd",
            lambda state: host(state, workflow_role_preview=args.workflow_role_preview), signer
        )
    if args.rdf_semantic_only:
        return

    features = ["--features", "workflow-role-preview"] if args.workflow_role_preview else []
    cli_manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", *features, "--manifest-path", cli_manifest], check=True)
    cli = str(cargo_target(cli_manifest) / "debug/tixology")
    for host in hosts:
        with tempfile.TemporaryDirectory(prefix="tixology-qa-") as state:
            state = Path(state)
            def open_host(directory, **options):
                return host(directory, workflow_role_preview=args.workflow_role_preview, **options)

            if args.workflow_role_preview:
                from workflow_conditional_merge import run_case as exercise_conditional_merge
                exercise_conditional_merge(open_host, signer, cli, "kill-after-put")
                exercise_registry_rehearsal(cli, open_host, state / "registry-rehearsal", signer)
                exercise_finding_exchange(cli, open_host, state / "finding-exchange")

            exercise_manifest_registry(open_host, state / "manifest-registry", signer)
            exercise_manifest_mirror(open_host, state / "manifest-mirror", signer)
            exercise_manifest_checkpoint(open_host, state / "manifest-checkpoint", signer)
            exercise_registry_sync(cli, open_host, state / "registry-sync", signer)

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
                if not args.workflow_role_preview:
                    from claim_eligibility import exercise as exercise_claim_eligibility
                    from claim_eligibility import exercise_limits as exercise_claim_eligibility_limits
                    from composable_trial import exercise as exercise_composable
                    from eligibility_policy import exercise as exercise_eligibility_policy
                    from provider_supervision import exercise as exercise_provider_supervision
                    from task_secret_authoring import exercise as exercise_task_secret_authoring
                    from worker_selection import exercise as exercise_worker_selection
                    from worker_selection import exercise_cli as exercise_worker_selection_cli

                    exercise_composable(url, signer)
                    authoring_client = state / "task-secret-authoring-client"
                    authoring_client.mkdir()
                    exercise_task_secret_authoring(url, signer, Path(cli), authoring_client)
                    eligibility_client = state / "eligibility-policy-client"
                    eligibility_client.mkdir()
                    exercise_eligibility_policy(url, signer, Path(cli), eligibility_client)
                    exercise_claim_eligibility(url, signer)
                    exercise_claim_eligibility_limits(url, signer)
                    provider_client = state / "provider-supervision-client"
                    provider_client.mkdir()
                    exercise_provider_supervision(url, signer, Path(cli), provider_client)
                    selection_client = state / "worker-selection-client"
                    selection_client.mkdir()
                    exercise_worker_selection(url, signer)
                    exercise_worker_selection_cli(url, Path(cli), selection_client)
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


if __name__ == "__main__":
    main()
