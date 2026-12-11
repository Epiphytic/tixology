"""Check signed cold admission of the working held-head successor fixtures.

Use preview hosts compiled with the synthetic QUALIFICATION values and
TIXOLOGY_LIFECYCLE_WORKING_ROLES=1. Supply a Worker config that points to the
prebuilt local shim and omits its build command. Use the disposable fixture
signer. The opt-in --expect-stage-success probe stays red until the hosts
recognize both successor sources.
"""

import argparse
from hashlib import sha256
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import tomllib
from unittest.mock import patch

from rdf_revision_index import latest_schema_version
from run import ROOT, native, worker
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_staged_admission import ACTIVATIONS, WORKING_DIGEST
from signing import OPERATOR
from workflow_lifecycle_first_event import (
    PACKAGES_ROUTE, PROJECT, QUALIFICATION, WORKFLOW, candidate, refused_pin, request,
)
from workflow_staged_integration import check_schema
from workflow_staged_integrator_recovery import prepare_hold

FIXTURES = ROOT / "crates/workflow/tests/fixtures"
SUCCESSORS = (
    (
        "predetermined-tree-lifecycle-working-hold-rework-preview",
        "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805",
        "cfbb0fcad82f1d2e20bbf39e8a786b49dac42452492dc31c5c5442071f464490",
    ),
    (
        "suggestion-pool-lifecycle-working-hold-rework-preview",
        "36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73",
        "381fee69fa83e3a53850efe72f8869cd79e29f17f3f9588763d9fca66d52b2f1",
    ),
)
APPROVAL_SUCCESSOR = (
    "predetermined-tree-lifecycle-approval-enabled-hold-rework-preview",
    "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71",
    "89abb80caaab5aeed81d8ce21dfb8762d2bf3684d555d9c84635a52127c1381b",
)
LEGACY_SUGGESTION = (
    "suggestion-pool-lifecycle-working-preview",
    "38eb8535e770c7983321d8a00b6d6e4abf3957c93cb7cb7e8a444b81f571be6f",
    "02ed8d5f5c8b0e00a1ecf9d9e17d0945eedd49d4a6b536ea59d1bfd2747d4b75",
)
UNRECOGNIZED = {"error": "unrecognized staged lifecycle package source"}


def staged_body(package):
    name, digest, source_hash = package
    source = (FIXTURES / f"{name}.ttl").read_bytes()
    assert sha256(source).hexdigest() == source_hash, name
    return {"digest": digest, "turtle": source.decode(), "staged_qualification": QUALIFICATION}


def receipt_route(digest):
    return f"{PACKAGES_ROUTE}/{digest}/staged-admission"


def signed_readback(send, held_workflow, tasks):
    return tuple(send("GET", route, raw=True) for route in (
        ACTIVATIONS, receipt_route(WORKING_DIGEST), WORKFLOW, held_workflow,
        *(task + "/workflow" for task in tasks),
    ))


def cold_refusals(host, options, state, signer, label, *, include_approval=False):
    packages = (*SUCCESSORS, LEGACY_SUGGESTION)
    if include_approval:
        packages = (*packages, APPROVAL_SUCCESSOR)
    with host(state, **options) as origin:
        send = request(origin, signer)
        _, held_workflow, _, (expiry_route, expiry_body, expiry_receipt), _ = prepare_hold(
            send, state, repeated=False,
        )
        check_schema(state, latest_schema_version())
        tasks = []
        for index in range(len(packages)):
            name = f"cold-held-source-{index}"
            candidate(send, name)
            tasks.append(f"{PROJECT}/tasks/{name}")
        before = signed_readback(send, held_workflow, tasks)
        rows = project_snapshot(state)

        for package, task in zip(packages, tasks, strict=True):
            body = staged_body(package)
            assert send("POST", PACKAGES_ROUTE, body, status=400) == UNRECOGNIZED, package[0]
            assert project_snapshot(state) == rows, (package[0], "stage")
            send("GET", receipt_route(body["digest"]), status=404)
            refused_pin(send, task=task, digest=body["digest"])
            assert signed_readback(send, held_workflow, tasks) == before, package[0]
            assert project_snapshot(state) == rows, (package[0], "pin")
            print(f"{label} {package[0]}: stage 400, receipt 404, pin 400, project rows unchanged",
                  flush=True)

    with host(state, **options) as origin:
        send = request(origin, signer)
        assert signed_readback(send, held_workflow, tasks) == before
        assert send("POST", expiry_route, expiry_body, raw=True) == expiry_receipt
        assert project_snapshot(state) == rows
        print(f"{label}: restart and signed legacy expiry replay preserved exact receipts and project rows",
              flush=True)


def probe_stage_success(host, options, state, signer, label):
    failures = []
    with host(state, **options) as origin:
        send = request(origin, signer)
        send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, status=201)
        for package in SUCCESSORS:
            body = staged_body(package)
            try:
                receipt = send("POST", PACKAGES_ROUTE, body)
                assert receipt["status"] == "staged" and receipt["digest"] == body["digest"], receipt
            except AssertionError as error:
                failures.append(f"{label} {package[0]}: {error}")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-bin", "worker-config", "signer"):
        parser.add_argument("--" + name, type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--expect-stage-success", action="store_true")
    mode.add_argument("--include-approval-successor", action="store_true",
                      help="also verify cold refusal of the exact approval-enabled successor")
    args = parser.parse_args()
    signer = args.signer.resolve(strict=True)
    config = args.worker_config.resolve(strict=True)
    settings = tomllib.loads(config.read_text())
    if "build" in settings or not (config.parent / settings["main"]).is_file():
        parser.error("Worker config must reference a prebuilt local shim and omit [build]")
    hosts = (
        ("SQLite", native, {"executable": args.native_bin.resolve(strict=True)}),
        ("workerd", worker, {"config": config}),
    )
    failures = []
    for label, host, options in hosts:
        with TemporaryDirectory(prefix="ungated-held-successor-") as temporary:
            env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
            env.update(
                XDG_CONFIG_HOME=temporary,
                XDG_STATE_HOME=temporary,
                CLOUDFLARE_CF_FETCH_ENABLED="false",
                CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(temporary) / "registry"),
                WRANGLER_LOG_PATH=str(Path(temporary) / "wrangler.log"),
                npm_config_offline="true",
            )
            with patch.dict(os.environ, env, clear=True):
                state = Path(temporary) / "project"
                if args.expect_stage_success:
                    failures.extend(probe_stage_success(host, options, state, signer, label))
                else:
                    cold_refusals(host, options, state, signer, label, include_approval=args.include_approval_successor)
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
