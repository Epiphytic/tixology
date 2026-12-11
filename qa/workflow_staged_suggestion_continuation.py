"""Run the common signed lifecycle suite after exact 0.5 suggestion intake.

Build the candidate hosts with the exact compile qualification. The profile
capability is installed by the candidate migration.
"""

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from test_lifecycle_staged_admission import build_signer, signed
from workflow_integrating_holds import explicit_case, isolated_config, legacy_receipts
from workflow_signed_staged_suggestion_intake import DIGEST, SOURCE
from workflow_staged_suggestion_selection_preview import common_intake_setup, seed_common_witness
from workflow_staged_suggestion_selection_schema import assert_sealed_profile
from workflow_staged_working_roles import WORKING_ROLE_PACKAGE, WorkingRolePackage


def start_case(host, predecessor, candidate, state, signer):
    with host(state, **predecessor) as origin:
        witness = seed_common_witness(origin, signer)
    with closing(sqlite3.connect(project_db(state))) as database:
        before = schema_version(database)
    _, _, route, body, original = witness
    with host(state, **candidate) as origin:
        assert signed(origin, signer, "POST", route, body, actor=2, raw=True) == original
    with closing(sqlite3.connect(project_db(state))) as database:
        after = schema_version(database)
        assert after == latest_schema_version() and before < after
        assert_sealed_profile(database)
    print(f"{host.__name__} {state.name}: exact signed approval replay across {before} to {after}", flush=True)
    return common_intake_setup(witness)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-bin", "worker-config", "candidate-native-bin", "candidate-worker-config"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--automatic", action="store_true")
    parser.add_argument("--host", choices=["native", "worker"])
    args = parser.parse_args()
    print(f"Fixture host arguments: {args}", flush=True)
    package = WorkingRolePackage(DIGEST, SOURCE, "0.5.0-working-preview", WORKING_ROLE_PACKAGE.technical_transition)
    with TemporaryDirectory(prefix="signed-suggestion-continuation-") as directory:
        root = Path(directory)
        hosts = (
            (native, {"executable": args.native_bin.resolve(strict=True)},
             {"executable": args.candidate_native_bin.resolve(strict=True)}),
            (worker, {"config": isolated_config(args.worker_config.resolve(strict=True), root / "predecessor")},
             {"config": isolated_config(args.candidate_worker_config.resolve(strict=True), root / "candidate")}),
        )
        env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
        env.update(XDG_CONFIG_HOME=directory, XDG_STATE_HOME=directory, CLOUDFLARE_CF_FETCH_ENABLED="false",
                   CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"), WRANGLER_LOG_PATH=str(root / "wrangler.log"))
        with patch.dict(os.environ, env, clear=True):
            signer = build_signer()
            for host, predecessor, candidate in hosts:
                if args.host and args.host != host.__name__:
                    continue
                for outcome, kind in (("ack", "open"), ("ack", "merged"), ("force", "changed")):
                    state = root / f"{host.__name__}-{outcome}-{kind}"
                    intake = start_case(host, predecessor, candidate, state, signer)
                    explicit_case(host, candidate, state, signer, package, outcome=outcome, kind=kind,
                                  schema=latest_schema_version(), through_rework=True, intake_setup=intake)
                legacy_receipts(host, candidate, root / f"{host.__name__}-retained-legacy", signer,
                                kind="merged", schema=latest_schema_version(), predecessor=predecessor,
                                check_applied=False)
                if args.automatic:
                    for kind in ("open", "merged"):
                        state = root / f"{host.__name__}-automatic-{kind}"
                        intake = start_case(host, predecessor, candidate, state, signer)
                        legacy_receipts(host, candidate, state, signer, kind=kind,
                                        schema=latest_schema_version(), predecessor=None,
                                        check_applied=False, package=package, intake_setup=intake)


if __name__ == "__main__":
    main()
