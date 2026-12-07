"""Check exact workflow role previews over signed local HTTP."""

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory

from run import ROOT, native, worker


PREVIEW_DIGEST = "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd"
REVIEWED_PREVIEW_DIGEST = "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79"
REVIEWED_PREVIEW_RULE = b"w:operation w:reviewTechnical"
REWORK_PREVIEW_DIGEST = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8"
REWORK_PREVIEW_RULE = b"w:operation w:enrollRework"
INTEGRATION_PREVIEW_DIGEST = "40930aaffd1e6581b77c3e8d1dc90795ff029de67830e57132f38de1e430f524"
INTEGRATION_PREVIEW_RULE = b"w:operation w:recordTaskIntegration"
HOLD_PREVIEW_DIGEST = "d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582"
HOLD_PREVIEW_RULE = b"w:operation w:requestBuilderHold"
AUTHORIZATION_PREVIEW_DIGEST = "726214fb63c1e52a4bbe0e010c8349dac6baf5e7e6437ab9f334dece72589e91"
AUTHORIZATION_PREVIEW_RULE = b"w:operation w:requestTaskAuthorization"
BUILD_DISPATCH_PREVIEW_DIGEST = "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254"
BUILD_DISPATCH_PREVIEW_RULE = b"w:operation w:dispatchCommittedArtifact"
SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST = "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32"
SINGLE_PARENT_INTEGRATION_PREVIEW_RULE = b"w:requireEvidence w:verifiedTaskSingleParentIntegration"
CLOSEOUT_PREVIEW_DIGEST = "e52d857efca1ec1970469311ae0678f754ea8fbb72978b3340aed568792ac311"
CLOSEOUT_PREVIEW_RULE = b"w:requireEvidence w:verifiedTaskCloseout"
CHANGED_HEAD_PREVIEW_DIGEST = "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c"
CHANGED_HEAD_PREVIEW_RULE = b"w:operation w:invalidateIntegrationHead"
PHASE_CHILD_PREVIEW_DIGEST = "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984"
PHASE_CHILD_PREVIEW_RULE = b'w:version "2.0.0-role-lease-preview.11"'
PHASE_COVERAGE_MARKER = b"invalid phase coverage child evidence"
BUILDER_READY_MARKER = b"invalid builder-ready pagination query"
BUILDER_WAKE_MARKER = b"invalid builder wake query"
CURRENT_PREVIEW_SCHEMA = max(
    int(path.name[:4]) for path in (ROOT / "migrations").glob("[0-9][0-9][0-9][0-9]_*.sql")
)
PREVIEW_RULE = b"w:requireTrue w:currentRevision, w:activeRoleLease"
WORKER = ROOT / "crates/worker"
PREVIEW_OUTPUT = "target/role-preview-dist"


ROLE_TEST = [
    "cargo", "test", "--locked", "--manifest-path", str(ROOT / "qa/Cargo.toml"),
    "--test", "workflow_role_preview",
]
UPGRADE_TESTS = {
    26: "preview_one_signed_evidence_survives_host_schema_upgrade",
    27: "preview_two_signed_evidence_survives_rework_host_schema_upgrade",
}


def check_binary(path, preview):
    data = path.read_bytes()
    # Migration 0039 uses this public digest to preserve exact frozen pins in both builds.
    assert PHASE_CHILD_PREVIEW_DIGEST.encode() in data, (path, PHASE_CHILD_PREVIEW_DIGEST)
    for exact in (PREVIEW_RULE, PREVIEW_DIGEST.encode(), REVIEWED_PREVIEW_RULE,
                  REVIEWED_PREVIEW_DIGEST.encode(), REWORK_PREVIEW_RULE,
                  REWORK_PREVIEW_DIGEST.encode(), INTEGRATION_PREVIEW_RULE,
                  INTEGRATION_PREVIEW_DIGEST.encode(), HOLD_PREVIEW_RULE, HOLD_PREVIEW_DIGEST.encode(),
                  AUTHORIZATION_PREVIEW_RULE, AUTHORIZATION_PREVIEW_DIGEST.encode(),
                  BUILD_DISPATCH_PREVIEW_RULE, BUILD_DISPATCH_PREVIEW_DIGEST.encode(),
                  SINGLE_PARENT_INTEGRATION_PREVIEW_RULE, SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST.encode(),
                  CLOSEOUT_PREVIEW_RULE, CLOSEOUT_PREVIEW_DIGEST.encode(),
                  CHANGED_HEAD_PREVIEW_RULE, CHANGED_HEAD_PREVIEW_DIGEST.encode(),
                  PHASE_CHILD_PREVIEW_RULE, PHASE_COVERAGE_MARKER, BUILDER_READY_MARKER,
                  BUILDER_WAKE_MARKER):
        assert (exact in data) == preview, (path, exact)


def check_host(open_host, preview, cli=None):
    with TemporaryDirectory(prefix="workflow-role-http-") as state, open_host(state) as url:
        config = Path(state) / "cli-config"
        env = {
            **os.environ,
            "TIXOLOGY_TEST_URL": url,
            "TIXOLOGY_ROLE_PREVIEW": "1" if preview else "0",
            "TIXOLOGY_ROLE_PREVIEW_DIGEST": PREVIEW_DIGEST,
            "TIXOLOGY_REVIEW_ROLE_PREVIEW_DIGEST": REVIEWED_PREVIEW_DIGEST,
            "TIXOLOGY_REWORK_ROLE_PREVIEW_DIGEST": REWORK_PREVIEW_DIGEST,
            "XDG_CONFIG_HOME": str(config),
            "XDG_STATE_HOME": str(Path(state) / "cli-state"),
        }
        if preview and cli:
            env["TIXOLOGY_REVIEW_ROLE_CLI"] = str(cli)
        skipped_upgrades = [arg for test in UPGRADE_TESTS.values() for arg in ("--skip", test)]
        tests = ["--features", "workflow-role-preview", "--", "--include-ignored", *skipped_upgrades] if preview else []
        subprocess.run(ROLE_TEST + tests, env=env, check=True)


def check_schema_version(state, expected):
    root = Path(state)
    for path in sorted(set(root.rglob("*.sqlite")) | set(root.rglob("*.sqlite3"))):
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db:
            db.execute("PRAGMA query_only = ON")
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'workflow_attempts'").fetchone():
                continue
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'tixology_schema'").fetchone():
                found = db.execute("SELECT version FROM tixology_schema").fetchone()
            else:
                found = db.execute("PRAGMA user_version").fetchone()
            assert found == (expected,), (path, found, expected)
            return
    raise AssertionError(f"No workflow project database in {state}")


def check_upgrade(open_old_host, open_new_host, old_version):
    with TemporaryDirectory(prefix="workflow-role-upgrade-") as state:
        fixture = {
            **os.environ,
            "TIXOLOGY_ROLE_UPGRADE_PROJECT": "preview-role-upgrade",
            "TIXOLOGY_ROLE_UPGRADE_PROOF": str(Path(state) / "signed-evidence.json"),
        }
        for stage, expected, open_host in [
            ("seed", old_version, open_old_host), ("verify", CURRENT_PREVIEW_SCHEMA, open_new_host),
        ]:
            with open_host(state) as url:
                subprocess.run(
                    ROLE_TEST + [
                        "--features", "workflow-role-preview",
                        "--", UPGRADE_TESTS[old_version], "--exact", "--ignored",
                    ],
                    env={**fixture, "TIXOLOGY_TEST_URL": url, "TIXOLOGY_ROLE_UPGRADE_STAGE": stage},
                    check=True,
                )
            check_schema_version(state, expected)


def check_native(default, preview, previous, cli):
    for binary, enabled in [(default, False), (preview, True)]:
        check_binary(binary, enabled)
        check_host(lambda state: native(state, executable=binary), enabled, cli)
    for version, old_binary in previous.items():
        check_upgrade(
            lambda state: native(state, executable=old_binary),
            lambda state: native(state, executable=preview),
            version,
        )


def check_workerd(previous, cli):
    subprocess.run(
        ["worker-build", "--release", "--out-dir", PREVIEW_OUTPUT,
         "--locked", "--features", "workflow-role-preview"],
        cwd=WORKER,
        env={**os.environ, "CARGO_TARGET_DIR": str(WORKER / "target/role-preview")},
        check=True,
    )
    config = (
        (WORKER / "wrangler.toml").read_text()
        .replace('[build]\ncommand = "worker-build --release --locked"\n', "")
        .replace('main = "build/worker/shim.mjs"', f'main = "{PREVIEW_OUTPUT}/worker/shim.mjs"')
    )
    assert f'main = "{PREVIEW_OUTPUT}/worker/shim.mjs"' in config and "[build]" not in config
    check_binary(WORKER / PREVIEW_OUTPUT / "index_bg.wasm", True)
    check_host(worker, False)
    check_binary(WORKER / "build/index_bg.wasm", False)
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=WORKER) as file:
        file.write(config)
        file.flush()
        check_host(lambda state: worker(state, config=file.name), True, cli)
        for version, old_config in previous.items():
            check_upgrade(
                lambda state: worker(state, config=old_config),
                lambda state: worker(state, config=file.name),
                version,
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=("native", "worker", "both"), default="both")
    parser.add_argument("--native-default", type=Path)
    parser.add_argument("--native-preview", type=Path)
    parser.add_argument("--native-v26", type=Path, help="locally built v26 preview native binary")
    parser.add_argument("--worker-v26", type=Path, help="local v26 preview Wrangler config")
    parser.add_argument("--native-v27", type=Path, help="locally built v27 preview native binary")
    parser.add_argument("--worker-v27", type=Path, help="local v27 preview Wrangler config")
    parser.add_argument("--cli-preview", type=Path, help="locally built opt-in reviewer CLI")
    args = parser.parse_args()
    cli = args.cli_preview.resolve() if args.cli_preview else None
    if args.host != "worker":
        if not args.native_default or not args.native_preview:
            parser.error("native checks require separately built --native-default and --native-preview")
        check_native(
            args.native_default.resolve(), args.native_preview.resolve(),
            {version: path.resolve() for version, path in
             [(26, args.native_v26), (27, args.native_v27)] if path}, cli,
        )
    if args.host != "native":
        check_workerd({version: path.resolve() for version, path in
                       [(26, args.worker_v26), (27, args.worker_v27)] if path}, cli)
