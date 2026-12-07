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
PREVIEW_RULE = b"w:requireTrue w:currentRevision, w:activeRoleLease"
WORKER = ROOT / "crates/worker"
PREVIEW_OUTPUT = "target/role-preview-dist"


ROLE_TEST = [
    "cargo", "test", "--locked", "--manifest-path", str(ROOT / "qa/Cargo.toml"),
    "--test", "workflow_role_preview",
]
UPGRADE_TEST = "preview_one_signed_evidence_survives_host_schema_upgrade"


def check_binary(path, preview):
    data = path.read_bytes()
    for exact in (PREVIEW_RULE, PREVIEW_DIGEST.encode(), REVIEWED_PREVIEW_RULE,
                  REVIEWED_PREVIEW_DIGEST.encode()):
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
            "XDG_CONFIG_HOME": str(config),
            "XDG_STATE_HOME": str(Path(state) / "cli-state"),
        }
        if preview and cli:
            env["TIXOLOGY_REVIEW_ROLE_CLI"] = str(cli)
        tests = ["--", "--include-ignored", "--skip", UPGRADE_TEST] if preview else []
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


def check_upgrade(open_old_host, open_new_host):
    with TemporaryDirectory(prefix="workflow-role-upgrade-") as state:
        fixture = {
            **os.environ,
            "TIXOLOGY_ROLE_UPGRADE_PROJECT": "preview-role-upgrade",
            "TIXOLOGY_ROLE_UPGRADE_PROOF": str(Path(state) / "signed-evidence.json"),
        }
        for stage, expected, open_host in [
            ("seed", 26, open_old_host), ("verify", 27, open_new_host),
        ]:
            with open_host(state) as url:
                subprocess.run(
                    ROLE_TEST + ["--", UPGRADE_TEST, "--exact", "--ignored"],
                    env={**fixture, "TIXOLOGY_TEST_URL": url, "TIXOLOGY_ROLE_UPGRADE_STAGE": stage},
                    check=True,
                )
            check_schema_version(state, expected)


def check_native(default, preview, previous, cli):
    for binary, enabled in [(default, False), (preview, True)]:
        check_binary(binary, enabled)
        check_host(lambda state: native(state, executable=binary), enabled, cli)
    if previous:
        check_upgrade(
            lambda state: native(state, executable=previous),
            lambda state: native(state, executable=preview),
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
        if previous:
            check_upgrade(
                lambda state: worker(state, config=previous),
                lambda state: worker(state, config=file.name),
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=("native", "worker", "both"), default="both")
    parser.add_argument("--native-default", type=Path)
    parser.add_argument("--native-preview", type=Path)
    parser.add_argument("--native-v26", type=Path, help="locally built v26 preview native binary")
    parser.add_argument("--worker-v26", type=Path, help="local v26 preview Wrangler config")
    parser.add_argument("--cli-preview", type=Path, help="locally built opt-in reviewer CLI")
    args = parser.parse_args()
    cli = args.cli_preview.resolve() if args.cli_preview else None
    if args.host != "worker":
        if not args.native_default or not args.native_preview:
            parser.error("native checks require separately built --native-default and --native-preview")
        check_native(
            args.native_default.resolve(), args.native_preview.resolve(),
            args.native_v26.resolve() if args.native_v26 else None, cli,
        )
    if args.host != "native":
        check_workerd(args.worker_v26.resolve() if args.worker_v26 else None, cli)
