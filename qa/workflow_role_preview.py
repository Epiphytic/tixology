"""Check the builder lease preview over signed local HTTP."""

import argparse
import os
from pathlib import Path
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory

from run import ROOT, native, worker


PREVIEW_DIGEST = "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd"
PREVIEW_RULE = b"w:requireTrue w:currentRevision, w:activeRoleLease"
WORKER = ROOT / "crates/worker"
PREVIEW_OUTPUT = "target/role-preview-dist"


def check_binary(path, preview):
    data = path.read_bytes()
    assert (PREVIEW_RULE in data) == preview, path
    assert (PREVIEW_DIGEST.encode() in data) == preview, path


def check_host(open_host, preview):
    with TemporaryDirectory(prefix="workflow-role-http-") as state, open_host(state) as url:
        config = Path(state) / "cli-config"
        env = {
            **os.environ,
            "TIXOLOGY_TEST_URL": url,
            "TIXOLOGY_ROLE_PREVIEW": "1" if preview else "0",
            "TIXOLOGY_ROLE_PREVIEW_DIGEST": PREVIEW_DIGEST,
            "XDG_CONFIG_HOME": str(config),
            "XDG_STATE_HOME": str(Path(state) / "cli-state"),
        }
        command = [
            "cargo", "test", "--locked", "--manifest-path", str(ROOT / "qa/Cargo.toml"),
            "--test", "workflow_role_preview",
        ]
        if preview:
            command.extend(["--features", "workflow-role-preview", "--", "--include-ignored"])
        subprocess.run(command, env=env, check=True)


def check_native(default, preview):
    for binary, enabled in [(default, False), (preview, True)]:
        check_binary(binary, enabled)
        check_host(lambda state: native(state, executable=binary), enabled)


def check_workerd():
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
        check_host(lambda state: worker(state, config=file.name), True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=("native", "worker", "both"), default="both")
    parser.add_argument("--native-default", type=Path)
    parser.add_argument("--native-preview", type=Path)
    args = parser.parse_args()
    if args.host != "worker":
        if not args.native_default or not args.native_preview:
            parser.error("native checks require separately built --native-default and --native-preview")
        check_native(args.native_default.resolve(), args.native_preview.resolve())
    if args.host != "native":
        check_workerd()
