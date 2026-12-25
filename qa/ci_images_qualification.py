# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1", "pyyaml==6.0.3"]
# ///
"""Qualify converted MCI-06 ci-images and macos-file-events plans on SQLite and workerd."""
import argparse
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic, time
from unittest import mock

from coincurve import PrivateKey
from run import ROOT, cargo_target, native, worker

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
sys.path.insert(0, str(ROOT / "docs/checks"))
from signing import OPERATOR, build_signer
from ticket_ci_hosts import LISTENER_KEYS, ci_claim, npub
from vectors import canonical, seal
from workflow_rework_profile import signed

PROJECT = "ci-mci06"
IMAGE_DIGEST = "sha256:" + "e" * 64
POLICY_SHA = "c" * 64
SHADOW_REPO = "127.0.0.1:5000/shadow/tixology-ci"
DOCKERFILE_REL = ".github/ci/Dockerfile"


def _resolve_tix_bin():
    for env_key in ("TIXOLOGY_TEST_TIX_BIN",):
        val = os.environ.get(env_key)
        if val:
            cand = Path(val).resolve()
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
            raise RuntimeError(f"{env_key} is not an executable file: {cand}")
    target_dir = os.environ.get("CARGO_TARGET_DIR")
    if target_dir:
        cand = (Path(target_dir) / "debug" / "tix").resolve()
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
        raise RuntimeError(f"CARGO_TARGET_DIR tix binary not found: {cand}")
    manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(
        ["cargo", "build", "--locked", "--manifest-path", manifest, "--bin", "tix"],
        check=True,
    )
    return (cargo_target(manifest) / "debug" / "tix").resolve()


def _utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_fake_docker(root, *, fail_verify=False):
    if not shutil.which("sha256sum", path="/usr/bin:/bin"):
        sha = root / "sha256sum"
        sha.write_text('#!/bin/sh\nexec shasum -a 256 "$@"\n')
        sha.chmod(0o700)
    fake = root / "docker"
    digest = "a" * 64
    fake.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$CALLS_LOG"
case "$1" in
    buildx) [[ "$2" == "version" ]] ;;
    build)
        cmp - "$RECIPE_PATH"
        test -z "${{GH_TOKEN:-}}"
        echo "$*" | grep -q -- "--provenance=false"
        ;;
    run)
        test -z "${{GH_TOKEN:-}}"
        echo "$*" | grep -q -- "--network none"
        if [[ "{str(fail_verify).lower()}" == "true" ]]; then
            echo "offline verify failed" >&2
            exit 1
        fi
        ;;
    push)
        test "$2" == "$EXPECTED_TARGET"
        test -z "$(grep -l "$SHADOW_TOKEN" "$DOCKER_CONFIG/config.json" || true)"
        printf '%s\\n' "127.0.0.1:5000" | docker-credential-phase get | python3 -c 'import json,os,sys; d=json.load(sys.stdin); assert d["Secret"] == os.environ["SHADOW_TOKEN"]'
        echo "$2: digest: sha256:{digest} size: 777"
        ;;
    image)
        [[ "$2" == "rm" ]]
        echo "$3" >> "$REMOVED_LOG"
        ;;
    *) exit 1 ;;
esac
""")
    fake.chmod(0o700)


def _run_shadow_check(cli, arch, *, fail_verify=False):
    recipe = ROOT / DOCKERFILE_REL
    recipe_sha = sha256(recipe.read_bytes()).hexdigest()
    target = f"{SHADOW_REPO}:{arch}-{recipe_sha}"
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        _write_fake_docker(root, fail_verify=fail_verify)
        calls = root / "calls.log"
        removed = root / "removed.log"
        cmd = [
            str(cli),
            "ci",
            "images",
            "image-pipeline",
            "--arch",
            arch,
            "--recipe",
            str(recipe),
            "--shadow-repo",
            SHADOW_REPO,
            "--runner-temp",
            str(root),
            "--actor",
            "shadow-ci",
        ]
        if not fail_verify:
            cmd.extend(["--expected-digest", "sha256:" + "a" * 64])
        env = dict(os.environ)
        env.update({
            "PATH": f"{root}:/usr/bin:/bin",
            "CALLS_LOG": str(calls),
            "REMOVED_LOG": str(removed),
            "RECIPE_PATH": str(recipe),
            "EXPECTED_TARGET": target,
            "SHADOW_ACTOR": "shadow-ci",
            "SHADOW_TOKEN": "fixture-shadow-token-only",
        })
        proc = subprocess.run(cmd, env=env, text=True, capture_output=True, check=False)
        expected_rc = 1 if fail_verify else 0
        assert proc.returncode == expected_rc, (
            f"unexpected rc={proc.returncode} (expected {expected_rc}):\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
        result = json.loads(proc.stdout)
        assert result["cleaned"] is True
        assert removed.read_text().strip() == target
        assert not list(root.glob("docker.*"))
        if fail_verify:
            assert "push" not in calls.read_text()
        else:
            assert "push" in calls.read_text()
        return result


def _upload_and_seal(send, listener_key, listener_hex, offer, check, devcontainer, *, outcome, exit_code, log_line):
    assignment = offer["assignment"]
    run = assignment["run"]
    generation = assignment["generation"]
    actor = {2: 2, 3: 3, 4: 4}[
        next(k for k, v in LISTENER_KEYS.items() if v == listener_hex)
    ]

    def upload(body):
        return send("POST", "/ci/log", {"run_id": run, "generation": generation, **body}, actor=actor)

    assert upload({
        "action": "append", "position": 0, "stream": "stdout",
        "data": b64encode(b"mci06 qualification output\n").decode(),
    }) == {"next_position": 1}
    assert upload({
        "action": "append", "position": 1, "stream": "stderr",
        "data": b64encode((log_line + "\n").encode()).decode(),
    }) == {"next_position": 2}
    archive = upload({"action": "finish", "chunks": 2, "complete": True})
    assert archive["archive"]["complete"] is True
    assert archive["truncated"] is False

    request = offer["request"]
    predicate = {key: value for key, value in request.items() if key not in ("checks", "state", "version")}
    predicate.update(
        request_sha256=assignment["request_sha256"],
        check=check,
        run_id=run,
        attempt=offer["attempt"],
        listener=npub(listener_hex),
        generation=generation,
        container="mci06-fixture",
        image=IMAGE_DIGEST,
        devcontainer=devcontainer,
        started_at=_utc(assignment["issued_at"] // 1000),
        stopped_at=_utc(int(time())),
        exit_code=exit_code,
        signal=None,
        result_code=outcome,
        error_tail=archive["error_tail"],
        truncated=archive["truncated"],
        summary=f"MCI-06 {check['check_id']} {outcome}",
        review=None,
        archive={"manifest": archive["archive"]["manifest"], "sha256": archive["archive"]["sha256"], "complete": True},
    )
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://tixology.org/check/v1",
        "subject": [{"name": predicate["archive"]["manifest"], "digest": {"sha256": predicate["archive"]["sha256"]}}],
        "predicate": predicate,
    }
    res = send("POST", "/ci/receipts", {
        "run_id": run,
        "archive_key_version": 1,
        "envelope": canonical(seal(statement, listener_key)).decode(),
    }, actor=actor)
    assert res == {"run_id": run, "outcome": outcome}
    return res


def exercise(origin, signer, assignment_signer, bundle, host_label, cli):
    started = monotonic()
    out = Path(bundle["out"])
    bundle_digest = bundle["digest"]
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip()

    def send(method, path, body=None, **options):
        return signed(origin, signer, method, f"/projects/{PROJECT}" + path, body, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)

    locks = {
        "j0r0": json.loads((out / "j0r0/builder.lock.json").read_text()),
        "j0r1": json.loads((out / "j0r1/builder.lock.json").read_text()),
        "j1r0": json.loads((out / "j1r0/host.lock.json").read_text()),
    }
    check_specs = {
        "amd64": {
            "check_id": "build-verify-publish-amd64",
            "version": "1",
            "kind": "command",
            "argv": locks["j0r0"]["plan"]["checks"][0]["argv"],
        },
        "arm64": {
            "check_id": "build-verify-publish-arm64",
            "version": "1",
            "kind": "command",
            "argv": locks["j0r1"]["plan"]["checks"][0]["argv"],
        },
        "darwin": {
            "check_id": "qualify-macos-file-events",
            "version": "1",
            "kind": "command",
            "argv": locks["j1r0"]["plan"]["checks"][0]["argv"],
        },
    }
    fleet = [
        ("epiphytic-linux-x64", 2, "linux/amd64", check_specs["amd64"]["check_id"]),
        ("epiphytic-linux-arm64", 3, "linux/arm64", check_specs["arm64"]["check_id"]),
        ("epiphytic-darwin-arm64", 4, "darwin/arm64", check_specs["darwin"]["check_id"]),
    ]
    for listener_id, actor, platform, check_id in fleet:
        principal = LISTENER_KEYS[actor]
        send("POST", "/ci/listeners", {
            "id": listener_id,
            "principal": principal,
            "npub": npub(principal),
            "issuer_principal": OPERATOR,
            "issuer_npub": npub(OPERATOR),
            "audience": "epiphytic-ci",
            "capacity": 1,
            "generation": 1,
            "archive_retention_seconds": 600,
            "lease_seconds": 120,
            "bindings": [{
                "project": PROJECT,
                "policy_sha256": POLICY_SHA,
                "check": check_id,
                "platform": platform,
                "image": IMAGE_DIGEST,
            }],
        })

    def approve_plan(row, platform, check):
        devcontainer = {
            "repository": "epiphytic/tixology-ci",
            "commit": head,
            "version": "1",
            "platform": platform,
        }
        plan_input = {
            "repository": "Epiphytic/tixology",
            "head": head,
            "tree": tree,
            "policy_sha256": POLICY_SHA,
            "execution_sha256": locks[row]["plan_sha256"],
            "execution": {
                "devcontainer": devcontainer,
                "image": IMAGE_DIGEST,
                "error_tail_limit": 10,
                "approval": bundle_digest,
            },
            "checks": [check],
        }
        plan_sha = send("POST", "/ci/plans", plan_input)["plan_sha256"]
        return plan_sha, devcontainer

    amd_plan, amd_dc = approve_plan("j0r0", "linux/amd64", check_specs["amd64"])
    arm_plan, arm_dc = approve_plan("j0r1", "linux/arm64", check_specs["arm64"])
    mac_plan, mac_dc = approve_plan("j1r0", "darwin/arm64", check_specs["darwin"])

    def submit_task(task_id, plan_sha, check_id):
        send("POST", "/nodes", {"id": task_id, "path": f"/task/{task_id}/", "title": task_id}, expect=201)
        return send("POST", f"/tasks/{task_id}/ci/requests", {
            "revision": 1, "plan_sha256": plan_sha, "check_ids": [check_id],
        })

    def claim(listener_id, actor, expected_platform, expected_check):
        offer = send("POST", "/ci/ready", {"listener": listener_id, "generation": 1}, actor=actor)
        assignment = offer["assignment"]
        assert assignment is not None, (listener_id, offer)
        assert assignment["binding"]["platform"] == expected_platform
        assert assignment["binding"]["check"] == expected_check
        send("POST", "/ci/claim", ci_claim(assignment, assignment_signer, LISTENER_KEYS[actor], actor=actor), actor=actor)
        send("POST", "/ci/update", {"run_id": assignment["run"], "state": "running", "generation": 1}, actor=actor)
        return offer

    # 1. Submit amd64 and verify arm64/darwin listeners cannot steal it (strict platform routing).
    amd_req = submit_task("images-amd64", amd_plan, check_specs["amd64"]["check_id"])
    assert send("POST", "/ci/ready", {"listener": "epiphytic-linux-arm64", "generation": 1}, actor=3)["assignment"] is None
    assert send("POST", "/ci/ready", {"listener": "epiphytic-darwin-arm64", "generation": 1}, actor=4)["assignment"] is None
    amd_offer = claim("epiphytic-linux-x64", 2, "linux/amd64", check_specs["amd64"]["check_id"])
    amd_res = _run_shadow_check(cli, "amd64", fail_verify=False)
    assert amd_res["outcome"] == "passed"
    _upload_and_seal(send, PrivateKey.from_int(2), LISTENER_KEYS[2], amd_offer, check_specs["amd64"], amd_dc,
                     outcome="passed", exit_code=0, log_line=f"shadow pin {amd_res['pin']}")
    assert send("GET", f"/tasks/images-amd64/ci/requests/{amd_req['request_id']}/dispatch")["state"] == "passed"

    # 2. arm64 fails offline verify on attempt 1 -> zero push, cleanup, operator rerun -> attempt 2 passes.
    arm_req = submit_task("images-arm64", arm_plan, check_specs["arm64"]["check_id"])
    arm_offer_1 = claim("epiphytic-linux-arm64", 3, "linux/arm64", check_specs["arm64"]["check_id"])
    arm_fail = _run_shadow_check(cli, "arm64", fail_verify=True)
    assert arm_fail["outcome"] == "failed" and arm_fail["reason"] == "offline_verify_failed"
    _upload_and_seal(send, PrivateKey.from_int(3), LISTENER_KEYS[3], arm_offer_1, check_specs["arm64"], arm_dc,
                     outcome="failed", exit_code=1, log_line="offline_verify_failed")
    arm_detail = f"/tasks/images-arm64/ci/requests/{arm_req['request_id']}"
    assert send("GET", arm_detail + "/dispatch")["checks"][0]["state"] == "failed"
    send("POST", arm_detail + "/reruns", {"run_id": arm_offer_1["assignment"]["run"]}, actor=3, expect=404)
    send("POST", arm_detail + "/reruns", {"run_id": arm_offer_1["assignment"]["run"]})
    arm_offer_2 = claim("epiphytic-linux-arm64", 3, "linux/arm64", check_specs["arm64"]["check_id"])
    assert arm_offer_2["attempt"] == 2
    arm_pass = _run_shadow_check(cli, "arm64", fail_verify=False)
    assert arm_pass["outcome"] == "passed"
    _upload_and_seal(send, PrivateKey.from_int(3), LISTENER_KEYS[3], arm_offer_2, check_specs["arm64"], arm_dc,
                     outcome="passed", exit_code=0, log_line=f"shadow pin {arm_pass['pin']}")
    assert send("GET", arm_detail + "/dispatch")["state"] == "passed"

    # 3. macOS darwin/arm64 operator cancellation while running, slot release, and follow-up request.
    mac_req_1 = submit_task("macos-cancel", mac_plan, check_specs["darwin"]["check_id"])
    mac_offer_1 = claim("epiphytic-darwin-arm64", 4, "darwin/arm64", check_specs["darwin"]["check_id"])
    mac_run_1 = mac_offer_1["assignment"]["run"]
    mac_attempt = f"/tasks/macos-cancel/ci/requests/{mac_req_1['request_id']}/attempts/{mac_run_1}"
    send("POST", mac_attempt, {"generation": 1, "state": "cancelled"})
    assert send("POST", "/ci/ready", {"listener": "epiphytic-darwin-arm64", "generation": 1}, actor=4)["assignment"] is None
    send("POST", "/ci/update", {"run_id": mac_run_1, "generation": 1, "state": "passed"}, actor=4, expect=400)
    send("POST", "/ci/update", {"run_id": mac_run_1, "generation": 1, "state": "cancelled"}, actor=4)
    mac_req_2 = submit_task("macos-rerun", mac_plan, check_specs["darwin"]["check_id"])
    mac_offer_2 = claim("epiphytic-darwin-arm64", 4, "darwin/arm64", check_specs["darwin"]["check_id"])
    _upload_and_seal(send, PrivateKey.from_int(4), LISTENER_KEYS[4], mac_offer_2, check_specs["darwin"], mac_dc,
                     outcome="passed", exit_code=0, log_line="5/5 native watcher trials passed.")
    assert send("GET", f"/tasks/macos-rerun/ci/requests/{mac_req_2['request_id']}/dispatch")["state"] == "passed"

    # 4. Operator supersession durably tombstones a queued request and blocks revival.
    sup_req = submit_task("images-supersede", amd_plan, check_specs["amd64"]["check_id"])
    sup_route = f"/tasks/images-supersede/ci/requests/{sup_req['request_id']}"
    sup_resp = send("POST", sup_route + "/supersede", {})
    assert isinstance(sup_resp["superseded_at"], int) and sup_resp["superseded_at"] > 0
    sup_replay = send("POST", sup_route + "/supersede", {})
    assert sup_replay["superseded_at"] == sup_resp["superseded_at"]
    sup_dispatch = send("GET", sup_route + "/dispatch")
    assert sup_dispatch["state"] == "superseded" and sup_dispatch["superseded_at"] == sup_resp["superseded_at"]
    assert send("POST", "/ci/ready", {"listener": "epiphytic-linux-x64", "generation": 1}, actor=2)["assignment"] is None

    elapsed_ms = round((monotonic() - started) * 1000, 3)
    print(json.dumps({
        "host": host_label,
        "bundle_digest": bundle_digest,
        "amd64_shadow_digest": amd_res["digest"],
        "arm64_attempt1_reason": arm_fail["reason"],
        "arm64_shadow_digest": arm_pass["digest"],
        "macos_cancelled_run": mac_run_1[:12],
        "superseded_at": sup_resp["superseded_at"],
        "elapsed_ms": elapsed_ms,
    }), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("sqlite", "workerd"))
    args = parser.parse_args()
    cli = _resolve_tix_bin()
    signer = build_signer()
    manifest = ROOT / "qa/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest, "--example",
                    "ci_assignment_sign"], check=True)
    assignment_signer = cargo_target(manifest) / "debug/examples/ci_assignment_sign"

    with TemporaryDirectory(prefix="mci06-bundle-") as bundle_tmp:
        bundle_out = subprocess.check_output(
            [
                str(cli),
                "ci",
                "images",
                "convert",
                "--repo-root",
                str(ROOT),
                "--work-dir",
                bundle_tmp,
                "--shadow-repo",
                SHADOW_REPO,
            ],
            text=True,
        )
        bundle = json.loads(bundle_out)
        if args.host in (None, "sqlite"):
            with TemporaryDirectory(prefix="mci06-sqlite-") as state, TemporaryDirectory(prefix="mci06-archive-") as archive:
                env = {"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": str(Path(archive).resolve())}
                with native(Path(state), environment=env) as origin:
                    exercise(origin, signer, assignment_signer, bundle, "sqlite", cli)
        if args.host in (None, "workerd"):
            directory = ROOT / "crates/worker"
            build_out = directory / "build/ci-mci06"
            subprocess.run(["worker-build", "--release", "--locked", "--out-dir", "build/ci-mci06",
                            "--features", "storage-probe"], cwd=directory, check=True)
            config = (directory / "wrangler.toml").read_text().replace(
                '[build]\ncommand = "worker-build --release --locked"\n', "",
            ).replace('main = "build/worker/shim.mjs"', 'main = "build/ci-mci06/worker/shim.mjs"')
            config += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "ci-mci06-fixture"\n'
            config += '\n[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
            config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
            config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
            try:
                with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings, TemporaryDirectory(prefix="mci06-workerd-") as state:
                    settings.write(config)
                    settings.flush()
                    with worker(Path(state), config=Path(settings.name)) as origin:
                        exercise(origin, signer, assignment_signer, bundle, "workerd", cli)
            finally:
                shutil.rmtree(build_out, ignore_errors=True)


if __name__ == "__main__":
    main()
