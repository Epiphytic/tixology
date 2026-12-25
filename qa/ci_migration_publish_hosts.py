# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1", "pyyaml==6.0.3", "cryptography==46.0.7"]
# ///
"""Qualify MCI-09 release publication, native provenance, and installer trust on SQLite and local workerd."""
import argparse
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import perf_counter, time

from coincurve import PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from run import ROOT, cargo_target, native, worker

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
sys.path.insert(0, str(ROOT / "docs/checks"))
sys.path.insert(0, str(ROOT / "docs/ci-migration"))
sys.path.insert(0, str(ROOT / ".github/scripts"))
from signing import OPERATOR, build_signer  # noqa: E402
from ticket_ci_hosts import ci_claim, npub  # noqa: E402
from workflow_rework_profile import signed  # noqa: E402
from vectors import canonical, seal  # noqa: E402
import tix_release_publish as pub  # noqa: E402
from test_publish_migration import (  # noqa: E402
    BOT_ID,
    BOT_LOGIN,
    DISP_REPO,
    DISP_REPO_ID,
    LoopbackGitHubState,
    _enc,
    _gen_ssh_key,
    _write_fake_gh_for_setup,
    _write_private,
    start_loopback_github,
)
from tix_shadow import Refused  # noqa: E402

PROJECT = "mci09-fixture"
TAG = "v1.52.0"
IMAGE_DARWIN = "sha256:" + "d" * 64


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_disposable_release_repo(root):
    repo = root / "disposable-repo"
    repo.mkdir()

    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

    git("init", "-q")
    git("config", "user.email", "rehearsal@example.invalid")
    git("config", "user.name", "Rehearsal")
    git("config", "commit.gpgsign", "false")
    for rel in (
        "integrations/agent-turn/plugin.json",
        "integrations/agent-turn/hooks/hooks.json",
        ".github/scripts/stage_codex_release.py",
    ):
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)
    notes_dir = repo / "releases"
    notes_dir.mkdir(parents=True, exist_ok=True)
    notes_path = notes_dir / f"{TAG}.md"
    notes_path.write_text(f"# Release {TAG}\n\nDisposable dual-host rehearsal.\n", "utf-8")
    git("add", ".")
    git("commit", "-qm", f"chore(release): {TAG}")
    commit = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    return repo, commit, tree, notes_path


def run_build_checks(send, assignment_signer, listener_key, listener_hex, actor_num,
                     listener_id, ticket, request, plan_info, asset_logs):
    image = plan_info["execution"]["image"]
    devcontainer = plan_info["execution"]["devcontainer"]
    detail = f"/tasks/{ticket}/ci/requests/{request['request_id']}"
    verified_entries = []
    for _ in range(len(request["checks"])):
        offer = send("POST", "/ci/ready", {"listener": listener_id, "generation": 1}, actor=actor_num)
        assignment = offer["assignment"]
        assert assignment is not None, f"expected offer for {listener_id}"
        run_id = assignment["run"]
        cid = assignment["binding"]["check"]
        check_obj = next(c for c in request["checks"] if c["check_id"] == cid)
        send("POST", "/ci/claim", ci_claim(assignment, assignment_signer, listener_hex, actor=actor_num), actor=actor_num)
        send("POST", "/ci/update", {"run_id": run_id, "state": "running", "generation": 1}, actor=actor_num)
        raw_log = asset_logs[cid]
        scope = {"run_id": run_id, "generation": 1}
        send("POST", "/ci/log", {
            **scope, "action": "append", "position": 0, "stream": "stdout",
            "data": b64encode(raw_log).decode(),
        }, actor=actor_num)
        archive = send("POST", "/ci/log", {
            **scope, "action": "finish", "chunks": 1, "complete": True,
        }, actor=actor_num)
        predicate = {k: v for k, v in request.items() if k not in ("checks", "state", "version")}
        predicate.update(
            request_sha256=assignment["request_sha256"],
            check=check_obj,
            run_id=run_id,
            attempt=offer["attempt"],
            listener=npub(listener_hex),
            generation=1,
            container="fixture",
            image=image,
            devcontainer=devcontainer,
            started_at=utc(assignment["issued_at"] // 1000),
            stopped_at=utc(int(time())),
            exit_code=0,
            signal=None,
            result_code="passed",
            error_tail=list(archive["error_tail"]),
            truncated=bool(archive["truncated"]),
            summary=f"Fixture {cid} passed",
            review=None,
            archive=archive["archive"],
        )
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://tixology.org/check/v1",
            "subject": [{"name": archive["archive"]["manifest"], "digest": {"sha256": archive["archive"]["sha256"]}}],
            "predicate": predicate,
        }
        receipt_resp = send("POST", "/ci/receipts", {
            "run_id": run_id,
            "archive_key_version": 1,
            "envelope": canonical(seal(statement, listener_key)).decode(),
        }, actor=actor_num)
        assert receipt_resp == {"run_id": run_id, "outcome": "passed"}
        trust = {
            "check_id": cid,
            "request_sha256": assignment["request_sha256"],
            "attempt": offer["attempt"],
            "listener_key": listener_hex,
            "generation": 1,
            "image": image,
            "devcontainer": devcontainer,
            "issued_at_ms": assignment["issued_at"],
            "expires_at_ms": assignment["expires_at"],
            "admitted_at_ms": int(time() * 1000),
            "independent_reviewer": False,
            "error_tail_limit": 10,
        }
        verified_entries.append({
            "request_id": request["request_id"],
            "run_id": run_id,
            "check_id": cid,
            "trust": trust,
            "expected_asset": cid,
        })
    return verified_entries


def exercise_host(label, origin, signer, assignment_signer, cli):
    timings = {}
    with TemporaryDirectory(prefix=f"tix-mci09-work-{label}-") as work_tmp:
        work = Path(work_tmp).resolve()
        work.chmod(0o700)
        cli_home = work / "cli-home"
        cli_home.mkdir(mode=0o700)
        cli_env = {
            "HOME": str(cli_home),
            "PATH": os.environ["PATH"],
            "TIXOLOGY_SECRET_KEY": f"{1:064x}",
            "XDG_CONFIG_HOME": str(cli_home / "config"),
            "XDG_STATE_HOME": str(cli_home / "state"),
        }

        def send(method, path, body=None, **options):
            return signed(origin, signer, method, f"/projects/{PROJECT}{path}", body, **options)

        t0 = perf_counter()
        repo_dir, commit, tree, notes_path = make_disposable_release_repo(work)
        assets_dir = work / "assets"
        assets_dir.mkdir(mode=0o700)
        bundle_info = pub.bundle_plugin(TAG, commit, repo_dir, assets_dir)
        os_name = "apple-darwin" if sys.platform == "darwin" else "unknown-linux-gnu"
        arch = "aarch64" if platform.machine() in ("arm64", "aarch64") else "x86_64"
        host_asset = f"tix-{arch}-{os_name}"
        for target in pub.TARGETS:
            asset_name = f"tix-{target}"
            if asset_name == host_asset:
                _write_private(assets_dir / asset_name, f"#!/bin/sh\necho 'tix {TAG[1:]}'\n".encode("utf-8"), 0o755)
            else:
                _write_private(assets_dir / asset_name, f"fixture-binary-{asset_name}-{TAG}".encode("utf-8"), 0o755)
        asset_inv = {row["name"]: row for row in pub.inventory_assets(assets_dir, include_statement=False)}
        asset_logs = {
            name: f"Built {name}\nASSET_DIGEST {name} {row['digest']} {row['size']}\n".encode("utf-8")
            for name, row in asset_inv.items()
        }
        timings["stage_assets_ms"] = round((perf_counter() - t0) * 1000, 1)

        # Enroll project and listener (actor 4 = darwin/arm64).
        t1 = perf_counter()
        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        actor_num = 4
        listener_key = PrivateKey.from_int(actor_num)
        listener_hex = listener_key.public_key_xonly.format().hex()
        listener_id = "listener-release-darwin-arm64"
        policy_sha = f"{1:064x}"
        send("POST", "/ci/listeners", {
            "id": listener_id,
            "principal": listener_hex,
            "npub": npub(listener_hex),
            "issuer_principal": OPERATOR,
            "issuer_npub": npub(OPERATOR),
            "audience": "mci09-fixture-host",
            "capacity": 8,
            "generation": 1,
            "archive_retention_seconds": 600,
            "lease_seconds": 120,
            "bindings": [
                {
                    "project": PROJECT,
                    "policy_sha256": policy_sha,
                    "check": name,
                    "platform": "darwin/arm64",
                    "image": IMAGE_DARWIN,
                }
                for name in sorted(pub.BUILD_ASSETS)
            ],
        })
        ticket = "release-v1-52-0"
        send("POST", "/nodes", {"id": ticket, "path": f"/task/{ticket}/", "title": f"Release {TAG}"}, expect=201)
        plan = {
            "repository": DISP_REPO,
            "head": commit,
            "tree": tree,
            "policy_sha256": policy_sha,
            "execution_sha256": f"{101:064x}",
            "execution": {
                "approval": f"{201:064x}",
                "devcontainer": {
                    "repository": DISP_REPO,
                    "commit": commit,
                    "platform": "darwin/arm64",
                    "version": "1",
                },
                "image": IMAGE_DARWIN,
                "error_tail_limit": 10,
            },
            "checks": [
                {"check_id": name, "version": "1", "kind": "command", "argv": ["true"]}
                for name in sorted(pub.BUILD_ASSETS)
            ],
        }
        plan_resp = send("POST", "/ci/plans", plan)
        req = send("POST", f"/tasks/{ticket}/ci/requests", {
            "revision": 1,
            "plan_sha256": plan_resp["plan_sha256"],
            "check_ids": sorted(pub.BUILD_ASSETS),
        })
        entries = run_build_checks(
            send, assignment_signer, listener_key, listener_hex, actor_num,
            listener_id, ticket, req, plan, asset_logs,
        )
        timings["tix_ci_checks_ms"] = round((perf_counter() - t1) * 1000, 1)

        # Verify Tix CI receipts and archive immutable private original.
        t2 = perf_counter()
        evidence_path = work / "evidence.json"
        _write_private(evidence_path, json.dumps({
            "project": PROJECT,
            "ticket": ticket,
            "revision": 1,
            "repository": DISP_REPO,
            "commit": commit,
            "tree": tree,
            "tag": TAG,
            "required_runs": entries,
        }).encode("utf-8"))
        archive_dir = work / "archive"
        original = pub.verify_tix_evidence(evidence_path, assets_dir, cli, origin, None, env=cli_env)
        orig_sha = pub.archive_private_original(archive_dir, original)

        # Test withheld public export retains private original with zero GitHub writes.
        gh_state = LoopbackGitHubState()
        server, base = start_loopback_github(gh_state)
        try:
            stmt_dir = work / "statement_out"
            issuer_key = Ed25519PrivateKey.generate()
            release_key = Ed25519PrivateKey.generate()
            issuer_pub = work / "issuer.pub"
            release_priv = work / "release.key"
            pin_path = work / "release.pin"
            _write_private(issuer_pub, issuer_key.public_key().public_bytes_raw())
            _write_private(release_priv, release_key.private_bytes_raw())
            _write_private(pin_path, release_key.public_key().public_bytes_raw())

            withheld = False
            try:
                pub.export_public_statement(
                    TAG, commit, DISP_REPO, assets_dir, pin_path, stmt_dir,
                    archive_dir, issuer_pub, release_priv, withhold=True,
                )
            except Refused:
                withheld = True
            assert withheld
            assert sha256((archive_dir / "original").read_bytes()).hexdigest() == orig_sha
            assert gh_state.request_count == 0

            # Approve and export public statement.
            stmt_obj = {
                "type": "tix-release-approval-v1",
                "repository": DISP_REPO,
                "tag": TAG,
                "commit": commit,
                "sha256": {name: row["digest"].removeprefix("sha256:") for name, row in asset_inv.items()},
            }
            attested = {
                "type": "tix-private-export-v1",
                "role": "organization-release",
                "original_sha256": orig_sha,
                "release_key_sha256": sha256(pin_path.read_bytes()).hexdigest(),
                "statement": stmt_obj,
            }
            _write_private(archive_dir / "approval.sig", issuer_key.sign(_enc(attested)))
            pub.export_public_statement(
                TAG, commit, DISP_REPO, assets_dir, pin_path, stmt_dir,
                archive_dir, issuer_pub, release_priv,
            )
            timings["archive_and_export_ms"] = round((perf_counter() - t2) * 1000, 1)

            # Publish with partial failure recovery.
            t3 = perf_counter()
            tag_key, allowed_signers, principal, signer_line = _gen_ssh_key(work)
            pub_state = work / "pub_state"
            pub_state.mkdir(mode=0o700)
            client = pub.GitHubReleaseClient(DISP_REPO, "tok", api_base=base, upload_base=base)
            common = dict(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=commit,
                pull=42, notes_path=notes_path, assets_dir=assets_dir, statement_dir=stmt_dir,
                pin_path=pin_path, state_dir=pub_state, client=client,
                expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                tag_key_path=tag_key, allowed_signers_path=allowed_signers,
                tag_principal=principal, tag_timestamp=1798000000, mode="shadow",
            )
            for stop in ("tag", "draft", "upload:2"):
                try:
                    pub.publish_release(**common, interrupt_after=stop)
                    raise AssertionError(f"expected interruption at {stop}")
                except Refused:
                    pass
            res = pub.publish_release(**common)
            assert res["status"] == "published"
            assert pub.publish_release(**common)["status"] == "already_published"
            assert len([n for k, n in gh_state.writes if k == "upload"]) == 6
            timings["publish_with_recovery_ms"] = round((perf_counter() - t3) * 1000, 1)

            # Operator cross-check against private archive, then public verify without private archive.
            t4 = perf_counter()
            op_ver = pub.verify_release(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=commit,
                pin_path=pin_path, allowed_signers_path=allowed_signers, tag_principal=principal,
                expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                client=client, tix_archive_dir=archive_dir,
            )
            assert op_ver["cross_checked_private_archive"] is True
            shutil.rmtree(archive_dir)
            release_priv.unlink()
            tag_key.unlink()
            pub_ver = pub.verify_release(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=commit,
                pin_path=pin_path, allowed_signers_path=allowed_signers, tag_principal=principal,
                expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN, client=client,
            )
            assert pub_ver["digests"] == op_ver["digests"]

            # Real setup.sh install with ONLY public trust policy (zero private Tix records).
            tools = work / "tools"
            tools.mkdir(mode=0o700)
            _write_fake_gh_for_setup(tools / "gh", base)
            _write_private(tools / "codex", b"#!/bin/sh\nexit 1\n", 0o755)
            gh_log = work / "gh.log"
            gh_log.write_text("", "utf-8")
            policy = {
                "format": 1,
                "repository": DISP_REPO,
                "host": "github.com",
                "source_ref": "refs/heads/main",
                "github_actions": {
                    "enabled": True,
                    "workflow": ".github/workflows/release.yml",
                    "oidc_issuer": "https://token.actions.githubusercontent.com",
                    "runner_environment": "self-hosted",
                    "max_version": "v1.51.99",
                },
                "native_tix": {
                    "enabled": True,
                    "min_version": "v1.52.0",
                    "keys": [{
                        "id": "key-1",
                        "pubkey_hex": pin_path.read_bytes().hex(),
                        "min_version": "v1.52.0",
                        "max_version": None,
                        "revoked": False,
                    }],
                },
                "tag_verification": {
                    "required": True,
                    "principal": principal,
                    "allowed_signers": [signer_line],
                },
            }
            policy_path = work / "trust-policy.json"
            _write_private(policy_path, json.dumps(policy).encode("utf-8"), 0o600)
            install_dir = work / "bin"
            setup_env = {
                "HOME": str(work),
                "TIX_INSTALL_DIR": str(install_dir),
                "TIX_TRUST_POLICY_FILE": str(policy_path),
                "GH_CALL_LOG": str(gh_log),
                "PATH": os.pathsep.join([str(tools), os.environ["PATH"]]),
            }
            proc = subprocess.run(
                ["bash", str(ROOT / "setup.sh")],
                env=setup_env, capture_output=True, text=True, timeout=60,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr
            for alias in ("tix", "tixology"):
                out = subprocess.check_output([str(install_dir / alias), "--version"], cwd="/", text=True).strip()
                assert out == f"tix {TAG[1:]}", out
            assert "attestation" not in gh_log.read_text("utf-8")
            timings["verify_and_install_ms"] = round((perf_counter() - t4) * 1000, 1)
        finally:
            server.shutdown()
            server.server_close()

    print(json.dumps({"host": label, "status": "ok", "bundle_sha256": bundle_info["sha256"], "timings_ms": timings}, sort_keys=True), flush=True)


def run_sqlite(signer, assignment_signer, cli):
    with TemporaryDirectory(prefix="tix-mci09-sqlite-") as state, TemporaryDirectory(prefix="tix-mci09-arc-") as archive:
        env = {"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": str(Path(archive).resolve())}
        with native(Path(state), environment=env) as origin:
            exercise_host("sqlite", origin, signer, assignment_signer, cli)


def run_workerd(signer, assignment_signer, cli):
    directory = ROOT / "crates/worker"
    subprocess.run(
        ["worker-build", "--release", "--locked", "--out-dir", "build/ci-receipts", "--features", "storage-probe"],
        cwd=directory, check=True,
    )
    config = (directory / "wrangler.toml").read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', "",
    ).replace('main = "build/worker/shim.mjs"', 'main = "build/ci-receipts/worker/shim.mjs"')
    config += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "mci09-fixture"\n'
    config += '\n[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
    config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
    config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings, TemporaryDirectory(prefix="tix-mci09-workerd-") as state:
        settings.write(config)
        settings.flush()
        with worker(Path(state), config=Path(settings.name)) as origin:
            exercise_host("workerd", origin, signer, assignment_signer, cli)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite", action="store_true")
    parser.add_argument("--workerd", action="store_true")
    args = parser.parse_args()
    both = not args.sqlite and not args.workerd

    signer = build_signer()
    qa_manifest = ROOT / "qa/Cargo.toml"
    subprocess.run(
        ["cargo", "build", "--locked", "--manifest-path", qa_manifest, "--example", "ci_assignment_sign"],
        check=True,
    )
    assignment_signer = cargo_target(qa_manifest) / "debug/examples/ci_assignment_sign"
    cli_manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(
        ["cargo", "build", "--locked", "--manifest-path", cli_manifest, "--bin", "tix"],
        check=True,
    )
    cli = cargo_target(cli_manifest) / "debug/tix"
    os.environ.setdefault("TIX_BIN", str(cli.resolve()))

    if both or args.sqlite:
        run_sqlite(signer, assignment_signer, cli)
    if both or args.workerd:
        run_workerd(signer, assignment_signer, cli)


if __name__ == "__main__":
    main()
