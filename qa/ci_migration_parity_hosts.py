# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1", "pyyaml==6.0.3", "cryptography==46.0.7"]
# ///
"""Qualify MCI-11 parity drills, supersession, interrupted publication, and zero-gap rollback on SQLite and local workerd."""
import argparse
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import platform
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
from ticket_ci_hosts import npub  # noqa: E402
from workflow_rework_profile import signed  # noqa: E402
import tix_event  # noqa: E402
import tix_release_publish as pub  # noqa: E402
import tix_shadow_gate as shadow_gate  # noqa: E402
from tix_shadow import Refused  # noqa: E402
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
from ci_migration_publish_hosts import make_disposable_release_repo, run_build_checks  # noqa: E402

PROJECT = "mci11-fixture"
REPO = DISP_REPO
REPO_ID = DISP_REPO_ID
APP_ID = 2011
TAG = "v1.52.0"
HEAD = "a" * 40
BASE = "b" * 40
TREE = "c" * 40
IMAGE_DARWIN = "sha256:" + "d" * 64


class FakePrGitHub:
    def __init__(self, *, head=HEAD, base=BASE, tree=TREE, same_repo=True, state="open"):
        self.repo = {"id": REPO_ID, "full_name": REPO}
        self.head_repo = self.repo if same_repo else {"id": 9999, "full_name": "fork/tixology"}
        self.head = head
        self.base = base
        self.tree = tree
        self.state = state
        self.created_runs = []

    def pull(self):
        return {
            "number": 7,
            "state": self.state,
            "head": {"repo": self.head_repo, "sha": self.head},
            "base": {"repo": self.repo, "sha": self.base, "ref": "main"},
        }

    def __call__(self, path, body=None):
        if path == "pulls/7":
            return self.pull()
        if path == "git/ref/heads/main":
            return {"object": {"type": "commit", "sha": self.base}}
        if path == f"git/commits/{HEAD}":
            return {"sha": HEAD, "tree": {"sha": self.tree}}
        if path.startswith(f"commits/{HEAD}/check-runs?"):
            return {"total_count": len(self.created_runs), "check_runs": list(self.created_runs)}
        assert path == "check-runs", path
        row = {**body, "app": {"id": APP_ID}, "id": 900 + len(self.created_runs)}
        self.created_runs.append(row)
        return row


def _signed_pr_delivery(secret, *, same_repo=True, head=HEAD, base=BASE, action="opened"):
    repo = {"id": REPO_ID, "full_name": REPO}
    head_repo = repo if same_repo else {"id": 9999, "full_name": "fork/tixology"}
    payload = {
        "action": action,
        "number": 7,
        "repository": repo,
        "pull_request": {
            "number": 7,
            "state": "open",
            "head": {"repo": head_repo, "sha": head},
            "base": {"repo": repo, "sha": base, "ref": "main"},
        },
    }
    raw = json.dumps(payload).encode("utf-8")
    sig = "sha256=" + hmac.digest(secret, raw, "sha256").hex()
    return raw, sig


def exercise_host(label, origin, signer, assignment_signer, cli):
    timings = {}
    with TemporaryDirectory(prefix=f"tix-mci11-{label}-") as scratch:
        work = Path(scratch).resolve()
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
        trust_dir = work / "trust"
        trust_dir.mkdir(mode=0o700)
        command = [str(cli), "--origin", origin]

        def send(method, path, body=None, **options):
            return signed(origin, signer, method, f"/projects/{PROJECT}{path}", body, **options)

        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        actor_num = 4
        listener_key = PrivateKey.from_int(actor_num)
        listener_hex = listener_key.public_key_xonly.format().hex()
        listener_id = "listener-mci11-darwin-arm64"
        policy_sha = f"{1:064x}"
        send("POST", "/ci/listeners", {
            "id": listener_id,
            "principal": listener_hex,
            "npub": npub(listener_hex),
            "issuer_principal": OPERATOR,
            "issuer_npub": npub(OPERATOR),
            "audience": "mci11-fixture-host",
            "capacity": 8,
            "generation": 1,
            "archive_retention_seconds": 600,
            "lease_seconds": 120,
            "bindings": [
                {
                    "project": PROJECT,
                    "policy_sha256": policy_sha,
                    "check": check_name,
                    "platform": "darwin/arm64",
                    "image": IMAGE_DARWIN,
                }
                for check_name in sorted(["smoke", *pub.BUILD_ASSETS])
            ],
        })

        # Scenario 1: Untrusted fork PR refusal + duplicate PR delivery via real tix CLI.
        t0 = perf_counter()
        pr_ticket = "mci11-pr-7"
        send("POST", "/nodes", {"id": pr_ticket, "path": f"/task/{pr_ticket}/", "title": "MCI-11 PR drill"}, expect=201)
        plan_pr = {
            "repository": REPO,
            "head": HEAD,
            "tree": TREE,
            "execution_sha256": f"{10:064x}",
            "policy_sha256": policy_sha,
            "execution": {
                "approval": f"{20:064x}",
                "devcontainer": {
                    "repository": REPO,
                    "commit": HEAD,
                    "platform": "darwin/arm64",
                    "version": "1",
                },
                "image": IMAGE_DARWIN,
                "error_tail_limit": 10,
            },
            "checks": [{"check_id": "smoke", "version": "1", "kind": "command", "argv": ["true"]}],
        }
        plan_pr_resp = send("POST", "/ci/plans", plan_pr)
        pin_pr = {
            "project": PROJECT,
            "ticket": pr_ticket,
            "revision": 1,
            "pr": 7,
            "repository_id": REPO_ID,
            "base": BASE,
            "expires_at": int(time()) + 300,
            "plan_sha256": plan_pr_resp["plan_sha256"],
        }
        secret = os.urandom(32)
        gh_pr = FakePrGitHub()
        tix_pr = tix_event.requester(command, pin_pr, cli_env, trust_dir)

        fork_raw, fork_sig = _signed_pr_delivery(secret, same_repo=False)
        fork_refused = False
        try:
            tix_event.admit(pin_pr, plan_pr, secret, fork_sig, fork_raw, gh_pr, tix_pr)
        except Refused:
            fork_refused = True
        assert fork_refused

        ok_raw, ok_sig = _signed_pr_delivery(secret, same_repo=True)
        req_id_1 = tix_event.admit(pin_pr, plan_pr, secret, ok_sig, ok_raw, gh_pr, tix_pr)
        req_id_2 = tix_event.admit(pin_pr, plan_pr, secret, ok_sig, ok_raw, gh_pr, tix_pr)
        assert req_id_1 == req_id_2
        timings["fork_refusal_and_dup_delivery_ms"] = round((perf_counter() - t0) * 1000, 1)

        # Scenario 2: Stale head supersession + failed required check neutral shadow gate.
        t1 = perf_counter()
        gh_pr.head = "9" * 40
        cancelled = tix_event.supersede_stale(pin_pr, plan_pr, req_id_1, gh_pr, tix_pr)
        assert isinstance(cancelled, list)
        inspected = send("GET", f"/tasks/{pr_ticket}/ci/requests/{req_id_1}/dispatch")
        assert inspected["state"] == "superseded"
        assert inspected["superseded_at"] > 0

        gh_pr.head = HEAD
        gate_state = work / "gate_state"
        gate_state.mkdir(mode=0o700)
        gate_pin = {
            "repository": REPO,
            "repository_id": REPO_ID,
            "app": APP_ID,
            "target_kind": "pull_request",
            "gate_name": "Tix shadow / phase-checks",
            "pr": 7,
            "base": BASE,
            "head": HEAD,
            "tree": TREE,
            "project": PROJECT,
            "enforce_head_current": True,
            "pools": [{
                "pool_id": "mci11-pool",
                "project": PROJECT,
                "ticket": pr_ticket,
                "revision": 1,
                "request_id": req_id_1,
                "plan_sha256": plan_pr_resp["plan_sha256"],
                "checks": ["smoke"],
            }],
            "upstream_dependencies": {},
            "protected_contexts": ["Phase checks / smoke"],
        }
        sup_refused = False
        try:
            shadow_gate.publish_gate(
                gate_pin,
                {
                    "mci11-pool": lambda: {
                        "pool_id": "mci11-pool",
                        "request_id": req_id_1,
                        "repository": REPO,
                        "head": HEAD,
                        "tree": TREE,
                        "dispatch_state": "superseded",
                        "superseded_at": inspected["superseded_at"],
                        "checks": {"smoke": {"state": "cancelled", "archive_complete": False, "retry_authorized": 0}},
                    }
                },
                gh_pr,
                gate_state,
            )
        except Refused:
            sup_refused = True
        assert sup_refused and gh_pr.created_runs == []

        gate_pin_fail = {
            **gate_pin,
            "pools": [{**gate_pin["pools"][0], "request_id": "4" * 64}],
        }
        shadow_gate.publish_gate(
            gate_pin_fail,
            {
                "mci11-pool": lambda: {
                    "pool_id": "mci11-pool",
                    "request_id": "4" * 64,
                    "repository": REPO,
                    "head": HEAD,
                    "tree": TREE,
                    "dispatch_state": "blocked",
                    "checks": {"smoke": {"state": "failed", "archive_complete": True, "retry_authorized": 0, "required": True}},
                }
            },
            gh_pr,
            gate_state,
        )
        assert len(gh_pr.created_runs) == 1
        assert gh_pr.created_runs[0]["conclusion"] == "neutral"
        assert gh_pr.created_runs[0]["output"]["title"] == "Shadow gate failed"
        timings["supersede_and_failed_gate_ms"] = round((perf_counter() - t1) * 1000, 1)

        # Scenario 3: Interrupted release publication + zero-gap rollback + idempotent resume + setup.sh install.
        t2 = perf_counter()
        repo_dir, commit, tree, notes_path = make_disposable_release_repo(work)
        assets_dir = work / "assets"
        assets_dir.mkdir(mode=0o700)
        pub.bundle_plugin(TAG, commit, repo_dir, assets_dir)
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

        rel_ticket = "mci11-release"
        send("POST", "/nodes", {"id": rel_ticket, "path": f"/task/{rel_ticket}/", "title": f"Release {TAG}"}, expect=201)
        rel_plan = {
            "repository": REPO,
            "head": commit,
            "tree": tree,
            "policy_sha256": policy_sha,
            "execution_sha256": f"{101:064x}",
            "execution": {
                "approval": f"{201:064x}",
                "devcontainer": {
                    "repository": REPO,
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
        rel_plan_resp = send("POST", "/ci/plans", rel_plan)
        rel_req = send("POST", f"/tasks/{rel_ticket}/ci/requests", {
            "revision": 1,
            "plan_sha256": rel_plan_resp["plan_sha256"],
            "check_ids": sorted(pub.BUILD_ASSETS),
        })
        entries = run_build_checks(
            send, assignment_signer, listener_key, listener_hex, actor_num,
            listener_id, rel_ticket, rel_req, rel_plan, asset_logs,
        )

        evidence_path = work / "evidence.json"
        _write_private(evidence_path, json.dumps({
            "project": PROJECT,
            "ticket": rel_ticket,
            "revision": 1,
            "repository": REPO,
            "commit": commit,
            "tree": tree,
            "tag": TAG,
            "required_runs": entries,
        }).encode("utf-8"))
        archive_dir = work / "archive"
        original = pub.verify_tix_evidence(evidence_path, assets_dir, cli, origin, None, env=cli_env)
        orig_sha = pub.archive_private_original(archive_dir, original)

        issuer_key = Ed25519PrivateKey.generate()
        release_key = Ed25519PrivateKey.generate()
        issuer_pub = work / "issuer.pub"
        release_priv = work / "release.key"
        pin_path = work / "release.pin"
        _write_private(issuer_pub, issuer_key.public_key().public_bytes_raw())
        _write_private(release_priv, release_key.private_bytes_raw())
        _write_private(pin_path, release_key.public_key().public_bytes_raw())
        stmt_dir = work / "statement_out"
        stmt_obj = {
            "type": "tix-release-approval-v1",
            "repository": REPO,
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
            TAG, commit, REPO, assets_dir, pin_path, stmt_dir,
            archive_dir, issuer_pub, release_priv,
        )

        gh_state = LoopbackGitHubState()
        server, base_url = start_loopback_github(gh_state)
        try:
            tag_key, allowed_signers, principal, signer_line = _gen_ssh_key(work)
            pub_state = work / "pub_state"
            pub_state.mkdir(mode=0o700)
            client = pub.GitHubReleaseClient(REPO, "tok", api_base=base_url, upload_base=base_url)
            common = dict(
                repository=REPO, repository_id=REPO_ID, tag=TAG, commit=commit,
                pull=42, notes_path=notes_path, assets_dir=assets_dir, statement_dir=stmt_dir,
                pin_path=pin_path, state_dir=pub_state, client=client,
                expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                tag_key_path=tag_key, allowed_signers_path=allowed_signers,
                tag_principal=principal, tag_timestamp=1798000000, mode="shadow",
            )
            interrupted = False
            try:
                pub.publish_release(**common, interrupt_after="upload:2")
            except Refused:
                interrupted = True
            assert interrupted

            uploaded_so_far = [n for k, n in gh_state.writes if k == "upload"]
            missing_assets = sorted(set(pub.ALL_PUBLISHED_ASSETS) - set(uploaded_so_far))
            assert len(uploaded_so_far) == 2 and len(missing_assets) == 4
            assert len(gh_state.refs) == 1

            # Recovery path (b): rollback rehearsal bound to the exact interrupted state's commit, preserved tag, and missing assets.
            rb_cmd = [
                str(cli),
                "ci",
                "migration",
                "parity-rehearse-rollback",
                "--repo-root",
                str(ROOT),
                "--expected-sha",
                commit,
                "--remote-state",
                f"interrupted_upload:{len(uploaded_so_far)}_of_{len(pub.ALL_PUBLISHED_ASSETS)}",
            ]
            for asset in missing_assets:
                rb_cmd.extend(["--missing-asset", asset])
            for asset in uploaded_so_far:
                rb_cmd.extend(["--already-uploaded", asset])
            rb = json.loads(subprocess.check_output(rb_cmd, text=True))
            assert rb["expected_sha"] == commit
            assert rb["missing_assets"] == missing_assets
            assert rb["min_required_checks_seen"] >= 1
            assert rb["publisher_lock_holder"] == "github-actions"
            assert rb["duplicate_publications"] == 0

            # Recovery path (a): native retry resuming the remaining 4 assets cleanly.
            published = pub.publish_release(**common)
            assert published["status"] == "published"
            assert pub.publish_release(**common)["status"] == "already_published"
            assert len([n for k, n in gh_state.writes if k == "upload"]) == 6

            tools = work / "tools"
            tools.mkdir(mode=0o700)
            _write_fake_gh_for_setup(tools / "gh", base_url)
            _write_private(tools / "codex", b"#!/bin/sh\nexit 1\n", 0o755)
            install_bin = work / "install-bin"
            install_bin.mkdir(mode=0o700)
            policy_path = work / "trust.json"
            _write_private(policy_path, json.dumps({
                "format": 1,
                "repository": REPO,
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
                        "id": "rel-1",
                        "pubkey_hex": release_key.public_key().public_bytes_raw().hex(),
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
            }).encode("utf-8"))
            gh_log = work / "gh.log"
            gh_log.write_text("", "utf-8")
            user_home = work / "user-home"
            user_home.mkdir(mode=0o700)
            setup_env = {
                "PATH": os.pathsep.join([str(tools), os.environ["PATH"]]),
                "HOME": str(user_home),
                "TIX_INSTALL_DIR": str(install_bin),
                "TIX_TRUST_POLICY_FILE": str(policy_path),
                "GH_CALL_LOG": str(gh_log),
            }
            proc = subprocess.run(
                ["bash", str(ROOT / "setup.sh")],
                env=setup_env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr
            assert (install_bin / "tix").is_file() and (install_bin / "tixology").is_file()
            assert "attestation" not in gh_log.read_text("utf-8")
        finally:
            server.shutdown()
            server.server_close()

        timings["interrupted_publish_rollback_install_ms"] = round((perf_counter() - t2) * 1000, 1)
    print(json.dumps({"host": label, "status": "ok", "timings_ms": timings}, sort_keys=True), flush=True)


def run_sqlite(signer, assignment_signer, cli):
    with TemporaryDirectory(prefix="tix-mci11-sqlite-") as state, TemporaryDirectory(prefix="tix-mci11-arc-") as archive:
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
    config += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "mci11-fixture"\n'
    config += '\n[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
    config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
    config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings, TemporaryDirectory(prefix="tix-mci11-workerd-") as state:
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

    if both or args.sqlite:
        run_sqlite(signer, assignment_signer, cli)
    if both or args.workerd:
        run_workerd(signer, assignment_signer, cli)


if __name__ == "__main__":
    main()
