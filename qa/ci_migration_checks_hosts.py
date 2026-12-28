# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1", "pyyaml==6.0.3"]
# ///
"""Qualify MCI-07 converted checks and fail-closed shadow gate on SQLite and local workerd."""
import argparse
from base64 import b64encode
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import perf_counter, time

from coincurve import PrivateKey

from run import ROOT, cargo_target, native, worker

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
sys.path.insert(0, str(ROOT / "docs/checks"))
sys.path.insert(0, str(ROOT / ".github/scripts"))
from signing import OPERATOR, build_signer  # noqa: E402
from ticket_ci_hosts import ci_claim, npub  # noqa: E402
from workflow_rework_profile import signed  # noqa: E402
from vectors import canonical, seal  # noqa: E402
import tix_event  # noqa: E402
import tix_shadow_gate as shadow_gate  # noqa: E402
from tix_shadow import Refused  # noqa: E402

PROJECT = "mci07-fixture"
REPO = "Epiphytic/tixology"
REPO_ID = 1001
APP_ID = 2002
HEAD = "a" * 40
BASE = "b" * 40
TREE = "c" * 40
DARWIN_IMAGE = "sha256:" + "d" * 64


class FakeGitHub:
    """Simulated GitHub API keeping existing Actions checks intact."""

    def __init__(self, *, pr_head=HEAD, main_head=HEAD, tree=TREE, state="open"):
        self.repo = {"id": REPO_ID, "full_name": REPO}
        self.pr_head = pr_head
        self.main_head = main_head
        self.tree = tree
        self.state = state
        self.existing_runs = [
            {
                "name": "Phase checks / smoke",
                "app": {"id": 15368},
                "status": "completed",
                "conclusion": "success",
            },
            {
                "name": "Phase checks / quality (lean)",
                "app": {"id": 15368},
                "status": "completed",
                "conclusion": "failure",
            },
        ]
        self.created_runs = []
        self.writes = 0

    def __call__(self, path, body=None):
        if path == "pulls/7":
            return {
                "number": 7,
                "state": self.state,
                "head": {"repo": self.repo, "sha": self.pr_head},
                "base": {"repo": self.repo, "sha": BASE, "ref": "main"},
            }
        if path == f"git/commits/{HEAD}":
            return {"sha": HEAD, "tree": {"sha": self.tree}}
        if path == "git/ref/heads/main":
            return {"object": {"type": "commit", "sha": self.main_head}}
        if path.startswith(f"commits/{HEAD}/check-runs?"):
            rows = self.existing_runs + self.created_runs
            return {"total_count": len(rows), "check_runs": list(rows)}
        assert path == "check-runs", path
        self.writes += 1
        row = dict(body, app={"id": APP_ID}, id=500 + self.writes)
        self.created_runs.append(row)
        return row


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_check_obj(row):
    cp = row["checkpoints"][0]
    return {"check_id": row["check_id"], "version": "1", "kind": "command", "argv": cp["argv"]}


def run_pool_execution(send, assignment_signer, listener_key, listener_hex, actor_num,
                       listener_id, ticket, request, plan_info, expected_outcomes,
                       trust_dir, *, complete_archive=True, skip_receipt_for=None,
                       pool_log_override=None):
    """Claim and execute all checks for one pool listener, recording trust metadata."""
    image = plan_info["execution"]["image"]
    devcontainer = plan_info["execution"]["devcontainer"]
    detail = f"/tasks/{ticket}/ci/requests/{request['request_id']}"
    results = {}
    for _ in range(len(request["checks"])):
        offer = send("POST", "/ci/ready", {"listener": listener_id, "generation": 1}, actor=actor_num)
        assignment = offer["assignment"]
        assert assignment is not None, f"expected offer for {listener_id}"
        run_id = assignment["run"]
        cid = assignment["binding"]["check"]
        check_obj = next(c for c in request["checks"] if c["check_id"] == cid)
        send("POST", "/ci/claim", ci_claim(assignment, assignment_signer, listener_hex, actor=actor_num), actor=actor_num)
        send("POST", "/ci/update", {"run_id": run_id, "state": "running", "generation": 1}, actor=actor_num)

        outcome = expected_outcomes.get(cid, "passed")
        exit_code = 0 if outcome == "passed" else 1
        if pool_log_override and cid in pool_log_override:
            raw_log = pool_log_override[cid]
        elif outcome == "failed":
            raw_log = f"error: {cid} assertion failed\n".encode()
        else:
            raw_log = f"Tree {TREE}, image {image}, suite {cid}\n".encode()

        scope = {"run_id": run_id, "generation": 1}
        send("POST", "/ci/log", {
            **scope, "action": "append", "position": 0, "stream": "stdout",
            "data": b64encode(raw_log).decode(),
        }, actor=actor_num)
        archive = send("POST", "/ci/log", {
            **scope, "action": "finish", "chunks": 1, "complete": complete_archive,
        }, actor=actor_num)

        if skip_receipt_for == cid:
            results[cid] = {"run_id": run_id, "archive": archive, "log": raw_log, "outcome": None}
            continue

        if not complete_archive:
            outcome = "infrastructure_error"
            exit_code = None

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
            exit_code=exit_code,
            signal=None,
            result_code=outcome,
            error_tail=list(archive["error_tail"]),
            truncated=bool(archive["truncated"]),
            summary=f"Fixture {cid} {outcome}",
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
        assert receipt_resp == {"run_id": run_id, "outcome": outcome}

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
        trust_path = Path(trust_dir) / f"{run_id}.json"
        trust_path.write_text(json.dumps(trust))
        trust_path.chmod(0o600)
        results[cid] = {
            "run_id": run_id,
            "archive": archive,
            "log": raw_log,
            "outcome": outcome,
            "detail": detail,
        }
    return results


def exercise_host(label, origin, signer, assignment_signer, cli):
    catalog = json.loads(
        subprocess.check_output(
            [str(cli), "ci", "migration", "checks-catalog", "--repo-root", str(ROOT)],
            text=True,
        )
    )
    rows_by_id = {r["check_id"]: r for r in catalog["rows"]}
    timings = {}

    def send(method, path, body=None, **options):
        return signed(origin, signer, method, f"/projects/{PROJECT}{path}", body, **options)

    t0 = perf_counter()
    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)

    def pool_image(pool):
        img = pool["image"]
        if img is None:
            return DARWIN_IMAGE
        if img.startswith("ubuntu:22.04@"):
            return img.split(":22.04@", 1)[1]
        return "sha256:" + img.split("@sha256:", 1)[1]

    # Enroll one listener per platform (fixture actors 2=linux/arm64 & linux/any, 3=linux/amd64, 4=darwin/arm64).
    # Each pool keeps a distinct policy_sha256 and image digest in its bindings.
    platform_actors = {"linux/arm64": 2, "linux/amd64": 3, "darwin/arm64": 4, "linux/any": 2}
    platform_listeners = {}
    pool_policies = {}
    for pool_idx, (pool_id, pool) in enumerate(sorted(catalog["pools"].items()), start=1):
        pool_policies[pool_id] = f"{pool_idx:064x}"
        actor_num = platform_actors[pool["platform"]]
        key = PrivateKey.from_int(actor_num)
        key_hex = key.public_key_xonly.format().hex()
        lid = f"listener-{pool['platform'].replace('/', '-')}"
        entry = platform_listeners.setdefault(
            actor_num,
            {"id": lid, "key": key, "hex": key_hex, "actor": actor_num, "bindings": []},
        )
        img = pool_image(pool)
        for cid in pool["check_ids"]:
            entry["bindings"].append({
                "project": PROJECT,
                "policy_sha256": pool_policies[pool_id],
                "check": cid,
                "platform": pool["platform"],
                "image": img,
            })

    pool_keys = {}
    for entry in platform_listeners.values():
        send("POST", "/ci/listeners", {
            "id": entry["id"],
            "principal": entry["hex"],
            "npub": npub(entry["hex"]),
            "issuer_principal": OPERATOR,
            "issuer_npub": npub(OPERATOR),
            "audience": "mci07-fixture-host",
            "capacity": 4,
            "generation": 1,
            "archive_retention_seconds": 600,
            "lease_seconds": 120,
            "bindings": entry["bindings"],
        })
    for pool_id, pool in catalog["pools"].items():
        entry = platform_listeners[platform_actors[pool["platform"]]]
        pool_keys[pool_id] = (entry["key"], entry["hex"], entry["actor"], entry["id"])
    timings["enroll_listeners_ms"] = round((perf_counter() - t0) * 1000, 1)

    def make_plan_for_pool(pool_id, optional_ids=None):
        pool = catalog["pools"][pool_id]
        img = pool_image(pool)
        policy = pool_policies[pool_id]
        seed = int(policy, 16)
        plan = {
            "repository": REPO,
            "head": HEAD,
            "tree": TREE,
            "policy_sha256": policy,
            "execution_sha256": f"{seed + 100:064x}",
            "execution": {
                "approval": f"{seed + 200:064x}",
                "devcontainer": {
                    "repository": "Epiphytic/tixology",
                    "commit": HEAD,
                    "platform": pool["platform"],
                    "version": "1",
                },
                "image": img,
                "error_tail_limit": 10,
            },
            "checks": [make_check_obj(rows_by_id[cid]) for cid in pool["check_ids"]],
        }
        if optional_ids:
            plan["optional_checks"] = list(optional_ids)
        resp = send("POST", "/ci/plans", plan)
        return plan, resp["plan_sha256"]

    def make_tix_env(home):
        return {
            "HOME": str(home),
            "PATH": os.defpath,
            "TIXOLOGY_SECRET_KEY": f"{1:064x}",
            "XDG_CONFIG_HOME": str(Path(home) / "config"),
            "XDG_STATE_HOME": str(Path(home) / "state"),
        }

    with TemporaryDirectory(prefix="tix-mci07-state-") as tmp:
        root_tmp = Path(tmp)
        trust_dir = root_tmp / "trust"
        trust_dir.mkdir(mode=0o700)
        cli_env = make_tix_env(root_tmp / "cli-home")
        command = [str(cli), "--origin", origin]

        # ------------------------------------------------------------------
        # Scenario 1: PR Smoke (pass, then stale head supersession)
        # ------------------------------------------------------------------
        t1 = perf_counter()
        smoke_pool_id = "pr-smoke-linux"
        smoke_key, smoke_key_hex, smoke_actor, smoke_lid = pool_keys[smoke_pool_id]
        send("POST", "/nodes", {"id": "pr-smoke-pass", "path": "/task/pr-smoke-pass/", "title": "PR smoke pass"}, expect=201)
        smoke_plan, smoke_plan_sha = make_plan_for_pool(smoke_pool_id)
        secret = os.urandom(32)
        pr_event = {
            "action": "opened",
            "number": 7,
            "repository": {"id": REPO_ID, "full_name": REPO},
            "pull_request": {
                "number": 7, "state": "open",
                "base": {"sha": BASE, "ref": "main", "repo": {"id": REPO_ID, "full_name": REPO}},
                "head": {"sha": HEAD, "repo": {"id": REPO_ID, "full_name": REPO}},
            },
        }
        raw_pr = json.dumps(pr_event).encode()
        sig = "sha256=" + hmac.digest(secret, raw_pr, "sha256").hex()
        pr_pin = {
            "repository_id": REPO_ID, "pr": 7, "base": BASE, "ticket": "pr-smoke-pass",
            "project": PROJECT, "revision": 1, "plan_sha256": smoke_plan_sha,
            "expires_at": int(time()) + 120,
        }
        gh_pr = FakeGitHub(main_head=BASE)
        req_id = tix_event.admit(
            pr_pin, smoke_plan, secret, sig, raw_pr, gh_pr,
            tix_event.requester(command, pr_pin, cli_env, trust_dir),
        )
        smoke_req = send("GET", f"/tasks/pr-smoke-pass/ci/requests/{req_id}")
        run_pool_execution(
            send, assignment_signer, smoke_key, smoke_key_hex, smoke_actor,
            smoke_lid, "pr-smoke-pass", smoke_req, smoke_plan,
            {"smoke": "passed"}, trust_dir,
        )
        smoke_gate_pin = {
            "repository": REPO, "repository_id": REPO_ID, "app": APP_ID,
            "target_kind": "pull_request", "gate_name": "Tix shadow / pr-smoke",
            "pr": 7, "base": BASE, "head": HEAD, "tree": TREE, "project": PROJECT,
            "enforce_head_current": True,
            "pools": [{
                "pool_id": smoke_pool_id, "project": PROJECT, "ticket": "pr-smoke-pass", "revision": 1,
                "request_id": req_id, "plan_sha256": smoke_plan_sha, "checks": ["smoke"],
            }],
            "upstream_dependencies": {},
            "protected_contexts": ["Phase checks / smoke"],
        }
        smoke_verifier = {
            smoke_pool_id: lambda: shadow_gate.verify_pool(
                smoke_gate_pin["pools"][0], command, trust_dir, cli_env
            )
        }
        gate_state = root_tmp / "gate-smoke"
        gate_state.mkdir(mode=0o700)
        shadow_gate.publish_gate(smoke_gate_pin, smoke_verifier, gh_pr, gate_state)
        assert gh_pr.writes == 1
        assert gh_pr.created_runs[0]["conclusion"] == "neutral"
        assert gh_pr.created_runs[0]["output"]["title"] == "Shadow gate passed"
        # Existing Actions checks untouched
        assert len(gh_pr.existing_runs) == 2

        # Stale PR head -> durable supersession -> publish_gate refuses with 0 writes
        send("POST", "/nodes", {"id": "pr-smoke-stale", "path": "/task/pr-smoke-stale/", "title": "PR smoke stale"}, expect=201)
        stale_pin = dict(pr_pin, ticket="pr-smoke-stale")
        stale_req_id = tix_event.admit(
            stale_pin, smoke_plan, secret, sig, raw_pr, gh_pr,
            tix_event.requester(command, stale_pin, cli_env, trust_dir),
        )
        gh_stale = FakeGitHub(pr_head="f" * 40)
        cancelled = tix_event.supersede_stale(
            stale_pin, smoke_plan, stale_req_id, gh_stale,
            tix_event.requester(command, stale_pin, cli_env, trust_dir),
        )
        assert cancelled == []
        stale_dispatch = send("GET", f"/tasks/pr-smoke-stale/ci/requests/{stale_req_id}/dispatch")
        assert stale_dispatch["state"] == "superseded" and stale_dispatch["superseded_at"] > 0
        stale_gate_pin = dict(
            smoke_gate_pin,
            gate_name="Tix shadow / pr-smoke-stale",
            pools=[dict(smoke_gate_pin["pools"][0], ticket="pr-smoke-stale", request_id=stale_req_id)],
        )
        try:
            shadow_gate.publish_gate(
                stale_gate_pin,
                {smoke_pool_id: lambda: shadow_gate.verify_pool(
                    dict(stale_gate_pin["pools"][0], project=PROJECT), command, trust_dir, cli_env
                )},
                gh_stale, gate_state,
            )
            raise AssertionError("stale superseded gate unexpectedly published")
        except Refused:
            pass
        assert gh_stale.writes == 0
        timings["pr_smoke_pass_and_stale_ms"] = round((perf_counter() - t1) * 1000, 1)

        # ------------------------------------------------------------------
        # Scenario 2: Multi-pool Main / Release gate (all 6 main pools, 18 checks)
        # ------------------------------------------------------------------
        t2 = perf_counter()
        main_pool_ids = sorted(p for p in catalog["pools"] if p != smoke_pool_id)
        main_pools_pin = []
        all_pool_logs = {}
        for pool_id in main_pool_ids:
            ticket = f"main-{pool_id}"
            send("POST", "/nodes", {"id": ticket, "path": f"/task/{ticket}/", "title": ticket}, expect=201)
            key, key_hex, actor, lid = pool_keys[pool_id]
            plan, plan_sha = make_plan_for_pool(pool_id)
            pool = catalog["pools"][pool_id]
            req = send("POST", f"/tasks/{ticket}/ci/requests", {
                "revision": 1, "plan_sha256": plan_sha, "check_ids": pool["check_ids"],
            })
            # Verify a listener for a different platform cannot claim this pool's work.
            wrong_entry = next(e for a, e in platform_listeners.items() if a != actor)
            offer_wrong = send("POST", "/ci/ready", {"listener": wrong_entry["id"], "generation": 1}, actor=wrong_entry["actor"])
            assert offer_wrong["assignment"] is None, f"listener {wrong_entry['id']} stole work from {pool_id}"

            overrides = {}
            if "quality/profile" in pool["check_ids"]:
                overrides["quality/profile"] = (
                    f"Tree {TREE}, image {pool['image']}, suite profile\n"
                    "native signed read n=100 p95=2 ms\n"
                    "worker signed read n=100 p95=9 ms\n"
                ).encode()
            exec_res = run_pool_execution(
                send, assignment_signer, key, key_hex, actor,
                lid, ticket, req, plan,
                {}, trust_dir, pool_log_override=overrides,
            )
            all_pool_logs.update(exec_res)
            main_pools_pin.append({
                "pool_id": pool_id, "project": PROJECT, "ticket": ticket, "revision": 1,
                "request_id": req["request_id"], "plan_sha256": plan_sha,
                "checks": pool["check_ids"],
            })

        # Verify logs/artifacts parity on quality/profile with real archived bytes from server
        prof = all_pool_logs["quality/profile"]
        prof_log = prof["log"]
        prof_md = (
            f"### profile at `{HEAD}` — success\n\n"
            "    native signed read n=100 p95=2 ms\n"
            "    worker signed read n=100 p95=9 ms\n"
        ).encode()
        cmp_path = root_tmp / "compare-logs.json"
        cmp_path.write_text(json.dumps({
            "suite": "profile",
            "revision": HEAD,
            "attempt": 1,
            "outcome": "success",
            "github_log": prof_log.decode("utf-8"),
            "github_result_md": prof_md.decode("utf-8"),
            "artifact_name": "phase-profile-1",
            "retention_days": 30,
            "artifact_suite_log": prof_log.decode("utf-8"),
            "artifact_result_md": prof_md.decode("utf-8"),
            "tix_archive_complete": True,
            "tix_archive_sha256": sha256(prof_log).hexdigest(),
            "tix_archive_bytes": prof_log.decode("utf-8"),
            "error_tail": [],
        }))
        cmp_out = json.loads(
            subprocess.check_output(
                [str(cli), "ci", "migration", "checks-compare-logs", "--input", str(cmp_path)],
                text=True,
            )
        )
        assert cmp_out["matched"] is True, cmp_out

        gh_main = FakeGitHub()
        main_gate_pin = {
            "repository": REPO, "repository_id": REPO_ID, "app": APP_ID,
            "target_kind": "main_push", "gate_name": "Tix shadow / release-checks",
            "pr": None, "base": BASE, "head": HEAD, "tree": TREE, "project": PROJECT,
            "enforce_head_current": True,
            "pools": main_pools_pin,
            "upstream_dependencies": {"release/select": "passed"},
            "protected_contexts": ["Phase checks / smoke"],
        }
        main_verifiers = {
            p["pool_id"]: (
                lambda p=p: shadow_gate.verify_pool(p, command, trust_dir, cli_env)
            )
            for p in main_pools_pin
        }
        gate_main_state = root_tmp / "gate-main"
        gate_main_state.mkdir(mode=0o700)
        shadow_gate.publish_gate(main_gate_pin, main_verifiers, gh_main, gate_main_state)
        assert gh_main.writes == 1
        assert gh_main.created_runs[0]["conclusion"] == "neutral"
        assert gh_main.created_runs[0]["output"]["title"] == "Shadow gate passed"
        assert "18 passed, 0 failed" in gh_main.created_runs[0]["output"]["summary"]
        timings["main_18_checks_pass_and_verify_ms"] = round((perf_counter() - t2) * 1000, 1)

        # Failed upstream dependency blocks pass even when all 18 checks passed!
        gh_dep = FakeGitHub()
        dep_pin = dict(
            main_gate_pin,
            gate_name="Tix shadow / release-checks-dep-fail",
            upstream_dependencies={"release/select": "failed"},
        )
        gate_dep_state = root_tmp / "gate-dep"
        gate_dep_state.mkdir(mode=0o700)
        shadow_gate.publish_gate(dep_pin, main_verifiers, gh_dep, gate_dep_state)
        assert gh_dep.writes == 1
        assert gh_dep.created_runs[0]["output"]["title"] == "Shadow gate failed"

        # ------------------------------------------------------------------
        # Scenario 3: fail-fast: false (lean fails, siblings pass) & lost listener
        # ------------------------------------------------------------------
        t3 = perf_counter()
        amd_pool_id = "phase-linux-amd64"
        amd_key, amd_key_hex, amd_actor, amd_lid = pool_keys[amd_pool_id]
        amd_plan, amd_plan_sha = make_plan_for_pool(amd_pool_id)
        amd_checks = catalog["pools"][amd_pool_id]["check_ids"]
        send("POST", "/nodes", {"id": "main-fail-fast", "path": "/task/main-fail-fast/", "title": "Fail fast false"}, expect=201)
        ff_req = send("POST", "/tasks/main-fail-fast/ci/requests", {
            "revision": 1, "plan_sha256": amd_plan_sha, "check_ids": amd_checks,
        })
        run_pool_execution(
            send, assignment_signer, amd_key, amd_key_hex, amd_actor,
            amd_lid, "main-fail-fast", ff_req, amd_plan,
            {"quality/lean": "failed"}, trust_dir,
        )
        gh_ff = FakeGitHub()
        ff_pin = {
            "repository": REPO, "repository_id": REPO_ID, "app": APP_ID,
            "target_kind": "main_push", "gate_name": "Tix shadow / phase-amd64-fail",
            "pr": None, "base": BASE, "head": HEAD, "tree": TREE, "project": PROJECT,
            "enforce_head_current": True,
            "pools": [{
                "pool_id": amd_pool_id, "project": PROJECT, "ticket": "main-fail-fast", "revision": 1,
                "request_id": ff_req["request_id"], "plan_sha256": amd_plan_sha,
                "checks": amd_checks,
            }],
            "upstream_dependencies": {"release/select": "passed"},
            "protected_contexts": ["Phase checks / smoke"],
        }
        gate_ff_state = root_tmp / "gate-ff"
        gate_ff_state.mkdir(mode=0o700)
        shadow_gate.publish_gate(
            ff_pin,
            {amd_pool_id: lambda: shadow_gate.verify_pool(ff_pin["pools"][0], command, trust_dir, cli_env)},
            gh_ff, gate_ff_state,
        )
        assert gh_ff.writes == 1
        assert gh_ff.created_runs[0]["output"]["title"] == "Shadow gate failed"
        assert f"{len(amd_checks) - 1} passed, 1 failed" in gh_ff.created_runs[0]["output"]["summary"]

        # Lost listener (incomplete archive / infrastructure_error) -> fail closed, 0 writes
        send("POST", "/nodes", {"id": "main-lost-listener", "path": "/task/main-lost-listener/", "title": "Lost listener"}, expect=201)
        lost_req = send("POST", "/tasks/main-lost-listener/ci/requests", {
            "revision": 1, "plan_sha256": smoke_plan_sha, "check_ids": ["smoke"],
        })
        run_pool_execution(
            send, assignment_signer, smoke_key, smoke_key_hex, smoke_actor,
            smoke_lid, "main-lost-listener", lost_req, smoke_plan,
            {"smoke": "passed"}, trust_dir, complete_archive=False,
        )
        gh_lost = FakeGitHub()
        lost_pin = dict(
            smoke_gate_pin,
            gate_name="Tix shadow / pr-smoke-lost",
            pools=[dict(smoke_gate_pin["pools"][0], ticket="main-lost-listener", request_id=lost_req["request_id"])],
        )
        try:
            shadow_gate.publish_gate(
                lost_pin,
                {smoke_pool_id: lambda: shadow_gate.verify_pool(lost_pin["pools"][0], command, trust_dir, cli_env)},
                gh_lost, gate_ff_state,
            )
            raise AssertionError("lost listener gate unexpectedly published")
        except Refused:
            pass
        assert gh_lost.writes == 0

        # Real disappeared listener (no receipt submitted, stays running) -> fail closed, 0 writes
        send("POST", "/nodes", {"id": "main-disappeared-listener", "path": "/task/main-disappeared-listener/", "title": "Disappeared listener"}, expect=201)
        gone_req = send("POST", "/tasks/main-disappeared-listener/ci/requests", {
            "revision": 1, "plan_sha256": smoke_plan_sha, "check_ids": ["smoke"],
        })
        run_pool_execution(
            send, assignment_signer, smoke_key, smoke_key_hex, smoke_actor,
            smoke_lid, "main-disappeared-listener", gone_req, smoke_plan,
            {"smoke": "passed"}, trust_dir, skip_receipt_for="smoke",
        )
        gh_gone = FakeGitHub()
        gone_pin = dict(
            smoke_gate_pin,
            gate_name="Tix shadow / pr-smoke-disappeared",
            pools=[dict(smoke_gate_pin["pools"][0], ticket="main-disappeared-listener", request_id=gone_req["request_id"])],
        )
        try:
            shadow_gate.publish_gate(
                gone_pin,
                {smoke_pool_id: lambda: shadow_gate.verify_pool(gone_pin["pools"][0], command, trust_dir, cli_env)},
                gh_gone, gate_ff_state,
            )
            raise AssertionError("disappeared listener gate unexpectedly published")
        except Refused:
            pass
        assert gh_gone.writes == 0
        timings["fail_fast_and_lost_listener_ms"] = round((perf_counter() - t3) * 1000, 1)

    print(json.dumps({"host": label, "status": "ok", "timings_ms": timings}, sort_keys=True), flush=True)


def run_sqlite(signer, assignment_signer, cli):
    with TemporaryDirectory(prefix="tix-mci07-sqlite-") as state, TemporaryDirectory(prefix="tix-mci07-arc-") as archive:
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
    config += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "mci07-fixture"\n'
    config += '\n[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
    config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_1 = "{bytes([31] * 32).hex()}"\n'
    config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_1 = "{bytes([51] * 32).hex()}"\n'
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings, TemporaryDirectory(prefix="tix-mci07-workerd-") as state:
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
