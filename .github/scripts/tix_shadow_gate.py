"""Aggregate and publish fail-closed neutral shadow gate checks across Tix pools."""
import argparse
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tix_shadow import (  # noqa: E402
    Refused,
    current,
    github_client,
    private,
    require,
    verify_attempt,
)

SHADOW_PREFIX = "Tix shadow / "
SHA40 = re.compile(r"[a-f0-9]{40}")
SHA64 = re.compile(r"[a-f0-9]{64}")
REPO_RE = re.compile(r"[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*")
ID_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}")
TERMINAL_CHECK_STATES = ("passed", "failed")


def validate_identities(required_checks, existing_check_names, protected_contexts):
    """Ensure shadow check names are unique, prefixed, and disjoint from live checks."""
    require(isinstance(required_checks, list) and len(required_checks) > 0)
    check_ids = set()
    gh_names = set()
    shadow_names = set()
    for item in required_checks:
        cid = item["check_id"]
        gh_name = item["github_check_name"]
        sh_name = item["shadow_check_name"]
        require(isinstance(cid, str) and cid and cid not in check_ids)
        require(isinstance(gh_name, str) and gh_name and gh_name not in gh_names)
        require(isinstance(sh_name, str) and sh_name.startswith(SHADOW_PREFIX) and sh_name not in shadow_names)
        check_ids.add(cid)
        gh_names.add(gh_name)
        shadow_names.add(sh_name)
    require(shadow_names.isdisjoint(gh_names))
    require(shadow_names.isdisjoint(set(existing_check_names)))
    require(shadow_names.isdisjoint(set(protected_contexts)))


def validate_gate_pin(pin):
    """Validate the trusted multi-pool shadow gate pin."""
    required_keys = {
        "repository", "repository_id", "app", "target_kind", "gate_name",
        "pr", "base", "head", "tree", "project", "enforce_head_current",
        "pools", "upstream_dependencies", "protected_contexts",
    }
    require(set(pin) == required_keys)
    require(REPO_RE.fullmatch(pin["repository"]))
    require(type(pin["repository_id"]) is int and pin["repository_id"] > 0)
    require(type(pin["app"]) is int and pin["app"] > 0)
    require(pin["target_kind"] in ("pull_request", "main_push"))
    require(isinstance(pin["gate_name"], str) and pin["gate_name"].startswith(SHADOW_PREFIX))
    if pin["target_kind"] == "pull_request":
        require(type(pin["pr"]) is int and pin["pr"] > 0)
    else:
        require(pin["pr"] is None)
    for field in ("base", "head", "tree"):
        require(isinstance(pin[field], str) and SHA40.fullmatch(pin[field]))
    require(ID_RE.fullmatch(pin["project"]))
    require(type(pin["enforce_head_current"]) is bool)
    protected = pin["protected_contexts"]
    require(
        isinstance(protected, list)
        and len(protected) >= 1
        and all(isinstance(c, str) and c for c in protected)
    )
    require(pin["gate_name"] not in set(protected))
    require(isinstance(pin["upstream_dependencies"], dict))
    for dep, status in pin["upstream_dependencies"].items():
        require(isinstance(dep, str) and dep and isinstance(status, str) and status)
    pools = pin["pools"]
    require(isinstance(pools, list) and len(pools) > 0)
    seen_pools = set()
    seen_checks = set()
    for pool in pools:
        require(
            set(pool)
            == {"pool_id", "project", "ticket", "revision", "request_id", "plan_sha256", "checks"}
        )
        require(ID_RE.fullmatch(pool["pool_id"]) and pool["pool_id"] not in seen_pools)
        seen_pools.add(pool["pool_id"])
        require(ID_RE.fullmatch(pool["project"]) and pool["project"] == pin["project"])
        require(ID_RE.fullmatch(pool["ticket"]))
        require(type(pool["revision"]) is int and pool["revision"] > 0)
        require(isinstance(pool["request_id"], str) and SHA64.fullmatch(pool["request_id"]))
        require(isinstance(pool["plan_sha256"], str) and SHA64.fullmatch(pool["plan_sha256"]))
        require(isinstance(pool["checks"], list) and len(pool["checks"]) > 0)
        for cid in pool["checks"]:
            require(isinstance(cid, str) and ID_RE.fullmatch(cid) and cid not in seen_checks)
            seen_checks.add(cid)


def _check_live_target(pin, github):
    if pin["target_kind"] == "pull_request":
        pr = current(pin, github)
        require(pr["base"]["ref"] == "main")
    commit = github(f"git/commits/{pin['head']}")
    require(commit["sha"] == pin["head"] and commit["tree"]["sha"] == pin["tree"])
    if pin["target_kind"] == "main_push" and pin["enforce_head_current"]:
        tip = github("git/ref/heads/main")["object"]
        require(tip["type"] == "commit" and tip["sha"] == pin["head"])


def _list_check_runs(pin, github):
    rows = []
    page = 1
    expected_total = None
    while True:
        listing = github(f"commits/{pin['head']}/check-runs?filter=all&per_page=100&page={page}")
        total = listing["total_count"]
        require(type(total) is int and total >= 0)
        if expected_total is None:
            expected_total = total
        else:
            require(total == expected_total)
        batch = listing["check_runs"]
        require(isinstance(batch, list))
        rows.extend(batch)
        if len(rows) >= expected_total:
            require(len(rows) == expected_total)
            return rows
        require(len(batch) > 0)
        page += 1
        require(page <= 100)


def evaluate_pools(pin, pool_verifiers):
    """Fail-closed evaluation across all pinned pools and upstream dependencies."""
    validate_gate_pin(pin)
    failed_deps = [
        dep for dep, status in sorted(pin["upstream_dependencies"].items())
        if status != "passed"
    ]

    passed_checks = 0
    failed_checks = 0
    optional_failed_checks = 0
    pool_states = {}
    for pool in pin["pools"]:
        pool_id = pool["pool_id"]
        require(pool_id in pool_verifiers)
        result = pool_verifiers[pool_id]()
        require(result["pool_id"] == pool_id)
        require(result["request_id"] == pool["request_id"])
        require(result["repository"] == pin["repository"])
        require(result["head"] == pin["head"])
        require(result["tree"] == pin["tree"])
        # Fail closed on durable supersession (stale head / cancelled request)
        require(result.get("dispatch_state") != "superseded")
        require("superseded_at" not in result or result["superseded_at"] is None)
        require(result.get("dispatch_state") in ("passed", "blocked"))

        checks_map = result["checks"]
        require(set(checks_map) == set(pool["checks"]))
        required_entries = []
        for cid in pool["checks"]:
            entry = checks_map[cid]
            state = entry.get("state")
            # Fail closed on lost listener, non-terminal state, incomplete archive, or pending retry.
            require(state in TERMINAL_CHECK_STATES)
            require(entry.get("archive_complete") is True)
            require(entry.get("retry_authorized") in (0, False))
            is_required = entry.get("required", True)
            require(type(is_required) is bool)
            if is_required:
                required_entries.append(entry)
            if state == "passed":
                passed_checks += 1
            elif is_required:
                failed_checks += 1
            else:
                optional_failed_checks += 1
        require(len(required_entries) > 0)
        require(
            (result["dispatch_state"] == "passed")
            == all(entry["state"] == "passed" for entry in required_entries)
        )
        pool_states[pool_id] = result["dispatch_state"]

    if failed_deps or failed_checks > 0:
        verdict = "failed"
    else:
        require(passed_checks > 0)
        verdict = "passed"
    return {
        "verdict": verdict,
        "passed_checks": passed_checks,
        "failed_checks": failed_checks,
        "optional_failed_checks": optional_failed_checks,
        "failed_dependencies": failed_deps,
        "pool_states": pool_states,
    }


def evaluate_gate(pin, pool_verifiers, github, *, identity=None, protected_contexts=()):
    """Fail-closed evaluation across live GitHub refs, dependencies, and all pools."""
    validate_gate_pin(pin)
    _check_live_target(pin, github)
    rows = _list_check_runs(pin, github)

    existing_non_self = []
    self_matches = []
    for row in rows:
        if (
            identity is not None
            and row.get("name") == pin["gate_name"]
            and row.get("external_id") == identity
            and row.get("app", {}).get("id") == pin["app"]
        ):
            self_matches.append(row)
        else:
            existing_non_self.append(row.get("name"))
    require(len(self_matches) <= 1)
    protected = set(pin["protected_contexts"]) | set(protected_contexts)
    require(pin["gate_name"] not in protected)
    require(pin["gate_name"] not in set(existing_non_self))

    result = evaluate_pools(pin, pool_verifiers)
    result["self_matches"] = self_matches
    return result


def _gate_identity(pin):
    canonical = json.dumps(pin, sort_keys=True, separators=(",", ":")).encode()
    return sha256(canonical).hexdigest()


def publish_gate(pin, pool_verifiers, github, state, protected_contexts=()):
    """Verify all pools fail-closed and publish one neutral shadow gate check run."""
    private(state, directory=True)
    validate_gate_pin(pin)
    identity = _gate_identity(pin)
    evaluation = evaluate_gate(
        pin, pool_verifiers, github, identity=identity, protected_contexts=protected_contexts
    )
    verdict = evaluation["verdict"]
    opt_failed = evaluation["optional_failed_checks"]
    opt_note = f" ({opt_failed} optional failed)" if opt_failed else ""
    if evaluation["failed_dependencies"]:
        summary = (
            f"Upstream dependency blocked gate pass ({len(evaluation['failed_dependencies'])} non-passing). "
            f"Checks: {evaluation['passed_checks']} passed, {evaluation['failed_checks']} failed{opt_note}."
        )
    else:
        summary = (
            f"Informational Tix shadow gate across {len(pin['pools'])} pool(s): "
            f"{evaluation['passed_checks']} passed, {evaluation['failed_checks']} failed{opt_note}."
        )
    body = {
        "name": pin["gate_name"],
        "external_id": identity,
        "head_sha": pin["head"],
        "status": "completed",
        "conclusion": "neutral",
        "output": {
            "title": "Shadow gate " + verdict,
            "summary": summary,
        },
    }
    # Re-check live target immediately before writing to minimize race window.
    _check_live_target(pin, github)
    if evaluation["self_matches"]:
        result = evaluation["self_matches"][0]
    else:
        try:
            with (state / identity).open("xb") as marker:
                os.fsync(marker.fileno())
        except FileExistsError:
            raise Refused("unresolved previous gate delivery") from None
        directory = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        result = github("check-runs", body)

    require(result["app"]["id"] == pin["app"])
    require(all(result[k] == v for k, v in body.items() if k != "output"))
    require(all(result["output"][k] == v for k, v in body["output"].items()))
    require(type(result["id"]) is int and result["id"] > 0)
    return result["id"]


def verify_pool(pool, command, trust_dir, env):
    """Independently inspect a pool request and verify every check receipt and log archive."""
    require(isinstance(pool.get("project"), str) and ID_RE.fullmatch(pool["project"]))
    prefix = [*command, "--project", pool["project"], "ci"]
    proc = subprocess.run(
        [*prefix, "inspect", pool["ticket"], pool["request_id"]],
        cwd=trust_dir, env=env, timeout=120, capture_output=True,
    )
    require(proc.returncode == 0)
    inspected = json.loads(proc.stdout)
    req = inspected["request"]
    dispatch = inspected["dispatch"]
    for key in ("project", "ticket", "revision", "request_id", "plan_sha256"):
        require(req[key] == pool[key])
    require(dispatch["state"] != "superseded" and "superseded_at" not in dispatch)
    require(dispatch["state"] in ("passed", "blocked"))

    by_id = {c["check_id"]: c for c in dispatch["checks"]}
    require(len(by_id) == len(dispatch["checks"]) and set(by_id) == set(pool["checks"]))
    checks_out = {}
    for cid in pool["checks"]:
        row = by_id[cid]
        state = row["state"]
        require(state in TERMINAL_CHECK_STATES and row.get("retry_authorized") == 0)
        required_flag = row.get("required", 1)
        require(type(required_flag) is int and required_flag in (0, 1))
        trust_path = Path(trust_dir) / f"{row['run_id']}.json"
        attempt_pin = {
            "project": req["project"],
            "ticket": req["ticket"],
            "revision": req["revision"],
            "repository": req["repository"],
            "head": req["head"],
            "tree": req["tree"],
            "request_id": req["request_id"],
            "run_id": row["run_id"],
            "check_id": cid,
        }
        outcome = verify_attempt(attempt_pin, command, trust_path, env)
        require(outcome == state)
        checks_out[cid] = {
            "state": outcome,
            "archive_complete": True,
            "retry_authorized": 0,
            "required": bool(required_flag),
        }

    return {
        "pool_id": pool["pool_id"],
        "request_id": req["request_id"],
        "repository": req["repository"],
        "head": req["head"],
        "tree": req["tree"],
        "dispatch_state": dispatch["state"],
        "checks": checks_out,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path, help="private operator directory with gate.json and trust files")
    parser.add_argument("--tix", type=Path, required=True, help="absolute trusted Tix binary path")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--publish", type=Path, metavar="TOKEN_FILE",
                        help="post a neutral shadow gate check using this GitHub App installation token")
    args = parser.parse_args()
    state = args.state.absolute()
    private(state, directory=True)
    private(state / "gate.json")
    pin = json.loads((state / "gate.json").read_bytes())
    validate_gate_pin(pin)
    require(args.tix.is_absolute() and args.origin.startswith("https://"))
    command = [args.tix, "--origin", args.origin, "--profile", args.profile]
    env = {k: os.environ[k] for k in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME") if k in os.environ}
    env["PATH"] = os.defpath

    verifiers = {
        p["pool_id"]: (lambda p=p: verify_pool(p, command, state, env))
        for p in pin["pools"]
    }

    if not args.publish:
        # Local fail-closed pool verification without GitHub calls.
        evaluation = evaluate_pools(pin, verifiers)
        print(json.dumps({
            "verdict": evaluation["verdict"],
            "passed_checks": evaluation["passed_checks"],
            "failed_checks": evaluation["failed_checks"],
            "optional_failed_checks": evaluation["optional_failed_checks"],
            "pool_states": evaluation["pool_states"],
        }))
        return
    private(args.publish)
    token = args.publish.read_text().strip()
    require(token and token.isascii() and token.isprintable())
    github = github_client(pin["repository"], token)
    print(
        "Verified GitHub shadow gate",
        publish_gate(pin, verifiers, github, state, protected_contexts=pin["protected_contexts"]),
    )


if __name__ == "__main__":
    try:
        main()
    except (Refused, ValueError, KeyError, TypeError, OSError, http.client.HTTPException,
            subprocess.SubprocessError):
        sys.exit("Shadow gate verification or delivery failed. Reconcile any reserved check before retrying.")
