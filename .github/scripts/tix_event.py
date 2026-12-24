"""Admit authenticated GitHub PR deliveries against one preapproved Tix plan."""
import argparse
from hashlib import sha256
import fcntl
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tix_shadow import Refused, check_pull, current, github_client, private, require

LIMIT = 25 * 1024 * 1024


def unique(items):
    value = dict(items)
    require(len(items) == len(value))
    return value


def digest(document):
    data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return sha256(data.encode()).hexdigest()


def requester(command, pin, env, cwd):
    def execute(*args):
        result = subprocess.run([*command, "--project", pin["project"], "ci", *args],
                                env=env, cwd=cwd, timeout=60, capture_output=True)
        require(result.returncode == 0)
        return json.loads(result.stdout, object_pairs_hook=unique)
    return execute


class AwaitingPlan(Refused):
    pass


class Superseded(Refused):
    pass


class Unconfirmed(Refused):
    pass


def live(target, github):
    tip = github("git/ref/heads/main")["object"]
    require(tip["type"] == "commit" and tip["sha"] == target["base"])
    require(current(target, github)["base"]["ref"] == "main")


def approved(pin, plan, now):
    require(set(pin) == {"project", "ticket", "revision", "plan_sha256", "repository_id",
                         "pr", "base", "expires_at"})
    for name in ("pr", "repository_id", "revision", "expires_at"):
        require(type(pin[name]) is int and pin[name] > 0)
    require(now() < pin["expires_at"])
    fields = {"repository", "head", "tree", "checks", "execution", "execution_sha256", "policy_sha256"}
    require(set(plan) == fields or (set(plan) == fields | {"optional_checks"} and plan["optional_checks"]))
    require(digest(plan) == pin["plan_sha256"] and plan["execution"]["approval"])
    require(re.fullmatch("[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*", plan["repository"]))
    for oid in (pin["base"], plan["head"], plan["tree"]):
        require(re.fullmatch("[a-f0-9]{40}", oid))
    checks = plan["checks"]
    require(1 <= len(checks) <= 32 and all(c["kind"] == "command" for c in checks))
    ids = [c["check_id"] for c in checks]
    require(len(set(ids)) == len(ids))
    for value in (pin["project"], pin["ticket"], *ids):
        require(re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}", value))
    target = dict(pin, head=plan["head"], repository=plan["repository"])
    return target, ids


def snapshot(pin, plan):
    frozen = {k: pin[k] for k in ("project", "ticket", "revision", "plan_sha256")}
    frozen.update({k: plan[k] for k in ("repository", "tree", "head", "checks", "policy_sha256")})
    frozen.update(state="ready_for_ci", version=1)
    frozen["request_id"] = digest(frozen)
    return frozen


def stale(target, github):
    pr = github(f"pulls/{target['pr']}")
    require(pr["number"] == target["pr"] and pr["state"] in ("open", "closed"))
    for ref in ("head", "base"):
        repo = pr[ref]["repo"]
        require(repo and repo["id"] == target["repository_id"] and repo["full_name"] == target["repository"])
        require(re.fullmatch("[a-f0-9]{40}", pr[ref]["sha"]))
    require(isinstance(pr["base"]["ref"], str) and pr["base"]["ref"])
    return (pr["state"] == "closed" or pr["base"]["ref"] != "main" or
            any(pr[ref]["sha"] != target[ref] for ref in ("head", "base")))


def _inspect_dispatch(frozen, ids, plan, ticket, key, tix):
    observed = tix("inspect", ticket, key)
    require(digest(observed["request"]) == digest(frozen))
    status = observed["dispatch"]
    require(status["state"] in ("blocked", "waiting_for_listener", "passed", "superseded"))
    if "superseded_at" in status:
        require(type(status["superseded_at"]) is int and status["superseded_at"] > 0 and
                status["state"] == "superseded")
    checks = status["checks"]
    require(len(checks) == len(ids))
    for ordinal, row in enumerate(checks):
        op = f"{key}.{ordinal}"
        require(row["operation_id"] == op and row["check_id"] == ids[ordinal])
        require(type(row["required"]) is int and
                row["required"] == int(row["check_id"] not in plan.get("optional_checks", [])))
        require(type(row["retry_authorized"]) is int and row["retry_authorized"] in (0, 1))
        attempt = row["attempt"]
        if row["state"] == "queued":
            require(attempt is None and row["run_id"] is None)
            continue
        require(row["state"] in ("leased", "running", "expired", "cancelled", "passed",
                                 "failed", "infrastructure_error", "timeout"))
        require(type(attempt) is int and 1 <= attempt <= 3)
        expected = sha256(f'ci-run:"{op}":{attempt}'.encode()).hexdigest()
        require(row["run_id"] == expected)
    return status


def supersede_stale(pin, plan, key, github, tix, now=time.time):
    """Durably supersede the operator-selected request for a stale PR. Never submit a plan."""
    target, ids = approved(pin, plan, now)
    frozen = snapshot(pin, plan)
    require(frozen["request_id"] == key)
    ticket = pin["ticket"]
    inspect = lambda: _inspect_dispatch(frozen, ids, plan, ticket, key, tix)
    durable = lambda s: (s["state"] == "superseded" and
                         type(s.get("superseded_at")) is int and s["superseded_at"] > 0)

    status = inspect()
    require(stale(target, github))
    if not durable(status):
        require(now() + 60 < pin["expires_at"])
        try:
            tix("supersede", ticket, key)
        except (Refused, OSError, ValueError, subprocess.SubprocessError):
            pass  # A lost reply can follow a committed supersession. Re-inspect before returning.
        status = inspect()
    if not durable(status):
        raise Unconfirmed(f"Inspect {key}. Supersession unconfirmed.")
    active = ("leased", "running", "expired")
    pending = [c["check_id"] for c in status["checks"] if c["state"] in active]
    if pending:
        raise Unconfirmed(f"Inspect {key}. Reconcile active checks {', '.join(pending)}.")
    return [c["run_id"] for c in status["checks"] if c["state"] == "cancelled"]


def cancel_stale(pin, plan, key, github, tix, now=time.time):
    """Cancel only attempts of the operator-selected request. Never submit a plan."""
    target, ids = approved(pin, plan, now)
    frozen = snapshot(pin, plan)
    require(frozen["request_id"] == key)
    ticket = pin["ticket"]
    inspect = lambda: _inspect_dispatch(frozen, ids, plan, ticket, key, tix)

    status = inspect()
    require(stale(target, github))
    cancelled = []
    active = ("leased", "running", "expired")
    for index, row in enumerate(status["checks"]):
        if row["state"] not in active:
            continue
        job = row["run_id"]
        require(stale(target, github) and now() + 60 < pin["expires_at"])
        try:
            tix("cancel", ticket, key, job)
        except (Refused, OSError, ValueError, subprocess.SubprocessError):
            pass  # A lost reply can follow a committed cancellation. Verify before any retry.
        status = inspect()
        observed = status["checks"][index]
        if observed["run_id"] == job and observed["state"] in ("passed", "failed", "timeout", "infrastructure_error"):
            continue
        if observed["run_id"] != job or observed["state"] != "cancelled":
            raise Unconfirmed(f"Inspect {key} attempt {job}. Cancellation unconfirmed.")
        cancelled.append(job)
    status = inspect()
    pending = [c["check_id"] for c in status["checks"]
               if c["state"] in active or (status["state"] != "superseded" and
                   (c["state"] == "queued" or c["retry_authorized"] or
                    (c["state"] in ("infrastructure_error", "timeout") and c["attempt"] < 3)))]
    if pending:
        raise Unconfirmed(f"Inspect {key}. Reconcile outstanding checks {', '.join(pending)}.")
    return cancelled


def admit(pin, plan, secret, signature, raw, github, tix, now=time.time):
    require(len(secret) >= 32 and 0 < len(raw) <= LIMIT)
    expected = "sha256=" + hmac.digest(secret, raw, "sha256").hex()
    require(hmac.compare_digest(expected, signature))
    event = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(event["action"] in ("opened", "synchronize", "reopened"))
    target, ids = approved(pin, plan, now)
    require(event["repository"]["id"] == pin["repository_id"] and
            event["repository"]["full_name"] == plan["repository"] and event["number"] == pin["pr"])
    if event["pull_request"]["head"]["sha"] != plan["head"]:
        raise AwaitingPlan()
    check_pull(target, event["pull_request"])
    require(event["pull_request"]["base"]["ref"] == "main")
    commit = github("git/commits/" + plan["head"])
    require(commit["sha"] == plan["head"] and commit["tree"]["sha"] == plan["tree"])
    live(target, github)
    # Bind retries to the authorized work even across delivery IDs or renewed approval.
    operation = "pr-v1-" + digest({k: v for k, v in pin.items() if k != "expires_at"})
    args = ["request", pin["ticket"], "--revision", str(pin["revision"]),
            "--plan-sha256", pin["plan_sha256"], "--operation-key", operation]
    for check in ids:
        args.extend(["--check", check])
    require(now() < pin["expires_at"])
    request = tix(*args)
    frozen = snapshot(pin, plan)
    require(request == frozen)
    try:
        confirm(pin, frozen, target, github, tix)
    except Superseded:
        raise
    except (Refused, ValueError, KeyError, TypeError, OSError, http.client.HTTPException,
            RecursionError, subprocess.SubprocessError):
        raise Unconfirmed(f"Inspect request {frozen['request_id']} and cancel any stale runs.") from None
    return frozen["request_id"]


def confirm(pin, frozen, target, github, tix):
    observed = tix("inspect", pin["ticket"], frozen["request_id"])
    if observed["dispatch"]["state"] == "superseded":
        raise Superseded()
    require(observed["request"] == frozen and
            observed["dispatch"]["state"] in ("waiting_for_listener", "blocked", "passed"))
    live(target, github)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("state", type=Path, help="private directory for one shadow ticket and PR")
    parser.add_argument("--tix", type=Path, required=True)
    parser.add_argument("--profile", required=True, help="ticket writer for submission or operator for cancellation or supersession")
    parser.add_argument("--origin", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--supersede-stale", metavar="REQUEST_ID",
                      help="use an operator profile to durably supersede a stale PR request")
    mode.add_argument("--cancel-stale", metavar="REQUEST_ID",
                      help="use an operator profile to cancel active attempts of a stale PR")
    mode.add_argument("--submit", action="store_true",
                        help="enqueue a profiled request, affecting this ticket's completion gate")
    args = parser.parse_args()
    require(args.tix.is_absolute() and re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?", args.origin))
    state = args.state.absolute()
    private(state, directory=True)
    if args.submit:
        signature = sys.stdin.buffer.readline(73)
        require(re.fullmatch(rb"sha256=[0-9a-f]{64}\n", signature))
        raw = sys.stdin.buffer.read(LIMIT + 1)
        require(len(raw) <= LIMIT)

    def read(name):
        path = state / name
        private(path)
        return path.read_bytes()

    # One stable directory per ticket, even when the plan or base changes.
    fd = os.open(state, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        pin = json.loads(read("admission.json"), object_pairs_hook=unique)
        plan = json.loads(read("plan.json"), object_pairs_hook=unique)
        token = read("github.token").decode("ascii").strip()
        require(token and token.isprintable())
        github = github_client(plan["repository"], token)
        command = [args.tix, "--origin", args.origin, "--profile", args.profile]
        env = {k: os.environ[k] for k in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME") if k in os.environ}
        env["PATH"] = os.defpath
        tix = requester(command, pin, env, state)
        if args.supersede_stale is not None:
            jobs = supersede_stale(pin, plan, args.supersede_stale, lambda path: github(path), tix)
            print(json.dumps({"request_id": args.supersede_stale, "cancelled": jobs}))
            return
        if args.cancel_stale is not None:
            jobs = cancel_stale(pin, plan, args.cancel_stale, lambda path: github(path), tix)
            print(json.dumps({"request_id": args.cancel_stale, "cancelled": jobs}))
            return
        key = admit(pin, plan, read("hook.key"), signature[:-1].decode(), raw,
                    lambda path: github(path), tix)
        print(json.dumps({"request_id": key}))
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except Unconfirmed as error:
        sys.exit(str(error))
    except AwaitingPlan:
        sys.exit("Different head. Check the live PR and obtain approval for its current plan.")
    except Superseded:
        sys.exit("Superseded request. Check ticket revision and plan before resubmitting.")
    except (Refused, ValueError, KeyError, TypeError, OSError, http.client.HTTPException,
            RecursionError, subprocess.SubprocessError):
        if any(arg.split("=", 1)[0] == "--supersede-stale" for arg in sys.argv[1:]):
            sys.exit("Supersession refused or incomplete. Inspect the request before retrying.")
        if any(arg.split("=", 1)[0] == "--cancel-stale" for arg in sys.argv[1:]):
            sys.exit("Cancellation refused or incomplete. Inspect the request before retrying.")
        sys.exit("Admission failed. Check delivery, approval and current dispatch before retrying.")
