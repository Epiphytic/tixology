"""Stage dashboard and Codex startup qualification. See dashboard-live-qualification.md."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

import dev_command_history as history
import test_dev_command_history as command_history_fixture


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[1]
BASE = "4e1172eab2eb8df560ec99c9819a328816bed795"
DEV = (history.DEV_ORIGIN, "tixology")
ID = r"[A-Za-z0-9_-]{1,128}"
SHA256 = r"[a-f0-9]{64}"
MODES = (("enabled", "disabled", "kill"), ("second",))
MILESTONES = ("dashboard-command-history-qualification", "b2-codex-startup-receipt-missing")


class CommandFailed(RuntimeError):
    def __init__(self, message, *, status=None):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Plan:
    parent: str
    parent_grant: str
    run_id: str

    def __post_init__(self):
        if (not re.fullmatch(ID, self.parent) or not re.fullmatch(ID, self.parent_grant)
                or self.parent_grant.startswith(("root-", "deployment-"))
                or not re.fullmatch(r"[a-z0-9]{6,24}", self.run_id)):
            raise ValueError("use a scoped parent, a non-root grant ID and a unique 6–24 character run ID")

    @property
    def tickets(self):
        return tuple(f"qa-dash-{self.run_id}-{suffix}" for suffix in ("first", "second"))

    @property
    def markers(self):
        return {ticket: f"Assignment marker {ticket}." for ticket in self.tickets}

    def grant(self, role, index, path, keys, expires):
        actions = ["read", "claim"] if role == "worker" else ["read"]
        return dict(id=f"qa-dash-{self.run_id}-{role}-{index + 1}",
                    parent_id=self.parent_grant, branch=path, recipient=keys[role],
                    actions=actions, delegable=False, expires_at=expires)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def save(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        pending = Path(stream.name)
        try:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(pending, path)
        finally:
            pending.unlink(missing_ok=True)


def get(call, role, route):
    return call(role, "request", "GET", route)


def deny(call, role, route):
    try:
        get(call, role, route)
    except CommandFailed as error:
        if error.status in (403, 404):
            return
        raise
    raise ValueError(f"{role} unexpectedly read {route}")


def identifiers(call):
    keys = {role: call(role, "pubkey") for role in ("operator", "worker", "reader")}
    require(all(isinstance(key, str) and re.fullmatch(SHA256, key) for key in keys.values())
            and len(set(keys.values())) == 3, "the native signers must be distinct public keys")
    return keys


def parent_path(call, plan):
    parent = call("operator", "read", plan.parent)
    path = parent["path"]
    require(parent["id"] == plan.parent and re.fullmatch(r"/task/(?:[a-z0-9_-]+/)+", path)
            and path.split("/")[-2] == plan.parent, "signed parent does not identify the fixture subtree")
    return path


def issue(call, grant, keys):
    receipt = call("operator", "request", "POST", "/grants?replay=exact", body=grant)
    verify_issue(receipt, grant, keys)
    require(receipt.get("revoked_at", False) is None, "signed issue receipt is not active")
    return receipt


def verify_issue(receipt, grant, keys):
    require(all(receipt.get(key) == value for key, value in grant.items() if key != "actions")
            and sorted(receipt.get("actions", [])) == sorted(grant["actions"])
            and receipt.get("issuer") == keys["operator"] and receipt.get("tree") == "task",
            "signed issue receipt differs from the exact fixture grant")
    depth = receipt.get("depth")
    require(type(depth) is int and 3 <= depth <= 32, "fixture grant requires non-root parent authority")


def retire(call, path, state, grant_id):
    item = state["grants"][grant_id]
    grant = item["input"]
    receipt = item["issued"]
    require(receipt["id"] == grant["id"] == grant_id, "missing exact issue receipt")
    revocation = call("operator", "request", "POST", f"/grants/{grant_id}/revoke")
    require(revocation.get("id") == grant_id and type(revocation.get("revoked_at")) is int,
            "signed response does not confirm fixture revocation")
    item["revocation"] = revocation
    save(path, state)
    if item["ticket"] in state["created"]:
        deny(call, item["role"], f"/tasks/{item['ticket']}/status")
        if item["role"] == "worker":
            status = get(call, "operator", f"/tasks/{item['ticket']}/status")
            require(status["id"] == item["ticket"] and status["path"] == grant["branch"]
                    and status["status"] == "open", "fixture lease is not released to the open state")
    state["retired"][grant_id] = revocation
    save(path, state)


def operator_scope(call, plan):
    parent = parent_path(call, plan)
    for milestone in MILESTONES:
        deny(call, "operator", f"/tasks/{milestone}/status")
    return parent


def qualify(plan, call, work, journal, *, expires, revision):
    keys = identifiers(call)
    parent = operator_scope(call, plan)
    for role in ("worker", "reader"):
        deny(call, role, f"/tasks/{plan.parent}/status")
    state = dict(target=list(DEV), parent=parent, parent_grant=plan.parent_grant, run_id=plan.run_id,
                 runner_revision=revision,
                 keys=keys, expires=expires, attempted=[], created=[], grants={}, retired={}, worker=[],
                 chrome="pending", post_commit_disconnect="pending", detached_review="pending")
    os.close(os.open(journal, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    save(journal, state)
    tickets = plan.tickets

    def create_fixtures():
        for ticket in tickets:
            node = dict(id=ticket, path=parent + ticket + "/", title=f"Disposable qualification {ticket}",
                        priority=0, document={"description": plan.markers[ticket]})
            state["attempted"].append(ticket)
            save(journal, state)
            created = call("operator", "request", "POST", "/nodes", body=node)
            require(all(created.get(key) == node[key] for key in ("id", "path", "document")),
                    "signed creation response differs from the planned fixture")
            state["created"].append(ticket)
            save(journal, state)
            deny(call, "reader", f"/tasks/{ticket}/status")

    @contextmanager
    def scoped(role, index):
        ticket = tickets[index]
        grant = plan.grant(role, index, parent + ticket + "/", keys, expires)
        item = dict(input=grant, ticket=ticket, role=role)
        state["grants"][grant["id"]] = item
        save(journal, state)
        item["issued"] = issue(call, grant, keys)
        save(journal, state)
        try:
            yield grant["id"]
        finally:
            retire(call, journal, state, grant["id"])

    for index, ticket in enumerate(tickets):
        sibling = tickets[1 - index]
        with scoped("worker", index) as grant_id:
            if index == 0:
                create_fixtures()
            for view in (*history.VIEWS, "/turns"):
                deny(call, "worker", f"/tasks/{sibling}{view}")
            worker = work(ticket, sibling, keys["worker"], MODES[index], grant_id)
            generation = worker.get("generation")
            require((worker.get("ticket"), worker.get("signer")) == (ticket, keys["worker"])
                    and isinstance(generation, str) and re.fullmatch(SHA256, generation)
                    and all(generation != item["generation"] for item in state["worker"]),
                    "worker receipt differs from the planned signer, ticket or fresh generation")
            state["worker"].append(worker)
            save(journal, state)
    first, second = (item["records"] for item in state["worker"])
    for name in ("event_id", "run_id"):
        require(first and second and {row[name] for row in first}.isdisjoint(row[name] for row in second),
                f"command history shares a {name} across the fixture claims")
    with scoped("reader", 0):
        route = f"/tasks/{tickets[0]}"
        expected = first[0]
        commands = get(call, "reader", route + history.HISTORY)
        latest = get(call, "reader", route + history.VIEWS[1])
        status = get(call, "reader", route + history.VIEWS[2])
        require(commands["next_cursor"] is None and commands["graph"]["@graph"] == first
                and latest["graph"]["@graph"] == [expected]
                and status["latest_command_execution"]["entry"] == expected,
                "independent reader did not see the exact history and projections")
        for view in history.VIEWS:
            deny(call, "reader", f"/tasks/{tickets[1]}{view}")
        state["reader"] = dict(records=len(first), sibling_denials=len(history.VIEWS))
        save(journal, state)
    return state


def recover(plan, call, journal, *, revision):
    state = json.loads(journal.read_text())
    require(state.get("runner_revision") == revision, "recovery requires the exact journal runner revision")
    keys = identifiers(call)
    parent = operator_scope(call, plan)
    require((state["target"], state["run_id"], state["parent_grant"], state["parent"], state["keys"]) ==
            (list(DEV), plan.run_id, plan.parent_grant, parent, keys),
            "recovery signer, scope or target differs from the original run")
    allowed = {}
    for role, index in (("worker", 0), ("worker", 1), ("reader", 0)):
        ticket = plan.tickets[index]
        grant = plan.grant(role, index, parent + ticket + "/", keys, state["expires"])
        allowed[grant["id"]] = (role, ticket, grant)
    for grant_id, item in state["grants"].items():
        require(grant_id in allowed and (item["role"], item["ticket"], item["input"]) == allowed[grant_id],
                "journal contains a grant outside the planned fixture")
    for grant_id, item in state["grants"].items():
        if grant_id in state["retired"]:
            if item["ticket"] in state["created"]:
                deny(call, item["role"], f"/tasks/{item['ticket']}/status")
            continue
        if "issued" not in item:
            item["issued"] = issue(call, item["input"], keys)
            save(journal, state)
        else:
            verify_issue(item["issued"], item["input"], keys)
        retire(call, journal, state, grant_id)
    return state


def verify_startup(receipt, binding, session):
    public = {key: binding[key] for key in ("ticket", "claim", "project")}
    require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", session)
            and receipt.get("session") == session and receipt.get("binding") == public
            and receipt.get("host") == "codex" and re.fullmatch(SHA256, receipt.get("digest", "")),
            "Codex startup marker does not match the exact session and lease")


def stop_receipt(page, binding, turn, comment):
    expected = dict(kind="turn_update", task_id=binding["ticket"], owner=binding["signer"],
                    claim_id=binding["claim"], turn_id=turn, comment=comment, state=None)
    rows = [row for row in page["updates"] if row.get("turn_id") == turn or row.get("comment") == comment]
    require(page["next_cursor"] is None and len(rows) == 1 and
            all(key in rows[0] and rows[0][key] == value for key, value in expected.items()),
            "signed Stop handoff does not have exactly one matching effect")
    return rows[0]


def checked(command, env, *, body=None, timeout=30, label, cwd=None):
    with subprocess.Popen(command, env=env, start_new_session=True, text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd) as child:
        try:
            output, error = child.communicate(None if body is None else json.dumps(body), timeout=timeout)
        except BaseException:
            child.terminate()
            try:
                child.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                history.kill_group(child, signal.SIGKILL)
                child.communicate()
            raise
    if child.returncode:
        status = re.search(r"(?m)^(?:tix(?:ology)?: )?HTTP ([1-5][0-9]{2})\b", error)
        suffix = f" (HTTP {status[1]})" if status else f" (exit {child.returncode})"
        if "intake startup hook did not run" in error:
            suffix += ": exact startup hook marker missing"
        raise CommandFailed(label + suffix, status=int(status[1]) if status else None)
    require(history.MARKER not in output, "synthetic secret marker escaped redaction")
    return json.loads(output) if output.lstrip().startswith(("{", "[", "null")) else output.strip()


def request_command(cli, command, body):
    if body is None:
        return [str(cli), *command]
    require(command[:2] == ("request", "POST"), "a JSON body requires a fixture POST request")
    return [str(cli), *command, "--json", "-"]


def broker_worker(plugin, root, ticket, sibling, signer, modes, grant_id):
    env = dict(os.environ)
    require((env.get("TIXOLOGY_ORIGIN"), env.get("TIXOLOGY_PROJECT")) == DEV
            and env.get("TIXOLOGY_SESSION_SOCKET") and env.get("TIXOLOGY_SESSION_CAPABILITY"),
            "worker requires its original native Dev broker")
    cli = env["TIXOLOGY_TURN_BINARY"]

    def signed(*args, body=None):
        return checked([cli, *args], env, body=body, label=args[0])

    signed("session", "check")
    require(signed("pubkey") == signer, "the worker signer changed")
    ready = signed("ready")
    require([row["id"] for row in ready] == [ticket], "worker queue differs from the single planned fixture")
    path = root / "binding.json"
    lease = signed("claim-next", "--lease-seconds", "900", "--turn-binding", str(path))
    binding = json.loads(path.read_text())
    require(lease.get("claim_grant_id") == grant_id, "claim did not use the fixture grant")
    require(lease["task"]["id"] == ticket and "token" not in lease and
            re.fullmatch(SHA256, binding["claim"]) and re.fullmatch(SHA256, binding["generation"]) and
            (binding["origin"], binding["project"], binding["ticket"], binding["signer"],
             binding["claim"], binding["generation"]) ==
            (*DEV, ticket, signer, lease["claim_id"], lease["generation"]),
            "broker claim differs from the expected fixture")

    def check_claim():
        query = urlencode(dict(grant=grant_id, generation=binding["generation"], claim_id=binding["claim"]))
        enrollment = signed("request", "GET", f"/tasks/{ticket}/claim-enrollment?{query}")
        grant = enrollment["grant"]
        require((enrollment["task_id"], enrollment["generation"], enrollment["claim_id"],
                 grant["id"], grant["recipient"], grant["branch"]) ==
                (ticket, binding["generation"], binding["claim"], grant_id, signer, lease["task"]["path"]),
                "signed claim enrollment differs from the original claim and fixture grant")

    def stop_update(comment):
        with closing(sqlite3.connect(path.with_suffix(".json.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT payload, delivery, state FROM updates ORDER BY rowid").fetchall()
        updates = [(json.loads(payload), delivery, state) for payload, delivery, state in rows]
        matching = [row for row in updates if row[0].get("comment") == comment]
        require(len(matching) == 1, "Stop outbox does not have one matching handoff")
        return matching[0]

    check_claim()
    env["TIXOLOGY_TURN_BINDING"] = str(path)
    sys.path.insert(0, str(plugin / "scripts"))
    reports = []
    receipts = []
    sessions = set()
    records = []
    for mode in modes:
        comment = f"Fixture {ticket} {mode} startup handoff."
        env["TIXOLOGY_TURN_COMMENT"] = comment
        marker = path.with_suffix(".json.session.json")
        marker.unlink(missing_ok=True)
        session, records, report = history.run(
            plugin, mode, root, env,
            assignment=(ticket, {task: f"Assignment marker {task}." for task in (ticket, sibling)}),
        )
        require(session not in sessions, "Codex reused a previous session")
        sessions.add(session)
        reports.append(report)
        if mode == "kill":
            continue
        verify_startup(json.loads(marker.read_text()), binding, session)
        payload, delivery, state = stop_update(comment)
        turn = payload["turn_id"]
        require(delivery in ("accepted", "pending") and state is None and turn.startswith("codex:")
                and payload == {key: binding[key] for key in ("ticket", "claim", "project")} |
                {"turn_id": turn, "comment": comment}, "Stop outbox does not contain the exact handoff")
        before = signed("comments", ticket)
        stop_receipt(before, binding, turn, comment)
        check_claim()
        if delivery == "pending":
            checked([sys.executable, "-B", str(plugin / "scripts/turn-update.py"), "retry"],
                    env, label="recover committed Stop")
            require(stop_update(comment) == (payload, "accepted", None),
                    "Stop retry did not accept the exact pending handoff")
        expected = dict(task_id=ticket, claim_id=binding["claim"], turn_id=turn, state=None)
        for _ in range(2):
            require(signed("turn-update", "--stdin", body=payload) == expected,
                    "signed Stop replay returned a different receipt")
        after = signed("comments", ticket)
        receipt = stop_receipt(after, binding, turn, comment)
        require(before == after, "Stop replay changed the committed turn history")
        receipts.append(dict(mode=mode, session=session, receipt=receipt,
                             recovered_pending=delivery == "pending"))
    status = signed("status", ticket)
    require((status["status"], status["claimant"], status["generation"]) ==
            ("claimed", signer, binding["generation"]), "an informational handoff changed the lease")
    check_claim()
    return dict(ticket=ticket, signer=signer, generation=binding["generation"], modes=reports,
                receipts=receipts, records=records)


def options(arguments):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--dev", action="store_true", help="authorize calls to Dev project tixology")
    parser.add_argument("--plan", action="store_true", help="print the selected plan without starting a process")
    parser.add_argument("--cleanup", action="store_true", help="verify or resume fixture scope retirement")
    parser.add_argument("--parent", help="existing signed fixture parent")
    parser.add_argument("--parent-grant", help="operator's existing delegable grant on the fixture parent")
    parser.add_argument("--run-id", help="unique fixture ID shared with the disposable native profiles")
    parser.add_argument("--operator-profile", help="native profile for the scoped parent grant")
    parser.add_argument("--journal", type=Path, help="evidence file inside an existing private directory")
    parser.add_argument("--cli", type=Path, help="reviewed native tix binary")
    parser.add_argument("--broker-worker", nargs=7, help=argparse.SUPPRESS)
    args = parser.parse_args(arguments)
    args.target = "dev" if args.dev else "loopback"
    setup = (args.parent, args.parent_grant, args.run_id, args.operator_profile, args.journal, args.cli)
    if not args.dev:
        if any(setup) or args.cleanup or args.broker_worker:
            parser.error("Dev arguments require --dev")
    elif args.broker_worker:
        if any(setup) or args.plan or args.cleanup:
            parser.error("invalid broker worker invocation")
    else:
        required = setup[:3] if args.plan else setup
        if not all(required) or (args.cleanup and args.plan):
            parser.error("provide --parent, --parent-grant and --run-id, plus --operator-profile, --journal and --cli for Dev execution")
        try:
            args.fixture = Plan(args.parent, args.parent_grant, args.run_id)
        except ValueError as error:
            parser.error(str(error))
    return args


def loopback():
    with command_history_fixture.build_local() as (plugin, cli, native, browser):
        history.fixture(plugin, cli, native, browser)


def runner_revision():
    require(not any(key.startswith("GIT_") for key in os.environ),
            "clear inherited Git environment overrides before staging the reviewed plugin")
    git = ["git", "--no-replace-objects", "--no-optional-locks", "-c", "core.fsmonitor=false"]
    revision = subprocess.check_output([*git, "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    ancestor = subprocess.run([*git, "merge-base", "--is-ancestor", BASE, revision],
                              cwd=ROOT, stderr=subprocess.DEVNULL)
    require(ancestor.returncode == 0, "run from a committed descendant of merged PR #209")
    changes = subprocess.check_output([*git, "status", "--porcelain", "--untracked-files=all",
                                       "--ignore-submodules=none"], cwd=ROOT, text=True)
    require(not changes, "run from a clean checkout")
    return revision


def stage_worker(root, revision):
    command_history_fixture.extract(revision, root, "qa")
    return root / "qa" / SCRIPT.name


def dev(args):
    plan = args.fixture
    revision = runner_revision()
    cli = args.cli.resolve(strict=True)
    journal = args.journal.absolute()
    parent = journal.parent.resolve(strict=True)
    info = parent.stat()
    require(parent == journal.parent and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "use a private, user-owned directory for the journal")
    profiles = dict(operator=args.operator_profile, worker=f"qa-dash-{plan.run_id}-worker",
                    reader=f"qa-dash-{plan.run_id}-reader")
    require(len(set(profiles.values())) == 3 and all(re.fullmatch(ID, profile) for profile in profiles.values()),
            "use three distinct native profile names")
    lock_path = journal.with_name(journal.name + ".lock")
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.cleanup:
            require(journal.is_file() and not journal.is_symlink(), "recovery requires the original journal")
        else:
            require(not os.path.lexists(journal), "journal already exists; use a fresh run ID")
        with tempfile.TemporaryDirectory(prefix="dash-qa-", dir="/tmp") as temporary:
            root = Path(temporary).resolve()
            env = history.fixture_environment(root)
            require(bool(env.get("HOME")), "the normal account home is required")
            for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME"):
                env.pop(key)
                if key in os.environ:
                    env[key] = os.environ[key]
            codex_home = root / "codex-home"
            codex_home.mkdir(mode=0o700)
            target = ["--origin", DEV[0], "--project", DEV[1]]
            env.update(NO_PROXY="127.0.0.1,tix.dev.epiphytic.org", PYTHONNOUSERSITE="1", CODEX_HOME=str(codex_home))
            env.pop("TIXOLOGY_RECOVERY_BUDGET_MS")

            def session(role, *command, body=None, timeout=30, label):
                return checked([str(cli), *target, "--profile", profiles[role], "session", "run",
                                "--no-prompt", "--", *command],
                               env, body=body, timeout=timeout, label=label, cwd=ROOT)

            def call(role, *command, body=None):
                label = " ".join(command)
                return session(role, *request_command(cli, command, body), body=body, label=f"{role} {label}")

            if args.cleanup:
                result = recover(plan, call, journal, revision=revision)
            else:
                capabilities = checked([str(cli), "claim-next", "--capabilities"], env,
                                       label="reviewed CLI claim protocol check")
                require(isinstance(capabilities, dict)
                        and "bound-claim-next-v1" in capabilities.get("protocols", []),
                        "use a reviewed CLI with bound-claim-next-v1")
                require(shutil.which("codex", path=env["PATH"]), "install Codex before starting the fixture")
                workspace = root / "worker"
                workspace.mkdir(mode=0o700)
                subprocess.run(["git", "init", "--quiet", "--template=", workspace], env=env, check=True)
                for role in ("worker", "reader"):
                    require(call(role, "ready") == [], f"{role} has existing ready work")
                command_history_fixture.extract(BASE, root, "integrations/agent-turn")
                plugin = root / "integrations/agent-turn"
                worker_script = stage_worker(root, revision)

                def work(ticket, sibling, signer, modes, grant_id):
                    private = root / ticket
                    private.mkdir(mode=0o700)
                    return session("worker", sys.executable, "-B", str(worker_script),
                                   "--dev", "--broker-worker", str(plugin), str(private), ticket,
                                   sibling, signer, str(MODES.index(modes)), grant_id,
                                   timeout=210, label=f"worker launch for {ticket}")

                result = qualify(plan, call, work, journal, expires=int(time.time()) + 1800, revision=revision)
        print(json.dumps({"journal": str(journal), "runner_revision": revision, "created": result["created"],
                          "retired": sorted(result["retired"]),
                          "chrome": result["chrome"], "post_commit_disconnect": result["post_commit_disconnect"],
                          "detached_review": result["detached_review"]}))


def main(arguments=None):
    if not __debug__:
        raise ValueError("run without Python optimization")
    args = options(arguments)
    if args.plan:
        plan = dict(target=args.target)
        if args.dev:
            plan.update(origin=DEV[0], project=DEV[1], parent=args.fixture.parent,
                        parent_grant=args.fixture.parent_grant, tickets=args.fixture.tickets, modes=MODES)
        print(json.dumps(plan, sort_keys=True))
    elif args.broker_worker:
        plugin, root, ticket, sibling, signer, stage, grant_id = args.broker_worker
        root = Path(root)
        os.chdir(root.parent / "worker")
        print(json.dumps(broker_worker(Path(plugin), root, ticket, sibling, signer, MODES[int(stage)], grant_id)))
    elif args.dev:
        dev(args)
    else:
        loopback()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, history.terminate)
    try:
        main()
    except (OSError, ValueError, CommandFailed, subprocess.SubprocessError) as error:
        sys.exit(f"dashboard qualification: {error}")
