"""Run the existing hourly coordinator with independent before/after evidence."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from native_pool import DEV, Pool
from supervision import HEALTHY, OBSERVATION_ERRORS, cycle, read_json, supervisor_lock, utc, write_json

HOME = Path.home()
REPO = HOME / "repos/tixology"
NATIVE = HOME / ".local/state/tixology/native-pool"
CODEX = "/opt/homebrew/bin/codex"
TIX = HOME / ".local/bin/tix"
PUBLISH = HOME / ".local/state/tixology/rdf-dev-publication/publish-dev.py"

OPERATOR = """
Use observed.json and latest-check.json for the current before snapshot. Compare
them with observed-post.json from the last run and the signed receipts. Run the
scoped recovery now for every unresolved item. Use the deployed guardian and the
normal scoped launcher and existing independent role queues. Re-read the owner,
generation, lease, process identity, phase capacity and eligible queue before
mutation. If a guardian already owns its lock, coordinate with it. Use existing
idempotent recovery and receipt readback. Do not force a claim, clear a lease,
start a parallel worker or scheduler, copy a credential, or bypass review.
Resolve lost tix with the investigation process in AGENTS.md. Reuse any existing
incident for the exact ticket and generation. Check review, approval and
integration after a detached release. Fetch the current review and rerun the
recovered path using its scoped identity. Check prior recovery traces and signed
receipts for uncertain writes before retrying. Leave the exact remaining blocker
if recovery is unsafe or evidence is missing. A successful exit, lease renewal
or report is not proof of recovery.
For each role_queue_pending issue, use only its enrolled role identity to read
the current approvals and detached review queues. Reconcile the applicable
review, approval or integration work and verify it with signed readback.
Record role, queue and counts in the report. Include ticket or proposal
identifiers only when needed to identify a remaining blocker.
Use only the configured builder slots. Each slot needs a distinct worker with a
current signed claim and attributable build, edit, test or diagnosis. Recheck
eligibility for each shortfall. Leave a gated or human-only slot incomplete.
Do not create work to fill a slot. Stop dispatch when the signed queue summary
confirms completion of the entire task queue. Reconcile any pending receipts
for that queue without launching new work.
"""


RECONCILE_ONLY = """
The signed dev queue summary reports zero remaining tickets.
Reconcile existing claims, role queues and pending receipts. Read the current
observation at {observation} and the check result at {result}.
For each role_queue_pending issue, use only its enrolled role identity to read
the current approvals and detached review queues. Record role, queue and counts
in the report. Include identifiers only when needed to identify a blocker.
Verify each retained ticket, claimant, generation and receipt before reporting
a result. Report any conflict between the queue summary and the host evidence.
Keep unresolved items pending for the next check. Do not claim, launch, retry
a dispatch, or create any work.
"""


def note(state, message):
    with (state / "runs.log").open("a") as stream:
        print(f"{datetime.now(timezone.utc):%a %b %d %H:%M:%S UTC %Y} {message}", file=stream)


def publish(state):
    try:
        result = subprocess.run(["/usr/bin/python3", str(PUBLISH)], timeout=300)
        if result.returncode == 0:
            return
    except (OSError, subprocess.SubprocessError):
        pass
    note(state, "ontology publication needs recovery")


def trace_summary(state, result, pool):
    run_id = result["recovery_run_id"]
    workers = []
    if "observation_error" not in result:
        workers = read_json(state / "observed-post.json", {"slots": []})["slots"]
    base_env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
    binaries = {(REPO, TIX): base_env}
    for row in workers:
        slot = row["slot"]
        try:
            identity = pool.guardian.selected(pool.root / slot, int(slot.rsplit("-", 1)[-1]))
            binary, env = pool.guardian.runtime(identity)
            binaries[(pool.root / slot / "work", Path(binary))] = env
        except OBSERVATION_ERRORS:
            continue
    summaries = []
    for cwd, binary in sorted(binaries):
        entry = {"checkout": cwd.parent.name if cwd.name == "work" else "coordinator"}
        for local in (False, True):
            key = "local" if local else "project"
            env = binaries[(cwd, binary)]
            args = [str(binary), "trace", "recovery-report"]
            if cwd == REPO:
                args.extend(("--run-id", run_id))
            else:
                # The already-running guardian may predate this hourly run ID.
                entry["window"] = "since_ms_overlapping_activity_possible"
                args.extend(("--since-ms", str(result["recovery_started_ms"])))
            if local:
                args.append("--local")
            else:
                args.extend(("--origin", DEV[0], "--project", DEV[1]))
            try:
                output = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, timeout=8, check=True).stdout
                report = json.loads(output)
                issues = report.get("issues")
                events = report.get("events")
                if not isinstance(issues, list) or not isinstance(events, list):
                    entry[key] = {"coverage": "unknown_schema"}
                else:
                    entry[key] = {
                        "coverage": report.get("coverage"),
                        "events": len(events),
                        "unresolved": sum(item["unresolved"] for item in issues),
                        "repeated_recovered": sum(item["repeated_recovered"] is True for item in issues),
                        "issues": [{name: item[name] for name in ("operation", "reason", "unresolved",
                                                                "repeated_recovered")} for item in issues],
                    }
            except OBSERVATION_ERRORS as error:
                entry[key] = {"coverage": type(error).__name__}
        summaries.append(entry)
    write_json(state / "recovery-trace.json", {"run_id": run_id, "checkouts": summaries})


def hold_operator_lock(lock_fd, args):
    """Keep the inherited lock until the operator exits, even if the caller exits."""
    with os.fdopen(lock_fd, "w"), subprocess.Popen(args, close_fds=True, start_new_session=True) as process:
        try:
            code = process.wait(timeout=45 * 60)
        except subprocess.TimeoutExpired:
            # Signal only the operator group. Native workers have their own guards.
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=5)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
            return 124
        return code if code >= 0 else 128 - code


class Coordinator:
    def __init__(self, state, pool):
        self.state = state
        self.pool = pool
        self.output = "missing"
        self.actions = ""

    def __call__(self, result):
        note(self.state, "started")
        if result["attempt"] > 1:
            note(self.state, f"recovery attempt={result['attempt']}")
        if result.get("dispatch_allowed", True):
            instructions = (self.state / "instructions.txt").read_text() + "\n" + OPERATOR
        else:
            state = self.state.resolve()
            instructions = RECONCILE_ONLY.format(
                observation=json.dumps(str(state / "observed.json")),
                result=json.dumps(str(state / "latest-check.json")),
            )
        with tempfile.TemporaryDirectory(prefix=".operator-", dir=self.state) as directory:
            output = Path(directory).resolve() / "message"
            args = [CODEX, "-a", "never", "exec", "-s", "workspace-write",
                    "-c", "sandbox_workspace_write.network_access=true", "-C", str(REPO),
                    "--add-dir", str(self.state.parent), "--output-last-message", str(output), "-"]
            env = {**os.environ, "TIXOLOGY_RECOVERY_RUN_ID": result["recovery_run_id"]}
            lock_fd = result["lock_fd"]
            holder = [sys.executable, "-B", str(Path(__file__).resolve()), "--hold-operator-lock", str(lock_fd)]
            with (self.state / "latest.stderr").open("w") as errors, subprocess.Popen(
                [*holder, *args], env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=errors,
                text=True, start_new_session=True, pass_fds=(lock_fd,),
            ) as process:
                process.communicate(instructions)
                code = process.returncode
            try:
                if code == 0:
                    self.actions = output.read_text(encoding="utf-8")
                    self.output = "present" if self.actions else "empty"
                else:
                    self.output = "present" if output.stat().st_size else "empty"
            except FileNotFoundError:
                self.output = "missing"
            except (OSError, UnicodeError):
                self.output = "unreadable"
            return code

    def finish(self, result):
        try:
            trace_summary(self.state, result, self.pool)
        except OBSERVATION_ERRORS as error:
            write_json(self.state / "recovery-trace.json", {
                "run_id": result["recovery_run_id"], "coverage": type(error).__name__, "checkouts": [],
            })
        finished = datetime.now(timezone.utc)
        name = f"{finished:%Y%m%dT%H%M%SZ}-{result['recovery_run_id']}.md"
        exit_code = result.get("operator_exit")
        with tempfile.TemporaryDirectory(prefix=".report-", dir=self.state) as directory:
            staging = Path(directory)
            report_path = staging / name
            with report_path.open("w") as report:
                print(f"# Hourly check {finished.isoformat()}\n", file=report)
                print(f"Hourly verification **{result['state']}**.", file=report)
                if exit_code is None:
                    print(f"Operator error {result['operator_error']}.", file=report)
                else:
                    print(f"Operator exit status {exit_code}.", file=report)
                print(f"Operator output {self.output}.", file=report)
                print(f"Evidence sampled at {utc(result['sampled_at'])}.", file=report)
                if "observation_error" in result:
                    print(f"Post-recovery observation failed ({result['observation_error']}). "
                          "Counts use the last available sample.", file=report)
                print(f"Verified productive workers {result['productivity']} of "
                      f"{len(result['configured_slots'])}.", file=report)
                print(f"Builder shortfall {result['shortfall']}. "
                      f"Visible ready tickets {result['eligible_count']}.", file=report)
                for item in result["issues"]:
                    print(f"- {item['slot']} {item['reason']}", file=report)
                if result.get("role_queues"):
                    print("\n### Role queue evidence\n", file=report)
                    for page in result["role_queues"]:
                        continuation = "continuation available" if page["has_more"] else "no continuation"
                        print(f"- {page['role']} {page['queue']}: {page['visible_count']} visible, "
                              f"{continuation}.", file=report)
                if result["state"] == "unresolved":
                    print(f"Next recovery attempt at or after {utc(result['retry_after'])}.", file=report)
                if result["evidence"]:
                    print("\n### Productive slot evidence\n", file=report)
                    for worker in result["evidence"]:
                        ticket, claimant, generation = (
                            json.dumps(worker[field]) for field in ("ticket", "claimant", "generation")
                        )
                        host = worker["host"]
                        print(f"- {worker['slot']} ticket {ticket}, claimant {claimant}, "
                              f"generation {generation}", file=report)
                        print(f"  Host PID {host['pid']}, born at {utc(host['birth'])}.", file=report)
                        print(f"  Operation {worker['operation']} at {utc(worker['command_at'])}.", file=report)
                if exit_code == 0 and self.actions:
                    print("\n### Operator-reported actions\n", file=report)
                    for line in self.actions.splitlines():
                        print(f"    {line}", file=report)
            os.replace(report_path, self.state / name)
            link = staging / "latest.md"
            link.symlink_to(name)
            os.replace(link, self.state / "latest.md")
        note(self.state, f"finished exit={exit_code if exit_code is not None else 'operator_error'} "
                         f"verification={result['state']}")


def observe_only(state, observe):
    with supervisor_lock(state) as lock:
        if lock is None:
            return False
        write_json(state / "observed.json", observe())
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--state", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        pool = Pool(args.state, NATIVE, CODEX)
        if not args.check:
            observe_only(args.state, pool.observe)
            return 0
        coordinator = Coordinator(args.state, pool)
        remaining = iter(range(4))

        def wait():
            if next(remaining, None) is None:
                return False
            time.sleep(15)
            return True

        result = cycle(args.state, pool.observe, coordinator, wait=wait,
                       publisher=lambda: publish(args.state), finish=coordinator.finish)
        if result.get("operator_exit") not in (None, 0):
            status = result["operator_exit"]
            return status if status > 0 else 128 - status
        return 0 if result["state"] in HEALTHY else 1
    except OBSERVATION_ERRORS as error:
        note(args.state, f"observation failed {type(error).__name__}")
        return 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--hold-operator-lock"]:
        raise SystemExit(hold_operator_lock(int(sys.argv[2]), sys.argv[3:]))
    raise SystemExit(main())
