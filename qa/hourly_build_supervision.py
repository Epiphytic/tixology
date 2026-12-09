"""Deterministic and disposable-process checks for hourly build supervision."""

from copy import deepcopy
from pathlib import Path
import subprocess
from hashlib import sha256
import json
import os
import shlex
import signal
import sys
import time
import tempfile
import unittest
from unittest.mock import patch

from hourly_build_fixture import sign, signed_read

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy/hourly-build-check"))

import native_pool as native
import supervision as hourly
import observe as deployment

NOW = 20_000
SCOPE = ("https://fixture.invalid", "fixture")
GEN = "a" * 64
OWNER = "b" * 64
CLAIM = "c" * 64
BINDING = dict(origin=SCOPE[0], project=SCOPE[1], ticket="build", generation=GEN,
               signer=OWNER, claim=CLAIM)
HOST = dict(pid=111, birth=NOW - 60, parent=110, uid=502, executable="/bin/codex")
BROKER = dict(pid=109, birth=NOW - 120, parent=1, uid=502, executable="/bin/tix")
PARENT = dict(pid=110, birth=NOW - 100, parent=109, uid=502, executable="/usr/bin/python3")
def complete_queue(now, total=1):
    return dict(state="complete", source="signed_queue_summary", scope="/task/",
                origin=native.DEV[0], project=native.DEV[1], observed_at=now,
                total=total, completed=total, remaining=0)


def current(now=NOW, **changes):
    row = dict(slot="slot-1", binding=BINDING, scope_verified=True, owner=OWNER,
               signed=dict(id="build", status="claimed", claimant=OWNER,
                           generation=GEN, expires_at=now + 800),
               host_state="live", host=HOST, command_at=now - 10, operation="test", ready=[])
    return {**row, **changes}


def snapshot(*rows, now=NOW, **extra):
    return dict(sampled_at=now, slots=list(rows), settled=[]) | {
        "configured_slots": list(dict.fromkeys(row["slot"] for row in rows)), **extra,
    }


class EvidenceTests(unittest.TestCase):
    def test_fresh_exact_claim_and_command_required(self):
        self.assertEqual(hourly.assess(snapshot(current()))["productivity"], 1)
        for changes, reason in [
            (dict(signed=None), "claim_unverified"),
            (dict(scope_verified=False), "scope_unverified"),
            (dict(owner="other"), "claim_mismatch"),
            (dict(signed={**current()["signed"], "claimant": "other"}), "claim_mismatch"),
            (dict(signed={**current()["signed"], "generation": "other"}), "claim_mismatch"),
            (dict(signed={**current()["signed"], "expires_at": NOW + 10}), "lease_not_fresh"),
            (dict(host_state="dead"), "claimed_without_host"),
            (dict(host_state="unknown"), "host_unverified"),
            (dict(command_at=None, renewal_at=NOW, log_mtime=NOW), "no_recent_command"),
            (dict(command_at=NOW - 1500), "no_recent_command"),
            (dict(command_at=NOW + 1), "no_recent_command"),
        ]:
            with self.subTest(reason=reason):
                result = hourly.assess(snapshot(current(**changes)))
                self.assertEqual(result["productivity"], 0)
                self.assertEqual(result["issues"][0]["reason"], reason)

    def test_duplicate_and_unbound_activity(self):
        result = hourly.assess(snapshot(current(), current(slot="slot-2")))
        self.assertEqual(result["productivity"], 0)
        self.assertEqual({row["reason"] for row in result["issues"]}, {"duplicate_claim"})
        result = hourly.assess(snapshot(current(binding=None, host_state="unbound", ready=[])))
        self.assertEqual(result["issues"][0]["reason"], "unbound_host_activity")

    def test_queue_coverage_and_explicit_human_block(self):
        empty = current(binding=None, host=None, host_state="idle", command_at=None)
        self.assertEqual(hourly.assess(snapshot(empty))["state"], "unresolved")
        self.assertEqual(hourly.assess(snapshot({**empty, "ready": ["next"]}))["state"], "unresolved")
        self.assertEqual(hourly.assess(snapshot({**empty, "ready": None}))["state"], "unresolved")
        self.assertEqual(hourly.assess(snapshot(empty, role_issues=["review_unknown"]))["state"], "unresolved")
        held = {**empty, "human_block": True}
        self.assertEqual(hourly.assess(snapshot(held))["issues"][0]["reason"], "human_blocked")
        self.assertEqual(hourly.assess(snapshot({**held, "ready": ["next"]}))["state"], "unresolved")

    def test_exact_process_requires_birth_lineage_receipt_and_binding(self):
        processes = {p["pid"]: p for p in (BROKER, PARENT, HOST)}
        receipt = dict(pid=111, supervisor_pid=110, state="running", binding=BINDING,
                       last_renewed_at=NOW - 5)
        run = dict(binding="/private/slot/loop/claim-one/binding.json", context=True)
        check = lambda infos, actual=run, previous=None, evidence=receipt: native.verify_host(
            infos, 109, evidence, BINDING, run["binding"], lambda _pid: actual,
            "/bin/codex", 502, previous, NOW)
        self.assertEqual(check(processes)[0], "live")
        self.assertEqual(check(processes, previous={**HOST, "birth": NOW - 61})[0], "unknown")
        self.assertEqual(check({**processes, 111: {**HOST, "parent": 109}})[0], "unknown")
        self.assertEqual(check(processes, actual={**run, "binding": "/another/binding.json"})[0], "unbound")
        self.assertEqual(check(processes, evidence={**receipt, "binding": {**BINDING, "claim": "old"}})[0], "unknown")
        self.assertEqual(check(processes, evidence={**receipt, "written_at": HOST["birth"] - 0.1})[0], "unknown")
        self.assertEqual(check({109: BROKER, 110: PARENT})[0], "dead")

    def test_only_exact_timestamped_work_counts(self):
        run, checkout = "1" * 32, "2" * 32
        events = [
            dict(binding=dict(project="fixture", task="build", generation=GEN, reporter=OWNER, run_id=run,
                              worktree_id=checkout, host="codex"),
                 type="file_batch", version=1, future_clock=False, observed_at=NOW - 1, received_at=NOW,
                 payload={"changes": [{"operation": "modify", "path": "src/main.rs"}]}),
        ]
        self.assertEqual(native.signed_command_activity(events, BINDING, run, checkout, NOW - 60, NOW),
                         {"command_at": NOW - 1, "operation": "edit"})
        for change in [dict(type="run_start"), dict(type="git_command"),
                       dict(payload={"operation": "status"}),
                       dict(binding={**events[0]["binding"], "generation": "old"})]:
            self.assertIsNone(native.signed_command_activity(
                [{**events[0], **change}], BINDING, run, checkout, NOW - 60, NOW))
        for cmd, expected in [("tix heartbeat build", False), ("sleep 30; tix status build", False),
                              ("/bin/bash -lc 'cargo test --locked'", True), ("git status --short", False),
                              ("python3 /tmp/build-test.py", False),
                              ("python3 -c 'import os; os.utime(\"log\")'", False),
                              ("sed -n 1,10p lease.json", False), ("rg heartbeat worker.err", False)]:
            self.assertEqual(bool(native.work_command(cmd)), expected)

    def test_process_list_finds_exact_child(self):
        process = subprocess.Popen(["/bin/sleep", "60"])
        try:
            self.assertIn(process.pid, list(native.process_ids("sleep")))
        finally:
            process.terminate()
            process.wait(timeout=5)

    def test_process_probe_failure_cannot_be_reported_idle(self):
        with tempfile.TemporaryDirectory() as directory:
            reader = object.__new__(native.Pool)
            reader.state = Path(directory)
            reader.config = {}
            with patch.object(native, "process_ids", return_value=[111]), \
                 patch.object(native, "process_info", side_effect=PermissionError("fixture")), \
                 patch.object(native.os, "getpgid", side_effect=PermissionError("fixture")):
                observed = reader.observe()
            self.assertEqual(observed["role_issues"], ["pool_process_scan"])
            self.assertEqual(hourly.assess(observed)["state"], "unresolved")

    def test_exact_environment_and_transcript(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binding = str(root / "binding.json")
            context = str(root / "context.json")
            process = subprocess.Popen([sys.executable, "-u", "-c", "import time; print(1); time.sleep(60)"],
                                       stdout=subprocess.PIPE, text=True, env={
                **os.environ, "TIXOLOGY_TURN_BINDING": binding, "TIXOLOGY_CLAIM_CONTEXT": context,
                "TIXOLOGY_LEASE_TOKEN": "private-fixture",
            })
            try:
                self.assertEqual(process.stdout.readline().strip(), "1")
                self.assertEqual(native.command_environment(process.pid)["binding"], binding)
                self.assertTrue(native.command_environment(process.pid)["context"])
                self.assertNotIn("private-fixture", str(native.command_environment(process.pid)))
            finally:
                process.terminate()
                process.wait(timeout=5)
                process.stdout.close()
            trace = root / "trace.jsonl"
            def event(command, status, seconds, exit_code=0):
                item = dict(type="CommandExecution", command=["/bin/bash", "-lc", command],
                            source="unified_exec_startup", status=status, exit_code=exit_code,
                            cwd=str(root), aggregated_output="running 1 test")
                return dict(type="event_msg", timestamp=hourly.utc(NOW + seconds),
                            payload=dict(type="item_completed", item=item,
                                         started_at_ms=(NOW + seconds) * 1000 - 50,
                                         completed_at_ms=(NOW + seconds) * 1000))
            rows = [event("cargo test", "completed", 2),
                    event("tix heartbeat build", "completed", 3),
                    event("cargo test", "declined", 4, None),
                    event("cargo test", "failed", 5, 127)]
            trace.write_text("".join(json.dumps(row) + "\n" for row in rows))
            self.assertEqual(native.transcript_activity(trace, root.resolve(), NOW, NOW + 5),
                             {"command_at": NOW + 2, "operation": "test", "test_started_at": NOW + 1.95,
                              "test_sha256": sha256(b"cargo test").hexdigest()})

    def test_match_rollout_through_exact_stdout_and_thread_birth(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events = root / "events.jsonl"
            thread = "019301ed-cb21-71aa-9139-ba0339e4d852"
            rollout = root / f"sessions/2026/12/09/rollout-fixture-{thread}.jsonl"
            rollout.parent.mkdir(parents=True)
            events.write_text(json.dumps({"type": "thread.started", "thread_id": thread}) + "\n")
            with events.open("a") as output:
                process = subprocess.Popen(["/bin/sleep", "60"], stdout=output)
            try:
                host = native.process_info(process.pid)
                now = host["birth"] + 10
                def metadata(birth):
                    record = dict(type="session_meta", payload=dict(id=thread, cwd=str(root),
                                                                  timestamp=hourly.utc(birth)))
                    rollout.write_text(json.dumps(record) + "\n")
                metadata(host["birth"] + 1)
                self.assertEqual(native.slot_transcript(host, str(root), events, root, now), rollout)
                metadata(host["birth"] - 1)
                self.assertIsNone(native.slot_transcript(host, str(root), events, root, now))
                self.assertIsNone(native.slot_transcript(host, str(root), rollout, root, now))
            finally:
                process.terminate()
                process.wait(timeout=5)

    def test_eligible_queue_is_paginated_and_scoped(self):
        calls = []
        def read(*args):
            calls.append(args)
            n = 100 if len(calls) == 1 else 1
            return [dict(id=f"task-{len(calls)}-{i}", path=f"/task/p{len(calls)}/t{i}/", status="ready")
                    for i in range(n)]
        self.assertEqual(len(native.eligible_queue(read)), 101)
        self.assertEqual(calls[-1], ("ready", "--after", "/task/p1/t99/"))



class OperatorTests(unittest.TestCase):
    def test_entrypoint_publishes_finished_evidence_after_operator_failure(self):
        for output, expected_output in (("missing", "missing"), ("empty", "empty"), ("text", "present")):
            for productive in (False, True):
                with self.subTest(output=output, productive=productive), tempfile.TemporaryDirectory() as directory:
                    state = Path(directory)
                    previous = state / "previous.md"
                    previous.write_text("previous success\n")
                    latest = state / "latest.md"
                    latest.symlink_to(previous.name)
                    (state / "instructions.txt").write_text("fixture\n")
                    now = int(time.time())
                    first = snapshot(current(now=now), now=now)
                    dead = current(now=now, slot="slot-2", binding=None, host_state="missing", command_at=None)
                    after = snapshot(current(now=now), dead, now=now) if productive else snapshot(dead, now=now)
                    observations = iter([first, after, after, after, after, after])
                    observed_pool = type("Pool", (), {"observe": lambda _: next(observations)})()
                    operator = state / "operator"
                    operator.write_text(
                        "#!/bin/sh\ncat >/dev/null\n"
                        'while [ "$1" != --output-last-message ]; do shift; done\n'
                        f'test "$(readlink {shlex.quote(str(latest))})" = previous.md || exit 9\n'
                        + {"missing": "", "empty": 'touch "$2"\n',
                           "text": 'echo PRIVATE_FIXTURE_OUTPUT > "$2"\n'}[output]
                        + "exit 7\n"
                    )
                    operator.chmod(0o700)
                    args = ["observe.py", "--check", "--state", str(state)]
                    with patch.object(deployment, "Pool", return_value=observed_pool), \
                         patch.object(deployment, "CODEX", str(operator)), \
                         patch.object(deployment, "publish"), patch.object(deployment, "trace_summary"), \
                         patch.object(deployment.time, "sleep"), patch.object(sys, "argv", args):
                        self.assertEqual(deployment.main(), 7)
                    self.assertEqual(previous.read_text(), "previous success\n")
                    self.assertNotEqual(latest.readlink(), Path(previous.name))
                    result = hourly.read_json(state / "latest-check.json")
                    self.assertEqual(result["state"], "unresolved")
                    self.assertEqual(result["operator_exit"], 7)
                    self.assertGreaterEqual(result["retry_after"], now + hourly.BACKOFF[0])
                    report = latest.read_text()
                    self.assertIn("Hourly verification **unresolved**", report)
                    self.assertIn("Operator exit status 7.", report)
                    self.assertIn(f"Operator output {expected_output}.", report)
                    self.assertIn(f"Verified productive workers {int(productive)} of {len(after['slots'])}.", report)
                    self.assertIn("Next recovery attempt", report)
                    self.assertNotIn("PRIVATE_FIXTURE_OUTPUT", report)
                    if productive:
                        self.assertIn(f'- slot-1 ticket "build", claimant "{OWNER}", generation "{GEN}"', report)
                        self.assertIn(f'  Host PID 111, born at {hourly.utc(HOST["birth"])}.', report)
                        self.assertIn(f"  Operation test at {hourly.utc(now - 10)}.", report)
                    else:
                        self.assertNotIn("### Productive slot evidence", report)

    def test_entrypoint_attributes_successful_actions_and_uses_final_slot_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "instructions.txt").write_text("fixture\n")
            now = int(time.time())
            before = snapshot(current(now=now), now=now)
            next_claim = {**BINDING, "ticket": "recovered", "generation": "d" * 64}
            next_signed = dict(id=next_claim["ticket"], claimant=OWNER, generation=next_claim["generation"],
                               status="claimed", expires_at=now + 800)
            after = snapshot(current(now=now, binding=next_claim, signed=next_signed, operation="build",
                                     host=dict(pid=112, birth=now - 5), command_at=now - 1), now=now)
            observations = iter([before, after])
            observed_pool = type("Pool", (), {"observe": lambda _: next(observations)})()
            operator = state / "operator"
            operator.write_text(
                "#!/bin/sh\ncat >/dev/null\n"
                'while [ "$1" != --output-last-message ]; do shift; done\n'
                'printf "%s\\n" "Restarted the scoped worker." "# Unverified operator heading" > "$2"\n'
                'echo PRIVATE_FIXTURE_STDERR >&2\n'
            )
            operator.chmod(0o700)
            args = ["observe.py", "--check", "--state", str(state)]
            with patch.object(deployment, "Pool", return_value=observed_pool), \
                 patch.object(deployment, "CODEX", str(operator)), \
                 patch.object(deployment, "publish"), patch.object(deployment, "trace_summary"), \
                 patch.object(sys, "argv", args):
                self.assertEqual(deployment.main(), 0)
            report = (state / "latest.md").read_text()
            self.assertIn("Hourly verification **productive**", report)
            self.assertIn('ticket "recovered"', report)
            self.assertIn(f'generation "{next_claim["generation"]}"', report)
            self.assertIn(f"Host PID 112, born at {hourly.utc(now - 5)}.", report)
            self.assertIn(f"Operation build at {hourly.utc(now - 1)}.", report)
            self.assertNotIn('ticket "build"', report)
            self.assertIn("### Operator-reported actions\n\n"
                          "    Restarted the scoped worker.\n    # Unverified operator heading\n", report)
            self.assertNotIn("PRIVATE_FIXTURE_STDERR", report)

    def test_failed_post_observation_finishes_unresolved_with_last_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            active = snapshot(current())
            calls = iter([active, OSError("private fixture data")])

            def observe():
                sample = next(calls)
                if isinstance(sample, OSError):
                    raise sample
                return sample

            coordinator = deployment.Coordinator(state, None)
            with patch.object(deployment, "trace_summary", side_effect=OSError("private trace data")):
                result = hourly.cycle(state, observe, lambda _: 7, lambda: NOW, finish=coordinator.finish)
            self.assertEqual(result["state"], "unresolved")
            self.assertEqual(result["operator_exit"], 7)
            self.assertEqual(result["retry_after"], NOW + hourly.BACKOFF[0])
            self.assertEqual(result["productivity"], 1)
            self.assertEqual(hourly.read_json(state / "latest-check.json"), result)
            report = (state / "latest.md").read_text()
            self.assertIn("Post-recovery observation failed (OSError)", report)
            self.assertIn("Verified productive workers 1 of 1.", report)
            self.assertIn(f'- slot-1 ticket "build", claimant "{OWNER}", generation "{GEN}"', report)
            self.assertNotIn("private", report)
            trace = hourly.read_json(state / "recovery-trace.json")
            self.assertEqual(trace["run_id"], result["recovery_run_id"])
            self.assertEqual(trace["coverage"], "OSError")

    def test_no_op_and_claim_renewal_persist_through_empty_queue_and_backoff(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            dead = current(host_state="dead", command_at=None, ready=["next"])
            renewed = {**dead, "signed": {**dead["signed"], "expires_at": NOW + 850}, "ready": []}
            calls = []
            result = hourly.cycle(state, lambda: snapshot(renewed if calls else dead),
                                  lambda _: calls.append("operator") or 0, lambda: NOW, wait=lambda: False)
            self.assertEqual(result["state"], "unresolved")
            self.assertEqual(result["operator_exit"], 0)
            self.assertTrue((state / "observed.json").is_file())
            self.assertTrue((state / "observed-post.json").is_file())
            lost = current(binding=None, host_state="idle", host=None, command_at=None)
            result = hourly.cycle(state, lambda: snapshot(lost, now=NOW + 1),
                                  lambda _: calls.append("duplicate") or 0, lambda: NOW + 1, wait=lambda: False)
            self.assertEqual(result["state"], "unresolved")
            self.assertEqual(calls, ["operator"])

    def test_dead_process_gets_productive_successor_after_operator(self):
        dead = subprocess.Popen(["/bin/sleep", "60"])
        dead.terminate()
        dead.wait(timeout=5)
        successor = None
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            binding_file = state / "binding.json"
            trace = state / "rollout-fixture.jsonl"
            task = {**BINDING, "ticket": "next", "generation": "d" * 64}
            now = int(time.time())
            command_at = now + 2
            signed = dict(id="next", path="/task/fixture/next/", status="claimed", claimant=OWNER,
                          generation=task["generation"], expires_at=now + 900)

            def observe():
                if successor is None:
                    self.assertIsNone(native.process_info(dead.pid))
                    return snapshot(current(now=now, host_state="dead", command_at=None, ready=["next"]), now=now)
                proc = native.process_info(successor.pid)
                provider = native.process_info(os.getpid())
                # Use the real process birth and environment. The fixture test
                # process stands in for the Tixology session broker.
                processes = {proc["pid"]: proc, provider["pid"]: {**provider, "executable": "/fixture/tix"}}
                receipt = dict(pid=proc["pid"], supervisor_pid=provider["pid"], state="running",
                               binding=task, last_renewed_at=now + 1)
                status, host, _ = native.verify_host(
                    processes, provider["pid"], receipt, task, str(binding_file),
                    native.command_environment, proc["executable"], os.getuid(), None, command_at)
                self.assertEqual(status, "live")
                read = lambda *args: signed if args == ("status", "next") else self.fail(args)
                signed_status = native.Pool.signed_status(None, read, "next")
                row = current(now=command_at, binding=task, signed=signed_status, host=host,
                              **native.transcript_activity(trace, state.resolve(), host["birth"], command_at))
                return {
                    **snapshot(row, now=command_at),
                    "settled": [{**BINDING, "kind": "completed"}],
                }

            def operator(_):
                nonlocal successor
                # The fixture launches a replacement only after exact terminal
                # readback for the previous generation and a scoped ready result.
                binding_file.write_text(json.dumps(task))
                successor = subprocess.Popen(
                    [sys.executable, "-u", "-c", "import time; print(6 * 7); time.sleep(60)"],
                    stdout=subprocess.PIPE, text=True, env={
                        **os.environ, "TIXOLOGY_TURN_BINDING": str(binding_file),
                        "TIXOLOGY_CLAIM_CONTEXT": str(state / "context.json"),
                    },
                )
                self.assertEqual(successor.stdout.readline().strip(), "42")
                trace.write_text(json.dumps(dict(
                    type="event_msg", timestamp=hourly.utc(command_at),
                    payload=dict(type="item_completed", item=dict(
                        type="CommandExecution", status="completed", exit_code=0,
                        command=["python3", "-m", "unittest"], cwd=str(state),
                        aggregated_output="Ran 1 test\n\nOK",
                    ), started_at_ms=(command_at - 1) * 1000, completed_at_ms=command_at * 1000),
                )) + "\n")
                return 0

            try:
                result = hourly.cycle(state, observe, operator, lambda: now, wait=lambda: False)
                self.assertEqual(result["state"], "productive")
                self.assertEqual(result["productivity"], 1)
                before = hourly.read_json(state / "observed.json")
                after = hourly.read_json(state / "observed-post.json")
                self.assertEqual(before["slots"][0]["host_state"], "dead")
                self.assertEqual(after["slots"][0]["binding"]["ticket"], "next")
                self.assertEqual(after["slots"][0]["host"]["pid"], successor.pid)
            finally:
                if successor is not None:
                    successor.terminate()
                    successor.wait(timeout=5)
                    successor.stdout.close()

    def test_normal_coordinator_entry_point_with_scoped_fixture(self):
        for noop, readiness_state in ((True, None), (False, None), (False, "waiting"), (False, "assigned")):
            with self.subTest(noop=noop, readiness=readiness_state), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                state = root / "state"
                state.mkdir()
                (state / "instructions.txt").write_text(f"Read {state} for fixture evidence.")
                slot = root / "native-pool/slot-1"
                (slot / "work").mkdir(parents=True)
                dead = subprocess.Popen(["/bin/sleep", "60"])
                dead.terminate()
                dead.wait(timeout=5)
                (slot / "supervisor.pid").write_text(str(dead.pid))
                old_binding = slot / "loop/claim-build/binding.json"
                old_binding.parent.mkdir(parents=True)
                old = {**BINDING, "origin": native.DEV[0], "project": native.DEV[1]}
                new = {**old, "ticket": "next", "generation": "d" * 64, "claim": "e" * 64}
                old_binding.write_text(json.dumps(old))
                old_binding.with_suffix(".json.exit.json").write_text(json.dumps(
                    dict(state="review_required", pid=dead.pid, supervisor_pid=dead.pid, binding=old),
                ))
                statuses = {
                    binding["ticket"]: dict(id=binding["ticket"], path="/task/fixture/" + binding["ticket"] + "/",
                                            claimant=OWNER, status="claimed" if binding == old else "open",
                                            generation=binding["generation"], expires_at=int(time.time()) + 900)
                    for binding in (old, new)
                }
                authority = "a" * 64
                readiness_id = "review-ready:" + "b" * 64
                stamp = int(time.time()) - 3
                readiness = dict(task_id="next", owner=OWNER, claim_id=new["claim"],
                                 turn_id=readiness_id, sequence=1, recorded_at=stamp - 1,
                                 review_ready={"generation": new["generation"]})
                test_command = shlex.join([sys.executable, "-B", "-m", "unittest", "test_checkout"])
                digest = sha256(test_command.encode()).hexdigest()
                assignment = dict(task_id="next", owner=authority, kind="comment", sequence=2, recorded_at=stamp,
                                  comment=f"HOURLY MILESTONE {readiness_id} artifact-test {digest}")
                updates = [readiness] if readiness_state else []
                if readiness_state == "assigned":
                    updates.append(assignment)
                signed_path = root / "signed.json"
                sign(signed_path, dict(status=statuses, successor=new,
                                       ready=[dict(id="next", path="/task/fixture/next/", status="ready")]))
                fixture = Path(__file__).with_name("hourly_build_fixture.py").resolve()
                codex = root / "codex-fixture"
                codex.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, "-B", str(fixture)]) + ' "$@"\n')
                codex.chmod(0o700)
                actual_info = native.process_info

                class Guardian:
                    def selected(self, selected_slot, number):
                        if selected_slot != slot or number != 1:
                            raise ValueError("fixture scope differs")
                        return {"public_key": OWNER}

                    def scoped_selector(self, _identity):
                        return ["--profile", "fixture"]

                    def armed(self, _path, _binding):
                        return None

                    def signed_release(self, _binding, _read):
                        return None

                    def signed_command(self, identity, *args):
                        if identity["public_key"] != OWNER:
                            raise ValueError("fixture signer differs")
                        data = signed_read(signed_path)
                        if args[:1] == ("status",):
                            return data["status"][args[1]]
                        if args == ("ready",):
                            return data["ready"]
                        if args == ("comments", "next", "--after", "0"):
                            return {"updates": updates, "next_cursor": None}
                        if args == ("request", "GET", f"/tasks/next/review-readiness/{readiness_id}"):
                            return {**readiness, "current": True, "generation": new["generation"],
                                    "disposition": None}
                        if args == ("request", "GET", "/tasks/build/revision/effective"):
                            return {"task": {"id": "build"}, "completion": data["completion"]}
                        raise ValueError("unexpected fixture signed read")

                pool = object.__new__(native.Pool)
                pool.state, pool.root, pool.guardian = state, slot.parent, Guardian()
                pool.config = {"milestone_assignment_author": authority}
                pool.executable = actual_info(os.getpid())["executable"]
                pool.check_signer = lambda identity: self.assertEqual(identity["public_key"], OWNER)
                process_file = root / "broker.json"
                receipt_path = slot / "loop/claim-next/binding.json.exit.json"

                def info(pid):
                    current_process = actual_info(pid)
                    if current_process and pid == hourly.read_json(process_file):
                        return {**current_process, "executable": "/fixture/tix"}
                    return current_process

                def observation():
                    receipt = hourly.read_json(receipt_path, {})
                    pid = receipt.get("pid")
                    pool_hosts = {}
                    if pid:
                        pool_hosts[str(receipt_path.with_name("binding.json"))] = [info(pid)]
                    previous = hourly.read_json(state / "observed-post.json", {"slots": [{}]})["slots"][0]
                    pending = hourly.read_json(state / "latest-check.json", {}).get("issues", [])
                    row, settled = pool.observe_slot(1, pool_hosts, previous,
                                                   [item["binding"] for item in pending if "binding" in item])
                    return {**snapshot(row, now=time.time()), "settled": settled}

                with patch.object(native, "process_info", info), patch.object(deployment, "CODEX", str(codex)), \
                     patch.dict(os.environ, HOURLY_FIXTURE_ROOT=str(root), HOURLY_FIXTURE_NOOP=str(int(noop))), \
                     patch.object(deployment, "trace_summary"):
                    coordinator = deployment.Coordinator(state, pool)
                    try:
                        result = hourly.cycle(state, observation, coordinator, finish=coordinator.finish)
                        self.assertEqual(hourly.read_json(state / "observed.json")["slots"][0]["host_state"], "dead")
                        expected = "unresolved" if noop or readiness_state == "waiting" else "productive"
                        self.assertEqual(result["state"], expected)
                        self.assertEqual(result["operator_exit"], 0)
                        self.assertEqual((root / "operator-calls").read_text().splitlines(), ["coordinator"])
                        report = (state / "latest.md").read_text()
                        self.assertIn(f"Hourly verification **{expected}**", report)
                        self.assertIn("Operator exit status 0.", report)
                        self.assertIn(f"Verified productive workers {result['productivity']} of 1.", report)
                        if noop:
                            self.assertFalse(process_file.exists())
                            self.assertEqual(hourly.read_json(state / "observed-post.json")["slots"][0]["host_state"], "dead")
                        else:
                            self.assertEqual(hourly.read_json(root / "work-result.json"), {"value": 42})
                            self.assertEqual(hourly.read_json(state / "observed-post.json")["slots"][0]["host_state"], "live")
                    finally:
                        pid = hourly.read_json(process_file)
                        if pid:
                            try:
                                os.killpg(pid, signal.SIGTERM)
                            except ProcessLookupError:
                                pass

    def test_post_observation_cannot_forget_newly_detected_dead_claim(self):
        idle = current(binding=None, host=None, host_state="idle", command_at=None)
        dead = current(host_state="dead", command_at=None)
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            views = iter([snapshot(idle), snapshot(dead, now=NOW + 1), snapshot(idle, now=NOW + 2)])
            def wait():
                latest = hourly.read_json(state / "latest-check.json")
                self.assertIn("claimed_without_host", {issue["reason"] for issue in latest["issues"]})
                return latest["sampled_at"] == NOW + 1
            result = hourly.cycle(state, lambda: next(views), lambda _: 0, lambda: NOW, wait=wait)
            self.assertEqual(result["state"], "unresolved")

    def test_exact_receipt_settles_issue_but_other_generation_does_not(self):
        dead = current(host_state="dead", command_at=None)
        idle = current(binding=None, host=None, host_state="idle", command_at=None)
        for match in (False, True):
            with self.subTest(match=match), tempfile.TemporaryDirectory() as directory:
                observed = iter([snapshot(dead), {
                    **snapshot(idle, now=NOW + 2, queue=complete_queue(NOW + 2)), "settled": [
                        {**BINDING, "generation": GEN if match else "old", "kind": "completed"}],
                }])
                times = iter((NOW, NOW + 2))
                final = hourly.cycle(Path(directory), lambda: next(observed), lambda _: 0,
                                     lambda: next(times), wait=lambda: False)
                self.assertEqual(final["state"], "queue_complete" if match else "unresolved")

    def test_completed_ticket_reads_exact_release_and_rejects_unrelated_receipts(self):
        old = {**BINDING, "origin": native.DEV[0], "project": native.DEV[1]}
        signed = {"id": "build", "path": "/task/build/", "status": "completed"}
        route = "/tasks/build/detached-review/receipts/" + "f" * 64
        receipt = {"task_id": "build", "claim_id": CLAIM, "generation": GEN, "owner": OWNER,
                   "operation_id": "f" * 64, "revision": 1, "released": True, "state": "awaiting_review"}
        pool = object.__new__(native.Pool)
        pool.guardian = type("Guardian", (), {"signed_release": lambda _, binding, read: read(route)})()
        for changes, expected in (({}, "released"), ({"owner": "d" * 64}, None),
                                  ({"task_id": "some-other-ticket"}, None), ({"claim_id": "e" * 64}, None)):
            with self.subTest(changes=changes):
                def read(*args):
                    if args == ("request", "GET", "/tasks/build/revision/effective"):
                        return {"task": {"id": "build"}, "completion": None}
                    self.assertEqual(args, ("request", "GET", route))
                    return receipt | changes
                evidence = pool.signed_settlement(read, signed, old)
                self.assertEqual(evidence and evidence["kind"], expected)

    def test_retained_handoff_operation_finds_release_after_locator_rollover(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = root / "slot-1"
            old = {**BINDING, "origin": native.DEV[0], "project": native.DEV[1]}
            new = dict(old, signer="d" * 64, generation="e" * 64, claim="1" * 64)
            old_path, new_path = (slot / "loop" / name / "binding.json" for name in ("claim-old", "claim-new"))
            for index, (path, binding) in enumerate(((old_path, old), (new_path, new))):
                path.parent.mkdir(parents=True)
                hourly.write_json(path, binding)
                os.utime(path, (NOW + index, NOW + index))
            (slot / "supervisor.pid").write_text("109")
            route = "/tasks/build/detached-review"
            operation = "f" * 64
            release = {"task_id": "build", "claim_id": CLAIM, "generation": GEN, "owner": OWNER,
                       "operation_id": operation, "revision": 1, "released": True, "state": "awaiting_review"}

            class Guardian:
                def selected(self, *_):
                    return {"public_key": new["signer"]}

                def signed_command(self, _identity, *args):
                    if args == ("ready",):
                        return []
                    if args == ("status", "build"):
                        return {"id": "build", "path": "/task/build/", "status": "completed"}
                    if args == ("request", "GET", "/tasks/build/revision/effective"):
                        return {"task": {"id": "build"}, "completion": None}
                    if args == ("request", "GET", route):
                        return {"owner": new["signer"], "generation": new["generation"], "claim_id": new["claim"]}
                    if args == ("request", "GET", f"{route}/receipts/{operation}"):
                        return release
                    raise ValueError("unexpected signed read")

                def armed(self, path, binding):
                    if path == old_path and binding == old:
                        return {"operation_id": operation, "revision": 1}
                    return None

                def signed_release(self, exact, read):
                    if "operation_id" in exact:
                        return read(f"{route}/receipts/{exact['operation_id']}")
                    read(route)
                    return None

            pool = object.__new__(native.Pool)
            pool.root, pool.guardian = root, Guardian()
            pool.check_signer = lambda _: None
            _, settled = pool.observe_slot(1, {}, {}, [old])
            self.assertIn({**old, "kind": "released"}, settled)

    def test_operator_descendant_cannot_hold_hourly_lock_after_supervisor_death(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "instructions.txt").write_text("fixture\n")
            (state / "operator").write_text(
                "#!/bin/sh\ncat >/dev/null\nsleep 25 &\necho $! > descendant.pending\nmv descendant.pending descendant\n"
                "while [ ! -f finish ]; do sleep 0.02; done\n"
            )
            (state / "operator").chmod(0o700)
            script = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import observe, supervision
state = Path.cwd()
observe.CODEX = str(state / "operator")
def inspect():
    return {"sampled_at": 20000, "slots": [], "configured_slots": []}
supervision.cycle(state, inspect, observe.Coordinator(state, None))
"""
            installer = Path(deployment.__file__).with_name("install.py")
            with subprocess.Popen([sys.executable, "-B", "-c", script, str(installer.parent)],
                                  cwd=state, start_new_session=True) as process:
                descendant = None
                try:
                    deadline = time.monotonic() + 8
                    while not (state / "descendant").exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    descendant = int((state / "descendant").read_text())
                    process.kill()
                    process.wait(timeout=3)
                    self.assertFalse(deployment.observe_only(state, lambda: self.fail("operator still running")))
                    self.assertFalse((state / "latest.md").exists())
                    busy = subprocess.run([sys.executable, "-B", installer, state], capture_output=True, text=True)
                    self.assertIn("the hourly check is running", busy.stderr)
                    (state / "finish").touch()
                    deadline = time.monotonic() + 3
                    while not deployment.observe_only(state, lambda: {"after": True}):
                        if time.monotonic() >= deadline:
                            self.fail("background descendant retained the hourly lock")
                        time.sleep(0.01)
                    os.kill(descendant, 0)
                    subprocess.run([sys.executable, "-B", installer, state], check=True, capture_output=True)
                    self.assertEqual(hourly.read_json(state / "observed.json"), {"after": True})
                finally:
                    (state / "finish").touch()
                    if descendant is not None:
                        os.kill(descendant, signal.SIGTERM)

    def test_concurrent_run_holds_operator_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            idle = current(binding=None, host=None, host_state="idle", command_at=None)
            def operator(_):
                nested = hourly.cycle(state, lambda: self.fail("duplicate observe"),
                                      lambda _: self.fail("duplicate launch"), lambda: NOW)
                self.assertEqual(nested["state"], "busy")
                self.assertFalse(deployment.observe_only(state, lambda: self.fail("overwrote active snapshot")))
                return 0
            result = hourly.cycle(state, lambda: snapshot(idle), operator, lambda: NOW)
            self.assertEqual(result["state"], "unresolved")

    def test_install_snapshot_rollback_in_disposable_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "check.sh").write_text("legacy-check\n")
            (target / "instructions.txt").write_text("preserve the operator prompt\n")
            installer = Path(native.__file__).with_name("install.py")
            def install(*args):
                result = subprocess.run([sys.executable, "-B", installer, target, *args],
                                        check=True, text=True, capture_output=True)
                return result.stdout.strip()
            baseline = Path(install())
            self.assertEqual((baseline / "check.sh").read_text(), "legacy-check\n")
            self.assertTrue((target / "native_pool.py").is_file())
            self.assertEqual((target / "instructions.txt").read_text(), "preserve the operator prompt\n")
            install("--restore", str(baseline))
            self.assertEqual((target / "check.sh").read_text(), "legacy-check\n")
            self.assertFalse((target / "native_pool.py").exists())


    def test_reclaimed_ticket_requires_new_generation_and_fresh_live_work(self):
        dead = current(host_state="dead", command_at=None)
        new = {**BINDING, "generation": "d" * 64, "claim": "e" * 64}
        for ticket, expected in [("build", "productive"), ("unrelated", "unresolved")]:
            with self.subTest(ticket=ticket), tempfile.TemporaryDirectory() as directory:
                work = current(now=NOW + 2, binding={**new, "ticket": ticket},
                               signed={**dead["signed"], "id": ticket, "generation": new["generation"]},
                               host={**HOST, "birth": NOW + 0.5}, command_at=NOW + 1)
                observed = iter([snapshot(dead), snapshot(work, now=NOW + 2)])
                result = hourly.cycle(Path(directory), lambda: next(observed), lambda _: 0, lambda: NOW)
                self.assertEqual(result["state"], expected)

    def test_cron_uses_durable_health_and_retry_deadline(self):
        self.assertTrue(hourly.kick_due({}, NOW))
        self.assertFalse(hourly.kick_due({"sampled_at": NOW, "state": "queue_complete",
                                        "queue": complete_queue(NOW),
                                        "verification_version": hourly.VERIFICATION_VERSION}, NOW))
        row = {"sampled_at": NOW, "state": "unresolved", "retry_after": NOW + 60,
               "verification_version": hourly.VERIFICATION_VERSION}
        self.assertFalse(hourly.kick_due(row, NOW + 59))
        self.assertTrue(hourly.kick_due(row, NOW + 60))


if __name__ == "__main__":
    unittest.main()
