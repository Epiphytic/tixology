"""Run an aggregate-only, disposable rehearsal of an earlier formatting check."""

import argparse
from contextlib import closing
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
from tempfile import TemporaryDirectory

from composable_approval import REVIEWER, DecisionJournal, InvalidDecision, canonical, digest, verified_vote
from telemetry_baseline import measurement, summarize

PLAN = json.loads((Path(__file__).parent / "fixtures" / "formatting-trial.json").read_text())
DIGEST = digest(canonical(PLAN))
GROUPS = ("all", "initially_clean", "initially_dirty")
ROLES = ("builder", "technical-reviewer")
REQUIRED_GATES = ["rustfmt", "rust-tests"]
DECISION_TIME = 120


class Stopped(ValueError):
    """A predeclared trial limit stopped further effects."""


@dataclass
class Sample:
    case: str
    lock: str
    assignments: dict
    counts: dict = field(default_factory=lambda: dict(review_cycles=0, format_rework=0, early_checks=0))
    gates: dict = field(default_factory=dict)
    complete: bool = False

    @classmethod
    def allocate(cls, arm, index, case, lock, clock):
        assignments = {}
        for role in ROLES:
            key = digest(canonical([arm, index, role]))
            scope = {"project": "private-source", "ticket": key, "generation": key, "revision": 1,
                     "root_task": key, "workflow_digest": None, "lock_digest": lock,
                     "phase": "formatting-trial", "role": role}
            assignments[role] = {"scope": scope, "queued_ms": clock}
        return cls(case, lock, assignments)

    def record(self, event, charge, start, finish, outcome, lose_usage):
        role = "technical-reviewer" if event == "review" else "builder"
        row = self.assignments[role]
        report = row.setdefault("report", {"format": 1, "scope": row["scope"], "attempts": []})
        attempt = digest(canonical([row["scope"]["generation"], start]))[:32]
        usage = None if lose_usage else {"input_basis": "includes_cache",
                                         "input_tokens": charge["input_tokens"],
                                         "output_tokens": charge["output_tokens"]}
        report["attempts"].append({"attempt": attempt, "start_ms": start, "end_ms": finish,
                                   "usage": usage, "outcome": outcome, "cleanup": "ok",
                                   "host_observed": False})
        row.setdefault("measures", []).append({
            "attempt": attempt, "useful_intervals_ms": [[start, finish]],
            "cost": {"compute_ms": charge["compute_ms"],
                     "reviewer_ms": charge["compute_ms"] if role == "technical-reviewer" else 0},
        })


class Trial:
    def __init__(self, root, scenario):
        self.root = Path(root)
        self.scenario = scenario
        self.variant = PLAN["scenarios"][scenario]
        self.clock = PLAN["window"]["start_ms"]
        self.cost = 0
        self.cap = self.variant.get("max_candidate_compute_ms", PLAN["rules"]["max_candidate_compute_ms"])
        self.locks = {name: digest(canonical(PLAN[name + "_lock"])) for name in ("prior", "candidate")}
        prior_gates, candidate_gates = (PLAN[lock + "_lock"]["required_gates"] for lock in ("prior", "candidate"))
        self.gates_unchanged = prior_gates == candidate_gates
        if not self.gates_unchanged or prior_gates != REQUIRED_GATES:
            raise ValueError("the trial requires the existing formatter and Rust tests")
        rules = PLAN["rules"]
        if not all(rules.get(rule) is True for rule in (
                "baseline_complete_required", "stop_mandatory_gate_failure", "require_complete_usage")):
            raise ValueError("the trial requires its predeclared evidence and stop rules")
        if not (type(self.cap) is int and self.cap > 0 and type(rules["min_review_cycles_saved"]) is int
                and rules["min_review_cycles_saved"] > 0):
            raise ValueError("the trial requires a positive cost cap and review improvement threshold")
        self.samples = {arm: [
            Sample.allocate(arm, index, item["class"], self.locks[lock], self.clock)
            for index, item in enumerate(PLAN["cohort"])
        ] for arm, lock in (("baseline", "prior"), ("candidate", "candidate"))}
        self.tools = {tool: shutil.which(tool) for tool in ("rustfmt", "rustc")}
        if None in self.tools.values():
            raise ValueError("the trial requires local rustfmt and rustc")
        self.optimizer = {event: {"id": f"private-{event}", "observed_ms": None}
                          for event in ("optimizer", "optimizer_review")}
        self.report = None
        self._identity = None

    def set_lock(self, name):
        stage = self.root / "next-lock"
        stage.write_text(self.locks[name] + "\n")
        os.replace(stage, self.root / "active-lock")

    def active_lock(self):
        return (self.root / "active-lock").read_text().strip()

    def command(self, *arguments):
        return subprocess.run(arguments, cwd=self.root, timeout=20, capture_output=True, check=False)

    def charge(self, event, candidate):
        charge = PLAN["event_log"][event]
        if candidate and event == "early_format" and "early_format_compute_ms" in self.variant:
            charge = {**charge, "compute_ms": self.variant["early_format_compute_ms"]}
        cost = charge["compute_ms"]
        if candidate and self.cost + cost > self.cap:
            raise Stopped("cost_cap")
        if self.clock + cost > PLAN["window"]["end_ms"]:
            raise Stopped("observation_window")
        if candidate:
            self.cost += cost
        start = self.clock
        self.clock += cost
        return charge, start, self.clock

    def event(self, sample, name, candidate, run=None, *, required=False, lose_usage=False):
        charge, start, finish = self.charge(name, candidate)
        passed = run is None or run()
        sample.record(name, charge, start, finish, "failed" if required and not passed else "exited", lose_usage)
        return passed

    def test_program(self, source):
        executable = self.root / "fixture-tests"
        compile_result = self.command(self.tools["rustc"], "--edition", "2024", "--test",
                                      source, "-o", executable)
        return compile_result.returncode == 0 and self.command(executable).returncode == 0

    def evaluate(self, index, sample, candidate):
        if self.active_lock() != sample.lock:
            raise Stopped("lock_mismatch")
        source = self.root / "fixture-source.rs"
        program = PLAN["cohort"][index]["source"]
        if candidate and self.variant.get("fail_candidate_tests_index") == index:
            program += "\n#[test]\nfn injected_failure() {\n    assert_eq!(1, 2);\n}\n"
        source.write_text(program)

        def formatter(check):
            args = ("--check",) if check else ()
            return self.command(self.tools["rustfmt"], "--edition", "2024", *args, source).returncode == 0

        def repair():
            repaired = self.event(sample, "repair", candidate, lambda: formatter(False), required=True)
            sample.counts["format_rework"] += 1
            if not repaired:
                raise Stopped("mandatory_gate")

        early_format = PLAN["candidate_lock" if candidate else "prior_lock"]["early_format"]
        if early_format:
            early = self.event(sample, "early_format", candidate, lambda: formatter(True))
            sample.counts["early_checks"] += 1
            if early != (sample.case == "initially_clean"):
                raise Stopped("cohort_class_changed")
            if not early:
                repair()

        def review(*, lose_usage=False):
            self.event(sample, "review", candidate, lose_usage=lose_usage)
            sample.counts["review_cycles"] += 1

        review(lose_usage=candidate and self.variant.get("drop_candidate_usage_index") == index)
        final = self.event(sample, "format", candidate, lambda: formatter(True))
        if not early_format and final != (sample.case == "initially_clean"):
            raise Stopped("cohort_class_changed")
        if not final and not early_format:
            repair()
            review()
            final = self.event(sample, "format", candidate, lambda: formatter(True), required=True)
        sample.gates["rustfmt"] = final
        if not final:
            raise Stopped("mandatory_gate")
        passed = self.event(sample, "tests", candidate, lambda: self.test_program(source), required=True)
        sample.gates["tests"] = passed
        if not passed:
            raise Stopped("mandatory_gate")
        sample.complete = True

    def group(self, arm, group):
        samples = [sample for sample in self.samples[arm] if group in ("all", sample.case)]
        optimizer = list(self.optimizer.values()) if arm == "candidate" and group == "all" else []
        h2 = summarize({"format": 1, "window": PLAN["window"], "optimizer": optimizer,
                        "assignments": [row for sample in samples for row in sample.assignments.values()]})
        return h2, {
            "planned_samples": len(samples),
            "completed_samples": sum(sample.complete for sample in samples),
            "outcomes": h2["attempts"],
            "coverage": h2["cohort"],
            "cost_basis": "modeled", "usage_basis": "modeled",
            "modeled_cost": h2["cost"],
            "modeled_usage": h2["usage"],
            **{metric: measurement([sample.counts[metric] if sample.complete else None for sample in samples])
               for metric in ("review_cycles", "format_rework", "early_checks")},
            "partial": {metric: sum(sample.counts[metric] for sample in samples if not sample.complete)
                        for metric in ("review_cycles", "format_rework", "early_checks")},
        }

    def charge_optimizer(self, event):
        charge, start, _ = self.charge(event, True)
        self.optimizer[event].update(observed_ms=start, cost={"reviewer_ms": 0, **charge})

    def run(self):
        if self.report is not None:
            raise ValueError("a fixture trial runs once")
        stop = None
        self.set_lock("prior")
        try:
            for index, sample in enumerate(self.samples["baseline"]):
                self.evaluate(index, sample, False)
            self.set_lock("candidate")
            self.charge_optimizer("optimizer")
            for index, sample in enumerate(self.samples["candidate"]):
                self.evaluate(index, sample, True)
            self.charge_optimizer("optimizer_review")
        except Stopped as reason:
            stop = str(reason)
        finally:
            self.set_lock("prior")

        h2, groups = {}, {}
        for arm in self.samples:
            h2[arm], groups[arm] = {}, {}
            for group in GROUPS:
                h2[arm][group], groups[arm][group] = self.group(arm, group)

        gates = {}
        for arm, samples in self.samples.items():
            gates[arm] = {}
            for gate in ("rustfmt", "tests"):
                values = [sample.gates.get(gate) for sample in samples]
                gates[arm][gate] = {
                    **measurement([None if value is None else int(value) for value in values]),
                    "passes": sum(value is True for value in values),
                    "failures": sum(value is False for value in values),
                }

        comparison = None
        missing_usage = any(
            value["unknown"] for summary in (groups["baseline"]["all"], groups["candidate"]["all"])
            for category in ("all", "optimizer") for value in summary["modeled_usage"][category].values()
        )
        if stop:
            outcome = "stopped"
        elif missing_usage or any(gate["unknown"] or gate["failures"] for group in gates.values() for gate in group.values()):
            outcome = "insufficient_evidence"
        else:
            baseline, candidate = (groups[arm]["all"] for arm in ("baseline", "candidate"))
            baseline_compute = baseline["modeled_cost"]["all_attempts"]["compute_ms"]["observed_total"]
            candidate_compute = candidate["modeled_cost"]["all_attempts"]["compute_ms"]["observed_total"]
            comparison = {
                "modeled_compute_ms_saved": baseline_compute - candidate_compute - self.optimizer_cost(candidate),
                "review_cycles_saved": baseline["review_cycles"]["observed_total"] - candidate["review_cycles"]["observed_total"],
            }
            outcome = ("eligible_for_review"
                       if comparison["modeled_compute_ms_saved"] > 0
                       and comparison["review_cycles_saved"] >= PLAN["rules"]["min_review_cycles_saved"]
                       else "no_improvement")
        self.report = {
            "format": "formatting-trial-aggregate-v1",
            "plan_sha256": DIGEST, "h2_aggregate_sha256": digest(canonical(h2)),
            "observation_window": PLAN["window"], "scenario": self.scenario,
            "environment": {"target": "disposable-local-rust-fixture",
                            **{tool: self.command(path, "--version").stdout.decode().strip()
                               for tool, path in self.tools.items()}},
            "methodology": {"comparison": "paired inputs", "formatting": "real rustfmt",
                            "tests": "real rustc test binaries", "cost": "fixed fixture charges"},
            "limitations": ["No production cohort or cost observations", "No estimate of real savings"],
            "uncertainty": {"sampling_interval": None, "missing_required_usage": missing_usage},
            "groups": groups, "outcome": outcome, "stop_reason": stop, "comparison": comparison,
            "mandatory_gates": {"unchanged": self.gates_unchanged, "required": REQUIRED_GATES, **gates},
            "budget": {"cost_basis": "modeled", "cap_compute_ms": self.cap, "modeled_compute_ms": self.cost},
            "locks": {**self.locks, "active": self.active_lock(), "rollback": "restored_prior"},
            "live_execution_authorized": False,
        }
        return json.loads(canonical(self.report))

    @staticmethod
    def optimizer_cost(group):
        return group["modeled_cost"]["optimizer"]["compute_ms"]["observed_total"] or 0

    def signer(self):
        if self._identity is None:
            from run import ROOT, cargo_target
            manifest = ROOT / "crates/identity/Cargo.toml"
            subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest,
                            "--bin", "tixology-sign", "--example", "composable-approval"], check=True)
            target = cargo_target(manifest) / "debug"
            self._identity = (target / "tixology-sign", target / "examples/composable-approval")
        return self._identity[0]

    def sign_adoption(self, report, actor="reviewer", choice="approve"):
        self.signer()
        policy = self.root / "adoption-fixture-authority.json"
        policy.write_bytes(canonical(adoption_authority(report)))
        return subprocess.check_output(
            [self._identity[1], "http://127.0.0.1:1", policy, choice, str(DECISION_TIME), actor],
            env={}, timeout=10,
        )

    def admit_record(self):
        return self.root / "adoption.sqlite"

    def admitted_adoption(self):
        path = self.admit_record()
        if not path.exists():
            return None
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as journal:
            row = journal.execute("SELECT receipt FROM decisions LIMIT 1").fetchone()
            return json.loads(row[0]) if row and row[0] else None

    def adopt(self, report, envelope):
        if self.report != report or self.active_lock() != self.locks["prior"]:
            raise ValueError("adoption requires the exact held trial and prior lock")
        receipt = verify_adoption(report, envelope, self.signer(), DECISION_TIME)
        with DecisionJournal(self.admit_record()) as journal:
            return json.loads(journal.apply(digest(canonical(report)), envelope, lambda: None,
                                            lambda: canonical(receipt)))


def adoption_authority(report):
    report_digest = digest(canonical(report))
    return {
        "subject": {"name": "simulation-formatting-lock.json",
                    "digest": {"sha256": report["locks"]["candidate"]}},
        "scope": {
            "context": {
                "project": "composable-formatting-trial", "environment": "qa-formatting-loopback",
                "repository": "fixture/formatting-trial", "ticket": "fixture-formatting",
                "revision": 1, "action": "rehearse-adopt-formatting", "operation_id": report_digest,
                "artifact_event": digest(canonical(report["locks"])),
                "workflow_digest": DIGEST, "policy_digest": digest(canonical(PLAN["rules"])),
                "base": report["locks"]["prior"][:40], "head": report["locks"]["candidate"][:40],
            },
            "grant": "formatting-independent-review-fixture",
            "upstream_receipt_digest": report_digest,
        },
        "signer": REVIEWER, "provider_version": "qa-formatting-v1", "valid_from": 100, "valid_until": 140,
    }


def verify_adoption(report, envelope, signer, now):
    if (report["outcome"] != "eligible_for_review" or not report["mandatory_gates"]["unchanged"]
        or report["plan_sha256"] != DIGEST or report["locks"]["active"] != report["locks"]["prior"]):
        raise InvalidDecision("the trial has no qualifying adoption proposal")
    vote = verified_vote(signer, adoption_authority(report), envelope, now)
    if vote["decision"] != "approve":
        raise InvalidDecision("independent approval is required")
    return {"decision": "approve", "report_sha256": digest(canonical(report)),
            "candidate_lock": report["locks"]["candidate"], "decision_sha256": digest(envelope),
            "live_execution_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=PLAN["scenarios"], default="normal")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="tix-formatting-trial-") as directory:
        print(canonical(Trial(directory, args.scenario).run()).decode())


if __name__ == "__main__":
    main()
