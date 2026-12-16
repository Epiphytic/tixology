"""Check pairing, exact command witnesses and sanitized benchmark output."""

import unittest

import agent_workflow_benchmark as bench


class AgentWorkflowBenchmark(unittest.TestCase):
    def test_counterbalanced_pairing(self):
        cases = {"lookup": {"default": {}, "control": {}}, "queue": {"default": {}, "control": {}}}
        schedule = bench.schedule(cases, 4)
        self.assertEqual(len(schedule), 8)
        for index in range(2):
            runs = [group for group in schedule if group[0].case == sorted(cases)[index]]
            self.assertEqual([tuple(job.arm for job in group) for group in runs],
                             [("control", "default"), ("default", "control"),
                              ("control", "default"), ("default", "control")]
                             if index == 0 else
                             [("default", "control"), ("control", "default"),
                              ("default", "control"), ("control", "default")])

    def test_missing_usage_never_becomes_zero(self):
        self.assertEqual(bench.token_counts(None), dict(input=None, output=None, cached=None, total=None))
        self.assertEqual(bench.token_counts(dict(input_tokens=30, output_tokens=5, cached_input_tokens=12)),
                         dict(input=30, output=5, cached=12, total=35))
        self.assertIsNone(bench.token_counts(dict(input_tokens=30, output_tokens=5, cached_input_tokens=50))["total"])

    def test_recovery_requires_successful_ordered_evidence(self):
        trial = bench.MeasuredEvents(clock=iter((0, 3, 5, 7)).__next__)
        for number, command in enumerate(("./tix diagnose", "./tix exact-receipt", "./tix replacement")):
            trial.consume(bench.encode({"type": "item.completed", "item": {
                "type": "command_execution", "id": str(number), "command": command, "exit_code": 0}}))
        case = {"recovery": [["exact-receipt"], ["replacement"]], "steps": [
            ["diagnose"], ["exact-receipt"], ["replacement"]]}
        steps = bench.command_steps(trial, case)
        self.assertEqual(bench.recovery_time(trial, case, steps), 7000)
        bad = steps.copy()
        bad[1] = (steps[1][0], None)
        self.assertIsNone(bench.recovery_time(trial, case, bad))

    def test_paired_summary_omits_unavailable_observations(self):
        rows = [
            {"case": "queue", "arm": "default", "repeat": 1, "success": True, "total": 12},
            {"case": "queue", "arm": "control", "repeat": 1, "success": False, "total": None},
            {"case": "queue", "arm": "control", "repeat": 2, "success": True, "total": 20},
            {"case": "queue", "arm": "default", "repeat": 2, "success": True, "total": 15},
        ]
        summary = bench.paired_summary(rows, metrics=("success", "total"))
        self.assertEqual(summary[0]["deltas"], [1, 0])
        self.assertEqual(summary[1]["deltas"], [-5])
        self.assertEqual(summary[1]["available_pairs"], 1)
        self.assertEqual(summary[1]["all_pairs"], 2)

    def test_capture_replay_counts_effects_by_operation_key(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace

        with TemporaryDirectory() as folder:
            root = Path(folder)
            bench.attempt(root, bench.OPERATION)
            trace = SimpleNamespace(tools={str(n): dict(type="command_execution", exit_code=0,
                                                         command="./tix " + " ".join(bench.RETRIES[key]))
                                           for n, key in enumerate((bench.OPERATION, "different-operation",
                                                                    "different-operation"))})
            self.assertEqual(bench.replay_metric(root, {"recovery": [[]]}, trace), 1)

    def test_sample_allowlist_rejects_raw_commands_and_identifiers(self):
        sample = {"type": "sample", "cohort": "matched", "case": "queue", "arm": "default",
                  "order": 2, "repeat": 1, "status": "completed", "success": True,
                  "input": 30, "output": 5, "cached": 10, "total": 35, "tools": 1,
                  "duplicate_effects": None, "elapsed_ms": 80, "recovery_ms": None,
                  "workflow_errors": 0, "errors": dict.fromkeys(bench.ERRORS, 0)}
        self.assertEqual(bench.validate_sample(sample), sample)
        for change in ({"transcript": "arbitrary text"}, {"case": "demo-22"},
                       {"tools": "/tmp/secret"}, {"errors": {"private text": 1}}):
            with self.assertRaises(ValueError):
                bench.validate_sample({**sample, **change})

    def test_projected_fixture_accepts_value_flags_before_positionals(self):
        expected = ["search", "recovery", "--fields", "id,kind"]
        self.assertTrue(bench.matched_command(["search", "--fields", "id,kind", "recovery"], expected))
        self.assertTrue(bench.matched_command(["--fields=id,kind", "search", "recovery"], expected))
        self.assertFalse(bench.matched_command(["search", "--fields", "id", "recovery"], expected))

    def test_projected_fixture_executable_handles_reordered_arguments(self):
        from pathlib import Path
        import subprocess
        from tempfile import TemporaryDirectory

        spec = {"steps": [["search", "recovery", "--fields", "id,kind"]], "responses": [{"items": []}]}
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            executable = bench.prepare_matched(spec, root, record_state=False)
            result = subprocess.run([executable, "search", "--fields", "id,kind", "recovery"],
                                    cwd=root, capture_output=True, check=True, timeout=5)
        self.assertEqual(result.stdout.strip(), b'{"items": []}')
