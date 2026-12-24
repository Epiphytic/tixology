import json
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"integrations/native-pool"))
import retrospective_history as history


class Reader(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.actions = [dict(binding=dict(run_id="b"*32, task="task", project="p"),
                             event_id="private", cursor="c"*32, type="command_execution",
                             observed_at=9, received_at=10, payload=dict(command="private", exit_code=1))]
        self.scope = dict(project="p", origin="origin", public_key="key")
        self.status = "completed"
        self.failure = None
        self.expired = False

    def fetch(self, *args):
        if args[0] == "status":
            if self.failure == "denied":
                raise history.Gap("unavailable")
            return dict(id="task", status=self.status)
        if args[0] == "why":
            return dict(id="task", work_revision=1)
        if args[0] == "comments":
            if self.failure == "interrupt":
                raise TimeoutError()
            return dict(updates=[dict(task_id="task", sequence=5, recorded_at=10,
                                      kind="comment", comment="private")], cursor=5, next_cursor=5)
        if args[0] == "actions":
            if self.expired and "--after" in args:
                raise history.Gap("archived")
            return dict(actions=self.actions, next_cursor=self.actions[-1]["cursor"], has_more=False)
        if args[0] == "workflow":
            return dict(id="task", workflow=None)
        if args[0] == "review":
            return dict(task_id="task", state=None)
        return dict(task=dict(id="task"), revision=1, completion=dict(completed_at=11, generation="a"*64))

    def scan(self):
        return history.scan(self.db, self.scope, "task", self.fetch, pages=2)

    def test_repeat_late_interruption_and_scope(self):
        first = self.scan()
        self.assertIn("stalled", str(first["gaps"]))
        self.assertNotIn("private", json.dumps(first))
        self.assertEqual(first, self.scan())
        self.actions.append(dict(self.actions[0], event_id="late", observed_at=2, cursor="d"*32))
        self.failure = "interrupt"
        with self.assertRaises(TimeoutError):
            self.scan()
        self.failure = None
        self.assertEqual(len(self.scan()["events"]), len(first["events"])+1)
        self.expired = True
        self.assertIn("archived", str(self.scan()["gaps"]))
        self.failure = "denied"
        self.assertEqual(self.scan()["events"], [])
        self.assertIn("unavailable", str(self.scan()["gaps"]))

    def test_scope_isolation(self):
        self.scan()
        self.scope["public_key"] = "other"
        self.actions = [dict(self.actions[0], event_id="new", cursor="e"*32)]
        result = self.scan()
        self.assertEqual(sum(e["kind"] == "command_execution" for e in result["events"]), 1)

    def test_retained_attempts_and_detached_decision(self):
        self.actions = [dict(self.actions[0], type="run_end", event_id=name,
                             payload=dict(outcome=name)) for name in ("abandoned", "recovered", "interrupted")]
        def fetch(*args):
            if args[0] == "review":
                return dict(task_id="task", state="accepted", revision=1,
                            handoff_operation_id="private", generation="a"*64, evidence="private")
            return self.fetch(*args)
        result = history.scan(self.db, self.scope, "task", fetch)
        self.assertEqual({e["outcome"] for e in result["events"] if e["kind"] == "run_end"},
                         {"abandoned", "recovered", "interrupted"})
        self.assertEqual(result["detached"]["state"], "accepted")
        self.assertNotIn("private", str(result))
        self.assertIn("detached:missing_time", result["gaps"])

    def test_old_cursor_gap_persists(self):
        self.scan()
        self.expired = True
        self.scan()
        self.expired = False
        self.assertIn("actions:archived", self.scan()["gaps"])

    def test_missing_revision_does_not_discard_other_authorized_sources(self):
        self.scan()
        def fetch(*args):
            if args[0] == "request":
                raise history.Gap("unavailable")
            return self.fetch(*args)
        data = history.scan(self.db, self.scope, "task", fetch)
        self.assertIn("revision:unavailable", data["gaps"])
        self.assertEqual({e["source"] for e in data["events"]}, {"actions", "comments"})

    def test_gaps_and_gated_reviews(self):
        self.actions = [dict(self.actions[0], type="coverage_gap", payload={"reason":"private"})]
        def fetch(*args):
            if args[0] == "workflow":
                receipt = dict(task_id="task", attempt=2, work_revision=1, recorded_at=200)
                rows = [dict(receipt, event_id=t, transition="urn:review#"+t)
                        for t in ("approve-technical-with-gate-transition", "reject-task-transition", "private")]
                return dict(id="task", workflow={}, review_receipts=rows, receipts=[dict(receipt, event_id="accepted", transition="urn:review#approve-tix-transition")])
            return self.fetch(*args)
        data = history.scan(self.db, self.scope, "task", fetch)
        self.assertIn("actions:coverage_gap", data["gaps"])
        self.assertIn("review_receipts:unknown_transition", data["gaps"])
        self.assertIn("approve-technical-with-gate-transition", str(data))
        self.assertIn("reject-task-transition", str(data))
        self.assertIn("approve-tix-transition", str(data))
        self.assertNotIn("private", str(data))

    def test_friction_extraction(self):
        self.actions[0]["payload"].update(command="tix status private", duration_ms=130, exit_code=2)
        def fetch(*args):
            page = self.fetch(*args)
            if args[0] == "comments":
                page["updates"][0]["comment"] = (
                    "private tix 1.50.0 tix status wrong syntax, incomplete help, redundant steps, "
                    "avoidable human intervention, 1000 excess tokens")
            return page
        data = history.scan(self.db, self.scope, "task", fetch)
        action, comment = data["events"][:2]
        self.assertEqual(action["operation"], "status")
        self.assertEqual(action["duration_ms"], 130)
        self.assertEqual(comment["version"], "1.50.0")
        self.assertEqual(comment["excess_tokens"], 1000)
        self.assertEqual(set(comment["signals"]), {"syntax", "help", "steps", "human", "tokens"})
        self.assertNotIn("private", str(data))

    def test_redacted_and_exclusions(self):
        self.actions[0]["payload"] = dict(command="tix [redacted]", signal=9, completed_at_ms=9876)
        data = self.scan()
        action = data["events"][0]
        self.assertEqual(action["operation"], "tix")
        self.assertEqual(action["outcome"], "failed")
        self.assertEqual(action["time_us"], 9876000)
        self.assertNotIn("syntax", history.friction("No wrong syntax in tix status").get("signals", []))
        self.assertIn("outage", history.friction("tix status wrong syntax during provider outage")["signals"])

    def test_upgrade(self):
        self.actions[0]["payload"]["command"] = "tix status private"
        data = self.scan()
        with self.db:
            self.db.execute("DELETE FROM extractor")
            self.db.execute("UPDATE evidence SET body=json_remove(body,'$.operation','$.extractor')")
        again = self.scan()
        self.assertEqual(data, again)

    def test_correction(self):
        self.assertEqual(history.friction("Correction to #4092: tix phase status already emits JSON. Improve tix status error guidance.")["signals"], ["correction"])


class Friction(unittest.TestCase):
    def test_collector(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"integrations/agent-turn/scripts"))
        self.addCleanup(sys.path.pop, 0)
        import command_activity
        for operation in history.OPERATIONS:
            redacted = command_activity.redact(f"tix {operation} private")
            self.assertEqual(redacted, f"tix {operation} [redacted]")
            self.assertEqual(history.friction(redacted, command=True), {"operation": operation})
        self.assertEqual(command_activity.redact("tix private"), "tix [redacted]")

        for cmd in ("bash -lc 'tix show X && cargo test'", "tix status X|grep foo", "tix show X; false"):
            self.assertEqual(command_activity.redact(cmd), "tix [redacted]")

    def test_counts(self):
        self.assertEqual(history.friction("12,500 excess tokens")["excess_tokens"], 12500)
        self.assertNotIn("excess_tokens", history.friction("1.5 wasted tokens"))

    def test_attribution(self):
        self.assertEqual(history.friction("tix status worked. tix review: unknown flag")["operation"], "review")
        self.assertEqual(history.friction("tix status and tix review: unknown flag")["operation"], "harness")

    def test_explicit_usability_reports(self):
        cases = [
            ("Queue usability finding. tix comments returns next_cursor but --cursor is rejected.", "comments", "syntax"),
            ("Usability finding: tix review has inspect but no resume. Required a raw POST to private.", "review", "steps"),
            ("Usability: heartbeat --help lists a default and omits the range.", "harness", "help"),
            ("CLI usability observation: tix phase status private returns HTTP 404 and suggests phase list.", "phase", "help"),
            ("Managed signer usability finding. Profiles are absent after exit. Reprovision with new enrollments.", "harness", "steps"),
            ("Usability during inspection: tix pool is not a subcommand. Tool --help omits private.", "harness", "help"),
        ]
        for text, operation, category in cases:
            with self.subTest(text=text):
                row = history.friction(text)
                self.assertEqual(row.get("operation"), operation)
                self.assertIn(category, row["signals"])
                self.assertNotIn("private", str(row))

    def test_explicit_usability_controls(self):
        for text in (
            "No usability finding. tix comments --cursor is rejected.",
            "Usability: tix status --help no longer omits the range.",
            "Usability finding: tix review never required a raw POST.",
            'Usability: "tix phase status returns HTTP 404".',
            "Usability: tix list --help works correctly.",
            "Usability: --cursor was rejected but no longer is.",
            "Usability: tix status --help doesn't fail.",
            "Usability: tix status --help doesn't omit anything.",

            "Usability: tix status --flag is not rejected.",
            "PR merged queue-operator-usability. tix status returns HTTP 404.",
        ):
            with self.subTest(text=text):
                self.assertEqual(history.friction(text), {})

    def check(self, cases):
        for text, operation, signals in cases:
            with self.subTest(text=text):
                fields = history.friction(text)
                self.assertEqual(fields.get("signals", []), signals)
                self.assertEqual(fields.get("operation"), operation)

    def test_usability_statements(self):
        self.check([
            ("tix comments rejected --cursor", "comments", ["syntax"]),
            ("`tix comments` does not accept `--cursor`.", "comments", ["syntax"]),
            ("--json was rejected by tix phase status", "phase", ["syntax"]),
            ("tix comments needed a raw API workaround", "comments", ["steps"]),
            ("Had to use tix request GET because tix graph omits the field", "graph", ["steps"]),
            ("There is no help for tix review release", "review", ["help"]),
            ("tix claim --help doesn't explain the heartbeat limit", "claim", ["help"]),
            ("Phase status diagnostics are confusing", "phase", ["help"]),
            ("tix phase status returned a misleading error", "phase", ["help"]),
            ("The signer expired mid-task", "harness", ["human"]),
            ("Signing session lifetime is unclear in tix credentials", "credentials", ["human"]),
        ])

    def test_negated_statements(self):
        self.check([(text, None, []) for text in (
            "tix comments didn't reject --cursor",
            "tix comments no longer rejects --cursor",
            "No missing help in tix review",
            "It is not true that there is no help for tix review",
            "tix phase status isn't confusing",
            "The signer never expired mid-task",
            "tix graph worked without a raw API workaround",
            "Tests confirm tix comments rejects --bogus",
        )])

    def test_quoted_examples(self):
        self.check([(text, None, []) for text in (
            "> tix comments rejected --cursor",
            "Example: tix comments rejected --cursor",
            "Use a clear message, e.g. tix comments rejected --cursor",
            "The fixture says 'tix comments rejected --cursor'",
            "The fixture says \u201ctix comments rejected --cursor\u201d",
            "The fixture says `tix comments: unknown flag --cursor`",
            "~~~\ntix comments rejected --cursor\n~~~",
        )])

    def test_new_signals_keep_corrections_and_competing_causes(self):
        self.check([
            ("tix comments rejected --cursor during a provider outage", "comments", ["syntax", "outage"]),
            ("tix comments rejected --cursor. Operator error: my typo.", "comments", ["syntax", "operator"]),
            ("Correction to #7: tix comments rejected --cursor", None, ["correction"]),
        ])

    def test_clauses_before_and_after_examples(self):
        self.check([
            ("Usability: tix review was slow but no errors.", None, []),
            ("Usability: tix review was slow but no command failed.", None, []),
            ("Usability: tix review was slow but no retry was needed.", None, []),
            ("Tests confirm tix 1.2.3 rejects --bogus", None, []),
            ("Usability: tix review was slow but no issues.", None, []),
            ("tix comments: unknown flag, e.g. --cursor", "comments", ["syntax"]),
            ("Tests confirm the fix. tix review: unknown flag --x", "review", ["syntax"]),
            ("Usability: tix add hides duplicates. Explain when tix list is needed.", "harness", ["help"]),
        ])

    def test_troubleshooting_notes(self):
        self.check([
            ("Tix status returns open even when dependencies show blocking. Clarify readiness.", "status", ["help"]),
            ("Additional observed syntax friction: tix widget is invalid.", "harness", ["syntax"]),
            ("Setup required a separate accept and a manual note.", "harness", ["steps"]),
            ("Transfer required manually copying the payload without a newline.", "harness", ["steps"]),
            ("HAC06 usability: hold is safe but surprising. Explain recovery after failure.", "harness", ["help"]),
            ("Hand-signing POST requests is unreasonable.", "harness", ["steps"]),
            ("tix artifact --help suggests heartbeat because commands are not released. Document version checks.", "harness", ["help"]),
            ("tix artifact --help never suggests heartbeat. Document version checks.", None, []),
            ("tix artifact --help suggests another command. Document version checks.", "harness", ["help"]),
            ("Suggest explicit mismatch diagnosis for tix status.", "status", ["help"]),
            ("tix context suggests a new key for missing profile. Point users to recovery.", "harness", ["help"]),
            ("Setup never required manually copying the payload.", None, []),
            ("No hand-signing POST required.", None, []),
            ("tix context suggests a valid next step.", None, []),
            ("tix status returns open as expected.", None, []),
        ])
