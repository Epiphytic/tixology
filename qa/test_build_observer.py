import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts/build-observer.py"
sys.path.insert(0, str(SCRIPT.parent))


class BuildObserverTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "the plugin must ship the observer")
        spec = importlib.util.spec_from_file_location("build_observer", SCRIPT)
        self.observer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.observer)

    def test_detects_exited_and_reused_process(self):
        process = subprocess.Popen(["sleep", "20"])
        try:
            started = self.observer.process_start(process.pid)
            self.assertTrue(started)
            self.assertEqual(self.observer.worker_state(process.pid, started), "running")
            self.assertEqual(self.observer.worker_state(process.pid, "reused"), "replaced")
        finally:
            process.terminate()
            process.wait()
        self.assertEqual(self.observer.worker_state(process.pid, started), "missing")

    def test_tix_probes_cap_child_budget_and_keep_zero_for_an_initial_read(self):
        from unittest.mock import patch

        result = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
        for supplied, cap in [("15000", 5000), ("750", 750), ("0", 0)]:
            with self.subTest(supplied=supplied), patch.dict(
                os.environ, {"TIXOLOGY_RECOVERY_BUDGET_MS": supplied}
            ), patch.object(self.observer.subprocess, "run", return_value=result) as run:
                self.assertEqual(self.observer.json_command(["/fixture/tix", "ready"], tix=True), {})
                run.assert_called_once()
                options = run.call_args.kwargs
                self.assertGreater(options["timeout"], 0)
                self.assertLessEqual(options["timeout"], 5)
                child = int(options["env"]["TIXOLOGY_RECOVERY_BUDGET_MS"])
                if cap:
                    self.assertGreater(child, 0)
                    self.assertLess(child, cap)
                else:
                    self.assertEqual(child, 0)
                    self.assertEqual(options["timeout"], 5)

    def test_reads_all_pages_without_exposing_proposal_payloads(self):
        pages = iter([
            {"proposals": [{"id": "p1", "proposed_at": 1_000_000,
                            "change": {"kind": "ontology_edit", "edits": ["secret"]},
                            "outcome": "pending"}], "next": "p1"},
            {"proposals": [{"id": "p2", "proposed_at": 9_000_000,
                            "change": {"kind": "follow_up", "title": "secret"},
                            "outcome": "pending"}], "next": None},
        ])
        calls = []

        def read(*args):
            calls.append(args)
            return next(pages)

        queue = self.observer.approval_queue(read, 10, 5)
        self.assertEqual(calls, [("approvals", "list"), ("approvals", "list", "--after", "p1")])
        self.assertEqual(queue, {"complete": True, "proposals": [
            {"id": "p1", "kind": "ontology_edit", "outcome": "pending", "age_seconds": 9},
            {"id": "p2", "kind": "follow_up", "outcome": "pending", "age_seconds": 1},
        ]})

    def test_summarizes_recent_debug_failures_and_parse_errors(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "debug.jsonl"
            event = {"kind": "invocation", "command": ["suggest"], "exit_status": 1,
                     "message": "secret argument value", "invocation_id": "secret"}
            path.write_text("\n".join([json.dumps(event), json.dumps(event),
                                       "error: unexpected argument 'secret' found",
                                       json.dumps(dict(event, command=["secret"])),
                                       json.dumps(dict(event, exit_status=0))]) + "\n")
            self.assertEqual(self.observer.debug_counts(path), {
                "invalid_arguments": 1, "failed_invocations": {"suggest": 2, "other": 1},
            })

    def test_counts_unique_phase_events_and_preserves_observed_pending(self):
        ledger = self.observer.new_ledger(100)
        proposal = {
            "id": "proposal", "proposer": "a" * 64, "reviewer": None,
            "proposed_at": 101_000_000, "reviewed_at": None, "outcome": "pending",
            "change": {"kind": "follow_up", "title": "secret"},
        }
        self.observer.record_proposal(ledger, proposal)
        settled = dict(proposal, reviewer="b" * 64, reviewed_at=102_000_000, outcome="approved",
                       resulting_revisions=[{"id": "created", "version": 1}])
        self.observer.record_proposal(ledger, settled)
        self.observer.record_proposal(ledger, proposal)
        claim = {"kind": "claim", "claim_generation": "1" * 64, "ticket_id": "created",
                 "outcome": "accepted", "finished_ms": 103_000}
        for _ in range(2):
            self.observer.record_task_event(ledger, claim)
            self.observer.record_task_event(ledger, dict(claim, kind="resume"))
        summary = self.observer.activity_counts(ledger)
        self.assertEqual(summary["proposal_counts"]["follow_up"], {
            "submitted": 1, "pending_observed": 1, "pending_last_seen": 0, "approved": 1,
            "rejected": 0, "stale": 0, "ineligible": 0,
        })
        self.assertEqual(summary["new_tickets"], 1)
        self.assertEqual(summary["claims"], 1)
        self.assertEqual(summary["completions"], 0)
        self.assertNotIn("secret", json.dumps(ledger))

    def test_records_graph_binding_revision_without_candidate_or_baseline(self):
        ledger = self.observer.new_ledger(100)
        self.observer.record_proposal(ledger, {
            "id": "rdf", "proposed_at": 99_000_000, "reviewed_at": 101_000_000,
            "outcome": "approved", "change": {"kind": "ontology_edit", "edits": ["secret"]},
            "before": {"content": "secret"},
            "resulting_revisions": [{"destination": "/spec/repository/", "source": "specification",
                                     "version": 4, "content": "secret"}],
        })
        summary = self.observer.activity_counts(ledger)
        self.assertEqual(summary["proposal_counts"]["ontology_edit"]["submitted"], 0)
        self.assertEqual(summary["proposal_counts"]["ontology_edit"]["approved"], 1)
        self.assertEqual(ledger["proposals"]["rdf"]["resulting_revisions"], [
            {"destination": "/spec/repository/", "source": "specification", "version": 4},
        ])
        self.assertNotIn("secret", json.dumps(ledger))

    def test_comments_resume_from_durable_sequence_without_counting_turns(self):
        ledger = self.observer.new_ledger(100)
        pages = iter([
            {"updates": [{"sequence": 3, "recorded_at": 101, "kind": "comment",
                          "comment": "secret"},
                         {"sequence": 4, "recorded_at": 101, "kind": "turn", "comment": "secret"}],
             "cursor": 4, "next_cursor": None},
            {"updates": [], "cursor": 4, "next_cursor": None},
        ])
        calls = []

        def read(*args):
            calls.append(args)
            return next(pages)

        for _ in range(2):
            self.assertEqual(self.observer.record_comments(ledger, "ticket", read, 5), "complete")
        self.assertEqual(calls, [("comments", "ticket", "--after", "0"),
                                 ("comments", "ticket", "--after", "4")])
        self.assertEqual(self.observer.activity_counts(ledger)["informational_comments"], 1)
        self.assertNotIn("secret", json.dumps(ledger))

    def test_claimant_progress_is_visible_once_without_retaining_comment_text(self):
        ledger = self.observer.new_ledger(100)
        claim = "a" * 64
        owner = "b" * 64
        progress = {
            "kind": "turn_update", "task_id": "ticket", "owner": owner,
            "claim_id": claim, "turn_id": "progress", "state": "in_progress",
            "recorded_at": 101, "comment": "private worktree path",
        }
        updates = [
            dict(progress, sequence=1, recorded_at=99),
            dict(progress, sequence=2),
            dict(progress, sequence=3, state="completed"),
            dict(progress, sequence=4, claim_id=""),
            dict(progress, sequence=5, comment=" "),
            dict(progress, sequence=6, task_id="different"),
        ]

        def read(_command, _ticket, _after, cursor):
            return {"updates": updates if cursor == "0" else [], "cursor": 6,
                    "next_cursor": None}

        for _ in range(2):
            self.assertEqual(self.observer.record_comments(ledger, "ticket", read, 2), "complete")
        self.assertEqual(self.observer.activity_counts(ledger)["informational_comments"], 1)
        self.assertNotIn("private worktree path", json.dumps(ledger))

    def test_accepts_only_in_phase_receipts_and_deduplicates_created_ticket(self):
        ledger = self.observer.new_ledger(100)
        receipts = [
            {"id": "old-ticket", "recorded_at": 99, "evidence_id": "prior-phase"},
            {"id": "new-ticket", "recorded_at": 100, "evidence_id": "verified-create"},
        ]
        for _ in range(2):
            self.observer.record_creation_receipts(ledger, receipts, 101)
        self.assertEqual(self.observer.activity_counts(ledger)["new_tickets"], 1)
        self.assertEqual(ledger["creation_receipts"], {
            "new-ticket": {"recorded_at": 100, "evidence_id": "verified-create"},
        })

    def test_tracks_prephase_pending_then_counts_only_in_phase_decision(self):
        ledger = self.observer.new_ledger(100)
        raw = {"id": "older", "proposed_at": 99_000_000, "outcome": "pending",
               "change": {"kind": "ticket_edit"}}
        self.observer.record_proposal(ledger, raw)
        self.assertIn("older", ledger["proposals"])
        self.observer.record_proposal(ledger, dict(raw, outcome="rejected", reviewed_at=101_000_000))
        counts = self.observer.activity_counts(ledger)["proposal_counts"]["ticket_edit"]
        self.assertEqual((counts["submitted"], counts["pending_observed"], counts["rejected"]),
                         (0, 1, 1))

    def test_completes_by_claim_when_revision_absent_and_deduplicates_exact_revision(self):
        ledger = self.observer.new_ledger(100)
        event = {"kind": "completion", "command": ["complete"], "ticket_id": "complete-ticket",
                 "finished_ms": 101_000, "outcome": "accepted", "claim_generation": "a" * 64}
        self.observer.record_task_event(ledger, event)
        self.assertEqual(self.observer.activity_counts(ledger)["completions"], 1)
        self.observer.record_task_event(ledger, dict(event, ticket_revision="1"))
        self.assertEqual(self.observer.activity_counts(ledger)["completions"], 1)

    def test_identifies_approval_for_older_pr_head(self):
        from unittest.mock import patch
        head, reviewed = "a" * 40, "b" * 40
        reply = {"data": {"repository": {"pullRequest": {
            "headRefOid": head, "state": "OPEN", "reviewDecision": "APPROVED",
            "latestOpinionatedReviews": {"nodes": [{"state": "APPROVED", "commit": {"oid": reviewed}}],
                              "pageInfo": {"hasNextPage": False}},
        }}}}
        with patch.object(self.observer, "json_command", return_value=reply):
            observed = self.observer.observe_pr("https://github.com/Epiphytic/tixology/pull/37",
                                                reviewed)
        self.assertTrue(observed["head_changed"])
        self.assertEqual(observed["approval_heads"], [reviewed])
        self.assertFalse(observed["approval_for_current_head"])

    def test_corrupt_roster_item_does_not_hide_real_queue(self):
        def read(*args):
            self.assertEqual(args, ("approvals", "list"))
            return {"proposals": [], "next": None}

        snapshot = self.observer.observe({"proposal_ids": ["bad id"]}, 101, read, 1)
        self.assertTrue(snapshot["visible_approval_queue"]["complete"])
        self.assertEqual(snapshot["roster_errors"], ["proposal_ids[1]"])

    def test_invalid_creation_receipt_leaves_other_roster_evidence_available(self):
        def read(*args):
            return {"proposals": [], "next": None}

        ledger = self.observer.new_ledger(100)
        snapshot = self.observer.observe({"verified_creations": [None, {
            "id": "created", "recorded_at": 100, "evidence_id": "verified-create",
        }]}, 101, read, 1, ledger)
        self.assertEqual(snapshot["roster_errors"], ["verified_creations[1]"])
        self.assertEqual(snapshot["activity"]["new_tickets"], 1)
        self.assertTrue(snapshot["visible_approval_queue"]["complete"])

    def test_rejects_incomplete_saved_ledger_as_ledger_error(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "activity.json"
            path.write_text('{"since": 100, "comments": {}}')
            with self.assertRaisesRegex(self.observer.ProbeError, "invalid_activity_ledger"):
                self.observer.load_ledger(path, None)

    def test_reopens_saved_ledger_and_preserves_phase_start(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "activity.json"
            initial = self.observer.new_ledger(100)
            initial["created"].append("ticket")
            self.observer.save_ledger(path, initial)
            revived = self.observer.load_ledger(path, 100)
            self.assertEqual(revived, initial)
            with self.assertRaisesRegex(self.observer.ProbeError, "different_activity_ledger_start"):
                self.observer.load_ledger(path, 101)

    def test_tracks_outcome_on_second_history_page_when_pending_queue_is_empty(self):
        ledger = self.observer.new_ledger(100)
        calls = []

        def read(*args):
            calls.append(args)
            if args == ("approvals", "list"):
                return {"proposals": [], "next": None}
            if args[-1] == "/history/proposals/outcomes":
                return {"proposals": [], "next": "older-proposal"}
            return {"proposals": [
                {"id": "older-proposal", "outcome": "stale", "change": {"kind": "ticket_edit"},
                 "proposed_at": 90_000_000, "reviewed_at": 110_000_000},
            ], "next": None}

        snapshot = self.observer.observe({}, 120, read, 2, ledger)
        self.assertIn(("request", "GET", "/history/proposals/outcomes?after=older-proposal"), calls)
        self.assertTrue(snapshot["coverage"]["proposal_history"]["complete"])
        counts = snapshot["activity"]["proposal_counts"]["ticket_edit"]
        self.assertEqual((counts["submitted"], counts["stale"]), (0, 1))

    def test_approved_leading_underscore_result_preserves_later_pages(self):
        ledger = self.observer.new_ledger(100)
        pages = iter([
            {"proposals": [{"id": "first", "outcome": "approved",
                            "change": {"kind": "follow_up"}, "proposed_at": 100000000,
                            "reviewed_at": 101000000,
                            "resulting_revisions": [{"id": "_lead", "version": 1}]}], "next": "first"},
            {"proposals": [{"id": "second", "outcome": "approved",
                            "change": {"kind": "follow_up"}, "proposed_at": 100000000,
                            "reviewed_at": 101000000,
                            "resulting_revisions": [{"id": "-follow", "version": 1}]}], "next": None},
        ])
        queue = self.observer.approval_queue(
            lambda *args: next(pages), 102, 5, history=True,
            on_item=lambda item: self.observer.record_proposal(ledger, item))
        self.assertTrue(queue["complete"])
        self.assertEqual(ledger["created"], ["_lead", "-follow"])

    def test_malformed_result_reports_coverage_without_discarding_later_entries(self):
        ledger = self.observer.new_ledger(100)
        base = {"outcome": "approved", "change": {"kind": "follow_up"}, "proposed_at": 100000000,
                "reviewed_at": 101000000}
        pages = iter([
            {"proposals": [dict(base, id="bad", resulting_revisions=[{"id": "partial", "version": 1},
                                                               {"id": "/not safe", "version": 1}]),
                           None, dict(base, id="good", resulting_revisions=[{"id": "safe", "version": 1}])],
             "next": "good"},
            {"proposals": [dict(base, id="later", resulting_revisions=[{"id": "later", "version": 1}])],
             "next": None},
        ])
        queue = self.observer.approval_queue(
            lambda *args: next(pages), 102, 5, history=True,
            on_item=lambda item: self.observer.record_proposal(ledger, item))
        self.assertFalse(queue["complete"])
        self.assertEqual(queue["invalid_entries"], 2)
        self.assertEqual(ledger["created"], ["safe", "later"])

    def test_leading_ticket_ids_are_accepted_in_other_lifecycle_metadata(self):
        ledger = self.observer.new_ledger(100)
        issues = self.observer.record_creation_receipts(
            ledger, [{"id": "_receipt", "recorded_at": 100, "evidence_id": "verified"}], 101)
        self.observer.record_task_event(ledger, {
            "kind": "handoff", "command": ["handoff"], "ticket_id": "-handoff",
            "finished_ms": 101_000, "outcome": "accepted",
        })
        self.assertEqual(issues, [])
        self.assertEqual(ledger["created"], ["_receipt", "-handoff"])


if __name__ == "__main__":
    unittest.main()
