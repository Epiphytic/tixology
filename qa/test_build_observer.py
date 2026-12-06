import importlib.util
import json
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
