"""Exercise the read-only command cards delivered to workflow roles."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
from role_guidance import next_information
from intake import save_payload, start_content, worker_content
from tempfile import TemporaryDirectory

REVIEW_TURN = "review-ready:" + "a" * 64


class RoleGuidance(unittest.TestCase):
    def test_reviewer_reads_exact_task_and_ordinary_review_state(self):
        result = next_information("reviewer", task="build-1", review_turn=REVIEW_TURN)
        self.assertIn("tix status build-1", result)
        self.assertIn(f"tix request GET /tasks/build-1/review-readiness/{REVIEW_TURN}", result)
        self.assertNotIn("approvals", result)

    def test_task_roles_read_authoritative_workflow_step(self):
        for role in ("reviewer", "coordinator", "integrator"):
            with self.subTest(role=role):
                guide = next_information(role, task="build-1")
                self.assertIn("tix request GET /tasks/build-1/workflow", guide)
                self.assertIn("report the gap", guide)

    def test_reviewer_and_integrator_without_turn_id_read_detached_review(self):
        for role in ("reviewer", "integrator"):
            with self.subTest(role=role):
                result = next_information(role, task="build-1")
                self.assertIn("tix request GET /tasks/build-1/detached-review", result)
                self.assertNotIn("review-readiness", result)

    def test_detached_reviewer_can_discover_builder_feedback_support(self):
        result = next_information("reviewer", task="build-1")
        self.assertIn("builder_feedback_supported", result)
        self.assertIn("Put private review details in evidence", result)
        self.assertIn("tix request POST /tasks/build-1/detached-review/decision --json -", result)
        self.assertNotIn("builder_feedback_supported", next_information(
            "reviewer", task="build-1", review_turn=REVIEW_TURN))

    def test_missing_feedback_has_a_next_step_in_both_snapshot_formats(self):
        with TemporaryDirectory() as directory:
            snapshot = Path(directory) / "context.json"
            save_payload(snapshot, {
                "task": {"id": "build-1"}, "revision": 1,
                "intake": {"project_ontologies": [], "decisions": [],
                           "detached_review_feedback": {
                               "artifact_head": "b" * 40, "status": "not_recorded",
                           }},
            })
            for prompt in (start_content(snapshot),
                           worker_content(snapshot, {"ticket": "build-1", "project": "fixture"})):
                self.assertIn("Ask the coordinator for the requested changes", prompt)
                self.assertIn("jq '.intake.detached_review_feedback'", prompt)

    def test_approver_reads_exact_proposal_and_current_target(self):
        result = next_information("approver", task="build-1", proposal="proposal-1")
        self.assertIn("tix approvals show proposal-1", result)
        self.assertIn("tix read build-1", result)
        self.assertNotIn("tix approve ", result)
        self.assertIn("tix approvals list --after CURSOR", next_information("approver"))

    def test_coordinator_reads_status_and_paginated_comments(self):
        result = next_information("coordinator", task="phase-1")
        for command in ("tix read phase-1", "tix status phase-1", "tix comments phase-1 --after CURSOR"):
            self.assertIn(command, result)
        self.assertNotIn("tix reassign", result)

    def test_integrator_reads_handoff_without_merge_command(self):
        result = next_information("integrator", task="build-1", review_turn=REVIEW_TURN)
        self.assertIn(f"tix request GET /tasks/build-1/review-readiness/{REVIEW_TURN}", result)
        self.assertIn("exact", result)
        self.assertNotIn("tix complete", result)

    def test_ontology_reads_exact_binding_and_proposal(self):
        result = next_information("ontology", proposal="proposal-1",
                                  ontology=("/spec/repository/", "review-evidence"))
        self.assertIn("tix approvals show proposal-1", result)
        self.assertIn("tix export turtle -", result)
        self.assertIn('"destination":"/spec/repository/"', result)
        self.assertIn('"source":"review-evidence"', result)
        self.assertNotIn("tix import ", result)

    def test_unbound_ontology_never_defaults_to_project_root_export(self):
        self.assertNotIn("tix export", next_information("ontology", proposal="proposal-1"))

    def test_role_hints_use_cli_id_grammar_and_escape_option_like_ids(self):
        self.assertIn("tix read -- -task", next_information("coordinator", task="-task"))
        self.assertIn("tix read _task", next_information("coordinator", task="_task"))

    def test_untrusted_or_wrong_role_scope_rejected(self):
        for role, kwargs in (
            ("reviewer", {"task": "x; echo unsafe"}),
            ("approver", {"proposal": "unexpected.argument"}),
            ("unknown", {}),
            ("ontology", {"ontology": ("/spec/../task/", "source")}),
            ("reviewer", {"task": "build-1", "proposal": "proposal-1"}),
            ("coordinator", {"ontology": ("/spec/repository/", "source")}),
            ("reviewer", {"task": "build-1", "review_turn": "review-ready:wrong"}),
            ("approver", {"task": "build-1", "review_turn": REVIEW_TURN}),
        ):
            with self.subTest(role=role, kwargs=kwargs), self.assertRaises(ValueError):
                next_information(role, **kwargs)


if __name__ == "__main__":
    unittest.main()
