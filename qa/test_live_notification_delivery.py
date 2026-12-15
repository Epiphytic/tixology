"""Unit tests for the local model receiver's evidence projection."""

import unittest

from qa.live_notification_delivery import project_receipt


class ReceiptProjection(unittest.TestCase):
    def test_records_only_counts_and_order_for_known_markers(self):
        result = project_receipt([
            ("developer", "synthetic-advice hidden-fixture-content"),
            ("tool", "synthetic-file synthetic-advice"),
        ], {"notice": "synthetic-advice", "file": "synthetic-file"})
        self.assertEqual(result["markers"], [["developer", "notice"], ["tool", "file"], ["tool", "notice"]])
        self.assertGreater(result["context_bytes"], 0)
        self.assertNotIn("hidden-fixture-content", repr(result))

    def test_projections_preserve_file_result_role_for_each_host(self):
        from qa.live_notification_delivery import message_blocks

        codex = {"input": [
            {"role": "developer", "content": [{"type": "input_text", "text": "notice"}]},
            {"type": "function_call_output", "output": "file"},
            {"type": "function_call", "output": "not a file result"},
            {"role": "unapproved role", "content": "notice"},
        ]}
        claude = {"system": "rules", "messages": [
            {"role": "user", "content": [
                {"type": "tool_result", "content": [{"type": "text", "text": "file"}]},
                {"type": "text", "text": "notice"},
            ]},
        ]}
        self.assertEqual(list(message_blocks("codex", codex)), [("developer", "notice"), ("tool", "file")])
        self.assertEqual(list(message_blocks("claude", claude)), [("system", "rules"), ("tool", "file"),
                                                                    ("user", "notice")])

    def test_validation_rejects_duplicate_out_of_order_and_unexercised_receipts(self):
        from qa.live_notification_delivery import validate_report

        result = dict(variant="peer", host="codex", publications=["memory"], edit=False,
                      eligibility_calls=2, content_reads=1, provider_retries=0, requests=2, extra_requests=0,
                      receipts=[
                          {"markers": []}, {"markers": [["developer", "memory"], ["tool", "file"]]},
                      ])
        self.assertTrue(validate_report(result))
        for markers in ([["tool", "file"], ["developer", "memory"]],
                        [["developer", "memory"], ["tool", "file"], ["developer", "memory"]]):
            with self.subTest(markers=markers):
                self.assertFalse(validate_report(result | {"receipts": [{"markers": []}, {"markers": markers}]}))
        self.assertFalse(validate_report(result | {"publications": []}))
        self.assertFalse(validate_report(result | {"eligibility_calls": 0}))

    def test_self_silence_requires_a_candidate_at_the_hook(self):
        from qa.live_notification_delivery import validate_report

        report = dict(variant="self-fresh", host="codex", publications=["memory"], edit=False,
                      eligibility_calls=3, content_reads=0, self_candidates=0, commit_lookups=3,
                      provider_retries=0, requests=2, extra_requests=0,
                      receipts=[{"markers": []}, {"markers": [["tool", "file"]]}])
        self.assertFalse(validate_report(report))
        self.assertTrue(validate_report(report | {"self_candidates": 1}))
        self.assertFalse(validate_report(report | {"self_candidates": 1, "content_reads": 1}))

    def test_all_host_receipt_forms(self):
        from qa.live_notification_delivery import validate_report

        file = [["tool", "file"]]
        retrieved = [["tool", "memory"]]
        for host, memory_role in (("codex", "developer"), ("claude", "user")):
            memory = [[memory_role, "memory"]]
            live = memory + file if host == "codex" else file + memory
            commit = [["developer", "commit"]] + file if host == "codex" else file + [["tool", "commit"]]
            cases = (
                ("seeded", [memory, memory + file], {}),
                ("peer", [[], live], {}),
                ("peer", [[], memory], {"edit": True, "edit_observed": True}),
                ("duplicate", [[], live, live + file], {}),
                ("commit-peer", [[], commit], {"publications": ["commit"], "content_reads": 0, "commit_lookups": 4}),
                ("commit-self", [[], file], {"publications": ["commit"], "content_reads": 0}),
                ("unrelated", [[], file], {"content_reads": 0}),
                ("other-project", [[], file], {"content_reads": 0}),
                ("control", [[], file], {"eligibility_calls": 0, "content_reads": 0, "commit_lookups": 0}),
                ("on-demand", [[], retrieved, retrieved + file],
                 {"eligibility_calls": 0, "content_reads": 0, "commit_lookups": 0}),
            )
            for variant, markers, options in cases:
                with self.subTest(host=host, variant=variant, edit=options.get("edit", False)):
                    receipts = [{"markers": row, "edit_applied": index > 0} for index, row in enumerate(markers)]
                    base = dict(host=host, variant=variant, receipts=receipts, requests=len(receipts),
                                extra_requests=len(receipts) - 2, provider_retries=0, edit=False,
                                publications=["memory"], eligibility_calls=3, content_reads=1, commit_lookups=3)
                    result = base | options
                    self.assertTrue(validate_report(result))
                    self.assertFalse(validate_report(result | {"provider_retries": 1}))
                    if variant in {"on-demand", "control"}:
                        for field in ("eligibility_calls", "content_reads", "commit_lookups"):
                            self.assertFalse(validate_report(result | {field: 1}))
                    if result["edit"]:
                        self.assertFalse(validate_report(result | {"edit_observed": False}))
