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
                      eligibility_calls=2, content_reads=1, receipts=[
                          {"markers": []}, {"markers": [["developer", "memory"], ["tool", "file"]]},
                      ])
        self.assertTrue(validate_report(result))
        for markers in ([["tool", "file"], ["developer", "memory"]],
                        [["developer", "memory"], ["tool", "file"], ["developer", "memory"]]):
            with self.subTest(markers=markers):
                self.assertFalse(validate_report(result | {"receipts": [{"markers": []}, {"markers": markers}]}))
        self.assertFalse(validate_report(result | {"publications": []}))
        self.assertFalse(validate_report(result | {"eligibility_calls": 0}))
