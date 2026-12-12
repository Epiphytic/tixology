"""Offline refusal and interruption tests. Does not launch either client."""
import unittest
from unittest.mock import Mock

import rdf_dev_qualification as qa


class Qualification(unittest.TestCase):
    def test_target_and_source_must_be_explicit(self):
        source = "qa-rdf-" + "3" * 32
        qa.target(True, qa.DEV, "tixology", source)
        for args in [(False, qa.DEV, "tixology", source), (True, qa.DEV + "/", "tixology", source),
                     (True, "https://tix.epiphytic.org", "tixology", source),
                     (True, qa.DEV, "other", source), (True, qa.DEV, "tixology", "history")]:
            with self.assertRaises(ValueError):
                qa.target(*args)

    def test_existing_binding_refused_before_begin(self):
        post = Mock(return_value={"version": 1})
        with self.assertRaises(ValueError):
            qa.begin(post, {"source": "used"}, {})
        post.assert_called_once_with(qa.ROUTE + "/version", {"source": "used"})

    def test_durable_nonempty_partial_upload(self):
        stage = "a"*64
        item = dict(id=stage, state="staged", version=0, missing=[2, 3])
        self.assertEqual(qa.accepted(item, stage, 4), 2)
        for change in [dict(id="b"*64), dict(state="committed"), dict(missing=[1, 3]),
                       dict(missing=[]), dict(version=1), dict(missing=[0, 1, 2, 3])]:
            with self.assertRaises(ValueError):
                qa.accepted({**item, **change}, stage, 4)

    def test_aborted_poll_reaps_child(self):
        child = Mock()
        child.poll.return_value = None
        with self.assertRaises(ValueError):
            qa.interrupt(child, Mock(side_effect=ValueError("status")), "a"*64, 4)
        child.kill.assert_called_once()
        child.wait.assert_called_once()

    def test_status_poll_is_bounded(self):
        child = Mock()
        child.poll.return_value = None
        status = Mock(return_value={"missing": [0, 1, 2, 3]})
        with self.assertRaises(ValueError):
            qa.interrupt(child, status, "a"*64, 4)
        self.assertEqual(status.call_count, 12)
        child.kill.assert_called_once()
        child.wait.assert_called_once()

    def test_reopen_requires_same_durable_progress(self):
        stage = "a"*64
        partial = dict(id=stage, state="staged", version=0, missing=[3, 4])
        self.assertEqual(qa.reopen(lambda: partial, lambda: partial, stage, 5, 1), 3)
        for other in [dict(id="b"*64), dict(missing=[2, 3, 4]), dict(missing=[])]:
            with self.assertRaises(ValueError):
                qa.reopen(lambda: partial, lambda: {**partial, **other}, stage, 5, 2)

    def test_failed_command_does_not_expose_children(self):
        with self.assertRaisesRegex(qa.QualificationError, "^probe failed$"):
            qa.invoke(["/bin/sh", "-c", "echo private-argument >&2; exit 1"], label="probe")

    def test_only_real_conflict_is_success(self):
        qa.conflict(1, b"tix: HTTP 409 Conflict: import conflict")
        for code, stderr in [(1, b"HTTP 403"), (0, b""), (1, b"HTTP 409 wrong version"),
                             (3, b"HTTP 409 import conflict")]:
            with self.assertRaises(ValueError):
                qa.conflict(code, stderr)


if __name__ == "__main__":
    unittest.main()
