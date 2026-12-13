import unittest
from unittest.mock import patch

from release import merged_pulls, bump, checkpoint


class ReleaseVersionTests(unittest.TestCase):
    def test_push_waits_for_the_actual_merged_pr(self):
        other = {"number": 2, "merged_at": "T", "base": {"ref": "main"}, "merge_commit_sha": "other"}
        match = {**other, "number": 3, "merge_commit_sha": "tip"}
        with patch("release.github_pages", side_effect=[[[]], [[other]], [[match]]]), patch("release.time.sleep"):
            self.assertEqual(merged_pulls("org/repo", "tip", require_tip=True), [match])

    def test_unconfirmed_merge_fails_visibly(self):
        with patch("release.github_pages", return_value=[[]]), patch("release.time.sleep"):
            with self.assertRaisesRegex(ValueError, "rerun"):
                merged_pulls("org/repo", "tip", require_tip=True)

    def test_angular_types(self):
        for message, expected in (
            ("feat(cli): install binaries", (1, 5, 0)),
            ("fix(cli): handle missing file", (1, 4, 4)),
            ("docs: update README", (1, 4, 4)),
            ("Fix an error", (1, 4, 4)),
            ("fix(cli)!: change invocation", (2, 0, 0)),
            ("refactor: remove obsolete command\n\nBREAKING CHANGE: command removed", (2, 0, 0)),
        ):
            with self.subTest(message=message):
                self.assertEqual(bump((1, 4, 3), [message]), expected)

    def test_largest_bump_wins_across_merged_commits(self):
        self.assertEqual(
            bump((1, 4, 3), ["feat: add command", "fix!: change syntax", "fix: correct typo"]),
            (2, 0, 0),
        )

    def test_checkpoint_is_latest_preceding_first_parent_release(self):
        history = ["first", "second", "third", "tip"]
        tagged = {
            "first": "v0.2.0",
            "third": "v1.0.0",
            "other_branch": "v9.0.0",
            "tip": "v2.0.0",
        }
        self.assertEqual(checkpoint(history, tagged, "third"), ("third", (1, 0, 0)))
        self.assertEqual(checkpoint(history, tagged, "second"), ("first", (0, 2, 0)))
