import unittest
from unittest.mock import patch

from release import merged_pulls, Commit, bump, checkpoint, plan_release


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

    def test_non_merge_main_commits_do_not_affect_versions(self):
        commits = [
            Commit("direct", None, ["feat!: direct push"]),
            Commit("first", 11, ["feat: add command"]),
            Commit("second", 12, ["fix: correct typo"]),
        ]
        self.assertIsNone(plan_release(commits[:1], 1))
        self.assertEqual(plan_release(commits[:2], 1), "v0.2.0")
        self.assertEqual(plan_release(commits, 1), "v0.2.1")

    def test_later_merge_counts_unpublished_predecessor(self):
        commits = [
            Commit("first", 11, ["feat!: change CLI"]),
            Commit("second", 12, ["feat(cli): add install"]),
        ]
        self.assertEqual(plan_release(commits[:1], 1), "v1.0.0")
        self.assertEqual(plan_release(commits, 1), "v1.1.0")

    def test_multi_merge_push_is_reported(self):
        commits = [
            Commit("first", 11, ["feat: add command"]),
            Commit("second", 12, ["fix: correct typo"]),
        ]
        with self.assertRaisesRegex(ValueError, "multiple merged PRs"):
            plan_release(commits, 2)

    def test_merge_followed_by_direct_commit_is_reported(self):
        commits = [
            Commit("first", 11, ["feat: add command"]),
            Commit("second", None, ["fix: correct typo"]),
        ]
        with self.assertRaisesRegex(ValueError, "push tip"):
            plan_release(commits, 2)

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
        self.assertEqual(
            plan_release([Commit("tip", 42, ["chore: update"])], 1, (1, 0, 0)), "v1.0.1"
        )
