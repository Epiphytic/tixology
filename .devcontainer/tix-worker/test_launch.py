import unittest
from unittest.mock import patch

import launch


class LaunchTest(unittest.TestCase):
    def test_exact_reference_and_ready_claim(self):
        self.assertFalse(launch.delivery([], "not_required"))
        self.assertTrue(launch.delivery(["worker-build-canary"], "ready"))
        for refs, status in [([], "ready"), (["worker-build-canary"], "not_required"),
                             (["worker-build-canary"], "unavailable"),
                             (["other"], "ready"), (["other", "worker-build-canary"], "ready")]:
            with self.assertRaises(ValueError):
                launch.delivery(refs, status)

    def test_cleanup_on_failure(self):
        calls = []
        def fake(*args, **kwargs):
            calls.append(args)
            return "a" * 64
        with patch.object(launch, "podman", fake):
            with self.assertRaises(TimeoutError):
                with launch.container("b" * 64) as cid:
                    self.assertEqual(cid, "a" * 64)
                    raise TimeoutError
        self.assertEqual(calls[-1], ("rm", "--force", "a" * 64))
        self.assertIn("--cap-drop=all", calls[0])
        self.assertNotIn("--privileged", calls[0])

    def test_only_selected_agents_and_host_tools(self):
        with patch("shutil.which", side_effect=lambda x: x if x in ["codex", "agy"] else None):
            self.assertEqual(launch.agents(None), ["codex", "agy"])
            self.assertEqual(launch.agents("claude"), ["claude"])
            with self.assertRaises(ValueError):
                launch.agents("unknown")

    def test_model_access_requires_explicit_selection_and_matching_reference(self):
        with self.assertRaises(ValueError):
            launch.delivery(["codex-api"], "ready")
        with self.assertRaises(ValueError):
            launch.delivery([], "not_required", "codex")
        self.assertEqual(launch.delivery(["codex-api"], "ready", "codex"), "codex-api")

    def test_unreviewed_source_rejected(self):
        with patch.object(launch, "run", return_value="https://example.org/fork"):
            with self.assertRaises(ValueError):
                launch.reviewed("a" * 40)
        with patch.object(launch, "run", side_effect=["https://github.com/Epiphytic/tixology.git",
                                                     "b" * 40]):
            with self.assertRaises(ValueError):
                launch.reviewed("a" * 40)

    def test_no_mutable_tag(self):
        with self.assertRaises(ValueError):
            with launch.container("latest"):
                self.fail()


if __name__ == "__main__":
    unittest.main()
