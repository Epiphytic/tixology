"""Test the package restart fixture's evidence checks."""

import unittest

from bel_package_restart import classify


def state(supervisor, control):
    return {"supervisor": supervisor, "control": control}


class PackageRestartTest(unittest.TestCase):
    def test_baseline_is_red(self):
        self.assertEqual(classify(state("a", "b"), state("c", "d"), 2), "restarted")

    def test_candidate_preserves_supervisor(self):
        self.assertEqual(classify(state("a", "b"), state("a", "d"), 2), "preserved")

    def test_unrelated_service_must_restart(self):
        with self.assertRaises(ValueError):
            classify(state("a", "b"), state("a", "b"), 2)

    def test_package_must_advance(self):
        with self.assertRaises(ValueError):
            classify(state("a", "b"), state("a", "d"), 1)

    def test_inactive_unit_is_not_a_restart(self):
        with self.assertRaises(ValueError):
            classify(state("a", "b"), state("", "d"), 2)


if __name__ == "__main__":
    unittest.main()
