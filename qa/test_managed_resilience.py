"""Guard the fault matrix's metrics and workload policy."""
import unittest

from managed_resilience import Usage, cpu_ms, verify


class Resilience(unittest.TestCase):
    def test_ps_time_across_hosts(self):
        self.assertEqual(cpu_ms("00:00.12"), 120)
        self.assertEqual(cpu_ms("00:02:01"), 121000)
        self.assertEqual(cpu_ms("1-01:00:00"), 90000000)

    def test_tokens_are_measured_and_no_model_path_is_allowed(self):
        usage = Usage()
        usage.dispatch("build", b"fixture")
        self.assertEqual(usage.calls, 0)
        with self.assertRaises(PermissionError):
            usage.dispatch("model", b"fixture")
        self.assertEqual(usage.calls, 1)
        with self.assertRaises(AssertionError):
            usage.verify(1)

    def test_model_usage_receipt_invalidates_deterministic_evidence(self):
        usage = Usage()
        usage.dispatch("build", b"fixture")
        self.assertEqual(usage.verify(1)["tokens_per_verified_task"], 0)
        usage.provider_usage.append((17, 1))
        with self.assertRaises(AssertionError):
            usage.verify(1)

    def test_empty_and_unbounded_runs_are_refused(self):
        with self.assertRaises(AssertionError):
            Usage().verify(0)
        with self.assertRaises(AssertionError):
            verify([], 1)
        with self.assertRaises(AssertionError):
            verify([0, 2], 1)
        self.assertEqual(verify([1, 2], 3)["max_ms"], 2)


if __name__ == "__main__":
    unittest.main()
