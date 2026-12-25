import unittest
from placement import admit


class PlacementTests(unittest.TestCase):
    def setUp(self):
        self.claim = dict(user="operator", tenant="dev", task="ticket", generation="g",
                          provider="codex", model="chosen", host="local", expires=100)
        self.policy = dict(self.claim, capacity=1)

    def test_local(self):
        self.assertEqual(admit(self.policy, self.claim, now=99, active=0), "local")

    def test_reject_mismatch_and_missing(self):
        for field in self.claim:
            for value in [dict(self.claim, **{field: "different"}), self.claim.copy()]:
                if value == self.claim:
                    del value[field]
                with self.assertRaises(ValueError, msg=field):
                    admit(self.policy, value, now=99, active=0)

    def test_limits(self):
        for now, active in [(100, 0), (101, 0), (99, 1), (99, -1), (99, False)]:
            with self.assertRaises(ValueError):
                admit(self.policy, self.claim, now=now, active=active)

    def test_deny_even_when_both_agree(self):
        for change in [dict(host="remote"), dict(provider="unknown"), dict(model=""),
                       dict(user=" "), dict(expires=True), dict(tenant=None)]:
            with self.assertRaises(ValueError):
                admit(self.policy | change, self.claim | change, now=0, active=0)

    def test_reject_blank_fields(self):
        for field in ("user", "tenant", "task", "generation", "provider", "model", "host"):
            for value in ("", " ", "\t", "\n", " \t\n "):
                with self.subTest(field=field, value=value):
                    change = {field: value}
                    with self.assertRaises(ValueError):
                        admit(self.policy | change, self.claim | change, now=99, active=0)

    def test_reject_malformed_capacity(self):
        for capacity in (0, -1, None, True, False, 1.0, "1", [], {}):
            with self.subTest(capacity=capacity), self.assertRaises(ValueError):
                admit(dict(self.policy, capacity=capacity), self.claim, now=99, active=0)
