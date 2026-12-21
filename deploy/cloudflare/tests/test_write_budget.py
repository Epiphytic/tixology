import unittest
from deploy.cloudflare.write_budget import report, select, query


class Cost(unittest.TestCase):
    def setUp(self):
        self.now = 1800000000
        self.data = dict(
            start=self.now - 86400,
            end=self.now + 86400,
            asof=self.now,
            account=8000001,
            today=7000000,
            project=1000000,
            project_today=900000,
            rate=50001,
            environment="dev",
            name="demo",
            namespace="a" * 32,
        )
        self.args = (10000000, [80, 100], 50000)

    def test_projection_and_overage(self):
        r = report(self.data, self.now, *self.args)
        self.assertEqual(r["estimated_overage_usd"], 0)
        self.assertEqual(r["projected_overage_usd"], 7)
        self.assertIn("threshold-80", r["alerts"])
        self.assertIn("rate", r["alerts"])
        self.assertIn("unavailable", r["billing"])
        self.assertEqual(
            report(dict(self.data, account=10000001), self.now, *self.args)[
                "estimated_overage_usd"
            ],
            1,
        )

    def test_duplicate_and_new_cycle(self):
        r = report(self.data, self.now, *self.args)
        first, state = select(r, {})
        self.assertTrue(first)
        self.assertFalse(select(r, state)[0])
        self.assertTrue(select(dict(r, start=1), state)[0])
        self.assertTrue(select(dict(r, environment="prod"), state)[0])
        cleared = select(dict(r, alerts=[]), state)[1]
        self.assertEqual(select(r, cleared)[0], ["projected", "rate"])

    def test_stale_or_missing(self):
        stale = report(dict(self.data, asof=self.now - 4000), self.now, *self.args)
        self.assertEqual(stale["alerts"], ["stale"])
        self.assertIsNone(stale["projected_overage_usd"])
        with self.assertRaises(ValueError):
            report(dict(self.data, project=-1), self.now, *self.args)

    def test_scope_and_attribution(self):
        q = query(self.data)
        self.assertIn("namespaceId", q)
        self.assertIn("datetimeFiveMinutes", q)
        self.assertNotIn("mutation", q)
        self.assertEqual(q.count("durableObjectsPeriodicGroups"), 3)

    def test_publication_overlap_and_errors(self):
        import io, json, os
        from unittest.mock import patch
        from deploy.cloudflare.write_budget import collect, iso

        def row(key, when, count):
            return {"dimensions": {key: when}, "sum": {"rowsWritten": count}}

        day = iso(self.now)[:10]
        groups = dict(
            allDays=[row("date", day, 44)],
            projectDays=[row("date", day, 35)],
            recent=[
                row("datetimeFiveMinutes", iso(self.now - 300), 15),
                row("datetimeFiveMinutes", iso(self.now - 3000), 20),
            ],
        )

        def read(data):
            with (
                patch.dict(
                    os.environ,
                    {"CLOUDFLARE_ACCOUNT_ID": "demo", "CLOUDFLARE_API_TOKEN": "fake"},
                ),
                patch(
                    "urllib.request.urlopen",
                    return_value=io.BytesIO(json.dumps(data).encode()),
                ),
            ):
                return collect(self.data, [self.now - 400, self.now - 401])

        r = read({"data": {"viewer": {"accounts": [groups]}}})
        self.assertEqual((r["account"], r["rate"], r["near_publication"]), (44, 35, 15))
        with self.assertRaises(ValueError):
            read({"errors": [{"message": "not authorized"}]})
        with self.assertRaises(ValueError):
            read(
                {
                    "data": {
                        "viewer": {
                            "accounts": [
                                dict(groups, recent=[groups["recent"][0]] * 100)
                            ]
                        }
                    }
                }
            )

    def test_idle_scope_keeps_account_alerts(self):
        r = report(dict(self.data, last_bucket=None, rate=0), self.now, *self.args)
        self.assertIn("threshold-80", r["alerts"])
        self.assertIn("idle-or-stale", r["alerts"])
        recent = report(
            dict(self.data, start=self.now - 900, near_publication=42000),
            self.now,
            *self.args,
        )
        self.assertIn("rate-near-publication", recent["alerts"])
        self.assertIsNone(recent["projected_overage_usd"])

    def test_corrupt_state_rearms_alerts(self):
        r = report(self.data, self.now, *self.args)
        self.assertTrue(select(r, ["malformed"])[0])
