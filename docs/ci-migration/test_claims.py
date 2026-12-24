"""Check the independent scheduler snapshot against listener inventory rules."""
import hashlib
import json
import unittest

from observations import reconcile


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Claims(unittest.TestCase):
    def setUp(self):
        pin = dict(repository="example/repo", head="a"*40, tree="b"*40, policy_sha256="d"*64)
        checks = [dict(check_id=f"job-{i}", kind="command", argv=["private"]) for i in range(32)]
        self.plan = dict(pin, checks=checks, execution=dict(
            image="sha256:"+"e"*64, devcontainer=dict(platform="linux/arm64")))
        self.request = dict(pin, project="dev", ticket="issue", revision=1,
                            checks=checks, plan_sha256=digest(self.plan))
        self.run = digest(self.request)
        self.request["request_id"] = self.run
        self.checks, self.rows = [], []
        for i, check in enumerate(checks):
            op = f"{self.run}.{i}"
            for n in range(1,4):
                job = hashlib.sha256(f"ci-run:{json.dumps(op)}:{n}".encode()).hexdigest()
                self.rows.append(dict(check_id=check["check_id"], attempt=n, run_id=job,
                                      state="timeout", generation=n, listener_claimed=1))
            self.checks.append(dict(self.rows[-1], operation_id=op))
        self.calls = 0

    def get(self, path):
        root = f"/tasks/issue/ci/requests/{self.run}"
        if path == root:
            return self.request
        if path == root+"/plan":
            return self.plan
        if path == root+"/dispatch":
            self.calls += 1
            return dict(checks=self.checks)
        if path == root+"/attempts?limit=50":
            return dict(attempts=self.rows[:50], next_cursor=55)
        self.assertEqual(path, root+"/attempts?limit=50&after=55")
        return dict(attempts=self.rows[50:], next_cursor=None)

    def collect(self):
        from claims import collect
        return collect(self.get, "dev", "issue", self.run)

    def test_all_retries_across_pages(self):
        pins = self.collect()
        self.assertEqual(self.calls, 2)
        self.assertEqual(reconcile(pins, [], [])["missing"], 96)
        self.assertNotIn(b"private", b"".join(pins))

    def test_changed_plan(self):
        self.plan["execution"]["image"] = "sha256:"+"f"*64
        with self.assertRaises(ValueError):
            self.collect()

    def test_missing_retry(self):
        self.rows.pop(1)
        with self.assertRaises(ValueError):
            self.collect()

    def test_foreign_job(self):
        self.rows[0]["run_id"] = "0"*64
        with self.assertRaises(ValueError):
            self.collect()

    def test_changed_dispatch(self):
        get = self.get
        def changed(path):
            result = get(path)
            if self.calls == 2:
                return dict(checks=self.checks[:-1])
            return result
        self.get = changed
        with self.assertRaises(ValueError):
            self.collect()

    def test_manual_or_legacy_attempt_cannot_count_as_claim(self):
        for flag in [0, None, True]:
            self.rows[0]["listener_claimed"] = flag
            with self.assertRaises(ValueError):
                self.collect()

    def test_no_overwrite_or_partial_inventory(self):
        from claims import publish
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"inventory"
            result = publish(path, self.collect())
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), result)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                publish(path, self.collect())

    def test_expiry_does_not_change_claim_identity(self):
        get = self.get
        def expired(path):
            result = get(path)
            if self.calls == 2:
                return dict(state="waiting_for_listener", checks=[
                    dict(check, state="expired") for check in self.checks])
            return result
        self.get = expired
        self.assertEqual(len(self.collect()), 96)

    def test_active_claim_stops_export(self):
        for state in ("running", "leased"):
            self.checks[-1]["state"] = state
            with self.assertRaises(ValueError):
                self.collect()
