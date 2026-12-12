"""Offline synthetic coverage, state-machine and redaction checks."""
import base64
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import quote

import phase_v_report as report


def history(recovery=False):
    path = list(report.NORMAL)
    if recovery:
        path.insert(11, path[10])
    return [dict(event_id=f"{i:064x}", recorded_at=1700000000000000 + i*1100,
                 task_id="rdf-e1-demo", sequence=i, work_revision=1, workflow_digest=report.PIN,
                 transition=report.IRI+action+"-transition", to_state=report.IRI+state)
            for i, (action, state) in enumerate(path, 1)]


def summary():
    return dict(format=1, coverage=dict(events=3, first_observed_ms=10, last_observed_ms=20,
                known_dropped_events=1, known_evicted_events=2, dropped_events=None),
                invocations=dict(total=1, outcomes={"success": 1}, retried=0,
                    missing_finish=0, missing_start=0, missing_timestamp=0,
                    groups=[dict(host="unknown", phase=None, command="claim", count=1,
                                 outcomes={"success": 1}, retried=0)]),
                requests=dict(attempts=1, outcomes={"success": 1}, retry_attempts=0, http_classes={"2xx": 1}, failure_classes={}),
                tasks=dict(active_ms=None, queue_ms=None, observed_attempts=0,
                           confirmed=0, incomplete=0, groups=[]))


class Report(unittest.TestCase):
    def test_nearest_rank_and_transitions(self):
        self.assertEqual(report.stats(list(range(20))), dict(n=20, p50=9, p95=18))
        for recovery in [False, True]:
            result = report.workflow([history(recovery)])
            self.assertEqual(result["integration_successors"], int(recovery))
            group = result["by_prefix"]["rdf-e1-"]
            self.assertEqual(group["ready_to_claim"]["p50"], 1100)
            self.assertEqual(group["claim_to_close"]["p95"], 1100*(10+recovery))

    def test_wrong_identity_state_order_or_clock(self):
        rows = history()
        for case in [[], [[]], [rows, rows], [rows[:-1]], [rows[::-1]], [rows[:3]+[rows[2]]+rows[3:]]]:
            with self.assertRaises(ValueError):
                report.workflow(case)
        for change in [dict(transition=rows[3]["transition"]), dict(to_state=rows[3]["to_state"]),
                       dict(recorded_at=1), dict(task_id="changed"), dict(work_revision=True),
                       dict(sequence=9), dict(workflow_digest="a"*64), dict(event_id=rows[0]["event_id"]),
                       dict(private="sentinel")]:
            broken = deepcopy(rows)
            broken[5].update(change)
            with self.assertRaises(ValueError):
                report.workflow([broken])

    def test_redaction_and_canonical_input(self):
        secret = "private/lease:secret"
        with TemporaryDirectory() as name:
            root = Path(name)
            data = summary()
            data["invocations"]["groups"][0].update(agent=secret, command=secret, phase=secret,
                                                   host=quote(secret), ticket=base64.b64encode(secret.encode()).decode())
            trace = root / "trace-summary.json"
            trace.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                report.render(root, 1)
            (root / "workflow-000.json").write_text(json.dumps(history()))
            text = report.render(root, 1)
            trace.write_text(json.dumps(data, sort_keys=True, indent=2))
            self.assertEqual(text, report.render(root, 1))
            for value in (secret, quote(secret), base64.b64encode(secret.encode()).decode(), "rdf-e1-demo"):
                self.assertNotIn(value, text)
            self.assertIsNone(json.loads(text)["active_ms"])

    def test_request_class_allowlist(self):
        data = summary()
        data["requests"].update(http_classes={"4xx": 1}, outcomes={"failure": 1}, failure_classes={"secret": 1})
        requests = report.cli(data)["requests"]
        self.assertEqual(requests["http_classes"], {"4xx": 1})
        self.assertEqual(requests["failure_classes"], {"other": 1})

    def test_unsupported_or_inconsistent_metrics(self):
        for key, field, value in [("tasks", "active_ms", 1), ("tasks", "queue_ms", 3),
                                  ("coverage", "events", "secret"), ("invocations", "groups", []),
                                  ("invocations", "total", True), ("requests", "attempts", -1),
                                  ("requests", "retry_attempts", 2), ("tasks", "confirmed", 1),
                                  ("coverage", "first_observed_ms", 21)]:
            data = summary()
            data[key][field] = value
            with self.assertRaises(ValueError):
                report.cli(data)


if __name__ == "__main__":
    unittest.main()
