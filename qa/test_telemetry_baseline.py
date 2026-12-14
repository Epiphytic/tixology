"""Hand reconciliation and projection checks for H2's fixed offline cohort."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import telemetry_baseline as baseline

FIXTURE = Path(__file__).with_name('fixtures') / 'assignment-baseline.json'


def cohort():
    return json.loads(FIXTURE.read_text())


class CoverageBaseline(unittest.TestCase):
    def test_fixed_cohort_matches_hand_calculation(self):
        report = baseline.summarize(cohort())
        self.assertEqual(report['cohort']['assignments'], 4)
        self.assertEqual(report['cohort']['reports'], 2)
        self.assertEqual(report['cohort']['explicitly_unclaimed'], 1)
        self.assertEqual(report['cohort']['missing_reports'], 2)
        self.assertEqual(report['attempts']['total'], 3)
        self.assertEqual(report['attempts']['abandoned'], 1)
        self.assertEqual(report['attempts']['unknown_outcome'], 0)
        self.assertEqual(report['waiting_ms'], {'denominator': 4, 'observed': 2, 'unknown': 2, 'observed_total': 300})
        self.assertEqual(report['supervisor_interval_ms'],
                         {'denominator': 3, 'observed': 3, 'unknown': 0, 'observed_total': 390})
        self.assertEqual(report['useful_work_ms'], {'denominator': 3, 'observed': 2, 'unknown': 1, 'observed_total': 85})
        self.assertEqual(report['usage']['all']['input_tokens']['observed_total'], 35)
        self.assertEqual(report['usage']['all']['output_tokens']['observed_total'], 9)
        self.assertEqual(report['usage']['all']['input_tokens']['unknown'], 1)
        self.assertEqual(report['cost']['review']['micro_usd'], {'denominator': 1, 'observed': 1, 'unknown': 0, 'observed_total': 200})
        self.assertEqual(report['cost']['optimizer']['micro_usd'], {'denominator': 2, 'observed': 1, 'unknown': 1, 'observed_total': 50})
        self.assertEqual(report['server_assignment_lifetime']['accepted_operations']['observed_total'], 2)
        self.assertEqual(report['server_assignment_lifetime']['receipt_replays']['observed_total'], 1)
        self.assertEqual(report['legacy'], {'runs': 5, 'trace_events_seen': 0, 'runs_with_trace': 0, 'runs_without_trace': 5,
                                            'runs_unknown': 0, 'trace_event_loss': None})
        for private in ('PRIVATE', 'tix-example', 'measure-operator', 'cancelled-session-bytes', 'abc123'):
            self.assertNotIn(private, json.dumps(report))

    def test_reordering_and_duplicate_inputs_do_not_change_report(self):
        raw = cohort()
        expected = baseline.summarize(raw)
        raw['assignments'] = list(reversed(raw['assignments'])) + [deepcopy(raw['assignments'][0])]
        raw['optimizer'].reverse()
        raw['optimizer'].append(deepcopy(raw['optimizer'][0]))
        self.assertEqual(baseline.summarize(raw), expected)

    def test_conflicting_assignment_or_reused_attempt_is_refused(self):
        raw = cohort()
        duplicate = deepcopy(raw['assignments'][0])
        duplicate['report']['accepted_operations'] += 1
        raw['assignments'].append(duplicate)
        with self.assertRaises(ValueError):
            baseline.summarize(raw)
        raw = cohort()
        raw['assignments'][1]['report']['attempts'][0]['attempt'] = raw['assignments'][0]['report']['attempts'][0]['attempt']
        with self.assertRaises(ValueError):
            baseline.summarize(raw)

    def test_empty_costs_no_start_and_window_boundaries_stay_unknown(self):
        raw = cohort()
        raw['window'] = {'start_ms': 1101, 'end_ms': 1350}
        report = baseline.summarize(raw)
        self.assertEqual(report['attempts']['outside_window'], 2)
        self.assertEqual(report['cost']['review']['micro_usd']['observed_total'], None)
        self.assertEqual(report['waiting_ms']['observed_total'], None)
        self.assertEqual(report['usage']['all']['output_tokens']['observed_total'], None)
        self.assertEqual(report['attempts']['outcomes']['exited'], 1)
        self.assertEqual(report['attempts']['outcomes_observed_after_window'], 1)

    def test_overlapping_work_intervals_and_incomplete_usage_are_not_double_counted(self):
        raw = cohort()
        raw['assignments'][0]['measures'][0]['useful_intervals_ms'] += [[1160, 1170], [1190, 1210]]
        del raw['assignments'][1]['report']['attempts'][0]['usage']['cache_creation_input_tokens']
        report = baseline.summarize(raw)
        self.assertEqual(report['useful_work_ms']['observed_total'], 95)
        self.assertEqual(report['usage']['all']['input_tokens']['observed_total'], 20)
        self.assertEqual(report['usage']['all']['input_tokens']['unknown'], 2)
        self.assertEqual(report['usage']['all']['output_tokens']['observed_total'], 9)

    def test_generation_cannot_contribute_receipts_under_two_locks_or_revisions(self):
        raw = cohort()
        duplicate = deepcopy(raw['assignments'][0])
        for key, value in (('lock_digest', 'f' * 64), ('revision', 2)):
            duplicate['scope'][key] = value
            duplicate['report']['scope'][key] = value
        raw['assignments'].append(duplicate)
        with self.assertRaises(ValueError):
            baseline.summarize(raw)

    def test_shared_trace_export_counters_do_not_imply_assignment_loss(self):
        raw = cohort()
        for row in raw['assignments'][:2]:
            row['report'].update(trace_dropped=5, trace_evicted=3)
        report = baseline.summarize(raw)
        self.assertEqual(report['trace_loss'], {'reports_with_dropped_counter': 2, 'reports_with_evicted_counter': 2,
                                                'cohort_dropped_events': None, 'cohort_evicted_events': None})

    def test_unknown_and_observed_idle_have_distinct_accounting(self):
        raw = cohort()
        raw['assignments'][0]['measures'][0]['useful_intervals_ms'] = []
        raw['assignments'][0]['report']['attempts'][1]['outcome'] = 'unconfirmed'
        raw['assignments'][0]['report']['gaps']['unlinked_host_events'] = 0
        for item in raw['legacy']:
            item['trace_events'] = None
        report = baseline.summarize(raw)
        self.assertEqual(report['useful_work_ms'], {'denominator': 3, 'observed': 2, 'unknown': 1, 'observed_total': 35})
        self.assertEqual(report['attempts']['abandoned'], 0)
        self.assertEqual(report['attempts']['unknown_outcome'], 1)
        self.assertEqual(report['legacy']['trace_events_seen'], None)
        self.assertEqual(report['legacy']['runs_unknown'], 5)
        self.assertEqual(report['reported_gap_observations']['unlinked_host_events'],
                         {'denominator': 4, 'observed': 1, 'unknown': 3, 'observed_total': 0})

    def test_cli_emits_stable_aggregate(self):
        cmd = [sys.executable, '-B', str(Path(baseline.__file__)), str(FIXTURE)]
        run = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=10)
        self.assertEqual(json.loads(run.stdout), baseline.summarize(cohort()))
        self.assertEqual(run.stderr, '')


if __name__ == '__main__':
    unittest.main()
