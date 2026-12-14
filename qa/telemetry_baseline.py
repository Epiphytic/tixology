#!/usr/bin/env python3
"""Summarize a pinned, local assignment cohort without exporting source identifiers."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_INTEGER = (1 << 53) - 1
HASH = re.compile(r'[0-9a-f]{64}')
ATTEMPT = re.compile(r'[0-9a-f]{32}')
REVIEW_ROLES = {'reviewer', 'ontology-reviewer', 'technical-reviewer', 'phase-reviewer'}
WORK_ROLES = {'builder', 'integrator', 'maintainer', 'release', 'deployment'}
OUTCOMES = {'exited', 'failed', 'cancelled', 'start_failed', 'unconfirmed'}
ABANDONED = {'failed', 'cancelled', 'start_failed'}
COST_FIELDS = ('micro_usd', 'compute_ms', 'reviewer_ms')
USAGE_FIELDS = ('input_tokens', 'output_tokens')
IDENTITY = ('project', 'ticket', 'generation', 'revision')
LOCK_SCOPE = ('lock_digest', 'workflow_digest', 'role', 'phase', 'root_task')
GAP_FIELDS = ('unlinked_host_events', 'unlinked_provider_reports', 'unlinked_receipts',
              'unlinked_supervisor_events', 'conflicting_attempts', 'conflicting_receipts',
              'conflicting_finished_events', 'unknown_host_activity', 'unknown_usage', 'unknown_outcomes')


def count(value):
    if value is not None and (type(value) is not int or not 0 <= value <= MAX_INTEGER):
        raise ValueError('measure must be a bounded nonnegative integer or null')
    return value


def measurement(values):
    observed = [value for value in values if value is not None]
    return {'denominator': len(values), 'observed': len(observed), 'unknown': len(values) - len(observed),
            'observed_total': sum(observed) if observed else None}


def distinct(rows, identity):
    unique = {}
    for row in rows:
        key = identity(row)
        if key in unique and unique[key] != row:
            raise ValueError('conflicting cohort observations')
        unique.setdefault(key, row)
    return unique


def scope_identity(scope):
    project, ticket, generation, revision = (scope[field] for field in IDENTITY)
    if (not all(isinstance(key, str) and 0 < len(key) <= 128 for key in (project, ticket))
            or not isinstance(generation, str) or not HASH.fullmatch(generation)
            or not count(revision)):
        raise ValueError('invalid cohort assignment identity')
    if not isinstance(scope.get('lock_digest'), str) or not HASH.fullmatch(scope['lock_digest']):
        raise ValueError('invalid workflow lock')
    if scope.get('role') not in REVIEW_ROLES | WORK_ROLES | {'unknown'}:
        raise ValueError('invalid cohort role')
    return project, ticket, generation


def attempt_identity(row):
    attempt = row['attempt']
    if not isinstance(attempt, str) or not ATTEMPT.fullmatch(attempt):
        raise ValueError('invalid managed attempt identity')
    return attempt


def in_window(timestamp, start, end):
    return timestamp is not None and start <= timestamp < end


def duration(start, end, lo, hi):
    if start is not None and end is not None and end < start:
        raise ValueError('observation ends before it starts')
    return end - start if in_window(start, lo, hi) and end is not None and end <= hi else None


def useful_time(intervals, start, finish):
    if intervals is None or start is None or finish is None:
        return None
    validated = []
    for low, high in intervals:
        if count(low) is None or count(high) is None or not start <= low < high <= finish:
            raise ValueError('useful interval is outside its verified attempt')
        validated.append((low, high))
    total, covered = 0, start
    for low, high in sorted(validated):
        total += max(0, high - max(low, covered))
        covered = max(high, covered)
    return total


def normalize_usage(raw):
    if raw is None:
        return {}
    basis = raw.get('input_basis')
    inputs = count(raw.get('input_tokens'))
    output = count(raw.get('output_tokens'))
    if basis == 'excludes_cache':
        cache = [count(raw.get(field)) for field in ('cached_input_tokens', 'cache_creation_input_tokens')]
        inputs = inputs + sum(cache) if inputs is not None and None not in cache else None
    elif basis != 'includes_cache':
        inputs = None
    return {'input_tokens': inputs, 'output_tokens': output}


def metrics(rows, fields):
    return {field: measurement([row.get(field) for row in rows]) for field in fields}


def summarize(cohort):
    if cohort['format'] != 1:
        raise ValueError('unsupported telemetry cohort format')
    start, end = (count(cohort['window'][key]) for key in ('start_ms', 'end_ms'))
    if start is None or end is None or start >= end:
        raise ValueError('invalid observation window')
    assignments = distinct(cohort['assignments'], lambda row: scope_identity(row['scope']))
    outcomes = Counter()
    states = Counter()
    server, gaps, wait, process, useful = [], [], [], [], []
    cost = {'all_attempts': [], 'review': [], 'optimizer': []}
    usage = {'all': [], 'review': [], 'optimizer': []}
    seen_attempts = set()
    for row in assignments.values():
        scope, report = row['scope'], row.get('report')
        if row.get('disposition') not in (None, 'unclaimed'):
            raise ValueError('invalid cohort disposition')
        records = {}
        if report is not None:
            if report['format'] != 1 or not all(report['scope'].get(key) == scope.get(key) for key in IDENTITY + LOCK_SCOPE):
                raise ValueError('H1 report differs from its cohort assignment')
            records = distinct(report['attempts'], attempt_identity)
            states['reports'] += 1
        else:
            states['missing_reports'] += 1
        if row.get('disposition') == 'unclaimed':
            if records or (report or {}).get('accepted_operations'):
                raise ValueError('unclaimed assignment has accepted activity')
            states['explicitly_unclaimed'] += 1
        source = report or {}
        server.append({'receipt_replays': count(source.get('replayed_receipts')), **{key: count(source.get(key))
                       for key in ('accepted_operations', 'provider_operations')}})
        gaps.append({key: count(source.get('gaps', {}).get(key)) for key in GAP_FIELDS})
        states['trace_dropped'] += count(source.get('trace_dropped')) is not None
        states['trace_evicted'] += count(source.get('trace_evicted')) is not None

        measures = distinct(row.get('measures', []), attempt_identity)
        if not measures.keys() <= records.keys() or seen_attempts.intersection(records):
            raise ValueError('attempt evidence differs from its cohort membership')
        seen_attempts.update(records)
        queued = count(row.get('queued_ms'))
        starts = [begin for item in records.values() if (begin := count(item.get('start_ms'))) is not None]
        first = min(starts, default=None)
        wait.append(duration(queued, first, start, end))

        for key, item in records.items():
            begin, finish = (count(item.get(field)) for field in ('start_ms', 'end_ms'))
            if not in_window(begin, start, end):
                states['outside_window' if begin is not None else 'unknown_start'] += 1
                continue
            elapsed = duration(begin, finish, start, end)
            outcome = item.get('outcome') if finish is not None else None
            if outcome is not None and outcome not in OUTCOMES:
                raise ValueError('unsupported attempt outcome')
            outcomes[outcome or 'unknown'] += 1
            states['outcomes_observed_after_window'] += outcome is not None and finish > end
            states['host_observed'] += item.get('host_observed') is True
            states['cleanup_failed'] += elapsed is not None and item.get('cleanup') == 'failed'
            states['cleanup_unknown'] += elapsed is None or item.get('cleanup') not in ('ok', 'failed')
            process.append(elapsed)
            observation = measures.get(key, {}) if elapsed is not None else {}
            useful.append(useful_time(observation.get('useful_intervals_ms'), begin, finish))
            charges = {field: count((observation.get('cost') or {}).get(field)) for field in COST_FIELDS}
            tokens = normalize_usage(item.get('usage')) if elapsed is not None else {}
            cost['all_attempts'].append(charges)
            usage['all'].append(tokens)
            if scope['role'] in REVIEW_ROLES:
                cost['review'].append(charges)
                usage['review'].append(tokens)

    for item in distinct(cohort.get('optimizer', []), lambda row: row['id']).values():
        stamp = count(item.get('observed_ms'))
        if stamp is not None and not in_window(stamp, start, end):
            continue
        charges = (item.get('cost') or {}) if stamp is not None else {}
        cost['optimizer'].append({field: count(charges.get(field)) for field in COST_FIELDS})
        usage['optimizer'].append({field: count(charges.get(field)) for field in USAGE_FIELDS})
    legacy = list(distinct(cohort.get('legacy', []), lambda row: row['run']).values())
    counts = [count(item.get('trace_events')) for item in legacy]
    seen = [value for value in counts if value is not None]
    return {'format': 1, 'window': {'start_ms': start, 'end_ms': end},
            'cohort': {'assignments': len(assignments), **{key: states[key] for key in
                       ('reports', 'missing_reports', 'explicitly_unclaimed')}},
            'attempts': {'total': len(process), 'abandoned': sum(outcomes[key] for key in ABANDONED),
                         'unknown_outcome': outcomes['unknown'] + outcomes['unconfirmed'],
                         'outcomes': {key: outcomes[key] for key in sorted(OUTCOMES)},
                         **{key: states[key] for key in ('outside_window', 'unknown_start', 'host_observed',
                                                        'cleanup_failed', 'cleanup_unknown',
                                                        'outcomes_observed_after_window')}},
            'waiting_ms': measurement(wait), 'supervisor_interval_ms': measurement(process),
            'useful_work_ms': measurement(useful),
            'server_assignment_lifetime': metrics(server, ('accepted_operations', 'receipt_replays', 'provider_operations')),
            'reported_gap_observations': metrics(gaps, GAP_FIELDS),
            'trace_loss': {'reports_with_dropped_counter': states['trace_dropped'],
                           'reports_with_evicted_counter': states['trace_evicted'],
                           'cohort_dropped_events': None, 'cohort_evicted_events': None},
            'cost': {name: metrics(rows, COST_FIELDS) for name, rows in cost.items()},
            'usage': {name: metrics(rows, USAGE_FIELDS) for name, rows in usage.items()},
            'legacy': {'runs': len(legacy), 'trace_events_seen': sum(seen) if seen else None,
                       'runs_with_trace': sum(bool(value) for value in counts),
                       'runs_without_trace': sum(value == 0 for value in counts),
                       'runs_unknown': len(legacy) - len(seen), 'trace_event_loss': None}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cohort', type=Path)
    args = parser.parse_args()
    try:
        with args.cohort.open('rb') as stream:
            source = stream.read(MAX_INPUT_BYTES + 1)
        if len(source) > MAX_INPUT_BYTES:
            raise ValueError('cohort exceeds input limit')
        report = summarize(json.loads(source))
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print('Telemetry cohort could not be read or verified.', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
