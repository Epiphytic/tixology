#!/usr/bin/env python3
"""Project verified assignment evidence to a bounded local telemetry report."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

JOURNAL = 'TIXOLOGY_ATTEMPT_JOURNAL'
LOCK = 'TIXOLOGY_ATTEMPT_LOCK'
TOKEN = re.compile(r'[A-Za-z0-9_.-]{1,128}')
HEX = re.compile(r'[0-9a-f]{64}')
GIT_OID = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')
ATTEMPT = re.compile(r'[0-9a-f]{32}')
HOSTS = {'codex', 'claude', 'opencode', 'agy'}
ROLES = {'builder', 'ontology-reviewer', 'technical-reviewer', 'integrator', 'maintainer',
         'reviewer', 'phase-reviewer', 'release', 'deployment', 'unknown'}
OUTCOMES = {'exited', 'failed', 'cancelled', 'unconfirmed', 'start_failed'}
CLEANUP = {'ok', 'failed'}
HOST_EVENTS = {'resume', 'plugin_delivery', 'prompt', 'handoff', 'gap'}
MAX_INPUT = 16 * 1024 * 1024
ROLE_PREFIX = 'https://tixology.dev/workflows/reviewed-build#'


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def natural(value):
    return type(value) is int and 0 <= value <= 9_007_199_254_740_991


def provider_operation(value):
    return (isinstance(value, str) and bool(value.strip()) and len(value.encode()) <= 1024
            and all(ord(character) >= 32 and ord(character) != 127 for character in value))


def role_fence(generation, event):
    return ((generation is None and event is None)
            or (natural(generation) and generation > 0 and matches(HEX, event)))


def observe(directory, activation, kind, *, lock_digest=None, now=None, outcome=None, cleanup=None):
    """Append only public fields after the launcher verifies the intake."""
    attempt, host = activation['attempt'], activation['host']
    binding = activation['binding']
    project, ticket = binding['project'], binding['ticket']
    generation, claim = binding['generation'], binding['claim']
    revision = activation['revision']
    workflow = activation.get('workflow') or {}
    digest = workflow.get('workflow_digest')
    lease_generation, lease_event = workflow.get('lease_generation'), workflow.get('lease_event_id')
    observed = int(time.time_ns() // 1_000_000) if now is None else now
    if (not matches(ATTEMPT, attempt) or host not in HOSTS
            or not matches(TOKEN, project) or not matches(TOKEN, ticket)
            or not matches(HEX, generation) or not matches(HEX, claim)
            or not natural(revision) or revision == 0 or not natural(observed)
            or (lock_digest is not None and not matches(HEX, lock_digest))
            or (digest is not None and not matches(HEX, digest)) or not role_fence(lease_generation, lease_event)
            or (kind != 'prepared' and (kind != 'finished' or outcome not in OUTCOMES))
            or (cleanup is not None and cleanup not in CLEANUP)):
        raise ValueError('invalid managed attempt observation')
    record = {'format': 1, 'kind': kind, 'observed_ms': observed, 'attempt': attempt,
              'host': host, 'project': project, 'ticket': ticket, 'generation': generation,
              'claim_id': claim, 'revision': revision, 'workflow_digest': digest,
              'workflow_lease_generation': lease_generation, 'workflow_lease_event_id': lease_event,
              'lock_digest': lock_digest, 'outcome': outcome, 'cleanup': cleanup}
    data = (json.dumps(record, separators=(',', ':')) + '\n').encode()
    parent = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('managed attempt journal directory must be private')
        flags = os.O_WRONLY | os.O_APPEND | os.O_NONBLOCK | os.O_CREAT | os.O_NOFOLLOW
        path = os.open(attempt + '.jsonl', flags, 0o600, dir_fd=parent)
        with os.fdopen(path, 'ab', buffering=0) as stream:
            info = os.fstat(path)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 8192):
                raise ValueError('invalid managed attempt journal file')
            if stream.write(data) != len(data):
                raise OSError('short managed attempt write')
            os.fsync(path)
        os.fsync(parent)
    finally:
        os.close(parent)


def record(env, prepared, kind, **fields):
    directory = env.get(JOURNAL) if env else None
    if not directory or prepared is None:
        return
    try:
        if not Path(directory).is_absolute():
            raise ValueError('managed attempt journal path must be absolute')
        observe(directory, prepared[1], kind, lock_digest=env.get(LOCK), **fields)
    except (OSError, ValueError, TypeError, KeyError):
        print('Tixology could not save a managed attempt observation.', file=sys.stderr)


def receipt_identity(receipt, scope):
    if not isinstance(receipt, dict):
        return None
    lease = receipt.get('lease')
    event = scope.get('workflow_lease_event_id')
    if (isinstance(lease, dict) and event is not None
            and receipt.get('task_id') == scope['ticket']
            and receipt.get('role') == ROLE_PREFIX + scope['role']
            and receipt.get('work_revision') == scope['revision']
            and scope['workflow_digest'] is not None and receipt.get('workflow_digest') == scope['workflow_digest']
            and lease.get('generation') == scope['workflow_lease_generation'] and lease.get('event_id') == event):
        return ('role_lease', event), ()
    if not all(receipt.get(key) == scope[key] for key in ('generation', 'claim_id', 'revision')):
        return None
    if (receipt.get('task_id') == scope['ticket'] and receipt.get('released') is True
            and receipt.get('state') in ('awaiting_review', 'held')
            and matches(HEX, receipt.get('operation_id'))
            and receipt.get('operation_id') in scope['operation_ids']):
        head = receipt.get('artifact_head')
        if not matches(GIT_OID, head):
            return None
        return ('release', receipt['operation_id']), (receipt['state'], head)
    # claim-exact has already verified the signed receipt and removed its bearer token.
    if (isinstance(receipt.get('task'), dict) and receipt['task'].get('id') == scope['ticket']
            and natural(receipt.get('expires_at')) and receipt['expires_at'] > 0
            and matches(TOKEN, receipt.get('claim_grant_id'))):
        return ('exact_claim', scope['claim_id']), (receipt['claim_grant_id'],)
    return None


def native_usage(host, records, sessions):
    if not isinstance(records, list):
        return None
    # A complete Codex CLI turn or Claude CLI result carries cumulative usage.
    # Multiple terminal frames in one capture cannot be attributed to one turn.
    terminal = {'codex': 'turn.completed', 'claude': 'result'}.get(host)
    frames = [item for item in records if isinstance(item, dict) and terminal and item.get('type') == terminal]
    if len(frames) != 1:
        return None
    if host == 'codex':
        openings = [item.get('thread_id') for item in records
                    if isinstance(item, dict) and item.get('type') == 'thread.started']
        session = openings[0] if len(openings) == 1 else None
    else:
        session = frames[0].get('session_id')
    if (not matches(TOKEN, session)
            or sha256(f'{host}:session_id:{session}'.encode()).hexdigest() not in sessions):
        return None
    usage = frames[0].get('usage')
    if not isinstance(usage, dict) or not all(natural(usage.get(key)) for key in ('input_tokens', 'output_tokens')):
        return None
    cached = usage.get('cached_input_tokens' if host == 'codex' else 'cache_read_input_tokens')
    created = usage.get('cache_creation_input_tokens') if host == 'claude' else None
    return {'input_tokens': usage['input_tokens'], 'output_tokens': usage['output_tokens'],
            'input_basis': 'includes_cache' if host == 'codex' else 'excludes_cache',
            'cached_input_tokens': cached if natural(cached) else None,
            'cache_creation_input_tokens': created if natural(created) else None}


def correlate(scope, lock, supervisor, trace, server_receipts, providers, usage):
    """Read exact-scope local source files and never copy arbitrary source text."""
    if (not all(matches(TOKEN, scope.get(key)) for key in ('project', 'ticket', 'root_task', 'phase'))
            or not all(matches(HEX, scope.get(key)) for key in ('generation', 'claim_id', 'lock_digest'))
            or (scope.get('workflow_digest') is not None and not matches(HEX, scope['workflow_digest']))
            or not role_fence(scope.get('workflow_lease_generation'), scope.get('workflow_lease_event_id'))
            or scope.get('role') not in ROLES or not natural(scope.get('revision')) or scope['revision'] == 0
            or not isinstance(scope.get('operation_ids'), list)
            or not all(provider_operation(operation) for operation in scope['operation_ids'])
            or lock.get('verified') is not True or lock.get('execution_authorized') is not False
            or lock.get('lock_digest') != scope['lock_digest']):
        raise ValueError('assignment scope or verified workflow lock is invalid')
    gaps = Counter()
    attempts, finished = {}, {}
    binding = ('project', 'ticket', 'generation', 'claim_id', 'revision', 'lock_digest',
               'workflow_lease_generation', 'workflow_lease_event_id')
    for row in supervisor:
        attempt = row.get('attempt')
        if (row.get('format') != 1 or not matches(ATTEMPT, attempt)
                or row.get('host') not in HOSTS or not natural(row.get('observed_ms'))
                or not all(row.get(key) == scope.get(key) for key in binding)
                or row.get('workflow_digest') not in (scope['workflow_digest'], None)):
            gaps['unlinked_supervisor_events'] += 1
            continue
        host, stamp = row['host'], row['observed_ms']
        if row.get('kind') == 'prepared':
            attempts.setdefault(attempt, set()).add((host, stamp))
        elif row.get('kind') == 'finished' and row.get('outcome') in OUTCOMES:
            cleanup = row.get('cleanup')
            finished.setdefault(attempt, set()).add((host, stamp, row['outcome'], cleanup if cleanup in CLEANUP else None))
    trace_hits = {}
    for row in trace.get('events', []):
        if row.get('kind') not in HOST_EVENTS:
            continue
        attempt = row.get('run_id')
        same_run = matches(ATTEMPT, attempt) and attempt in attempts
        same_claim = row.get('ticket_id') == scope['ticket'] and row.get('claim_generation') == scope['claim_id']
        if not (same_run or same_claim):
            continue
        if (not same_run or not same_claim
                or not any(row.get('host') == host for host, _ in attempts[attempt])):
            gaps['unlinked_host_events'] += 1
        elif row['kind'] != 'gap':
            sessions = trace_hits.setdefault(attempt, set())
            if matches(HEX, row.get('session_id')):
                sessions.add(row['session_id'])
    projected = []
    for attempt, starts in sorted(attempts.items()):
        if len(starts) != 1:
            gaps['conflicting_attempts'] += 1
            continue
        (host, start), = starts
        end, outcome, cleanup = None, None, None
        outcomes = finished.get(attempt, ())
        if len(outcomes) == 1:
            (end_host, end, outcome, cleanup), = outcomes
            if end_host != host or end < start:
                end, outcome, cleanup = None, None, None
                gaps['conflicting_finished_events'] += 1
        elif len(outcomes) > 1:
            gaps['conflicting_finished_events'] += 1
        if outcome is None:
            gaps['unknown_outcomes'] += 1
        if attempt not in trace_hits:
            gaps['unknown_host_activity'] += 1
        totals = native_usage(host, usage.get(attempt), trace_hits.get(attempt, ()))
        if totals is None:
            gaps['unknown_usage'] += 1
        projected.append(dict(attempt=attempt, host=host, start_ms=start, end_ms=end, outcome=outcome,
                              cleanup=cleanup, host_observed=attempt in trace_hits, usage=totals))
    gaps['unlinked_exit_events'] += len(finished.keys() - attempts.keys())
    accepted = {}
    replays = 0
    for receipt in server_receipts:
        match = receipt_identity(receipt, scope)
        if match is None:
            gaps['unlinked_receipts'] += 1
            continue
        key, witness = match
        seen = accepted.setdefault(key, set())
        replays += witness in seen
        seen.add(witness)
    verified = sum(len(values) == 1 for values in accepted.values())
    gaps['conflicting_receipts'] += len(accepted) - verified
    provider_ids = set()
    for report in providers:
        context = report.get('context')
        assignment = {'generation': scope['generation'], 'lock_digest': scope['lock_digest']}
        if (report.get('format_version') != 1 or report.get('execution_authorized') is not False
                or report.get('operation_id') not in scope['operation_ids'] or not isinstance(context, dict)
                or report.get('assignment') != assignment
                or scope['workflow_digest'] is None or not all(context.get(key) == scope[key]
                    for key in ('project', 'ticket', 'revision', 'workflow_digest'))
                or not isinstance(report.get('providers'), list) or not report['providers']):
            gaps['unlinked_provider_reports'] += 1
        else:
            provider_ids.add(report['operation_id'])
    return {'format': 1, 'scope': {key: scope[key] for key in ('project', 'ticket', 'root_task', 'phase', 'role',
                                                               'generation', 'revision', 'lock_digest', 'workflow_digest')},
            'attempts': projected, 'accepted_operations': verified or None, 'replayed_receipts': replays,
            'provider_operations': len(provider_ids) or None, 'gaps': dict(gaps),
            'trace_dropped': trace.get('dropped') if natural(trace.get('dropped')) else None,
            'trace_evicted': trace.get('evicted') if natural(trace.get('evicted')) else None}


def load(path, *, lines=False):
    with Path(path).open('rb') as stream:
        data = stream.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError('managed telemetry input exceeds its size bound')
    return [json.loads(line) for line in data.splitlines() if line] if lines else json.loads(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope', required=True)
    parser.add_argument('--verified-lock', required=True)
    parser.add_argument('--supervisor', action='append', default=[])
    parser.add_argument('--trace')
    parser.add_argument('--server', action='append', default=[])
    parser.add_argument('--provider', action='append', default=[])
    parser.add_argument('--usage', nargs=2, metavar=('ATTEMPT', 'FILE'), action='append', default=[])
    args = parser.parse_args()
    try:
        inputs = {attempt: load(path, lines=True) for attempt, path in args.usage}
        if len(inputs) != len(args.usage):
            raise ValueError('duplicate attempt usage input')
        report = correlate(load(args.scope), load(args.verified_lock),
                           [row for path in args.supervisor for row in load(path, lines=True)],
                           load(args.trace) if args.trace else {}, [load(path) for path in args.server],
                           [load(path) for path in args.provider], inputs)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print('Could not read or validate managed telemetry inputs.', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
