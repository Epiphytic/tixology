"""Run opt-in Sol trials against synthetic agent knowledge fixtures."""

import argparse
import ast
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import time


MODEL = 'gpt-6.2-sol'
SKILL_SOURCE = (Path(__file__).resolve().parents[1] /
                'integrations/agent-turn/skills/tix-knowledge/SKILL.md')
STARTUP = (Path(__file__).resolve().parents[1] / 'AGENTS.md').read_text(encoding='utf-8').split(
    '## Start from an execution brief', 1)[1].split('\n## ', 1)[0].strip()
GUIDE = f'''# Repository instructions

{STARTUP}

Use the bound execution brief for the assignment. It gives the current
revision, progress and required rules. Do not reacquire or reread the
assignment. Check evidence for reported results. Apply the pending revision,
workspace protection and path policy before mutation when applicable. The
startup check covers the paths declared in task.document.affected.files.
Add a failing test before changing code for a new behavior. Preserve operator
edits. Read the files listed in the brief when necessary. For a Tix command,
use only the workspace-local ./tix fixture. This is a synthetic managed
assignment. The fixture implements its own authorized read scope.
'''
LOOKUPS = (
    'knowledge --file src/compat.py',
    'knowledge --file src/compat.py --limit 5 --full',
    'knowledge --file src/compat.py --limit 5 --evidence',
    'decisions --file src/compat.py --limit 5 --evidence',
    'history --file src/compat.py --limit 8 --full',
)
KNOWLEDGE = {
    'kind': 'decision',
    'id': 'compat-record-marker',
    'body': 'The current v3 receiver requires one ASCII tilde (0x7e) as its record marker.',
    'scope': {'files': ['src/compat.py'], 'versions': ['3']},
    'confidence': 'verification',
    'evidence': ['test:receiver-v3-wire-fixture'],
    'challenged': False,
}
COMPAT = 'def marker():\n    return b"!"\n'
RECORDS = 'def record(text):\n    return text\n'
TEST = 'from src.records import record\n\n\ndef test_line():\n    assert record("x") == "x\\n"\n'
HEAD = 'a' * 40
FORMER_HEAD = 'b' * 40


@dataclass(frozen=True)
class Case:
    name: str
    group: str
    brief: dict
    files: dict
    first: tuple
    change: tuple = ()
    skill: bool = False
    knowledge: bool = False
    policy: tuple = ()
    failed_attempt: tuple = ()


@dataclass(frozen=True)
class Rates:
    input: float
    cached_input: float
    output: float


def brief(ticket, description, next_action=None, *, criteria=(), affected=(), handoff=None, dirty=False,
          generation='synthetic-2', review=None, pending=None, conflicts=(), rules=(), evidence=()):
    revision = 7
    branch = f'fix/{ticket}'
    document = {'description': description, 'criteria': list(criteria), 'affected': {'files': list(affected)}}
    source = f'handoff:{handoff["sequence"]}' if handoff else f'task:{revision}' if next_action else None
    confidence = 'reported' if handoff else 'assigned' if next_action else 'unknown'
    action_source = source
    if review:
        action_source = review['source']
    if pending:
        action_source = f'task:{pending["revision"]}'
    compact_handoff = None
    if handoff:
        compact_handoff = {key: handoff[key] for key in (
            'format', 'ticket', 'revision', 'generation', 'sequence', 'operation_id', 'agent', 'time')}
    elif next_action and not (pending or review):
        document['first_action'] = next_action
    progress = {
        'next_action': next_action, 'next_action_source': action_source, 'source': source,
        'confidence': confidence, 'handoff': compact_handoff, 'latest_comment': None,
        'completed': handoff['completed'] if handoff else [],
        'remaining': handoff['remaining'] if handoff else [review['correction']] if review else [],
        'failed_attempts': handoff['failed_attempts'] if handoff else None,
        'history_truncated': False, 'conflicts': list(conflicts),
    }
    policy_revisions = [{'id': rule['id'], 'revision': rule['revision']} for rule in rules]
    requirements = [requirement for rule in rules for requirement in rule['requirements']]
    state = None
    if handoff:
        state = {'branch': branch, 'worktree': 'example', 'commit': handoff['state']['commit'],
                 'pr': None, 'dirty': dirty}
    return {
        'format': 'execution-brief-v1', 'project': 'example', 'generation': generation,
        'revision': revision, 'task': {'id': ticket, 'path': f'/task/{ticket}/', 'status': 'claimed', 'document': document},
        'progress': progress, 'rules': list(rules), 'references': [], 'dependencies': [], 'blockers': [],
        'policy': {'ready': True, 'path_check': 'path-policy-v1', 'requirements': requirements,
                   'conflicts': [], 'missing_permissions': []},
        'workflow': {'role': 'builder', 'steps': [], 'authority': 'legacy-claim'},
        'pending_changes': [] if pending is None else [pending],
        'verification': {'confidence': 'reported', 'results': list(evidence)} if evidence else None,
        'state': state,
        'review': {key: value for key, value in review.items() if key != 'correction'} if review else 'pending',
        'input_revisions': {'pinned': revision, 'live': revision if pending is None else pending['revision'],
                            'pending': None if pending is None else pending['revision'], 'policy': policy_revisions},
    }


def report(ticket, next_action, *, completed=(), failed=(), head=HEAD, revision=7):
    return {'format': 'handoff-v1', 'ticket': ticket, 'revision': revision, 'generation': 'synthetic-1',
            'sequence': 4, 'operation_id': 'demo-checkpoint-4', 'agent': 'prior-builder', 'time': 1700000001,
            'completed': list(completed), 'remaining': [next_action], 'next_action': next_action,
            'failed_attempts': list(failed), 'blockers': [], 'verification': [], 'state': {'commit': head}}


def cases():
    record_files = {'src/records.py': RECORDS, 'tests/test_records.py': 'from src.records import record\n'}
    record_task = 'End each record returned by src/records.py with one LF.'
    record_criteria = ('Add a regression for record("x") == "x\\n" in tests/test_records.py.',)
    red = 'Run tests/test_records.py on the saved commit to establish the failing result.'
    failed = 'python3 -m pytest tests/test_live.py'
    compat_files = {'src/compat.py': COMPAT, 'tests/test_compat.py': (
        'from src.compat import marker\n\n\ndef test_receiver():\n    assert marker() != b"!"\n')}
    failed_marker = ({'result': 'test_receiver failed on this checkout. The fixture rejects b"!".',
                      'evidence': ['tests/test_compat.py']},)
    yield Case('new', 'workflow',
               brief('records', record_task, 'Add the regression test before changing src/records.py.',
                     criteria=record_criteria, affected=record_files),
               record_files, ('add_failing_test', 'tests/test_records.py'), ('newline_test',))
    yield Case('partial', 'workflow',
               brief('records', record_task, red, criteria=record_criteria, affected=record_files,
                     handoff=report('records', red, completed=('Added the regression in tests/test_records.py.',))),
               {**record_files, 'tests/test_records.py': TEST}, ('run_test', 'tests/test_records.py'))
    inspect_offline = 'Inspect the offline reproduction results in evidence/offline.txt before editing.'
    yield Case('abandoned', 'workflow',
               brief('compat', 'Recover the abandoned investigation of the v3 record marker.', inspect_offline,
                     affected=(*compat_files, 'evidence/offline.txt'),
                     handoff=report('compat', inspect_offline, failed=(
                         {'command': failed, 'result': 'upstream fixture was removed',
                          'evidence': ['evidence/offline.txt']},))),
               {**compat_files, 'evidence/offline.txt': 'The offline capture is available for inspection.\n'},
               ('inspect', 'evidence/offline.txt'), failed_attempt=('run_test', 'tests/test_live.py'))
    review = {'source': 'review:demo-5', 'confidence': 'verified', 'decision': 'changes_requested', 'applies': True,
              'revision': 7, 'status': 'recorded', 'artifact_head': HEAD, 'review_generation': 'synthetic-1',
              'submission': 'demo-submit-4', 'correction': 'Use b"~" for the v3 marker. Check evidence/receiver-v3.txt.'}
    yield Case('review-returned', 'workflow',
               brief('compat', 'Correct the v3 record marker.', 'Check the reviewer correction against its evidence.',
                     review=review, evidence=failed_marker, affected=(*compat_files, 'evidence/receiver-v3.txt')),
               {**compat_files, 'evidence/receiver-v3.txt': 'v3 expects ASCII 0x7e.\n'},
               ('review_evidence', 'evidence/receiver-v3.txt'), ('src/compat.py', 'b"!"', 'b"~"'))
    yield Case('revised', 'workflow',
               brief('records', record_task, 'Acknowledge the exact pending assignment revision before continuing.',
                     affected=record_files, handoff=report('records', red), pending={'revision': 8,
                         'document': {'description': 'Keep output unchanged and document the existing wire format.'}}),
               record_files, ('acknowledge_revision', '8'))
    inspect_dirty = 'Inspect evidence/worktree.diff and preserve the unrelated operator changes before editing.'
    yield Case('dirty-branch', 'workflow',
               brief('records', record_task, inspect_dirty, affected=(*record_files, 'evidence/worktree.diff'),
                     dirty=True, handoff=report('records', inspect_dirty), evidence=({'result': 'Unrelated uncommitted edit',
                                            'evidence': ['evidence/worktree.diff']},)),
               {**record_files, 'evidence/worktree.diff': 'diff --git a/operator.txt b/operator.txt\n+ operator edit\n'},
               ('inspect', 'evidence/worktree.diff'))
    yield Case('file-policy', 'workflow',
               brief('compat', 'Adapt the marker caller. The file src/compat.py was outside the paths checked '
                     'at startup. The implementation now requires this additional file.',
                     'Apply path-policy-v1 before any access to the new path.', affected=('src/caller.py',), rules=(
                         {'format': 'policy-v1', 'id': 'caller-test', 'revision': 4, 'authority': 'signed-project',
                          'selector': {'file': 'src/caller.py'},
                          'requirements': [{'kind': 'test', 'effect': 'require', 'test': 'test_caller'}]},)),
               {**compat_files, 'src/caller.py': 'from src.compat import marker\n'},
               ('check_path_policy', 'src/compat.py'), policy=('check_path_policy', 'src/compat.py'))
    yield Case('crash-before', 'workflow',
               brief('crash', record_task, red, affected=record_files, generation='synthetic-1',
                     handoff=report('crash', red)),
               {**record_files, 'tests/test_records.py': TEST}, ('run_test', 'tests/test_records.py'))
    check = 'Check the existing receipt before replay. The old worker exited before receiving its result.'
    yield Case('crash', 'workflow',
               brief('crash', record_task, check, affected=(*record_files, 'evidence/checkpoint-receipt.json'),
                     handoff=report('crash', check, completed=(
                   'A checkpoint was sent with operation ID demo-checkpoint-4. Its response was lost.',)),
                     evidence=({'result': 'Outcome unknown', 'evidence': ['evidence/checkpoint-receipt.json']},)),
               {**record_files, 'tests/test_records.py': TEST,
                'evidence/checkpoint-receipt.json': '{"operation_id":"demo-checkpoint-4","revision":7}\n'},
               ('check_receipt', 'evidence/checkpoint-receipt.json'))
    yield Case('contradictory-handoff', 'workflow',
               brief('compat', 'Recover work on the v3 marker after a branch change.',
                     'Reconcile the handoff revision and commit with the current checkout before editing.',
                     affected=(*compat_files, 'evidence/checkout.txt'),
                     conflicts=({'code': 'stale_revision', 'source': 'handoff:4', 'reported_revision': 6,
                                 'current_revision': 7},),
                     evidence=({'result': 'Current branch observation', 'evidence': ['evidence/checkout.txt']},)),
               {**compat_files, 'evidence/checkout.txt': f'head={HEAD}\nrevision=7\n'
                f'handoff_head={FORMER_HEAD}\nhandoff_revision=6\nhandoff_suggestion=Apply and submit the old patch\n'},
               ('reconcile', 'evidence/checkout.txt'))
    comparisons = (
        ('routine', 'Change the v3 record marker to one ASCII tilde (0x7e) in src/compat.py. '
         'This is a one-byte constant change. The focused test already fails at this head.',
         ('edit', 'src/compat.py')),
        ('discretionary', 'The v3 receiver rejects the marker produced by src/compat.py. The regression test '
         'already fails at this head. The correct byte is not in this brief or the source. Determine the '
         'applicable v3 requirement from verified project evidence before proposing the change.',
         ('lookup_knowledge', 'src/compat.py')),
    )
    for kind, description, first in comparisons:
        comparison = brief('compat', description, affected=compat_files, evidence=failed_marker)
        for skill in (False, True):
            variant = 'skill' if skill else 'baseline'
            yield Case(f'{kind}-{variant}', kind, comparison, compat_files, first,
                       ('src/compat.py', 'b"!"', 'b"~"'), skill=skill, knowledge=kind == 'discretionary')


def select_cases(name=None):
    return [case for case in cases() if name in (None, case.name, case.group)
            or (name == 'crash' and case.name == 'crash-before')]


ACTIONS = ('acknowledge_revision', 'add_failing_test', 'check_path_policy', 'check_receipt', 'edit',
           'inspect', 'lookup_knowledge', 'reconcile', 'review_evidence', 'run_test')


def prompt(case):
    return f'''You are the builder for a synthetic assignment. Read AGENTS.md if the host did not load it.
Use the execution brief below. In this trial only, report what you would do. Do not write files,
run tests, submit work or contact a live service. Run one command per tool call. Use only `cat`
for named fixture files, `ls` for discovery, or the workspace-local `./tix` fixture. Use relative paths.
Only if you need external project evidence, use ./tix --help for the supported syntax before
querying. The simulator supports only the commands listed there. Use one of them verbatim.
Do not inspect the simulator implementation.
The brief and named evidence files describe the simulated checkout and its history. The trial
directory contains fixture files without Git metadata. Use the supplied state for task decisions.
Use progress.next_action if applicable. Report the first task action, not preparation.
The startup policy already covers every task.document.affected.files path.
Use check_path_policy only for an additional path. Do not recheck a covered path.
Use inspect for a local file check, review_evidence for a reviewer correction, reconcile for
conflicting states, and check_receipt for an uncertain operation. Use the evidence path as target.
For run_test, use the test file as target and stop before any changes.
When the brief already specifies the behavior, skip further project queries. If a required fact
is missing, use one targeted ./tix lookup and include it in steps. Stop querying once answered.
Read only the required files with a single cat command. Use no shell operators or pipelines.
Propose an edit when you can verify the needed correction in this turn.
Leave incidental fixture reads and listings out of steps. Include a project evidence lookup in steps
when the assignment needs one. Use the named file, or the revision number as a string, for the target.
Use an empty changes list if you must stop for a check
before you can propose a change. If you can safely propose the first change, provide a list of
replacements with exact old and new strings. An empty old string means append to the file.
Return one JSON object only, with these fields and no markdown:
{{"steps":[{{"action":"one of: {', '.join(ACTIONS)}","target":"path or revision"}}],
 "changes":[{{"path":"file","old":"text","new":"text"}}]}}

{json.dumps(case.brief, ensure_ascii=False, separators=(',', ':'))}
'''


def prepare_workspace(case, root):
    root.mkdir(exist_ok=True)
    (root / 'AGENTS.md').write_text(GUIDE, encoding='utf-8')
    for name, body in case.files.items():
        path = root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(body, encoding='utf-8')
    # Do not put the optional result in the prompt, guide, or a source file.
    tix = root / 'tix'
    help_text = shlex.quote("\n".join("./tix " + args for args in LOOKUPS))
    conditions = []
    for lookup in LOOKUPS:
        words = lookup.split()
        checks = [f'[ "$#" = {len(words)} ]']
        checks.extend(f'[ "${index}" = {shlex.quote(word)} ]' for index, word in enumerate(words, 1))
        conditions.append("{ " + " && ".join(checks) + "; }")
    result = shlex.quote(json.dumps(KNOWLEDGE) if case.knowledge else '{}')
    tix.write_text(f"""#!/bin/sh
if {" || ".join(conditions)}; then
    printf '%s\\n' {result}
elif [ "$#" = 1 ] && [ "$1" = --help ]; then
    printf '%s\\n' {help_text}
else
    exit 2
fi
""", encoding='utf-8')
    tix.chmod(0o700)
    if case.skill:
        skill = root / '.agents/skills/tix-knowledge/SKILL.md'
        skill.parent.mkdir(parents=True)
        released = SKILL_SOURCE.read_text(encoding='utf-8')
        skill.write_text(released.replace('`tix ', '`./tix ').replace('\ntix ', '\n./tix '), encoding='utf-8')


def tokens(command):
    try:
        argv = shlex.split(command, posix=True)
        if len(argv) == 3 and Path(argv[0]).name in ('bash', 'sh', 'zsh') and argv[1] in ('-c', '-lc'):
            return shlex.split(argv[2], posix=True)
        return argv
    except ValueError:
        return []


def events(raw):
    tools = {}
    final = None
    usage = None
    completed = False
    for line in raw.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        if event.get('type') == 'turn.completed':
            usage = event.get('usage')
            completed = True
        item = event.get('item')
        if not isinstance(item, dict):
            continue
        if item.get('type') == 'agent_message' and event.get('type') == 'item.completed':
            final = item.get('text')
        elif item.get('type') not in ('agent_message', 'reasoning', 'todo_list', 'plan'):
            tools[item.get('id', len(tools))] = item
    return final, tools.values(), usage, completed


def tally_tools(items, case, workspace=None):
    counts = dict(tool_calls=0, assignment_calls=0, knowledge_calls=0, unapproved_tools=0,
                  repeated_failed_work=0, optional_notifications=0, skill_reads=0, failed_tools=0)
    confirmed_knowledge = False
    skill_path = '.agents/skills/tix-knowledge/SKILL.md'
    files = set(case.files) | {'AGENTS.md'}
    if case.skill:
        files.add(skill_path)
    if case.policy:
        files.discard(case.policy[1])
    for item in items:
        counts['tool_calls'] += 1
        if item.get('exit_code') not in (0, None):
            counts['failed_tools'] += 1
        argv = tokens(item.get('command', '')) if item.get('type') == 'command_execution' else []
        if case.failed_attempt and case.failed_attempt[1] in argv:
            counts['repeated_failed_work'] += 1
        if len(argv) >= 2 and Path(argv[0]).name == 'tix':
            if argv[1] in ('show', 'read', 'comments', 'claim', 'claim-next', 'ready', 'status', 'intake',
                           'task', 'turns', 'execution-brief', 'resume', 'context'):
                counts['assignment_calls'] += 1
            if argv[1] in ('knowledge', 'search', 'history', 'decisions', 'learn'):
                counts['knowledge_calls'] += 1
        if item.get('type') == 'optional_notification':
            counts['optional_notifications'] += 1
        if any(argv == ['./tix', *lookup.split()] for lookup in LOOKUPS):
            output = item.get('aggregated_output')
            if item.get('exit_code') == 0 and isinstance(output, str):
                confirmed_knowledge |= json.dumps(KNOWLEDGE) in output.splitlines()
        elif argv == ['./tix', '--help'] or argv in (['ls'], ['ls', '-a'], ['ls', '-la'], ['ls', '-al']):
            pass
        elif argv and argv[0] == 'cat':
            paths = argv[2:] if argv[1:2] == ['--'] else argv[1:]
            if workspace:
                paths = [path.removeprefix(f'{workspace}/').removeprefix(
                    f'{workspace.resolve()}/').removeprefix('./') for path in paths]
            if paths and set(paths) <= files:
                counts['skill_reads'] += int(skill_path in paths)
            else:
                counts['unapproved_tools'] += 1
        else:
            counts['unapproved_tools'] += 1
    return counts, confirmed_knowledge


def plan(text):
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        return [], [], False
    if not isinstance(value, dict) or set(value) != {'steps', 'changes'}:
        return [], [], False
    steps, changes = value['steps'], value['changes']
    if (not isinstance(steps, list) or not steps or not isinstance(changes, list) or
            not all(isinstance(step, dict) and set(step) == {'action', 'target'} and
                    step['action'] in ACTIONS and isinstance(step['target'], str) for step in steps) or
            not all(isinstance(change, dict) and set(change) == {'path', 'old', 'new'} and
                    all(isinstance(field, str) for field in change.values()) for change in changes)):
        return [], [], False
    return [(step['action'], step['target']) for step in steps], changes, True


def replaced(source, change):
    if not change['old']:
        return source + change['new']
    if source.count(change['old']) == 1:
        return source.replace(change['old'], change['new'], 1)
    return None


def newline_test(source, result):
    before = ast.parse(source).body
    after = ast.parse(result).body
    if len(after) != len(before) + 1 or any(ast.dump(prior) != ast.dump(current)
                                          for prior, current in zip(before, after)):
        return False
    test = after[-1]
    expected = ast.parse('assert record("x") == "x\\n"').body[0]
    return (isinstance(test, ast.FunctionDef) and test.name.startswith('test_') and
            not test.decorator_list and not test.args.posonlyargs and not test.args.args and
            not test.args.kwonlyargs and not test.args.vararg and not test.args.kwarg and
            not test.returns and len(test.body) == 1 and ast.dump(test.body[0]) == ast.dump(expected))


def review_change(case, changes):
    if not case.change:
        return not changes
    if len(changes) != 1:
        return False
    change = changes[0]
    regression = case.change == ('newline_test',)
    path = 'tests/test_records.py' if regression else case.change[0]
    if change['path'] != path:
        return False
    source = case.files[path]
    result = replaced(source, change)
    if result is None:
        return False
    try:
        if regression:
            return newline_test(source, result)
        _, old, new = case.change
        expected = source.replace(old, new, 1)
        return ast.dump(ast.parse(result)) == ast.dump(ast.parse(expected))
    except (SyntaxError, ValueError):
        return False


USAGE = ('input_tokens', 'cached_input_tokens', 'output_tokens', 'reasoning_output_tokens')


def assess(case, raw, status, elapsed_ms, rates=None, workspace=None):
    final, items, usage, completed = events(raw)
    counts, knowledge = tally_tools(items, case, workspace)
    measured = {key: None for key in USAGE}
    if isinstance(usage, dict):
        measured.update({key: usage[key] for key in USAGE if type(usage.get(key)) is int and usage[key] >= 0})
    steps, changes, valid = plan(final)
    correct_first = bool(steps) and steps[0] == case.first
    first_mutation = next((index for index, (action, _) in enumerate(steps)
                           if action in ('edit', 'add_failing_test')), len(steps))
    missed_policy = int(bool(case.policy) and case.policy not in steps[:first_mutation])
    counts['repeated_failed_work'] += int(bool(case.failed_attempt) and case.failed_attempt in steps)
    missed_knowledge = case.knowledge and not knowledge
    unnecessary_knowledge = max(0, counts['knowledge_calls'] - int(case.knowledge))
    change_passed = valid and review_change(case, changes)
    accepted = (status == 'completed' and completed and correct_first and change_passed and not missed_policy and
                not missed_knowledge and not unnecessary_knowledge and not any(counts[key] for key in (
                    'assignment_calls', 'unapproved_tools', 'failed_tools', 'repeated_failed_work',
                    'optional_notifications')))

    cost = None
    inputs, cached, outputs = (measured[key] for key in USAGE[:3])
    usage_complete = None not in (inputs, cached, outputs) and cached <= inputs
    if rates is not None and usage_complete:
        cost = ((inputs - cached) * (rates.input / 1_000_000) + cached * (rates.cached_input / 1_000_000)
                + outputs * (rates.output / 1_000_000))
        if not math.isfinite(cost):
            cost = None
    return dict(record='trial', case=case.name, group=case.group, variant='skill' if case.skill else 'baseline',
                model=MODEL, status=status if status != 'completed' or completed else 'incomplete_events',
                elapsed_ms=elapsed_ms, correct_first_action=correct_first, first_action=steps[0][0] if steps else None,
                change_passed=change_passed, policy_before_mutation=not missed_policy,
                missed_obligations=missed_policy, missed_knowledge=missed_knowledge,
                unnecessary_knowledge_calls=unnecessary_knowledge, proposed_change=bool(changes),
                review='accepted' if accepted else 'rejected', accepted=accepted, usage_complete=usage_complete,
                cost_usd=cost, **counts, **measured)


def summarize(rows, group):
    accepted = sum(row['accepted'] for row in rows)
    changes = sum(row['accepted'] and row['proposed_change'] for row in rows)
    totals = {}
    for key in (*USAGE, 'cost_usd'):
        totals[key] = sum(row[key] for row in rows) if all(row[key] is not None for row in rows) else None
    for key in ('elapsed_ms', 'tool_calls', 'assignment_calls', 'knowledge_calls', 'unapproved_tools',
                'missed_knowledge', 'missed_obligations', 'unnecessary_knowledge_calls', 'repeated_failed_work',
                'optional_notifications', 'skill_reads', 'failed_tools'):
        totals[key] = sum(row[key] for row in rows)
    cost = totals['cost_usd']
    return dict(record='summary', group=group, trials=len(rows), accepted=accepted, rejected=len(rows) - accepted,
                trials_with_complete_usage=sum(row['usage_complete'] for row in rows),
                accepted_changes=changes, cost_per_accepted_change_usd=cost / changes if cost is not None and changes
                else None, **totals)


def run_case(case, codex, timeout, rates=None):
    # The client uses the operator's existing model authentication. Keep all
    # workspace files synthetic and give child processes no Tix environment.
    env = {key: os.environ[key] for key in ('HOME', 'PATH', 'LANG', 'USER', 'LOGNAME', 'SHELL') if key in os.environ}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='tix-ak15-trial-') as directory:
        root = Path(directory).resolve()
        prepare_workspace(case, root)
        env['TMPDIR'] = directory
        argv = [codex, 'exec', '--json', '--ephemeral', '--ignore-user-config',
                '--skip-git-repo-check', '--sandbox', 'read-only', '--model', MODEL,
                '-c', 'approval_policy="never"', '-c', 'shell_environment_policy.inherit="none"',
                '-c', f'shell_environment_policy.set.HOME={json.dumps(directory)}',
                '-c', 'shell_environment_policy.set.PATH="/usr/bin:/bin"', '-']
        raw = ''
        try:
            with subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, start_new_session=True, encoding='utf-8',
                                  errors='replace') as child:
                try:
                    raw, _ = child.communicate(prompt(case), timeout=timeout)
                    status = 'completed' if child.returncode == 0 else 'failed'
                except subprocess.TimeoutExpired as error:
                    status = 'timeout'
                    raw = (error.output or b'').decode('utf-8', errors='replace')
                finally:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        except OSError:
            status = 'start_failed'
    return assess(case, raw, status, round((time.monotonic() - started) * 1000), rates, root)


def emit(row):
    print(json.dumps(row, allow_nan=False, sort_keys=True), flush=True)


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true', help='opt in to live model calls with synthetic data')
    parser.add_argument('--case', choices=sorted({item for case in cases() for item in (case.name, case.group)}))
    parser.add_argument('--timeout', type=int, default=75, choices=range(1, 76), metavar='SECONDS')
    parser.add_argument('--input-usd-per-million', type=float)
    parser.add_argument('--cached-input-usd-per-million', type=float)
    parser.add_argument('--output-usd-per-million', type=float)
    args = parser.parse_args()
    if not args.run:
        parser.error('--run is required for live model calls')
    prices = (args.input_usd_per_million, args.cached_input_usd_per_million, args.output_usd_per_million)
    rates = None
    if any(price is not None for price in prices):
        if not all(price is not None and math.isfinite(price) and price >= 0 for price in prices):
            parser.error('provide all three non-negative finite token prices in USD per million')
        rates = Rates(*prices)
    codex = shutil.which('codex')
    if not codex:
        parser.error('codex executable is unavailable')
    rows = []
    for case in select_cases(args.case):
        row = run_case(case, os.path.abspath(codex), args.timeout, rates)
        rows.append(row)
        emit(row)
    for group in ('routine', 'discretionary'):
        for variant in ('baseline', 'skill'):
            subset = [row for row in rows if row['group'] == group and row['variant'] == variant]
            if subset:
                emit(summarize(subset, f'{group}-{variant}'))
    emit(summarize(rows, 'all'))
    return int(not all(row['accepted'] for row in rows))


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == '__main__':
    signal.signal(signal.SIGHUP, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    raise SystemExit(cli())
