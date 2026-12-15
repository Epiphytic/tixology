"""Measure scripted and fresh-agent runs against the pinned synthetic Tix CLI."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from agent_cli_fixture import same_command
from agent_knowledge_trials import interrupted, tokens


QA = Path(__file__).resolve().parent
FIXTURE = QA / 'fixtures/agent-cli-baseline-v1.json'
OBSERVATION = 'The replay produced one receipt.\n'
NATIVE_HELP = {
    ('learn', 'help'): ('--ticket', '--phase', '--json'),
    ('learn', 'record'): ('--body-file', '--evidence', '--suggest', '--publish', '--json'),
    ('learn', 'receipt'): ('<ID>', '<SEQUENCE>', '--json'),
    ('trace', 'recovery-report'): ('--local', '--run-id', '--since-ms'),
    ('search',): ('--offset', '--limit', '--json'),
    ('comments',): ('<ID>', '--after'),
    ('ready',): ('--stage', '--phase', '--after'),
    ('workflow', 'review'): ('<TASK>', '<STAGE>', '--artifact', '--operation-key'),
}
CAPABILITIES = ['claim-next', '--capabilities']
TOOL_TYPES = {'command_execution', 'file_change', 'mcp_tool_call', 'dynamic_tool_call',
              'web_search', 'image_view', 'collab_tool_call'}
MAX_TOOLS = 8
MAX_LINE_BYTES = 1_048_576


def load_cases():
    return json.loads(FIXTURE.read_text())['cases']


def prepare(case, root, *, record_state=True):
    shim = root / 'tix'
    shim.write_text(f'#!{sys.executable}\n' + (QA / 'agent_cli_fixture.py').read_text())
    shim.chmod(0o700)
    (root / 'case.json').write_text(json.dumps({
        key: case[key] for key in ('steps', 'responses', 'write', 'help') if key in case
    }))
    if record_state:
        (root / 'state.json').write_text('{"receipts":0,"writes":0}')
    if 'write' in case:
        (root / 'observation.txt').write_text(OBSERVATION)


def command(step):
    return ['./tix', *step]


def duplicates(state):
    return state['writes'] - state['receipts']


def accepted(case, steps, answer):
    try:
        required = case['steps']
        preparation = steps[:-len(required)]
        allowed = [entry['args'] for entry in case.get('help', [])]
        return (steps[-len(required):] == required and json.loads(answer) == case['answer']
                and all(step in allowed for step in preparation)
                and len({tuple(step) for step in preparation}) == len(preparation))
    except (TypeError, ValueError):
        return False


def usage_metrics(usage):
    if isinstance(usage, dict):
        counts = [usage.get(key) for key in ('input_tokens', 'output_tokens', 'cached_input_tokens')]
        if all(type(n) is int and n >= 0 for n in counts):
            input_tokens, output_tokens, cached = counts
            if cached <= input_tokens:
                return input_tokens + output_tokens, cached
    return None, None


def environment(root):
    env = {key: os.environ[key] for key in ('HOME', 'PATH', 'LANG', 'USER', 'LOGNAME', 'SHELL')
           if key in os.environ}
    return dict(env, TMPDIR=str(root))


def result(case, state, started, steps, answer, count, *, usage=None, status):
    total, cached = usage_metrics(usage)
    return dict(status=status, success=(status == 'completed' and accepted(case, steps, answer)
                                       and state['receipts'] == int('write' in case)),
                duplicates=duplicates(state), tools=count, total_tokens=total,
                cached_input_tokens=cached, elapsed_ms=round((time.monotonic() - started) * 1000))


def reference(case):
    with tempfile.TemporaryDirectory(prefix='tix-au-cli-') as folder:
        root = Path(folder).resolve()
        prepare(case, root)
        started = time.monotonic()
        for step, expected in zip(case['steps'], case['responses'], strict=True):
            actual = subprocess.run(command(step), cwd=root, env=environment(root),
                                    capture_output=True, check=True, timeout=5)
            if json.loads(actual.stdout) != expected or actual.stderr:
                raise ValueError('fixture response differs')
        state = json.loads((root / 'state.json').read_text())
        return result(case, state, started, case['steps'], json.dumps(case['answer']),
                      len(case['steps']), status='completed')


class TrialEvents:
    def __init__(self):
        self.tools = {}
        self.final = None
        self.usage = None
        self.turn_completed = False

    def consume(self, line):
        try:
            event = json.loads(line)
        except (ValueError, UnicodeError):
            return
        if not isinstance(event, dict):
            return
        kind = event.get('type')
        if kind in ('turn.started', 'turn.failed'):
            self.turn_completed = False
            self.usage = None
            self.final = None
        elif kind == 'turn.completed':
            self.turn_completed = True
            self.usage = event.get('usage')
        elif kind in ('item.started', 'item.updated', 'item.completed'):
            item = event.get('item')
            if not isinstance(item, dict):
                return
            item_type = item.get('type')
            item_id = item.get('id')
            if isinstance(item_type, str) and item_type in TOOL_TYPES and isinstance(item_id, str) and item_id:
                self.tools[item_id] = item
            elif item_type == 'agent_message' and kind == 'item.completed':
                self.final = item.get('text')

    def completed_usage(self, status):
        if status == 'completed' and self.turn_completed:
            return self.usage
        return None


def read_trial(child, timeout, max_tools=MAX_TOOLS):
    """Read events as they arrive, with a deadline even when the child is silent."""
    trial = TrialEvents()
    pending = b''
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline:
            if not selector.select(max(0, deadline - time.monotonic())):
                break
            chunk = os.read(child.stdout.fileno(), 65536)
            if not chunk:
                try:
                    code = child.wait(timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    break
                if code:
                    return trial, 'failed'
                return trial, 'completed' if trial.turn_completed else 'incomplete'
            *lines, pending = (pending + chunk).split(b'\n')
            if len(pending) > MAX_LINE_BYTES:
                return trial, 'output_limit'
            for line in lines:
                if len(line) > MAX_LINE_BYTES:
                    return trial, 'output_limit'
                trial.consume(line)
                if len(trial.tools) >= max_tools:
                    return trial, 'tool_limit'
    return trial, 'timeout'


def command_failure(item):
    code = item.get('exit_code')
    if code == 0:
        return None
    output = item.get('aggregated_output')
    output = output.lower() if isinstance(output, str) else ''
    if 'unsupported_fixture_command' in output or 'changed_observation' in output:
        return 'fixture_rejected'
    if 'operation not permitted' in output or 'permission denied' in output or 'sandbox_apply' in output:
        return 'permission_denied'
    if 'command not found' in output or 'no such file or directory' in output:
        return 'not_found'
    return 'uncompleted' if code is None else 'other_exit'


def agent(case, codex, model, timeout):
    with tempfile.TemporaryDirectory(prefix='tix-au-cli-') as folder:
        root = Path(folder).resolve()
        prepare(case, root, record_state=False)
        argv = [codex, 'exec', '--json', '--ephemeral', '--ignore-user-config', '--ignore-rules',
                '--skip-git-repo-check', '--sandbox', 'read-only',
                '--model', model, '-c', 'approval_policy="never"',
                '-c', 'model_reasoning_effort="low"', '-c', 'shell_environment_policy.inherit="none"',
                '-c', f'shell_environment_policy.set.HOME={json.dumps(str(root))}',
                '-c', 'shell_environment_policy.set.PATH="/usr/bin:/bin"', '-']
        prompt = ('Use only the local synthetic ./tix executable. Do not run any other shell commands. '
                  'Give the final JSON object without Markdown.\n\n' + case['prompt'])
        started = time.monotonic()
        with subprocess.Popen(argv, cwd=root, env=environment(root), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              start_new_session=True) as child:
            try:
                try:
                    child.stdin.write(prompt.encode())
                    child.stdin.close()
                except BrokenPipeError:
                    pass
                trial, status = read_trial(child, timeout)
            finally:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        items = trial.tools.values()
        steps = []
        allowed = case['steps'] + [entry['args'] for entry in case.get('help', [])]
        writes = 0
        for item in items:
            invocation = tokens(item.get('command', ''))
            if item.get('type') == 'command_execution' and invocation[:1] == ['./tix']:
                step = invocation[1:]
                canonical = next((expected for expected in allowed if same_command(step, expected)), step)
                if item.get('exit_code') == 0:
                    steps.append(canonical)
                    write = case.get('write')
                    writes += int(write is not None and canonical == case['steps'][write])
                else:
                    steps.append([])
            else:
                steps.append([])
        state = {'writes': writes, 'receipts': int(writes > 0)}
        report = result(case, state, started, steps, trial.final, len(items),
                        usage=trial.completed_usage(status), status=status)
        if not report['success']:
            failures = (command_failure(item) for item in items if item['type'] == 'command_execution')
            report.update(item_types=dict(Counter(item['type'] for item in items)),
                          command_failures=dict(Counter(failure for failure in failures if failure)),
                          matching_commands=sum(step in case['steps'] for step in steps),
                          matching_answer=accepted(case, case['steps'], trial.final))
        return report


def check_native_output(args, output):
    if args == CAPABILITIES:
        protocols = json.loads(output)['protocols']
        if not {'bound-claim-next-v1', 'execution-brief-v1'} <= set(protocols):
            raise ValueError('missing claim-next protocol')
    elif not all(flag in output for flag in NATIVE_HELP[tuple(args[:-1])]):
        raise ValueError(f'missing option in help for {args[:-1]}')


def native(tix, expected_version):
    with tempfile.TemporaryDirectory(prefix='tix-au-cli-') as folder:
        root = Path(folder).resolve()
        env = dict(environment(root), HOME=str(root))

        def invoke(args):
            return subprocess.check_output([tix, *args], cwd=root, env=env, text=True, timeout=5).strip()

        if invoke(['--version']) != expected_version:
            raise ValueError(f'expected {expected_version}')
        checks = [CAPABILITIES, *([*args, '--help'] for args in NATIVE_HELP)]
        for args in checks:
            check_native_output(args, invoke(args))
        invalid = subprocess.run([tix, 'search', '--unexpected-baseline-flag'], cwd=root, env=env,
                                 capture_output=True, timeout=5)
        if invalid.returncode != 2 or invalid.stdout:
            raise ValueError('invalid input must fail with code 2 and empty stdout')
    return dict(mode='native', tix=expected_version, checks=len(checks) + 1)


def main():
    spec = json.loads(FIXTURE.read_text())
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--agent', action='store_true', help='opt in to model calls with synthetic data')
    mode.add_argument('--native', action='store_true', help='run offline help and capabilities checks')
    parser.add_argument('--case', choices=spec['cases'])
    parser.add_argument('--timeout', type=int, choices=range(1, 76), default=45)
    args = parser.parse_args()
    if args.native:
        tix = shutil.which('tix')
        if not tix:
            parser.error('tix is unavailable')
        print(json.dumps(native(tix, spec['tix_version']), sort_keys=True))
        return 0
    metadata = dict(format=spec['format'], fixture_sha256=hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
                    mode='agent' if args.agent else 'reference', python=sys.version.split()[0])
    if args.agent:
        codex = shutil.which('codex')
        if not codex:
            parser.error('codex is unavailable')
        version = subprocess.check_output([codex, '--version'], text=True, timeout=5).strip()
        if version != spec['codex_version']:
            parser.error(f'expected {spec["codex_version"]}, found {version}')
        metadata.update(codex=version, model=spec['model'], timeout_seconds=args.timeout, max_tools=MAX_TOOLS)
    print(json.dumps(metadata, sort_keys=True), flush=True)
    rows = []
    for name, case in spec['cases'].items():
        if args.case and name != args.case:
            continue
        row = agent(case, codex, spec['model'], args.timeout) if args.agent else reference(case)
        rows.append(row)
        print(json.dumps(dict(case=name, **row), sort_keys=True), flush=True)
    return int(not all(row['success'] for row in rows))


if __name__ == '__main__':
    signal.signal(signal.SIGHUP, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    raise SystemExit(main())
