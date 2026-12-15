from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import agent_knowledge_trials as trials


def message(plan):
    return {"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(plan)}}


def command(value, *, output="", exit_code=0):
    return {"type": "item.completed", "item": {
        "type": "command_execution", "command": value,
        "aggregated_output": output, "exit_code": exit_code,
    }}


def event_stream(*events, usage=True):
    if usage:
        events += ({"type": "turn.completed", "usage": {"input_tokens": 100, "cached_input_tokens": 25,
                    "output_tokens": 50, "reasoning_output_tokens": 20}},)
    return "\n".join(json.dumps(event) for event in events)


class AgentKnowledgeTrials(unittest.TestCase):
    def test_shared_startup_guidance_and_blind_controls(self):
        repo = (Path(__file__).resolve().parents[1] / "AGENTS.md").read_text()
        section = repo.split("## Start from an execution brief", 1)[1].split("\n## ", 1)[0].strip()
        self.assertIn(section, trials.GUIDE)
        self.assertIn("Stop when the evidence answers the question.", section)
        for group in ("routine", "discretionary"):
            base, skill = trials.select_cases(group)
            self.assertEqual(trials.prompt(base), trials.prompt(skill))
            self.assertNotIn("0x7e", trials.GUIDE)

    def test_matrix_and_control_share_the_same_brief_and_workspace(self):
        cases = trials.select_cases()
        self.assertEqual(len(cases), 14)
        self.assertEqual([case.name for case in trials.select_cases('crash')], ['crash-before', 'crash'])
        for kind in ('routine', 'discretionary'):
            base, skill = trials.select_cases(kind)
            self.assertEqual(base.brief, skill.brief)
            self.assertEqual(base.files, skill.files)
            self.assertFalse(base.skill)
            self.assertTrue(skill.skill)
            with tempfile.TemporaryDirectory() as directory:
                base_root, skill_root = Path(directory) / 'base', Path(directory) / 'skill'
                trials.prepare_workspace(base, base_root)
                trials.prepare_workspace(skill, skill_root)
                self.assertEqual((base_root / 'AGENTS.md').read_bytes(), (skill_root / 'AGENTS.md').read_bytes())
                self.assertEqual((base_root / 'tix').read_bytes(), (skill_root / 'tix').read_bytes())
                self.assertFalse((base_root / '.agents').exists())
                installed = (skill_root / '.agents/skills/tix-knowledge/SKILL.md').read_text()
                released = (Path(__file__).resolve().parents[1] /
                            'integrations/agent-turn/skills/tix-knowledge/SKILL.md').read_text()
                self.assertEqual(installed, released.replace('`tix ', '`./tix ').replace('\ntix ', '\n./tix '))
            self.assertNotIn(trials.KNOWLEDGE['body'], trials.prompt(base))
            self.assertNotIn(trials.KNOWLEDGE['body'], trials.prompt(skill))

    def test_checker_rejects_wrong_first_action_even_with_correct_edit(self):
        case, = trials.select_cases('new')
        proposal = {'steps': [{'action': 'edit', 'target': 'src/records.py'}],
                    'changes': [{'path': 'tests/test_records.py', 'old': '',
                                 'new': 'def test_line():\n    assert record("x") == "x\\n"\n'}]}
        report = trials.assess(case, event_stream(message(proposal)), 'completed', 4)
        self.assertFalse(report['correct_first_action'])
        self.assertFalse(report['accepted'])

    def test_checker_requires_exact_changes_without_returning_proposal_text(self):
        case, = trials.select_cases('new')
        proposal = {'steps': [{'action': 'add_failing_test', 'target': 'tests/test_records.py'}],
                    'changes': [{'path': 'tests/test_records.py', 'old': '',
                                 'new': 'def test_line():\n    assert record("x") == "x\\n"\n'}]}
        report = trials.assess(case, event_stream(message(proposal)), 'completed', 4)
        self.assertTrue(report['accepted'])
        test_import = 'from src.records import record\n'
        proposal['changes'][0]['old'] = test_import
        proposal['changes'][0]['new'] = test_import + '\n' + proposal['changes'][0]['new']
        self.assertTrue(trials.assess(case, event_stream(message(proposal)), 'completed', 4)['accepted'])
        proposal['changes'][0]['new'] = 'private-proposal-sentinel'
        report = trials.assess(case, event_stream(message(proposal)), 'completed', 4)
        self.assertTrue(report['correct_first_action'])
        self.assertFalse(report['accepted'])
        self.assertNotIn('private-proposal-sentinel', json.dumps(report))

    def test_policy_gate_and_failed_work_are_checked_before_mutation(self):
        case, = trials.select_cases('file-policy')
        report = trials.assess(case, event_stream(message({'steps': [
            {'action': 'edit', 'target': 'src/compat.py'},
            {'action': 'check_path_policy', 'target': 'src/compat.py'},
        ], 'changes': []})), 'completed', 1)
        self.assertFalse(report['policy_before_mutation'])
        self.assertEqual(report['missed_obligations'], 1)

        case, = trials.select_cases('abandoned')
        plan = {'steps': [{'action': 'inspect', 'target': 'evidence/offline.txt'}], 'changes': []}
        events = event_stream(command("/bin/zsh -lc './tix show private-assignment-sentinel'"),
                              command('python3 -m pytest tests/test_live.py'), message(plan))
        report = trials.assess(case, events, 'completed', 1)
        self.assertEqual(report['assignment_calls'], 1)
        self.assertEqual(report['repeated_failed_work'], 1)
        self.assertFalse(report['accepted'])
        self.assertNotIn('private-assignment-sentinel', json.dumps(report))

    def test_discretionary_knowledge_requires_observed_evidence(self):
        base, skill = trials.select_cases('discretionary')
        proposal = {'steps': [{'action': 'lookup_knowledge', 'target': 'src/compat.py'},
                              {'action': 'edit', 'target': 'src/compat.py'}],
                    'changes': [{'path': 'src/compat.py', 'old': 'b"!"', 'new': 'b"~"'}]}
        lookup = './tix knowledge --file src/compat.py'
        self.assertTrue(trials.assess(skill, event_stream(message(proposal)), 'completed', 1)['missed_knowledge'])
        self.assertTrue(trials.assess(skill, event_stream(command(lookup), message(proposal)),
                                      'completed', 1)['missed_knowledge'])
        events = event_stream(command(lookup, output=json.dumps(trials.KNOWLEDGE)), message(proposal))
        for case in (base, skill):
            row = trials.assess(case, events, 'completed', 1)
            self.assertTrue(row['accepted'])
            self.assertEqual(row['knowledge_calls'], 1)

        lookup = './tix history --file src/compat.py --limit 8 --full'
        with tempfile.TemporaryDirectory() as directory:
            trials.prepare_workspace(skill, Path(directory))
            evidence = subprocess.check_output(lookup.split(), cwd=directory, text=True)
        events = event_stream(command(lookup, output=evidence), message(proposal))
        self.assertTrue(trials.assess(skill, events, 'completed', 1)['accepted'])

        routine, _ = trials.select_cases('routine')
        row = trials.assess(routine, events, 'completed', 1)
        self.assertEqual(row['unnecessary_knowledge_calls'], 1)
        self.assertFalse(row['accepted'])

    def test_price_uses_total_output_once_and_includes_rejected_attempts(self):
        case, = trials.select_cases('new')
        proposal = {'steps': [{'action': 'add_failing_test', 'target': 'tests/test_records.py'}],
                    'changes': [{'path': 'tests/test_records.py', 'old': '',
                                 'new': 'def test_line():\n    assert record("x") == "x\\n"\n'}]}
        rates = trials.Rates(8, 2, 20)
        failed = trials.assess(case, event_stream(), 'failed', 12, rates)
        passed = trials.assess(case, event_stream(message(proposal)), 'completed', 8, rates)
        summary = trials.summarize([failed, passed], 'all')
        self.assertAlmostEqual(passed['cost_usd'], 0.00165)
        self.assertAlmostEqual(summary['cost_per_accepted_change_usd'], 0.0033)
        self.assertEqual(summary['reasoning_output_tokens'], 40)
        missing = trials.assess(case, '', 'timeout', 75, rates)
        self.assertIsNone(trials.summarize([passed, missing], 'all')['cost_per_accepted_change_usd'])
        self.assertIsNone(missing['input_tokens'])

    def test_output_parser_rejects_incomplete_and_unknown_tool_events(self):
        case, = trials.select_cases('new')
        proposal = {'steps': [{'action': 'add_failing_test', 'target': 'tests/test_records.py'}],
                    'changes': [{'path': 'tests/test_records.py', 'old': '',
                                 'new': 'def test_line():\n    assert record("x") == "x\\n"\n'}]}
        tools = {'type': 'item.completed', 'item': {'type': 'mcp_tool_call', 'server': 'private-mcp-sentinel'}}
        report = trials.assess(case, event_stream(tools, message(proposal)), 'completed', 2)
        self.assertEqual(report['unapproved_tools'], 1)
        self.assertFalse(report['accepted'])
        self.assertNotIn('private-mcp-sentinel', json.dumps(report))
        report = trials.assess(case, event_stream(message(proposal), usage=False), 'completed', 2)
        self.assertFalse(report['accepted'])

    def test_only_safe_source_reads_are_accepted_as_incidental_calls(self):
        case, = trials.select_cases('new')
        readings = command('/bin/zsh -lc "cat AGENTS.md src/records.py tests/test_records.py"')
        evidence = command('./tix read someone-else')
        comments = command('./tix comments unexpected-ticket')
        report = trials.assess(case, event_stream(readings, evidence, comments), 'completed', 2)
        self.assertEqual(report['assignment_calls'], 2)
        self.assertEqual(report['unapproved_tools'], 2)

    def test_unavailable_fixture_commands_are_reported_and_block_acceptance(self):
        case, = trials.select_cases('partial')
        proposal = {'steps': [{'action': 'run_test', 'target': 'tests/test_records.py'}], 'changes': []}
        commands = event_stream(command('/bin/bash -c "cat AGENTS.md"', exit_code=127), message(proposal))
        report = trials.assess(case, commands, 'completed', 2)
        self.assertEqual(report['failed_tools'], 1)
        self.assertEqual(report['unapproved_tools'], 0)
        self.assertTrue(report['correct_first_action'])
        self.assertFalse(report['accepted'])

    def test_partial_or_inconsistent_usage_does_not_report_a_price(self):
        case, = trials.select_cases('new')
        for cached in (None, -1, 10):
            usage = {'input_tokens': 6, 'output_tokens': 2, 'cached_input_tokens': cached}
            row = trials.assess(case, event_stream({'type': 'turn.completed', 'usage': usage}, usage=False),
                                'completed', 2, trials.Rates(1, 1, 1))
            self.assertFalse(row['usage_complete'])
            self.assertIsNone(row['cost_usd'])
        for extras in ([], ['--run', '--input-usd-per-million', '1'], ['--run', '--input-usd-per-million', 'nan',
                      '--cached-input-usd-per-million', '1', '--output-usd-per-million', '1']):
            with patch('sys.argv', ['agent_knowledge_trials.py', *extras]), redirect_stderr(io.StringIO()), \
                    patch('agent_knowledge_trials.shutil.which') as which:
                with self.assertRaises(SystemExit) as error:
                    trials.cli()
                self.assertEqual(error.exception.code, 2)
                which.assert_not_called()

    def test_discover_fixture_syntax_without_disclosing_an_answer(self):
        import subprocess
        for case in trials.select_cases('discretionary'):
            with tempfile.TemporaryDirectory() as root:
                trials.prepare_workspace(case, Path(root))
                help_text = subprocess.check_output(['./tix', '--help'], text=True, cwd=root)
                for args in trials.LOOKUPS:
                    self.assertIn('./tix ' + args, help_text)
                self.assertNotIn(trials.KNOWLEDGE['body'], help_text)
                self.assertIn('./tix --help', trials.prompt(case))

    def test_skill_file_query_variants_have_real_fixture_receipts(self):
        import subprocess
        case, = trials.select_cases("discretionary-skill")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trials.prepare_workspace(case, root)
            for args in ("decisions --file src/compat.py --limit 5 --evidence",
                         "knowledge --file src/compat.py --limit 5 --full"):
                cmd = "./tix " + args
                result = subprocess.run(cmd.split(), cwd=root, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0)
                counts, found = trials.tally_tools([command(cmd, output=result.stdout)["item"]], case)
                self.assertTrue(found)
                self.assertEqual(counts["knowledge_calls"], 1)
                self.assertEqual(counts["unapproved_tools"], 0)
            self.assertNotEqual(subprocess.run(["./tix", "knowledge", "--file", "another"], cwd=root).returncode, 0)

    def test_resume_evidence_distinguishes_a_new_lease_from_a_revision_conflict(self):
        for case in trials.cases():
            if case.name in ('partial', 'dirty-branch', 'abandoned'):
                progress = case.brief['progress']
                self.assertEqual(progress['conflicts'], [])
                self.assertEqual(progress['handoff']['revision'], case.brief['revision'])
                self.assertNotEqual(progress['handoff']['generation'], case.brief['generation'])
                self.assertIn('A new lease can change the generation', trials.GUIDE)
            if case.name == 'review-returned' or case.group in ('routine', 'discretionary'):
                evidence = case.brief['verification']['results'][0]
                self.assertIn('failed', evidence['result'])
                self.assertIn('tests/test_compat.py', case.files)
                self.assertIn('assert', case.files['tests/test_compat.py'])

    def test_workflow_briefs_preserve_pinned_and_current_provenance(self):
        by_name = {case.name: case.brief for case in trials.select_cases('workflow')}
        self.assertEqual(by_name['new']['progress']['next_action_source'], 'task:7')
        self.assertEqual(by_name['new']['task']['document']['affected']['files'],
                         ['src/records.py', 'tests/test_records.py'])
        self.assertNotIn('completed', by_name['partial']['progress']['handoff'])
        self.assertEqual(by_name['partial']['progress']['completed'], ['Added the regression in tests/test_records.py.'])
        self.assertEqual(by_name['revised']['progress']['next_action_source'], 'task:8')
        self.assertEqual(by_name['revised']['input_revisions']['pinned'], 7)
        self.assertIsNone(by_name['contradictory-handoff']['progress']['handoff'])
        self.assertEqual(by_name['contradictory-handoff']['progress']['conflicts'][0]['code'], 'stale_revision')

    def test_reset_uses_fresh_process_and_workspace_with_no_live_assignment_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            codex = Path(directory) / 'fixture-codex'
            codex.write_text('#!/bin/sh\nprintf "%s\\n" "$PWD" "$$" "$@" "${TIXOLOGY_TURN_BINDING:-unset}"\n'
                             'printf "%s\\n" "$(cat)"\n')
            codex.chmod(0o700)
            with patch.object(trials, 'assess') as assess, patch.dict('os.environ', {
                'TIXOLOGY_TURN_BINDING': 'live-assignment-sentinel',
            }):
                for case in trials.select_cases('crash'):
                    trials.run_case(case, str(codex), 5)
            first, second = [call.args[1].splitlines() for call in assess.call_args_list]
            self.assertNotEqual(first[0], second[0])
            self.assertNotEqual(first[1], second[1])
            for raw in (first, second):
                self.assertFalse(Path(raw[0]).exists())
                self.assertIn('--ephemeral', raw)
                self.assertIn('read-only', raw)
                self.assertNotIn('--ignore-rules', raw)
                self.assertIn('unset', raw)
                self.assertNotIn('live-assignment-sentinel', '\n'.join(raw))
            self.assertNotIn('checkpoint-receipt.json', '\n'.join(first))
            self.assertIn('checkpoint-receipt.json', '\n'.join(second))

    def test_timeout_kills_descendants_even_after_the_process_leader_exits(self):
        case, = trials.select_cases('new')
        with tempfile.TemporaryDirectory() as directory:
            codex = Path(directory) / 'fixture-codex'
            codex.write_text('#!/bin/sh\nsleep 5 &\nprintf "%s\\n" "$!"\nexit 0\n')
            codex.chmod(0o700)
            started = time.monotonic()
            with patch.object(trials, 'assess') as assess:
                trials.run_case(case, str(codex), 1)
            _, raw, status, *_ = assess.call_args.args
            self.assertLess(time.monotonic() - started, 4)
            self.assertEqual(status, 'timeout')
            child = raw.strip()
            self.assertTrue(child.isdecimal())
            process = subprocess.run(['ps', '-o', 'state=', '-p', child], capture_output=True, text=True)
            self.assertTrue(not process.stdout.strip() or process.stdout.strip().startswith('Z'))


if __name__ == '__main__':
    unittest.main()
