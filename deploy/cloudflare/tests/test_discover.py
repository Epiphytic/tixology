import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import credentials as c


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.account, self.other = 'a' * 32, 'b' * 32
        self.zone, self.sub = 'c' * 32, 'd' * 32
        self.template = b'# private setup\nCUSTOM="literal=$HOME"\n'
        (self.root / '.env.example').write_bytes(self.template)
        self.path = self.root / '.env'
        self.args = argparse.Namespace(command='discover', account_id=self.account, state_bucket=None,
                                       dev_hostname='tix.dev.example.org', prod_hostname='tix.example.org')
        self.calls = []
        self.accounts = [[{'id':self.other,'name':'Other'}],[{'id':self.account,'name':'Team'}]]
        def zone(name, status, id, account=None):
            return dict(name=name, id=id, status=status, account={'id':account or self.account})
        self.zones = [[zone('example.org','active',self.zone)],
                      [zone('dev.example.org','active',self.sub),
                       zone('tix.dev.example.org','pending','e'*32),
                       zone('tix.dev.example.org','active','f'*32,self.other)]]

    def run_discovery(self, fail=False):
        def run(argv, **kwargs):
            if argv[0] == 'git':
                return Mock()
            self.assertEqual(argv[0], 'cf')
            self.assertNotIn('fixture-operator-key', argv)
            self.assertEqual(kwargs['env']['CLOUDFLARE_API_TOKEN'], 'fixture-operator-key')
            self.assertNotEqual(kwargs['cwd'], self.root)
            self.assertEqual(argv[2], 'list')
            if fail:
                raise subprocess.CalledProcessError(1, argv, stderr='fixture-operator-key')
            path = '/' + argv[1]
            page = int(argv[argv.index('--page') + 1])
            if path == '/zones':
                self.assertEqual(argv[argv.index('--account-id')+1], self.account)
                self.assertEqual(argv[argv.index('--status')+1], 'active')
            self.calls.append((path, page))
            pages = self.accounts if path == '/accounts' else self.zones
            result = pages[page-1] if page <= len(pages) else []
            return Mock(stdout=json.dumps(result))
        with patch.object(c, 'ROOT', self.root), patch.object(c.subprocess, 'run', side_effect=run), \
                patch.dict('os.environ', {'CLOUDFLARE_API_TOKEN':'fixture-operator-key'}):
            c.onboard(self.args)

    def test_fresh_config_selects_longest_active_zone_in_selected_account_from_all_pages(self):
        self.run_discovery()
        raw = self.path.read_bytes()
        config = c.settings(raw)
        self.assertIn(self.template,raw)
        self.assertNotIn(b'fixture-operator-key',raw)
        self.assertEqual((config['DEV_ZONE_ID'],config['PROD_ZONE_ID']), (self.sub,self.zone))
        self.assertEqual(config['CLOUDFLARE_ACCOUNT_ID'],self.account)
        self.assertEqual(config['DEV_HOSTNAME'],'tix.dev.example.org')
        self.assertEqual(config['R2_STATE_BUCKET'],'tixology-terraform-state')
        self.assertEqual(self.calls, [('/accounts',1),('/accounts',2),('/accounts',3),('/zones',1),('/zones',2),('/zones',3)])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_duplicate_matching_zones_fail_without_writing(self):
        self.zones[1].append(dict(self.zones[1][0], id='9' * 32))
        with self.assertRaisesRegex(ValueError,'one active'):
            self.run_discovery()
        self.assertFalse(self.path.exists())

    def test_verified_existing_env_is_byte_identical_on_rerun(self):
        self.run_discovery()
        original = self.path.read_bytes()
        self.args.dev_hostname = self.args.prod_hostname = self.args.account_id = None
        self.run_discovery()
        self.assertEqual(self.path.read_bytes(),original)

    def test_rejects_stale_zone_and_preserves_original_file(self):
        initial=self.template+b'DEV_ZONE_ID='+self.zone.encode()+b'\n'
        self.path.write_bytes(initial)
        with self.assertRaisesRegex(ValueError,'DEV_ZONE_ID'):
            self.run_discovery()
        self.assertEqual(self.path.read_bytes(),initial)

    def test_rejects_missing_selection_noninteractive(self):
        self.args.account_id=None
        with patch.object(sys.stdin,'isatty',return_value=False):
            with self.assertRaisesRegex(ValueError,'--account-id'):
                self.run_discovery()
        self.assertFalse(self.path.exists())

    def test_rejects_mismatched_hostname_suffix(self):
        self.args.prod_hostname='notexample.org'
        with self.assertRaisesRegex(ValueError,'zone'):
            self.run_discovery()
        self.assertFalse(self.path.exists())

    def test_rejects_existing_account_invisible_to_oauth(self):
        self.args.account_id=None
        self.path.write_text('CLOUDFLARE_ACCOUNT_ID='+'e'*32+'\n')
        with self.assertRaisesRegex(ValueError,'account'):
            self.run_discovery()

    def test_cli_failure_is_actionable_without_exposing_secrets(self):
        with self.assertRaisesRegex(RuntimeError, 'cf auth') as error:
            self.run_discovery(fail=True)
        self.assertNotIn('fixture-operator-key', str(error.exception))
        self.assertFalse(self.path.exists())

    def test_offers_interactive_account_and_hostname_choices(self):
        self.args.account_id=self.args.prod_hostname=self.args.dev_hostname=None
        output = io.StringIO()
        with redirect_stdout(output), patch.object(sys.stdin,'isatty',return_value=True), patch('builtins.input',side_effect=[
                '2','tix.dev.example.org','tix.example.org','']):
            self.run_discovery()
        self.assertEqual(c.settings(self.path.read_bytes())['DEV_ZONE_ID'],self.sub)
        self.assertIn('Active zones: dev.example.org, example.org', output.getvalue())


if __name__=='__main__':
    unittest.main()
